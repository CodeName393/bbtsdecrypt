use crate::crypto::{decrypt_es_sparse_with_emulation_removal, AesBlockEncryptor};

const MPEG2_CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32_mpeg2(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = (crc << 8) ^ MPEG2_CRC32_TABLE[((crc >> 24) ^ (b as u32)) as usize];
    }
    crc
}

/// Remove BBTS 4-byte metadata trailer after the SEI stop bit (`0x80`), matching `SeiEnd` in Shaka.
fn sei_end(nalu: &[u8], header: usize) -> usize {
    let mut rbsp = Vec::with_capacity(nalu.len().saturating_sub(header));
    let mut original_ends = Vec::with_capacity(nalu.len().saturating_sub(header));
    let mut zeros = 0u32;
    for i in header..nalu.len() {
        if zeros >= 2 && nalu[i] == 3 && i + 1 < nalu.len() && nalu[i + 1] <= 3 {
            zeros = 0;
            continue;
        }
        rbsp.push(nalu[i]);
        original_ends.push(i + 1);
        zeros = if nalu[i] == 0 { zeros + 1 } else { 0 };
    }

    let mut pos = 0usize;
    while pos < rbsp.len() {
        if rbsp[pos] == 0x80
            && rbsp.len() - pos == 5
            && nalu.len() - original_ends[pos] == 4
        {
            return original_ends[pos];
        }
        while pos < rbsp.len() && rbsp[pos] == 255 {
            pos += 1;
        }
        if pos == rbsp.len() {
            return nalu.len();
        }
        pos += 1;
        let mut payload_size = 0usize;
        loop {
            if pos == rbsp.len() {
                return nalu.len();
            }
            let part = rbsp[pos];
            pos += 1;
            payload_size += part as usize;
            if payload_size > rbsp.len() {
                return nalu.len();
            }
            if part != 255 {
                break;
            }
        }
        if payload_size > rbsp.len() - pos {
            return nalu.len();
        }
        pos += payload_size;
    }
    nalu.len()
}

/// Trim non-standard BBTS trailing bytes from DV RPU (`NAL_UNSPEC62`) or SEI NAL units.
fn trim_nal_trailer(nal: &mut Vec<u8>, stream_type: u8) {
    if stream_type == 0x1B {
        if !nal.is_empty() && (nal[0] & 0x1F) == 6 {
            let end = sei_end(nal, 1);
            nal.truncate(end);
        }
        return;
    }

    if nal.len() < 2 {
        return;
    }
    let nal_type = (nal[0] >> 1) & 0x3F;
    if nal_type == 62 && nal.len() > 10 {
        for trim_len in [0usize, 4, 5, 6, 1, 2, 3, 7, 8] {
            if nal.len() <= trim_len + 10 {
                continue;
            }
            let k = nal.len() - trim_len;
            if nal[k - 1] != 0x80 {
                continue;
            }
            let body = &nal[3..k - 5];
            let mut unescaped = Vec::with_capacity(body.len());
            let mut idx = 0usize;
            while idx < body.len() {
                if idx + 2 < body.len() && body[idx] == 0x00 && body[idx + 1] == 0x00 && body[idx + 2] == 0x03 {
                    unescaped.extend_from_slice(&[0x00, 0x00]);
                    idx += 3;
                } else {
                    unescaped.push(body[idx]);
                    idx += 1;
                }
            }
            let expected_crc = u32::from_be_bytes([nal[k - 5], nal[k - 4], nal[k - 3], nal[k - 2]]);
            if crc32_mpeg2(&unescaped) == expected_crc {
                nal.truncate(k);
                return;
            }
        }
    } else if nal_type == 39 || nal_type == 40 {
        let end = sei_end(nal, 2);
        nal.truncate(end);
    }
}

fn is_aud_nal(nal_hdr: &[u8], stream_type: u8) -> bool {
    if nal_hdr.is_empty() {
        return false;
    }
    if stream_type == 0x1B {
        (nal_hdr[0] & 0x1F) == 9
    } else {
        ((nal_hdr[0] >> 1) & 0x3F) == 35
    }
}

fn decrypt_nal_into(
    nal_hdr: &[u8],
    es: &[u8],
    last_two: &[u8],
    stream_type: u8,
    encryptor: &AesBlockEncryptor,
    iv_snap: &[u8; 16],
    out: &mut Vec<u8>,
) {
    let mut nal = Vec::with_capacity(nal_hdr.len() + es.len() + last_two.len());
    nal.extend_from_slice(nal_hdr);
    if !es.is_empty() {
        let dec_es = decrypt_es_sparse_with_emulation_removal(es, encryptor, iv_snap);
        nal.extend_from_slice(&dec_es);
    }
    nal.extend_from_slice(last_two);
    trim_nal_trailer(&mut nal, stream_type);
    out.extend_from_slice(&nal);
}

pub(crate) fn decrypt_pes_normal(
    pes: &[u8],
    stream_type: u8,
    encryptor: &AesBlockEncryptor,
    iv_snap: &[u8; 16],
) -> Vec<u8> {
    if pes.len() < 9 {
        return pes.to_vec();
    }

    let pes_header_len = pes[8] as usize;
    let header_end = 9 + pes_header_len;
    if header_end > pes.len() {
        return pes.to_vec();
    }

    let mut new_pes = Vec::with_capacity(pes.len());
    new_pes.extend_from_slice(&pes[..header_end]);

    let nal_hdr_len = if stream_type == 0x1B { 1 } else { 2 };
    let mut pos_st = header_end;
    let mut i = pos_st;

    while i < pes.len() {
        if i == pes.len() - 1 {
            if pes.len() >= 2 && pes.len() - 2 > pos_st + 3 + nal_hdr_len {
                let nal_hdr = &pes[pos_st + 3..pos_st + 3 + nal_hdr_len];
                if !is_aud_nal(nal_hdr, stream_type) {
                    new_pes.extend_from_slice(&pes[pos_st..pos_st + 3]);
                    decrypt_nal_into(
                        nal_hdr,
                        &pes[pos_st + 3 + nal_hdr_len..pes.len() - 2],
                        &pes[pes.len() - 2..],
                        stream_type,
                        encryptor,
                        iv_snap,
                        &mut new_pes,
                    );
                }
            } else if !(pos_st + 3 + nal_hdr_len <= pes.len()
                && is_aud_nal(&pes[pos_st + 3..pos_st + 3 + nal_hdr_len], stream_type))
            {
                new_pes.extend_from_slice(&pes[pos_st..]);
            }
        } else if i + 2 < pes.len() && pes[i] == 0 && pes[i + 1] == 0 && pes[i + 2] == 1 {
            if i != pos_st {
                if i >= 2 && i - 2 > pos_st + 3 + nal_hdr_len {
                    let nal_hdr = &pes[pos_st + 3..pos_st + 3 + nal_hdr_len];
                    let flag = i >= 1 && pes[i - 1] == 0;
                    let (es, trailer) = if flag && i >= 3 {
                        (&pes[pos_st + 3 + nal_hdr_len..i - 3], &pes[i - 3..i])
                    } else if i >= 2 {
                        (&pes[pos_st + 3 + nal_hdr_len..i - 2], &pes[i - 2..i])
                    } else {
                        (&pes[pos_st + 3 + nal_hdr_len..pos_st + 3 + nal_hdr_len], &pes[i..i])
                    };

                    let (nal_last_two, sc_zero) = if trailer.len() == 3 {
                        (&trailer[..2], &trailer[2..])
                    } else {
                        (trailer, &trailer[trailer.len()..])
                    };

                    if !is_aud_nal(nal_hdr, stream_type) {
                        new_pes.extend_from_slice(&pes[pos_st..pos_st + 3]);
                        decrypt_nal_into(
                            nal_hdr,
                            es,
                            nal_last_two,
                            stream_type,
                            encryptor,
                            iv_snap,
                            &mut new_pes,
                        );
                    }
                    new_pes.extend_from_slice(sc_zero);
                } else if !(pos_st + 3 + nal_hdr_len <= i
                    && is_aud_nal(&pes[pos_st + 3..pos_st + 3 + nal_hdr_len], stream_type))
                {
                    new_pes.extend_from_slice(&pes[pos_st..i]);
                }
                pos_st = i;
            }
        }
        i += 1;
    }

    new_pes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trim_rpu_trailing_bytes() {
        // Construct a minimal valid RPU-like NAL: 0x7c 0x01 0x19 <payload> <crc32> 0x80 + 5 extra bytes
        let mut nal = vec![0x7c, 0x01, 0x19, 0x08, 0x09, 0x00, 0x40, 0x61];
        let crc = crc32_mpeg2(&nal[3..]);
        nal.extend_from_slice(&crc.to_be_bytes());
        nal.push(0x80);
        let expected_len = nal.len();
        nal.extend_from_slice(&[0x83, 0x50, 0xb1, 0x3b, 0x55]);

        trim_nal_trailer(&mut nal, 0x24);
        assert_eq!(nal.len(), expected_len);
        assert_eq!(*nal.last().unwrap(), 0x80);
    }
}
