//! COBS framing for serial NDN links: strips 0x00 from the payload so 0x00
//! can serve as a frame delimiter. Algorithm-compatible with
//! `ndn-face-serial::cobs`.

/// `n + ⌈n/254⌉ + 1` — worst-case encoded size; sizing helper.
pub const fn cobs_encoded_max_len(input_len: usize) -> usize {
    input_len + (input_len / 254) + 1
}

/// COBS encode `src` into `dst` (size `dst` with [`cobs_encoded_max_len`]).
/// The 0x00 frame delimiter is **not** written by this function.
pub fn encode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let max_out = cobs_encoded_max_len(src.len());
    if dst.len() < max_out {
        return None;
    }

    let mut write_pos = 0usize;
    let mut code_pos = 0usize;
    let mut code = 1u8;
    write_pos += 1;

    for &byte in src {
        if byte == 0x00 {
            dst[code_pos] = code;
            code_pos = write_pos;
            write_pos += 1;
            code = 1;
        } else {
            dst[write_pos] = byte;
            write_pos += 1;
            code += 1;
            if code == 0xFF {
                dst[code_pos] = code;
                code_pos = write_pos;
                write_pos += 1;
                code = 1;
            }
        }
    }

    dst[code_pos] = code;
    Some(write_pos)
}

/// COBS decode `src` (no 0x00 delimiter) into `dst`; returns `None` on
/// malformed input or an undersized buffer.
pub fn decode(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    if src.is_empty() {
        return Some(0);
    }
    if dst.len() < src.len() {
        return None;
    }

    let mut read_pos = 0usize;
    let mut write_pos = 0usize;

    while read_pos < src.len() {
        let code = src[read_pos];
        read_pos += 1;

        if code == 0x00 {
            return None;
        }

        let end = read_pos + (code as usize - 1);
        if end > src.len() {
            return None;
        }
        for &b in &src[read_pos..end] {
            if b == 0x00 {
                return None;
            }
            dst[write_pos] = b;
            write_pos += 1;
        }
        read_pos = end;

        // `code == 0xFF` marks a full 254-byte block with no trailing zero.
        if code != 0xFF && read_pos < src.len() {
            dst[write_pos] = 0x00;
            write_pos += 1;
        }
    }

    Some(write_pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(input: &[u8]) {
        let mut encoded = [0u8; 512];
        let enc_len = encode(input, &mut encoded).expect("encode");
        let mut decoded = [0u8; 512];
        let dec_len = decode(&encoded[..enc_len], &mut decoded).expect("decode");
        assert_eq!(
            &decoded[..dec_len],
            input,
            "roundtrip mismatch for {:?}",
            input
        );
    }

    #[test]
    fn empty() {
        roundtrip(&[]);
    }

    #[test]
    fn no_zeros() {
        roundtrip(b"hello world");
    }

    #[test]
    fn all_zeros() {
        roundtrip(&[0u8; 8]);
    }

    #[test]
    fn mixed() {
        roundtrip(&[0x01, 0x00, 0x02, 0x00, 0x03]);
    }

    #[test]
    fn full_block_254_bytes() {
        let data: [u8; 254] = core::array::from_fn(|i| (i as u8) + 1);
        roundtrip(&data);
    }

    #[test]
    fn encoded_contains_no_zeros() {
        let input = &[0u8; 32];
        let mut out = [0u8; 64];
        let n = encode(input, &mut out).unwrap();
        assert!(!out[..n].contains(&0x00));
    }

    #[test]
    fn invalid_zero_in_frame_rejected() {
        let encoded = [0x03u8, 0x01, 0x00, 0x01];
        let mut out = [0u8; 8];
        assert!(decode(&encoded, &mut out).is_none());
    }

    #[test]
    fn buffer_too_small_returns_none() {
        let input = b"hello";
        let mut tiny = [0u8; 2];
        assert!(encode(input, &mut tiny).is_none());
    }
}
