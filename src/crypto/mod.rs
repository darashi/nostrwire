use crate::prelude::*;
mod hash;
mod modinv;
mod schnorr;

use core::fmt::Write;

pub use hash::sha256;
pub(crate) use hash::{Sha256, sha1};
pub(crate) use schnorr::verify;

pub(crate) struct Hex<'a, const N: usize>(pub(crate) &'a [u8; N]);

// Computing the digits lets the compiler vectorize Hex's array map.
fn hex_pair(byte: u8) -> [u8; 2] {
    fn digit(n: u8) -> u8 {
        n + if n < 10 { b'0' } else { b'a' - 10 }
    }
    [digit(byte >> 4), digit(byte & 15)]
}

impl<const N: usize> core::fmt::Display for Hex<'_, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let pairs = self.0.map(hex_pair);
        f.write_str(core::str::from_utf8(pairs.as_flattened()).expect("hex digits are ASCII"))
    }
}

pub(crate) fn write_hex(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    let (chunks, tail) = bytes.as_chunks::<32>();
    for chunk in chunks {
        write!(out, "{}", Hex(chunk)).unwrap();
    }
    for &byte in tail {
        out.extend(hex_pair(byte).map(char::from));
    }
}

// Decodes 64 lowercase hex digits into `out`, false if any byte is not one.
// With SIMD, mapping digits by arithmetic and selects and then combining them
// both vectorize over fixed-size arrays; a table or an early return does not.
// Without it, the table is about three times faster.
fn decode_block(digits: &[u8; 64], out: &mut [u8; 32], lowercase: impl Fn(u8) -> u8) -> bool {
    if !crate::SIMD {
        return decode_block_by_table(digits, out, lowercase);
    }
    let mut invalid = 0;
    let mut nibbles = [0; 64];
    for (nibble, &digit) in nibbles.iter_mut().zip(digits) {
        let digit = lowercase(digit);
        let decimal = digit.wrapping_sub(b'0');
        let letter = digit.wrapping_sub(b'a');
        invalid |= u8::from(decimal >= 10 && letter >= 6);
        *nibble = if decimal < 10 {
            decimal
        } else {
            letter.wrapping_add(10)
        };
    }
    for (byte, [high, low]) in out.iter_mut().zip(nibbles.as_chunks::<2>().0) {
        *byte = high << 4 | low;
    }
    invalid == 0
}

// The value of each lowercase hex digit, and 0xff for every other byte.
const DIGITS: [u8; 256] = {
    let mut digits = [0xff; 256];
    let mut i = 0;
    while i < 16 {
        digits[b"0123456789abcdef"[i] as usize] = i as u8;
        i += 1;
    }
    digits
};

// The fallback of decode_block, a separate function so that tests reach it on
// every target. Invalid digits are collected rather than returned early, so
// the loop has no branch.
fn decode_block_by_table(
    digits: &[u8; 64],
    out: &mut [u8; 32],
    lowercase: impl Fn(u8) -> u8,
) -> bool {
    let mut invalid = 0;
    for (pair, byte) in digits.as_chunks::<2>().0.iter().zip(out) {
        let [high, low] = pair.map(|digit| DIGITS[usize::from(lowercase(digit))]);
        invalid |= high | low;
        *byte = high << 4 | low;
    }
    invalid < 16
}

// Decodes pairs of hex digits into `out`, a final partial block padded with
// zero digits.
fn decode_pairs(pairs: &[[u8; 2]], out: &mut [u8], lowercase: impl Fn(u8) -> u8 + Copy) -> bool {
    let (blocks, tail) = pairs.as_chunks::<32>();
    let (out_blocks, out_tail) = out.as_chunks_mut::<32>();
    let mut valid = true;
    for (block, out) in blocks.iter().zip(out_blocks) {
        valid &= decode_block(block.as_flattened().try_into().unwrap(), out, lowercase);
    }
    if !tail.is_empty() {
        let mut digits = [b'0'; 64];
        digits[..tail.len() * 2].copy_from_slice(tail.as_flattened());
        let mut bytes = [0; 32];
        valid &= decode_block(&digits, &mut bytes, lowercase);
        out_tail.copy_from_slice(&bytes[..out_tail.len()]);
    }
    valid
}

pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    decode_pairs(text.as_bytes().as_chunks::<2>().0, &mut result, |b| b).then_some(result)
}

// Negentropy messages and HyperLogLog registers allow both cases, while NIP-01
// IDs, keys and signatures use lowercase.
pub(crate) fn unhex_bytes(text: &str) -> Option<Vec<u8>> {
    let (pairs, tail) = text.as_bytes().as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    let mut bytes = vec![0; pairs.len()];
    decode_pairs(pairs, &mut bytes, |b| b.to_ascii_lowercase()).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encodes_every_byte_in_lowercase() {
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        let expected: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(crate::hex::encode(&bytes), expected);
    }

    // Every pair of ASCII bytes and a non-ASCII character, at the start, in
    // the middle and at the end of a 32-byte value.
    #[test]
    fn unhex_accepts_exactly_hex_digits() {
        let digit = |byte: u8, upper: bool| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' if upper => Some(byte - b'A' + 10),
            _ => None,
        };
        let chars: Vec<char> = (0..128u8).map(char::from).chain(['é']).collect();
        for &high in &chars {
            for &low in &chars {
                let pair = format!("{high}{low}");
                for at in [0, 15, 31] {
                    let mut text = "5a".repeat(32);
                    text.replace_range(2 * at..2 * at + 2, &pair);
                    let expected = |upper: bool| {
                        let [h, l] =
                            [high, low].map(|c| u8::try_from(c).ok().and_then(|b| digit(b, upper)));
                        let mut bytes = [0x5a; 32];
                        bytes[at] = h? << 4 | l?;
                        Some(bytes)
                    };
                    assert_eq!(unhex::<32>(&text), expected(false), "{text:?}");
                    assert_eq!(
                        unhex_bytes(&text).map(|bytes| <[u8; 32]>::try_from(bytes).unwrap()),
                        expected(true),
                        "{text:?}"
                    );
                }
            }
        }
    }

    // Every byte at every position of a block, through both ways of decoding
    // it.
    #[test]
    fn blocks_decode_alike_by_arithmetic_and_table() {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        for at in 0..64 {
            for byte in 0..=255 {
                let mut digits: [u8; 64] = b"0123456789abcdef".repeat(4).try_into().unwrap();
                digits[at] = byte;
                let expected = digits
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&[h, l]| Some(digit(h)? << 4 | digit(l)?))
                    .collect::<Option<Vec<u8>>>();
                type Decode = fn(&[u8; 64], &mut [u8; 32]) -> bool;
                let decoders: [Decode; 2] = [
                    |digits, out| decode_block(digits, out, |b| b),
                    |digits, out| decode_block_by_table(digits, out, |b| b),
                ];
                for decode in decoders {
                    let mut out = [0; 32];
                    let valid = decode(&digits, &mut out);
                    assert_eq!(valid.then_some(out.to_vec()), expected, "{at} {byte}");
                }
            }
        }
    }

    // Values of every length up to three blocks, with a bad digit at each
    // position, including a final partial block.
    #[test]
    fn unhex_bytes_decodes_any_length() {
        for len in 0..=96 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let text: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
            assert_eq!(unhex_bytes(&text), Some(bytes.clone()), "{text}");
            assert_eq!(unhex_bytes(&format!("{text}0")), None);
            for at in 0..text.len() {
                let mut bad = text.clone();
                bad.replace_range(at..at + 1, "g");
                assert_eq!(unhex_bytes(&bad), None, "{bad}");
            }
        }
    }
}
