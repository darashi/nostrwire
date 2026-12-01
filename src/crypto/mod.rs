use crate::prelude::*;
mod hash;
mod schnorr;

use core::fmt::Write;

pub(crate) use hash::{sha1, sha256};
pub(crate) use schnorr::verify;

pub(crate) struct Hex<'a, const N: usize>(pub(crate) &'a [u8; N]);

fn hex_pair(byte: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 15)],
    ]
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

fn decode_pair([high, low]: [u8; 2]) -> Option<u8> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }
    Some(digit(high)? << 4 | digit(low)?)
}

pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    for (pair, byte) in text.as_bytes().as_chunks::<2>().0.iter().zip(&mut result) {
        *byte = decode_pair(*pair)?;
    }
    Some(result)
}

// Negentropy messages and HyperLogLog registers allow both cases, while NIP-01
// IDs, keys and signatures use lowercase.
pub(crate) fn unhex_bytes(text: &str) -> Option<Vec<u8>> {
    let (pairs, tail) = text.as_bytes().as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(pairs.len());
    for pair in pairs {
        bytes.push(decode_pair(pair.map(|b| b.to_ascii_lowercase()))?);
    }
    Some(bytes)
}
