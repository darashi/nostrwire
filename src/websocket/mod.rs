//! WebSocket transport types shared by [`crate::relay::Connection`] and
//! [`crate::client::Connection`]: size [`Limits`] and the [`ProtocolError`]
//! that ends a connection. Each role has its own outgoing frame encoder,
//! [`crate::relay::Encoder`] and [`crate::client::Encoder`].
//!
//! Both connections speak RFC 6455 with optional permessage-deflate
//! (RFC 7692). They differ only in masking: a client masks every frame it
//! sends and a relay masks none.
use crate::prelude::*;
mod frames;
pub(crate) mod http;

pub(crate) use frames::{Event, Session};

use crate::crypto::{sha1, sha256};
use crate::deflate;
use core::fmt;
use core::sync::atomic::Ordering;

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn base64(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        for (i, digit) in [
            a >> 2,
            (a << 4 | b >> 4) & 63,
            (b << 2 | c >> 6) & 63,
            c & 63,
        ]
        .into_iter()
        .enumerate()
        {
            out.push(if i > chunk.len() {
                '='
            } else {
                BASE64[digit as usize] as char
            });
        }
    }
    out
}

/// Whether `key` is the base64 encoding of 16 bytes, as `Sec-WebSocket-Key` requires.
pub(crate) fn valid_key(key: &str) -> bool {
    let data = key.as_bytes();
    data.len() == 24
        && data.ends_with(b"==")
        && data[..21].iter().all(|c| BASE64.contains(c))
        && matches!(data[21], b'A' | b'Q' | b'g' | b'w')
}

/// The `Sec-WebSocket-Accept` value that answers `key`.
pub(crate) fn accept(key: &str) -> String {
    base64(&sha1(
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    ))
}

/// Size limits on incoming data. A relay rejects a request whose headers
/// exceed `max_header_bytes` with 400, and a client fails the handshake when
/// the relay's response headers, together with any interim 1xx responses
/// before them, exceed it. Either side fails with 1009 on a
/// message larger than `max_message_bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Bytes of the HTTP request or response line and headers. For a client,
    /// interim 1xx responses count too. The default is 16 KiB.
    pub max_header_bytes: usize,
    /// Bytes of one incoming message after reassembly and decompression. The
    /// default is 1 MiB.
    pub max_message_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 16 * 1024,
            max_message_bytes: 1024 * 1024,
        }
    }
}

/// A WebSocket protocol violation that ends the connection.
#[derive(Debug, PartialEq, Eq)]
pub struct ProtocolError {
    /// The Close status code: the one sent to the peer, or 1002 for a client
    /// handshake failure.
    pub code: u16,
    /// Why the input was rejected.
    pub reason: &'static str,
}

impl ProtocolError {
    pub(crate) fn new(code: u16, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl core::error::Error for ProtocolError {}

pub(crate) fn validate_close(payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Ok(());
    }
    let [a, b, reason @ ..] = payload else {
        return Err(ProtocolError::new(1002, "truncated close code"));
    };
    if !matches!(u16::from_be_bytes([*a,*b]), 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(ProtocolError::new(1002, "invalid close code"));
    }
    core::str::from_utf8(reason).map_err(|_| ProtocolError::new(1007, "invalid close reason"))?;
    Ok(())
}

pub(crate) fn unmask(data: &mut [u8], mask: [u8; 4]) {
    let (chunks, tail) = data.as_chunks_mut::<4>();
    let mask_word = u32::from_ne_bytes(mask);
    for chunk in chunks {
        *chunk = (u32::from_ne_bytes(*chunk) ^ mask_word).to_ne_bytes();
    }
    for (byte, key) in tail.iter_mut().zip(mask) {
        *byte ^= key;
    }
}

pub(crate) const OPCODE_TEXT: u8 = 1;
pub(crate) const OPCODE_CLOSE: u8 = 8;
pub(crate) const OPCODE_PING: u8 = 9;
pub(crate) const OPCODE_PONG: u8 = 10;

// One final frame with the given RSV bits and opcode, masked with `mask` when
// present.
pub(crate) fn frame(first: u8, data: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(0x80 | first);
    let masked = if mask.is_some() { 0x80 } else { 0 };
    match data.len() {
        n @ 0..=125 => frame.push(masked | n as u8),
        n @ 126..=65535 => {
            frame.push(masked | 126);
            frame.extend((n as u16).to_be_bytes());
        }
        n => {
            frame.push(masked | 127);
            frame.extend((n as u64).to_be_bytes());
        }
    }
    frame.extend(mask.into_iter().flatten());
    let start = frame.len();
    frame.extend_from_slice(data);
    if let Some(mask) = mask {
        unmask(&mut frame[start..], mask);
    }
    frame
}

// RFC 6455 section 5.3 requires masks to be unpredictable, not distinct, and
// a mask is unpredictable without the seed. A 4-byte mask can still repeat by
// chance. Every encoder in the process draws from one counter, so no nonce
// repeats, even across copies of one encoder, until the counter wraps: after
// 2^64 frames, or, on targets without 64-bit atomics, after 2^N frames for an
// N-bit `usize`.
#[cfg(target_has_atomic = "64")]
fn next_nonce() -> u64 {
    static NONCE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    NONCE.fetch_add(1, Ordering::Relaxed)
}

#[cfg(not(target_has_atomic = "64"))]
fn next_nonce() -> u64 {
    static NONCE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    NONCE.fetch_add(1, Ordering::Relaxed) as u64
}

fn mask(seed: &[u8; 32], nonce: u64) -> [u8; 4] {
    let mut input = seed.to_vec();
    input.extend(nonce.to_le_bytes());
    *sha256(&input).first_chunk().unwrap()
}

fn next_mask(seed: &[u8; 32]) -> [u8; 4] {
    mask(seed, next_nonce())
}

// Encodes outgoing frames for one role. The public `relay::Encoder` and
// `client::Encoder` wrap it, so `to_frame` cannot frame a message for the
// wrong role.
// Each message is compressed on its own, without referring to earlier ones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Encoder {
    // The client's secret seed for masks, or None for a relay.
    seed: Option<[u8; 32]>,
    // The LZ77 window for outgoing messages, or None for no compression.
    window_bits: Option<u8>,
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("masks", &self.seed.is_some())
            .field("window_bits", &self.window_bits)
            .finish()
    }
}

impl Encoder {
    pub(crate) fn relay() -> Self {
        Self {
            seed: None,
            window_bits: None,
        }
    }

    pub(crate) fn client(seed: [u8; 32]) -> Self {
        Self {
            seed: Some(seed),
            window_bits: None,
        }
    }

    pub(crate) fn compressing(self, window_bits: u8) -> Self {
        Self {
            window_bits: Some(window_bits),
            ..self
        }
    }

    pub(crate) fn masks(&self) -> bool {
        self.seed.is_some()
    }

    pub(crate) fn compresses(&self) -> bool {
        self.window_bits.is_some()
    }

    // One text frame. Short messages, and messages that do not get smaller,
    // are sent uncompressed.
    pub(crate) fn text(&self, text: &str) -> Vec<u8> {
        const MIN_COMPRESSED_BYTES: usize = 32;
        if let Some(bits) = self.window_bits
            && text.len() >= MIN_COMPRESSED_BYTES
        {
            let compressed = deflate::compress(text.as_bytes(), bits);
            if compressed.len() < text.len() {
                return self.frame(0x40 | OPCODE_TEXT, &compressed);
            }
        }
        self.frame(OPCODE_TEXT, text.as_bytes())
    }

    /// Encode a Ping, Pong or Close frame, checking the payload.
    pub(crate) fn control(&self, opcode: u8, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if opcode == OPCODE_CLOSE {
            validate_close(payload)?;
        }
        if payload.len() > 125 {
            return Err(ProtocolError::new(1002, "control payload too large"));
        }
        Ok(self.frame(opcode, payload))
    }

    pub(crate) fn close(&self, code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(reason.as_bytes());
        self.control(OPCODE_CLOSE, &payload)
    }

    fn frame(&self, first: u8, data: &[u8]) -> Vec<u8> {
        frame(first, data, self.seed.as_ref().map(next_mask))
    }
}

/// The encoder and open-phase session for a connection whose handshake
/// agreed to `deflate`, or to no compression.
pub(crate) fn open(encoder: Encoder, deflate: Option<http::Deflate>) -> (Encoder, Session) {
    let inflate = deflate.as_ref().map(|d| d.inflate_keeps_window);
    let encoder = match deflate {
        Some(deflate) => encoder.compressing(deflate.window_bits),
        None => encoder,
    };
    (encoder, Session::new(encoder, inflate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6455_accept_key() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert!(valid_key(key));
        assert_eq!(accept(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn rfc_6455_masked_and_unmasked_hello() {
        assert_eq!(
            frame(OPCODE_TEXT, b"Hello", Some([0x37, 0xfa, 0x21, 0x3d])),
            [
                0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
            ]
        );
        assert_eq!(
            frame(OPCODE_TEXT, b"Hello", None),
            [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]
        );
        let long = frame(OPCODE_TEXT, &[7; 300], Some([1, 2, 3, 4]));
        assert_eq!(&long[..8], [0x81, 0xfe, 1, 44, 1, 2, 3, 4]);
        assert_eq!(&long[8..12], [6, 5, 4, 3]);
    }

    #[test]
    fn client_nonces_advance_per_frame_and_masks_depend_on_the_seed() {
        let encoder = Encoder::client([1; 32]);
        let copy = encoder;
        let before = next_nonce();
        let frames: Vec<_> = [encoder, copy, encoder]
            .iter()
            .map(|e| e.text("x"))
            .collect();
        // Other tests may encode concurrently, so the nonce advanced at least once per frame.
        assert!(next_nonce() > before + 3);
        for frame in &frames {
            assert_eq!(frame[1], 0x81);
        }
        assert_ne!(mask(&[1; 32], 0), mask(&[2; 32], 0));
        assert_ne!(mask(&[1; 32], 0), mask(&[1; 32], 1));
        assert!(!format!("{encoder:?}").contains("1, 1"));
        assert_eq!(Encoder::relay().text("x"), Encoder::relay().text("x"));
    }
}
