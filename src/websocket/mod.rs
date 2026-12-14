//! WebSocket transport types shared by [`crate::relay::Connection`] and
//! [`crate::client::Connection`]: size [`Limits`], the [`Compression`]
//! setting and the [`ProtocolError`] that ends a connection. Each role has
//! its own outgoing message encoder, [`crate::relay::Encoder`] and
//! [`crate::client::Encoder`].
//!
//! Both connections speak RFC 6455 with optional permessage-deflate
//! (RFC 7692). They differ only in masking: a client masks every frame it
//! sends and a relay masks none.
use crate::prelude::*;
mod frames;
pub(crate) mod http;

pub use crate::deflate::Effort;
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
/// message larger than `max_message_bytes`, and so does a client on a NIP-11
/// document larger than it. A relay answers a `REQ` or `COUNT` with more than
/// `max_filters` filters with `CLOSED` and keeps the connection.
///
/// With these limits, decoding a message allocates at most about 25 times its
/// size, plus room for `max_filters` filters, which a short message can still
/// fill: about 300 KiB at the default, counting both blocks while their vector
/// grows. These are the bytes requested from the allocator. One that rounds
/// each block up to a power of two can use about 1.5 times as much, and
/// fragmentation comes on top. Set a limit to `usize::MAX` to lift it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Bytes of the HTTP request or response line and headers. For a client,
    /// interim 1xx responses count too, and for a NIP-11 body the limit also
    /// bounds each chunk-size line and the trailer section. The default is
    /// 16 KiB.
    pub max_header_bytes: usize,
    /// Bytes of one incoming message after reassembly and decompression, or
    /// of the body of a NIP-11 document. The default is 1 MiB.
    /// Compressed WebSocket payloads may grow on the wire. Their combined
    /// size across all fragments is limited to this many bytes plus one
    /// eighth of the limit (rounded down) and 64 bytes for DEFLATE overhead.
    pub max_message_bytes: usize,
    /// Filters in one `REQ` or `COUNT`. Decoding stops at the first filter
    /// past it, so an empty filter, a few bytes of text that decode to a
    /// much larger [`Filter`](crate::Filter), cannot multiply a message many
    /// times over. The default is 1000.
    pub max_filters: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 16 * 1024,
            max_message_bytes: 1024 * 1024,
            max_filters: 1000,
        }
    }
}

/// A WebSocket protocol violation that ends the connection, a client's NIP-11
/// response that cannot be read, or a Ping payload or Close that the encoder
/// or connection rejects. A rejected Ping or Close leaves the connection as it
/// was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    /// The Close status code: the one sent to the peer, if any, or 1002 for a
    /// client handshake failure or a rejected Ping or Close. A NIP-11 response
    /// fails with 1002, or with 1009 when its document is too large.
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
    let mut input = [0; 40];
    input[..32].copy_from_slice(seed);
    input[32..].copy_from_slice(&nonce.to_le_bytes());
    *sha256(&input).first_chunk().unwrap()
}

fn next_mask(seed: &[u8; 32]) -> [u8; 4] {
    mask(seed, next_nonce())
}

/// permessage-deflate (RFC 7692) with context takeover: each message refers
/// to earlier ones through a window of `2^window_bits` bytes, so a stream of
/// similar messages, such as search results, gets much smaller frames. The
/// window costs memory on every connection: 9 KiB at 10 bits, 36 KiB
/// at 12 and 288 KiB at 15, or 2, 8 and 64 KiB with [`Effort::Fast`]. The
/// default, used by both connections unless configured otherwise, has a
/// 12-bit window and [`Effort::Thorough`]; [`Compression::with_effort`]
/// trades frame size for speed. The peer must agree to
/// compression in the handshake; otherwise nothing is compressed. When the
/// peer asks for no context takeover, each message is compressed on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compression {
    window_bits: u8,
    effort: Effort,
}

impl Default for Compression {
    fn default() -> Self {
        Self::new(12)
    }
}

impl Compression {
    /// Thorough compression with a window of `2^window_bits` bytes. Values
    /// outside 8 to 15 are clamped.
    pub const fn new(window_bits: u8) -> Self {
        let window_bits = if window_bits < 8 {
            8
        } else if window_bits > 15 {
            15
        } else {
            window_bits
        };
        Self {
            window_bits,
            effort: Effort::Thorough,
        }
    }

    /// The same compression with `effort`.
    pub const fn with_effort(self, effort: Effort) -> Self {
        Self { effort, ..self }
    }

    /// The base-2 logarithm of the window size, from 8 to 15.
    pub const fn window_bits(self) -> u8 {
        self.window_bits
    }

    /// How hard each message is compressed. The default is
    /// [`Effort::Thorough`].
    pub const fn effort(self) -> Effort {
        self.effort
    }
}

// Writes uncompressed frames for one role: control frames, and every frame
// before compression is agreed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Framer {
    // The client's secret seed for masks, or None for a relay.
    seed: Option<[u8; 32]>,
}

impl fmt::Debug for Framer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Framer")
            .field("masks", &self.seed.is_some())
            .finish()
    }
}

impl Framer {
    pub(crate) fn relay() -> Self {
        Self { seed: None }
    }

    pub(crate) fn client(seed: [u8; 32]) -> Self {
        Self { seed: Some(seed) }
    }

    pub(crate) fn masks(&self) -> bool {
        self.seed.is_some()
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

#[derive(PartialEq, Eq)]
enum Deflater {
    // Every message refers to the ones before it.
    Context(Box<deflate::Context>),
    // The peer forbade context takeover: each message stands alone.
    EachMessage(u8, Effort),
}

// Encodes the text frames of one connection, in order. The public
// `relay::Encoder` and `client::Encoder` wrap it, so a message cannot be
// framed for the wrong role.
#[derive(PartialEq, Eq)]
pub(crate) struct Encoder {
    framer: Framer,
    deflater: Option<Deflater>,
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("masks", &self.framer.masks())
            .field(
                "compression",
                &match self.deflater {
                    None => "none",
                    Some(Deflater::Context(_)) => "context takeover",
                    Some(Deflater::EachMessage(..)) => "each message",
                },
            )
            .finish()
    }
}

impl Encoder {
    pub(crate) fn compresses(&self) -> bool {
        self.deflater.is_some()
    }

    pub(crate) fn refers_back(&self) -> bool {
        matches!(self.deflater, Some(Deflater::Context(_)))
    }

    pub(crate) fn ping(&self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.framer.control(OPCODE_PING, payload)
    }

    // One text frame. With context takeover every message is compressed,
    // even when that does not make it smaller, because the peer adds only
    // compressed messages to its window. Otherwise short messages, and
    // messages that do not get smaller, are sent uncompressed.
    pub(crate) fn text(&mut self, text: &str) -> Vec<u8> {
        const MIN_COMPRESSED_BYTES: usize = 32;
        match &mut self.deflater {
            Some(Deflater::Context(context)) => self
                .framer
                .frame(0x40 | OPCODE_TEXT, &context.compress(text.as_bytes())),
            Some(Deflater::EachMessage(bits, effort)) if text.len() >= MIN_COMPRESSED_BYTES => {
                let compressed = deflate::compress(text.as_bytes(), *bits, *effort);
                if compressed.len() < text.len() {
                    self.framer.frame(0x40 | OPCODE_TEXT, &compressed)
                } else {
                    self.framer.frame(OPCODE_TEXT, text.as_bytes())
                }
            }
            _ => self.framer.frame(OPCODE_TEXT, text.as_bytes()),
        }
    }
}

/// The encoder and open-phase session for a connection whose handshake
/// agreed to `deflate`, or to no compression. `compression` is this side's
/// setting, present whenever `deflate` is.
pub(crate) fn open(
    framer: Framer,
    deflate: Option<http::Deflate>,
    compression: Option<Compression>,
) -> (Encoder, Session) {
    let inflate = deflate.as_ref().map(|d| d.inflate_keeps_window);
    let deflater = deflate.zip(compression).map(|(d, c)| {
        let bits = c.window_bits.min(d.window_bits).max(8);
        if d.compress_keeps_window {
            Deflater::Context(Box::new(deflate::Context::new(bits, c.effort)))
        } else {
            Deflater::EachMessage(bits, c.effort)
        }
    });
    (Encoder { framer, deflater }, Session::new(framer, inflate))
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
        let framer = Framer::client([1; 32]);
        let copy = framer;
        let before = next_nonce();
        let frames: Vec<_> = [framer, copy, framer]
            .iter()
            .map(|&framer| {
                Encoder {
                    framer,
                    deflater: None,
                }
                .text("x")
            })
            .collect();
        // Other tests may encode concurrently, so the nonce advanced at least once per frame.
        assert!(next_nonce() > before + 3);
        for frame in &frames {
            assert_eq!(frame[1], 0x81);
        }
        assert_ne!(mask(&[1; 32], 0), mask(&[2; 32], 0));
        assert_ne!(mask(&[1; 32], 0), mask(&[1; 32], 1));
        assert!(!format!("{framer:?}").contains("1, 1"));
        let mut relay = Encoder {
            framer: Framer::relay(),
            deflater: None,
        };
        assert_eq!(relay.text("x"), relay.text("x"));
    }
}
