//! Raw DEFLATE (RFC 1951) for the permessage-deflate extension (RFC 7692).
//!
//! Decompression handles stored, fixed and dynamic Huffman blocks and keeps the
//! sliding window between messages when context takeover is in effect.
//! Compression emits one fixed Huffman block per message with greedy LZ77
//! matching and never refers to earlier messages.

use crate::prelude::*;

const WINDOW: usize = 1 << 15;
// The empty stored block that ends each message. Senders remove it and
// receivers append it (RFC 7692 section 7.2).
const TAIL: [u8; 4] = [0, 0, 0xff, 0xff];

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Why a compressed message was rejected.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InflateError {
    /// The data is not a valid DEFLATE stream.
    Invalid,
    /// The decompressed message exceeds the size limit.
    TooLarge,
}

type Result<T> = core::result::Result<T, InflateError>;

struct Bits<'a> {
    data: &'a [u8],
    position: usize,
    buffer: u32,
    count: u32,
}

impl Bits<'_> {
    fn byte(&mut self) -> Result<u8> {
        let byte = match self.position.checked_sub(self.data.len()) {
            None => self.data[self.position],
            Some(i) => *TAIL.get(i).ok_or(InflateError::Invalid)?,
        };
        self.position += 1;
        Ok(byte)
    }

    // Read whole bytes on demand so leftover bits never span a byte boundary.
    fn take(&mut self, n: u32) -> Result<u32> {
        while self.count < n {
            self.buffer |= u32::from(self.byte()?) << self.count;
            self.count += 8;
        }
        let value = self.buffer & ((1 << n) - 1);
        self.buffer >>= n;
        self.count -= n;
        Ok(value)
    }

    fn align(&mut self) {
        self.buffer = 0;
        self.count = 0;
    }

    fn finished(&self) -> bool {
        self.count == 0 && self.position == self.data.len() + TAIL.len()
    }
}

struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    // Return the code and the number of unused codes, which is negative for
    // an over-subscribed set of lengths.
    fn new(lengths: &[u8]) -> (Self, i32) {
        let mut count = [0u16; 16];
        for &len in lengths {
            count[usize::from(len)] += 1;
        }
        let mut left = 1i32;
        for &n in &count[1..] {
            left = (left << 1) - i32::from(n);
            if left < 0 {
                break;
            }
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + count[len];
        }
        let mut symbol = vec![0; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbol[usize::from(offsets[usize::from(len)])] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        (Self { count, symbol }, left)
    }

    fn decode(&self, bits: &mut Bits) -> Result<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for &count in &self.count[1..] {
            code |= bits.take(1)? as i32;
            let count = i32::from(count);
            if code - count < first {
                return Ok(self.symbol[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::Invalid)
    }
}

fn fixed() -> (Huffman, Huffman) {
    let mut lengths = [0u8; 288];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..].fill(8);
    (Huffman::new(&lengths).0, Huffman::new(&[5; 30]).0)
}

fn dynamic(bits: &mut Bits) -> Result<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literals = bits.take(5)? as usize + 257;
    let distances = bits.take(5)? as usize + 1;
    let codes = bits.take(4)? as usize + 4;
    if literals > 286 || distances > 30 {
        return Err(InflateError::Invalid);
    }
    let mut lengths = [0u8; 320];
    for &index in &ORDER[..codes] {
        lengths[index] = bits.take(3)? as u8;
    }
    let (code_lengths, left) = Huffman::new(&lengths[..19]);
    if left != 0 {
        return Err(InflateError::Invalid);
    }
    let total = literals + distances;
    let mut index = 0;
    while index < total {
        let symbol = code_lengths.decode(bits)?;
        let (value, repeat) = match symbol {
            0..=15 => (symbol as u8, 1),
            16 => {
                let previous = *index
                    .checked_sub(1)
                    .and_then(|i| lengths.get(i))
                    .ok_or(InflateError::Invalid)?;
                (previous, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            _ => (0, 11 + bits.take(7)?),
        };
        let end = index + repeat as usize;
        if end > total {
            return Err(InflateError::Invalid);
        }
        lengths[index..end].fill(value);
        index = end;
    }
    if lengths[256] == 0 {
        return Err(InflateError::Invalid);
    }
    let complete = |lengths: &[u8]| {
        let (code, left) = Huffman::new(lengths);
        // An incomplete code is valid only when it is a single one-bit code.
        let single = code.count[0] as usize + code.count[1] as usize == lengths.len();
        (left == 0 || (left > 0 && single))
            .then_some(code)
            .ok_or(InflateError::Invalid)
    };
    Ok((
        complete(&lengths[..literals])?,
        complete(&lengths[literals..total])?,
    ))
}

fn codes(
    bits: &mut Bits,
    out: &mut Vec<u8>,
    limit: usize,
    literals: &Huffman,
    distances: &Huffman,
) -> Result<()> {
    loop {
        let symbol = literals.decode(bits)?;
        match symbol {
            0..=255 => out.push(symbol as u8),
            256 => return Ok(()),
            _ => {
                let index = usize::from(symbol - 257);
                let base = *LENGTH_BASE.get(index).ok_or(InflateError::Invalid)?;
                let len = usize::from(base) + bits.take(u32::from(LENGTH_EXTRA[index]))? as usize;
                let index = usize::from(distances.decode(bits)?);
                let base = *DISTANCE_BASE.get(index).ok_or(InflateError::Invalid)?;
                let distance =
                    usize::from(base) + bits.take(u32::from(DISTANCE_EXTRA[index]))? as usize;
                let start = out
                    .len()
                    .checked_sub(distance)
                    .ok_or(InflateError::Invalid)?;
                if out.len() + len > limit {
                    return Err(InflateError::TooLarge);
                }
                for i in start..start + len {
                    out.push(out[i]);
                }
            }
        }
        if out.len() > limit {
            return Err(InflateError::TooLarge);
        }
    }
}

/// Decompresses the messages of one connection.
pub(crate) struct Inflater {
    window: Vec<u8>,
    keep_window: bool,
}

impl Inflater {
    /// With `keep_window`, later messages may refer to earlier ones.
    pub(crate) fn new(keep_window: bool) -> Self {
        Self {
            window: Vec::new(),
            keep_window,
        }
    }

    /// Decompress one message payload, without the trailing empty stored
    /// block, producing at most `max` bytes.
    pub(crate) fn inflate(&mut self, data: &[u8], max: usize) -> Result<Vec<u8>> {
        let mut out = core::mem::take(&mut self.window);
        let start = out.len();
        let limit = start.saturating_add(max);
        let mut bits = Bits {
            data,
            position: 0,
            buffer: 0,
            count: 0,
        };
        while !bits.finished() {
            let last = bits.take(1)? == 1;
            match bits.take(2)? {
                0 => {
                    bits.align();
                    let len = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
                    let complement = u16::from_le_bytes([bits.byte()?, bits.byte()?]);
                    if len != !complement {
                        return Err(InflateError::Invalid);
                    }
                    if out.len() + usize::from(len) > limit {
                        return Err(InflateError::TooLarge);
                    }
                    for _ in 0..len {
                        out.push(bits.byte()?);
                    }
                }
                1 => {
                    let (literals, distances) = fixed();
                    codes(&mut bits, &mut out, limit, &literals, &distances)?;
                }
                2 => {
                    let (literals, distances) = dynamic(&mut bits)?;
                    codes(&mut bits, &mut out, limit, &literals, &distances)?;
                }
                _ => return Err(InflateError::Invalid),
            }
            if last {
                break;
            }
        }
        if !self.keep_window {
            if start == 0 {
                return Ok(out);
            }
            return Ok(out.split_off(start));
        }
        let message = out[start..].to_vec();
        out.drain(..out.len().saturating_sub(WINDOW));
        // Release the space a large message used.
        out.shrink_to(WINDOW);
        self.window = out;
        Ok(message)
    }
}

struct BitWriter {
    out: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl BitWriter {
    fn put(&mut self, value: u32, n: u32) {
        self.buffer |= u64::from(value) << self.count;
        self.count += n;
        while self.count >= 8 {
            self.out.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    // Huffman codes are packed starting with the most significant bit.
    fn code(&mut self, code: u32, n: u32) {
        self.put(code.reverse_bits() >> (32 - n), n);
    }

    fn literal(&mut self, symbol: u32) {
        match symbol {
            0..=143 => self.code(0x30 + symbol, 8),
            144..=255 => self.code(0x190 + symbol - 144, 9),
            256..=279 => self.code(symbol - 256, 7),
            _ => self.code(0xc0 + symbol - 280, 8),
        }
    }

    fn reference(&mut self, len: usize, distance: usize) {
        let index = LENGTH_BASE
            .iter()
            .rposition(|&b| usize::from(b) <= len)
            .unwrap();
        self.literal(257 + index as u32);
        self.put(
            (len - usize::from(LENGTH_BASE[index])) as u32,
            u32::from(LENGTH_EXTRA[index]),
        );
        let index = DISTANCE_BASE
            .iter()
            .rposition(|&b| usize::from(b) <= distance)
            .unwrap();
        self.code(index as u32, 5);
        self.put(
            (distance - usize::from(DISTANCE_BASE[index])) as u32,
            u32::from(DISTANCE_EXTRA[index]),
        );
    }
}

/// Compress one message with LZ77 distances of at most `2^window_bits`,
/// omitting the trailing empty stored block.
pub(crate) fn compress(data: &[u8], window_bits: u8) -> Vec<u8> {
    const MAX_CHAIN: usize = 32;
    let window = 1usize << window_bits;
    let hash_bits = usize::BITS - data.len().max(256).leading_zeros();
    let hash_bits = hash_bits.min(15);
    let hash = |i: usize| {
        let v = u32::from(data[i]) | u32::from(data[i + 1]) << 8 | u32::from(data[i + 2]) << 16;
        (v.wrapping_mul(0x9e37_79b1) >> (32 - hash_bits)) as usize
    };
    let mut head = vec![usize::MAX; 1 << hash_bits];
    let mut previous = vec![usize::MAX; data.len()];
    let insert = |i: usize, head: &mut [usize], previous: &mut [usize]| {
        if i + 3 <= data.len() {
            let h = hash(i);
            previous[i] = head[h];
            head[h] = i;
        }
    };

    let mut writer = BitWriter {
        out: Vec::with_capacity(data.len() / 2 + 8),
        buffer: 0,
        count: 0,
    };
    // A non-final block with fixed Huffman codes.
    writer.put(0b010, 3);
    let mut i = 0;
    while i < data.len() {
        let (mut best_len, mut best_distance) = (0, 0);
        if i + 3 <= data.len() {
            let max_len = (data.len() - i).min(258);
            let mut candidate = head[hash(i)];
            let mut chain = 0;
            while candidate != usize::MAX && i - candidate <= window && chain < MAX_CHAIN {
                let len = data[candidate..candidate + max_len]
                    .iter()
                    .zip(&data[i..i + max_len])
                    .take_while(|(a, b)| a == b)
                    .count();
                if len > best_len {
                    (best_len, best_distance) = (len, i - candidate);
                    if len == max_len {
                        break;
                    }
                }
                candidate = previous[candidate];
                chain += 1;
            }
        }
        if best_len >= 3 {
            writer.reference(best_len, best_distance);
            for j in i..i + best_len {
                insert(j, &mut head, &mut previous);
            }
            i += best_len;
        } else {
            writer.literal(u32::from(data[i]));
            insert(i, &mut head, &mut previous);
            i += 1;
        }
    }
    writer.literal(256);
    // The header of the empty stored block, then padding to a byte boundary.
    // Its length fields are the four bytes that RFC 7692 removes.
    writer.put(0, 3);
    if writer.count > 0 {
        writer.put(0, 8 - writer.count);
    }
    writer.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_7692_examples() {
        let hello = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        assert_eq!(compress(b"Hello", 15), hello);
        assert_eq!(compress(b"", 15), [0x02, 0x00]);

        let mut shared = Inflater::new(true);
        assert_eq!(shared.inflate(&hello, 100).unwrap(), b"Hello");
        assert_eq!(
            shared
                .inflate(&[0xf2, 0x00, 0x11, 0x00, 0x00], 100)
                .unwrap(),
            b"Hello"
        );
        let mut fresh = Inflater::new(false);
        assert_eq!(fresh.inflate(&hello, 100).unwrap(), b"Hello");
        assert_eq!(
            fresh.inflate(&[0xf2, 0x00, 0x11, 0x00, 0x00], 100),
            Err(InflateError::Invalid)
        );
        let stored = [
            0x00, 0x05, 0x00, 0xfa, 0xff, b'H', b'e', b'l', b'l', b'o', 0x00,
        ];
        assert_eq!(fresh.inflate(&stored, 100).unwrap(), b"Hello");
        // A final block, then the appended empty stored block.
        assert_eq!(
            fresh
                .inflate(&[0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00], 100)
                .unwrap(),
            b"Hello"
        );
        assert_eq!(fresh.inflate(&[0x02, 0x00], 100).unwrap(), b"");
    }

    #[test]
    fn limits_and_corruption() {
        let data = "nostr ".repeat(1000);
        let compressed = compress(data.as_bytes(), 15);
        assert!(compressed.len() < 100);
        let mut inflater = Inflater::new(true);
        assert_eq!(
            inflater.inflate(&compressed, data.len()).unwrap(),
            data.as_bytes()
        );
        assert_eq!(
            Inflater::new(false).inflate(&compressed, data.len() - 1),
            Err(InflateError::TooLarge)
        );
        assert_eq!(
            Inflater::new(false).inflate(&compressed[..compressed.len() / 2], usize::MAX),
            Err(InflateError::Invalid)
        );
        // Reserved block type 3.
        assert_eq!(
            Inflater::new(false).inflate(&[0x06], 10),
            Err(InflateError::Invalid)
        );
    }

    #[test]
    fn compression_round_trips_with_window_limits() {
        let mut text = Vec::new();
        for i in 0..5000u32 {
            text.extend(format!("[\"EVENT\",\"s{}\",{{\"kind\":{}}}]", i % 7, i % 300).bytes());
        }
        for bits in [8, 9, 12, 15] {
            let compressed = compress(&text, bits);
            assert!(compressed.len() < text.len() / 4);
            assert_eq!(
                Inflater::new(false)
                    .inflate(&compressed, usize::MAX)
                    .unwrap(),
                text
            );
        }
        let all: Vec<u8> = (0..=255).cycle().take(70000).collect();
        assert_eq!(
            Inflater::new(false)
                .inflate(&compress(&all, 15), usize::MAX)
                .unwrap(),
            all
        );
    }
}
