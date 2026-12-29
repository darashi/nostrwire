//! Raw DEFLATE (RFC 1951) for the permessage-deflate extension (RFC 7692).
//!
//! Decompression handles stored, fixed and dynamic Huffman blocks and keeps the
//! sliding window between messages when context takeover is in effect.
//! Compression finds LZ77 matches greedily over hash chains, as deep and with
//! as large a hash as the effort's row of `Params` allows, then codes each
//! block of up to 16384 tokens as whichever of a stored, fixed Huffman or
//! dynamic Huffman block takes the fewest bits. Dynamic codes matter for
//! Nostr: the hex digits of IDs, keys and signatures take 8 bits each with
//! the fixed code and about 4 with a code fitted to the message.
//!
//! `compress` codes each message on its own. With context takeover, a
//! `Context` also lets a message refer to the last 2^window_bits bytes of
//! the messages before it. It keeps only that window of history, and its hash
//! chains hold absolute positions, so dropping old bytes rewrites no table
//! and each message costs about as much as on its own.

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

// Six bits cover the common codes for hex digits with 128 bytes per table.
const LOOKUP_BITS: usize = 6;

struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
    // Symbol in the high bits, length in the low four. Zero means no match.
    short: [u16; 1 << LOOKUP_BITS],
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
        // The symbols are now in canonical code order. Reverse each short
        // code for the low bits of the input and fill every possible suffix.
        let mut short = [0; 1 << LOOKUP_BITS];
        if left >= 0 {
            let mut code = 0usize;
            let mut index = 0;
            for (len, &n) in count[..=LOOKUP_BITS].iter().enumerate().skip(1) {
                code <<= 1;
                for _ in 0..n {
                    let prefix = code.reverse_bits() >> (usize::BITS as usize - len);
                    let entry = (symbol[index] << 4) | len as u16;
                    for i in (prefix..short.len()).step_by(1 << len) {
                        short[i] = entry;
                    }
                    code += 1;
                    index += 1;
                }
            }
        }
        (
            Self {
                count,
                symbol,
                short,
            },
            left,
        )
    }

    #[inline]
    fn decode(&self, bits: &mut Bits) -> Result<u16> {
        // Peek one byte without advancing past a code that fits entirely
        // in the buffer. As in Bits::take, keep at most seven unused bits.
        if let Some(&byte) = bits.data.get(bits.position) {
            let peek = bits.buffer | (u32::from(byte) << bits.count);
            let entry = self.short[peek as usize & (self.short.len() - 1)];
            if entry != 0 {
                let len = u32::from(entry & 15);
                let advance = u32::from(len > bits.count);
                bits.position += advance as usize;
                bits.count = bits.count + 8 * advance - len;
                bits.buffer = (peek >> len) & ((1 << bits.count) - 1);
                return Ok(entry >> 4);
            }
        }
        self.decode_bitwise(bits)
    }

    // Longer codes, unused prefixes and the end of the input, where
    // Bits::byte supplies the omitted tail.
    fn decode_bitwise(&self, bits: &mut Bits) -> Result<u16> {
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

fn copy_match(out: &mut Vec<u8>, distance: usize, len: usize, limit: usize) -> Result<()> {
    let start = out
        .len()
        .checked_sub(distance)
        .ok_or(InflateError::Invalid)?;
    let end = out.len() + len;
    if end > limit {
        return Err(InflateError::TooLarge);
    }
    if len <= distance {
        out.extend_from_within(start..start + len);
    } else if distance == 1 {
        out.resize(end, out[start]);
    } else {
        // Each copy doubles the available run, up to the end of the match.
        out.reserve(len);
        while out.len() < end {
            let count = (out.len() - start).min(end - out.len());
            out.extend_from_within(start..start + count);
        }
    }
    Ok(())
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
                copy_match(out, distance, len, limit)?;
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
    // The fixed Huffman codes, built on the first fixed block rather than
    // for each one, which a peer could repeat to waste CPU.
    fixed: Option<Box<(Huffman, Huffman)>>,
}

impl Inflater {
    /// With `keep_window`, later messages may refer to earlier ones.
    pub(crate) fn new(keep_window: bool) -> Self {
        Self {
            window: Vec::new(),
            keep_window,
            fixed: None,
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
                    let (literals, distances) =
                        &**self.fixed.get_or_insert_with(|| Box::new(fixed()));
                    codes(&mut bits, &mut out, limit, literals, distances)?;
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

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    buffer: u64,
    count: u32,
}

impl BitWriter {
    // Write the low `n` bits of `value`, at most 32, flushing four bytes
    // at a time.
    fn put(&mut self, value: u32, n: u32) {
        self.buffer |= u64::from(value) << self.count;
        self.count += n;
        if self.count >= 32 {
            self.out
                .extend_from_slice(&(self.buffer as u32).to_le_bytes());
            self.buffer >>= 32;
            self.count -= 32;
        }
    }

    // Pad to a byte boundary and flush, so that bytes can follow directly.
    fn align(&mut self) {
        self.count = self.count.next_multiple_of(8);
        while self.count > 0 {
            self.out.push(self.buffer as u8);
            self.buffer >>= 8;
            self.count -= 8;
        }
    }

    fn bits(&self) -> u64 {
        self.out.len() as u64 * 8 + u64::from(self.count)
    }
}

// An LZ77 token: a literal byte when `distance` is zero, otherwise a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Token {
    length: u16,
    distance: u16,
}

fn length_code(length: usize) -> usize {
    match length - 3 {
        x @ 0..=7 => x,
        255 => 28,
        x => {
            let bits = (usize::BITS - 1 - x.leading_zeros()) as usize;
            4 * (bits - 1) + ((x >> (bits - 2)) & 3)
        }
    }
}

fn distance_code(distance: usize) -> usize {
    match distance - 1 {
        x @ 0..=3 => x,
        x => {
            let bits = (usize::BITS - 1 - x.leading_zeros()) as usize;
            2 * bits + ((x >> (bits - 1)) & 1)
        }
    }
}

// A position in no hash chain. Positions that do not fit below it are
// never matched.
const NONE: u32 = u32::MAX;

// The length of the common prefix of two slices of equal length, compared
// eight bytes at a time.
fn match_length(a: &[u8], b: &[u8]) -> usize {
    let (a_words, _) = a.as_chunks::<8>();
    let (b_words, _) = b.as_chunks::<8>();
    let mut len = 0;
    for (x, y) in a_words.iter().zip(b_words) {
        let diff = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
        if diff != 0 {
            return len + diff.trailing_zeros() as usize / 8;
        }
        len += 8;
    }
    len + a[len..]
        .iter()
        .zip(&b[len..])
        .take_while(|(x, y)| x == y)
        .count()
}

/// How hard [`Compression`](crate::websocket::Compression) searches each
/// message for repeats. The peer decompresses either the same way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Effort {
    /// Try one earlier position for each repeat, found by a hash of four
    /// bytes. It keeps only the latest position for each hash. With
    /// context takeover the hash table is a quarter the size from 10-bit
    /// windows up, a message takes 65 to 80% of the time, and frames grow
    /// by up to 5% of the text, most with small windows.
    Fast,
    /// Try up to 32 earlier positions for each repeat, for the smallest
    /// frames.
    #[default]
    Thorough,
}

/// How hard the encoder works on each message: one row for each `Effort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    // The most candidates tried at each position.
    pub(crate) max_chain: usize,
    // The bytes hashed at each position: 3, or 4 to find only matches of
    // at least 4 bytes in practice.
    pub(crate) hash_len: usize,
    // How many bits fewer than the window's the hash of a context has. A
    // smaller table finds fewer matches, but sooner.
    pub(crate) hash_shrink: u32,
}

impl Params {
    pub(crate) const THOROUGH: Self = Self {
        max_chain: 32,
        hash_len: 3,
        hash_shrink: 0,
    };
    pub(crate) const FAST: Self = Self {
        max_chain: 1,
        hash_len: 4,
        hash_shrink: 2,
    };

    pub(crate) const fn of(effort: Effort) -> Self {
        match effort {
            Effort::Fast => Self::FAST,
            Effort::Thorough => Self::THOROUGH,
        }
    }
}

/// Hash chains for finding LZ77 matches of 3 to 258 bytes at distances of
/// at most `window`. Positions are absolute: an index into the caller's
/// buffer plus the `base` it passes, so that the caller can drop bytes from
/// the front of its buffer without rewriting the tables.
#[derive(PartialEq, Eq)]
struct Matcher {
    hash_bits: u32,
    // The latest position with each hash.
    head: Vec<u32>,
    // The previous position with the same hash, indexed by position modulo
    // its length, a power of two of at least the window. A position's entry
    // is overwritten only once the position is out of the window. Empty
    // when the search uses only the latest position in `head`.
    previous: Vec<u32>,
    window: usize,
    params: Params,
}

impl Matcher {
    fn new(hash_bits: u32, chain_slots: usize, window: usize, params: Params) -> Self {
        Self {
            hash_bits,
            head: vec![NONE; 1 << hash_bits],
            previous: if params.max_chain == 1 {
                Vec::new()
            } else {
                vec![NONE; chain_slots.next_power_of_two()]
            },
            window,
            params,
        }
    }

    fn hash(&self, buf: &[u8], i: usize) -> usize {
        let v = if self.params.hash_len == 4 {
            u32::from_le_bytes(*buf[i..].first_chunk().unwrap())
        } else {
            u32::from(buf[i]) | u32::from(buf[i + 1]) << 8 | u32::from(buf[i + 2]) << 16
        };
        (v.wrapping_mul(0x9e37_79b1) >> (32 - self.hash_bits)) as usize
    }

    // The absolute position of `buf[i]`, if the bytes to hash start there
    // and it fits in a table entry.
    fn position(&self, buf: &[u8], base: usize, i: usize) -> Option<u32> {
        if i + self.params.hash_len > buf.len() {
            return None;
        }
        u32::try_from(base + i).ok().filter(|&p| p != NONE)
    }

    // Add `position`, the absolute position of `buf[i]`, to its chain and
    // return the latest position before it with the same hash.
    fn insert_at(&mut self, buf: &[u8], i: usize, position: u32) -> u32 {
        let h = self.hash(buf, i);
        let latest = self.head[h];
        if !self.previous.is_empty() {
            let mask = self.previous.len() - 1;
            self.previous[position as usize & mask] = latest;
        }
        self.head[h] = position;
        latest
    }

    fn insert(&mut self, buf: &[u8], base: usize, i: usize) {
        if let Some(position) = self.position(buf, base, i) {
            self.insert_at(buf, i, position);
        }
    }

    // The longest match of at least 3 bytes for `buf[i..]`, whose absolute
    // position is `position`, as (length, distance), or a length of 0.
    // `candidate` starts its hash chain.
    fn longest(&self, buf: &[u8], i: usize, position: u32, candidate: u32) -> (usize, usize) {
        let max_len = (buf.len() - i).min(258);
        let (mut best_len, mut best_distance) = (0, 0);
        let mut candidate = candidate;
        for _ in 0..self.params.max_chain {
            // NONE ends a chain, and so does a position at least as late as
            // the one before it: an entry overwritten since that position
            // fell out of the window.
            if candidate >= position {
                break;
            }
            let distance = (position - candidate) as usize;
            if distance > self.window {
                break;
            }
            let start = i - distance;
            // A longer match agrees with the best so far through best_len,
            // and every match agrees in its first three bytes, which hash
            // collisions often do not.
            let agrees = if best_len < 3 {
                buf[start..start + 3] == buf[i..i + 3]
            } else {
                let word = |at: usize| u32::from_le_bytes(*buf[at - 3..].first_chunk().unwrap());
                word(start + best_len) == word(i + best_len)
            };
            if agrees {
                let len = match_length(&buf[start..start + max_len], &buf[i..i + max_len]);
                if len > best_len {
                    (best_len, best_distance) = (len, distance);
                    if len == max_len {
                        break;
                    }
                }
            }
            if self.previous.is_empty() {
                break;
            }
            let mask = self.previous.len() - 1;
            let next = self.previous[candidate as usize & mask];
            if next >= candidate {
                break;
            }
            candidate = next;
        }
        (best_len, best_distance)
    }

    /// Greedy tokens for `buf[start..]`, which may refer back into
    /// `buf[..start]`. Positions before `hashed` must already be in the
    /// chains; the rest are added.
    fn tokens(&mut self, buf: &[u8], base: usize, hashed: usize, start: usize) -> Tokens {
        for i in hashed..start {
            self.insert(buf, base, i);
        }
        let mut tokens = Tokens {
            list: Vec::with_capacity(buf.len() - start),
            counts: Counts::default(),
        };
        let mut i = start;
        while i < buf.len() {
            let (len, distance) = match self.position(buf, base, i) {
                Some(position) => {
                    let candidate = self.insert_at(buf, i, position);
                    self.longest(buf, i, position, candidate)
                }
                None => (0, 0),
            };
            // Symbols are counted here, where the branch between literals
            // and matches is taken anyway.
            if len >= 3 {
                tokens.list.push(Token {
                    length: len as u16,
                    distance: distance as u16,
                });
                tokens.counts.literals[257 + length_code(len)] += 1;
                tokens.counts.distances[distance_code(distance)] += 1;
                for j in i + 1..i + len {
                    self.insert(buf, base, j);
                }
                i += len;
            } else {
                tokens.list.push(Token {
                    length: u16::from(buf[i]),
                    distance: 0,
                });
                tokens.counts.literals[usize::from(buf[i])] += 1;
                i += 1;
            }
        }
        tokens
    }
}

/// The tokens of a message and the counts of their symbols.
struct Tokens {
    list: Vec<Token>,
    counts: Counts,
}

/// Find LZ77 matches of 3 to 258 bytes at distances of at most `window`.
fn tokens(data: &[u8], window: usize, params: Params) -> Tokens {
    let hash_bits = usize::BITS - data.len().max(256).leading_zeros();
    let mut matcher = Matcher::new(hash_bits.min(15), data.len().min(window), window, params);
    matcher.tokens(data, 0, 0, 0)
}

/// Lengths of a prefix code for `freqs` with no code longer than `limit`
/// bits, and its bit-reversed canonical codes: the Huffman code when it
/// fits, otherwise a near-optimal code made by cutting the longer codes and
/// restoring the Kraft equality. At least two symbols get a code, so that
/// every code is complete, as the code-length code must be.
fn code_lengths(freqs: &[u32], limit: usize, lengths: &mut [u8], codes: &mut [u16]) {
    const MAX_SYMBOLS: usize = 286;
    lengths.fill(0);
    // Each leaf is its frequency above its symbol, so leaves sort by
    // frequency. The used symbols are gathered without a branch, because
    // which are used is unpredictable.
    let mut leaves = [0u64; MAX_SYMBOLS];
    let mut n = 0;
    for (symbol, &freq) in freqs.iter().enumerate() {
        leaves[n] = u64::from(freq) << 9 | symbol as u64;
        n += usize::from(freq > 0);
    }
    let mut symbol = 0;
    while n < 2 {
        if freqs[symbol] == 0 {
            leaves[n] = symbol as u64;
            n += 1;
        }
        symbol += 1;
    }
    let mut in_order = [0u16; MAX_SYMBOLS];
    for (symbol, &leaf) in in_order.iter_mut().zip(&leaves[..n]) {
        *symbol = (leaf & 0x1ff) as u16;
    }
    let in_order = &mut in_order[..n];
    in_order.sort_unstable();
    let leaves = &mut leaves[..n];
    leaves.sort_unstable();
    let mut symbols = [0u16; MAX_SYMBOLS];
    for (symbol, leaf) in symbols.iter_mut().zip(leaves.iter_mut()) {
        *symbol = (*leaf & 0x1ff) as u16;
        *leaf >>= 9;
    }
    let depth = leaves;

    // Huffman's algorithm in place on the sorted weights (Moffat and
    // Katajainen, 1995), which turns each weight into the depth of its leaf.
    // Internal nodes are made in order of weight in the front of the array,
    // where each then refers to its parent.
    depth[0] += depth[1];
    let (mut root, mut leaf) = (0, 2);
    for next in 1..n - 1 {
        for first in [true, false] {
            let weight = if leaf >= n || (root < next && depth[root] < depth[leaf]) {
                let weight = depth[root];
                depth[root] = next as u64;
                root += 1;
                weight
            } else {
                leaf += 1;
                depth[leaf - 1]
            };
            depth[next] = if first { weight } else { depth[next] + weight };
        }
    }
    // Depths of the internal nodes from their parents, then of the leaves
    // from the number of internal nodes at each depth.
    depth[n - 2] = 0;
    for next in (0..n - 2).rev() {
        depth[next] = depth[depth[next] as usize] + 1;
    }
    let (mut available, mut current) = (1usize, 0);
    let mut root = n as isize - 2;
    let mut next = n as isize - 1;
    while available > 0 {
        let mut used = 0;
        while root >= 0 && depth[root as usize] == current {
            used += 1;
            root -= 1;
        }
        while available > used {
            depth[next as usize] = current;
            next -= 1;
            available -= 1;
        }
        available = 2 * used;
        current += 1;
    }

    // Count the codes of each length, cutting longer codes to `limit` bits,
    // then lengthen codes until the lengths satisfy the Kraft equality again.
    let mut count = [0u32; 16];
    for &depth in depth.iter() {
        count[(depth as usize).min(limit)] += 1;
    }
    let mut total: u32 = (1..=limit).map(|len| count[len] << (limit - len)).sum();
    while total > 1 << limit {
        // Drop one code of the longest length and split a shorter code into
        // two, which removes one unit.
        count[limit] -= 1;
        if let Some(len) = (1..limit).rev().find(|&len| count[len] > 0) {
            count[len] -= 1;
            count[len + 1] += 2;
        }
        total -= 1;
    }
    // The rarest symbols get the longest codes.
    let mut rarest = symbols.iter();
    for len in (1..=limit).rev() {
        for _ in 0..count[len] {
            lengths[usize::from(*rarest.next().unwrap())] = len as u8;
        }
    }
    // Canonical codes go to the symbols of each length in symbol order.
    let mut next = [0u16; 16];
    let mut code = 0;
    for len in 1..=limit {
        code = (code + count[len - 1] as u16) << 1;
        next[len] = code;
    }
    for &symbol in in_order.iter() {
        let len = usize::from(lengths[usize::from(symbol)]);
        codes[usize::from(symbol)] = next[len].reverse_bits() >> (16 - len);
        next[len] += 1;
    }
}

/// Bit-reversed canonical codes for `lengths`, ready to write least
/// significant bit first.
const fn canonical<const N: usize>(lengths: &[u8; N]) -> [u16; N] {
    let mut count = [0u16; 16];
    let mut i = 0;
    while i < N {
        if lengths[i] > 0 {
            count[lengths[i] as usize] += 1;
        }
        i += 1;
    }
    let mut next = [0u16; 16];
    let mut code = 0;
    let mut len = 1;
    while len < 16 {
        code = (code + count[len - 1]) << 1;
        next[len] = code;
        len += 1;
    }
    let mut codes = [0u16; N];
    let mut symbol = 0;
    while symbol < N {
        let len = lengths[symbol] as usize;
        if len > 0 {
            codes[symbol] = next[len].reverse_bits() >> (16 - len);
            next[len] += 1;
        }
        symbol += 1;
    }
    codes
}

const FIXED_LITERAL_LENGTHS: [u8; 288] = {
    let mut lengths = [8; 288];
    let mut i = 144;
    while i < 280 {
        lengths[i] = if i < 256 { 9 } else { 7 };
        i += 1;
    }
    lengths
};
const FIXED_LITERAL_CODES: [u16; 288] = canonical(&FIXED_LITERAL_LENGTHS);
const FIXED_DISTANCE_LENGTHS: [u8; 30] = [5; 30];
const FIXED_DISTANCE_CODES: [u16; 30] = canonical(&FIXED_DISTANCE_LENGTHS);

// The order in which a dynamic block header lists the code-length code.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Symbol counts of one block.
struct Counts {
    literals: [u32; 286],
    distances: [u32; 30],
}

impl Default for Counts {
    // The counts of no tokens: the end-of-block symbol alone.
    fn default() -> Self {
        let mut literals = [0; 286];
        literals[256] = 1;
        Self {
            literals,
            distances: [0; 30],
        }
    }
}

impl Counts {
    fn new(tokens: &[Token]) -> Self {
        let mut counts = Self::default();
        for token in tokens {
            if token.distance == 0 {
                counts.literals[usize::from(token.length)] += 1;
            } else {
                counts.literals[257 + length_code(usize::from(token.length))] += 1;
                counts.distances[distance_code(usize::from(token.distance))] += 1;
            }
        }
        counts
    }

    // Bits of the symbols and extra bits of a block coded with these lengths.
    fn bits(&self, literals: &[u8], distances: &[u8]) -> u64 {
        let mut bits = 0;
        for (&count, &len) in self.literals[..257].iter().zip(literals) {
            bits += u64::from(count) * u64::from(len);
        }
        for ((&count, &len), &extra) in self.literals[257..]
            .iter()
            .zip(&literals[257..])
            .zip(&LENGTH_EXTRA)
        {
            bits += u64::from(count) * u64::from(len + extra);
        }
        for (symbol, &count) in self.distances.iter().enumerate() {
            bits += u64::from(count) * u64::from(distances[symbol] + DISTANCE_EXTRA[symbol]);
        }
        bits
    }
}

/// The codes of a dynamic Huffman block and its run-length encoded header.
struct Dynamic {
    literal_lengths: [u8; 286],
    literal_codes: [u16; 286],
    distance_lengths: [u8; 30],
    distance_codes: [u16; 30],
    literals: usize,
    distances: usize,
    // Code-length symbols with their extra bits.
    header: Vec<(u8, u8)>,
    code_length_lengths: [u8; 19],
    code_length_codes: [u16; 19],
    code_lengths: usize,
}

impl Dynamic {
    fn new(counts: &Counts) -> Self {
        let mut literal_lengths = [0; 286];
        let mut literal_codes = [0; 286];
        let mut distance_lengths = [0; 30];
        let mut distance_codes = [0; 30];
        code_lengths(
            &counts.literals,
            15,
            &mut literal_lengths,
            &mut literal_codes,
        );
        code_lengths(
            &counts.distances,
            15,
            &mut distance_lengths,
            &mut distance_codes,
        );
        let used = |lengths: &[u8]| {
            lengths
                .iter()
                .rposition(|&len| len > 0)
                .map_or(0, |i| i + 1)
        };
        let literals = used(&literal_lengths).max(257);
        let distances = used(&distance_lengths).max(1);
        let mut all = [0; 286 + 30];
        all[..literals].copy_from_slice(&literal_lengths[..literals]);
        all[literals..literals + distances].copy_from_slice(&distance_lengths[..distances]);
        let header = run_lengths(&all[..literals + distances]);
        let mut freqs = [0u32; 19];
        for &(symbol, _) in &header {
            freqs[usize::from(symbol)] += 1;
        }
        let mut code_length_lengths = [0; 19];
        let mut code_length_codes = [0; 19];
        code_lengths(&freqs, 7, &mut code_length_lengths, &mut code_length_codes);
        let code_lengths = CODE_LENGTH_ORDER
            .iter()
            .rposition(|&i| code_length_lengths[i] > 0)
            .map_or(0, |i| i + 1)
            .max(4);
        Self {
            literal_lengths,
            literal_codes,
            distance_lengths,
            distance_codes,
            literals,
            distances,
            header,
            code_length_lengths,
            code_length_codes,
            code_lengths,
        }
    }

    fn header_bits(&self) -> u64 {
        let mut bits = 5 + 5 + 4 + 3 * self.code_lengths as u64;
        for &(symbol, _) in &self.header {
            bits += u64::from(self.code_length_lengths[usize::from(symbol)]);
            bits += match symbol {
                16 => 2,
                17 => 3,
                18 => 7,
                _ => 0,
            };
        }
        bits
    }

    fn write_header(&self, writer: &mut BitWriter) {
        writer.put(self.literals as u32 - 257, 5);
        writer.put(self.distances as u32 - 1, 5);
        writer.put(self.code_lengths as u32 - 4, 4);
        for &i in &CODE_LENGTH_ORDER[..self.code_lengths] {
            writer.put(u32::from(self.code_length_lengths[i]), 3);
        }
        for &(symbol, extra) in &self.header {
            let symbol = usize::from(symbol);
            writer.put(
                u32::from(self.code_length_codes[symbol]),
                u32::from(self.code_length_lengths[symbol]),
            );
            match symbol {
                16 => writer.put(u32::from(extra), 2),
                17 => writer.put(u32::from(extra), 3),
                18 => writer.put(u32::from(extra), 7),
                _ => {}
            }
        }
    }
}

/// Run-length encode code lengths with symbols 16 (repeat the previous
/// length 3 to 6 times), 17 (3 to 10 zeros) and 18 (11 to 138 zeros).
fn run_lengths(lengths: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::with_capacity(lengths.len());
    let mut i = 0;
    while i < lengths.len() {
        let value = lengths[i];
        let mut run = lengths[i..].iter().take_while(|&&len| len == value).count();
        i += run;
        if value == 0 {
            while run >= 11 {
                let n = run.min(138);
                out.push((18, (n - 11) as u8));
                run -= n;
            }
            if run >= 3 {
                out.push((17, (run - 3) as u8));
                run = 0;
            }
        } else {
            out.push((value, 0));
            run -= 1;
            while run >= 3 {
                let n = run.min(6);
                out.push((16, (n - 3) as u8));
                run -= n;
            }
        }
        out.extend(core::iter::repeat_n((value, 0), run));
    }
    out
}

fn write_tokens(
    writer: &mut BitWriter,
    tokens: &[Token],
    literals: (&[u8], &[u16]),
    distances: (&[u8], &[u16]),
) {
    let (literal_lengths, literal_codes) = literals;
    let (distance_lengths, distance_codes) = distances;
    let symbol = |writer: &mut BitWriter, symbol: usize| {
        writer.put(
            u32::from(literal_codes[symbol]),
            u32::from(literal_lengths[symbol]),
        );
    };
    for token in tokens {
        let length = usize::from(token.length);
        if token.distance == 0 {
            symbol(writer, length);
            continue;
        }
        // Each code goes out with its extra bits in one write.
        let index = length_code(length);
        let code_len = u32::from(literal_lengths[257 + index]);
        writer.put(
            u32::from(literal_codes[257 + index])
                | ((length - usize::from(LENGTH_BASE[index])) as u32) << code_len,
            code_len + u32::from(LENGTH_EXTRA[index]),
        );
        let distance = usize::from(token.distance);
        let index = distance_code(distance);
        let code_len = u32::from(distance_lengths[index]);
        writer.put(
            u32::from(distance_codes[index])
                | ((distance - usize::from(DISTANCE_BASE[index])) as u32) << code_len,
            code_len + u32::from(DISTANCE_EXTRA[index]),
        );
    }
    symbol(writer, 256);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockType {
    Stored,
    Fixed,
    Dynamic,
}

// Bits of `len` bytes as stored blocks of at most 65535 bytes, starting
// `offset` bits past a byte boundary.
fn stored_bits(len: usize, offset: u32) -> u64 {
    let blocks = len.div_ceil(0xffff).max(1) as u64;
    let first_padding = u64::from((8 - (offset + 3) % 8) % 8);
    blocks * (3 + 32) + first_padding + (blocks - 1) * 5 + 8 * len as u64
}

fn write_fixed(writer: &mut BitWriter, tokens: &[Token]) {
    writer.put(0b010, 3);
    write_tokens(
        writer,
        tokens,
        (&FIXED_LITERAL_LENGTHS, &FIXED_LITERAL_CODES),
        (&FIXED_DISTANCE_LENGTHS, &FIXED_DISTANCE_CODES),
    );
}

/// Write one non-final block of `tokens`, which encode `bytes` and whose
/// symbols `counts` counts, choosing the smallest block type unless `force`
/// names one. Return its size in bits.
fn write_block(
    writer: &mut BitWriter,
    tokens: &[Token],
    counts: &Counts,
    bytes: &[u8],
    force: Option<BlockType>,
) -> u64 {
    // A dynamic code saves at most 11 bits per match (8 + 5 down to
    // 1 + 1), 8 per literal and 6 for the end, at most 61 for five tokens.
    // With at most six literal/length symbols, a complete tree has a code
    // of length 1 or 2. That requires at least 16 entries in CODE_LENGTH_ORDER,
    // so the dynamic header alone costs at least 14 + 16 * 3 = 62 bits.
    // A fixed literal or three-byte match costs at most one bit over
    // the raw bytes (9 or 7 + 5 + 13 bits). Longer matches fit in 31 bits.
    // Even with the 7-bit end this is less than the 32 stored length bits.
    if tokens.len() <= 5 && force.is_none() {
        let before = writer.bits();
        write_fixed(writer, tokens);
        return writer.bits() - before;
    }
    let dynamic = Dynamic::new(counts);
    let stored_bits = stored_bits(bytes.len(), writer.count);
    let fixed_bits = 3 + counts.bits(&FIXED_LITERAL_LENGTHS, &FIXED_DISTANCE_LENGTHS);
    let dynamic_bits = 3
        + dynamic.header_bits()
        + counts.bits(&dynamic.literal_lengths, &dynamic.distance_lengths);
    let choice = force.unwrap_or(if stored_bits < fixed_bits.min(dynamic_bits) {
        BlockType::Stored
    } else if dynamic_bits < fixed_bits {
        BlockType::Dynamic
    } else {
        BlockType::Fixed
    });
    let bits = match choice {
        BlockType::Stored => stored_bits,
        BlockType::Fixed => fixed_bits,
        BlockType::Dynamic => dynamic_bits,
    };
    match choice {
        BlockType::Stored => {
            let mut chunks = bytes.chunks(0xffff);
            let first = chunks.next().unwrap_or_default();
            for chunk in core::iter::once(first).chain(chunks) {
                writer.put(0b000, 3);
                writer.align();
                let len = chunk.len() as u16;
                writer.out.extend_from_slice(&len.to_le_bytes());
                writer.out.extend_from_slice(&(!len).to_le_bytes());
                writer.out.extend_from_slice(chunk);
            }
        }
        BlockType::Fixed => write_fixed(writer, tokens),
        BlockType::Dynamic => {
            writer.put(0b100, 3);
            dynamic.write_header(writer);
            write_tokens(
                writer,
                tokens,
                (&dynamic.literal_lengths, &dynamic.literal_codes),
                (&dynamic.distance_lengths, &dynamic.distance_codes),
            );
        }
    }
    bits
}

/// Compress one message with LZ77 distances of at most `2^window_bits`,
/// omitting the trailing empty stored block.
pub(crate) fn compress(data: &[u8], window_bits: u8, effort: Effort) -> Vec<u8> {
    let params = Params::of(effort);
    encode(&tokens(data, 1 << window_bits, params), data, None)
}

/// Code `tokens`, which encode `data`, as non-final blocks followed by the
/// start of the empty stored block that RFC 7692 removes.
fn encode(tokens: &Tokens, data: &[u8], force: Option<BlockType>) -> Vec<u8> {
    // Longer messages are split so that each block's codes fit its part.
    const BLOCK_TOKENS: usize = 1 << 14;
    let mut writer = BitWriter {
        out: Vec::with_capacity(data.len() + 8),
        ..BitWriter::default()
    };
    if tokens.list.len() <= BLOCK_TOKENS {
        let bits = write_block(&mut writer, &tokens.list, &tokens.counts, data, force);
        debug_assert_eq!(writer.bits(), bits, "the predicted block size");
    } else {
        let mut start = 0;
        for block in tokens.list.chunks(BLOCK_TOKENS) {
            let len: usize = block
                .iter()
                .map(|t| match t.distance {
                    0 => 1,
                    _ => usize::from(t.length),
                })
                .sum();
            let before = writer.bits();
            let counts = Counts::new(block);
            let bytes = &data[start..start + len];
            let bits = write_block(&mut writer, block, &counts, bytes, force);
            debug_assert_eq!(writer.bits() - before, bits, "the predicted block size");
            start += len;
        }
    }
    // The header of the empty stored block, then padding to a byte boundary.
    // Its length fields are the four bytes that RFC 7692 removes.
    writer.put(0, 3);
    writer.align();
    writer.out
}

/// Compresses the messages of one connection in order, referring to earlier
/// messages through a window of 2^window_bits bytes (RFC 7692 context takeover).
#[derive(PartialEq, Eq)]
pub(crate) struct Context {
    matcher: Matcher,
    // The last bytes of earlier messages, at most a window of them.
    history: Vec<u8>,
    // The absolute position of `history[0]`.
    base: usize,
    // The first absolute position not yet in the hash chains. The last
    // bytes of a message, too few to hash, are added once the next message
    // follows them.
    hashed: usize,
}

impl Context {
    /// window_bits is 8..=15.
    pub(crate) fn new(window_bits: u8, effort: Effort) -> Self {
        Self::with_params(window_bits, Params::of(effort))
    }

    fn with_params(window_bits: u8, params: Params) -> Self {
        debug_assert!((8..=15).contains(&window_bits));
        let window = 1 << window_bits;
        // Fewer than 256 entries miss most repeats even within a short
        // message.
        let hash_bits = (u32::from(window_bits) - params.hash_shrink).max(8);
        Self {
            matcher: Matcher::new(hash_bits, window, window, params),
            history: Vec::new(),
            base: 0,
            hashed: 0,
        }
    }

    /// Compress one message with the same output contract as `compress`. Every
    /// call's input becomes history for later calls, so the caller must send
    /// every result, in order, as a compressed message.
    pub(crate) fn compress(&mut self, data: &[u8]) -> Vec<u8> {
        let tokens = self.tokens(data);
        encode(&tokens, data, None)
    }

    // Tokens for `data`, which then becomes history.
    fn tokens(&mut self, data: &[u8]) -> Tokens {
        let window = self.matcher.window;
        // Before positions outgrow the table entries, which happens after
        // 4 GiB, start them again from zero and hash the history anew.
        let end = self.base.checked_add(self.history.len() + data.len());
        if end.is_none_or(|end| end > NONE as usize) {
            self.matcher.head.fill(NONE);
            self.base = 0;
            self.hashed = 0;
        }
        let start = self.history.len();
        self.history.reserve_exact(data.len());
        self.history.extend_from_slice(data);
        let tokens = self
            .matcher
            .tokens(&self.history, self.base, self.hashed - self.base, start);
        let len = self.history.len();
        self.hashed = self.base + len.saturating_sub(self.matcher.params.hash_len - 1);
        let excess = len.saturating_sub(window);
        self.history.drain(..excess);
        self.history.shrink_to(window);
        self.base += excess;
        tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compress_with(data: &[u8], window_bits: u8, force: Option<BlockType>) -> Vec<u8> {
        let tokens = tokens(data, 1 << window_bits, Params::THOROUGH);
        encode(&tokens, data, force)
    }

    #[test]
    fn huffman_lookup_matches_bitwise_decoding() {
        // A complete code with all lengths from 1 to 15 and symbols above
        // 255, and an incomplete code with an unused one-bit prefix.
        let mut lengths = [0; 272];
        lengths[256..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 15]);
        let (mixed, left) = Huffman::new(&lengths);
        assert_eq!(left, 0);
        let (single, _) = Huffman::new(&[1]);
        let (literals, distances) = fixed();
        for tree in [mixed, single, literals, distances] {
            // Repeating the byte gives every prefix at every bit offset.
            // With just one byte, decoding can continue into the omitted tail.
            for byte in 0..=255 {
                let data = [byte, byte, 0xa5];
                for data in [&data[..], &data[..1]] {
                    for offset in 0..8 {
                        let mut fast = Bits {
                            data,
                            position: 0,
                            buffer: 0,
                            count: 0,
                        };
                        fast.take(offset).unwrap();
                        let mut slow = Bits { ..fast };
                        assert_eq!(tree.decode(&mut fast), tree.decode_bitwise(&mut slow));
                        assert_eq!(
                            (fast.position, fast.buffer, fast.count),
                            (slow.position, slow.buffer, slow.count)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn rfc_7692_examples() {
        let hello = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        assert_eq!(compress(b"Hello", 15, Effort::Thorough), hello);
        assert_eq!(compress(b"", 15, Effort::Thorough), [0x02, 0x00]);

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
    fn overlapping_matches_repeat_the_last_distance_bytes() {
        let history = noise(260);
        let mut out = history.clone();
        for len in 3..=258 {
            for distance in 1..=len + 1 {
                out.truncate(history.len());
                copy_match(&mut out, distance, len, history.len() + len).unwrap();
                let pattern = &history[history.len() - distance..];
                let expected = pattern.iter().cycle().take(len);
                assert!(out[history.len()..].iter().eq(expected), "{len} {distance}");
            }
        }
    }

    #[test]
    fn limits_and_corruption() {
        let data = "nostr ".repeat(1000);
        let compressed = compress(data.as_bytes(), 15, Effort::Thorough);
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
            let compressed = compress(&text, bits, Effort::Thorough);
            assert!(compressed.len() < text.len() / 4);
            assert_eq!(
                Inflater::new(false)
                    .inflate(&compressed, usize::MAX)
                    .unwrap(),
                text
            );
        }
        for bits in 8..=15 {
            for data in samples().iter().chain([&text]) {
                let compressed = compress(data, bits, Effort::Fast);
                assert_eq!(inflate(&compressed), *data, "{bits}");
            }
        }
        let all: Vec<u8> = (0..=255).cycle().take(70000).collect();
        assert_eq!(
            Inflater::new(false)
                .inflate(&compress(&all, 15, Effort::Thorough), usize::MAX)
                .unwrap(),
            all
        );
    }

    fn inflate(compressed: &[u8]) -> Vec<u8> {
        Inflater::new(false)
            .inflate(compressed, usize::MAX)
            .unwrap()
    }

    // The type of the first block.
    fn first_block_type(compressed: &[u8]) -> u8 {
        (compressed[0] >> 1) & 3
    }

    // Deterministic bytes without repetition.
    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    fn events() -> impl Iterator<Item = &'static str> {
        include_str!("../tests/data/events.jsonl").lines()
    }

    fn hex(data: &[u8]) -> Vec<u8> {
        data.iter()
            .flat_map(|b| format!("{b:02x}").into_bytes())
            .collect()
    }

    // Hex digits, then bytes that do not compress: dynamic blocks followed
    // by stored blocks, which start in the middle of a byte.
    fn mixed() -> Vec<u8> {
        let mut data = hex(&noise(20_000));
        data.extend(noise(40_000));
        data
    }

    fn samples() -> Vec<Vec<u8>> {
        vec![
            Vec::new(),
            b"a".to_vec(),
            (0..=255).collect(),
            b"a".repeat(1000),
            noise(4096),
            noise(70_000),
            "nostr ".repeat(20_000).into_bytes(),
            events().collect::<String>().into_bytes(),
            // Many blocks of hex digits.
            hex(&noise(100_000)),
            mixed(),
        ]
    }

    const FORCED: [Option<BlockType>; 4] = [
        None,
        Some(BlockType::Stored),
        Some(BlockType::Fixed),
        Some(BlockType::Dynamic),
    ];

    // `compress_with` also checks in debug builds that each block has the
    // predicted size.
    #[test]
    fn every_block_type_round_trips() {
        for data in samples() {
            for force in FORCED {
                for bits in [9, 15] {
                    let compressed = compress_with(&data, bits, force);
                    assert_eq!(inflate(&compressed), data, "{force:?}, {}", data.len());
                }
            }
        }
    }

    #[test]
    fn chooses_the_smallest_block_type() {
        for data in samples() {
            let best = compress(&data, 15, Effort::Thorough).len();
            for force in &FORCED[1..] {
                assert!(best <= compress_with(&data, 15, *force).len());
            }
        }
        assert_eq!(first_block_type(&compress(b"a", 15, Effort::Thorough)), 1);
        assert_eq!(
            first_block_type(&compress(&noise(1000), 15, Effort::Thorough)),
            0
        );
        assert_eq!(
            first_block_type(&compress(&noise(70_000), 15, Effort::Thorough)),
            0
        );
        assert_eq!(
            first_block_type(&compress(&hex(&noise(1000)), 15, Effort::Thorough)),
            2
        );
        // Only a mix of block types beats every single type.
        let mixed = mixed();
        let best = compress(&mixed, 15, Effort::Thorough).len();
        for force in &FORCED[1..] {
            assert!(best < compress_with(&mixed, 15, *force).len());
        }
    }

    #[test]
    fn small_blocks_are_shortest_with_fixed_codes() {
        // Nine-bit literals and full-length matches into previous messages.
        let mut context = Context::new(15, Effort::Thorough);
        context.tokens(&[b'x'; 3]);
        for n in 0..=5 {
            let literals = &b"\xf0\xf1\xf2\xf3\xf4"[..n];
            let repeated = vec![b'x'; 258 * n];
            for (data, block) in [
                (literals, tokens(literals, WINDOW, Params::THOROUGH)),
                (repeated.as_slice(), context.tokens(&repeated)),
            ] {
                assert_eq!(block.list.len(), n);
                let bits = |force| {
                    let mut writer = BitWriter::default();
                    write_block(&mut writer, &block.list, &block.counts, data, force);
                    writer.bits()
                };
                let fixed = bits(Some(BlockType::Fixed));
                assert_eq!(bits(None), fixed);
                assert!(fixed < bits(Some(BlockType::Stored)));
                assert!(fixed < bits(Some(BlockType::Dynamic)));
            }
        }
    }

    #[test]
    fn dynamic_codes_shrink_hex_heavy_events() {
        for event in events() {
            let best = compress(event.as_bytes(), 15, Effort::Thorough);
            let fixed = compress_with(event.as_bytes(), 15, Some(BlockType::Fixed));
            assert_eq!(first_block_type(&best), 2, "{event}");
            // Fixed codes leave hex digits at 8 bits each.
            assert!(fixed.len() * 100 > event.len() * 90, "{event}");
            assert!(best.len() * 100 < event.len() * 85, "{event}");
            assert!(best.len() * 100 < fixed.len() * 90, "{event}");
        }
    }

    fn fibonacci(n: usize) -> Vec<u32> {
        let mut out = vec![1, 1];
        while out.len() < n {
            out.push(out[out.len() - 1] + out[out.len() - 2]);
        }
        out.truncate(n);
        out
    }

    // The cost and the longest code of an optimal code without a length
    // limit, by Huffman's algorithm with a heap.
    fn huffman(freqs: &[u32]) -> (u64, u32) {
        use alloc::collections::BinaryHeap;
        use core::cmp::Reverse;
        let mut heap: BinaryHeap<_> = freqs
            .iter()
            .filter(|&&f| f > 0)
            .map(|&f| Reverse((u64::from(f), 0u32)))
            .collect();
        let mut cost = 0;
        while heap.len() > 1 {
            let Reverse((a, da)) = heap.pop().unwrap();
            let Reverse((b, db)) = heap.pop().unwrap();
            cost += a + b;
            heap.push(Reverse((a + b, da.max(db) + 1)));
        }
        (cost, heap.pop().map_or(0, |Reverse((_, depth))| depth))
    }

    // The cost of an optimal code with at most `limit` bits, by the
    // package-merge algorithm.
    fn package_merge(freqs: &[u32], limit: usize) -> u64 {
        let mut weights: Vec<u64> = freqs
            .iter()
            .filter(|&&f| f > 0)
            .map(|&f| u64::from(f))
            .collect();
        weights.sort_unstable();
        let n = weights.len();
        // Each item has a weight and the number of times each symbol is in it.
        let leaves: Vec<(u64, Vec<u64>)> = (0..n)
            .map(|i| {
                let mut symbols = vec![0; n];
                symbols[i] = 1;
                (weights[i], symbols)
            })
            .collect();
        let mut items = leaves.clone();
        for _ in 1..limit {
            let packages = items.as_chunks::<2>().0.iter().map(|[a, b]| {
                let symbols = a.1.iter().zip(&b.1).map(|(x, y)| x + y);
                (a.0 + b.0, symbols.collect())
            });
            items = leaves.iter().cloned().chain(packages).collect();
            items.sort_by_key(|item| item.0);
        }
        let mut lengths = vec![0; n];
        for (_, symbols) in &items[..2 * n - 2] {
            for (len, count) in lengths.iter_mut().zip(symbols) {
                *len += count;
            }
        }
        weights.iter().zip(&lengths).map(|(w, len)| w * len).sum()
    }

    fn check_code(freqs: &[u32], limit: usize) -> Vec<u8> {
        let mut lengths = vec![0; freqs.len()];
        let mut codes = vec![0; freqs.len()];
        code_lengths(freqs, limit, &mut lengths, &mut codes);
        let kraft: u32 = lengths
            .iter()
            .filter(|&&len| len > 0)
            .map(|&len| 1 << (limit - usize::from(len)))
            .sum();
        assert_eq!(kraft, 1 << limit, "{freqs:?}: {lengths:?}");
        assert!(lengths.iter().all(|&len| usize::from(len) <= limit));
        for (symbol, &freq) in freqs.iter().enumerate() {
            assert!(freq == 0 || lengths[symbol] > 0, "{freqs:?}: {lengths:?}");
            for (other, &f) in freqs.iter().enumerate() {
                if f > freq && freq > 0 {
                    assert!(lengths[other] <= lengths[symbol], "{freqs:?}: {lengths:?}");
                }
            }
        }
        lengths
    }

    #[test]
    fn code_lengths_respect_the_limit() {
        for (n, limit) in [(12, 7), (19, 7), (30, 15), (40, 15), (286, 15)] {
            let mut freqs = fibonacci(n.min(40));
            freqs.resize(n, 1);
            assert!(huffman(&freqs).1 as usize > limit);
            let lengths = check_code(&freqs, limit);
            // Close to the optimal code with this limit.
            let cost: u64 = freqs
                .iter()
                .zip(&lengths)
                .map(|(&f, &len)| u64::from(f) * u64::from(len))
                .sum();
            let optimal = package_merge(&freqs, limit);
            assert!(cost >= optimal && cost * 8 <= optimal * 9, "{n}, {limit}");
        }
        // Eight symbols fit in seven bits unlimited, nine do not.
        assert_eq!(huffman(&fibonacci(8)).1, 7);
        assert_eq!(check_code(&fibonacci(8), 7), check_code(&fibonacci(8), 15));
        assert_eq!(huffman(&fibonacci(9)).1, 8);
        assert_eq!(*check_code(&fibonacci(9), 7).iter().max().unwrap(), 7);
    }

    #[test]
    fn code_lengths_are_optimal_without_a_binding_limit() {
        let bytes = noise(4000);
        for chunk in bytes.chunks(200) {
            let mut freqs = [0u32; 286];
            for (i, &b) in chunk.iter().enumerate() {
                freqs[(usize::from(b) * 7 + i) % 286] += u32::from(b % 9);
            }
            let lengths = check_code(&freqs, 15);
            let cost: u64 = freqs
                .iter()
                .zip(&lengths)
                .map(|(&f, &len)| u64::from(f) * u64::from(len))
                .sum();
            assert_eq!(cost, huffman(&freqs).0);
        }
    }

    #[test]
    fn code_lengths_give_at_least_two_codes() {
        assert_eq!(check_code(&[0; 30], 15)[..3], [1, 1, 0]);
        assert_eq!(check_code(&[0, 0, 9, 0], 15), [1, 0, 1, 0]);
        assert_eq!(check_code(&[9, 0, 0, 0], 7), [1, 1, 0, 0]);
    }

    fn literal_tokens(data: &[u8]) -> Vec<Token> {
        data.iter()
            .map(|&b| Token {
                length: u16::from(b),
                distance: 0,
            })
            .collect()
    }

    // Round-trip `data` as literals in one dynamic block.
    fn check_literal_block(data: &[u8]) {
        let mut writer = BitWriter::default();
        let tokens = literal_tokens(data);
        let counts = Counts::new(&tokens);
        let force = Some(BlockType::Dynamic);
        let bits = write_block(&mut writer, &tokens, &counts, data, force);
        assert_eq!(writer.bits(), bits);
        writer.put(0, 3);
        writer.align();
        assert_eq!(inflate(&writer.out), data);
    }

    #[test]
    fn fibonacci_literals_round_trip_through_a_dynamic_block() {
        // With the end-of-block symbol, the counts are the first 23 Fibonacci\n        // numbers, so an unlimited code would need 22 bits.
        let mut data = Vec::new();
        for (byte, &count) in fibonacci(23)[1..].iter().enumerate() {
            data.extend(core::iter::repeat_n(b'a' + byte as u8, count as usize));
        }
        let counts = Counts::new(&literal_tokens(&data));
        assert_eq!(huffman(&counts.literals).1, 22);
        check_literal_block(&data);
    }

    #[test]
    fn a_deep_code_length_code_is_limited_to_seven_bits() {
        // How many literals get each code length, with the end-of-block
        // symbol as one of the 15-bit codes. The code lengths are so unevenly
        // used that the code-length code would need 9 bits without the limit.
        let histogram = [
            (1, 1),
            (2, 1),
            (5, 4),
            (6, 3),
            (7, 2),
            (8, 5),
            (9, 9),
            (10, 8),
            (11, 4),
            (12, 15),
            (13, 44),
            (14, 56),
            (15, 103),
        ];
        // A literal with a code length of n occurs 2^(15 - n) times. No two
        // neighbors share a length, which would let symbol 16 shorten the
        // header.
        let mut left = histogram;
        let mut previous = 0;
        let mut data = Vec::new();
        for byte in 0..255 {
            let (len, n) = left
                .iter_mut()
                .filter(|(len, n)| *n > 0 && *len != previous)
                .max_by_key(|(_, n)| *n)
                .unwrap();
            *n -= 1;
            previous = *len;
            data.extend(core::iter::repeat_n(byte, 1 << (15 - *len)));
        }
        let dynamic = Dynamic::new(&Counts::new(&literal_tokens(&data)));
        let mut freqs = [0u32; 19];
        for &(symbol, _) in &dynamic.header {
            freqs[usize::from(symbol)] += 1;
        }
        assert!(huffman(&freqs).1 > 7, "{freqs:?}");
        assert!(dynamic.code_length_lengths.iter().all(|&len| len <= 7));
        check_literal_block(&data);
    }

    fn expand(header: &[(u8, u8)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for &(symbol, extra) in header {
            let (value, repeat) = match symbol {
                0..=15 => (symbol, 1),
                16 => {
                    assert!(extra < 4);
                    (*out.last().unwrap(), 3 + extra)
                }
                17 => {
                    assert!(extra < 8);
                    (0, 3 + extra)
                }
                _ => {
                    assert!(extra < 128);
                    (0, 11 + extra)
                }
            };
            out.extend(core::iter::repeat_n(value, usize::from(repeat)));
        }
        out
    }

    #[test]
    fn run_lengths_at_their_boundaries() {
        let runs = |value: u8, run: usize| run_lengths(&vec![value; run]);
        assert_eq!(runs(0, 2), [(0, 0), (0, 0)]);
        assert_eq!(runs(0, 3), [(17, 0)]);
        assert_eq!(runs(0, 10), [(17, 7)]);
        assert_eq!(runs(0, 11), [(18, 0)]);
        assert_eq!(runs(0, 138), [(18, 127)]);
        assert_eq!(runs(0, 139), [(18, 127), (0, 0)]);
        assert_eq!(runs(0, 141), [(18, 127), (17, 0)]);
        assert_eq!(runs(0, 149), [(18, 127), (18, 0)]);
        assert_eq!(runs(5, 3), [(5, 0), (5, 0), (5, 0)]);
        assert_eq!(runs(5, 4), [(5, 0), (16, 0)]);
        assert_eq!(runs(5, 7), [(5, 0), (16, 3)]);
        assert_eq!(runs(5, 8), [(5, 0), (16, 3), (5, 0)]);
        assert_eq!(runs(5, 9), [(5, 0), (16, 3), (5, 0), (5, 0)]);
        assert_eq!(runs(5, 10), [(5, 0), (16, 3), (16, 0)]);
        assert_eq!(runs(5, 11), [(5, 0), (16, 3), (16, 1)]);
        for run in 0..300 {
            for value in [0, 5] {
                let mut lengths = vec![7, 8];
                lengths.extend(core::iter::repeat_n(value, run));
                lengths.extend([8, 0, 3, 3]);
                assert_eq!(expand(&run_lengths(&lengths)), lengths);
            }
        }
    }

    #[test]
    fn matches_stay_within_the_window() {
        let data = noise(700).repeat(8);
        for bits in [8, 9, 10, 15] {
            let window = 1 << bits;
            let tokens = tokens(&data, window, Params::THOROUGH).list;
            assert!(tokens.iter().all(|t| usize::from(t.distance) <= window));
            assert_eq!(tokens.len() < 1000, window >= 700, "{bits}");
        }
    }

    const CONTEXT_BITS: [u8; 5] = [8, 9, 10, 12, 15];

    #[test]
    fn fast_compression_allocates_no_previous_positions() {
        let context = Context::new(12, Effort::Fast);
        assert_eq!(context.matcher.previous.capacity(), 0);
    }

    // The test events with fresh IDs and signatures, so that no two are
    // alike.
    fn event_variants(n: usize) -> Vec<Vec<u8>> {
        let random = noise(96 * n);
        let lines: Vec<&str> = events().collect();
        let mut lines = lines.iter().cycle();
        let replace = |line: &str, key: &str, value: &[u8]| {
            let start = line.find(key).unwrap() + key.len();
            let end = start + 2 * value.len();
            format!(
                "{}{}{}",
                &line[..start],
                hex(value).escape_ascii(),
                &line[end..]
            )
        };
        random
            .chunks(96)
            .map(|bytes| {
                let line = lines.next().unwrap();
                let line = replace(line, "\"id\":\"", &bytes[..32]);
                replace(&line, "\"sig\":\"", &bytes[32..]).into_bytes()
            })
            .collect()
    }

    // Compress `messages` with one context and decompress them with one
    // inflater that keeps its window, checking each token against
    // everything sent so far. Return the compressed sizes.
    fn check_stream(bits: u8, effort: Effort, messages: &[Vec<u8>]) -> Vec<usize> {
        let window = 1 << bits;
        let mut context = Context::new(bits, effort);
        let mut inflater = Inflater::new(true);
        let mut sent = Vec::new();
        let mut sizes = Vec::new();
        for (n, message) in messages.iter().enumerate() {
            let tokens = context.tokens(message);
            let start = sent.len();
            for token in &tokens.list {
                let distance = usize::from(token.distance);
                if distance == 0 {
                    sent.push(token.length as u8);
                    continue;
                }
                assert!(distance <= window, "{bits}, message {n}: {token:?}");
                for _ in 0..token.length {
                    sent.push(sent[sent.len() - distance]);
                }
            }
            assert_eq!(&sent[start..], message, "{bits}, message {n}");
            assert_eq!(context.history.len(), sent.len().min(window));
            assert!(context.history.capacity() <= window);
            let compressed = encode(&tokens, message, None);
            assert_eq!(
                inflater.inflate(&compressed, usize::MAX).unwrap(),
                *message,
                "{bits}, message {n}"
            );
            sizes.push(compressed.len());
        }
        sizes
    }

    #[test]
    fn context_streams_round_trip() {
        let events = event_variants(500);
        let tiny: Vec<Vec<u8>> = (0..3000).map(|i| noise(i % 4 + 1)).collect();
        let text = "nostr ".repeat(20_000).into_bytes();
        let mut stream = vec![Vec::new(), b"a".to_vec(), Vec::new()];
        stream.extend(events[..20].iter().cloned());
        stream.extend([noise(70_000), events[3].clone(), text.clone(), Vec::new()]);
        stream.extend(core::iter::repeat_n(events[5].clone(), 50));
        stream.extend([
            hex(&noise(40_000)),
            mixed(),
            events[5].clone(),
            b"ab".to_vec(),
        ]);
        let efforts = CONTEXT_BITS
            .map(|bits| (bits, Effort::Thorough))
            .into_iter()
            .chain((8..=15).map(|bits| (bits, Effort::Fast)));
        for (bits, effort) in efforts {
            let window = 1 << bits;
            check_stream(bits, effort, &events);
            check_stream(bits, effort, &tiny);
            check_stream(bits, effort, &stream);
            let long = [noise(3 * window), noise(window + 1), text.clone()];
            check_stream(bits, effort, &long);
            // Identical messages shrink to a few bytes once one is history.
            let sizes = check_stream(bits, effort, &vec![events[0][..200].to_vec(); 20]);
            assert!(
                sizes[0] > 100 && sizes[1..].iter().all(|&size| size < 10),
                "{bits} {effort:?} {sizes:?}"
            );
            assert_eq!(check_stream(bits, effort, &[Vec::new()]), [2]);
        }
    }

    #[test]
    fn context_shrinks_a_stream_of_events() {
        let events = event_variants(1000);
        let stateless: usize = events
            .iter()
            .map(|event| compress(event, 15, Effort::Thorough).len())
            .sum();
        for effort in [Effort::Thorough, Effort::Fast] {
            for (bits, percent) in [(10, 75), (12, 65), (15, 65)] {
                let context: usize = check_stream(bits, effort, &events).iter().sum();
                assert!(
                    context * 100 < stateless * percent,
                    "{bits}, {effort:?}: {context} against {stateless}"
                );
            }
        }
    }

    #[test]
    fn context_matches_reach_exactly_the_window() {
        for bits in CONTEXT_BITS {
            let window = 1 << bits;
            let mut context = Context::new(bits, Effort::Thorough);
            let data = noise(window);
            context.tokens(&data);
            let tokens = context.tokens(&data).list;
            // Matches all the way, but for bytes too few to match at the end.
            let ends = tokens.iter().position(|t| t.distance == 0);
            let (matches, literals) = tokens.split_at(ends.unwrap_or(tokens.len()));
            assert_eq!(matches.len(), window / 258 + usize::from(window % 258 > 2));
            assert!(matches.iter().all(|t| usize::from(t.distance) == window));
            assert!(literals.len() <= 2 && literals.iter().all(|t| t.distance == 0));
            // One byte more puts each repeat out of reach.
            let mut context = Context::new(bits, Effort::Thorough);
            let data = noise(window + 1);
            context.tokens(&data);
            let tokens = context.tokens(&data).list;
            let literals = tokens.iter().filter(|t| t.distance == 0).count();
            assert!(literals > window / 2, "{bits}: {literals}");
        }
    }

    #[test]
    fn the_last_bytes_of_a_message_match_in_later_messages() {
        // Whether or not the first message overflows the window.
        let cases = [(8, 50), (15, 50), (15, -30_000)];
        let efforts = [Effort::Thorough, Effort::Fast];
        for (effort, (bits, extra)) in efforts.into_iter().flat_map(|e| cases.map(|c| (e, c))) {
            let len = (1 << bits) + extra;
            let data = noise(len as usize + 100);
            let (a, b) = data.split_at(len as usize);
            let mut next = a[a.len() - 2..].to_vec();
            next.extend_from_slice(&b[..50]);
            let mut context = Context::new(bits, effort);
            context.tokens(a);
            context.tokens(b);
            let tokens = context.tokens(&next).list;
            assert_eq!(
                tokens,
                [Token {
                    length: 52,
                    distance: 102
                }],
                "{bits}, {extra}, {effort:?}"
            );
        }
    }

    #[test]
    fn positions_start_again_before_they_overflow() {
        // Each message twice: positions start again at the second copy of
        // the 101st, which must still refer to the first.
        let messages: Vec<Vec<u8>> = event_variants(150)
            .into_iter()
            .flat_map(|event| [event[..200].to_vec(), event[..200].to_vec()])
            .collect();
        for bits in CONTEXT_BITS {
            let mut context = Context::new(bits, Effort::Thorough);
            let mut inflater = Inflater::new(true);
            context.base = NONE as usize - 101 * 400 + 200;
            context.hashed = context.base;
            let mut restarts = Vec::new();
            for (n, message) in messages.iter().enumerate() {
                let before = context.base;
                let compressed = context.compress(message);
                if context.base < before {
                    restarts.push(n);
                }
                assert_eq!(inflater.inflate(&compressed, usize::MAX).unwrap(), *message);
                if n % 2 == 1 {
                    assert!(compressed.len() < 10, "{bits}, message {n}");
                }
            }
            assert_eq!(restarts, [201], "{bits}");
        }
    }
}
