// Both SHA-1 (WebSocket handshake only) and SHA-256 use this padding.
fn padding(tail: &[u8], bytes: u64, mut compress: impl FnMut(&[u8; 64])) {
    let mut last = [0u8; 128];
    let len = if tail.len() < 56 { 64 } else { 128 };
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    last[len - 8..len].copy_from_slice(&bytes.wrapping_mul(8).to_be_bytes());
    for block in last[..len].as_chunks::<64>().0 {
        compress(block);
    }
}

fn load_words(words: &mut [u32], block: &[u8]) {
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
}

/// The SHA-256 digest of `data`, as event IDs use and as NIP-94 `x` tags
/// and other hashes in Nostr carry. It is a portable implementation without
/// SHA extensions, so the `sha2` crate is several times faster on processors
/// that have them, for hashing much data.
///
/// ```
/// let digest = nostrwire::sha256(b"abc");
/// assert_eq!(
///     nostrwire::hex::encode(&digest),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
/// );
/// ```
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finish()
}

// The event serializer writes directly into the hash, keeping only the
// unfinished block between writes.
pub(crate) struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    bytes: u64,
}

impl Sha256 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0; 64],
            bytes: 0,
        }
    }

    // State after the first block, tag || tag, where tag = SHA256("BIP0340/challenge").
    pub(super) fn bip340_challenge() -> Self {
        Self {
            state: [
                0x9cecba11, 0x23925381, 0x11679112, 0xd1627e0f, 0x97c87550, 0x003cc765, 0x90f61164,
                0x33e9b66a,
            ],
            block: [0; 64],
            bytes: 64,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        let used = self.bytes as usize % 64;
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        if used != 0 {
            let space = &mut self.block[used..];
            if data.len() < space.len() {
                space[..data.len()].copy_from_slice(data);
                return;
            }
            let (fill, rest) = data.split_at(space.len());
            space.copy_from_slice(fill);
            sha256_block(&mut self.state, &self.block);
            data = rest;
        }
        let (full, tail) = data.as_chunks::<64>();
        for block in full {
            sha256_block(&mut self.state, block);
        }
        self.block[..tail.len()].copy_from_slice(tail);
    }

    pub(crate) fn finish(mut self) -> [u8; 32] {
        let tail = &self.block[..self.bytes as usize % 64];
        padding(tail, self.bytes, |block| {
            sha256_block(&mut self.state, block)
        });
        let mut out = [0; 32];
        for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl core::fmt::Write for Sha256 {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        self.update(text.as_bytes());
        Ok(())
    }
}

fn sha256_block(state: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    load_words(&mut w, block);
    // Rather than shift a to h along after each round, round j of every
    // eight reads variable r at index (r - j) mod 8, so that unrolled
    // rounds keep every variable in place.
    let mut v = *state;
    for (group, ks) in K.as_chunks::<8>().0.iter().enumerate() {
        // The schedule for each group, beside its rounds.
        if group >= 2 {
            for i in 8 * group..8 * group + 8 {
                let x = w[i - 15];
                let y = w[i - 2];
                let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
                let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
        }
        let words = &w[8 * group..8 * group + 8];
        for j in 0..8 {
            let at = |r: usize| (r + 8 - j) % 8;
            let (a, b, c, e, f, g, h) = (
                v[at(0)],
                v[at(1)],
                v[at(2)],
                v[at(4)],
                v[at(5)],
                v[at(6)],
                v[at(7)],
            );
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = g ^ (e & (f ^ g));
            // Terms that do not wait on e first, so that they are ready.
            let t1 = h
                .wrapping_add(ks[j])
                .wrapping_add(words[j])
                .wrapping_add(choice)
                .wrapping_add(s1);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) | (c & (a | b)));
            v[at(3)] = v[at(3)].wrapping_add(t1);
            v[at(7)] = t1.wrapping_add(t2);
        }
    }
    for (s, v) in state.iter_mut().zip(v) {
        *s = s.wrapping_add(v);
    }
}

pub(crate) fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let mut compress = |block: &[u8; 64]| {
        let mut w = [0u32; 80];
        load_words(&mut w, block);
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, word) in w.into_iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5a827999),
                20..40 => (b ^ c ^ d, 0x6ed9eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            [a, b, c, d, e] = [t, a, b.rotate_left(30), c, d];
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    };
    let (full, tail) = data.as_chunks::<64>();
    for block in full {
        compress(block);
    }
    padding(tail, data.len() as u64, compress);
    let mut out = [0; 20];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Hex;
    use crate::prelude::*;

    #[test]
    fn bip340_challenge_state_matches_the_tagged_prefix() {
        let tag = sha256(b"BIP0340/challenge");
        let mut hash = Sha256::new();
        hash.update(&tag);
        hash.update(&tag);
        let prefix = Sha256::bip340_challenge();
        assert_eq!(prefix.state, hash.state);
        assert_eq!(prefix.bytes, hash.bytes);
    }

    #[test]
    fn sha256_accepts_every_split_around_block_and_padding_boundaries() {
        let bytes: Vec<_> = (0..=u8::MAX).collect();
        for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 256] {
            let data = &bytes[..len];
            let expected = sha256(data);
            for at in 0..=len {
                let mut hash = Sha256::new();
                hash.update(&data[..at]);
                hash.update(&data[at..]);
                assert_eq!(hash.finish(), expected, "{len} bytes split at {at}");
            }
        }
    }

    // FIPS 180-2 examples, including one that pads into a second block, and
    // a million bytes.
    #[test]
    fn sha256_matches_the_standard_examples() {
        for (data, digest) in [
            (
                b"".to_vec(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            assert_eq!(Hex(&sha256(&data)).to_string(), digest);
        }
    }
}
