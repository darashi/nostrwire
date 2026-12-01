//! Lowercase hex encoding for event IDs, public keys and signatures.
//!
//! ```
//! let id = [0xab; 32];
//! let text = nostrwire::hex::encode(&id);
//! assert_eq!(text, "ab".repeat(32));
//! assert_eq!(nostrwire::hex::decode::<32>(&text), Some(id));
//! assert_eq!(nostrwire::hex::decode::<32>(&text.to_uppercase()), None);
//! ```

use crate::prelude::*;

/// Encode bytes as lowercase hex.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    crate::crypto::write_hex(&mut out, bytes);
    out
}

/// Decode exactly `N` bytes from lowercase hex, as NIP-01 requires for IDs,
/// public keys, signatures and `#e`/`#p` filter values. Uppercase digits and
/// any other length return `None`.
pub fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    crate::crypto::unhex(text)
}
