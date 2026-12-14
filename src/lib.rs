//! Sans-I/O Nostr over WebSocket for both ends of a connection, using only
//! `core` and `alloc`.
//!
//! **Expect breaking changes.** The API changes whenever a better design
//! turns up, with no promise of stability, on the assumption that callers,
//! with the help of AI coding tools, can follow each change.
//!
//! A relay passes bytes read from a client socket to
//! [`relay::Connection::receive`] and handles each [`ClientMessage`]. A client
//! writes [`client::Connection::request`], passes bytes read from the relay
//! socket to [`client::Connection::receive`] and handles each
//! [`RelayMessage`]. Each side encodes outgoing messages with the encoder it
//! gets when the connection opens, a [`relay::Encoder`] or a
//! [`client::Encoder`], so a message cannot be framed for the wrong role. The
//! application owns the socket and performs all I/O.
//!
//! The relay's NIP-11 information document travels the same way: a client
//! writes the request of [`client::Connection::information_request`], a
//! relay answers it with [`relay::information_response`] and the client
//! receives a [`RelayInformation`].
//!
//! nostrwire does not handle private keys. It verifies and matches events using
//! public data only. Build an [`UnsignedEvent`] and sign it with a signer of
//! your choice.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod client;
mod crypto;
mod deflate;
mod error;
pub mod hex;
mod json;
mod protocol;
pub mod relay;
pub mod websocket;

// Whether the target has SIMD, so byte loops over fixed-size arrays
// vectorize. Without it, scalar forms of those loops are faster.
const SIMD: bool = cfg!(any(
    target_feature = "sse2",
    target_feature = "neon",
    target_feature = "simd128"
));

// What the standard library prelude would otherwise provide.
mod prelude {
    pub(crate) use alloc::borrow::ToOwned;
    pub(crate) use alloc::boxed::Box;
    pub(crate) use alloc::string::{String, ToString};
    pub(crate) use alloc::vec::Vec;
    pub(crate) use alloc::{format, vec};
}

pub use crypto::sha256;
pub use error::{ParseError, Rejection};
pub use json::RawJson;
pub use protocol::{
    AuthEvent, ClientMessage, Event, Fee, Fees, Filter, FilterExtraName, Filters, InvalidSignature,
    KindClass, Limitation, NegentropyMessage, NotAuthEvent, RelayInformation,
    RelayInformationExtraName, RelayMessage, SortedSet, SubscriptionId, Tag, TagName,
    UnsignedEvent, VerifyError, event_id, verify_signature,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
