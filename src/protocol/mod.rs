use crate::prelude::*;

// Filters and relay information have different sets of reserved names.
// Use the same field lookup for constructing an extra name and decoding it.
macro_rules! extra_name {
    ($(#[$attr:meta])* $name:ident, $field:ident) => {
        $(#[$attr])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Check the name, returning [`ParseError::ReservedFieldName`]
            /// if the object already has a field for it.
            pub fn new(name: impl Into<String>) -> Result<Self, ParseError> {
                let name = name.into();
                if $field(&name).is_some() {
                    return Err(ParseError::ReservedFieldName);
                }
                Ok(Self(name))
            }

            /// The member name as a string slice.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(name: &str) -> Result<Self, ParseError> {
                Self::new(name)
            }
        }

        impl core::borrow::Borrow<str> for $name {
            fn borrow(&self) -> &str {
                self.as_str()
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

mod client_message;
mod event;
mod filter;
mod information;
mod relay_message;
mod sorted_set;
mod subscription;

pub use client_message::ClientMessage;
pub use event::{
    AuthEvent, Event, InvalidSignature, KindClass, NotAuthEvent, Tag, UnsignedEvent, VerifyError,
    event_id, verify_signature,
};
pub use filter::{Filter, FilterExtraName, Filters, TagName};
pub use information::{Fee, Fees, Limitation, RelayInformation, RelayInformationExtraName};
pub use relay_message::RelayMessage;
pub use sorted_set::SortedSet;
pub use subscription::SubscriptionId;

use crate::ParseError;
use crate::crypto::{unhex, unhex_bytes};
use crate::json::{self, Parser, quote};
use alloc::borrow::Cow;

/// A binary NIP-77 Negentropy message. It starts with the protocol version
/// byte, so it is never empty.
///
/// The codec carries the bytes of the reconciliation engine unchanged and
/// encodes them as hex.
///
/// ```
/// use nostrwire::NegentropyMessage;
///
/// let message = NegentropyMessage::try_from(vec![0x61, 0, 0, 2, 0]).unwrap();
/// assert_eq!(message.version(), 0x61);
/// assert_eq!(message.as_bytes(), [0x61, 0, 0, 2, 0]);
/// assert!(NegentropyMessage::try_from(Vec::new()).is_err());
/// ```
///
/// Bytes are not a message, so a session cannot send an empty one:
///
/// ```compile_fail,E0308
/// let subscription = nostrwire::SubscriptionId::new("sync").unwrap();
/// let message = Vec::new();
/// nostrwire::ClientMessage::NegMsg { subscription, message };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegentropyMessage(Vec<u8>);

impl NegentropyMessage {
    /// The protocol version, the first byte.
    pub fn version(&self) -> u8 {
        self.0[0]
    }

    /// The whole message, starting with the version byte.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The whole message, starting with the version byte.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl TryFrom<Vec<u8>> for NegentropyMessage {
    type Error = ParseError;

    /// Take a non-empty message. An empty one returns
    /// [`ParseError::EmptyNegentropyMessage`], as parsing an empty hex string
    /// does.
    fn try_from(bytes: Vec<u8>) -> Result<Self, ParseError> {
        if bytes.is_empty() {
            return Err(ParseError::EmptyNegentropyMessage);
        }
        Ok(Self(bytes))
    }
}

fn read_string(parser: &mut Parser<'_>) -> json::Result<String> {
    parser.string().map(Cow::into_owned)
}

fn read_subscription(parser: &mut Parser<'_>) -> json::Result<SubscriptionId> {
    SubscriptionId::new(parser.string()?)
}

// Start a client or relay EVENT with space for the event and closing bracket.
fn event_prefix(subscription: Option<&SubscriptionId>, event_len: usize) -> String {
    let extra = subscription.map_or(0, |id| id.len() + 3);
    let mut out = String::with_capacity(10 + extra + event_len);
    out.push_str("[\"EVENT\",");
    if let Some(id) = subscription {
        quote(&mut out, id);
        out.push(',');
    }
    out
}

fn read_negentropy(parser: &mut Parser<'_>) -> json::Result<NegentropyMessage> {
    let bytes = unhex_bytes(&parser.string()?).ok_or(ParseError::InvalidNegentropyHex)?;
    NegentropyMessage::try_from(bytes)
}

// Hex digits are plain characters, so a value that decodes needs no scan for
// escapes. The digits are taken unchecked: a quote or an escape among them
// fails to decode, and Parser::lenient checks the value again from its start.
fn read_hex<const N: usize>(parser: &mut Parser<'_>) -> json::Result<[u8; N]> {
    match parser.take_raw_string(N * 2) {
        Some(digits) => unhex(digits),
        None => unhex(&parser.string()?),
    }
    .ok_or(ParseError::InvalidHex)
}

// Write the strings as a JSON array and say whether there were any.
fn write_strings(
    out: &mut impl core::fmt::Write,
    strings: impl IntoIterator<Item = impl AsRef<str>>,
) -> bool {
    out.write_char('[').unwrap();
    let mut any = false;
    for item in strings {
        if any {
            out.write_char(',').unwrap();
        }
        quote(out, item.as_ref());
        any = true;
    }
    out.write_char(']').unwrap();
    any
}
