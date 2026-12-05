use crate::prelude::*;
mod client_message;
mod event;
mod filter;
mod information;
mod relay_message;
mod subscription;

pub use client_message::ClientMessage;
pub use event::{AuthEvent, Event, InvalidSignature, KindClass, NotAuthEvent, Tag, UnsignedEvent};
pub use filter::{Filter, Filters, TagName};
pub use information::{Fee, Fees, Limitation, RawJson, RelayInformation};
pub use relay_message::RelayMessage;
pub use subscription::SubscriptionId;

use crate::ParseError;
use crate::crypto::{unhex, unhex_bytes};
use crate::json::{self, Value, quote};

fn string(value: &Value) -> json::Result<String> {
    value.string().map(str::to_owned)
}

fn subscription(value: &Value) -> json::Result<SubscriptionId> {
    SubscriptionId::new(value.string()?)
}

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

fn negentropy(value: &Value) -> json::Result<NegentropyMessage> {
    let bytes = unhex_bytes(value.string()?).ok_or(ParseError::InvalidNegentropyHex)?;
    NegentropyMessage::try_from(bytes)
}

/// Whether a raw JSON array element is the string `EVENT`, however escaped.
fn is_event_command(element: &str) -> bool {
    json::parse(element).is_ok_and(|value| value.string() == Ok("EVENT"))
}

fn parse_hex<const N: usize>(value: &Value) -> json::Result<[u8; N]> {
    unhex(value.string()?).ok_or(ParseError::InvalidHex)
}

fn write_strings<'a>(out: &mut String, strings: impl IntoIterator<Item = &'a String>) {
    out.push('[');
    for (i, item) in strings.into_iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        quote(out, item);
    }
    out.push(']');
}
