use crate::RelayMessage;
use core::fmt;

/// Why a Nostr message, or a value in one, is invalid.
///
/// Parsing returns it, and so do the constructors of the values that parsing
/// builds, such as [`SubscriptionId::new`](crate::SubscriptionId::new), so a
/// value can be built exactly when parsing would accept it.
///
/// The [`Display`](fmt::Display) text is short and lowercase, so it can follow
/// a machine-readable prefix such as `invalid: ` in a relay reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The text is not valid JSON. The reason names the syntax problem.
    Json(&'static str),
    /// A JSON value has the wrong type. The text names the expected type, such
    /// as `a string`.
    WrongType(&'static str),
    /// A number is not an integer or is out of range for its field.
    InvalidInteger,
    /// A required event field is absent.
    MissingField(&'static str),
    /// An event's ID, public key or signature, or a filter's `ids` or
    /// `authors` value, is not lowercase hex of the expected length.
    InvalidHex,
    /// The `hll` of a NIP-45 count is not 256 bytes of hex, in either case.
    InvalidHll,
    /// An event tag has no elements.
    EmptyTag,
    /// A subscription ID is empty or longer than 64 characters.
    InvalidSubscriptionId,
    /// A `REQ` or `COUNT` has no filters.
    NoFilters,
    /// A NIP-77 Negentropy message is not hex, in either case, with an even
    /// number of digits.
    InvalidNegentropyHex,
    /// A NIP-77 Negentropy message is empty, so it lacks its version byte.
    EmptyNegentropyMessage,
    /// An `AUTH` message carries an event whose kind is not 22242.
    NotAuthEvent,
    /// A filter contains a field that NIP-01 does not define, or a
    /// [`TagName`](crate::TagName) is not one ASCII letter.
    UnknownFilterField,
    /// The message is valid JSON with the wrong overall shape. The reason
    /// describes the expected shape.
    Shape(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(reason) | Self::Shape(reason) => f.write_str(reason),
            Self::WrongType(expected) => write!(f, "expected {expected}"),
            Self::InvalidInteger => f.write_str("integer out of range or invalid"),
            Self::MissingField(name) => write!(f, "missing event field {name}"),
            Self::InvalidHex => f.write_str("invalid lowercase hex or length"),
            Self::InvalidHll => f.write_str("expected 256 hex-encoded hll registers"),
            Self::EmptyTag => f.write_str("empty event tag"),
            Self::InvalidSubscriptionId => f.write_str("invalid subscription ID"),
            Self::NoFilters => f.write_str("expected at least one filter"),
            Self::InvalidNegentropyHex => f.write_str("invalid hex-encoded Negentropy message"),
            Self::EmptyNegentropyMessage => {
                f.write_str("expected a non-empty hex-encoded Negentropy message")
            }
            Self::NotAuthEvent => f.write_str("expected a kind 22242 authentication event"),
            Self::UnknownFilterField => f.write_str("unsupported filter field"),
        }
    }
}

impl core::error::Error for ParseError {}

/// Why a relay rejects a client message, and the reply it sends.
///
/// [`ClientMessage::parse`](crate::ClientMessage::parse) returns it. The reply
/// carries the error text: an `OK` for an event whose ID could be read, a
/// `CLOSED` or `NEG-ERR` for a request whose subscription ID is valid, and a
/// `NOTICE` otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// What is wrong with the message.
    pub error: ParseError,
    /// The reply to send to the client.
    pub reply: RelayMessage,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl core::error::Error for Rejection {}
