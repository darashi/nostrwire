use core::fmt;

/// Why a Nostr message or event could not be decoded.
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
    /// An ID, public key, signature or `#e`/`#p` value is not lowercase hex of
    /// the expected length, or the `hll` of a NIP-45 count is not hex, in
    /// either case, of 256 bytes.
    InvalidHex,
    /// An event tag has no elements.
    EmptyTag,
    /// A filter contains a field that NIP-01 does not define.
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
            Self::EmptyTag => f.write_str("empty event tag"),
            Self::UnknownFilterField => f.write_str("unsupported filter field"),
        }
    }
}

impl core::error::Error for ParseError {}
