use super::{SubscriptionId, parse_hex, string, write_strings};
use crate::ParseError;
use crate::crypto::{Hex, sha256, unhex, verify};
use crate::json::{self, Parser, Value, quote};
use crate::prelude::*;
use alloc::borrow::Cow;
use core::fmt::{self, Write};
use core::ops::Deref;

/// A signed NIP-01 event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// SHA-256 of the canonical serialization.
    pub id: [u8; 32],
    /// The author's x-only public key.
    pub pubkey: [u8; 32],
    /// Unix timestamp in seconds.
    pub created_at: i64,
    /// Event kind.
    pub kind: u16,
    /// Tags, each a name followed by values.
    pub tags: Vec<Tag>,
    /// Arbitrary content.
    pub content: String,
    /// BIP-340 Schnorr signature of `id`.
    pub sig: [u8; 64],
}

/// How a relay stores events of a kind, as NIP-01 classifies kinds.
///
/// Kinds that NIP-01 leaves undefined are treated as regular, as relays do.
///
/// ```
/// use nostrwire::KindClass;
///
/// assert_eq!(KindClass::of(1), KindClass::Regular);
/// assert_eq!(KindClass::of(20001), KindClass::Ephemeral);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KindClass {
    /// Stored as is: kinds 1, 2, 4–44, 1000–9999 and every undefined kind.
    Regular,
    /// Only the newest event per kind and author is kept: kinds 0, 3 and
    /// 10000–19999.
    Replaceable,
    /// Not stored: kinds 20000–29999.
    Ephemeral,
    /// Only the newest event per kind, author and `d` tag value is kept:
    /// kinds 30000–39999.
    Addressable,
}

impl KindClass {
    /// The class of `kind`.
    pub const fn of(kind: u16) -> Self {
        match kind {
            0 | 3 | 10000..20000 => Self::Replaceable,
            20000..30000 => Self::Ephemeral,
            30000..40000 => Self::Addressable,
            _ => Self::Regular,
        }
    }
}

/// An event before it is signed: the fields that its ID covers.
///
/// nostrwire does not handle private keys. Sign [`UnsignedEvent::id`] with a
/// signer of your choice and pass the signature to [`UnsignedEvent::sign`], or
/// give [`UnsignedEvent::to_json`] to a NIP-07 or NIP-46 signer and read the
/// signed event it returns with [`Event::from_json`].
///
/// ```
/// use nostrwire::{Event, UnsignedEvent};
///
/// let note = UnsignedEvent {
///     pubkey: [0x79; 32],
///     created_at: 1_700_000_000,
///     kind: 1,
///     tags: Vec::new(),
///     content: "hello".into(),
/// };
/// assert_eq!(
///     note.to_json(),
///     format!(
///         r#"{{"pubkey":"{}","created_at":1700000000,"kind":1,"tags":[],"content":"hello"}}"#,
///         "79".repeat(32)
///     )
/// );
/// let error = note.clone().sign([0; 64]).unwrap_err();
/// assert_eq!(error.into_unsigned(), note);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedEvent {
    /// The author's x-only public key, which must be the signer's.
    pub pubkey: [u8; 32],
    /// Unix timestamp in seconds.
    pub created_at: i64,
    /// Event kind.
    pub kind: u16,
    /// Tags, each a name followed by values.
    pub tags: Vec<Tag>,
    /// Arbitrary content.
    pub content: String,
}

impl UnsignedEvent {
    /// A NIP-42 authentication event of kind 22242 that answers `challenge`
    /// from the relay at `relay`, such as `wss://relay.example/`.
    pub fn auth(pubkey: [u8; 32], created_at: i64, relay: &str, challenge: &str) -> Self {
        Self {
            pubkey,
            created_at,
            kind: AuthEvent::KIND,
            tags: vec![
                Tag::new("relay", [relay]),
                Tag::new("challenge", [challenge]),
            ],
            content: String::new(),
        }
    }

    /// The event ID: the SHA-256 of the canonical NIP-01 serialization, which
    /// is the 32-byte message to sign with BIP-340. Control characters that
    /// NIP-01 gives no short escape for are written as `\u00XX` with
    /// lowercase hex, as JSON requires and JSON.stringify does, rather than
    /// verbatim as NIP-01 says, which would not be valid JSON.
    pub fn id(&self) -> [u8; 32] {
        event_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        )
    }

    /// Attach a BIP-340 signature of [`UnsignedEvent::id`]. It returns the
    /// signed event only when the signature is valid for the public key, so a
    /// wrong key or a changed field is caught here rather than by the relay.
    pub fn sign(self, sig: [u8; 64]) -> Result<Event, InvalidSignature> {
        let id = self.id();
        if !verify(&self.pubkey, &id, &sig) {
            return Err(InvalidSignature(self));
        }
        let Self {
            pubkey,
            created_at,
            kind,
            tags,
            content,
        } = self;
        Ok(Event {
            id,
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig,
        })
    }

    /// Encode the event as a JSON object without `id` and `sig`, the input
    /// that NIP-07 and NIP-46 signers take.
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"pubkey\":\"{}\",\"created_at\":{},\"kind\":{},\"tags\":",
            Hex(&self.pubkey),
            self.created_at,
            self.kind
        );
        write_tags(&mut out, &self.tags);
        out.push_str(",\"content\":");
        quote(&mut out, &self.content);
        out.push('}');
        out
    }
}

/// The error of [`UnsignedEvent::sign`]: the signature is not valid for the
/// event's ID and public key. It returns the unsigned event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidSignature(UnsignedEvent);

impl InvalidSignature {
    /// The event that was not signed.
    pub fn into_unsigned(self) -> UnsignedEvent {
        self.0
    }
}

impl fmt::Display for InvalidSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid signature")
    }
}

impl core::error::Error for InvalidSignature {}

/// Why [`Event::verify`] rejected an event. The text follows the `invalid: `
/// prefix of a NIP-01 `OK` message.
///
/// ```
/// use nostrwire::{RelayMessage, VerifyError};
///
/// let error = VerifyError::IdMismatch;
/// let reply = RelayMessage::ok([0; 32], false, format!("invalid: {error}"));
/// assert!(reply.to_json().ends_with(r#"false,"invalid: event ID does not match its content"]"#));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The ID is not the hash of the event's content. The sender may
    /// serialize events differently, so its IDs differ from these.
    IdMismatch,
    /// The signature is not valid for the ID and public key.
    BadSignature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IdMismatch => "event ID does not match its content",
            Self::BadSignature => "signature is not valid for the ID and public key",
        })
    }
}

impl core::error::Error for VerifyError {}

/// A NIP-42 authentication event: an [`Event`] of kind 22242.
///
/// [`ClientMessage::Auth`](crate::ClientMessage::Auth) carries one, so every
/// `AUTH` message has the kind that relays accept. A relay still verifies the
/// signature, timestamp, challenge and relay URL. The value dereferences to
/// the event.
///
/// ```
/// use nostrwire::{AuthEvent, ClientMessage, Event, Tag};
///
/// let event = Event {
///     id: [0; 32],
///     pubkey: [0; 32],
///     created_at: 0,
///     kind: AuthEvent::KIND,
///     tags: vec![Tag::new("challenge", ["c"])],
///     content: String::new(),
///     sig: [0; 64],
/// };
/// let auth = AuthEvent::try_from(event.clone()).unwrap();
/// assert_eq!(auth.tags[0].name(), "challenge");
/// let message = ClientMessage::Auth(auth);
/// let note = Event { kind: 1, ..event };
/// let error = AuthEvent::try_from(note.clone()).unwrap_err();
/// assert_eq!(error.into_event(), note);
/// ```
///
/// Another event is not an authentication event:
///
/// ```compile_fail,E0308
/// fn authenticate(event: nostrwire::Event) -> nostrwire::ClientMessage {
///     nostrwire::ClientMessage::Auth(event)
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthEvent(Event);

impl AuthEvent {
    /// The kind of NIP-42 authentication events.
    pub const KIND: u16 = 22242;

    /// The event.
    pub fn into_event(self) -> Event {
        self.0
    }
}

impl TryFrom<Event> for AuthEvent {
    type Error = NotAuthEvent;

    /// Take an event of kind 22242. Another kind returns the event in a
    /// [`NotAuthEvent`], which converts to [`ParseError::NotAuthEvent`], the
    /// error of parsing an `AUTH` message with it.
    fn try_from(event: Event) -> Result<Self, NotAuthEvent> {
        if event.kind != Self::KIND {
            return Err(NotAuthEvent(event));
        }
        Ok(Self(event))
    }
}

/// The error of [`AuthEvent::try_from`]: the event, whose kind is not 22242.
///
/// It converts to [`ParseError::NotAuthEvent`] and displays the same text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAuthEvent(Event);

impl NotAuthEvent {
    /// The rejected event.
    pub fn into_event(self) -> Event {
        self.0
    }
}

impl From<NotAuthEvent> for ParseError {
    fn from(_: NotAuthEvent) -> Self {
        ParseError::NotAuthEvent
    }
}

impl fmt::Display for NotAuthEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        ParseError::NotAuthEvent.fmt(f)
    }
}

impl core::error::Error for NotAuthEvent {}

impl Deref for AuthEvent {
    type Target = Event;

    fn deref(&self) -> &Event {
        &self.0
    }
}

/// An event tag: a name followed by values, as in `["e", "<id>", "<relay>"]`.
///
/// NIP-01 tags have at least one element, so every tag has a name and every
/// [`Event`] encodes to tags that parsing accepts. The tag dereferences to all
/// its elements, name first.
///
/// ```
/// use nostrwire::{Event, Tag};
///
/// let tag = Tag::new("t", ["rust"]);
/// assert_eq!((tag.name(), tag.values()), ("t", &["rust".to_owned()][..]));
/// assert_eq!(Tag::named("d"), Tag::try_from(vec!["d".to_owned()]).unwrap());
/// assert!(Tag::named("d").values().is_empty());
/// assert!(Tag::try_from(Vec::new()).is_err());
/// assert_eq!(tag.clone().into_vec(), ["t", "rust"]);
/// let event = Event {
///     id: [0; 32],
///     pubkey: [0; 32],
///     created_at: 0,
///     kind: 1,
///     tags: vec![tag],
///     content: String::new(),
///     sig: [0; 64],
/// };
/// assert!(event.to_json().contains(r#""tags":[["t","rust"]]"#));
/// ```
///
/// A list of strings is not a tag, so an event cannot hold an empty one:
///
/// ```compile_fail,E0308
/// let event = nostrwire::Event {
///     id: [0; 32],
///     pubkey: [0; 32],
///     created_at: 0,
///     kind: 1,
///     tags: vec![vec![]],
///     content: String::new(),
///     sig: [0; 64],
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag(Vec<String>);

impl Tag {
    /// A tag with this name and these values.
    pub fn new(
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let name = core::iter::once(name.into());
        Self(name.chain(values.into_iter().map(Into::into)).collect())
    }

    /// A tag with this name and no values, such as `["d"]`. [`Tag::new`] with
    /// an empty array would need the type of its elements spelled out.
    pub fn named(name: impl Into<String>) -> Self {
        Self(vec![name.into()])
    }

    /// The tag name, its first element.
    pub fn name(&self) -> &str {
        &self.0[0]
    }

    /// The elements after the name.
    pub fn values(&self) -> &[String] {
        &self.0[1..]
    }

    /// All the elements, name first.
    pub fn into_vec(self) -> Vec<String> {
        self.0
    }
}

impl TryFrom<Vec<String>> for Tag {
    type Error = ParseError;

    /// Take the elements of a tag, name first. No elements return
    /// [`ParseError::EmptyTag`], as parsing does.
    fn try_from(elements: Vec<String>) -> Result<Self, ParseError> {
        if elements.is_empty() {
            return Err(ParseError::EmptyTag);
        }
        Ok(Self(elements))
    }
}

impl Deref for Tag {
    type Target = [String];

    fn deref(&self) -> &[String] {
        &self.0
    }
}

// `["EVENT", event]` from a client, or `["EVENT", subscription, event]` from a
// relay, when the event is plain and the subscription ID valid, read without
// a JSON tree. Anything else returns None for parsing through the tree, which
// accepts these messages as the same values.
pub(super) fn plain_event_message(
    text: &str,
    from_relay: bool,
) -> Option<(Option<SubscriptionId>, Event)> {
    fn comma(parser: &mut Parser<'_>) -> Option<()> {
        parser.space();
        parser.take(",").then_some(())?;
        parser.space();
        Some(())
    }
    let mut parser = Parser::new(text);
    parser.space();
    parser.take("[").then_some(())?;
    parser.space();
    // An escaped command takes the tree, so other commands fail fast here.
    parser.take(r#""EVENT""#).then_some(())?;
    comma(&mut parser)?;
    let subscription = if from_relay {
        let id = SubscriptionId::new(parser.string().ok()?).ok()?;
        comma(&mut parser)?;
        Some(id)
    } else {
        None
    };
    let event = Event::parse_plain(&mut parser, 1)?;
    parser.space();
    parser.take("]").then_some(())?;
    parser.end().ok()?;
    Some((subscription, event))
}

fn event_id(
    pubkey: &[u8; 32],
    created_at: i64,
    kind: u16,
    tags: &[Tag],
    content: &str,
) -> [u8; 32] {
    let mut out = format!("[0,\"{}\",{created_at},{kind},", Hex(pubkey));
    write_tags(&mut out, tags);
    out.push(',');
    quote(&mut out, content);
    out.push(']');
    sha256(out.as_bytes())
}

fn write_tags(out: &mut String, tags: &[Tag]) {
    out.push('[');
    for (i, tag) in tags.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_strings(out, tag.iter());
    }
    out.push(']');
}

impl Event {
    pub(super) fn from_value(value: &Value) -> json::Result<Self> {
        let fields = value.object()?;
        let field = |name: &'static str| fields.get(name).ok_or(ParseError::MissingField(name));
        let tags = field("tags")?
            .array()?
            .iter()
            .map(|tag| {
                Tag::try_from(
                    tag.array()?
                        .iter()
                        .map(string)
                        .collect::<json::Result<Vec<_>>>()?,
                )
            })
            .collect::<json::Result<_>>()?;
        Ok(Self {
            id: parse_hex(field("id")?)?,
            pubkey: parse_hex(field("pubkey")?)?,
            created_at: field("created_at")?.integer()?,
            kind: field("kind")?.integer()?,
            tags,
            content: field("content")?.string()?.to_owned(),
            sig: parse_hex(field("sig")?)?,
        })
    }

    /// Hash the canonical NIP-01 serialization of the signed fields, escaping
    /// control characters as [`UnsignedEvent::id`] describes.
    pub fn computed_id(&self) -> [u8; 32] {
        event_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        )
    }

    /// Check that the ID matches the content and the signature is valid for
    /// the ID and public key, in that order, and say which failed.
    pub fn verify(&self) -> Result<(), VerifyError> {
        if self.computed_id() != self.id {
            return Err(VerifyError::IdMismatch);
        }
        if !verify(&self.pubkey, &self.id, &self.sig) {
            return Err(VerifyError::BadSignature);
        }
        Ok(())
    }

    /// Encode the event as a NIP-01 JSON object.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Decode a NIP-01 JSON event object. This checks structure only. Call
    /// verify to authenticate the event.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        let mut parser = Parser::new(text);
        parser.space();
        if let Some(event) = Self::parse_plain(&mut parser, 0)
            && parser.end().is_ok()
        {
            return Ok(event);
        }
        Self::from_value(&json::parse(text)?)
    }

    // The event when the parser is at an object, nested at `depth`, with the
    // seven NIP-01 fields, each once, read without building a JSON tree.
    // Anything else, including every error, returns None for from_value to
    // decide. Both use the same parts for each field, except that this reads
    // `created_at` and `kind` with Parser::integer, whose shortcut converts
    // the values that Value::integer would. So this accepts only events that
    // from_value accepts, as the same events.
    fn parse_plain(parser: &mut Parser<'_>, depth: u8) -> Option<Self> {
        const FALLBACK: ParseError = ParseError::Shape("not a plain event");
        fn set<T>(field: &mut Option<T>, value: T) -> json::Result<()> {
            match field.replace(value) {
                None => Ok(()),
                Some(_) => Err(FALLBACK),
            }
        }
        // Hex digits are plain characters, so a value that decodes needs no
        // scan for escapes.
        fn hex<const N: usize>(parser: &mut Parser<'_>) -> json::Result<[u8; N]> {
            match parser.take_raw_string(N * 2) {
                Some(digits) => unhex(digits),
                None => unhex(&parser.string()?),
            }
            .ok_or(FALLBACK)
        }
        let (mut id, mut pubkey, mut created_at, mut kind) = (None, None, None, None);
        let (mut tags, mut content, mut sig) = (None, None, None);
        let mut unknown = Vec::new();
        // Keys written plainly match without decoding, as in nostrjson.
        fn key<'a>(p: &mut Parser<'a>) -> json::Result<Cow<'a, str>> {
            const KEYS: [&str; 7] = [
                "id",
                "pubkey",
                "created_at",
                "kind",
                "tags",
                "content",
                "sig",
            ];
            let first = p.peek(1);
            for key in KEYS {
                if Some(key.as_bytes()[0]) == first && p.take_quoted(key) {
                    return Ok(Cow::Borrowed(key));
                }
            }
            p.string()
        }
        parser
            .object(key, |p, key| match &*key {
                "id" => set(&mut id, hex(p)?),
                "pubkey" => set(&mut pubkey, hex(p)?),
                "created_at" => set(&mut created_at, p.integer::<_, 10>()?),
                "kind" => set(&mut kind, p.integer::<_, 1>()?),
                "tags" => {
                    let mut list = Vec::new();
                    p.array(|p| {
                        let mut elements = Vec::new();
                        p.array(|p| {
                            let element = match elements.is_empty() {
                                true => p.short_string(),
                                false => p.string_of_64(),
                            };
                            elements.push(element?.into_owned());
                            Ok(())
                        })?;
                        list.push(Tag::try_from(elements)?);
                        Ok(())
                    })?;
                    set(&mut tags, list)
                }
                "content" => set(&mut content, p.string()?.into_owned()),
                "sig" => set(&mut sig, hex(p)?),
                // Other fields are read as in the tree and ignored, each once.
                // Many of them take the tree, whose map finds repeats faster
                // than this list.
                _ => {
                    if unknown.len() == 8 {
                        return Err(FALLBACK);
                    }
                    p.skip_value(depth + 1)?;
                    if unknown.contains(&key) {
                        return Err(FALLBACK);
                    }
                    unknown.push(key);
                    Ok(())
                }
            })
            .ok()?;
        Some(Self {
            id: id?,
            pubkey: pubkey?,
            created_at: created_at?,
            kind: kind?,
            tags: tags?,
            content: content?,
            sig: sig?,
        })
    }

    pub(crate) fn write_json(&self, out: &mut String) {
        write!(
            out,
            "{{\"id\":\"{}\",\"pubkey\":\"{}\",\"created_at\":{},\"kind\":{},\"tags\":",
            Hex(&self.id),
            Hex(&self.pubkey),
            self.created_at,
            self.kind
        )
        .unwrap();
        write_tags(out, &self.tags);
        out.push_str(",\"content\":");
        quote(out, &self.content);
        write!(out, ",\"sig\":\"{}\"}}", Hex(&self.sig)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientMessage, RelayMessage};

    fn through_tree(text: &str) -> Result<Event, ParseError> {
        Event::from_value(&json::parse(text)?)
    }

    fn plain(text: &str) -> Option<Event> {
        let mut parser = Parser::new(text);
        parser.space();
        Event::parse_plain(&mut parser, 0).filter(|_| parser.end().is_ok())
    }

    // Events of the test data, as sent and as encoded again, take the plain
    // path.
    #[test]
    fn plain_events_skip_the_tree() {
        for line in include_str!("../../tests/data/events.jsonl").lines() {
            let text = line
                .strip_prefix(r#"["EVENT","#)
                .unwrap()
                .strip_suffix(']')
                .unwrap();
            let event = through_tree(text).unwrap();
            assert_eq!(plain(text).as_ref(), Some(&event), "{text}");
            assert_eq!(plain(&event.to_json()), Some(event.clone()));
            assert_eq!(
                plain_event_message(line, false),
                Some((None, event.clone()))
            );
            let message = format!(r#"["EVENT","s",{text}]"#);
            assert_eq!(
                plain_event_message(&message, true),
                Some((Some(SubscriptionId::new("s").unwrap()), event))
            );
        }
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 as usize % n
        }

        // Usually nothing, sometimes whitespace or a non-breaking space.
        fn space(&mut self) -> &'static str {
            const SPACES: [&str; 6] = ["", " ", "\n", "\t", "\r", "\u{a0}"];
            if self.below(8) == 0 {
                SPACES[self.below(6)]
            } else {
                ""
            }
        }
    }

    // Objects built from valid and invalid fields, keys and whitespace, with
    // missing, repeated and unknown fields and trailing text, mostly events.
    fn object(random: &mut Random) -> String {
        let id = "fa43b6b2b922eaf096be56a8499ee2bd9b6866c72651dae3205b247bb83cfb1f";
        let sig = id.repeat(2);
        let hex = |valid: &str| {
            vec![
                format!(r#""{valid}""#),
                format!(r#""{}""#, valid.to_uppercase()),
                format!(r#""{}""#, &valid[1..]),
                format!(r#""f{}""#, &valid[1..]),
                "1".to_owned(),
            ]
        };
        let strings = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        let fields: Vec<(&str, Vec<String>)> = vec![
            ("id", hex(id)),
            ("pubkey", hex(id)),
            (
                "created_at",
                strings(&[
                    "10",
                    "-0",
                    "-1",
                    "1.0",
                    "1e3",
                    "\"10\"",
                    "null",
                    "99999999999999999999",
                    // Around the ten digits that take the shortcut.
                    "1700000000",
                    "0700000000",
                    "+700000000",
                    "170000000",
                    "17000000000",
                    "1700000000.5",
                    "1700000000e1",
                ]),
            ),
            (
                "kind",
                strings(&[
                    "1", "0", "65535", "70000", "-0", "1.0", "\"1\"", "-", "+1", "01", "1e0",
                ]),
            ),
            (
                "tags",
                strings(&[
                    "[]",
                    "[ ]",
                    "[[]]",
                    r#"[["e","x"]]"#,
                    r#"[ [ "e" , "x\n" ] , ["p"] ]"#,
                    r#"[["e",1]]"#,
                    r#"[[["e"]]]"#,
                    r#"[["e"],]"#,
                    // Names of one byte, or nearly.
                    r#"[["\"","x"]]"#,
                    r#"[["\",""]]"#,
                    r#"[["\\","x"]]"#,
                    "[[\"\u{1}\",\"x\"]]",
                    r#"[["é","x"]]"#,
                    r#"[["","x"]]"#,
                    r#"[["ab","x"]]"#,
                    r#"[["\u0070","x"]]"#,
                    r#"{"e":"x"}"#,
                    r#"["e"]"#,
                ])
                .into_iter()
                .chain(
                    // Tag values of about 64 bytes, plain or with an escape.
                    [
                        id.to_owned(),
                        format!("{id}0"),
                        format!("{id}0,"),
                        id[1..].to_owned(),
                        format!(r"{}\n", &id[2..]),
                        format!(r#"{}\""#, &id[2..]),
                        format!(r"\u00{}", &id[4..]),
                    ]
                    .map(|value| format!(r#"[["p","{value}"],["e","{value}","x"]]"#)),
                )
                .collect(),
            ),
            (
                "content",
                strings(&[
                    r#""""#,
                    r#""a\nb""#,
                    r#""🚀""#,
                    r#""\u0000""#,
                    r#""a"#,
                    "1",
                    "null",
                ]),
            ),
            ("sig", hex(&sig)),
        ];
        // Values nested to the depth limit and one past it.
        let nested =
            |depth: usize| format!(r#""extra":{}{}"#, "[".repeat(depth), "]".repeat(depth));
        let extras = [
            r#""extra":1"#.to_owned(),
            r#""extra":{"a":1,"a":2}"#.to_owned(),
            r#""extra":{"a":[1,{"b":null}],"c":true}"#.to_owned(),
            r#""extra":[1,"#.to_owned(),
            r#""extra":"x""#.to_owned(),
            r#""\u0065xtra":"x\n""#.to_owned(),
            r#""kinds":1"#.to_owned(),
            r#""i":"x""#.to_owned(),
            r#""tagz":[]"#.to_owned(),
            nested(32),
            nested(33),
            r#""extra":{"a":1,"\u0061":2}"#.to_owned(),
            r#""extra":{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8}"#.to_owned(),
            r#""extra":{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9}"#.to_owned(),
            r#""extra":["\x"]"#.to_owned(),
            r#""extra":"\ud800""#.to_owned(),
            r#""extra":"\ud83d\ude80\n""#.to_owned(),
            "\"extra\":\"\u{1}\"".to_owned(),
            r#""extra":[1.5e3,-0,null,true,false,nul]"#.to_owned(),
        ];
        let mut members = Vec::new();
        for (name, values) in &fields {
            // Mostly valid values, sometimes missing or repeated fields.
            let copies = match random.below(40) {
                0 => 0,
                1 => 2,
                _ => 1,
            };
            for _ in 0..copies {
                let key = if random.below(10) == 0 {
                    format!(r#""\u{:04x}{}""#, name.as_bytes()[0], &name[1..])
                } else {
                    format!(r#""{name}""#)
                };
                let value = &values[if random.below(4) == 0 {
                    random.below(values.len())
                } else {
                    0
                }];
                members.push(format!("{key}{}:{}{value}", random.space(), random.space()));
            }
        }
        // Sometimes unknown fields, which may repeat.
        for _ in 0..[0, 0, 0, 0, 0, 0, 0, 0, 1, 2][random.below(10)] {
            members.push(extras[random.below(extras.len())].clone());
        }
        for i in (1..members.len()).rev() {
            members.swap(i, random.below(i + 1));
        }
        let members: Vec<String> = members
            .into_iter()
            .map(|member| format!("{}{member}{}", random.space(), random.space()))
            .collect();
        format!(
            "{}{{{}}}{}",
            random.space(),
            members.join(","),
            ["", "", "", " ", "x", "}", ","][random.below(7)]
        )
    }

    // Every object parses to the same result, or the same error, as through
    // the JSON tree.
    #[test]
    fn plain_parsing_agrees_with_the_tree() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let mut accepted = 0;
        for _ in 0..200_000 {
            let text = object(&mut random);
            let expected = through_tree(&text);
            assert_eq!(Event::from_json(&text), expected, "{text}");
            if let Some(event) = plain(&text) {
                assert_eq!(Ok(event), expected, "{text}");
                accepted += 1;
            }
        }
        // Enough objects are plain events for the agreement to mean something.
        assert!(accepted > 10_000, "{accepted}");
    }

    // Messages around those objects, with other commands, subscription IDs
    // and element counts, parse as through the JSON tree.
    #[test]
    fn plain_event_messages_agree_with_the_tree() {
        let mut random = Random(0x2545_f491_4f6c_dd1d);
        let long = format!(r#""{}""#, "日".repeat(65));
        let mut accepted = [0, 0];
        for _ in 0..100_000 {
            let object = object(&mut random);
            let command = [r#""EVENT""#, r#""EVENT""#, r#""EVENTS""#, r#""AUTH""#, "1"][if random
                .below(4)
                == 0
            {
                random.below(5)
            } else {
                0
            }];
            let subscription = [r#""s""#, r#""""#, &long, "1"][if random.below(4) == 0 {
                random.below(4)
            } else {
                0
            }];
            let extra = ["", r#","x""#][usize::from(random.below(20) == 0)];
            let end = ["", "", " ", "]", "x"][random.below(5)];
            let (s, t, u, v) = (
                random.space(),
                random.space(),
                random.space(),
                random.space(),
            );
            let client = format!("{s}[{t}{command}{u},{v}{object}{extra}]{end}");
            let expected = ClientMessage::parse_tree(&client);
            assert_eq!(ClientMessage::parse(&client), expected, "{client}");
            accepted[0] += usize::from(plain_event_message(&client, false).is_some());
            let relay = format!("[{command},{s}{subscription}{t},{u}{object}{v}{extra}]{end}");
            let expected = RelayMessage::parse_tree(&relay);
            assert_eq!(RelayMessage::parse(&relay), expected, "{relay}");
            accepted[1] += usize::from(plain_event_message(&relay, true).is_some());
        }
        assert!(accepted.iter().all(|&count| count > 2_000), "{accepted:?}");
    }
}
