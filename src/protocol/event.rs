use super::{read_hex, read_string, write_strings};
use crate::ParseError;
use crate::crypto::{Hex, Sha256, verify};
use crate::json::{self, Parser, Seen, quote};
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
        .expect("a Tag is never empty")
    }

    /// Attach a BIP-340 signature of [`UnsignedEvent::id`]. It returns the
    /// signed event only when the signature is valid for the public key, so a
    /// wrong key or a changed field is caught here rather than by the relay.
    pub fn sign(self, sig: [u8; 64]) -> Result<Event, InvalidSignature> {
        let id = self.id();
        if !verify_signature(&self.pubkey, &id, &sig) {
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

impl<'a> IntoIterator for &'a Tag {
    type Item = &'a String;
    type IntoIter = core::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// The ID of an event with these signed fields, as [`Event::computed_id`]
/// and [`UnsignedEvent::id`] compute it, from fields held in any form: each
/// tag is a sequence of strings. With [`verify_signature`] it verifies an
/// event stored in another form without building an [`Event`]. It returns
/// `None` when a tag has no elements, which NIP-01 does not allow and a
/// [`Tag`] cannot hold, so an event that verifies this way can always be
/// built as an [`Event`].
///
/// The canonical JSON is written directly into SHA-256 as the tags and
/// content are read, so computing the ID needs no allocation for the JSON.
///
/// ```
/// use nostrwire::{event_id, verify_signature};
///
/// # let line = include_str!("../../tests/data/events.jsonl").lines().next().unwrap();
/// # let nostrwire::ClientMessage::Event(event) = nostrwire::ClientMessage::parse(line).unwrap() else { panic!() };
/// let tags: Vec<Vec<&str>> = event.tags.iter()
///     .map(|tag| tag.iter().map(String::as_str).collect())
///     .collect();
/// let id = event_id(&event.pubkey, event.created_at, event.kind, &tags, &event.content);
/// assert_eq!(id, Some(event.id));
/// assert!(verify_signature(&event.pubkey, &event.id, &event.sig));
///
/// let empty: [[&str; 0]; 1] = [[]];
/// assert_eq!(event_id(&event.pubkey, event.created_at, event.kind, empty, ""), None);
/// ```
pub fn event_id<Tags>(
    pubkey: &[u8; 32],
    created_at: i64,
    kind: u16,
    tags: Tags,
    content: &str,
) -> Option<[u8; 32]>
where
    Tags: IntoIterator,
    Tags::Item: IntoIterator,
    <Tags::Item as IntoIterator>::Item: AsRef<str>,
{
    let mut out = Sha256::new();
    write!(out, "[0,\"{}\",{created_at},{kind},", Hex(pubkey)).unwrap();
    if !write_tags(&mut out, tags) {
        return None;
    }
    out.write_char(',').unwrap();
    quote(&mut out, content);
    out.write_char(']').unwrap();
    Some(out.finish())
}

/// Whether `sig` is a valid BIP-340 signature of the event ID `id` by
/// `pubkey`. It checks the signature only: compare `id` with [`event_id`]
/// of the signed fields first, as [`Event::verify`] does.
pub fn verify_signature(pubkey: &[u8; 32], id: &[u8; 32], sig: &[u8; 64]) -> bool {
    verify(pubkey, id, sig)
}

// A tag array. Its name is usually one letter and its values often 64 hex
// digits, which take shortcuts.
fn read_tag(parser: &mut Parser<'_>) -> json::Result<Tag> {
    let mut elements = Vec::new();
    parser.array(|p| {
        let element = match elements.is_empty() {
            true => p.short_string()?,
            false => p.string_of_64()?,
        };
        elements.push(element.into_owned());
        Ok(())
    })?;
    Tag::try_from(elements)
}

// Write the tags as a JSON array and say whether none was empty.
fn write_tags<Tags>(out: &mut impl Write, tags: Tags) -> bool
where
    Tags: IntoIterator,
    Tags::Item: IntoIterator,
    <Tags::Item as IntoIterator>::Item: AsRef<str>,
{
    out.write_char('[').unwrap();
    let mut none_empty = true;
    for (i, tag) in tags.into_iter().enumerate() {
        if i != 0 {
            out.write_char(',').unwrap();
        }
        none_empty &= write_strings(out, tag);
    }
    out.write_char(']').unwrap();
    none_empty
}

impl Event {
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
        .expect("a Tag is never empty")
    }

    /// Check that the ID matches the content and the signature is valid for
    /// the ID and public key, in that order, and say which failed.
    pub fn verify(&self) -> Result<(), VerifyError> {
        if self.computed_id() != self.id {
            return Err(VerifyError::IdMismatch);
        }
        if !verify_signature(&self.pubkey, &self.id, &self.sig) {
            return Err(VerifyError::BadSignature);
        }
        Ok(())
    }

    /// Encode the event as a NIP-01 JSON object.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.json_capacity());
        self.write_json(&mut out);
        out
    }

    /// Decode a NIP-01 JSON event object. This checks structure only. Call
    /// verify to authenticate the event.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        json::decode(text, |parser| Self::read(parser, 0))
    }

    // The event object at the parser, nested at `depth`.
    pub(super) fn read(parser: &mut Parser<'_>, depth: u8) -> json::Result<Self> {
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
        fn member<T>(value: Option<T>, name: &'static str) -> json::Result<T> {
            value.ok_or(ParseError::MissingField(name))
        }
        let (mut id, mut pubkey, mut created_at, mut kind) = (None, None, None, None);
        let (mut tags, mut content, mut sig) = (None, None, None);
        let mut seen = Seen::default();
        let depth = depth + 1;
        parser.object(key, |p, key| match &*key {
            "id" => seen.set(0, &mut id, || read_hex(p).map(Some)),
            "pubkey" => seen.set(1, &mut pubkey, || read_hex(p).map(Some)),
            "created_at" => seen.set(2, &mut created_at, || p.integer::<_, 10>().map(Some)),
            "kind" => seen.set(3, &mut kind, || p.integer::<_, 1>().map(Some)),
            "tags" => seen.set(4, &mut tags, || p.collect(read_tag).map(Some)),
            "content" => seen.set(5, &mut content, || read_string(p).map(Some)),
            "sig" => seen.set(6, &mut sig, || read_hex(p).map(Some)),
            _ => p.skip_value(depth),
        })?;
        Ok(Self {
            id: member(id, "id")?,
            pubkey: member(pubkey, "pubkey")?,
            created_at: member(created_at, "created_at")?,
            kind: member(kind, "kind")?,
            tags: member(tags, "tags")?,
            content: member(content, "content")?,
            sig: member(sig, "sig")?,
        })
    }

    // The object with empty tags and content takes 333 to 356 bytes.
    // Leave room for a few short tags or escapes without scanning either.
    pub(super) fn json_capacity(&self) -> usize {
        384 + self.content.len()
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
