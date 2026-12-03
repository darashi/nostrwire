use crate::prelude::*;
mod client_message;
mod relay_message;
mod subscription;

pub use client_message::ClientMessage;
pub use relay_message::RelayMessage;
pub use subscription::SubscriptionId;

use crate::ParseError;
use crate::crypto::{Hex, sha256, unhex, unhex_bytes, verify};
use crate::json::{self, Value, quote};
use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::{self, Write};
use core::ops::Deref;

/// A signed NIP-01 event.
///
/// The fields are those NIP-01 fixes, so the struct is exhaustive and can be
/// built with a struct literal. [`Filter`] is `non_exhaustive` instead, because
/// later NIPs add filter fields such as `search`.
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
    /// is the 32-byte message to sign with BIP-340.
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

/// A NIP-42 authentication event: an [`Event`] of kind 22242.
///
/// [`ClientMessage::Auth`] carries one, so every `AUTH` message has the kind
/// that relays accept. A relay still verifies the signature, timestamp,
/// challenge and relay URL. The value dereferences to the event.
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

impl Event {
    fn from_value(value: &Value) -> json::Result<Self> {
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

    /// Hash the canonical NIP-01 serialization of the signed fields.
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
    /// the ID and public key.
    pub fn verify(&self) -> bool {
        self.computed_id() == self.id && verify(&self.pubkey, &self.id, &self.sig)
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
        Self::from_value(&json::parse(text)?)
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

/// One event filter. An event matches when it satisfies every condition that
/// is set. The default filter matches every event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Filter {
    /// Event IDs to accept.
    pub ids: Option<BTreeSet<[u8; 32]>>,
    /// Author public keys to accept.
    pub authors: Option<BTreeSet<[u8; 32]>>,
    /// Kinds to accept.
    pub kinds: Option<BTreeSet<u16>>,
    /// Single-letter tag names to accepted values, written as `#x` fields.
    /// The values of `#e` and `#p` are strings too, compared as written, so a
    /// filter from the wild parses even when they are not lowercase hex.
    pub tags: BTreeMap<TagName, BTreeSet<String>>,
    /// Earliest accepted created_at, inclusive.
    pub since: Option<i64>,
    /// Latest accepted created_at, inclusive.
    pub until: Option<i64>,
    /// Maximum number of stored events for the initial query.
    pub limit: Option<u64>,
    /// NIP-50 search query, including any search extensions.
    pub search: Option<String>,
}

/// The name of a single-letter tag condition in a [`Filter`]: one ASCII
/// letter, so every filter encodes to `#x` fields that parsing accepts.
///
/// ```
/// use nostrwire::{Filter, TagName};
///
/// let mut filter = Filter::default();
/// filter.tags.insert("t".parse().unwrap(), ["rust".into()].into());
/// filter.tags.insert(TagName::new("e").unwrap(), ["ab".into()].into());
/// assert_eq!(filter.to_json(), r##"{"#e":["ab"],"#t":["rust"]}"##);
/// for invalid in ["ab", "#t", "1", ""] {
///     assert!(TagName::new(invalid).is_err());
///     assert!(invalid.parse::<TagName>().is_err());
/// }
/// ```
///
/// A tag name is not a string:
///
/// ```compile_fail,E0308
/// let mut filter = nostrwire::Filter::default();
/// filter.tags.insert("ab".to_owned(), ["x".to_owned()].into());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TagName(u8);

impl TagName {
    /// Check that `name` is one ASCII letter. Otherwise return
    /// [`ParseError::InvalidTagName`]. Parsing a filter ignores a `#` field
    /// whose name this rejects, as it ignores other unknown fields.
    pub fn new(name: &str) -> Result<Self, ParseError> {
        match name.as_bytes() {
            &[letter] if letter.is_ascii_alphabetic() => Ok(Self(letter)),
            _ => Err(ParseError::InvalidTagName),
        }
    }

    /// The name as a one-letter string.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(core::slice::from_ref(&self.0)).expect("an ASCII letter")
    }
}

impl core::str::FromStr for TagName {
    type Err = ParseError;

    /// Check the name as [`TagName::new`] does.
    fn from_str(name: &str) -> Result<Self, ParseError> {
        Self::new(name)
    }
}

impl fmt::Display for TagName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The filters of a `REQ` or `COUNT`: at least one, as NIP-01 requires.
///
/// One filter converts with `into`, and [`Filters::new`] takes a first filter
/// and any others, so neither can be empty. [`Filters::try_from`] checks a
/// list built at run time:
///
/// ```
/// use nostrwire::{ClientMessage, Filter, Filters, SubscriptionId};
///
/// let id = SubscriptionId::new("q").unwrap();
/// let req = ClientMessage::req(id.clone(), Filter::default());
/// assert_eq!(req.to_json(), r#"["REQ","q",{}]"#);
/// let both = Filters::new(Filter::default(), [Filter::default()]);
/// assert_eq!(ClientMessage::req(id, both).to_json(), r#"["REQ","q",{},{}]"#);
/// assert_eq!(Filters::try_from(vec![Filter::default()]).unwrap().len(), 1);
/// assert!(Filters::try_from(Vec::new()).is_err());
/// ```
///
/// A list of filters is not `Filters`, because it may be empty:
///
/// ```compile_fail,E0277
/// use nostrwire::{ClientMessage, Filter, SubscriptionId};
///
/// let id = SubscriptionId::new("q").unwrap();
/// let req = ClientMessage::req(id, Vec::<Filter>::new());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filters(Vec<Filter>);

impl Filters {
    /// The filter `first` followed by `rest`.
    pub fn new(first: Filter, rest: impl IntoIterator<Item = Filter>) -> Self {
        Self(core::iter::once(first).chain(rest).collect())
    }

    /// Whether any filter matches the event, as for a `REQ`.
    pub fn matches(&self, event: &Event) -> bool {
        self.0.iter().any(|filter| filter.matches(event))
    }

    /// Encode the filters as a JSON array, such as storage takes for a query.
    ///
    /// ```
    /// use nostrwire::{Filter, Filters};
    ///
    /// let mut filters = Filters::new(Filter::default(), [Filter::default()]);
    /// // Filters can be changed in place, but not removed.
    /// for filter in filters.iter_mut() {
    ///     filter.limit = Some(filter.limit.unwrap_or(100).min(500));
    /// }
    /// let json = filters.to_json();
    /// assert_eq!(json, r#"[{"limit":100},{"limit":100}]"#);
    /// assert_eq!(Filters::from_json(&json), Ok(filters));
    /// ```
    pub fn to_json(&self) -> String {
        let mut out = String::from("[");
        for (i, filter) in self.0.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            filter.write_json(&mut out);
        }
        out.push(']');
        out
    }

    /// Decode a JSON array of filters. An empty array returns
    /// [`ParseError::NoFilters`], as a request without filters does.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        json::parse(text)?
            .array()?
            .iter()
            .map(Filter::from_value)
            .collect::<json::Result<Vec<_>>>()
            .and_then(Self::try_from)
    }
}

impl From<Filter> for Filters {
    /// Take one filter.
    fn from(filter: Filter) -> Self {
        Self(vec![filter])
    }
}

impl TryFrom<Vec<Filter>> for Filters {
    type Error = ParseError;

    /// Take a non-empty list. An empty one returns [`ParseError::NoFilters`],
    /// as parsing a request without filters does.
    fn try_from(filters: Vec<Filter>) -> Result<Self, ParseError> {
        if filters.is_empty() {
            return Err(ParseError::NoFilters);
        }
        Ok(Self(filters))
    }
}

impl Deref for Filters {
    type Target = [Filter];

    fn deref(&self) -> &[Filter] {
        &self.0
    }
}

// A slice cannot change its length, so the filters stay non-empty.
impl core::ops::DerefMut for Filters {
    fn deref_mut(&mut self) -> &mut [Filter] {
        &mut self.0
    }
}

impl IntoIterator for Filters {
    type Item = Filter;
    type IntoIter = alloc::vec::IntoIter<Filter>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a Filters {
    type Item = &'a Filter;
    type IntoIter = core::slice::Iter<'a, Filter>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

fn parse_set<'a, T: Ord>(
    value: &Value<'a>,
    element: impl Fn(&Value<'a>) -> json::Result<T>,
) -> json::Result<BTreeSet<T>> {
    value.array()?.iter().map(element).collect()
}

impl Filter {
    /// Check the NIP-01 conditions: `ids`, `authors`, `kinds`, `since`,
    /// `until` and single-letter tag values, where an event matches a tag
    /// condition when any of its tags has that name and its first value is
    /// in the set.
    ///
    /// This ignores `limit`, which applies to the initial query, and `search`,
    /// whose interpretation NIP-50 leaves to the relay. Check `search`
    /// separately when the relay supports it.
    pub fn matches(&self, event: &Event) -> bool {
        // Whether a tag of the event has this name and an accepted first value.
        let tagged = |name: &str, accept: &dyn Fn(&str) -> bool| {
            event.tags.iter().any(|tag| {
                tag.name() == name && tag.values().first().is_some_and(|value| accept(value))
            })
        };
        self.ids.as_ref().is_none_or(|ids| ids.contains(&event.id))
            && self
                .authors
                .as_ref()
                .is_none_or(|authors| authors.contains(&event.pubkey))
            && self
                .kinds
                .as_ref()
                .is_none_or(|kinds| kinds.contains(&event.kind))
            && self.since.is_none_or(|since| event.created_at >= since)
            && self.until.is_none_or(|until| event.created_at <= until)
            && self
                .tags
                .iter()
                .all(|(name, values)| tagged(name.as_str(), &|value| values.contains(value)))
    }

    /// Encode the filter as a NIP-01 JSON object, with tag conditions as
    /// `"#x":[...]` fields.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Decode a NIP-01 JSON filter object, as found in a `REQ`. Fields that
    /// NIP-01 and NIP-50 do not define, including `#` fields whose name is not
    /// one ASCII letter, are ignored with their values, because clients send
    /// extensions that a relay may not know.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        Self::from_value(&json::parse(text)?)
    }

    pub(crate) fn write_json(&self, out: &mut String) {
        let mut first = true;
        let mut field = |out: &mut String, name: &str| {
            out.push(if core::mem::take(&mut first) {
                '{'
            } else {
                ','
            });
            quote(out, name);
            out.push(':');
        };
        let hex_list = |out: &mut String, set: &BTreeSet<[u8; 32]>| {
            out.push('[');
            for (i, bytes) in set.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write!(out, "\"{}\"", Hex(bytes)).unwrap();
            }
            out.push(']');
        };
        if let Some(ids) = &self.ids {
            field(out, "ids");
            hex_list(out, ids);
        }
        if let Some(authors) = &self.authors {
            field(out, "authors");
            hex_list(out, authors);
        }
        if let Some(kinds) = &self.kinds {
            field(out, "kinds");
            out.push('[');
            for (i, kind) in kinds.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write!(out, "{kind}").unwrap();
            }
            out.push(']');
        }
        for (name, values) in &self.tags {
            field(out, &format!("#{name}"));
            write_strings(out, values);
        }
        for (name, value) in [("since", self.since), ("until", self.until)] {
            if let Some(value) = value {
                field(out, name);
                write!(out, "{value}").unwrap();
            }
        }
        if let Some(limit) = self.limit {
            field(out, "limit");
            write!(out, "{limit}").unwrap();
        }
        if let Some(search) = &self.search {
            field(out, "search");
            quote(out, search);
        }
        if first {
            out.push('{');
        }
        out.push('}');
    }

    fn from_value(value: &Value) -> json::Result<Self> {
        let mut filter = Self::default();
        for (name, value) in value.object()? {
            match name.as_ref() {
                "ids" => filter.ids = Some(parse_set(value, parse_hex)?),
                "authors" => filter.authors = Some(parse_set(value, parse_hex)?),
                "kinds" => filter.kinds = Some(parse_set(value, Value::integer)?),
                "since" => filter.since = Some(value.integer()?),
                "until" => filter.until = Some(value.integer()?),
                "limit" => filter.limit = Some(value.integer()?),
                "search" => filter.search = Some(value.string()?.to_owned()),
                _ => {
                    let Some(Ok(name)) = name.strip_prefix('#').map(TagName::new) else {
                        continue;
                    };
                    let values = parse_set(value, |v| v.string().map(str::to_owned))?;
                    filter.tags.insert(name, values);
                }
            }
        }
        Ok(filter)
    }
}
