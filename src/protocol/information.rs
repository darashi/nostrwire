use super::{read_hex, read_string};
use crate::ParseError;
use crate::crypto::Hex;
use crate::json::{self, Parser, Seen, quote};
use crate::prelude::*;
use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::{Display, Write};
use core::str::FromStr;

/// A NIP-11 relay information document, which a relay serves over HTTP to
/// describe itself and a client reads before it connects.
///
/// Every field is optional. A field that is `None`, an empty
/// `supported_nips` and an empty `limitation` or `fees` are left out of the
/// JSON. The public keys are bytes, so a document built with this type writes
/// them as 64 lowercase hex digits. URLs and other text are not checked.
///
/// ```
/// use nostrwire::{RawJson, RelayInformation};
///
/// let mut information = RelayInformation::default();
/// information.name = Some("example".into());
/// information.supported_nips = [1, 11].into();
/// information.limitation.max_limit = Some(500);
/// information
///     .extra
///     .insert("relay_countries".parse().unwrap(), RawJson::new(r#"["JP"]"#).unwrap());
/// let json = information.to_json();
/// assert_eq!(
///     json,
///     r#"{"name":"example","supported_nips":[1,11],"limitation":{"max_limit":500},"relay_countries":["JP"]}"#
/// );
/// assert_eq!(RelayInformation::from_json(&json), Ok(information));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayInformation {
    /// The relay's name, which NIP-11 asks to keep under 30 characters.
    pub name: Option<String>,
    /// Plain text about the relay, with paragraphs separated by two newlines.
    pub description: Option<String>,
    /// A link to a banner image.
    pub banner: Option<String>,
    /// A link to a square icon image.
    pub icon: Option<String>,
    /// The public key of the administrative contact, for direct messages.
    pub pubkey: Option<[u8; 32]>,
    /// The relay's own public key, written as the `self` field.
    pub self_pubkey: Option<[u8; 32]>,
    /// Another administrative contact, such as a `mailto:` or `https:` URI.
    pub contact: Option<String>,
    /// The NIPs the relay implements.
    pub supported_nips: BTreeSet<u16>,
    /// The relay software, which NIP-11 asks to be the URL of its homepage.
    pub software: Option<String>,
    /// The software version, such as a version number or a commit.
    pub version: Option<String>,
    /// A link to the terms of service.
    pub terms_of_service: Option<String>,
    /// A link where users pay the relay.
    pub payments_url: Option<String>,
    /// The limits the relay places on clients.
    pub limitation: Limitation,
    /// The fees the relay charges.
    pub fees: Fees,
    /// Unknown top-level members such as `relay_countries`. Parsing rejects
    /// duplicate top-level names and drops unknown members inside `limitation`,
    /// `fees` or a fee. Encoding writes the extra members in key order after
    /// the dedicated fields.
    pub extra: BTreeMap<RelayInformationExtraName, RawJson>,
}

extra_name! {
    /// A key in [`RelayInformation::extra`]. The document reserves the JSON
    /// names of its dedicated fields, including `self` for
    /// [`RelayInformation::self_pubkey`]. The map accepts `&str` for lookups.
    ///
    /// ```
    /// use nostrwire::{RawJson, RelayInformation, RelayInformationExtraName};
    ///
    /// let mut info = RelayInformation::default();
    /// let key = RelayInformationExtraName::new("region").unwrap();
    /// info.extra.insert(key, RawJson::new(r#""JP""#).unwrap());
    /// assert_eq!(info.extra["region"].as_str(), r#""JP""#);
    /// assert!(RelayInformationExtraName::new("name").is_err());
    /// ```
    ///
    /// Each key belongs to its object type. For example, `name` is a valid
    /// filter extension and a dedicated field in a relay information document.
    ///
    /// ```compile_fail,E0308
    /// let mut info = nostrwire::RelayInformation::default();
    /// let key = nostrwire::FilterExtraName::new("name").unwrap();
    /// info.extra.insert(key, nostrwire::RawJson::new("1").unwrap());
    /// ```
    RelayInformationExtraName, field
}

#[derive(Clone, Copy)]
enum Field {
    Name,
    Description,
    Banner,
    Icon,
    Pubkey,
    SelfPubkey,
    Contact,
    SupportedNips,
    Software,
    Version,
    TermsOfService,
    PaymentsUrl,
    Limitation,
    Fees,
}

fn field(name: &str) -> Option<Field> {
    Some(match name {
        "name" => Field::Name,
        "description" => Field::Description,
        "banner" => Field::Banner,
        "icon" => Field::Icon,
        "pubkey" => Field::Pubkey,
        "self" => Field::SelfPubkey,
        "contact" => Field::Contact,
        "supported_nips" => Field::SupportedNips,
        "software" => Field::Software,
        "version" => Field::Version,
        "terms_of_service" => Field::TermsOfService,
        "payments_url" => Field::PaymentsUrl,
        "limitation" => Field::Limitation,
        "fees" => Field::Fees,
        _ => return None,
    })
}

/// The limits that a relay places on clients, the `limitation` object of a
/// NIP-11 document. A request that exceeds them may be rejected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Limitation {
    /// The longest incoming message the relay decodes, in bytes of JSON.
    pub max_message_length: Option<u64>,
    /// The most subscriptions active on one connection.
    pub max_subscriptions: Option<u64>,
    /// The longest subscription ID.
    pub max_subid_length: Option<u64>,
    /// The `limit` value the relay clamps each filter's to.
    pub max_limit: Option<u64>,
    /// The most tags an event may have.
    pub max_event_tags: Option<u64>,
    /// The most characters an event's `content` may have.
    pub max_content_length: Option<u64>,
    /// The NIP-13 proof of work that new events need.
    pub min_pow_difficulty: Option<u64>,
    /// Whether the relay requires NIP-42 authentication before anything else.
    pub auth_required: Option<bool>,
    /// Whether the relay requires payment before anything else.
    pub payment_required: Option<bool>,
    /// Whether the relay accepts events only under conditions that users are
    /// expected to know, such as a list of allowed keys.
    pub restricted_writes: Option<bool>,
    /// How far in the past an event's `created_at` may be, in seconds.
    pub created_at_lower_limit: Option<u64>,
    /// How far in the future an event's `created_at` may be, in seconds.
    pub created_at_upper_limit: Option<u64>,
    /// The number of events returned for a filter without a `limit`.
    pub default_limit: Option<u64>,
}

/// The fees that a relay charges, the `fees` object of a NIP-11 document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fees {
    /// Fees to be admitted to the relay.
    pub admission: Vec<Fee>,
    /// Fees for a period of use, each with its `period`.
    pub subscription: Vec<Fee>,
    /// Fees to publish events, each with the `kinds` it applies to.
    pub publication: Vec<Fee>,
}

/// One fee of a NIP-11 document.
///
/// ```
/// use nostrwire::{Fee, RelayInformation};
///
/// let mut information = RelayInformation::default();
/// let mut monthly = Fee::new(5_000_000, "msats");
/// monthly.period = Some(2_592_000);
/// information.fees.subscription.push(monthly);
/// assert_eq!(
///     information.to_json(),
///     r#"{"fees":{"subscription":[{"amount":5000000,"unit":"msats","period":2592000}]}}"#
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fee {
    /// The amount, in `unit`.
    pub amount: u64,
    /// The unit of `amount`, such as `msats`.
    pub unit: String,
    /// The period a subscription fee pays for, in seconds.
    pub period: Option<u64>,
    /// The event kinds a publication fee applies to.
    pub kinds: Option<BTreeSet<u16>>,
}

impl Fee {
    /// A fee of `amount` in `unit`, without a period or kinds.
    pub fn new(amount: u64, unit: impl Into<String>) -> Self {
        Self {
            amount,
            unit: unit.into(),
            period: None,
            kinds: None,
        }
    }
}

/// One JSON value kept as text, such as a [`RelayInformation`] member that the
/// type does not model.
///
/// The text is checked when the value is built, so a document with such
/// members still encodes to JSON that parses. Values compare as written.
///
/// ```
/// use nostrwire::RawJson;
///
/// let countries = RawJson::new(r#" ["JP", "US"] "#).unwrap();
/// assert_eq!(countries.as_str(), r#"["JP", "US"]"#);
/// for invalid in ["", r#"["JP""#, "1 2", "JP"] {
///     assert!(RawJson::new(invalid).is_err());
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawJson(pub(crate) String);

impl RawJson {
    /// Check that `text` is one JSON value and keep it without surrounding
    /// whitespace. Otherwise return the [`ParseError`] that names the problem.
    pub fn new(text: &str) -> Result<Self, ParseError> {
        // Checked as the value of a document member, one level deeper than
        // alone.
        let mut parser = Parser::new(text);
        let value = parser.raw(1)?;
        parser.end()?;
        Ok(Self(value.to_owned()))
    }

    /// The JSON text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// Writes the members of a JSON object.
struct Object<'a> {
    out: &'a mut String,
    empty: bool,
}

impl<'a> Object<'a> {
    fn open(out: &'a mut String) -> Self {
        Self { out, empty: true }
    }

    // Writes a member's name and returns the output for its value.
    fn name(&mut self, name: &str) -> &mut String {
        let first = core::mem::take(&mut self.empty);
        self.out.push(if first { '{' } else { ',' });
        quote(self.out, name);
        self.out.push(':');
        self.out
    }

    fn string(&mut self, name: &str, value: &Option<String>) {
        if let Some(value) = value {
            quote(self.name(name), value);
        }
    }

    // A number or a boolean, whose Display text is its JSON.
    fn literal(&mut self, name: &str, value: Option<impl Display>) {
        if let Some(value) = value {
            write!(self.name(name), "{value}").unwrap();
        }
    }

    fn key(&mut self, name: &str, key: &Option<[u8; 32]>) {
        if let Some(key) = key {
            write!(self.name(name), "\"{}\"", Hex(key)).unwrap();
        }
    }

    fn numbers(&mut self, name: &str, numbers: &BTreeSet<u16>) {
        let out = self.name(name);
        out.push('[');
        for (i, number) in numbers.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            write!(out, "{number}").unwrap();
        }
        out.push(']');
    }

    fn close(self) {
        if self.empty {
            self.out.push('{');
        }
        self.out.push('}');
    }
}

// A value of the wrong type reads as None, and so does an array element. The
// error is a syntax error.
fn text(parser: &mut Parser<'_>, depth: u8) -> json::Result<Option<String>> {
    parser.lenient(depth, read_string)
}

fn integer<T: FromStr>(parser: &mut Parser<'_>, depth: u8) -> json::Result<Option<T>> {
    parser.lenient(depth, Parser::integer::<_, 1>)
}

fn flag(parser: &mut Parser<'_>, depth: u8) -> json::Result<Option<bool>> {
    parser.lenient(depth, Parser::boolean)
}

fn integers(parser: &mut Parser<'_>, depth: u8) -> json::Result<Option<BTreeSet<u16>>> {
    parser.lenient(depth, |p| {
        let mut set = BTreeSet::new();
        p.array(|p| {
            set.extend(integer::<u16>(p, depth + 1)?);
            Ok(())
        })?;
        Ok(set)
    })
}

impl RelayInformation {
    /// Encode the document as a JSON object, as a relay serves it.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let mut object = Object::open(&mut out);
        object.string("name", &self.name);
        object.string("description", &self.description);
        object.string("banner", &self.banner);
        object.string("icon", &self.icon);
        object.key("pubkey", &self.pubkey);
        object.key("self", &self.self_pubkey);
        object.string("contact", &self.contact);
        if !self.supported_nips.is_empty() {
            object.numbers("supported_nips", &self.supported_nips);
        }
        object.string("software", &self.software);
        object.string("version", &self.version);
        object.string("terms_of_service", &self.terms_of_service);
        object.string("payments_url", &self.payments_url);
        if self.limitation != Limitation::default() {
            self.limitation.write_json(object.name("limitation"));
        }
        if self.fees != Fees::default() {
            self.fees.write_json(object.name("fees"));
        }
        for (name, value) in &self.extra {
            object.name(name.as_str()).push_str(value.as_str());
        }
        object.close();
        out
    }

    /// Decode a NIP-11 document, such as the body a relay returns for a
    /// request with `Accept: application/nostr+json`.
    ///
    /// Relays write these documents in many ways, and NIP-11 has clients
    /// ignore what they do not understand, so parsing is lenient. A field with
    /// the wrong type reads as absent: a number for `name`, a key that is not
    /// 64 lowercase hex digits, or a string for a limit. An array keeps the
    /// elements of the right type, and a fee needs an integer `amount` and a
    /// string `unit`. Members of the document that the type does not model go
    /// to `extra`; those inside `limitation`, `fees` or a fee are dropped.
    /// The error is for text that is not one JSON object, such as an HTML
    /// page, a document that repeats a member, nesting deeper than 32 levels,
    /// and an escaped surrogate without its pair, which a Rust string cannot
    /// hold. Inside `limitation`, `fees` or a fee, a repeated field is an
    /// error too, while a repeated member that is dropped is not.
    ///
    /// ```
    /// use nostrwire::RelayInformation;
    ///
    /// let json = r#"{"name":7,"supported_nips":[1,"11",42],"posting_policy":"https://x"}"#;
    /// let information = RelayInformation::from_json(json).unwrap();
    /// assert_eq!(information.name, None);
    /// assert_eq!(information.supported_nips, [1, 42].into());
    /// assert_eq!(information.extra["posting_policy"].as_str(), r#""https://x""#);
    /// assert!(RelayInformation::from_json("<html></html>").is_err());
    /// ```
    pub fn from_json(json: &str) -> Result<Self, ParseError> {
        let mut parser = Parser::new(json);
        parser.space();
        if parser.peek(0) != Some(b'{') {
            return Err(ParseError::Json("expected an object"));
        }
        let mut information = Self::default();
        let mut seen = Seen::default();
        parser.object(Parser::string, |p, name| {
            let info = &mut information;
            let Some(field) = field(&name) else {
                let name = RelayInformationExtraName(name.into_owned());
                let value = RawJson(p.raw(1)?.to_owned());
                return match info.extra.insert(name, value) {
                    Some(_) => Err(json::DUPLICATE),
                    None => Ok(()),
                };
            };
            seen.insert(field as u32)?;
            match field {
                Field::Name => info.name = text(p, 1)?,
                Field::Description => info.description = text(p, 1)?,
                Field::Banner => info.banner = text(p, 1)?,
                Field::Icon => info.icon = text(p, 1)?,
                Field::Pubkey => info.pubkey = p.lenient(1, read_hex)?,
                Field::SelfPubkey => info.self_pubkey = p.lenient(1, read_hex)?,
                Field::Contact => info.contact = text(p, 1)?,
                Field::SupportedNips => info.supported_nips = integers(p, 1)?.unwrap_or_default(),
                Field::Software => info.software = text(p, 1)?,
                Field::Version => info.version = text(p, 1)?,
                Field::TermsOfService => info.terms_of_service = text(p, 1)?,
                Field::PaymentsUrl => info.payments_url = text(p, 1)?,
                Field::Limitation => {
                    info.limitation = p
                        .lenient(1, |p| Limitation::read(p, 1))?
                        .unwrap_or_default();
                }
                Field::Fees => info.fees = p.lenient(1, |p| Fees::read(p, 1))?.unwrap_or_default(),
            }
            Ok(())
        })?;
        parser.end()?;
        Ok(information)
    }
}

impl Limitation {
    fn write_json(&self, out: &mut String) {
        let mut object = Object::open(out);
        object.literal("max_message_length", self.max_message_length);
        object.literal("max_subscriptions", self.max_subscriptions);
        object.literal("max_subid_length", self.max_subid_length);
        object.literal("max_limit", self.max_limit);
        object.literal("max_event_tags", self.max_event_tags);
        object.literal("max_content_length", self.max_content_length);
        object.literal("min_pow_difficulty", self.min_pow_difficulty);
        object.literal("auth_required", self.auth_required);
        object.literal("payment_required", self.payment_required);
        object.literal("restricted_writes", self.restricted_writes);
        object.literal("created_at_lower_limit", self.created_at_lower_limit);
        object.literal("created_at_upper_limit", self.created_at_upper_limit);
        object.literal("default_limit", self.default_limit);
        object.close();
    }

    fn read(parser: &mut Parser<'_>, depth: u8) -> json::Result<Self> {
        let mut limitation = Self::default();
        let mut seen = Seen::default();
        let depth = depth + 1;
        parser.object(Parser::string, |p, name| {
            let l = &mut limitation;
            match &*name {
                "max_message_length" => {
                    seen.set(0, &mut l.max_message_length, || integer(p, depth))
                }
                "max_subscriptions" => seen.set(1, &mut l.max_subscriptions, || integer(p, depth)),
                "max_subid_length" => seen.set(2, &mut l.max_subid_length, || integer(p, depth)),
                "max_limit" => seen.set(3, &mut l.max_limit, || integer(p, depth)),
                "max_event_tags" => seen.set(4, &mut l.max_event_tags, || integer(p, depth)),
                "max_content_length" => {
                    seen.set(5, &mut l.max_content_length, || integer(p, depth))
                }
                "min_pow_difficulty" => {
                    seen.set(6, &mut l.min_pow_difficulty, || integer(p, depth))
                }
                "auth_required" => seen.set(7, &mut l.auth_required, || flag(p, depth)),
                "payment_required" => seen.set(8, &mut l.payment_required, || flag(p, depth)),
                "restricted_writes" => seen.set(9, &mut l.restricted_writes, || flag(p, depth)),
                "created_at_lower_limit" => {
                    seen.set(10, &mut l.created_at_lower_limit, || integer(p, depth))
                }
                "created_at_upper_limit" => {
                    seen.set(11, &mut l.created_at_upper_limit, || integer(p, depth))
                }
                "default_limit" => seen.set(12, &mut l.default_limit, || integer(p, depth)),
                _ => p.skip_value(depth),
            }
        })?;
        Ok(limitation)
    }
}

impl Fees {
    fn write_json(&self, out: &mut String) {
        let mut object = Object::open(out);
        for (name, fees) in [
            ("admission", &self.admission),
            ("subscription", &self.subscription),
            ("publication", &self.publication),
        ] {
            if fees.is_empty() {
                continue;
            }
            let out = object.name(name);
            out.push('[');
            for (i, fee) in fees.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                fee.write_json(out);
            }
            out.push(']');
        }
        object.close();
    }

    fn read(parser: &mut Parser<'_>, depth: u8) -> json::Result<Self> {
        let mut fees = Self::default();
        let mut seen = Seen::default();
        let depth = depth + 1;
        // The fees of the right shape in a list of the right type.
        let list = |p: &mut Parser<'_>| -> json::Result<Vec<Fee>> {
            let fees = |p: &mut Parser<'_>| {
                let mut fees = Vec::new();
                p.array(|p| {
                    fees.extend(p.lenient(depth + 1, |p| Fee::read(p, depth + 1))?.flatten());
                    Ok(())
                })?;
                Ok(fees)
            };
            Ok(p.lenient(depth, fees)?.unwrap_or_default())
        };
        parser.object(Parser::string, |p, name| match &*name {
            "admission" => seen.set(0, &mut fees.admission, || list(p)),
            "subscription" => seen.set(1, &mut fees.subscription, || list(p)),
            "publication" => seen.set(2, &mut fees.publication, || list(p)),
            _ => p.skip_value(depth),
        })?;
        Ok(fees)
    }
}

impl Fee {
    fn write_json(&self, out: &mut String) {
        let mut object = Object::open(out);
        if let Some(kinds) = &self.kinds {
            object.numbers("kinds", kinds);
        }
        write!(object.name("amount"), "{}", self.amount).unwrap();
        quote(object.name("unit"), &self.unit);
        object.literal("period", self.period);
        object.close();
    }

    // A fee object nested at `depth`, or None without an `amount` and a
    // `unit` of the right types.
    fn read(parser: &mut Parser<'_>, depth: u8) -> json::Result<Option<Self>> {
        let (mut amount, mut unit, mut period, mut kinds) = (None, None, None, None);
        let mut seen = Seen::default();
        let depth = depth + 1;
        parser.object(Parser::string, |p, name| match &*name {
            "amount" => seen.set(0, &mut amount, || integer(p, depth)),
            "unit" => seen.set(1, &mut unit, || text(p, depth)),
            "period" => seen.set(2, &mut period, || integer(p, depth)),
            "kinds" => seen.set(3, &mut kinds, || integers(p, depth)),
            _ => p.skip_value(depth),
        })?;
        Ok(amount.zip(unit).map(|(amount, unit)| Self {
            amount,
            unit,
            period,
            kinds,
        }))
    }
}
