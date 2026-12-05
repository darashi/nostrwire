use crate::ParseError;
use crate::crypto::{Hex, unhex};
use crate::json::{self, Value, quote};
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
///     .insert("relay_countries".into(), RawJson::new(r#"["JP"]"#).unwrap());
/// let json = information.to_json();
/// assert_eq!(
///     json,
///     r#"{"name":"example","supported_nips":[1,11],"limitation":{"max_limit":500},"relay_countries":["JP"]}"#
/// );
/// assert_eq!(RelayInformation::from_json(&json), Ok(information));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Members this type does not model, by name, such as `relay_countries` or
    /// `retention` from older relays. Parsing keeps every such member of the
    /// document here, but not those inside `limitation` or `fees`.
    /// Encoding writes them after the other fields, except a member named like
    /// one of them, such as `name`, which is not written: set the field
    /// instead.
    pub extra: BTreeMap<String, RawJson>,
}

// The members that the fields of RelayInformation write.
const FIELDS: [&str; 14] = [
    "name",
    "description",
    "banner",
    "icon",
    "pubkey",
    "self",
    "contact",
    "supported_nips",
    "software",
    "version",
    "terms_of_service",
    "payments_url",
    "limitation",
    "fees",
];

/// The limits that a relay places on clients, the `limitation` object of a
/// NIP-11 document. A request that exceeds them may be rejected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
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
#[non_exhaustive]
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
#[non_exhaustive]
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
pub struct RawJson(String);

impl RawJson {
    /// Check that `text` is one JSON value and keep it without surrounding
    /// whitespace. Otherwise return the [`ParseError`] that names the problem.
    pub fn new(text: &str) -> Result<Self, ParseError> {
        json::member_text(text).map(|text| Self(text.to_owned()))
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

// A field of the wrong type reads as absent, and so does an array element.
fn string(value: &Value) -> Option<String> {
    value.string().ok().map(str::to_owned)
}

fn integers<T: FromStr + Ord>(value: &Value) -> BTreeSet<T> {
    let elements = value.array().unwrap_or_default();
    elements.iter().filter_map(|v| v.integer().ok()).collect()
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
            if !FIELDS.contains(&name.as_str()) {
                object.name(name).push_str(value.as_str());
            }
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
    /// page, an object with a repeated member name, nesting deeper than 32
    /// levels, and an escaped surrogate without its pair, which a Rust string
    /// cannot hold.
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
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        let members = json::members(text)?;
        let field = |name: &str| members.get(name).map(|(value, _)| value);
        let string_of = |name| field(name).and_then(string);
        let key_of = |name| field(name).and_then(|v| unhex(v.string().ok()?));
        Ok(Self {
            name: string_of("name"),
            description: string_of("description"),
            banner: string_of("banner"),
            icon: string_of("icon"),
            pubkey: key_of("pubkey"),
            self_pubkey: key_of("self"),
            contact: string_of("contact"),
            supported_nips: field("supported_nips").map(integers).unwrap_or_default(),
            software: string_of("software"),
            version: string_of("version"),
            terms_of_service: string_of("terms_of_service"),
            payments_url: string_of("payments_url"),
            limitation: field("limitation")
                .map(Limitation::from_value)
                .unwrap_or_default(),
            fees: field("fees").map(Fees::from_value).unwrap_or_default(),
            extra: members
                .iter()
                .filter(|(name, _)| !FIELDS.contains(&name.as_ref()))
                .map(|(name, (_, text))| (name.to_string(), RawJson(text.to_string())))
                .collect(),
        })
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

    fn from_value(value: &Value) -> Self {
        let fields = value.object().ok();
        let field = |name: &str| fields.and_then(|fields| fields.get(name));
        let integer = |name| field(name).and_then(|v| v.integer().ok());
        let flag = |name| field(name).and_then(|v| v.boolean().ok());
        Self {
            max_message_length: integer("max_message_length"),
            max_subscriptions: integer("max_subscriptions"),
            max_subid_length: integer("max_subid_length"),
            max_limit: integer("max_limit"),
            max_event_tags: integer("max_event_tags"),
            max_content_length: integer("max_content_length"),
            min_pow_difficulty: integer("min_pow_difficulty"),
            auth_required: flag("auth_required"),
            payment_required: flag("payment_required"),
            restricted_writes: flag("restricted_writes"),
            created_at_lower_limit: integer("created_at_lower_limit"),
            created_at_upper_limit: integer("created_at_upper_limit"),
            default_limit: integer("default_limit"),
        }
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

    fn from_value(value: &Value) -> Self {
        let fields = value.object().ok();
        let list = |name: &str| {
            let fees = fields.and_then(|fields| fields.get(name)?.array().ok());
            fees.unwrap_or_default()
                .iter()
                .filter_map(Fee::from_value)
                .collect()
        };
        Self {
            admission: list("admission"),
            subscription: list("subscription"),
            publication: list("publication"),
        }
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

    fn from_value(value: &Value) -> Option<Self> {
        let fields = value.object().ok()?;
        let field = |name: &str| fields.get(name);
        Some(Self {
            amount: field("amount")?.integer().ok()?,
            unit: field("unit")?.string().ok()?.to_owned(),
            period: field("period").and_then(|v| v.integer().ok()),
            kinds: field("kinds").filter(|v| v.array().is_ok()).map(integers),
        })
    }
}
