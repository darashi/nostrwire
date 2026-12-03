use crate::prelude::*;
mod client_message;
mod relay_message;

pub use client_message::ClientMessage;
pub use relay_message::RelayMessage;

use crate::ParseError;
use crate::crypto::{Hex, sha256, unhex, unhex_bytes, verify};
use crate::json::{self, Value, quote};
use alloc::collections::{BTreeMap, BTreeSet};
use core::fmt::Write;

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
    /// Tags. Each tag must have at least one element. [`Event::to_json`]
    /// writes an empty tag as `[]`, but parsing rejects it with
    /// [`ParseError::EmptyTag`] and [`Event::verify`] returns false.
    pub tags: Vec<Vec<String>>,
    /// Arbitrary content.
    pub content: String,
    /// BIP-340 Schnorr signature of `id`.
    pub sig: [u8; 64],
}

// Subscription IDs and other strings of relay messages, which the client
// accepts as the relay sent them.
fn string(value: &Value) -> json::Result<String> {
    value.string().map(str::to_owned)
}

fn negentropy_bytes(value: &Value) -> json::Result<Vec<u8>> {
    let hex = value.string()?;
    if hex.is_empty() {
        return Err(ParseError::Shape(
            "expected a non-empty hex-encoded Negentropy message",
        ));
    }
    unhex_bytes(hex).ok_or(ParseError::Shape("invalid hex-encoded Negentropy message"))
}

fn parse_hex<const N: usize>(value: &Value) -> json::Result<[u8; N]> {
    unhex(value.string()?).ok_or(ParseError::InvalidHex)
}

fn write_tags(out: &mut String, tags: &[Vec<String>]) {
    out.push('[');
    for (i, tag) in tags.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write_strings(out, tag);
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
                let tag = tag.array()?;
                if tag.is_empty() {
                    return Err(ParseError::EmptyTag);
                }
                tag.iter().map(|v| v.string().map(str::to_owned)).collect()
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
        let mut out = format!(
            "[0,\"{}\",{},{},",
            Hex(&self.pubkey),
            self.created_at,
            self.kind
        );
        write_tags(&mut out, &self.tags);
        out.push(',');
        quote(&mut out, &self.content);
        out.push(']');
        sha256(out.as_bytes())
    }

    /// Check that every tag is non-empty, the ID matches the content, and the
    /// signature is valid for the ID and public key.
    pub fn verify(&self) -> bool {
        !self.tags.iter().any(Vec::is_empty)
            && self.computed_id() == self.id
            && verify(&self.pubkey, &self.id, &self.sig)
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
    /// Single-letter tag names, without `#`, to accepted values.
    pub tags: BTreeMap<String, BTreeSet<String>>,
    /// Earliest accepted created_at, inclusive.
    pub since: Option<i64>,
    /// Latest accepted created_at, inclusive.
    pub until: Option<i64>,
    /// Maximum number of stored events for the initial query.
    pub limit: Option<u64>,
    /// NIP-50 search query, including any search extensions.
    pub search: Option<String>,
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
            && self.tags.iter().all(|(name, values)| {
                event.tags.iter().any(|tag| {
                    tag.first() == Some(name)
                        && tag.get(1).is_some_and(|value| values.contains(value))
                })
            })
    }

    /// Encode the filter as a NIP-01 JSON object, with tag conditions as
    /// `"#x":[...]` fields.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Decode a NIP-01 JSON filter object, as found in a `REQ`. Unknown fields
    /// return [`ParseError::UnknownFilterField`].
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
                _ if matches!(name.as_bytes(), [b'#', b'a'..=b'z' | b'A'..=b'Z']) => {
                    let values = parse_set(value, |v| {
                        let s = v.string()?;
                        if matches!(name.as_ref(), "#p" | "#e") && unhex::<32>(s).is_none() {
                            return Err(ParseError::InvalidHex);
                        }
                        Ok(s.to_owned())
                    })?;
                    filter.tags.insert(name[1..].to_owned(), values);
                }
                _ => return Err(ParseError::UnknownFilterField),
            }
        }
        Ok(filter)
    }
}
