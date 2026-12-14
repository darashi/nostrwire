use super::{Event, RawJson, SortedSet, read_hex, read_string, write_strings};
use crate::ParseError;
use crate::crypto::Hex;
use crate::json::{self, Parser, Seen, quote};
use crate::prelude::*;
use alloc::collections::BTreeMap;
use core::fmt::{self, Write};
use core::ops::Deref;

/// One event filter. An event matches when it satisfies every condition that
/// is set, apart from `limit`, `search` and `extra`, which
/// [`Filter::matches`] ignores. The default filter matches every event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Event IDs to accept.
    pub ids: Option<SortedSet<[u8; 32]>>,
    /// Author public keys to accept.
    pub authors: Option<SortedSet<[u8; 32]>>,
    /// Kinds to accept.
    pub kinds: Option<SortedSet<u16>>,
    /// Single-letter tag names to accepted values, written as `#x` fields.
    /// The values of `#e` and `#p` are strings too, compared as written, so a
    /// filter from the wild parses even when they are not lowercase hex.
    pub tags: BTreeMap<TagName, SortedSet<String>>,
    /// Earliest accepted created_at, inclusive.
    pub since: Option<i64>,
    /// Latest accepted created_at, inclusive.
    pub until: Option<i64>,
    /// Maximum number of stored events for the initial query.
    pub limit: Option<u64>,
    /// NIP-50 search query, including any search extensions.
    pub search: Option<String>,
    /// Members that NIP-01 and NIP-50 do not define, in the order received,
    /// with their values as written. These include `#` fields whose name is
    /// not one ASCII letter, such as `#ab`, and a member that appears twice
    /// is kept twice. [`Filter::matches`] ignores them. An application may
    /// reject a filter that has any, or pass them on.
    ///
    /// Encoding writes all of them after the other fields, in order.
    /// [`FilterExtraName`] reserves names such as `kinds` and `#t` for their
    /// dedicated fields.
    ///
    /// ```
    /// use nostrwire::{Filter, RawJson};
    ///
    /// let filter = Filter::from_json(r##"{"kinds":[1],"foo":1,"#ab":["x"]}"##).unwrap();
    /// let names: Vec<&str> = filter.extra.iter().map(|(name, _)| name.as_str()).collect();
    /// assert_eq!(names, ["foo", "#ab"]);
    /// assert_eq!(filter.extra[1].1, RawJson::new(r#"["x"]"#).unwrap());
    /// // An application that knows no extensions can refuse the filter.
    /// let check = |filter: &Filter| match filter.extra.first() {
    ///     Some((name, _)) => Err(format!("unsupported field: {name}")),
    ///     None => Ok(()),
    /// };
    /// assert_eq!(check(&filter), Err("unsupported field: foo".into()));
    /// assert_eq!(filter.to_json(), r##"{"kinds":[1],"foo":1,"#ab":["x"]}"##);
    /// ```
    // A Vec rather than a BTreeMap, because a request carries up to 1000
    // filters and a B-tree allocates a node of eleven entries even for one
    // member, nearly doubling what a REQ of filters with one unknown member
    // each allocates.
    pub extra: Vec<(FilterExtraName, RawJson)>,
}

extra_name! {
    /// A name in [`Filter::extra`]. The filter reserves `ids`, `authors`,
    /// `kinds`, `since`, `until`, `limit`, `search` and `#` followed by one
    /// ASCII letter. For example, `#t` belongs in [`Filter::tags`] under
    /// the tag name `t`, while `#topic` is an extra member.
    ///
    /// ```
    /// use nostrwire::{Filter, FilterExtraName, RawJson};
    ///
    /// let mut filter = Filter::default();
    /// filter.extra.push(("region".parse().unwrap(), RawJson::new(r#""JP""#).unwrap()));
    /// assert_eq!(filter.to_json(), r#"{"region":"JP"}"#);
    /// assert!(FilterExtraName::new("kinds").is_err());
    /// assert!(FilterExtraName::new("#t").is_err());
    /// assert!(FilterExtraName::new("#topic").is_ok());
    /// ```
    ///
    /// Each entry in [`Filter::extra`] requires a checked name.
    ///
    /// ```compile_fail,E0308
    /// let mut filter = nostrwire::Filter::default();
    /// let name = String::from("region");
    /// filter.extra.push((name, nostrwire::RawJson::new(r#""JP""#).unwrap()));
    /// ```
    FilterExtraName, field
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
    /// [`ParseError::InvalidTagName`]. Parsing a filter keeps a `#` field
    /// whose name this rejects in [`Filter::extra`], as it keeps other
    /// unknown fields.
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

    // A different number below 52 for each letter.
    fn index(self) -> u32 {
        match self.0 {
            b'A'..=b'Z' => u32::from(self.0 - b'A'),
            _ => u32::from(self.0 - b'a') + 26,
        }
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

/// The filters of a `REQ` or `COUNT`, whose union selects events.
///
/// NIP-01 sets no minimum, so a request may have none. With no filters a
/// request matches nothing: a relay answers such a `REQ` with `EOSE` alone
/// and such a `COUNT` with zero. One filter converts with `into`, and so does
/// a list:
///
/// ```
/// use nostrwire::{ClientMessage, Filter, Filters, SubscriptionId};
///
/// let id = SubscriptionId::new("q").unwrap();
/// let req = ClientMessage::req(id.clone(), Filter::default());
/// assert_eq!(req.to_json(), r#"["REQ","q",{}]"#);
/// let both = vec![Filter::default(), Filter::default()];
/// assert_eq!(ClientMessage::req(id, both).to_json(), r#"["REQ","q",{},{}]"#);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters(Vec<Filter>);

impl Filters {
    /// Whether any filter matches the event, as for a `REQ`.
    pub fn matches(&self, event: &Event) -> bool {
        self.0.iter().any(|filter| filter.matches(event))
    }

    /// Encode the filters as a JSON array, such as storage takes for a query.
    ///
    /// ```
    /// use nostrwire::{Filter, Filters};
    ///
    /// let mut filters = Filters::from(vec![Filter::default(), Filter::default()]);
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

    /// Decode a JSON array of filters, which may be empty.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        json::decode(text, |parser| parser.collect(|p| Filter::read(p, 1))).map(Self)
    }
}

impl From<Filter> for Filters {
    /// Take one filter.
    fn from(filter: Filter) -> Self {
        Self(vec![filter])
    }
}

impl From<Vec<Filter>> for Filters {
    fn from(filters: Vec<Filter>) -> Self {
        Self(filters)
    }
}

impl FromIterator<Filter> for Filters {
    fn from_iter<I: IntoIterator<Item = Filter>>(filters: I) -> Self {
        Self(filters.into_iter().collect())
    }
}

impl Deref for Filters {
    type Target = Vec<Filter>;

    fn deref(&self) -> &Vec<Filter> {
        &self.0
    }
}

impl core::ops::DerefMut for Filters {
    fn deref_mut(&mut self) -> &mut Vec<Filter> {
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

impl Filter {
    /// Check the NIP-01 conditions: `ids`, `authors`, `kinds`, `since`,
    /// `until` and single-letter tag values, where an event matches a tag
    /// condition when any of its tags has that name and its first value is
    /// in the set.
    ///
    /// This ignores `limit`, which applies to the initial query, and `search`,
    /// whose interpretation NIP-50 leaves to the relay. Check `search`
    /// separately when the relay supports it. It also ignores `extra`.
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
    /// `"#x":[...]` fields, followed by the members of [`Filter::extra`].
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Decode a NIP-01 JSON filter object, as found in a `REQ`. Fields that
    /// NIP-01 and NIP-50 do not define, including `#` fields whose name is not
    /// one ASCII letter, are accepted, because clients send extensions that a
    /// relay may not know, and kept in [`Filter::extra`] as written.
    pub fn from_json(text: &str) -> Result<Self, ParseError> {
        json::decode(text, |parser| Self::read(parser, 0))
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
        let hex_list = |out: &mut String, set: &SortedSet<[u8; 32]>| {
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
        for (name, value) in &self.extra {
            field(out, name.as_str());
            out.push_str(value.as_str());
        }
        if first {
            out.push('{');
        }
        out.push('}');
    }

    // The filter object at the parser, nested at `depth`.
    pub(super) fn read(parser: &mut Parser<'_>, depth: u8) -> json::Result<Self> {
        let mut filter = Self::default();
        let mut seen = Seen::default();
        let depth = depth + 1;
        let keys = |p: &mut Parser<'_>| {
            let keys: Vec<[u8; 32]> = p.collect(read_hex)?;
            Ok(Some(keys.into()))
        };
        parser.object(Parser::string, |p, name| {
            let f = &mut filter;
            match field(&name) {
                Some(Field::Ids) => seen.set(0, &mut f.ids, || keys(p)),
                Some(Field::Authors) => seen.set(1, &mut f.authors, || keys(p)),
                Some(Field::Kinds) => seen.set(2, &mut f.kinds, || {
                    let kinds: Vec<u16> = p.collect(Parser::integer::<u16, 1>)?;
                    Ok(Some(kinds.into()))
                }),
                Some(Field::Since) => seen.set(3, &mut f.since, || p.integer::<_, 10>().map(Some)),
                Some(Field::Until) => seen.set(4, &mut f.until, || p.integer::<_, 10>().map(Some)),
                Some(Field::Limit) => seen.set(5, &mut f.limit, || p.integer::<_, 3>().map(Some)),
                Some(Field::Search) => seen.set(6, &mut f.search, || read_string(p).map(Some)),
                Some(Field::Tag(tag)) => {
                    seen.insert(7 + tag.index())?;
                    let values: Vec<String> = p.collect(read_string)?;
                    f.tags.insert(tag, values.into());
                    Ok(())
                }
                None => {
                    let value = RawJson(p.raw(depth)?.to_owned());
                    f.extra.push((FilterExtraName(name.into_owned()), value));
                    Ok(())
                }
            }
        })?;
        Ok(filter)
    }
}

enum Field {
    Ids,
    Authors,
    Kinds,
    Since,
    Until,
    Limit,
    Search,
    Tag(TagName),
}

fn field(name: &str) -> Option<Field> {
    Some(match name {
        "ids" => Field::Ids,
        "authors" => Field::Authors,
        "kinds" => Field::Kinds,
        "since" => Field::Since,
        "until" => Field::Until,
        "limit" => Field::Limit,
        "search" => Field::Search,
        _ => Field::Tag(TagName::new(name.strip_prefix('#')?).ok()?),
    })
}
