use crate::ParseError;
use crate::prelude::*;
use alloc::sync::Arc;
use core::borrow::Borrow;
use core::fmt;
use core::ops::Deref;
use core::str::FromStr;

/// A NIP-01 subscription ID: a non-empty string of at most 64 characters,
/// counted as Unicode scalar values. NIP-01 does not say how to count, so a
/// peer that counts bytes may refuse a long non-ASCII ID.
///
/// NIP-01 sets the limit for `REQ`. nostrwire applies it to the IDs of
/// `COUNT` requests and NIP-77 sessions too, which set no limit of their own;
/// NIP-77 keeps its session IDs apart from `REQ` IDs. A relay echoes the ID
/// it received into its replies without checking it again, and a client
/// checks a literal ID once:
///
/// ```
/// use nostrwire::{ClientMessage, Filter, RelayMessage, SubscriptionId};
///
/// let id = SubscriptionId::new("notes").unwrap();
/// let req = ClientMessage::req(id.clone(), Filter::default());
/// assert_eq!(req.to_json(), r#"["REQ","notes",{}]"#);
/// assert_eq!(RelayMessage::eose(id).to_json(), r#"["EOSE","notes"]"#);
/// assert!(SubscriptionId::new("").is_err());
/// assert!(SubscriptionId::new("字".repeat(65)).is_err());
/// let parsed: SubscriptionId = "notes".parse().unwrap();
/// assert!(parsed == "notes" && parsed == *"notes" && parsed == String::from("notes"));
/// assert!("notes" == parsed && *"notes" == parsed && String::from("notes") == parsed);
/// assert!("".parse::<SubscriptionId>().is_err());
/// ```
///
/// Cloning it is cheap, so a relay can put it in every `EVENT` it delivers.
/// It compares, orders, hashes and borrows as its `str`, so a
/// `HashMap<SubscriptionId, _>` can also be looked up with a `&str`. A plain
/// string is not an ID:
///
/// ```compile_fail,E0308
/// nostrwire::ClientMessage::close("notes");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriptionId(Arc<str>);

impl SubscriptionId {
    /// Check that `id` is non-empty and at most 64 characters long, as parsing
    /// does for every subscription ID. Otherwise return
    /// [`ParseError::InvalidSubscriptionId`].
    pub fn new(id: impl AsRef<str>) -> Result<Self, ParseError> {
        let id = id.as_ref();
        if id.is_empty() || id.chars().count() > 64 {
            return Err(ParseError::InvalidSubscriptionId);
        }
        Ok(Self(id.into()))
    }

    /// The ID as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for SubscriptionId {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SubscriptionId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SubscriptionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SubscriptionId {
    type Err = ParseError;

    /// Check the ID as [`SubscriptionId::new`] does.
    fn from_str(id: &str) -> Result<Self, ParseError> {
        Self::new(id)
    }
}

impl PartialEq<str> for SubscriptionId {
    fn eq(&self, other: &str) -> bool {
        &*self.0 == other
    }
}

impl PartialEq<&str> for SubscriptionId {
    fn eq(&self, other: &&str) -> bool {
        &*self.0 == *other
    }
}

impl PartialEq<String> for SubscriptionId {
    fn eq(&self, other: &String) -> bool {
        *self.0 == **other
    }
}

impl PartialEq<SubscriptionId> for str {
    fn eq(&self, other: &SubscriptionId) -> bool {
        self == &*other.0
    }
}

impl PartialEq<SubscriptionId> for &str {
    fn eq(&self, other: &SubscriptionId) -> bool {
        *self == &*other.0
    }
}

impl PartialEq<SubscriptionId> for String {
    fn eq(&self, other: &SubscriptionId) -> bool {
        **self == *other.0
    }
}
