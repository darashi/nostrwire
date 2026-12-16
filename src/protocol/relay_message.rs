use super::{
    Event, NegentropyMessage, SubscriptionId, event_prefix, read_hex, read_negentropy, read_string,
    read_subscription, write_strings,
};
use crate::ParseError;
use crate::crypto::{Hex, unhex_bytes, write_hex};
use crate::json::{self, Parser, Seen, quote};
use crate::prelude::*;
use alloc::sync::Arc;
use core::fmt::Write;

#[derive(Clone, Debug, PartialEq, Eq)]
/// A message from a relay to a client.
#[non_exhaustive]
pub enum RelayMessage {
    /// An event that matches a subscription.
    Event {
        /// The matching subscription ID.
        subscription: SubscriptionId,
        /// The event.
        event: Arc<Event>,
    },
    /// Send a NIP-42 authentication challenge for this connection.
    Auth(String),
    /// The result of a NIP-45 count request.
    Count {
        /// The request ID from the client.
        subscription: SubscriptionId,
        /// Number of matching events.
        count: u64,
        /// Whether the count is an estimate, when indicated by the relay.
        approximate: Option<bool>,
        /// Optional NIP-45 HyperLogLog registers, in index order. Parsing
        /// accepts hex digits in either case, and encoding writes lowercase.
        hll: Option<Box<[u8; 256]>>,
    },
    /// The result of publishing or authenticating with an event.
    Ok {
        /// The published event ID.
        id: [u8; 32],
        /// Whether the relay accepted the event.
        accepted: bool,
        /// A machine-readable prefix and a human-readable reason, or empty.
        message: String,
        /// An optional extra string parameter.
        params: Option<String>,
    },
    /// The end of stored events for a subscription.
    Eose {
        /// The subscription for which stored events have been sent.
        subscription: SubscriptionId,
        /// NIP-67 completeness hints such as `finish`, `more`, or `auth`.
        /// `None` omits the list and `Some(vec![])` sends an empty list. Send
        /// the NIP-42 authentication challenge before sending an `auth` hint.
        hints: Option<Vec<String>>,
    },
    /// The relay ended or refused a subscription.
    Closed {
        /// The subscription ID.
        subscription: SubscriptionId,
        /// A machine-readable prefix and a human-readable reason.
        message: String,
        /// An optional extra string parameter.
        params: Option<String>,
    },
    /// A human-readable message.
    Notice(String),
    /// Reply to a NIP-77 reconciliation message.
    NegMsg {
        /// The reconciliation session ID.
        subscription: SubscriptionId,
        /// The Negentropy message.
        message: NegentropyMessage,
    },
    /// Refuse or terminate a NIP-77 reconciliation session.
    NegErr {
        /// The reconciliation session ID.
        subscription: SubscriptionId,
        /// A machine-readable prefix and a human-readable reason.
        message: String,
        /// Optional maximum number of records for a blocked query.
        max_records: Option<u64>,
    },
}

impl RelayMessage {
    /// An `EVENT` for a subscription. Pass an `Arc<Event>` to share one event
    /// among many subscriptions without copying it.
    pub fn event(subscription: SubscriptionId, event: impl Into<Arc<Event>>) -> Self {
        Self::Event {
            subscription,
            event: event.into(),
        }
    }

    /// Encode an `EVENT` from event JSON as stored, without parsing it.
    /// [`RelayMessage::to_json`] of [`RelayMessage::event`] needs an [`Event`];
    /// this serves storage that keeps events as JSON. The subscription ID is
    /// escaped, but `event_json` is not checked: pass the [`Event::to_json`] of
    /// an event that was parsed before it was stored, not the JSON as
    /// received, whose members, spacing and escapes outside the signed fields
    /// anyone could have changed. Frame the result with
    /// [`relay::Encoder::text`](crate::relay::Encoder::text).
    ///
    /// ```
    /// use nostrwire::{RelayMessage, SubscriptionId};
    ///
    /// let id = SubscriptionId::new("a\"b").unwrap();
    /// let stored = r#"{"id":"..."}"#;
    /// let json = RelayMessage::event_json(&id, stored);
    /// assert_eq!(json, r#"["EVENT","a\"b",{"id":"..."}]"#);
    /// ```
    pub fn event_json(subscription: &SubscriptionId, event_json: &str) -> String {
        let mut out = event_prefix(Some(subscription), event_json.len());
        out.push_str(event_json);
        out.push(']');
        out
    }

    /// An `OK` reply without the optional extra parameter. NIP-01 lets the
    /// message be empty only when the event was accepted; otherwise it is a
    /// machine-readable prefix such as `invalid: ` and a reason.
    pub fn ok(id: [u8; 32], accepted: bool, message: impl Into<String>) -> Self {
        Self::Ok {
            id,
            accepted,
            message: message.into(),
            params: None,
        }
    }

    /// An `EOSE` without NIP-67 hints.
    pub fn eose(subscription: SubscriptionId) -> Self {
        Self::Eose {
            subscription,
            hints: None,
        }
    }

    /// A `CLOSED` reply without the optional extra parameter.
    pub fn closed(subscription: SubscriptionId, message: impl Into<String>) -> Self {
        Self::Closed {
            subscription,
            message: message.into(),
            params: None,
        }
    }

    /// A `NOTICE`.
    pub fn notice(message: impl Into<String>) -> Self {
        Self::Notice(message.into())
    }

    /// A NIP-42 `AUTH` challenge.
    pub fn auth(challenge: impl Into<String>) -> Self {
        Self::Auth(challenge.into())
    }

    /// An exact NIP-45 `COUNT` result, without the estimate flag or registers.
    pub fn count(subscription: SubscriptionId, count: u64) -> Self {
        Self::Count {
            subscription,
            count,
            approximate: None,
            hll: None,
        }
    }

    /// A `NEG-ERR` that ends a NIP-77 session, without a record limit.
    pub fn neg_err(subscription: SubscriptionId, message: impl Into<String>) -> Self {
        Self::NegErr {
            subscription,
            message: message.into(),
            max_records: None,
        }
    }

    /// Decode a relay message, checking its structure, including that each
    /// subscription ID is valid. Use [`Event::verify`] to check the signature
    /// of an event from an untrusted relay. Unknown commands and malformed
    /// messages return a [`ParseError`]. A malformed NIP-67 hint list of an
    /// `EOSE` does not: hints that are not strings are dropped, a list that is
    /// not an array reads as `None`, and elements after the list are ignored.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        // An element stays UNREAD only when the message lacks it, and then
        // the shape is wrong.
        const UNREAD: ParseError = ParseError::Shape("element not read");
        let mut command = Err(ParseError::Shape("empty message"));
        let mut len = 0;
        let (mut subscription, mut event) = (Err(UNREAD), Err(UNREAD));
        let (mut id, mut accepted, mut message) = (Err(UNREAD), Err(UNREAD), Err(UNREAD));
        let (mut params, mut hints, mut max_records) = (None, None, None);
        let (mut count, mut negentropy) = (Err(UNREAD), Err(UNREAD));
        json::decode(text, |parser| {
            parser.array(|p| {
                match (len, command.as_deref()) {
                    (0, _) => command = Ok(p.string()?),
                    (1, Ok("EVENT" | "EOSE" | "CLOSED" | "COUNT" | "NEG-MSG" | "NEG-ERR")) => {
                        subscription = Ok(read_subscription(p)?);
                    }
                    (2, Ok("EVENT")) => event = Ok(Event::read(p, 1)?),
                    (1, Ok("OK")) => id = Ok(read_hex(p)?),
                    (2, Ok("OK")) => accepted = Ok(p.boolean()?),
                    (3, Ok("OK")) | (2, Ok("CLOSED" | "NEG-ERR")) | (1, Ok("NOTICE" | "AUTH")) => {
                        message = Ok(read_string(p)?);
                    }
                    (4, Ok("OK")) | (3, Ok("CLOSED")) => params = Some(read_string(p)?),
                    // NIP-67 has clients ignore unknown hints, and a malformed
                    // hint list must not cost the client its end of stored
                    // events.
                    (2, Ok("EOSE")) => {
                        hints = p.lenient(1, |p| {
                            let mut hints = Vec::new();
                            p.array(|p| {
                                hints.extend(p.lenient(2, read_string)?);
                                Ok(())
                            })?;
                            Ok(hints)
                        })?;
                    }
                    (2, Ok("COUNT")) => count = Ok(read_count(p)?),
                    (2, Ok("NEG-MSG")) => negentropy = Ok(read_negentropy(p)?),
                    // NIP-77 leaves the type open: a number, or a decimal
                    // string like the stringified parameters of NIP-01.
                    (3, Ok("NEG-ERR")) => {
                        max_records = Some(match p.peek(0) {
                            Some(b'"') => p
                                .string()?
                                .parse()
                                .map_err(|_| ParseError::InvalidInteger)?,
                            _ => p.integer::<_, 1>()?,
                        });
                    }
                    _ => p.skip_value(1)?,
                }
                len += 1;
                Ok(())
            })
        })?;
        let command = command?;
        Ok(match (&*command, len - 1) {
            ("EVENT", 2) => Self::Event {
                subscription: subscription?,
                event: Arc::new(event?),
            },
            ("OK", 3 | 4) => Self::Ok {
                id: id?,
                accepted: accepted?,
                message: message?,
                params,
            },
            ("EOSE", 1..) => Self::Eose {
                subscription: subscription?,
                hints,
            },
            ("CLOSED", 2 | 3) => Self::Closed {
                subscription: subscription?,
                message: message?,
                params,
            },
            ("NOTICE", 1) => Self::Notice(message?),
            ("AUTH", 1) => Self::Auth(message?),
            ("COUNT", 2) => {
                let (count, approximate, hll) = count?;
                Self::Count {
                    subscription: subscription?,
                    count,
                    approximate,
                    hll,
                }
            }
            ("NEG-MSG", 2) => Self::NegMsg {
                subscription: subscription?,
                message: negentropy?,
            },
            ("NEG-ERR", 2 | 3) => Self::NegErr {
                subscription: subscription?,
                message: message?,
                max_records,
            },
            _ => {
                return Err(ParseError::Shape(
                    "unknown command or invalid message shape",
                ));
            }
        })
    }

    /// Encode one WebSocket text message. [`RelayMessage::parse`] accepts
    /// every encoded message and decodes it to an equal one. The types do not
    /// check the free text that NIP-01 constrains: the machine-readable prefix
    /// of an `OK` or `CLOSED` message and the form of its parameter.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Event {
                subscription,
                event,
            } => {
                out = event_prefix(Some(subscription), event.json_capacity());
                event.write_json(&mut out);
            }
            Self::Auth(challenge) => {
                out.push_str("[\"AUTH\",");
                quote(&mut out, challenge);
            }
            Self::Count {
                subscription,
                count,
                approximate,
                hll,
            } => {
                out.push_str("[\"COUNT\",");
                quote(&mut out, subscription);
                write!(out, ",{{\"count\":{count}").unwrap();
                if let Some(approximate) = approximate {
                    write!(out, ",\"approximate\":{approximate}").unwrap();
                }
                if let Some(registers) = hll {
                    write!(out, ",\"hll\":\"{}\"", Hex(registers.as_ref())).unwrap();
                }
                out.push('}');
            }
            Self::Ok {
                id,
                accepted,
                message,
                params,
            } => {
                let extra = params.as_ref().map_or(0, |s| s.len() + 3);
                out.reserve(r#"["OK","",false,""]"#.len() + 2 * id.len() + message.len() + extra);
                write!(out, "[\"OK\",\"{}\",{accepted},", Hex(id)).unwrap();
                write_reason(&mut out, message, params.as_deref());
            }
            Self::Eose {
                subscription,
                hints,
            } => {
                out.push_str("[\"EOSE\",");
                quote(&mut out, subscription);
                if let Some(hints) = hints {
                    out.push(',');
                    write_strings(&mut out, hints);
                }
            }
            Self::Closed {
                subscription,
                message,
                params,
            } => {
                out.push_str("[\"CLOSED\",");
                quote(&mut out, subscription);
                out.push(',');
                write_reason(&mut out, message, params.as_deref());
            }
            Self::Notice(message) => {
                out.push_str("[\"NOTICE\",");
                quote(&mut out, message);
            }
            Self::NegMsg {
                subscription,
                message,
            } => {
                out.push_str("[\"NEG-MSG\",");
                quote(&mut out, subscription);
                out.push_str(",\"");
                write_hex(&mut out, message.as_bytes());
                out.push('"');
            }
            Self::NegErr {
                subscription,
                message,
                max_records,
            } => {
                out.push_str("[\"NEG-ERR\",");
                quote(&mut out, subscription);
                out.push(',');
                quote(&mut out, message);
                if let Some(max) = max_records {
                    write!(out, ",{max}").unwrap();
                }
            }
        }
        out.push(']');
        out
    }
}

// The members of a COUNT result object: the count, approximate and hll.
type CountResult = (u64, Option<bool>, Option<Box<[u8; 256]>>);

fn read_count(parser: &mut Parser<'_>) -> json::Result<CountResult> {
    let (mut count, mut approximate, mut hll) = (None, None, None);
    let mut seen = Seen::default();
    parser.object(Parser::string, |p, name| match &*name {
        "count" => seen.set(0, &mut count, || p.integer::<_, 1>().map(Some)),
        "approximate" => seen.set(1, &mut approximate, || p.boolean().map(Some)),
        "hll" => seen.set(2, &mut hll, || {
            unhex_bytes(&p.string()?)
                .and_then(|registers| registers.try_into().ok())
                .ok_or(ParseError::InvalidHll)
                .map(Some)
        }),
        _ => p.skip_value(2),
    })?;
    let count = count.ok_or(ParseError::Shape("expected a count"))?;
    Ok((count, approximate, hll))
}

fn write_reason(out: &mut String, message: &str, params: Option<&str>) {
    quote(out, message);
    if let Some(params) = params {
        out.push(',');
        quote(out, params);
    }
}
