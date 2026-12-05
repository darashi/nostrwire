use super::event::plain_event_message;
use super::{
    Event, NegentropyMessage, SubscriptionId, is_event_command, negentropy, parse_hex, string,
    subscription, write_strings,
};
use crate::ParseError;
use crate::crypto::{Hex, unhex_bytes, write_hex};
use crate::json::{self, Value, quote};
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
    /// escaped, but `event_json` is not checked: pass a JSON object of an event
    /// that was parsed before it was stored. Frame the result with
    /// [`relay::Encoder::text`](crate::relay::Encoder::text).
    ///
    /// ```
    /// use nostrwire::{RelayMessage, SubscriptionId};
    ///
    /// let id = SubscriptionId::new("a\"b").unwrap();
    /// let stored = r#"{"id":"..."}"#;
    /// let json = RelayMessage::event_json(&id, stored);
    /// assert_eq!(json, r#"["EVENT","a\"b",{"id":"..."}]"#);
    /// assert_eq!(RelayMessage::event_json_of(&json), Some(stored));
    /// ```
    pub fn event_json(subscription: &SubscriptionId, event_json: &str) -> String {
        let mut out = String::with_capacity(event_json.len() + subscription.len() + 13);
        out.push_str("[\"EVENT\",");
        quote(&mut out, subscription);
        out.push(',');
        out.push_str(event_json);
        out.push(']');
        out
    }

    /// The event object of an `EVENT` message as written, such as the `text`
    /// of a received message, to store without encoding it again. It finds
    /// the object without checking it, so pass text that
    /// [`RelayMessage::parse`] accepted. None for other messages.
    pub fn event_json_of(text: &str) -> Option<&str> {
        match json::array_elements(text)?[..] {
            [command, _, event] if is_event_command(command) => Some(event),
            _ => None,
        }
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
        if let Some((Some(subscription), event)) = plain_event_message(text, true) {
            return Ok(Self::Event {
                subscription,
                event: Arc::new(event),
            });
        }
        Self::parse_tree(text)
    }

    // Parsing through a JSON tree, for every message that is not a plain
    // event.
    pub(super) fn parse_tree(text: &str) -> Result<Self, ParseError> {
        let root = json::parse(text)?;
        let (command, args) = root
            .array()?
            .split_first()
            .ok_or(ParseError::Shape("empty message"))?;
        let optional = |rest: &[Value]| rest.first().map(string).transpose();
        Ok(match (command.string()?, args) {
            ("EVENT", [id, event]) => Self::Event {
                subscription: subscription(id)?,
                event: Arc::new(Event::from_value(event)?),
            },
            ("OK", [id, accepted, message, params @ ..]) if params.len() <= 1 => Self::Ok {
                id: parse_hex(id)?,
                accepted: accepted.boolean()?,
                message: string(message)?,
                params: optional(params)?,
            },
            // NIP-67 has clients ignore unknown hints, and a malformed hint
            // list must not cost the client its end of stored events.
            ("EOSE", [id, rest @ ..]) => Self::Eose {
                subscription: subscription(id)?,
                hints: rest
                    .first()
                    .and_then(|hints| hints.array().ok())
                    .map(|hints| {
                        hints
                            .iter()
                            .filter_map(|hint| hint.string().ok().map(str::to_owned))
                            .collect()
                    }),
            },
            ("CLOSED", [id, message, params @ ..]) if params.len() <= 1 => Self::Closed {
                subscription: subscription(id)?,
                message: string(message)?,
                params: optional(params)?,
            },
            ("NOTICE", [message]) => Self::Notice(string(message)?),
            ("AUTH", [challenge]) => Self::Auth(string(challenge)?),
            ("COUNT", [id, result]) => {
                let fields = result.object()?;
                Self::Count {
                    subscription: subscription(id)?,
                    count: fields
                        .get("count")
                        .ok_or(ParseError::Shape("expected a count"))?
                        .integer()?,
                    approximate: fields.get("approximate").map(Value::boolean).transpose()?,
                    hll: fields
                        .get("hll")
                        .map(|hll| {
                            unhex_bytes(hll.string()?)
                                .and_then(|registers| registers.try_into().ok())
                                .ok_or(ParseError::InvalidHll)
                        })
                        .transpose()?,
                }
            }
            ("NEG-MSG", [id, message]) => Self::NegMsg {
                subscription: subscription(id)?,
                message: negentropy(message)?,
            },
            ("NEG-ERR", [id, message, rest @ ..]) if rest.len() <= 1 => Self::NegErr {
                subscription: subscription(id)?,
                message: string(message)?,
                // NIP-77 leaves the type open: a number, or a decimal string
                // like the stringified parameters of NIP-01.
                max_records: rest
                    .first()
                    .map(|max| match max.string() {
                        Ok(text) => text.parse().map_err(|_| ParseError::InvalidInteger),
                        Err(_) => max.integer(),
                    })
                    .transpose()?,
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
                out.push_str("[\"EVENT\",");
                quote(&mut out, subscription);
                out.push(',');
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

fn write_reason(out: &mut String, message: &str, params: Option<&str>) {
    quote(out, message);
    if let Some(params) = params {
        out.push(',');
        quote(out, params);
    }
}
