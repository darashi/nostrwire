use super::{Event, negentropy_bytes, parse_hex, string, write_strings};
use crate::crypto::{Hex, unhex_bytes, write_hex};
use crate::json::{self, Value, quote};
use crate::prelude::*;
use crate::{ParseError, relay};
use alloc::sync::Arc;
use core::fmt::Write;

#[derive(Clone, Debug, PartialEq, Eq)]
/// A message from a relay to a client.
#[non_exhaustive]
pub enum RelayMessage {
    /// An event that matches a subscription.
    Event {
        /// The matching subscription ID.
        subscription: String,
        /// The event.
        event: Arc<Event>,
    },
    /// Send a NIP-42 authentication challenge for this connection.
    Auth(String),
    /// The result of a NIP-45 count request.
    Count {
        /// The request ID from the client.
        subscription: String,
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
        subscription: String,
        /// NIP-67 completeness hints such as `finish`, `more`, or `auth`.
        /// `None` omits the list and `Some(vec![])` sends an empty list. Send
        /// the NIP-42 authentication challenge before sending an `auth` hint.
        hints: Option<Vec<String>>,
    },
    /// The relay ended or refused a subscription.
    Closed {
        /// The subscription ID.
        subscription: String,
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
        subscription: String,
        /// Binary Negentropy message, including its version byte. It must not
        /// be empty, because parsing rejects an empty message.
        message: Vec<u8>,
    },
    /// Refuse or terminate a NIP-77 reconciliation session.
    NegErr {
        /// The reconciliation session ID.
        subscription: String,
        /// A machine-readable prefix and a human-readable reason.
        message: String,
        /// Optional maximum number of records for a blocked query.
        max_records: Option<u64>,
    },
}

impl RelayMessage {
    /// An `EVENT` for a subscription. Pass an `Arc<Event>` to share one event
    /// among many subscriptions without copying it.
    pub fn event(subscription: impl Into<String>, event: impl Into<Arc<Event>>) -> Self {
        Self::Event {
            subscription: subscription.into(),
            event: event.into(),
        }
    }

    /// An `OK` reply without the optional extra parameter. The message is
    /// empty or a machine-readable prefix such as `invalid: ` and a reason.
    pub fn ok(id: [u8; 32], accepted: bool, message: impl Into<String>) -> Self {
        Self::Ok {
            id,
            accepted,
            message: message.into(),
            params: None,
        }
    }

    /// An `EOSE` without NIP-67 hints.
    pub fn eose(subscription: impl Into<String>) -> Self {
        Self::Eose {
            subscription: subscription.into(),
            hints: None,
        }
    }

    /// A `CLOSED` reply without the optional extra parameter.
    pub fn closed(subscription: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Closed {
            subscription: subscription.into(),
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
    pub fn count(subscription: impl Into<String>, count: u64) -> Self {
        Self::Count {
            subscription: subscription.into(),
            count,
            approximate: None,
            hll: None,
        }
    }

    /// A `NEG-ERR` that ends a NIP-77 session, without a record limit.
    pub fn neg_err(subscription: impl Into<String>, message: impl Into<String>) -> Self {
        Self::NegErr {
            subscription: subscription.into(),
            message: message.into(),
            max_records: None,
        }
    }

    /// Decode a relay message, checking its structure. Use [`Event::verify`]
    /// to check the signature of an event from an untrusted relay. Unknown
    /// commands and malformed messages return a [`ParseError`].
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let root = json::parse(text)?;
        let (command, args) = root
            .array()?
            .split_first()
            .ok_or(ParseError::Shape("empty message"))?;
        let optional = |rest: &[Value]| rest.first().map(string).transpose();
        Ok(match (command.string()?, args) {
            ("EVENT", [subscription, event]) => Self::Event {
                subscription: string(subscription)?,
                event: Arc::new(Event::from_value(event)?),
            },
            ("OK", [id, accepted, message, params @ ..]) if params.len() <= 1 => Self::Ok {
                id: parse_hex(id)?,
                accepted: accepted.boolean()?,
                message: string(message)?,
                params: optional(params)?,
            },
            ("EOSE", [subscription, hints @ ..]) if hints.len() <= 1 => Self::Eose {
                subscription: string(subscription)?,
                hints: hints
                    .first()
                    .map(|hints| hints.array()?.iter().map(string).collect())
                    .transpose()?,
            },
            ("CLOSED", [subscription, message, params @ ..]) if params.len() <= 1 => Self::Closed {
                subscription: string(subscription)?,
                message: string(message)?,
                params: optional(params)?,
            },
            ("NOTICE", [message]) => Self::Notice(string(message)?),
            ("AUTH", [challenge]) => Self::Auth(string(challenge)?),
            ("COUNT", [subscription, result]) => {
                let fields = result.object()?;
                Self::Count {
                    subscription: string(subscription)?,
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
                                .ok_or(ParseError::InvalidHex)
                        })
                        .transpose()?,
                }
            }
            ("NEG-MSG", [subscription, message]) => Self::NegMsg {
                subscription: string(subscription)?,
                message: negentropy_bytes(message)?,
            },
            ("NEG-ERR", [subscription, message, rest @ ..]) if rest.len() <= 1 => Self::NegErr {
                subscription: string(subscription)?,
                message: string(message)?,
                max_records: rest.first().map(Value::integer).transpose()?,
            },
            _ => {
                return Err(ParseError::Shape(
                    "unknown command or invalid message shape",
                ));
            }
        })
    }

    /// Encode this message as one WebSocket text frame with the connection's
    /// encoder from [`relay::Connection::encoder`], compressing it when
    /// permessage-deflate was agreed. Only a relay encoder is accepted,
    /// because a client rejects masked frames:
    ///
    /// ```compile_fail
    /// let encoder = nostrwire::client::Connection::upgraded([0; 32]).encoder();
    /// nostrwire::RelayMessage::notice("hi").to_frame(encoder);
    /// ```
    pub fn to_frame(&self, encoder: relay::Encoder) -> Vec<u8> {
        encoder.text(&self.to_json())
    }

    /// Encode one WebSocket text message. The fields are written as they
    /// are, so a message that breaks a constraint documented on its variant,
    /// such as an event with an empty tag or an empty Negentropy message,
    /// encodes but a client rejects it.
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
                write_hex(&mut out, message);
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
