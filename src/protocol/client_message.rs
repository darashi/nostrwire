use super::{Event, Filter, RelayMessage, negentropy_bytes, parse_hex};
use crate::crypto::write_hex;
use crate::json::{self, Value, quote};
use crate::prelude::*;
use crate::{ParseError, client};

#[derive(Clone, Debug, PartialEq, Eq)]
/// A message from a client to a relay.
#[non_exhaustive]
pub enum ClientMessage {
    /// Publish an event.
    Event(Event),
    /// NIP-42 authentication event. Verify its signature, timestamp, relay URL
    /// and challenge against the current connection before authenticating.
    /// The event must be of kind 22242: [`ClientMessage::to_json`] writes any
    /// kind, but [`ClientMessage::parse`] and NIP-42 relays reject others.
    Auth(Event),
    /// Open or replace a subscription.
    Req {
        /// Subscription ID, unique per connection.
        subscription: String,
        /// Filters whose union selects events.
        filters: Vec<Filter>,
    },
    /// End the subscription with this ID.
    Close(String),
    /// Open or replace a NIP-77 reconciliation session.
    NegOpen {
        /// Reconciliation session ID, independent of REQ subscription IDs.
        subscription: String,
        /// The filter defining the set to reconcile.
        filter: Filter,
        /// Initial binary Negentropy message, including its version byte. It
        /// must not be empty, because parsing rejects an empty message.
        message: Vec<u8>,
    },
    /// Continue a NIP-77 reconciliation session.
    NegMsg {
        /// The reconciliation session ID.
        subscription: String,
        /// Binary Negentropy message, including its version byte. It must not
        /// be empty, because parsing rejects an empty message.
        message: Vec<u8>,
    },
    /// Close the NIP-77 reconciliation session with this ID.
    NegClose(String),
    /// Request a NIP-45 count across the union of the filters.
    Count {
        /// The request ID to return in the response.
        subscription: String,
        /// Filters selecting the events to count.
        filters: Vec<Filter>,
    },
}

fn notice(why: ParseError) -> RelayMessage {
    RelayMessage::Notice(why.to_string())
}

fn shape(why: &'static str) -> RelayMessage {
    notice(ParseError::Shape(why))
}

fn subscription(value: &Value) -> Result<String, RelayMessage> {
    let s = value.string().map_err(notice)?;
    if s.is_empty() || s.chars().count() > 64 {
        return Err(shape("invalid subscription ID"));
    }
    Ok(s.to_owned())
}

impl ClientMessage {
    /// A `REQ` that opens or replaces a subscription.
    pub fn req(subscription: impl Into<String>, filters: impl Into<Vec<Filter>>) -> Self {
        Self::Req {
            subscription: subscription.into(),
            filters: filters.into(),
        }
    }

    /// A `CLOSE` that ends a subscription.
    pub fn close(subscription: impl Into<String>) -> Self {
        Self::Close(subscription.into())
    }

    /// A NIP-45 `COUNT` request.
    pub fn count(subscription: impl Into<String>, filters: impl Into<Vec<Filter>>) -> Self {
        Self::Count {
            subscription: subscription.into(),
            filters: filters.into(),
        }
    }

    /// Encode one WebSocket text message. The fields are written as they
    /// are, so a message that breaks a constraint documented on its variant,
    /// such as an empty tag or an empty Negentropy message, encodes but a
    /// relay rejects it.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let command = |out: &mut String, name: &str, subscription: &str| {
            out.push_str(name);
            quote(out, subscription);
        };
        match self {
            Self::Event(event) => {
                out.push_str("[\"EVENT\",");
                event.write_json(&mut out);
            }
            Self::Auth(event) => {
                out.push_str("[\"AUTH\",");
                event.write_json(&mut out);
            }
            Self::Req {
                subscription,
                filters,
            }
            | Self::Count {
                subscription,
                filters,
            } => {
                let name = if matches!(self, Self::Req { .. }) {
                    "[\"REQ\","
                } else {
                    "[\"COUNT\","
                };
                command(&mut out, name, subscription);
                for filter in filters {
                    out.push(',');
                    filter.write_json(&mut out);
                }
            }
            Self::Close(subscription) => command(&mut out, "[\"CLOSE\",", subscription),
            Self::NegOpen {
                subscription,
                filter,
                message,
            } => {
                command(&mut out, "[\"NEG-OPEN\",", subscription);
                out.push(',');
                filter.write_json(&mut out);
                out.push_str(",\"");
                write_hex(&mut out, message);
                out.push('"');
            }
            Self::NegMsg {
                subscription,
                message,
            } => {
                command(&mut out, "[\"NEG-MSG\",", subscription);
                out.push_str(",\"");
                write_hex(&mut out, message);
                out.push('"');
            }
            Self::NegClose(subscription) => command(&mut out, "[\"NEG-CLOSE\",", subscription),
        }
        out.push(']');
        out
    }

    /// Encode this message as one WebSocket text frame with the connection's
    /// encoder from [`client::Connection::encoder`]. The frame is masked and,
    /// when permessage-deflate was agreed, compressed. Only a client encoder
    /// is accepted, because a relay rejects unmasked frames:
    ///
    /// ```compile_fail
    /// let encoder = nostrwire::relay::Connection::upgraded().encoder();
    /// nostrwire::ClientMessage::close("s").to_frame(encoder);
    /// ```
    pub fn to_frame(&self, encoder: client::Encoder) -> Vec<u8> {
        encoder.text(&self.to_json())
    }

    /// Decode a client message, checking its structure. Use [`Event::verify`]
    /// to check an event's signature. For [`Self::Auth`], also check freshness
    /// and the challenge and relay tags for this connection.
    pub fn parse(text: &str) -> Result<Self, RelayMessage> {
        let root = json::parse(text).map_err(notice)?;
        let (command, args) = root
            .array()
            .map_err(notice)?
            .split_first()
            .ok_or_else(|| shape("empty message"))?;
        match (command.string().map_err(notice)?, args) {
            (command @ ("EVENT" | "AUTH"), [value]) => Event::from_value(value)
                .and_then(|event| match command {
                    "EVENT" => Ok(Self::Event(event)),
                    _ if event.kind == 22242 => Ok(Self::Auth(event)),
                    _ => Err(ParseError::Shape(
                        "expected a kind 22242 authentication event",
                    )),
                })
                .map_err(|why| {
                    let id = value
                        .object()
                        .ok()
                        .and_then(|o| o.get("id"))
                        .and_then(|v| parse_hex(v).ok());
                    match id {
                        Some(id) => RelayMessage::Ok {
                            id,
                            accepted: false,
                            message: format!("invalid: {why}"),
                            params: None,
                        },
                        None => notice(why),
                    }
                }),
            (command @ ("REQ" | "COUNT"), [id, rest @ ..]) => {
                let subscription = subscription(id)?;
                let filters = if rest.is_empty() {
                    Err(ParseError::Shape("expected at least one filter"))
                } else {
                    rest.iter().map(Filter::from_value).collect()
                };
                match filters {
                    Ok(filters) if command == "COUNT" => Ok(Self::Count {
                        subscription,
                        filters,
                    }),
                    Ok(filters) => Ok(Self::Req {
                        subscription,
                        filters,
                    }),
                    Err(why) => Err(RelayMessage::Closed {
                        subscription,
                        message: format!("invalid: {why}"),
                        params: None,
                    }),
                }
            }
            ("CLOSE", [id]) => subscription(id).map(Self::Close),
            (command @ ("NEG-OPEN" | "NEG-MSG" | "NEG-CLOSE"), [id, rest @ ..]) => {
                let subscription = subscription(id)?;
                let invalid = |why: ParseError| RelayMessage::NegErr {
                    subscription: subscription.clone(),
                    message: format!("invalid: {why}"),
                    max_records: None,
                };
                match (command, rest) {
                    ("NEG-OPEN", [filter, msg]) => Ok(Self::NegOpen {
                        filter: Filter::from_value(filter).map_err(invalid)?,
                        message: negentropy_bytes(msg).map_err(invalid)?,
                        subscription,
                    }),
                    ("NEG-MSG", [msg]) => Ok(Self::NegMsg {
                        message: negentropy_bytes(msg).map_err(invalid)?,
                        subscription,
                    }),
                    ("NEG-CLOSE", []) => Ok(Self::NegClose(subscription)),
                    _ => Err(invalid(ParseError::Shape(
                        "invalid Negentropy message shape",
                    ))),
                }
            }
            _ => Err(shape("unknown command or invalid message shape")),
        }
    }
}
