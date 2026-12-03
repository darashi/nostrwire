use super::{
    AuthEvent, Event, Filter, Filters, NegentropyMessage, RelayMessage, SubscriptionId, negentropy,
    parse_hex,
};
use crate::crypto::write_hex;
use crate::json::{self, Value, quote};
use crate::prelude::*;
use crate::{ParseError, Rejection, client};

#[derive(Clone, Debug, PartialEq, Eq)]
/// A message from a client to a relay.
#[non_exhaustive]
pub enum ClientMessage {
    /// Publish an event.
    Event(Event),
    /// NIP-42 authentication event. Verify its signature, timestamp, relay URL
    /// and challenge against the current connection before authenticating.
    Auth(AuthEvent),
    /// Open or replace a subscription.
    Req {
        /// Subscription ID, unique per connection.
        subscription: SubscriptionId,
        /// Filters whose union selects events.
        filters: Filters,
    },
    /// End the subscription with this ID.
    Close(SubscriptionId),
    /// Open or replace a NIP-77 reconciliation session.
    NegOpen {
        /// Reconciliation session ID, independent of REQ subscription IDs.
        subscription: SubscriptionId,
        /// The filter defining the set to reconcile.
        filter: Filter,
        /// The initial Negentropy message.
        message: NegentropyMessage,
    },
    /// Continue a NIP-77 reconciliation session.
    NegMsg {
        /// The reconciliation session ID.
        subscription: SubscriptionId,
        /// The next Negentropy message.
        message: NegentropyMessage,
    },
    /// Close the NIP-77 reconciliation session with this ID.
    NegClose(SubscriptionId),
    /// Request a NIP-45 count across the union of the filters.
    Count {
        /// The request ID to return in the response.
        subscription: SubscriptionId,
        /// Filters selecting the events to count.
        filters: Filters,
    },
}

fn notice(error: ParseError) -> Rejection {
    Rejection {
        error,
        reply: RelayMessage::Notice(error.to_string()),
    }
}

fn shape(why: &'static str) -> Rejection {
    notice(ParseError::Shape(why))
}

fn invalid(error: ParseError) -> String {
    format!("invalid: {error}")
}

fn subscription(value: &Value) -> Result<SubscriptionId, Rejection> {
    super::subscription(value).map_err(notice)
}

impl ClientMessage {
    /// Encode an `EVENT` from event JSON as stored, without parsing it, for
    /// example to publish events that a client keeps as JSON. `event_json` is
    /// not checked: pass a JSON object of an event that was parsed before it
    /// was stored. Frame the result with [`client::Encoder::text`].
    ///
    /// ```
    /// use nostrwire::ClientMessage;
    ///
    /// let stored = r#"{"id":"..."}"#;
    /// let json = ClientMessage::event_json(stored);
    /// assert_eq!(json, r#"["EVENT",{"id":"..."}]"#);
    /// assert_eq!(ClientMessage::event_json_of(&json), Some(stored));
    /// ```
    pub fn event_json(event_json: &str) -> String {
        format!("[\"EVENT\",{event_json}]")
    }

    /// The event object of an `EVENT` message as written, such as the `text`
    /// of a received message, to store without encoding it again. It finds
    /// the object without checking it, so pass text that
    /// [`ClientMessage::parse`] accepted. None for other messages.
    pub fn event_json_of(text: &str) -> Option<&str> {
        match json::array_elements(text)?[..] {
            [command, event] if super::is_event_command(command) => Some(event),
            _ => None,
        }
    }

    /// A `REQ` that opens or replaces a subscription.
    pub fn req(subscription: SubscriptionId, filters: impl Into<Filters>) -> Self {
        Self::Req {
            subscription,
            filters: filters.into(),
        }
    }

    /// A `CLOSE` that ends a subscription.
    pub fn close(subscription: SubscriptionId) -> Self {
        Self::Close(subscription)
    }

    /// A NIP-45 `COUNT` request.
    pub fn count(subscription: SubscriptionId, filters: impl Into<Filters>) -> Self {
        Self::Count {
            subscription,
            filters: filters.into(),
        }
    }

    /// Encode one WebSocket text message. The field types hold only values
    /// that NIP-01 and its extensions allow, so [`ClientMessage::parse`]
    /// accepts every encoded message and decodes it to an equal one.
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
                write_hex(&mut out, message.as_bytes());
                out.push('"');
            }
            Self::NegMsg {
                subscription,
                message,
            } => {
                command(&mut out, "[\"NEG-MSG\",", subscription);
                out.push_str(",\"");
                write_hex(&mut out, message.as_bytes());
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
    /// ```compile_fail,E0308
    /// let encoder = nostrwire::relay::Connection::upgraded().encoder();
    /// let id = nostrwire::SubscriptionId::new("s").unwrap();
    /// nostrwire::ClientMessage::close(id).to_frame(encoder);
    /// ```
    pub fn to_frame(&self, encoder: client::Encoder) -> Vec<u8> {
        encoder.text(&self.to_json())
    }

    /// Decode a client message, checking its structure. Use [`Event::verify`]
    /// to check an event's signature. For [`Self::Auth`], also check freshness
    /// and the challenge and relay tags for this connection. A malformed
    /// message returns the [`ParseError`] together with the reply to send.
    pub fn parse(text: &str) -> Result<Self, Rejection> {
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
                    _ => Ok(Self::Auth(AuthEvent::try_from(event)?)),
                })
                .map_err(|error| {
                    let id = value
                        .object()
                        .ok()
                        .and_then(|o| o.get("id"))
                        .and_then(|v| parse_hex(v).ok());
                    match id {
                        Some(id) => Rejection {
                            error,
                            reply: RelayMessage::Ok {
                                id,
                                accepted: false,
                                message: invalid(error),
                                params: None,
                            },
                        },
                        None => notice(error),
                    }
                }),
            (command @ ("REQ" | "COUNT"), [id, rest @ ..]) => {
                let subscription = subscription(id)?;
                let filters = rest
                    .iter()
                    .map(Filter::from_value)
                    .collect::<json::Result<Vec<_>>>()
                    .and_then(Filters::try_from);
                match filters {
                    Ok(filters) if command == "COUNT" => Ok(Self::Count {
                        subscription,
                        filters,
                    }),
                    Ok(filters) => Ok(Self::Req {
                        subscription,
                        filters,
                    }),
                    Err(error) => Err(Rejection {
                        error,
                        reply: RelayMessage::Closed {
                            subscription,
                            message: invalid(error),
                            params: None,
                        },
                    }),
                }
            }
            ("CLOSE", [id]) => subscription(id).map(Self::Close),
            (command @ ("NEG-OPEN" | "NEG-MSG" | "NEG-CLOSE"), [id, rest @ ..]) => {
                let subscription = subscription(id)?;
                let invalid = |error| Rejection {
                    error,
                    reply: RelayMessage::NegErr {
                        subscription: subscription.clone(),
                        message: invalid(error),
                        max_records: None,
                    },
                };
                match (command, rest) {
                    ("NEG-OPEN", [filter, msg]) => Ok(Self::NegOpen {
                        filter: Filter::from_value(filter).map_err(invalid)?,
                        message: negentropy(msg).map_err(invalid)?,
                        subscription,
                    }),
                    ("NEG-MSG", [msg]) => Ok(Self::NegMsg {
                        message: negentropy(msg).map_err(invalid)?,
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
