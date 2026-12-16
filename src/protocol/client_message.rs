use super::{
    AuthEvent, Event, Filter, Filters, NegentropyMessage, RelayMessage, SubscriptionId,
    event_prefix, read_hex, read_negentropy, read_subscription,
};
use crate::crypto::write_hex;
use crate::json::{self, Parser, quote};
use crate::prelude::*;
use crate::websocket::Limits;
use crate::{ParseError, Rejection};
use alloc::borrow::Cow;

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

fn rejected(id: [u8; 32], error: ParseError) -> Rejection {
    Rejection {
        error,
        reply: RelayMessage::Ok {
            id,
            accepted: false,
            message: invalid(error),
            params: None,
        },
    }
}

fn neg_err(subscription: SubscriptionId, error: ParseError) -> Rejection {
    Rejection {
        error,
        reply: RelayMessage::NegErr {
            subscription,
            message: invalid(error),
            max_records: None,
        },
    }
}

// Reply with OK only if there is exactly one ID and the event object
// is the last element of a message that is otherwise JSON.
fn rejected_event_id(text: &str) -> Option<[u8; 32]> {
    let mut parser = Parser::new(text);
    let mut id = None;
    parser
        .object(Parser::string, |p, key| match &*key {
            "id" if id.is_none() => {
                id = Some(read_hex(p)?);
                Ok(())
            }
            "id" => Err(json::DUPLICATE),
            _ => p.skip_value(2),
        })
        .ok()?;
    parser.space();
    (parser.take("]") && parser.end().is_ok()).then_some(id)?
}

impl ClientMessage {
    /// Encode an `EVENT` from event JSON as stored, without parsing it, for
    /// example to publish events that a client keeps as JSON. `event_json` is
    /// not checked: pass the [`Event::to_json`](crate::Event::to_json) of an
    /// event that was parsed before it was stored, not the JSON as received,
    /// whose members, spacing and escapes outside the signed fields anyone
    /// could have changed. Frame the result with
    /// [`client::Encoder::text`](crate::client::Encoder::text).
    ///
    /// ```
    /// use nostrwire::ClientMessage;
    ///
    /// let stored = r#"{"id":"..."}"#;
    /// let json = ClientMessage::event_json(stored);
    /// assert_eq!(json, r#"["EVENT",{"id":"..."}]"#);
    /// ```
    pub fn event_json(event_json: &str) -> String {
        let mut out = event_prefix(None, event_json.len());
        out.push_str(event_json);
        out.push(']');
        out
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

    /// Encode one WebSocket text message. [`Self::parse_with_limits`] decodes
    /// it to an equal message if the number of filters in a `REQ` or `COUNT`
    /// fits [`Limits::max_filters`]. [`Self::parse`] allows 1000 by default.
    /// Encoding places no limit on the number of filters.
    ///
    /// The types do not check that the `#e` and `#p` values of a filter are
    /// lowercase hex, as NIP-01 requires of a client.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let command = |out: &mut String, name: &str, subscription: &str| {
            out.push_str(name);
            quote(out, subscription);
        };
        match self {
            Self::Event(event) => {
                out = event_prefix(None, event.json_capacity());
                event.write_json(&mut out);
            }
            Self::Auth(event) => {
                out.reserve(9 + event.json_capacity());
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

    /// Decode a client message, checking its structure. Use [`Event::verify`]
    /// to check an event's signature. For [`Self::Auth`], also check freshness
    /// and the challenge and relay tags for this connection. A malformed
    /// message returns the [`ParseError`] together with the reply to send.
    /// This applies the default [`Limits::max_filters`] to `REQ` and `COUNT`.
    /// [`relay::Connection`](crate::relay::Connection) also enforces the
    /// configured message size limit.
    pub fn parse(text: &str) -> Result<Self, Rejection> {
        Self::parse_with_limits(text, &Limits::default())
    }

    /// [`ClientMessage::parse`] with `limits.max_filters` as the most filters
    /// a `REQ` or `COUNT` may have. A message with more gets
    /// [`ParseError::TooManyFilters`] and a `CLOSED` reply, and decoding
    /// stops before the first filter past the limit.
    ///
    /// ```
    /// use nostrwire::websocket::Limits;
    /// use nostrwire::{ClientMessage, ParseError, RelayMessage};
    ///
    /// let mut limits = Limits::default();
    /// limits.max_filters = 2;
    /// let text = r#"["REQ","s",{},{},{}]"#;
    /// let rejection = ClientMessage::parse_with_limits(text, &limits).unwrap_err();
    /// assert_eq!(rejection.error, ParseError::TooManyFilters);
    /// assert!(matches!(rejection.reply, RelayMessage::Closed { .. }));
    /// assert!(ClientMessage::parse(text).is_ok());
    /// ```
    pub fn parse_with_limits(text: &str, limits: &Limits) -> Result<Self, Rejection> {
        Self::decode(text, limits, &mut None)
    }

    // Keep the command even when decoding a later element fails. A relay
    // needs to distinguish e.g. a rejected COUNT from a rejected REQ.
    pub(crate) fn decode<'a>(
        text: &'a str,
        limits: &Limits,
        command: &mut Option<Cow<'a, str>>,
    ) -> Result<Self, Rejection> {
        // The first error is the one returned. Elements that the command
        // takes are read in order, and a value stays UNREAD only when the
        // message lacks its element, and then the shape is wrong.
        const UNREAD: ParseError = ParseError::Shape("element not read");
        let mut len = 0;
        let (mut event, mut event_text) = (Err(UNREAD), "");
        let mut subscription = Err(UNREAD);
        let mut filters = Vec::new();
        let (mut filter, mut message) = (Err(UNREAD), Err(UNREAD));
        let decoded = json::decode(text, |parser| {
            parser.array(|p| {
                match (len, command.as_deref()) {
                    (0, _) => *command = Some(p.string()?),
                    (1, Some("EVENT" | "AUTH")) => {
                        event_text = p.rest();
                        event = Ok(Event::read(p, 1)?);
                    }
                    (1, Some(_)) => subscription = Ok(read_subscription(p)?),
                    (2.., Some("REQ" | "COUNT")) => {
                        if filters.len() == limits.max_filters {
                            return Err(ParseError::TooManyFilters);
                        }
                        filters.push(Filter::read(p)?);
                    }
                    (2, Some("NEG-OPEN")) => filter = Ok(Filter::read(p)?),
                    (3, Some("NEG-OPEN")) | (2, Some("NEG-MSG")) => {
                        message = Ok(read_negentropy(p)?)
                    }
                    _ => p.skip_value(1)?,
                }
                len += 1;
                Ok(())
            })
        });
        // A value that is invalid in a message that is otherwise JSON is
        // answered for its event or subscription, when that is known.
        if let Err(error) = decoded {
            // A repeated member invalidates the event or filter but can leave
            // the ID unambiguous. Check the rest of the JSON before using it.
            if matches!(error, ParseError::Json(_)) {
                let readable = error == json::DUPLICATE
                    && match command.as_deref() {
                        Some("EVENT" | "AUTH") => true, // rejected_event_id checks the whole object.
                        // Skip each element from depth 0 so that filter
                        // members count from 1, as Filter::read counts them.
                        Some("REQ" | "COUNT") => {
                            json::decode(text, |p| p.array(|p| p.skip_value(0))).is_ok()
                        }
                        _ => false,
                    };
                if !readable {
                    return Err(notice(error));
                }
            }
            return Err(match (command.as_deref(), subscription) {
                (Some("EVENT" | "AUTH"), _) => match rejected_event_id(event_text) {
                    Some(id) => rejected(id, error),
                    None => notice(error),
                },
                (Some("REQ" | "COUNT"), Ok(subscription)) => Rejection {
                    error,
                    reply: RelayMessage::closed(subscription, invalid(error)),
                },
                (Some("NEG-OPEN" | "NEG-MSG"), Ok(subscription)) => neg_err(subscription, error),
                _ => notice(error),
            });
        }
        let command = command.as_deref().ok_or_else(|| shape("empty message"))?;
        match (command, len - 1) {
            ("EVENT", 1) => Ok(Self::Event(event.map_err(notice)?)),
            ("AUTH", 1) => {
                let event = event.map_err(notice)?;
                let id = event.id;
                AuthEvent::try_from(event)
                    .map(Self::Auth)
                    .map_err(|error| rejected(id, error.into()))
            }
            ("REQ", 1..) => Ok(Self::Req {
                subscription: subscription.map_err(notice)?,
                filters: filters.into(),
            }),
            ("COUNT", 1..) => Ok(Self::Count {
                subscription: subscription.map_err(notice)?,
                filters: filters.into(),
            }),
            ("CLOSE", 1) => subscription.map(Self::Close).map_err(notice),
            ("NEG-OPEN" | "NEG-MSG" | "NEG-CLOSE", args @ 1..) => {
                let subscription = subscription.map_err(notice)?;
                match (command, args) {
                    ("NEG-OPEN", 3) => Ok(Self::NegOpen {
                        subscription,
                        filter: filter.map_err(notice)?,
                        message: message.map_err(notice)?,
                    }),
                    ("NEG-MSG", 2) => Ok(Self::NegMsg {
                        subscription,
                        message: message.map_err(notice)?,
                    }),
                    ("NEG-CLOSE", 1) => Ok(Self::NegClose(subscription)),
                    _ => Err(neg_err(
                        subscription,
                        ParseError::Shape("invalid Negentropy message shape"),
                    )),
                }
            }
            _ => Err(shape("unknown command or invalid message shape")),
        }
    }
}
