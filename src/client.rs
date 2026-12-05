//! The client side: send the HTTP upgrade request to a relay, decode
//! [`RelayMessage`]s and encode [`ClientMessage`]s, or fetch the relay's
//! NIP-11 information document with [`Connection::information_request`].
//!
//! A client masks every frame it sends (RFC 6455 section 5.3), and masks must
//! be unpredictable. The caller supplies a 32-byte secret `seed` per
//! connection from a cryptographically secure source, such as the operating
//! system's random number generator. The crate derives the
//! `Sec-WebSocket-Key` and every mask from it. It does not draw randomness
//! itself, because `core` and `alloc` have no source of it.
//!
//! ```
//! use nostrwire::client::{Connection, Received};
//! use nostrwire::relay;
//!
//! let seed = [7; 32]; // Use secret random bytes in a real client.
//! let mut client = Connection::new("ws://relay.example/", seed).unwrap();
//! let mut relay = relay::Connection::default();
//!
//! let Some(relay::Received::Opened { response, .. }) = relay.receive(&mut &client.request()[..])
//! else {
//!     panic!("expected an upgrade");
//! };
//! assert!(matches!(client.receive(&mut &response[..]), Some(Received::Opened { .. })));
//! ```
use crate::crypto::sha256;
use crate::prelude::*;
use crate::websocket::http::{
    self, AuthorityError, Deflate, HeadError, Headers, NOSTR_JSON, PERMESSAGE_DEFLATE, has_token,
    window_bits,
};
use crate::websocket::{self, Compression, Event, Framer, Limits, ProtocolError, Session};
use crate::{ClientMessage, ParseError, RelayInformation, RelayMessage};
use core::fmt;

/// Why [`Connection::new`] or [`Connection::information_request`] rejected a
/// URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidUrl {
    reason: &'static str,
}

impl fmt::Display for InvalidUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl core::error::Error for InvalidUrl {}

/// Why [`Connection::with_header`] rejected a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeader {
    reason: &'static str,
}

impl fmt::Display for InvalidHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason)
    }
}

impl core::error::Error for InvalidHeader {}

// Headers that nostrwire writes itself or that would change how the relay
// reads the request.
const RESERVED_HEADERS: [&str; 6] = [
    "host",
    "upgrade",
    "connection",
    "accept",
    "content-length",
    "transfer-encoding",
];

/// One result of decoding bytes read from a relay socket.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// A complete Nostr relay message for the application.
    Message {
        /// The decoded message.
        message: RelayMessage,
        /// The message as received, for storage that takes event JSON as is.
        text: String,
    },
    /// A malformed or unknown relay message. The connection stays open.
    ///
    /// For [`Connection::information_request`], the body of the 200
    /// response, which is not one JSON object, such as an HTML page, an
    /// object with a repeated member name, one nested too deep or one with an
    /// escaped surrogate without its pair. Close the
    /// socket.
    Invalid {
        /// What is wrong with the message.
        error: ParseError,
        /// The message as received. Body bytes that are not UTF-8 become
        /// U+FFFD.
        text: String,
    },
    /// The relay accepted the upgrade. From now on, encode outgoing messages
    /// with `encoder`.
    Opened {
        /// Lowercase header names and their values in response order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
        /// The encoder for every outgoing message on this connection.
        encoder: Encoder,
    },
    /// The relay answered the upgrade with a final HTTP status other than
    /// 101, or the request of [`Connection::information_request`] with one
    /// other than 200, such as 404 or a redirect. Close the socket. Interim
    /// 1xx responses before the final one are skipped.
    Refused {
        /// The HTTP status code.
        status: u16,
        /// Lowercase header names and their values in response order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
    },
    /// The relay's NIP-11 document, the answer to the request of
    /// [`Connection::information_request`]. Close the socket.
    Information {
        /// The document, parsed as leniently as
        /// [`RelayInformation::from_json`] parses. It is boxed, so the large
        /// document does not enlarge every other result.
        information: Box<RelayInformation>,
        /// Lowercase header names and their values in response order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
    },
    /// Write these bytes (a Pong) and continue.
    Write(Vec<u8>),
    /// A Pong from the peer, carrying its payload, such as the answer to a
    /// Ping from [`Encoder::ping`] or an unsolicited heartbeat. Nothing needs
    /// to be written.
    Pong(Vec<u8>),
    /// Write these bytes (the echo of the relay's Close), then let the relay
    /// close the TCP connection first, as RFC 6455 section 7.1.1 asks: shut
    /// down the write side of the socket, read until EOF or a timeout, and
    /// close it. The bytes are empty when the relay answered a Close sent
    /// with [`Connection::close`].
    WriteAndClose(Vec<u8>),
    /// The relay violated the WebSocket protocol. Write `bytes`, a Close
    /// frame carrying `error.code`, and close the socket as for
    /// [`Received::WriteAndClose`]. The bytes are empty
    /// when a Close was already sent with [`Connection::close`]. When the
    /// upgrade response itself is invalid, `bytes` is empty and the code is
    /// 1002, and so for a NIP-11 response that is invalid or that EOF cuts
    /// short. A NIP-11 body larger than `max_message_bytes` fails with 1009.
    Failed {
        /// The violation.
        error: ProtocolError,
        /// The Close frame to write, or nothing after [`Connection::close`]
        /// or for a failed upgrade.
        bytes: Vec<u8>,
    },
}

/// Encodes the outgoing messages of one client-side connection, compressing
/// them when the relay agreed to permessage-deflate. It comes with
/// [`Received::Opened`], or from [`Connection::upgraded`] when the host
/// performed the upgrade.
///
/// It masks every frame with a new mask derived from the connection's secret
/// seed, which is unpredictable without the seed. The `Debug` output does not
/// show the seed. With context takeover ([`Encoder::refers_back`]), each
/// message refers to the ones before it, so every message must go through
/// this one encoder and every frame it returns must be written, in the order
/// it returned them. Pings from
/// [`Encoder::ping`] and Pong and Close frames from the [`Connection`] may be
/// written in between. A writer thread can own the encoder.
#[derive(PartialEq, Eq)]
pub struct Encoder(websocket::Encoder);

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Encoder {
    /// Encode a message as one masked text frame. Only a [`ClientMessage`]
    /// is accepted, because a client rejects masked frames:
    ///
    /// ```compile_fail,E0308
    /// let (_, mut encoder) = nostrwire::client::Connection::upgraded([0; 32]);
    /// encoder.frame(&nostrwire::RelayMessage::notice("hi"));
    /// ```
    pub fn frame(&mut self, message: &ClientMessage) -> Vec<u8> {
        self.0.text(&message.to_json())
    }

    /// Encode arbitrary text as one masked text frame, for a message that
    /// [`ClientMessage`] does not model. The text is not checked, so it is up
    /// to the caller to send a client-to-relay message.
    pub fn text(&mut self, text: &str) -> Vec<u8> {
        self.0.text(text)
    }

    /// Whether this encoder compresses messages.
    pub fn compresses(&self) -> bool {
        self.0.compresses()
    }

    /// Whether compressed messages refer to earlier ones. False when the
    /// relay asked for `client_no_context_takeover`; each message is then
    /// compressed on its own.
    pub fn refers_back(&self) -> bool {
        self.0.refers_back()
    }

    /// Encode a masked Ping frame, for example to keep an idle connection
    /// alive. The payload is at most 125 bytes.
    pub fn ping(&self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.0.ping(payload)
    }
}

// What the connection sends first, for the URL it was made from.
enum Request {
    // The WebSocket upgrade, whose key and masks come from `seed`, offering
    // `compression` when present.
    Upgrade {
        target: Target,
        seed: [u8; 32],
        compression: Option<Compression>,
    },
    // The NIP-11 request for the relay information document.
    Information(Target),
}

struct Target {
    // The URL authority, sent as the Host header.
    authority: String,
    // The host without IPv6 brackets, and the port to connect to.
    host: String,
    port: u16,
    // The path and query.
    resource: String,
}

fn parse_url(url: &str) -> Result<Target, InvalidUrl> {
    let fail = |reason| InvalidUrl { reason };
    if url.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(fail(
            "URL contains whitespace, control or non-ASCII characters",
        ));
    }
    if url.contains('#') {
        return Err(fail("URL has a fragment"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(fail("expected a ws:// or wss:// URL"))?;
    let default_port = if scheme.eq_ignore_ascii_case("ws") {
        80
    } else if scheme.eq_ignore_ascii_case("wss") {
        443
    } else {
        return Err(fail("expected a ws:// or wss:// URL"));
    };
    let (authority, resource) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let http::Authority { host, port } = http::authority(authority).map_err(|error| {
        fail(match error {
            AuthorityError::UserInfo => "URL user information is not supported",
            AuthorityError::NoHost => "URL has no host",
            AuthorityError::InvalidIpv6 => "invalid IPv6 host",
            AuthorityError::InvalidHost => "invalid host",
            AuthorityError::InvalidPort => "invalid port",
        })
    })?;
    // An empty port means the default (RFC 3986 section 3.2.3).
    let authority = authority.strip_suffix(':').unwrap_or(authority);
    let port = port.unwrap_or(default_port);
    Ok(Target {
        authority: authority.to_owned(),
        host: host.to_owned(),
        port,
        resource: if resource.starts_with('/') {
            resource.to_owned()
        } else {
            format!("/{resource}")
        },
    })
}

enum State {
    // The partial response head, and the bytes of the interim 1xx heads
    // already skipped, which count toward `max_header_bytes`.
    Handshake { buffer: Vec<u8>, interim: usize },
    // The body of the 200 response to a NIP-11 request.
    Document(Document),
    Open(Session),
    Closed,
}

/// Decodes socket input for one client-side connection to a relay. Create one
/// per connection with a fresh secret seed, write [`Connection::request`],
/// then pass the bytes read from the socket to [`Connection::receive`].
/// It offers compression with the default [`Compression`]. Configure it
/// before supplying any input. The caller owns the socket, performs all I/O
/// and handles TLS for `wss://` URLs. A connection from
/// [`Connection::information_request`] reads the relay's NIP-11 document
/// instead of upgrading.
pub struct Connection {
    state: State,
    limits: Limits,
    // None after an upgrade performed by the host.
    request: Option<Request>,
    // Header lines from [`Connection::with_header`], each ending in CRLF.
    headers: String,
}

impl Connection {
    /// Prepare the upgrade request for a `ws://` or `wss://` URL. The URL
    /// authority becomes the `Host` header as written, without an empty port
    /// such as the colon in `ws://relay.example:/`, and the path and
    /// query become the request target. `seed` must be 32 secret random
    /// bytes, used only for this connection.
    pub fn new(url: &str, seed: [u8; 32]) -> Result<Self, InvalidUrl> {
        Ok(Self {
            state: State::Handshake {
                buffer: Vec::new(),
                interim: 0,
            },
            limits: Limits::default(),
            request: Some(Request::Upgrade {
                target: parse_url(url)?,
                seed,
                compression: Some(Compression::default()),
            }),
            headers: String::new(),
        })
    }

    /// Prepare the NIP-11 request for the information document of the relay
    /// at a `ws://` or `wss://` URL: a `GET` of the same host, port, path and
    /// query with `Accept: application/nostr+json` and `Connection: close`,
    /// which [`relay::is_information_request`](crate::relay::is_information_request)
    /// accepts. It needs no seed, because nothing is masked. Write
    /// [`Connection::request`] to [`Connection::address`], pass the response
    /// to [`Connection::receive`], and call [`Connection::receive_eof`] when
    /// the relay closes the socket, because a body without a length ends
    /// there. One result arrives: [`Received::Information`], `Invalid`,
    /// `Refused` or `Failed`.
    ///
    /// The body may have a `Content-Length`, use the chunked transfer coding,
    /// whose extensions and trailers are ignored, or end at EOF. It must fit
    /// in `max_message_bytes`, and each chunk-size line and the trailer
    /// section in `max_header_bytes`. nostrwire decodes no content coding, so
    /// a `Content-Encoding` other than `identity` fails. The
    /// `Content-Type` is not checked, because relays also serve the document
    /// as `application/json`.
    ///
    /// ```
    /// use nostrwire::client::{Connection, Received};
    ///
    /// let mut connection = Connection::information_request("wss://relay.example/").unwrap();
    /// assert_eq!(connection.address(), Some(("relay.example", 443)));
    /// assert!(connection.request().starts_with(b"GET / HTTP/1.1\r\nHost: relay.example\r\n"));
    /// let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"name\":\"x\"}";
    /// assert_eq!(connection.receive(&mut &response[..]), None);
    /// let Some(Received::Information { information, .. }) = connection.receive_eof() else {
    ///     panic!("expected the document");
    /// };
    /// assert_eq!(information.name.as_deref(), Some("x"));
    /// ```
    pub fn information_request(url: &str) -> Result<Self, InvalidUrl> {
        Ok(Self {
            state: State::Handshake {
                buffer: Vec::new(),
                interim: 0,
            },
            limits: Limits::default(),
            request: Some(Request::Information(parse_url(url)?)),
            headers: String::new(),
        })
    }

    /// The `Sec-WebSocket-Extensions` value that offers permessage-deflate,
    /// for a host that performs the HTTP upgrade itself and then calls
    /// [`Connection::upgraded_with_extensions`].
    pub const DEFLATE_OFFER: &str = "permessage-deflate; client_max_window_bits";

    /// Start framing after an HTTP upgrade handled by the host, without
    /// compression. [`Connection::request`] is then empty.
    pub fn upgraded(seed: [u8; 32]) -> (Self, Encoder) {
        Self::open(seed, None, None)
    }

    /// Start framing after an HTTP upgrade handled by the host, compressing
    /// with `compression` when the request offered
    /// [`Connection::DEFLATE_OFFER`] and the relay agreed. `agreed` is the
    /// response's `Sec-WebSocket-Extensions` values joined with commas,
    /// empty when there are none, which leaves the connection uncompressed.
    /// An answer that does not fit the offer returns the error to close the
    /// connection with.
    ///
    /// ```
    /// use nostrwire::client::Connection;
    /// use nostrwire::websocket::Compression;
    ///
    /// let compression = Compression::new(12);
    /// let (_, encoder) =
    ///     Connection::upgraded_with_extensions([7; 32], compression, "permessage-deflate").unwrap();
    /// assert!(encoder.refers_back());
    /// assert!(Connection::upgraded_with_extensions([7; 32], compression, "x-other").is_err());
    /// ```
    pub fn upgraded_with_extensions(
        seed: [u8; 32],
        compression: Compression,
        agreed: &str,
    ) -> Result<(Self, Encoder), ProtocolError> {
        let deflate = extensions(agreed.split(','), true)?;
        Ok(Self::open(seed, deflate, Some(compression)))
    }

    fn open(
        seed: [u8; 32],
        deflate: Option<Deflate>,
        compression: Option<Compression>,
    ) -> (Self, Encoder) {
        let (encoder, session) = websocket::open(Framer::client(seed), deflate, compression);
        let connection = Self {
            state: State::Open(session),
            limits: Limits::default(),
            request: None,
            headers: String::new(),
        };
        (connection, Encoder(encoder))
    }

    /// Replace the default limits.
    pub fn with_limits(self, limits: Limits) -> Self {
        Self { limits, ..self }
    }

    /// Offer permessage-deflate (RFC 7692) and, when the relay agrees,
    /// compress outgoing messages, with context takeover unless the relay asks
    /// for none. Incoming messages are decompressed transparently, and
    /// `max_message_bytes` applies to the decompressed size.
    pub fn with_compression(self, compression: Compression) -> Self {
        self.offering(Some(compression))
    }

    /// Offer no permessage-deflate, so no message is compressed.
    pub fn without_compression(self) -> Self {
        self.offering(None)
    }

    // Only an upgrade request offers compression.
    fn offering(mut self, offer: Option<Compression>) -> Self {
        if let Some(Request::Upgrade { compression, .. }) = &mut self.request {
            *compression = offer;
        }
        self
    }

    /// Add a header to [`Connection::request`], such as a `User-Agent`, which
    /// some relays require. Headers keep the order they were added in. The
    /// name must be an HTTP token and the value visible text with inner
    /// spaces or tabs, so neither can break the request. Names that
    /// nostrwire writes itself or that change how the request is read are
    /// refused, in any case: `Host`, `Upgrade`, `Connection`, `Accept`,
    /// `Content-Length`, `Transfer-Encoding` and every `Sec-WebSocket-*`.
    /// It has no effect on [`Connection::upgraded`], which sends no request.
    ///
    /// ```
    /// use nostrwire::client::Connection;
    ///
    /// let connection = Connection::new("wss://relay.example/", [7; 32])
    ///     .unwrap()
    ///     .with_header("User-Agent", "example/1.0")
    ///     .unwrap();
    /// let request = String::from_utf8(connection.request()).unwrap();
    /// assert!(request.ends_with("\r\nUser-Agent: example/1.0\r\n\r\n"));
    /// assert!(Connection::new("wss://relay.example/", [7; 32])
    ///     .unwrap()
    ///     .with_header("User-Agent", "x\r\nHost: evil")
    ///     .is_err());
    /// ```
    pub fn with_header(mut self, name: &str, value: &str) -> Result<Self, InvalidHeader> {
        let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || !name.bytes().all(token) {
            return Err(InvalidHeader {
                reason: "header name is not an HTTP token",
            });
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) || lower.starts_with("sec-websocket-") {
            return Err(InvalidHeader {
                reason: "header is written by nostrwire",
            });
        }
        let text = |b: u8| b == b' ' || b == b'\t' || (b'!'..=b'~').contains(&b) || b >= 0x80;
        let edge = |b: &u8| *b == b' ' || *b == b'\t';
        let bytes = value.as_bytes();
        if !bytes.iter().copied().all(text)
            || bytes.first().is_some_and(edge)
            || bytes.last().is_some_and(edge)
        {
            return Err(InvalidHeader {
                reason: "header value has a control character or surrounding whitespace",
            });
        }
        self.headers.push_str(&format!("{name}: {value}\r\n"));
        Ok(self)
    }

    /// The host and port to connect to, with IPv6 brackets removed, so the
    /// pair can be passed to `TcpStream::connect`. The port defaults to 80
    /// for `ws://` and 443 for `wss://`. None for [`Connection::upgraded`] and
    /// [`Connection::upgraded_with_extensions`].
    pub fn address(&self) -> Option<(&str, u16)> {
        let (Request::Upgrade { target, .. } | Request::Information(target)) =
            self.request.as_ref()?;
        Some((target.host.as_str(), target.port))
    }

    /// The HTTP request to write before anything else: the upgrade, or the
    /// NIP-11 request for [`Connection::information_request`]. Every call
    /// returns the same bytes. Empty for [`Connection::upgraded`] and
    /// [`Connection::upgraded_with_extensions`].
    pub fn request(&self) -> Vec<u8> {
        let (target, seed, compression) = match &self.request {
            None => return Vec::new(),
            Some(Request::Information(target)) => {
                return format!(
                    "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: {NOSTR_JSON}\r\nConnection: close\r\n{}\r\n",
                    target.resource, target.authority, self.headers
                )
                .into_bytes();
            }
            Some(Request::Upgrade {
                target,
                seed,
                compression,
            }) => (target, seed, compression),
        };
        let extensions = if compression.is_some() {
            format!("Sec-WebSocket-Extensions: {}\r\n", Self::DEFLATE_OFFER)
        } else {
            String::new()
        };
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n{extensions}{}\r\n",
            target.resource,
            target.authority,
            key(seed),
            self.headers
        )
        .into_bytes()
    }

    /// Consume input in wire order and return at most one result. Call with
    /// the remaining slice until this returns None, then read more bytes.
    /// Frames that follow the upgrade response in the same read are kept.
    pub fn receive(&mut self, input: &mut &[u8]) -> Option<Received> {
        match &mut self.state {
            State::Handshake { .. } => self.handshake(input),
            State::Document(document) => {
                let received = match document.read(input, self.limits) {
                    Ok(false) => return None,
                    Ok(true) => document.finish(),
                    Err(error) => Received::Failed {
                        error,
                        bytes: Vec::new(),
                    },
                };
                self.state = State::Closed;
                Some(received)
            }
            State::Open(session) => {
                let event = session.receive(input, self.limits.max_message_bytes)?;
                if event.ends() {
                    self.state = State::Closed;
                }
                Some(match event {
                    Event::Text(text) => match RelayMessage::parse(&text) {
                        Ok(message) => Received::Message { message, text },
                        Err(error) => Received::Invalid { error, text },
                    },
                    Event::Write(bytes) => Received::Write(bytes),
                    Event::Pong(payload) => Received::Pong(payload),
                    Event::WriteAndClose(bytes) => Received::WriteAndClose(bytes),
                    Event::Failed(error, bytes) => Received::Failed { error, bytes },
                })
            }
            State::Closed => {
                *input = &[];
                None
            }
        }
    }

    // Read response heads, skipping interim 1xx responses (RFC 9110 section
    // 15.2), until the final one.
    fn handshake(&mut self, input: &mut &[u8]) -> Option<Received> {
        let State::Handshake { buffer, interim } = &mut self.state else {
            unreachable!("called during the handshake");
        };
        loop {
            let max = self.limits.max_header_bytes.saturating_sub(*interim);
            let (response, len) = match http::read_head(buffer, input, max)? {
                Ok(head) => (
                    match &self.request {
                        Some(Request::Upgrade {
                            seed, compression, ..
                        }) => response(&head, seed, *compression),
                        Some(Request::Information(_)) => information(&head, self.limits),
                        None => unreachable!("a connection upgraded by the host starts open"),
                    },
                    head.len(),
                ),
                Err(HeadError::TooLong) => (Err(fail("response headers too long")), 0),
                Err(HeadError::Malformed) => (Err(fail("malformed HTTP response")), 0),
            };
            let received = match response {
                Ok(Response::Interim) => {
                    *interim += len;
                    continue;
                }
                Ok(Response::Opened(headers, encoder, session)) => {
                    self.state = State::Open(session);
                    Received::Opened {
                        headers,
                        encoder: Encoder(encoder),
                    }
                }
                Ok(Response::Document(document)) => {
                    // The body may follow the head in the same read.
                    self.state = State::Document(document);
                    return self.receive(input);
                }
                Ok(Response::Refused(status, headers)) => {
                    self.state = State::Closed;
                    Received::Refused { status, headers }
                }
                Err(error) => {
                    self.state = State::Closed;
                    Received::Failed {
                        error,
                        bytes: Vec::new(),
                    }
                }
            };
            return Some(received);
        }
    }

    /// Finish the input stream when the relay closes the socket. A NIP-11
    /// body without a length ends here, so this returns
    /// [`Received::Information`] or `Invalid` for it. It returns `Failed`
    /// when EOF cuts a response short, and None otherwise.
    pub fn receive_eof(&mut self) -> Option<Received> {
        let error = match core::mem::replace(&mut self.state, State::Closed) {
            State::Document(mut document) if matches!(document.framing, Framing::Close) => {
                return Some(document.finish());
            }
            State::Handshake { .. } | State::Document(_) => fail("incomplete HTTP response"),
            State::Open(_) | State::Closed => return None,
        };
        Some(Received::Failed {
            error,
            bytes: Vec::new(),
        })
    }

    /// Encode a Close frame to end the connection, such as 1000 with an empty
    /// reason. Write it, then keep reading: the relay's reply arrives as
    /// [`Received::WriteAndClose`] with no bytes. Encode no more messages
    /// with the [`Encoder`] after this frame, because RFC 6455 section 5.5.1
    /// forbids data frames after a Close. The connection must be open, the
    /// code one an endpoint may send (1000–1003, 1007–1014 or 3000–4999) and
    /// the reason at most 123 bytes. It returns an error if a Close was
    /// already sent.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
        match &mut self.state {
            State::Open(session) => session.close(code, reason),
            _ => Err(ProtocolError::new(1002, "connection is not open")),
        }
    }
}

// The Sec-WebSocket-Key of the upgrade masked with `seed`.
fn key(seed: &[u8; 32]) -> String {
    let mut input = seed.to_vec();
    input.extend_from_slice(b"Sec-WebSocket-Key");
    websocket::base64(&sha256(&input)[..16])
}

fn fail(reason: &'static str) -> ProtocolError {
    ProtocolError::new(1002, reason)
}

enum Response {
    Opened(Headers, websocket::Encoder, Session),
    // A 200 response to a NIP-11 request, before its body.
    Document(Document),
    Refused(u16, Vec<(String, String)>),
    // A 1xx response other than 101, which precedes the final one.
    Interim,
}

// The status code of a response head, from 100 to 599, and its header
// fields. The version is HTTP/1.1, or HTTP/1.0 for a status other than 101,
// because HTTP/1.0 has no upgrade.
fn status(head: &[u8]) -> Result<(u16, Headers), ProtocolError> {
    let malformed = || fail("malformed HTTP response");
    let (first, headers) = http::split_head(head).ok_or_else(malformed)?;
    // The reason phrase may contain obs-text. Only the version and the
    // status code are interpreted, and they must be ASCII.
    let first = String::from_utf8_lossy(first);
    let (version, rest) = first.split_once(' ').ok_or_else(malformed)?;
    let status = rest
        .get(..3)
        .filter(|code| code.bytes().all(|c| c.is_ascii_digit()))
        .filter(|_| rest.len() == 3 || rest.as_bytes()[3] == b' ')
        .and_then(|code| code.parse().ok())
        .filter(|status| (100..=599).contains(status))
        .filter(|&status| version == "HTTP/1.1" || version == "HTTP/1.0" && status != 101)
        .ok_or_else(malformed)?;
    Ok((status, headers))
}

fn response(
    head: &[u8],
    seed: &[u8; 32],
    compression: Option<Compression>,
) -> Result<Response, ProtocolError> {
    let (status, headers) = status(head)?;
    match status {
        101 => {}
        100..=199 => return Ok(Response::Interim),
        _ => return Ok(Response::Refused(status, headers)),
    }
    let values = |name: &'static str| {
        headers
            .iter()
            .filter(move |(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    };
    if !values("upgrade").any(|value| has_token(value, "websocket")) {
        return Err(fail("missing Upgrade: websocket"));
    }
    if !values("connection").any(|value| has_token(value, "upgrade")) {
        return Err(fail("missing Connection: upgrade"));
    }
    let expected = websocket::accept(&key(seed));
    if values("sec-websocket-accept").ne([expected.as_str()]) {
        return Err(fail("invalid Sec-WebSocket-Accept"));
    }
    if values("sec-websocket-protocol").next().is_some() {
        return Err(fail("unexpected Sec-WebSocket-Protocol"));
    }
    let elements = values("sec-websocket-extensions").flat_map(|value| value.split(','));
    let deflate = extensions(elements, compression.is_some())?;
    let (encoder, session) = websocket::open(Framer::client(*seed), deflate, compression);
    Ok(Response::Opened(headers, encoder, session))
}

// The final head of the response to a NIP-11 request, with the framing of a
// 200 response's body (RFC 9112 section 6.3).
fn information(head: &[u8], limits: Limits) -> Result<Response, ProtocolError> {
    let (status, headers) = status(head)?;
    match status {
        200 => {}
        // A 101 ends HTTP on the connection, so it is final here too.
        100 | 102..=199 => return Ok(Response::Interim),
        _ => return Ok(Response::Refused(status, headers)),
    }
    let elements = |name: &'static str| {
        headers
            .iter()
            .filter(move |(header, _)| header == name)
            .flat_map(|(_, value)| value.split(','))
            .map(|element| element.trim_matches([' ', '\t']))
    };
    if elements("content-encoding")
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("identity"))
    {
        return Err(fail("unsupported Content-Encoding"));
    }
    let codings: Vec<_> = elements("transfer-encoding")
        .filter(|coding| !coding.is_empty())
        .collect();
    let lengths: Vec<_> = elements("content-length").collect();
    // Transfer-Encoding overrides Content-Length, and a response with
    // neither ends when the relay closes the connection.
    let framing = match (&codings[..], lengths.split_first()) {
        ([coding], _) if coding.eq_ignore_ascii_case("chunked") => {
            Framing::Chunked(Chunk::Size(Vec::new()))
        }
        ([_, ..], _) => return Err(fail("unsupported Transfer-Encoding")),
        ([], None) => Framing::Close,
        // Repeated values must agree (RFC 9110 section 8.6).
        ([], Some((length, rest))) => {
            if length.is_empty()
                || !length.bytes().all(|c| c.is_ascii_digit())
                || rest.iter().any(|other| other != length)
            {
                return Err(fail("invalid Content-Length"));
            }
            match length.parse() {
                Ok(length) if length <= limits.max_message_bytes => Framing::Length(length),
                _ => return Err(too_large()),
            }
        }
    };
    Ok(Response::Document(Document {
        headers,
        body: Vec::new(),
        framing,
    }))
}

fn too_large() -> ProtocolError {
    ProtocolError::new(1009, "information document too large")
}

// The body of a 200 response to a NIP-11 request as it arrives, and the
// head's header fields.
struct Document {
    headers: Headers,
    body: Vec<u8>,
    framing: Framing,
}

// Where the body ends.
enum Framing {
    // After this many more bytes.
    Length(usize),
    // At the last chunk of the chunked transfer coding.
    Chunked(Chunk),
    // At EOF.
    Close,
}

// The part of a chunked body being read (RFC 9112 section 7.1).
enum Chunk {
    // A chunk-size line, as read so far.
    Size(Vec<u8>),
    // Chunk data, with this many bytes to come.
    Data(usize),
    // The CRLF after chunk data, as read so far.
    DataEnd(Vec<u8>),
    // The trailer section, as read so far after the last chunk's line.
    Trailer(Vec<u8>),
}

impl Document {
    // Read body bytes, and return whether the body is complete.
    fn read(&mut self, input: &mut &[u8], limits: Limits) -> Result<bool, ProtocolError> {
        let chunk = match &mut self.framing {
            Framing::Length(remaining) => return Ok(copy(input, remaining, &mut self.body)),
            Framing::Close => {
                if input.len() > limits.max_message_bytes - self.body.len() {
                    return Err(too_large());
                }
                self.body.extend_from_slice(core::mem::take(input));
                return Ok(false);
            }
            Framing::Chunked(chunk) => chunk,
        };
        let malformed = || fail("malformed chunked body");
        loop {
            match chunk {
                Chunk::Size(line) => {
                    let Some(line) = http::read_line(line, input, limits.max_header_bytes) else {
                        return Ok(false);
                    };
                    let line = line.map_err(|_| malformed())?;
                    let size = chunk_size(&line).ok_or_else(malformed)?;
                    if size > limits.max_message_bytes - self.body.len() {
                        return Err(too_large());
                    }
                    *chunk = match size {
                        0 => Chunk::Trailer(line),
                        size => Chunk::Data(size),
                    };
                }
                Chunk::Data(remaining) => {
                    if !copy(input, remaining, &mut self.body) {
                        return Ok(false);
                    }
                    *chunk = Chunk::DataEnd(Vec::new());
                }
                Chunk::DataEnd(line) => {
                    // Only the CRLF fits in two bytes.
                    let Some(end) = http::read_line(line, input, 2) else {
                        return Ok(false);
                    };
                    end.map_err(|_| malformed())?;
                    *chunk = Chunk::Size(Vec::new());
                }
                // The trailer fields are ignored. The last chunk's line comes
                // first, so the section reads as a head even when it is empty.
                Chunk::Trailer(head) => {
                    let Some(head) = http::read_head(head, input, limits.max_header_bytes) else {
                        return Ok(false);
                    };
                    head.map_err(|_| malformed())?;
                    return Ok(true);
                }
            }
        }
    }

    // The result for the complete body.
    fn finish(&mut self) -> Received {
        match String::from_utf8(core::mem::take(&mut self.body)) {
            Ok(text) => match RelayInformation::from_json(&text) {
                Ok(information) => Received::Information {
                    information: Box::new(information),
                    headers: core::mem::take(&mut self.headers),
                },
                Err(error) => Received::Invalid { error, text },
            },
            Err(error) => Received::Invalid {
                error: ParseError::Json("invalid UTF-8"),
                text: String::from_utf8_lossy(error.as_bytes()).into_owned(),
            },
        }
    }
}

// Move up to `remaining` bytes from `input` to `body`, and return whether
// none remain.
fn copy(input: &mut &[u8], remaining: &mut usize, body: &mut Vec<u8>) -> bool {
    let (data, rest) = input.split_at((*remaining).min(input.len()));
    body.extend_from_slice(data);
    *remaining -= data.len();
    *input = rest;
    *remaining == 0
}

// The size in a chunk-size line such as `1A;name=value` and its CRLF.
fn chunk_size(line: &[u8]) -> Option<usize> {
    let line = core::str::from_utf8(line.strip_suffix(b"\r\n")?).ok()?;
    let digits = line.split(';').next()?.trim_end_matches([' ', '\t']);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    usize::from_str_radix(digits, 16).ok()
}

// The relay's answer in Sec-WebSocket-Extensions list elements: nothing, or
// permessage-deflate when we offered it.
fn extensions<'a>(
    elements: impl Iterator<Item = &'a str>,
    offered_deflate: bool,
) -> Result<Option<Deflate>, ProtocolError> {
    // RFC 9110 section 5.6.1.2: recipients ignore empty list elements.
    let elements: Vec<_> = elements
        .filter(|element| !element.trim_matches([' ', '\t']).is_empty())
        .collect();
    match elements[..] {
        [] => Ok(None),
        _ if !offered_deflate => Err(fail("unexpected Sec-WebSocket-Extensions")),
        [element] => Ok(Some(
            agreed(element).ok_or(fail("invalid Sec-WebSocket-Extensions"))?,
        )),
        _ => Err(fail("invalid Sec-WebSocket-Extensions")),
    }
}

// The relay's answer to our permessage-deflate offer: one extension element
// with valid parameters.
fn agreed(element: &str) -> Option<Deflate> {
    let (name, params) = http::extension(element)?;
    if !name.eq_ignore_ascii_case(PERMESSAGE_DEFLATE) {
        return None;
    }
    let mut deflate = Deflate {
        inflate_keeps_window: true,
        compress_keeps_window: true,
        window_bits: 15,
    };
    for (param, value) in params {
        match (param.as_str(), value) {
            ("server_no_context_takeover", None) => deflate.inflate_keeps_window = false,
            ("client_no_context_takeover", None) => deflate.compress_keeps_window = false,
            // The inflater keeps a full 32 KiB window, enough for any size.
            ("server_max_window_bits", value) if window_bits(value).is_some() => {}
            ("client_max_window_bits", value) => deflate.window_bits = window_bits(value)?,
            _ => return None,
        }
    }
    Some(deflate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn received(connection: &mut Connection, mut input: &[u8]) -> Vec<Received> {
        let out = core::iter::from_fn(|| connection.receive(&mut input)).collect();
        assert!(input.is_empty());
        out
    }

    #[test]
    fn decodes_the_rfc_6455_unmasked_hello_and_rejects_masked_frames() {
        let hello = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let mut session = Session::new(Framer::client([0; 32]), None);
        assert!(matches!(
            session.receive(&mut &hello[..], 100),
            Some(Event::Text(text)) if text == "Hello"
        ));
        let (mut connection, _) = Connection::upgraded([0; 32]);
        assert_eq!(
            received(&mut connection, &hello),
            [Received::Invalid {
                error: ParseError::Json("invalid JSON value"),
                text: "Hello".into()
            }]
        );
        let masked = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert!(matches!(
            &received(&mut connection, &masked)[..],
            [Received::Failed { error, .. }] if error.code == 1002
        ));
    }

    #[test]
    fn inflates_relay_messages_compressed_by_zlib() {
        let unhex = |s: &str| crate::crypto::unhex_bytes(s).unwrap();
        for (fixture, keep) in [
            (include_str!("../tests/data/deflate-takeover.txt"), true),
            (include_str!("../tests/data/deflate-no-takeover.txt"), false),
        ] {
            let mut session = Session::new(Framer::client([0; 32]), Some(keep));
            for line in fixture.lines() {
                let (compressed, plain) = line.split_once(' ').unwrap();
                let compressed = unhex(compressed);
                let frame = websocket::frame(0x41, &compressed, None);
                let Some(Event::Text(text)) = session.receive(&mut &frame[..], 1 << 20) else {
                    panic!("expected text");
                };
                assert_eq!(text.as_bytes(), unhex(plain));
            }
        }
    }
}
