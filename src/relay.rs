//! The relay side: accept a client's HTTP upgrade, decode [`ClientMessage`]s
//! and encode [`RelayMessage`]s.
//!
//! This example answers a Ping split across two reads after the host
//! performed the HTTP upgrade.
//!
//! ```
//! use nostrwire::relay::{Connection, Received};
//!
//! let (mut connection, _) = Connection::upgraded();
//! let mut first = &[0x89, 0x81, 1, 2][..];
//! assert_eq!(connection.receive(&mut first), None);
//! let mut rest = &[3, 4, b'?' ^ 1][..];
//! assert_eq!(
//!     connection.receive(&mut rest),
//!     Some(Received::Write(vec![0x8a, 1, b'?']))
//! );
//! ```
use crate::prelude::*;
use crate::websocket::http::{
    self, Deflate, NOSTR_JSON, PERMESSAGE_DEFLATE, has_token, window_bits,
};
use crate::websocket::{self, Compression, Event, Framer, Limits, ProtocolError, Session};
use crate::{ClientMessage, ParseError, Rejection, RelayInformation, RelayMessage};
use core::fmt;

// NIP-11 requires relays to accept CORS requests by sending these headers.
// A browser's NIP-11 GET is a simple request without a preflight, so the
// GET and HEAD responses carry them as well as the OPTIONS one, and so does
// the document from information_response.
macro_rules! cors {
    () => {
        "Access-Control-Allow-Origin: *\r\n\
        Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
        Access-Control-Allow-Headers: *\r\n"
    };
}
const GET_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n",
    cors!(),
    "Connection: close\r\n\r\nPlease use a Nostr client to connect."
)
.as_bytes();
const HEAD_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n",
    cors!(),
    "Connection: close\r\n\r\n"
)
.as_bytes();
const OPTIONS_RESPONSE: &[u8] = concat!(
    "HTTP/1.1 204 No Content\r\nAllow: GET, HEAD, OPTIONS\r\n",
    cors!(),
    "Connection: close\r\n\r\n"
)
.as_bytes();
const OTHER_RESPONSE: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\n\
    Allow: GET, HEAD, OPTIONS\r\n\
    Connection: close\r\n\
    Content-Length: 0\r\n\r\n";
const BAD: &str = "400 Bad Request";

/// One result of decoding bytes read from a client socket.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// A complete Nostr client message for the application.
    Message {
        /// The decoded message.
        message: ClientMessage,
        /// The message as received, for storage that takes event JSON as is.
        text: String,
    },
    /// A malformed Nostr message. Send the reply and continue.
    Invalid {
        /// The decoded command, if readable. For example, a rejected `COUNT`
        /// can get a `CLOSED` without ending a `REQ` with the same ID.
        command: Option<String>,
        /// The reply to send: a `NOTICE`, an `OK` for an event whose ID could
        /// be read, or a `CLOSED` or `NEG-ERR` for the request's subscription.
        /// A `NEG-ERR` ends that NIP-77 session, so drop any state kept for it.
        reply: RelayMessage,
        /// What is wrong with the message.
        error: ParseError,
        /// The message as received.
        text: String,
    },
    /// A WebSocket upgrade. Write the response and continue, encoding
    /// outgoing messages with `encoder` from now on.
    Opened {
        /// The HTTP 101 response to write. It includes the
        /// `Sec-WebSocket-Extensions` header when compression was agreed.
        response: Vec<u8>,
        /// Lowercase header names and their values in request order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
        /// The request target, such as `/` or `/nostr?token=x`, including any query.
        path: String,
        /// The encoder for every outgoing message on this connection.
        encoder: Encoder,
    },
    /// An ordinary HTTP request without a body, such as a NIP-11 GET or a
    /// CORS preflight. Write an HTTP response and close the socket. When
    /// [`is_information_request`] holds, the response can be the NIP-11
    /// document from [`information_response`].
    HttpRequest {
        /// The method, such as `GET`, `HEAD` or `OPTIONS`, as sent.
        method: String,
        /// Lowercase header names and their values in request order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
        /// The request target, including any query.
        path: String,
        /// A ready-to-send response for the method: 200 OK with the text
        /// "Please use a Nostr client to connect." for `GET`, the same
        /// headers without the text for `HEAD`, 204 for `OPTIONS`, and 405
        /// Method Not Allowed for other methods. The `GET`, `HEAD` and
        /// `OPTIONS` responses carry the `Access-Control-Allow-Origin`,
        /// `-Methods` and `-Headers` headers that NIP-11 requires, allowing
        /// any origin, and so does [`information_response`].
        default_response: &'static [u8],
    },
    /// Write these bytes (a Pong) and continue.
    Write(Vec<u8>),
    /// A Pong from the peer, carrying its payload, such as the answer to a
    /// Ping from [`Encoder::ping`] or an unsolicited heartbeat. Nothing needs
    /// to be written.
    Pong(Vec<u8>),
    /// Write these bytes (an HTTP error or the echo of the client's Close)
    /// and close the socket. The bytes are empty when the client answered a
    /// Close sent with [`Connection::close`].
    WriteAndClose(Vec<u8>),
    /// The client violated the WebSocket protocol. Write `bytes`, a Close
    /// frame carrying `error.code`, and close the socket. The bytes are empty
    /// when a Close was already sent with [`Connection::close`].
    Failed {
        /// The violation.
        error: ProtocolError,
        /// The Close frame to write, or nothing after [`Connection::close`].
        bytes: Vec<u8>,
    },
}

/// Encodes the outgoing messages of one relay-side connection, compressing
/// them when the client agreed to permessage-deflate. It comes with
/// [`Received::Opened`], or from [`Connection::upgraded`] when the host
/// performed the upgrade. Relay frames are not masked.
///
/// With context takeover ([`Encoder::refers_back`]), each message refers to
/// the ones before it, so every message must go through this one encoder and
/// every frame it returns must be written, in the order it returned them.
/// Pings from [`Encoder::ping`] and Pong and Close frames from the
/// [`Connection`] may be written in between. A writer thread can own the
/// encoder.
#[derive(PartialEq, Eq)]
pub struct Encoder(websocket::Encoder);

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Encoder {
    /// Encode a message as one text frame. Only a [`RelayMessage`] is
    /// accepted, because a relay rejects unmasked frames:
    ///
    /// ```compile_fail,E0308
    /// let (_, mut encoder) = nostrwire::relay::Connection::upgraded();
    /// let id = nostrwire::SubscriptionId::new("s").unwrap();
    /// encoder.frame(&nostrwire::ClientMessage::close(id));
    /// ```
    pub fn frame(&mut self, message: &RelayMessage) -> Vec<u8> {
        self.0.text(&message.to_json())
    }

    /// Encode arbitrary text as one text frame, for a message that
    /// [`RelayMessage`] does not model. The text is not checked, so it is up
    /// to the caller to send a relay-to-client message.
    pub fn text(&mut self, text: &str) -> Vec<u8> {
        self.0.text(text)
    }

    /// Whether this encoder compresses messages.
    pub fn compresses(&self) -> bool {
        self.0.compresses()
    }

    /// Whether compressed messages refer to earlier ones. False when the
    /// client asked for `server_no_context_takeover`; each message is then
    /// compressed on its own.
    pub fn refers_back(&self) -> bool {
        self.0.refers_back()
    }

    /// Encode a Ping frame, for example to keep an idle connection alive. The
    /// payload is at most 125 bytes.
    pub fn ping(&self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.0.ping(payload)
    }
}

enum Path {
    Exact(String),
    Any,
}

enum State {
    Handshake(Vec<u8>),
    Open(Session),
    Closed,
}

/// Decodes socket input for one relay-side connection. Create one per
/// client. The default accepts HTTP/1.1 requests for `/`, with or
/// without a query, answers other paths with 404 and accepts compression
/// with the default [`Compression`]. Configure it before supplying any input. The caller owns the
/// socket and performs all I/O.
pub struct Connection {
    state: State,
    limits: Limits,
    path: Path,
    compression: Option<Compression>,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            state: State::Handshake(Vec::new()),
            limits: Limits::default(),
            path: Path::Exact("/".into()),
            compression: Some(Compression::default()),
        }
    }
}

impl Connection {
    /// Start framing after an HTTP upgrade handled by the host, without
    /// compression.
    pub fn upgraded() -> (Self, Encoder) {
        Self::open(None, None)
    }

    /// Start framing after an HTTP upgrade handled by the host, agreeing to
    /// the client's permessage-deflate offer with `compression` when it has
    /// an acceptable one. `offer` is the request's
    /// `Sec-WebSocket-Extensions` values joined with commas, empty when there
    /// are none. The returned value, when present, goes in the 101 response
    /// as `Sec-WebSocket-Extensions`; without it the connection does not
    /// compress.
    ///
    /// ```
    /// use nostrwire::relay::Connection;
    /// use nostrwire::websocket::Compression;
    ///
    /// let offer = "permessage-deflate; client_max_window_bits";
    /// let (_, encoder, extensions) =
    ///     Connection::upgraded_with_extensions(offer, Compression::new(12));
    /// assert_eq!(extensions.as_deref(), Some("permessage-deflate"));
    /// assert!(encoder.refers_back());
    /// let (_, encoder, none) = Connection::upgraded_with_extensions("", Compression::new(12));
    /// assert_eq!(none, None);
    /// assert!(!encoder.compresses());
    /// ```
    pub fn upgraded_with_extensions(
        offer: &str,
        compression: Compression,
    ) -> (Self, Encoder, Option<String>) {
        let (deflate, extensions) = negotiate(offer).unzip();
        let (connection, encoder) = Self::open(deflate, Some(compression));
        (connection, encoder, extensions)
    }

    fn open(deflate: Option<Deflate>, compression: Option<Compression>) -> (Self, Encoder) {
        let (encoder, session) = websocket::open(Framer::relay(), deflate, compression);
        let connection = Self {
            state: State::Open(session),
            compression,
            ..Self::default()
        };
        (connection, Encoder(encoder))
    }

    /// Replace the default limits.
    pub fn with_limits(self, limits: Limits) -> Self {
        Self { limits, ..self }
    }

    /// Serve the endpoint at `path` instead of `/`. The query string is
    /// ignored when comparing, and other paths get 404.
    pub fn with_path(self, path: impl Into<String>) -> Self {
        Self {
            path: Path::Exact(path.into()),
            ..self
        }
    }

    /// Accept any request target that starts with `/`. Inspect `path` in
    /// [`Received::Opened`] or [`Received::HttpRequest`] to route or reject the
    /// request.
    pub fn with_any_path(self) -> Self {
        Self {
            path: Path::Any,
            ..self
        }
    }

    /// Accept a permessage-deflate (RFC 7692) offer from the client and
    /// compress outgoing messages, with context takeover unless the client
    /// asks for none. Incoming messages are decompressed transparently, and
    /// `max_message_bytes` applies to the decompressed size.
    pub fn with_compression(self, compression: Compression) -> Self {
        Self {
            compression: Some(compression),
            ..self
        }
    }

    /// Decline every permessage-deflate offer, so no message is compressed.
    pub fn without_compression(self) -> Self {
        Self {
            compression: None,
            ..self
        }
    }

    /// Consume input in wire order and return at most one result. Call with
    /// the remaining slice until this returns None, then read more bytes.
    /// Partial headers, frames and messages are kept between calls.
    pub fn receive(&mut self, input: &mut &[u8]) -> Option<Received> {
        match &mut self.state {
            State::Handshake(buffer) => {
                let head = http::read_head(buffer, input, self.limits.max_header_bytes)?;
                let result = head
                    .map_err(|_| BAD)
                    .and_then(|head| handshake(&head, &self.path, self.compression.is_some()));
                self.state = State::Closed;
                Some(match result {
                    Ok((Handshake::Opened(response, headers, path), deflate)) => {
                        let (encoder, session) =
                            websocket::open(Framer::relay(), deflate, self.compression);
                        self.state = State::Open(session);
                        Received::Opened {
                            response,
                            headers,
                            path,
                            encoder: Encoder(encoder),
                        }
                    }
                    Ok((Handshake::Request(received), _)) => received,
                    Err(status) => Received::WriteAndClose(reject(status)),
                })
            }
            State::Open(session) => {
                let event = session.receive(input, self.limits.max_message_bytes)?;
                if event.ends() {
                    self.state = State::Closed;
                }
                Some(match event {
                    Event::Text(text) => {
                        let mut command = None;
                        match ClientMessage::decode(&text, &self.limits, &mut command) {
                            Ok(message) => Received::Message { message, text },
                            Err(Rejection { error, reply }) => Received::Invalid {
                                command: command.map(|name| name.into_owned()),
                                reply,
                                error,
                                text,
                            },
                        }
                    }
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

    /// Finish the input stream. Write any returned bytes before closing the
    /// socket. It returns an HTTP error only for a partial request.
    pub fn receive_eof(&mut self) -> Option<Vec<u8>> {
        match core::mem::replace(&mut self.state, State::Closed) {
            State::Handshake(buffer) if !buffer.is_empty() => Some(reject(BAD)),
            _ => None,
        }
    }

    /// Encode a Close frame to end the connection, such as 1008 with a reason
    /// for a policy violation. Write it, then keep reading: the client's
    /// reply arrives as [`Received::WriteAndClose`] with no bytes. Encode no
    /// more messages with the [`Encoder`] after this frame, because RFC 6455
    /// section 5.5.1 forbids data frames after a Close. The connection must
    /// be open, the code one an endpoint may send (1000–1003, 1007–1014 or
    /// 3000–4999) and the reason at most 123 bytes. It returns an error if a
    /// Close was already sent.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
        match &mut self.state {
            State::Open(session) => session.close(code, reason),
            _ => Err(ProtocolError::new(1002, "connection is not open")),
        }
    }
}

/// Whether an ordinary HTTP request asks for the relay's NIP-11 information
/// document: a `GET` or `HEAD` with an `Accept` header that lists
/// `application/nostr+json`, in any case and with any parameters, unless its
/// weight is `q=0`. A wildcard such as `*/*`, which browsers send, does not
/// count. Pass the `method` and `headers` of [`Received::HttpRequest`].
///
/// ```
/// use nostrwire::RelayInformation;
/// use nostrwire::relay::{self, Connection, Received};
///
/// let request = b"GET / HTTP/1.1\r\nHost: relay.example\r\nAccept: application/nostr+json\r\n\r\n";
/// let mut connection = Connection::default();
/// let Some(Received::HttpRequest { method, headers, default_response, .. }) =
///     connection.receive(&mut &request[..])
/// else {
///     panic!("expected an HTTP request");
/// };
/// let mut information = RelayInformation::default();
/// information.name = Some("example".into());
/// let response = if relay::is_information_request(&method, &headers) {
///     relay::information_response(&method, &information)
/// } else {
///     default_response.to_vec()
/// };
/// assert!(response.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/nostr+json\r\n"));
/// assert!(response.ends_with(br#"{"name":"example"}"#));
/// ```
pub fn is_information_request(method: &str, headers: &[(String, String)]) -> bool {
    matches!(method, "GET" | "HEAD")
        && headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("accept") && http::accepts(value, NOSTR_JSON)
        })
}

/// The HTTP response that serves `information` as a NIP-11 document: 200 OK
/// with `Content-Type: application/nostr+json`, the byte length of the JSON
/// as `Content-Length`, the CORS headers that NIP-11 requires and
/// `Connection: close`, then the JSON. For `HEAD` it has the same headers
/// without the JSON. Send it for a request that [`is_information_request`]
/// accepts, then close the socket. A client sends such a request, and reads
/// the document back, with
/// [`client::Connection::information_request`](crate::client::Connection::information_request).
pub fn information_response(method: &str, information: &RelayInformation) -> Vec<u8> {
    let body = information.to_json();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {NOSTR_JSON}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        body.len(),
        cors!()
    );
    if method != "HEAD" {
        response.push_str(&body);
    }
    response.into_bytes()
}

// Accept the first permessage-deflate offer whose parameters are valid and
// return the response header value.
fn negotiate(offers: &str) -> Option<(Deflate, String)> {
    'offers: for offer in offers.split(',') {
        let Some((name, params)) = http::extension(offer) else {
            continue;
        };
        if !name.eq_ignore_ascii_case(PERMESSAGE_DEFLATE) {
            continue;
        }
        let mut deflate = Deflate {
            inflate_keeps_window: true,
            compress_keeps_window: true,
            window_bits: 15,
        };
        let mut response = String::from(PERMESSAGE_DEFLATE);
        for (param, value) in params {
            match (param.as_str(), value) {
                ("server_no_context_takeover", None) => {
                    deflate.compress_keeps_window = false;
                    response.push_str("; server_no_context_takeover");
                }
                ("client_no_context_takeover", None) => {
                    deflate.inflate_keeps_window = false;
                    response.push_str("; client_no_context_takeover");
                }
                ("server_max_window_bits", value) => {
                    let Some(bits) = window_bits(value) else {
                        continue 'offers;
                    };
                    deflate.window_bits = bits;
                    response.push_str(&format!("; server_max_window_bits={bits}"));
                }
                // The window is a hint to the server. The inflater keeps a
                // full 32 KiB window, so it accepts any client window size.
                ("client_max_window_bits", None) => {}
                ("client_max_window_bits", value) if window_bits(value).is_some() => {}
                _ => continue 'offers,
            }
        }
        return Some((deflate, response));
    }
    None
}

fn path_matches(rule: &Path, target: &str) -> bool {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    match rule {
        Path::Exact(expected) => path == expected,
        Path::Any => true,
    }
}

// A complete request: an upgrade, with its response, headers and path, or
// an ordinary HTTP request.
enum Handshake {
    Opened(Vec<u8>, Vec<(String, String)>, String),
    Request(Received),
}

fn handshake(
    request: &[u8],
    rule: &Path,
    accept_deflate: bool,
) -> Result<(Handshake, Option<Deflate>), &'static str> {
    fn set_once<'a>(slot: &mut Option<&'a str>, value: &'a str) -> Result<(), &'static str> {
        if slot.replace(value).is_some() || value.is_empty() {
            Err(BAD)
        } else {
            Ok(())
        }
    }
    let (first, headers) = http::split_head(request).ok_or(BAD)?;
    // The request target becomes `path`, so the request line must be UTF-8.
    let first = core::str::from_utf8(first).map_err(|_| BAD)?;
    let request: Vec<_> = first.split(' ').collect();
    let path = match request.as_slice() {
        // The target becomes `path`, so it holds no control characters, not
        // even the HTAB that split_head allows in the line.
        [method, _, "HTTP/1.1"] if !http::token(method.as_bytes()) => return Err(BAD),
        [_, target, "HTTP/1.1"] if target.bytes().any(|c| c.is_ascii_control()) => {
            return Err(BAD);
        }
        [_, target, "HTTP/1.1"] if target.starts_with('/') => {
            if !path_matches(rule, target) {
                return Err("404 Not Found");
            }
            target.to_string()
        }
        [_, _, "HTTP/1.1"] => return Err("404 Not Found"),
        _ => return Err(BAD),
    };
    let method = request[0];
    let (mut connection, mut upgrade) = (false, false);
    let (mut host, mut key, mut version) = (None, None, None);
    let mut extensions = String::new();
    for (name, value) in &headers {
        match name.as_str() {
            "connection" => connection |= has_token(value, "upgrade"),
            "upgrade" => upgrade |= has_token(value, "websocket"),
            "host" => set_once(&mut host, value)?,
            "sec-websocket-key" => set_once(&mut key, value)?,
            "sec-websocket-version" => set_once(&mut version, value)?,
            "transfer-encoding" => return Err(BAD),
            "content-length" if value != "0" => return Err(BAD),
            "sec-websocket-extensions" => {
                extensions.push_str(value);
                extensions.push(',');
            }
            _ => {}
        }
    }
    // RFC 9112 section 3.2: a missing or invalid Host gets 400.
    if host.is_none_or(|host| http::authority(host).is_err()) {
        return Err(BAD);
    }
    // Only `Upgrade: websocket` makes a WebSocket handshake. Without it the
    // request is ordinary, so a proxy that always sends `Connection: upgrade`,
    // or an `Upgrade: h2c` offer, which RFC 9110 section 7.8 lets a server
    // ignore, still reaches the NIP-11 document.
    if !upgrade {
        let default_response = match method {
            "GET" => GET_RESPONSE,
            "HEAD" => HEAD_RESPONSE,
            "OPTIONS" => OPTIONS_RESPONSE,
            _ => OTHER_RESPONSE,
        };
        return Ok((
            Handshake::Request(Received::HttpRequest {
                method: method.to_string(),
                headers,
                path,
                default_response,
            }),
            None,
        ));
    }
    // RFC 6455 section 4.1: the opening handshake is a GET request.
    if method != "GET" || !connection {
        return Err(BAD);
    }
    let key = key.filter(|k| websocket::valid_key(k)).ok_or(BAD)?;
    if version.ok_or(BAD)? != "13" {
        return Err("426 Upgrade Required");
    }
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        websocket::accept(key)
    );
    let deflate = accept_deflate.then(|| negotiate(&extensions)).flatten();
    let deflate = deflate.map(|(deflate, value)| {
        response.push_str(&format!("Sec-WebSocket-Extensions: {value}\r\n"));
        deflate
    });
    response.push_str("\r\n");
    Ok((
        Handshake::Opened(response.into_bytes(), headers, path),
        deflate,
    ))
}

fn reject(status: &str) -> Vec<u8> {
    let version = if status == "426 Upgrade Required" {
        "Sec-WebSocket-Version: 13\r\n"
    } else {
        ""
    };
    format!("HTTP/1.1 {status}\r\n{version}Connection: close\r\nContent-Length: 0\r\n\r\n")
        .into_bytes()
}
