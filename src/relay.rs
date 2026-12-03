//! The relay side: accept a client's HTTP upgrade, decode [`ClientMessage`]s
//! and encode [`RelayMessage`]s.
//!
//! This example answers a Ping split across two reads after the host
//! performed the HTTP upgrade.
//!
//! ```
//! use nostrwire::relay::{Connection, Received};
//!
//! let mut connection = Connection::upgraded();
//! let mut first = &[0x89, 0x81, 1, 2][..];
//! assert_eq!(connection.receive(&mut first), None);
//! let mut rest = &[3, 4, b'?' ^ 1][..];
//! assert_eq!(
//!     connection.receive(&mut rest),
//!     Some(Received::Write(vec![0x8a, 1, b'?']))
//! );
//! ```
use crate::prelude::*;
use crate::websocket::http::{self, Deflate, PERMESSAGE_DEFLATE, has_token, window_bits};
use crate::websocket::{self, Event, Limits, OPCODE_PING, ProtocolError, Session};
use crate::{ClientMessage, ParseError, Rejection, RelayMessage};
use core::fmt;

const GET_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Connection: close\r\n\r\n\
    Please use a Nostr client to connect.";
const HEAD_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Connection: close\r\n\r\n";
// NIP-11 asks relays to accept CORS requests, so a preflight succeeds.
const OPTIONS_RESPONSE: &[u8] = b"HTTP/1.1 204 No Content\r\n\
    Allow: GET, HEAD, OPTIONS\r\n\
    Access-Control-Allow-Origin: *\r\n\
    Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
    Access-Control-Allow-Headers: *\r\n\
    Connection: close\r\n\r\n";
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
        /// The reply to send: a `NOTICE`, an `OK` for an event whose ID could
        /// be read, or a `CLOSED` or `NEG-ERR` for the request's subscription.
        reply: RelayMessage,
        /// What is wrong with the message.
        error: ParseError,
        /// The message as received.
        text: String,
    },
    /// A WebSocket upgrade. Write the response and continue. From now on,
    /// encode outgoing messages with [`Connection::encoder`].
    Opened {
        /// The HTTP 101 response to write. It includes the
        /// `Sec-WebSocket-Extensions` header when compression was agreed.
        response: Vec<u8>,
        /// Lowercase header names and their values in request order. Value
        /// bytes that are not UTF-8, which HTTP allows, become U+FFFD.
        headers: Vec<(String, String)>,
        /// The request target, such as `/` or `/nostr?token=x`, including any query.
        path: String,
    },
    /// An ordinary HTTP request without a body, such as a NIP-11 GET or a
    /// CORS preflight. Write an HTTP response and close the socket.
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
        /// headers without the text for `HEAD`, 204 with CORS headers
        /// allowing any origin for `OPTIONS`, as NIP-11 asks, and 405 Method
        /// Not Allowed for other methods.
        default_response: &'static [u8],
    },
    /// Write these bytes (a Pong) and continue.
    Write(Vec<u8>),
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

/// Encodes outgoing frames for one relay-side connection. Get it from
/// [`Connection::encoder`] and pass it to [`RelayMessage::to_frame`]. Relay
/// frames are not masked.
///
/// Each message is compressed on its own, without referring to earlier ones.
/// The encoder is deterministic, so equal relay encoders produce equal
/// frames, and a relay can encode a broadcast once per distinct encoder and
/// write the same bytes to many connections.
///
/// The encoder is `Copy`, so a writer thread can keep its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Encoder(websocket::Encoder);

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Encoder {
    /// Whether this encoder compresses messages.
    pub fn compresses(&self) -> bool {
        self.0.compresses()
    }

    /// Encode arbitrary text as one text frame, for a message that
    /// [`RelayMessage`] does not model. The text is not checked, so it is up
    /// to the caller to send a relay-to-client message. Short messages, and
    /// messages that do not get smaller, are sent uncompressed.
    pub fn text(&self, text: &str) -> Vec<u8> {
        self.0.text(text)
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
/// without a query, answers other paths with 404 and does not accept
/// compression. Configure it before supplying any input. The caller owns the
/// socket and performs all I/O.
pub struct Connection {
    state: State,
    limits: Limits,
    path: Path,
    accept_deflate: bool,
    encoder: Encoder,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            state: State::Handshake(Vec::new()),
            limits: Limits::default(),
            path: Path::Exact("/".into()),
            accept_deflate: false,
            encoder: Encoder(websocket::Encoder::relay()),
        }
    }
}

impl Connection {
    /// Start framing after an HTTP upgrade handled by the host, without
    /// compression.
    pub fn upgraded() -> Self {
        Self::open(None)
    }

    /// Start framing after an HTTP upgrade handled by the host, agreeing to
    /// the client's permessage-deflate offer when it has an acceptable one.
    /// `offer` is the request's `Sec-WebSocket-Extensions` values joined with
    /// commas, empty when there are none. The returned value, when present,
    /// goes in the 101 response as `Sec-WebSocket-Extensions`; without it the
    /// connection does not compress.
    ///
    /// ```
    /// use nostrwire::relay::Connection;
    ///
    /// let offer = "permessage-deflate; client_max_window_bits";
    /// let (connection, extensions) = Connection::upgraded_with_deflate(offer);
    /// assert_eq!(extensions.as_deref(), Some("permessage-deflate"));
    /// assert!(connection.encoder().compresses());
    /// assert_eq!(Connection::upgraded_with_deflate("").1, None);
    /// ```
    pub fn upgraded_with_deflate(offer: &str) -> (Self, Option<String>) {
        let (deflate, extensions) = negotiate(offer).unzip();
        (Self::open(deflate), extensions)
    }

    fn open(deflate: Option<Deflate>) -> Self {
        let (encoder, session) = websocket::open(websocket::Encoder::relay(), deflate);
        Self {
            state: State::Open(session),
            encoder: Encoder(encoder),
            ..Self::default()
        }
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

    /// Accept a permessage-deflate (RFC 7692) offer from the client. Incoming
    /// messages are then decompressed transparently, and
    /// [`Connection::encoder`] compresses outgoing text frames.
    /// `max_message_bytes` applies to the decompressed size.
    pub fn with_deflate(self) -> Self {
        Self {
            accept_deflate: true,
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
                    .and_then(|head| handshake(&head, &self.path, self.accept_deflate));
                self.state = State::Closed;
                Some(match result {
                    Ok((received @ Received::Opened { .. }, deflate)) => {
                        let (encoder, session) = websocket::open(self.encoder.0, deflate);
                        self.encoder = Encoder(encoder);
                        self.state = State::Open(session);
                        received
                    }
                    Ok((received, _)) => received,
                    Err(status) => Received::WriteAndClose(reject(status)),
                })
            }
            State::Open(session) => {
                let event = session.receive(input, self.limits.max_message_bytes)?;
                if event.ends() {
                    self.state = State::Closed;
                }
                Some(match event {
                    Event::Text(text) => match ClientMessage::parse(&text) {
                        Ok(message) => Received::Message { message, text },
                        Err(Rejection { error, reply }) => Received::Invalid { reply, error, text },
                    },
                    Event::Write(bytes) => Received::Write(bytes),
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

    /// The encoder for outgoing messages, which compresses them when the
    /// client agreed to permessage-deflate. Pass it to
    /// [`RelayMessage::to_frame`]. It is `Copy`, so a writer thread can keep
    /// its own after [`Received::Opened`]. Before the upgrade it writes
    /// uncompressed frames.
    pub fn encoder(&self) -> Encoder {
        self.encoder
    }

    /// Encode a Ping frame, for example to keep an idle connection alive. The
    /// payload is at most 125 bytes.
    pub fn ping(&self, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        self.encoder.0.control(OPCODE_PING, payload)
    }

    /// Encode a Close frame to end the connection, such as 1008 with a reason
    /// for a policy violation. Write it, then keep reading: the client's
    /// reply arrives as [`Received::WriteAndClose`] with no bytes. Encode no
    /// more messages with the [`Encoder`] after this frame, because RFC 6455
    /// section 5.5.1 forbids data frames after a Close. The connection must
    /// be open, the code one an endpoint may send (1000–1003, 1007–1014 or
    /// 3000–4999) and the reason at most 123 bytes.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
        match &mut self.state {
            State::Open(session) => session.close(code, reason),
            _ => Err(ProtocolError::new(1002, "connection is not open")),
        }
    }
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
            window_bits: 15,
        };
        let mut response = String::from(PERMESSAGE_DEFLATE);
        for (param, value) in params {
            match (param.as_str(), value) {
                ("server_no_context_takeover", None) => {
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

fn handshake(
    request: &[u8],
    rule: &Path,
    accept_deflate: bool,
) -> Result<(Received, Option<Deflate>), &'static str> {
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
    let upgrading = connection
        || headers
            .iter()
            .any(|(name, _)| name == "upgrade" || name.starts_with("sec-websocket-"));
    if !upgrading {
        let default_response = match method {
            "GET" => GET_RESPONSE,
            "HEAD" => HEAD_RESPONSE,
            "OPTIONS" => OPTIONS_RESPONSE,
            _ => OTHER_RESPONSE,
        };
        return Ok((
            Received::HttpRequest {
                method: method.to_string(),
                headers,
                path,
                default_response,
            },
            None,
        ));
    }
    // RFC 6455 section 4.1: the opening handshake is a GET request.
    if method != "GET" || !connection || !upgrade {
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
        Received::Opened {
            response: response.into_bytes(),
            headers,
            path,
        },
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
