//! HTTP/1.1 pieces shared by the relay request and the client response.

use crate::prelude::*;

/// Why an HTTP head could not be read.
pub(crate) enum HeadError {
    /// A bare LF or an empty first line.
    Malformed,
    /// The head reached the size limit before its end.
    TooLong,
}

/// Read an HTTP head byte by byte until the blank line, keeping partial input
/// in `buffer` between calls. Bytes after the head stay in `input`, because a
/// peer may send frames in the same read.
pub(crate) fn read_head(
    buffer: &mut Vec<u8>,
    input: &mut &[u8],
    max: usize,
) -> Option<Result<Vec<u8>, HeadError>> {
    while let Some((&byte, rest)) = input.split_first() {
        *input = rest;
        buffer.push(byte);
        if byte == b'\n' {
            if !buffer.ends_with(b"\r\n") || buffer.as_slice() == b"\r\n" {
                return Some(Err(HeadError::Malformed));
            }
            if buffer.ends_with(b"\r\n\r\n") {
                return Some(Ok(core::mem::take(buffer)));
            }
        }
        if buffer.len() >= max {
            return Some(Err(HeadError::TooLong));
        }
    }
    None
}

/// Read one line through its CRLF as [`read_head`] reads a head, such as a
/// chunk-size line of a chunked body.
pub(crate) fn read_line(
    buffer: &mut Vec<u8>,
    input: &mut &[u8],
    max: usize,
) -> Option<Result<Vec<u8>, HeadError>> {
    while let Some((&byte, rest)) = input.split_first() {
        *input = rest;
        buffer.push(byte);
        if byte == b'\n' {
            if !buffer.ends_with(b"\r\n") {
                return Some(Err(HeadError::Malformed));
            }
            return Some(Ok(core::mem::take(buffer)));
        }
        if buffer.len() >= max {
            return Some(Err(HeadError::TooLong));
        }
    }
    None
}

/// Whether `name` is an HTTP token, as header names and methods are.
pub(crate) fn token(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(c))
}

/// Header names, lowercased, and values in order, as both roles report them.
pub(crate) type Headers = Vec<(String, String)>;

// Whether a line holds a control character other than HTAB, which neither a
// header value nor a request or status line may contain (RFC 9110 section
// 5.5, RFC 9112 sections 3 and 4).
fn has_control(line: &[u8]) -> bool {
    line.iter().any(|&c| (c < 32 && c != b'\t') || c == 127)
}

/// Split a head from [`read_head`] into its first line and its header fields.
/// Values are trimmed and may contain obs-text (bytes 0x80 to 0xFF), which
/// HTTP allows; bytes that are not UTF-8 become U+FFFD. Every field this crate
/// interprets expects ASCII, so the replacement never makes an invalid value
/// valid. None when the first line holds a control character other than HTAB
/// or a later line is not a valid header field.
pub(crate) fn split_head(head: &[u8]) -> Option<(&[u8], Headers)> {
    // read_head guarantees that every LF follows a CR.
    let mut lines = head
        .split(|&c| c == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let first = lines.next().filter(|line| !has_control(line))?;
    let headers = lines
        .take_while(|line| !line.is_empty())
        .map(|line| {
            let colon = line.iter().position(|&c| c == b':')?;
            let (name, raw) = (&line[..colon], &line[colon + 1..]);
            if !token(name) || has_control(raw) {
                return None;
            }
            let value = raw.trim_ascii_start().trim_ascii_end();
            let name = String::from_utf8(name.to_ascii_lowercase()).expect("token is ASCII");
            Some((name, String::from_utf8_lossy(value).into_owned()))
        })
        .collect::<Option<_>>()?;
    Some((first, headers))
}

/// Why [`authority`] rejected a URL authority or `Host` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorityError {
    UserInfo,
    NoHost,
    InvalidIpv6,
    InvalidHost,
    InvalidPort,
}

/// The parts of a valid authority: the host without IPv6 brackets, and the
/// port, None when it is absent or empty.
pub(crate) struct Authority<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: Option<u16>,
}

/// Check a URL authority or `Host` value (RFC 3986 section 3.2, RFC 9112
/// section 3.2): a bracketed IPv6 address, or a reg-name or IPv4 address made
/// of unreserved characters and sub-delims, then an optional port from 1 to
/// 65535. User information, percent-encoding and IPvFuture are not accepted,
/// because a client resolves the host as written.
pub(crate) fn authority(text: &str) -> Result<Authority<'_>, AuthorityError> {
    if text.contains('@') {
        return Err(AuthorityError::UserInfo);
    }
    let (host, port) = match text.strip_prefix('[') {
        Some(literal) => literal
            .split_once(']')
            .filter(|(host, _)| {
                host.contains(':')
                    && host
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() || b":.".contains(&c))
            })
            .ok_or(AuthorityError::InvalidIpv6)?,
        None => {
            let (host, port) = text.split_at(text.find(':').unwrap_or(text.len()));
            if !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&c))
            {
                return Err(AuthorityError::InvalidHost);
            }
            (host, port)
        }
    };
    if host.is_empty() {
        return Err(AuthorityError::NoHost);
    }
    let port = match port {
        "" | ":" => None,
        port => Some(
            port.strip_prefix(':')
                .filter(|digits| digits.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|digits| digits.parse().ok())
                .filter(|&port| port != 0)
                .ok_or(AuthorityError::InvalidPort)?,
        ),
    };
    Ok(Authority { host, port })
}

/// Whether a comma-separated header value contains `token`, ignoring case.
pub(crate) fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim_matches([' ', '\t']).eq_ignore_ascii_case(token))
}

/// Whether an `Accept` header value lists `media_type`, ignoring case and
/// parameters, unless its weight is zero (RFC 9110 section 12.5.1). A range
/// such as `*/*` does not count. A comma or semicolon inside a quoted
/// parameter value separates nothing.
pub(crate) fn accepts(value: &str, media_type: &str) -> bool {
    fn trim(text: &str) -> &str {
        text.trim_matches([' ', '\t'])
    }
    split_unquoted(value, b',').into_iter().any(|range| {
        let mut parts = split_unquoted(range, b';').into_iter().map(trim);
        parts
            .next()
            .is_some_and(|name| name.eq_ignore_ascii_case(media_type))
            && !parts.any(|param| {
                param.split_once('=').is_some_and(|(name, weight)| {
                    trim(name).eq_ignore_ascii_case("q") && trim(weight).parse::<f64>() == Ok(0.0)
                })
            })
    })
}

// Split `text` at each `separator` outside a quoted-string, in which a
// backslash escapes the next byte (RFC 9110 section 5.6.4).
fn split_unquoted(text: &str, separator: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, byte) in text.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            _ if byte == separator && !quoted => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The permessage-deflate parameters agreed for one connection, from the
/// point of view of this side.
pub(crate) struct Deflate {
    /// Whether the peer may refer to earlier messages, so the inflater keeps
    /// its window: no `client_no_context_takeover` for a relay, no
    /// `server_no_context_takeover` for a client.
    pub(crate) inflate_keeps_window: bool,
    /// Whether the peer lets us refer to earlier messages when sending: no
    /// `server_no_context_takeover` for a relay, no
    /// `client_no_context_takeover` for a client.
    pub(crate) compress_keeps_window: bool,
    /// The LZ77 window for outgoing messages: `server_max_window_bits` for a
    /// relay, `client_max_window_bits` for a client.
    pub(crate) window_bits: u8,
}

pub(crate) const PERMESSAGE_DEFLATE: &str = "permessage-deflate";

/// The media type of a NIP-11 document.
pub(crate) const NOSTR_JSON: &str = "application/nostr+json";

/// A `*_max_window_bits` value from 8 to 15: ASCII digits without a sign or
/// leading zeros (RFC 7692 section 7.1.2).
pub(crate) fn window_bits(value: Option<&str>) -> Option<u8> {
    let value = value?;
    if value.starts_with('0') || !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|bits| (8..=15).contains(bits))
}

/// Extension parameters: lowercase names and optional unquoted values.
pub(crate) type Params<'a> = Vec<(String, Option<&'a str>)>;

/// Split one `Sec-WebSocket-Extensions` element such as
/// `permessage-deflate; server_max_window_bits="10"` into its name and
/// parameters, with lowercase parameter names and unquoted values. None when
/// a parameter repeats or there are more than the four that
/// permessage-deflate defines, which also keeps the repeat check cheap.
pub(crate) fn extension(element: &str) -> Option<(&str, Params<'_>)> {
    let mut parts = element
        .split(';')
        .map(|part| part.trim_matches([' ', '\t']));
    let name = parts.next().unwrap_or_default();
    let mut params: Params = Vec::new();
    for part in parts {
        if params.len() == 4 {
            return None;
        }
        let (param, value) = match part.split_once('=') {
            Some((param, value)) => {
                let value = value.trim_matches([' ', '\t']);
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                (param.trim_matches([' ', '\t']), Some(value))
            }
            None => (part, None),
        };
        let param = param.to_ascii_lowercase();
        if params.iter().any(|(seen, _)| *seen == param) {
            return None;
        }
        params.push((param, value));
    }
    Some((name, params))
}
