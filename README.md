# nostrwire: Sans-I/O Nostr wire protocol for relays and clients

> [!WARNING]
> **Expect breaking changes.** The API changes whenever a better design turns up, with no promise of stability, on the assumption that callers, with the help of AI coding tools, can follow each change.

nostrwire converts between socket bytes and Nostr messages, for relays and for clients. It is Sans-I/O: the application owns the socket, the threads and the clock, and nostrwire only turns bytes into typed messages and messages into bytes.

- `no_std`: uses only `core` and `alloc`, with no dependencies and no `unsafe` code. Builds for `wasm32-unknown-unknown` and for bare-metal targets with atomic compare-and-swap, such as `riscv32imac-unknown-none-elf`. Requires Rust 1.88.
- Handles the HTTP upgrade, WebSocket framing and permessage-deflate (RFC 6455, RFC 7692) on both sides, compressing by default.
- Covers NIP-01 messages, filters and filter matching, BIP-340 signature verification, and NIPs 11, 42, 45, 50, 67 and 77.
- The types rule out empty or overlong subscription IDs, malformed IDs and keys, and empty tags. Encoded messages parse back to equal values within the receiver's limits. Callers supply the machine-readable prefix for `OK` and `CLOSED` and lowercase hex for the `#e` and `#p` values of a filter.
- Does not handle private keys. You sign events with a signer of your choice.

## How it works

Both roles work the same way. Create one connection per socket. Pass bytes read from the socket as a slice (`&[u8]`) to `connection.receive(&mut input)`. The connection handles the HTTP upgrade and reassembles WebSocket frames into Nostr messages. Each call returns at most one result and advances `input` past the consumed bytes. Handle the result, then call again with the remaining slice until the method returns `None`. The connection keeps partial headers and frames between reads.

To send, call `encoder.frame(&message)` to get a complete WebSocket text frame. The encoder arrives with `Received::Opened` when the connection opens. A relay gets a `relay::Encoder`, which frames only a `RelayMessage`, and a client gets a `client::Encoder`, which frames only a `ClientMessage`, so a message cannot be framed for the wrong side. For a message that these types do not model, `encoder.text(json)` frames arbitrary text. It masks the frame as the encoder's role requires but does not check which side the text is for. Every message goes through the one encoder, because compressed messages refer to earlier ones; a writer thread can own it.

This client subscribes to notes over a blocking `TcpStream` and prints each relay message:

```rust,no_run
use nostrwire::client::{Connection, Received};
use nostrwire::{ClientMessage, Filter, SubscriptionId};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let seed = [0; 32]; // Use 32 random bytes from the operating system.
    let mut connection = Connection::new("ws://127.0.0.1:8080/", seed)?;
    let mut socket = TcpStream::connect(connection.address().unwrap())?;
    socket.write_all(&connection.request())?;
    let mut buffer = [0; 4096];
    let mut encoder = None;
    loop {
        let n = socket.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        let mut input = &buffer[..n];
        while let Some(received) = connection.receive(&mut input) {
            match received {
                Received::Opened { encoder: agreed, .. } => {
                    let encoder = encoder.insert(agreed);
                    let notes = Filter { kinds: Some([1].into()), ..Filter::default() };
                    let req = ClientMessage::req(SubscriptionId::new("notes")?, notes);
                    socket.write_all(&encoder.frame(&req))?;
                }
                Received::Message { text, .. } => println!("{text}"),
                Received::Invalid { error, text } => eprintln!("{error}: {text}"),
                Received::Write(bytes) => socket.write_all(&bytes)?,
                Received::WriteAndClose(bytes) | Received::Failed { bytes, .. } => {
                    // Let the relay close TCP first, then read until EOF.
                    socket.write_all(&bytes)?;
                    socket.shutdown(Shutdown::Write)?;
                }
                Received::Refused { status, .. } => return Err(format!("HTTP {status}").into()),
                _ => {}
            }
        }
    }
}
```

[examples/client.rs](examples/client.rs) and [examples/relay.rs](examples/relay.rs) are complete programs.

## Relay

### Receive from a client

Create one `nostrwire::relay::Connection::default()` per client socket.

| `nostrwire::relay::Received` | Application action |
| --- | --- |
| `Message { message, text }` | Handle the decoded `ClientMessage`, including authentication, count, and reconciliation requests. For an `EVENT`, `event.verify()` returns a `VerifyError` that says whether the ID or the signature is wrong; answer it with `RelayMessage::ok(event.id, false, format!("invalid: {error}"))`. `text` is the message as received. To store an `EVENT` as JSON, store `event.to_json()`, not `text`: members, spacing and escapes outside the signed fields are not covered by the signature, so anyone could have padded or altered them. |
| `Invalid { command, reply, error, text }` | The Nostr message `text` was malformed. Write `encoder.frame(&reply)` to send the error response. The `ParseError` names the problem. When readable, `command` identifies the request. A `CLOSED` reply to a `REQ` ends the subscription. A `CLOSED` reply to a `COUNT` leaves a subscription with the same ID alone. A `NEG-ERR` reply ends that NIP-77 session. |
| `Opened { response, headers, path, encoder }` | Write the HTTP upgrade response, then continue. The headers include proxy fields such as `x-forwarded-for`. From now on, encode outgoing messages with `encoder`. |
| `HttpRequest { method, headers, path, default_response }` | For an ordinary request without a body, write an HTTP response, then close the socket. When `relay::is_information_request(&method, &headers)` holds, the request is a NIP-11 `GET` or `HEAD` with `Accept: application/nostr+json`: write `relay::information_response(&method, &information)`, which serves a `RelayInformation` as JSON. Otherwise write the default response or choose one using the method and headers. The default answers `GET` with a short text, `HEAD` with the same headers and no body, a CORS preflight (`OPTIONS`) with 204, and other methods with 405. The NIP-11 response and the default `GET`, `HEAD` and `OPTIONS` responses carry the `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` headers that NIP-11 requires, allowing any origin. |
| `Write(bytes)` | Write these bytes (a Pong), then continue. |
| `Pong(payload)` | The peer sent a Pong. Match `payload` against a Ping you sent with `encoder.ping(payload)` to track liveness. Nothing needs to be written. |
| `WriteAndClose(bytes)` | Write these bytes (an HTTP error or the echo of the client's Close), then close the socket. The bytes are empty when the client answers a Close you sent. |
| `Failed { error, bytes }` | The client broke the WebSocket protocol. Write the Close frame in `bytes`, which carries `error.code`, then close the socket. The bytes are empty when you already sent a Close. |

At EOF, call `connection.receive_eof()`. Write any bytes it returns before closing the socket. It returns bytes only for a partial HTTP request.

`RelayInformation::default()` with its fields set builds the NIP-11 document. Every field is optional. The `pubkey` and `self_pubkey` fields are bytes, so they encode as the hex keys that NIP-11 requires. [Extra JSON members](#extra-json-members) such as `relay_countries` go in `RelayInformation::extra`.

### Send to a client

Call `encoder.frame(&message)` with a `RelayMessage`. The encoder compresses the frame when the client agreed to permessage-deflate. Constructors such as `RelayMessage::ok`, `eose`, `closed`, `notice` and `count` leave the optional fields empty, and `RelayMessage::event` takes an `Event` or an `Arc<Event>`. Replies take the `SubscriptionId` from the client's request, which was checked when it was parsed. For storage that keeps events as JSON, `RelayMessage::event_json(&id, stored)` builds the `EVENT` without parsing the event again; frame it with `encoder.text`. It escapes the ID but trusts `stored` to be the `Event::to_json` of an event that was parsed before it was stored.

```rust
use std::io::{self, Write};
use nostrwire::{RelayMessage, SubscriptionId, relay::Encoder};

fn send_eose(socket: &mut impl Write, encoder: &mut Encoder, id: &SubscriptionId) -> io::Result<()> {
    socket.write_all(&encoder.frame(&RelayMessage::eose(id.clone())))
}
```

Write frames in the order the encoder returned them; see [Compression](#compression).

To end a connection, write `connection.close(code, reason)?` and keep reading until `WriteAndClose` arrives. `encoder.ping(payload)?` encodes a keepalive Ping, so a writer task that holds only the encoder can send one.

### Configure the endpoint

Each setting must be made before the first input.

```rust
use nostrwire::{relay, websocket};

let mut limits = websocket::Limits::default();
limits.max_message_bytes = 512 * 1024;
let connection = relay::Connection::default()
    .with_limits(limits)
    .with_path("/nostr")
    .with_compression(websocket::Compression::new(10));
```

| Setting | Default | Effect |
| --- | --- | --- |
| `with_limits` | 16 KiB of HTTP request headers, 1 MiB per incoming message, 1000 filters per `REQ` or `COUNT` | Larger requests get 400, and larger messages close the connection with 1009. With compression, the message limit applies to the decompressed size. A request with more filters gets `CLOSED` and the connection stays open. Decoding a message requests at most about 25 times its size from the allocator, plus about 300 KiB for the filters; an allocator that rounds blocks up to powers of two can use about 1.5 times as much, and fragmentation comes on top. Choose `max_message_bytes` for your memory budget with that in mind. Set a limit to `usize::MAX` to lift it. |
| `with_path` | `/` | Accept the upgrade and ordinary requests without a body at this path, ignoring any query. Other paths get 404. |
| `with_any_path` | | Accept every path that starts with `/`. Route or reject by the `path` in `Opened` or `HttpRequest`. |
| `with_compression` | `Compression::default()`, a 12-bit window | Accept a permessage-deflate (RFC 7692) offer and compress outgoing messages with the given window and effort, such as `Compression::new(12).with_effort(Effort::Fast)`; see [Compression](#compression). Compressed incoming messages are decompressed transparently. |
| `without_compression` | | Decline every permessage-deflate offer. |

When the application handles the HTTP upgrade itself, for example in an HTTP server framework, use `relay::Connection::upgraded()` instead, which returns the connection and an encoder that does not compress. To compress, pass the request's `Sec-WebSocket-Extensions` values to `relay::Connection::upgraded_with_extensions(offer, Compression::default())`, and send the value it returns as `Sec-WebSocket-Extensions` in the 101 response.

## Client

### Connect to a relay

Create one `nostrwire::client::Connection::new(url, seed)?` per relay socket. The URL uses `ws://` or `wss://`. Connect a socket to `connection.address()`, which defaults to port 80 or 443, write `connection.request()`, then pass what the relay sends to `receive`. The application handles TLS for `wss://`.

The `seed` is 32 secret random bytes, fresh for each connection. A client must mask every frame it sends with a key the network cannot predict (RFC 6455 section 10.3), and the connection derives the `Sec-WebSocket-Key` and every mask from the seed. nostrwire does not draw randomness itself because `core` and `alloc` have no source of it. Take the seed from the operating system's random number generator, or from `crypto.getRandomValues` in a browser.

### Receive from a relay

| `nostrwire::client::Received` | Application action |
| --- | --- |
| `Message { message, text }` | Handle the decoded `RelayMessage`. Call `Event::verify` on events from relays you do not trust. `text` is the message as received. To store an event as JSON, store `event.to_json()`, which holds only the signed fields. |
| `Invalid { error, text }` | The relay sent a malformed or unknown message `text`. The `ParseError` names the problem. The connection stays open. |
| `Opened { headers, encoder }` | The relay accepted the upgrade. From now on, encode outgoing messages with `encoder`. |
| `Refused { status, headers }` | The relay answered with a final HTTP status other than 101, such as 404 or a redirect with a `location` header. Close the socket. Interim 1xx responses before it, such as 103 Early Hints, are skipped. |
| `Write(bytes)` | Write these bytes (a Pong), then continue. |
| `Pong(payload)` | The peer sent a Pong. Match `payload` against a Ping you sent with `encoder.ping(payload)` to track liveness. Nothing needs to be written. |
| `WriteAndClose(bytes)` | Write these bytes (the echo of the relay's Close). Then shut down the socket's write side, read until EOF or a timeout, and close the socket, so the relay closes the TCP connection first (RFC 6455 section 7.1.1). The bytes are empty when the relay answers a Close you sent. |
| `Failed { error, bytes }` | The relay broke the WebSocket protocol. Write `bytes`, then close the socket as for `WriteAndClose`. The bytes are empty when you already sent a Close. For an invalid upgrade response, such as a wrong `Sec-WebSocket-Accept` or an extension the client did not offer, `bytes` is empty and `error.code` is 1002. |

Frames that arrive in the same read as the upgrade response are kept and decoded.

At EOF, call `connection.receive_eof()`. It returns `Failed` when the relay closed the socket before the upgrade response ended, and nothing once the connection is open.

### Send to a relay

Call `encoder.frame(&message)` with a `ClientMessage`. The frame is masked, and compressed when the relay agreed to permessage-deflate. `ClientMessage::req`, `count` and `close` build the common requests, and a struct literal ending in `..Filter::default()` builds a filter. A request takes one `Filter`, or a `Vec<Filter>` for several. `SubscriptionId::new` checks that an ID is non-empty and at most 64 characters (Unicode scalar values), as NIP-01 requires.

```rust
use nostrwire::{ClientMessage, Filter, SubscriptionId, client};

let (mut connection, mut encoder) = client::Connection::upgraded([7; 32]);
let notes = Filter {
    kinds: Some([1].into()),
    limit: Some(10),
    ..Filter::default()
};
let req = ClientMessage::req(SubscriptionId::new("notes").unwrap(), notes);
assert_eq!(req.to_json(), r#"["REQ","notes",{"kinds":[1],"limit":10}]"#);
let frame = encoder.frame(&req);
assert_eq!(frame[1] & 0x80, 0x80); // masked
assert!(connection.close(1000, "").is_ok());
```

To end a connection, write `connection.close(1000, "")?` and keep reading until `WriteAndClose` arrives, then close the socket as that row describes. `close` returns an error if a Close was already sent. `encoder.ping(payload)?` encodes a keepalive Ping with a fresh mask, like every other frame.

### Configure the client

| Setting | Default | Effect |
| --- | --- | --- |
| `with_limits` | 16 KiB of HTTP response headers, 1 MiB per incoming message | Longer response headers, counting any interim 1xx responses before them, fail the upgrade, and larger messages close the connection with 1009. With compression, the message limit applies to the decompressed size. For a NIP-11 request, a larger document fails with 1009, and a chunked body's chunk-size lines and trailer section each get the header limit. |
| `with_compression` | `Compression::default()`, a 12-bit window | Offer permessage-deflate with `client_max_window_bits` and, when the relay agrees, compress outgoing messages with the given window and effort, such as `Compression::new(12).with_effort(Effort::Fast)`; see [Compression](#compression). Incoming messages are decompressed transparently. |
| `without_compression` | | Offer no permessage-deflate. |
| `with_header(name, value)?` | No headers beyond the handshake | Add a header to the upgrade or NIP-11 request, such as `User-Agent`, which some relays require before they accept a connection. A name or value that could break the request, and the headers nostrwire writes itself, are refused. |

When the application performs the HTTP upgrade itself, use `client::Connection::upgraded(seed)`, which returns the connection and an encoder that does not compress. Its `request()` is empty. To compress, offer `client::Connection::DEFLATE_OFFER` as `Sec-WebSocket-Extensions` in the request and pass the response's values to `client::Connection::upgraded_with_extensions(seed, Compression::default(), agreed)`.

### Fetch the relay information document

To read a relay's NIP-11 document before connecting, or instead, create one `nostrwire::client::Connection::information_request(url)?` per socket. It takes the relay's `ws://` or `wss://` URL and no seed, because nothing is masked. Its `request()` is a `GET` of the same host, port, path and query with `Accept: application/nostr+json` and `Connection: close`, the request that `relay::is_information_request` accepts. Connect a socket to `connection.address()`, write `connection.request()`, then pass what the relay sends to `receive`. At EOF, call `connection.receive_eof()`, because a body without a length ends there. One result arrives:

| `nostrwire::client::Received` | Application action |
| --- | --- |
| `Information { information, headers }` | The relay's `RelayInformation`, which `relay::information_response` serves. Close the socket. |
| `Invalid { error, text }` | The relay answered 200 with a body `text` that is not one JSON object, such as an HTML page, a document that repeats a member, one nested deeper than 32 levels, or one with an escaped surrogate without its pair, which a Rust string cannot hold. The `ParseError` names the problem. Close the socket. |
| `Refused { status, headers }` | The relay answered with a final HTTP status other than 200, such as 404 or a redirect with a `location` header. Close the socket. Interim 1xx responses before it are skipped. |
| `Failed { error, .. }` | The response is malformed, EOF cut it short, or it has a `Content-Encoding` other than `identity`, which nostrwire does not decode. A body larger than `max_message_bytes` fails with `error.code` 1009. Close the socket. |

The body may have a `Content-Length`, use the chunked transfer coding or end at EOF. Its `Content-Type` is not checked, because relays also send `application/json`. Parsing is lenient, because NIP-11 has clients ignore what they do not understand. A field of the wrong type, such as a number for `name` or a key that is not lowercase hex, reads as absent. The parser keeps unknown top-level members in [`extra`](#extra-json-members) and drops unknown members inside `limitation`, `fees` or a fee.

```rust,no_run
use nostrwire::client::{Connection, Received};
use std::io::{Read, Write};
use std::net::TcpStream;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut connection = Connection::information_request("ws://127.0.0.1:8080/")?;
    let mut socket = TcpStream::connect(connection.address().unwrap())?;
    socket.write_all(&connection.request())?;
    let mut buffer = [0; 4096];
    let received = loop {
        let n = socket.read(&mut buffer)?;
        if n == 0 {
            break connection.receive_eof();
        }
        if let Some(received) = connection.receive(&mut &buffer[..n]) {
            break Some(received);
        }
    };
    match received {
        Some(Received::Information { information, .. }) => println!("{}", information.to_json()),
        Some(Received::Refused { status, .. }) => eprintln!("HTTP {status}"),
        other => eprintln!("{other:?}"),
    }
    Ok(())
}
```

## Compression

On both sides, `max_message_bytes` limits the decompressed message. Compression can make a message larger, so the receiver allows up to `max_message_bytes + max_message_bytes / 8 + 64` bytes of compressed payload across all fragments, rounding the division down. Exceeding either limit closes the connection with 1009.

Both roles offer or accept permessage-deflate by default, with a 12-bit window. `with_compression(Compression::new(window_bits))` chooses another window, and `without_compression()` turns compression off. The peer must agree in the handshake; otherwise nothing is compressed. Compressed messages use context takeover: each refers to the earlier ones through a window of `2^window_bits` bytes, from 8 to 15, so a stream of similar messages, such as search results, gets much smaller frames.

`with_compression(Compression::new(window_bits).with_effort(Effort::Fast))` trades frame size for speed. `Effort::Thorough`, the default, tries up to 32 earlier positions for each repeat. `Effort::Fast` keeps only the most recent position for each hash and uses a smaller hash table for windows of 9 bits and up. With context takeover a message then takes 65 to 80% of the time. The peer decompresses either the same way.

| `window_bits` | Window memory per connection | Frame bytes per text byte | With `Effort::Fast` |
| --- | --- | --- | --- |
| 10 | 9 KiB | 45% | 48%, 2 KiB |
| 12 | 36 KiB | 40% | 42%, 8 KiB |
| 15 | 288 KiB | 40% | 40%, 64 KiB |

The ratios are for the benchmark's stream of 2,000 `EVENT` messages, the events in `tests/data/events.jsonl` with random IDs and signatures. Compressing each message on its own gives 72% on the same stream. On 3,000 Japanese kind-1 notes from public relays, not in the repository, the ratios at 10, 12 and 15 bits are 55%, 51% and 45%, and 61%, 53% and 47% with `Effort::Fast`; reproduce with `NOSTRWIRE_BENCH_EVENTS=<file>`. Window size matters more on varied traffic like this than on the benchmark's stream. The window costs memory on every connection, so a relay with many connections may choose a small one. The memory in the table is for compressing. Decompression keeps up to 32 KiB of history regardless of the compression window. After the first fixed Huffman block, the connection also caches about 1 KiB of decoding tables.

Every message must go through the connection's one encoder, and every frame it returns must be written, in the order it returned them, because the peer decompresses each message with the ones before it. Pings from the encoder and Pong and Close frames from the connection may be written in between. So a compressed broadcast is encoded once per connection. When the peer asks for no context takeover, the encoder compresses each message on its own instead.

## Sign events

nostrwire parses events, computes their IDs, verifies their signatures and matches them against filters, all of which use only public data. It does not handle private keys, because signing code must not leak the key through timing, and that takes a dedicated, audited implementation. To publish or authenticate, build an `UnsignedEvent` and sign it elsewhere.

With a library built for secret keys, sign `unsigned.id()` with BIP-340 and pass the signature to `unsigned.sign(sig)`. It returns the `Event` only when the signature is valid for the event's public key, so a wrong key or a changed field fails here rather than at the relay. The ID escapes control characters that NIP-01 gives no short escape for as `\u00XX`, as JSON.stringify does, because NIP-01's verbatim rule would not produce valid JSON. `UnsignedEvent::auth` builds the kind-22242 event that answers a NIP-42 challenge.

```rust
use nostrwire::{AuthEvent, ClientMessage, UnsignedEvent};
use std::error::Error;

fn publish(pubkey: [u8; 32], sign: impl Fn(&[u8; 32]) -> [u8; 64]) -> Result<ClientMessage, Box<dyn Error>> {
    let note = UnsignedEvent {
        pubkey,
        created_at: 1_700_000_000,
        kind: 1,
        tags: Vec::new(),
        content: "hello".into(),
    };
    let sig = sign(&note.id());
    Ok(ClientMessage::Event(note.sign(sig)?))
}

fn authenticate(
    pubkey: [u8; 32],
    now: i64,
    challenge: &str,
    sign: impl Fn(&[u8; 32]) -> [u8; 64],
) -> Result<ClientMessage, Box<dyn Error>> {
    let unsigned = UnsignedEvent::auth(pubkey, now, "wss://relay.example/", challenge);
    let sig = sign(&unsigned.id());
    Ok(ClientMessage::Auth(AuthEvent::try_from(unsigned.sign(sig)?)?))
}
```

A NIP-07 or NIP-46 signer takes `unsigned.to_json()` and returns the signed event. Read it with `Event::from_json`, check its public key, and call `Event::verify`.

## Messages without a WebSocket

`ClientMessage::to_json` can encode any number of filters. `ClientMessage::parse` accepts up to 1000 per `REQ` or `COUNT`. To decode a larger request, use `ClientMessage::parse_with_limits` with `max_filters` set to at least the number of filters. The JSON functions leave message size limits to the WebSocket implementation.

When using a WebSocket implementation that handles text messages, use the JSON functions directly. A relay uses `ClientMessage::parse` and `RelayMessage::to_json`. For a malformed message, `ClientMessage::parse` returns a `Rejection` with the `ParseError` and the `reply` to send. A client uses `ClientMessage::to_json` and `RelayMessage::parse`. Parsing checks the message structure. Use `Event::verify` to verify the event ID and BIP-340 signature. To verify an event held in another form, such as a database record, without building an `Event`, compare its ID with `event_id` of its signed fields, which is `None` when a tag is empty, and then call `verify_signature`. `Event::from_json` returns a `ParseError` whose variants name the problem and whose text fits after an `invalid: ` prefix.

## Match events and IDs

`Filter::matches(&event)` checks the NIP-01 conditions: IDs, authors, kinds, `since`, `until` and single-letter tags. It ignores `limit`, which applies to the initial query, and `search`, whose meaning NIP-50 leaves to the relay. A `REQ` matches an event when any of its filters does, which `Filters::matches(&event)` checks. NIP-01 sets no minimum number of filters, so a `REQ` or `COUNT` may arrive with none; it matches nothing, and a relay answers with `EOSE` alone or a count of zero.

A relay can adjust a request's filters in place, through `filters.iter_mut()` to cap `limit` or `filters.retain(..)` to drop some, and `Filters::to_json` encodes them as the JSON array that storage often takes.

`Filter::tags` maps a `TagName`, one ASCII letter, to the accepted values, a `SortedSet` of strings, sorted without duplicates as `ids`, `authors` and `kinds` are too, and an event matches when one of its tags with that name has an accepted first value. The values of `#e` and `#p` are strings like any other, compared as written, so filters from the wild parse even when they are not lowercase hex. `ids` and `authors` are bytes and must be lowercase hex. `Filter::to_json` encodes the tag conditions as `"#t":[...]` fields in ASCII order of the letter, and `Filter::from_json` decodes them. Unknown fields, including `#topic`, go in [`Filter::extra`](#extra-json-members). An application can reject a misspelled field or pass extensions on.

`KindClass::of(event.kind)` classifies a kind as NIP-01 does: `Regular`, `Replaceable`, `Ephemeral` or `Addressable`. nostrwire treats the kinds that NIP-01 leaves undefined as regular, as relays do.

`nostrwire::hex::encode` and `nostrwire::hex::decode::<32>` convert IDs, public keys and signatures to and from the lowercase hex that NIP-01 requires. `nostrwire::sha256` hashes other data, such as a file for a NIP-94 `x` tag, without the SHA extensions that the `sha2` crate uses where the processor has them.

## Extra JSON members

`Filter` and `RelayInformation` keep unknown JSON members in `extra`. Each value is a `RawJson` that preserves the JSON text without surrounding whitespace. `to_json()` writes all extra members after the dedicated fields.

| Field | Key type | Behavior |
| --- | --- | --- |
| `Filter::extra` | `FilterExtraName` | Keeps extra members in order, including repeated names. `Filter::matches` ignores them. |
| `RelayInformation::extra` | `RelayInformationExtraName` | The parser rejects duplicate top-level names. The map accepts `&str` for lookups. |

Each key type reserves the names its object handles directly. For example, a filter reserves `kinds` and single-letter tag conditions such as `#t`. A relay information document reserves `name` and `supported_nips`. Both `new` and `.parse()` return `ParseError::ReservedFieldName` for a reserved name.

Each `RawJson` value has its own limit of 32 levels, counting the value itself as level one. A number inside 31 nested arrays fits, whether the filter stands alone or appears in a filter list, `REQ`, `COUNT` or `NEG-OPEN`.

```rust
use nostrwire::{Filter, ParseError, RawJson, RelayInformation};

let mut filter = Filter::default();
filter.kinds = Some([1].into());
filter.extra.push(("region".parse()?, RawJson::new(r#""JP""#)?));
assert_eq!(filter.to_json(), r#"{"kinds":[1],"region":"JP"}"#);
assert_eq!(Filter::from_json(&filter.to_json())?, filter);

let information = RelayInformation::from_json(r#"{"name":"example","relay_countries":["JP"]}"#)?;
assert_eq!(information.name.as_deref(), Some("example"));
assert_eq!(information.extra["relay_countries"].as_str(), r#"["JP"]"#);
# Ok::<(), ParseError>(())
```

## Protocol extensions

| NIP | Client to relay | Relay to client |
| --- | --- | --- |
| [11 — Relay information document](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/11.md) | `client::Connection::information_request` sends an HTTP `GET` with `Accept: application/nostr+json` and reads the `RelayInformation` from the response; see [Fetch the relay information document](#fetch-the-relay-information-document). | `relay::information_response` serves a `RelayInformation` to a request that `relay::is_information_request` accepts. |
| [42 — Authentication](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/42.md) | `ClientMessage::Auth` carries an `AuthEvent`, which `AuthEvent::try_from(event)` builds only from a kind-22242 event. `UnsignedEvent::auth` builds the event to sign. | `RelayMessage::Auth` carries the challenge. The relay acknowledges the signed response with `Ok`. |
| [45 — Counting](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/45.md) | `ClientMessage::Count` carries the request ID and filters. The relay counts the union of the matches. | `RelayMessage::Count` carries the count and optional estimate flag and HyperLogLog registers. `Closed` refuses a count. |
| [50 — Search](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/50.md) | `Filter::search` contains the query string, including any `key:value` terms. | Matching events arrive through the subscription. |
| [67 — EOSE hints](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/67.md) | | `RelayMessage::Eose { hints: Some(..) }` carries a list such as `["more"]`, and `None` when the relay omitted it. A relay sends the authentication challenge before an `auth` hint. |
| [77 — Negentropy](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/77.md) | `NegOpen`, `NegMsg`, and `NegClose` identify a reconciliation session. The codec carries the payload as a `NegentropyMessage`, the bytes from the reconciliation engine starting with the protocol version, so it is never empty. | `NegMsg` carries a `NegentropyMessage` too. `NegErr` ends the session with a reason and an optional record limit. |

For authentication, a relay keeps the challenge on the connection that issued it. Before accepting an `Auth` event, it calls `Event::verify` and checks the timestamp, challenge tag, and relay URL. It records each authenticated public key on that connection and keeps authentication events out of subscriptions.

Applications that provide Negentropy reconciliation manage sessions separately from ordinary subscriptions, even when the IDs are identical. Other NIPs that define event kinds or tags use the existing `Event` type.

## Run the examples

```sh
cargo run --offline --release --example relay
```

The relay listens on `ws://127.0.0.1:8080/`. It accepts permessage-deflate, verifies the event ID and signature of each published note, stores it in memory, and replies with `OK`. To listen on another address, append `-- <IP>:<PORT>` to the command. It answers `curl -H 'Accept: application/nostr+json' http://127.0.0.1:8080/` with its NIP-11 document, which lists NIPs 1, 11, 45 and 50.

In another terminal, run the client against it.

```sh
cargo run --offline --release --example client
```

The client first fetches the relay's NIP-11 document over a separate socket and prints it as JSON. Then it offers permessage-deflate, publishes a signed note, and prints each relay message as received, starting with the `OK`. It then requests the ten most recent notes:

```json
["REQ","notes",{"kinds":[1],"limit":10}]
```

It prints the stored events and `["EOSE","notes"]`. On `EOSE` or `CLOSED` for that subscription, it sends a Close with code 1000, waits for the relay's Close and then for the relay to close the TCP connection. Malformed relay messages are printed as errors without ending the connection. To connect to another relay, append `-- ws://<HOST>:<PORT>/`. The example does not support `wss://`. [Client source](examples/client.rs)

The relay sends matching stored events as `EVENT` messages, then `["EOSE","notes"]`, even if the history is empty. New matching notes from any connection arrive on the same subscription until the client sends `["CLOSE","notes"]`.

For example, `["COUNT","rust-notes",{"kinds":[1],"search":"rust"}]` counts stored notes whose content contains “rust”. The relay example matches every search term as a case-insensitive substring and ignores `key:value` extensions. It counts each matching event once across all filters and applies `limit` only to initial `REQ` results. It runs as an open relay and declines authentication and reconciliation requests.

The relay example keeps the latest version of replaceable and addressable events. Ephemeral events go directly to live subscribers. All history is cleared when the process exits. [Relay source](examples/relay.rs)

## Tests

```sh
cargo test --offline
```

Stable rustdoc ignores the error codes of `compile_fail` examples. `cargo +nightly test --offline --doc` also checks that each example fails with its code.

The message tests use events signed by an independent implementation. The signature tests use the official test vectors. The WebSocket tests use the RFC 6455 handshake and masking examples, and the compression tests use the RFC 7692 examples and messages compressed by zlib. The client and relay are also tested against each other. All fixtures are included in the repository. [BIP-340 test vectors](https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv)

## Benchmarks

Run `cargo bench --offline --bench relay_paths` to measure event verification, JSON parsing, relay message encoding, compression, and the relay receive path. `signature/verify` checks a signature against the supplied event ID. `event/verify/signed` also recomputes the ID. Both cycle through events signed by 256 distinct keys.

The `relay/receive/*` results cover the `relay::Connection::receive` calls that decode one masked client frame, fed in pieces of the chunk size: WebSocket frame decoding plus parsing the client message. The sized items send a `REQ` whose `search` string pads it to that many bytes. The `deflate-event` item sends compressed copies of one `EVENT` through the client's window. The `deflate-stream` item cycles through compressed events signed by 256 different keys to measure Huffman decoding of varying IDs, keys and signatures. The `deflate-repeat-1` and `deflate-repeat-6` items decode a compressed `REQ` with about 64 KiB of repeated one-byte or six-byte text to measure overlapping DEFLATE matches. The `deflate/*/event-stream` items compress a stream of different `EVENT`s, one message per operation, each on its own (`alone`) or with context takeover at each window size, with `Effort::Thorough` and, in the `-fast` items, `Effort::Fast`. They also print the frame bytes per text byte over one pass of the stream. Set `NOSTRWIRE_BENCH_EVENTS` to a file with one event object or `["EVENT",{...}]` per line to compress those events instead. The `relay/frame-only/*` items send text that the JSON parser rejects at its first byte, so they measure frame decoding, unmasking and UTF-8 validation alone. Parsing the long string takes a large share of the sized `REQ` items, so look for framing regressions in the `frame-only` items. Each result is the median of five timed batches, in nanoseconds per operation. To compare revisions, use the same inputs, Rust toolchain, and build flags for both runs.

## Specifications

The protocol specifications are [NIP-01](https://github.com/nostr-protocol/nips/blob/7b2b4633a305db26e8356bb5454a6c190ad6083e/01.md), [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455), [RFC 7692](https://www.rfc-editor.org/rfc/rfc7692), and [RFC 1951](https://www.rfc-editor.org/rfc/rfc1951).

nostrwire follows the NIPs as of revision [`7b2b463`](https://github.com/nostr-protocol/nips/tree/7b2b4633a305db26e8356bb5454a6c190ad6083e) of nostr-protocol/nips (2 December 2026), and the NIP links point there. To follow a later revision, review what changed in the NIPs that nostrwire implements, for example with `git diff 7b2b463 master -- 01.md 11.md 42.md 45.md 50.md 67.md 77.md` in a clone of the repository, then update the revision here.

## License

nostrwire is released under the [MIT License](LICENSE).
