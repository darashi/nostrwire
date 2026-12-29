use nostrwire::relay::{Connection, Received};
use nostrwire::websocket::{Compression, Effort};
use nostrwire::{
    ClientMessage, Event, Filter, RelayMessage, SubscriptionId, Tag, client, verify_signature,
};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

fn measure<T>(name: &str, operation: impl FnMut() -> T) {
    println!("{name:36} {:>11.1} ns/op", time(operation));
}

// Nanoseconds per operation: the median of five timed batches.
fn time<T>(mut operation: impl FnMut() -> T) -> f64 {
    let mut sample = |iterations| {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(operation());
        }
        start.elapsed()
    };
    let mut iterations = 1;
    while sample(iterations) < Duration::from_millis(25) {
        iterations *= 2;
    }
    let mut samples = [Duration::ZERO; 5];
    for duration in &mut samples {
        *duration = sample(iterations);
    }
    samples.sort_unstable();
    samples[2].as_secs_f64() * 1e9 / f64::from(iterations)
}

fn event_paths(name: &str, event: Event) {
    let (_, mut encoder) = Connection::upgraded();
    let json = event.to_json();
    // Verification serializes and hashes the event before checking the
    // signature.
    measure(&format!("event/id/{name}"), || {
        black_box(&event).computed_id()
    });
    // Storage keeps this canonical form, which holds only the signed fields.
    measure(&format!("event/to-json/{name}"), || {
        black_box(&event).to_json()
    });
    let reply = RelayMessage::event(sid("notes"), event);
    measure(&format!("event/parse/{name}"), || {
        Event::from_json(black_box(&json)).unwrap()
    });
    measure(&format!("event/frame/{name}"), || {
        encoder.frame(black_box(&reply))
    });
    // Each operation frames the event again through one connection with the
    // default compression. An event shorter than the window then becomes a
    // reference to its previous copy; a longer one is compressed on its own
    // content.
    let (_, mut encoder, _) = Connection::upgraded_with_extensions(
        client::Connection::DEFLATE_OFFER,
        Compression::default(),
    );
    measure(&format!("event/deflate-frame/{name}"), || {
        encoder.frame(black_box(&reply))
    });
}

// A masked text frame of `text`, as a client sends it.
fn client_frame(text: &str) -> Vec<u8> {
    client::Connection::upgraded([7; 32]).1.text(text)
}

// Feed `wire` to the relay in chunks and time the whole receive path.
fn receive(name: &str, wire: &[u8], chunk_size: usize, expect: fn(&Received) -> bool) {
    let (mut connection, _) = Connection::upgraded();
    let mut feed = |wire: &[u8]| {
        let mut received = None;
        for mut chunk in wire.chunks(chunk_size) {
            received = connection.receive(&mut chunk);
        }
        received.unwrap()
    };
    let received = feed(wire);
    assert!(expect(&received), "{name}: {received:?}");
    measure(name, || feed(black_box(wire)));
}

// A REQ whose search string pads it to `size` bytes, so each result covers
// frame decoding and parsing a message whose bulk is one string.
fn receive_req(size: usize, chunk_size: usize) {
    let padding = "x".repeat(size - r#"["REQ","s",{"search":""}]"#.len());
    let text = format!(r#"["REQ","s",{{"search":"{padding}"}}]"#);
    assert_eq!(text.len(), size);
    receive(
        &format!("relay/receive/{size}/chunk-{chunk_size}"),
        &client_frame(&text),
        chunk_size,
        |received| {
            matches!(
                received,
                Received::Message {
                    message: ClientMessage::Req { .. },
                    ..
                }
            )
        },
    );
}

// Text that the JSON parser rejects at its first byte, so each result covers
// frame decoding, unmasking and UTF-8 validation without parsing.
fn receive_frame_only(size: usize, chunk_size: usize) {
    receive(
        &format!("relay/frame-only/{size}/chunk-{chunk_size}"),
        &client_frame(&"x".repeat(size)),
        chunk_size,
        |received| matches!(received, Received::Invalid { .. }),
    );
}

fn main() {
    let events: Vec<_> = include_str!("../tests/data/events.jsonl")
        .lines()
        .map(|line| match ClientMessage::parse(line).unwrap() {
            ClientMessage::Event(event) => event,
            _ => panic!("expected a signed event"),
        })
        .collect();
    // Events signed by 256 distinct keys with libsecp256k1. Cycling through a
    // few signatures lets the branch predictor learn their data-dependent
    // branches, which made verification look about a quarter faster than
    // over real events by thousands of keys.
    let signed: Vec<_> = include_str!("../tests/data/signed-by-many-keys.jsonl")
        .lines()
        .map(|line| Event::from_json(line).unwrap())
        .collect();
    let mut signatures = signed.iter().cycle();
    measure("signature/verify", || {
        let event = black_box(signatures.next().unwrap());
        assert!(verify_signature(&event.pubkey, &event.id, &event.sig));
    });
    measure("event/verify/signed", || {
        assert_eq!(black_box(signatures.next().unwrap()).verify(), Ok(()));
    });
    event_paths("short", events[0].clone());
    let mut long = events[0].clone();
    // Measure hashing a large body separately from framing and compression.
    long.content = "a".repeat(1024 * 1024);
    measure("event/id/1MiB", || black_box(&long).computed_id());
    long.content = "Long multilingual note. 日本語 🚀 ".repeat(200);
    event_paths("plain", long.clone());
    long.content = long.content.replace("🚀 ", "🚀\n");
    event_paths("multiline", long);
    // Kind 0 content is stringified JSON, so a profile escapes every quote.
    let mut profile = events[0].clone();
    profile.content = concat!(
        r#"{"name":"alice","display_name":"Alice ⚡","about":"Building small tools for "#,
        r#"Nostr relays and clients.\nBitcoin, Rust and coffee.\nDMs open.","#,
        r#""picture":"https://example.com/avatars/alice.png","banner":"https://example.com/"#,
        r#"banners/alice.jpg","nip05":"alice@example.com","lud16":"alice@example.com","#,
        r#""website":"https://alice.example.com"}"#
    )
    .to_owned();
    event_paths("profile", profile);
    let mut escaped = events[0].clone();
    escaped.content = "{\"x\":\"a\\b\"}\n".repeat(200);
    event_paths("escaped", escaped);
    let mut tagged = events[0].clone();
    tagged.tags = (0..80).map(|i| Tag::new("t", [i.to_string()])).collect();
    event_paths("many-tags", tagged);
    // A follow list tags each followed key.
    let mut follows = events[0].clone();
    follows.kind = 3;
    follows.content.clear();
    follows.tags = (0..300u32)
        .map(|i| Tag::new("p", [format!("{:064x}", i.wrapping_mul(0x9e37_79b9))]))
        .collect();
    event_paths("follows", follows);
    let ok = RelayMessage::ok(events[0].id, true, "");
    let (_, mut encoder) = Connection::upgraded();
    measure("ok/frame", || encoder.frame(black_box(&ok)));
    measure("req/parse", || {
        ClientMessage::parse(black_box(r#"["REQ","notes",{"kinds":[1,7],"limit":25}]"#)).unwrap()
    });
    for size in [31, 1025, 65537] {
        receive_req(size, size + 14);
    }
    receive_req(65537, 1024);
    receive_frame_only(65537, 65537 + 14);
    receive_frame_only(65537, 1024);
    deflate_paths(&events[0]);
    // Vary the keys and signatures to exercise Huffman decoding.
    receive_deflate(
        "relay/receive/deflate-stream",
        signed.into_iter().map(ClientMessage::Event),
    );
    // Overlapping matches at distance one and at a longer distance.
    for unit in ["x", "nostr "] {
        let filter = Filter {
            search: Some(unit.repeat(65536 / unit.len())),
            ..Filter::default()
        };
        receive_deflate(
            &format!("relay/receive/deflate-repeat-{}", unit.len()),
            [ClientMessage::req(sid("s"), filter)],
        );
    }
    deflate_streams(&events);
}

// Compress a stream of EVENT messages, one message per operation, and
// report the frame bytes per text byte over one pass of the stream. By
// default the stream is many windows long: the test events with random IDs
// and signatures. NOSTRWIRE_BENCH_EVENTS names a file of events to send
// instead, one event object or `["EVENT",{...}]` per line.
fn deflate_streams(events: &[Event]) {
    let stream: Vec<String> = match std::env::var_os("NOSTRWIRE_BENCH_EVENTS") {
        Some(path) => std::fs::read_to_string(path)
            .expect("NOSTRWIRE_BENCH_EVENTS names a readable file")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let event = match ClientMessage::parse(line) {
                    Ok(ClientMessage::Event(event)) => event,
                    _ => Event::from_json(line).expect("an event per line"),
                };
                format!(r#"["EVENT","notes",{}]"#, event.to_json())
            })
            .collect(),
        None => {
            let mut state = 0x2545_f491_4f6c_dd1du64;
            let mut random = || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            };
            (0..2000)
                .map(|i| {
                    let mut event = events[i % events.len()].clone();
                    event.id = std::array::from_fn(|_| random());
                    event.sig = std::array::from_fn(|_| random());
                    format!(r#"["EVENT","notes",{}]"#, event.to_json())
                })
                .collect()
        }
    };
    let text_bytes: usize = stream.iter().map(String::len).sum();
    // A client that forbids context takeover gets each message compressed
    // on its own.
    let settings = [
        (
            "alone",
            "permessage-deflate; server_no_context_takeover",
            15,
        ),
        ("context-10", client::Connection::DEFLATE_OFFER, 10),
        ("context-12", client::Connection::DEFLATE_OFFER, 12),
        ("context-15", client::Connection::DEFLATE_OFFER, 15),
    ];
    let efforts = [(Effort::Thorough, ""), (Effort::Fast, "-fast")];
    for ((effort, suffix), (name, offer, window_bits)) in efforts
        .into_iter()
        .flat_map(|effort| settings.map(|setting| (effort, setting)))
    {
        let compression = Compression::new(window_bits).with_effort(effort);
        let encoder = || Connection::upgraded_with_extensions(offer, compression).1;
        let mut first_pass = encoder();
        let frame_bytes: usize = stream.iter().map(|text| first_pass.text(text).len()).sum();
        let ratio = 100.0 * frame_bytes as f64 / text_bytes as f64;
        let mut encoder = encoder();
        let mut messages = stream.iter().cycle();
        let ns = time(|| encoder.text(black_box(messages.next().unwrap())));
        let name = format!("deflate/{name}{suffix}/event-stream");
        println!("{name:36} {ns:>11.1} ns/op {ratio:>6.1}% of text");
    }
}

// Start with an empty window so each replay is self-contained.
fn receive_deflate(name: &str, messages: impl IntoIterator<Item = ClientMessage>) {
    let compression = Compression::default();
    let (mut connection, _, agreed) =
        Connection::upgraded_with_extensions(client::Connection::DEFLATE_OFFER, compression);
    let (_, mut encoder) =
        client::Connection::upgraded_with_extensions([7; 32], compression, &agreed.unwrap())
            .unwrap();
    let mut frames = Vec::new();
    for message in messages {
        let frame = encoder.frame(&message);
        assert_ne!(frame[0] & 0x40, 0);
        assert!(matches!(
            connection.receive(&mut frame.as_slice()),
            Some(Received::Message { message: decoded, .. }) if decoded == message
        ));
        frames.push(frame);
    }
    receive_compressed(name, &mut connection, &frames);
}

fn deflate_paths(event: &Event) {
    let compression = Compression::new(15);
    let mut client = client::Connection::new("ws://x/", [7; 32])
        .unwrap()
        .with_compression(compression);
    let mut connection = Connection::default().with_compression(compression);
    let Some(Received::Opened {
        response,
        mut encoder,
        ..
    }) = connection.receive(&mut &client.request()[..])
    else {
        panic!("expected an upgrade");
    };
    let Some(client::Received::Opened {
        encoder: mut client_encoder,
        ..
    }) = client.receive(&mut &response[..])
    else {
        panic!("expected the client to open");
    };
    // Each operation refers back to the frames before it, as on a real
    // connection that sends the same event again and again.
    let reply = RelayMessage::event(sid("notes"), event.clone());
    measure("deflate/frame/event", || encoder.frame(black_box(&reply)));

    // Short replies with changing subscription IDs often compress to just
    // a few tokens once the connection has a history.
    let replies: Vec<_> = (0..256)
        .map(|i| RelayMessage::eose(sid(&format!("notes-{i:03}"))))
        .collect();
    let mut replies = replies.iter().cycle();
    measure("deflate/frame/eose", || {
        encoder.frame(black_box(replies.next().unwrap()))
    });

    // The relay decodes a stream of compressed copies of one event, one
    // frame per operation, through the client's window.
    let event = ClientMessage::Event(event.clone());
    let wire = client_encoder.frame(&event);
    assert_ne!(wire[0] & 0x40, 0, "the client frame is compressed");
    let received = connection.receive(&mut wire.as_slice());
    assert!(
        matches!(
            received,
            Some(Received::Message {
                message: ClientMessage::Event(_),
                ..
            })
        ),
        "{received:?}"
    );
    let frames: Vec<Vec<u8>> = (0..1024).map(|_| client_encoder.frame(&event)).collect();
    receive_compressed("relay/receive/deflate-event", &mut connection, &frames);
}

fn receive_compressed(name: &str, connection: &mut Connection, frames: &[Vec<u8>]) {
    let mut frames = frames.iter().cycle();
    measure(name, || {
        connection
            .receive(&mut black_box(frames.next().unwrap().as_slice()))
            .unwrap()
    });
}
