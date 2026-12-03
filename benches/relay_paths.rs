use nostrwire::relay::{Connection, Received};
use nostrwire::{ClientMessage, Event, RelayMessage, SubscriptionId, Tag, client};
use std::hint::black_box;
use std::time::{Duration, Instant};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

fn measure<T>(name: &str, mut operation: impl FnMut() -> T) {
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
    let ns = samples[2].as_secs_f64() * 1e9 / f64::from(iterations);
    println!("{name:36} {ns:>11.1} ns/op");
}

fn event_paths(name: &str, event: Event) {
    let encoder = Connection::upgraded().encoder();
    let json = event.to_json();
    let reply = RelayMessage::event(sid("notes"), event);
    measure(&format!("event/parse/{name}"), || {
        Event::from_json(black_box(&json)).unwrap()
    });
    measure(&format!("event/frame/{name}"), || {
        black_box(&reply).to_frame(encoder)
    });
}

// A masked text frame of `text`, as a client sends it.
fn client_frame(text: &str) -> Vec<u8> {
    client::Connection::upgraded([7; 32]).encoder().text(text)
}

// Feed `wire` to the relay in chunks and time the whole receive path.
fn receive(name: &str, wire: &[u8], chunk_size: usize, expect: fn(&Received) -> bool) {
    let mut connection = Connection::upgraded();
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
    let mut signed = events.iter().cycle();
    measure("event/verify/signed", || {
        assert!(black_box(signed.next().unwrap()).verify());
    });
    event_paths("short", events[0].clone());
    let mut long = events[0].clone();
    long.content = "Long multilingual note. 日本語 🚀 ".repeat(200);
    event_paths("plain", long.clone());
    long.content = long.content.replace("🚀 ", "🚀\n");
    event_paths("multiline", long);
    let mut escaped = events[0].clone();
    escaped.content = "{\"x\":\"a\\b\"}\n".repeat(200);
    event_paths("escaped", escaped);
    let mut tagged = events[0].clone();
    tagged.tags = (0..80).map(|i| Tag::new("t", [i.to_string()])).collect();
    event_paths("many-tags", tagged);
    let ok = RelayMessage::ok(events[0].id, true, "");
    let encoder = Connection::upgraded().encoder();
    measure("ok/frame", || black_box(&ok).to_frame(encoder));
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
}

fn deflate_paths(event: &Event) {
    let mut client = client::Connection::new("ws://x/", [7; 32])
        .unwrap()
        .with_deflate();
    let mut connection = Connection::default().with_deflate();
    let Some(Received::Opened { response, .. }) = connection.receive(&mut &client.request()[..])
    else {
        panic!("expected an upgrade");
    };
    assert!(matches!(
        client.receive(&mut &response[..]),
        Some(client::Received::Opened { .. })
    ));
    let encoder = connection.encoder();
    let reply = RelayMessage::event(sid("notes"), event.clone());
    measure("deflate/frame/event", || {
        black_box(&reply).to_frame(encoder)
    });

    let wire = ClientMessage::Event(event.clone()).to_frame(client.encoder());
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
    measure("relay/receive/deflate-event", || {
        connection.receive(&mut black_box(wire.as_slice())).unwrap()
    });
}
