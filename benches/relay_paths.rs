use nostrwire::relay::Connection;
use nostrwire::{ClientMessage, Event, RelayMessage, SubscriptionId, Tag};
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

// The payload is padded JSON, so each result includes decoding the frame and
// parsing the client message, which dominates for large payloads.
fn receive_frame(size: usize, chunk_size: usize) {
    let text = format!(r#"["CLOSE","s"]{}"#, " ".repeat(size - 13));
    let mut wire = Connection::upgraded().encoder().text(&text);
    let header_len = wire.len() - size;
    let mask = [0x17, 0x63, 0xdb, 0x9a];
    wire[1] |= 0x80;
    wire.splice(header_len..header_len, mask);
    for (i, byte) in wire[header_len + 4..].iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    let mut connection = Connection::upgraded();
    measure(&format!("relay/receive/{size}/chunk-{chunk_size}"), || {
        let mut received = None;
        for mut chunk in black_box(&wire).chunks(chunk_size) {
            received = connection.receive(&mut chunk);
        }
        received.unwrap()
    });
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
        receive_frame(size, size + 14);
    }
    receive_frame(65537, 1024);
    deflate_paths(&events[0]);
}

fn deflate_paths(event: &Event) {
    let request = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n\r\n";
    let mut connection = Connection::default().with_deflate();
    connection.receive(&mut request.as_bytes()).unwrap();
    let encoder = connection.encoder();
    let reply = RelayMessage::event(sid("notes"), event.clone());
    measure("deflate/frame/event", || {
        black_box(&reply).to_frame(encoder)
    });

    // Turn the compressed server frame into a masked client frame.
    let frame = reply.to_frame(encoder);
    let payload = &frame[if frame[1] == 126 { 4 } else { 2 }..];
    let mut wire = vec![0xc1];
    match payload.len() {
        n @ 0..=125 => wire.push(0x80 | n as u8),
        n => {
            wire.push(0x80 | 126);
            wire.extend((n as u16).to_be_bytes());
        }
    }
    wire.extend([0; 4]);
    wire.extend_from_slice(payload);
    measure("relay/receive/deflate-event", || {
        connection.receive(&mut black_box(wire.as_slice())).unwrap()
    });
}
