// Every allocation in this binary is counted, so it holds one test.

use nostrwire::websocket::Limits;
use nostrwire::{AuthEvent, ClientMessage, Filter, RelayMessage, SubscriptionId, client, relay};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(bytes: usize) {
    ALLOCATIONS.fetch_add(1, Relaxed);
    let current = CURRENT.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(current, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Count the old and new blocks together, as a move to a new block
        // holds both for a moment.
        grow(size);
        let new = unsafe { System.realloc(ptr, layout, size) };
        CURRENT.fetch_sub(layout.size(), Relaxed);
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn allocations<T>(run: impl FnOnce() -> T) -> usize {
    let before = ALLOCATIONS.load(Relaxed);
    std::hint::black_box(run());
    ALLOCATIONS.load(Relaxed) - before
}

// Bytes allocated at the peak of `run`, beyond what was allocated before it.
fn peak<T>(run: impl FnOnce() -> T) -> usize {
    let base = CURRENT.load(Relaxed);
    PEAK.store(base, Relaxed);
    let result = run();
    let peak = PEAK.load(Relaxed) - base;
    drop(result);
    peak
}

const SIZE: usize = 256 * 1024;
const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// `head`, then `unit` repeated, then `tail`, about SIZE bytes in all.
fn repeat(head: &str, unit: &str, tail: &str) -> String {
    let mut text = String::from(head);
    while text.len() + unit.len() + tail.len() <= SIZE {
        text.push_str(unit);
    }
    text.truncate(text.trim_end_matches(',').len());
    text + tail
}

// `head`, then `unit(i)` for i = 0, 1, ..., then `tail`.
fn numbered(head: &str, unit: impl Fn(usize) -> String, tail: &str) -> String {
    let mut text = String::from(head);
    for i in 0.. {
        let next = unit(i);
        if text.len() + next.len() + tail.len() > SIZE {
            break;
        }
        text.push_str(&next);
    }
    text.truncate(text.trim_end_matches(',').len());
    text + tail
}

#[test]
fn message_allocation_limits() {
    // Masking a frame needs only the output buffer, including for a Ping.
    let (_, mut encoder) = client::Connection::upgraded([1; 32]);
    assert_eq!(allocations(|| encoder.text(r#"["CLOSE","x"]"#)), 1);
    assert_eq!(allocations(|| encoder.ping(b"ping").unwrap()), 1);

    // Verifying a signed event needs no allocation. A note with short tags needs
    // one JSON buffer, even with a long plain body. Framing adds just the
    // output buffer.
    let line = include_str!("data/events.jsonl").lines().next().unwrap();
    let ClientMessage::Event(mut event) = ClientMessage::parse(line).unwrap() else {
        panic!("expected an event");
    };
    assert_eq!(allocations(|| event.verify().unwrap()), 0);
    let id = SubscriptionId::new("notes").unwrap();
    let (_, mut relay) = relay::Connection::upgraded();
    for content in [event.content.clone(), "日本語".repeat(1000)] {
        event.content = content;
        let stored = event.to_json();
        let publish = ClientMessage::Event(event.clone());
        let reply = RelayMessage::event(id.clone(), event.clone());
        assert_eq!(allocations(|| event.computed_id()), 0);
        assert_eq!(allocations(|| event.to_json()), 1);
        assert_eq!(allocations(|| ClientMessage::event_json(&stored)), 1);
        assert_eq!(allocations(|| RelayMessage::event_json(&id, &stored)), 1);
        assert_eq!(allocations(|| encoder.frame(&publish)), 2);
        assert_eq!(allocations(|| relay.frame(&reply)), 2);
    }
    let ok = RelayMessage::ok(event.id, true, "");
    assert_eq!(allocations(|| relay.frame(&ok)), 2);
    event.kind = AuthEvent::KIND;
    let auth = ClientMessage::Auth(AuthEvent::try_from(event).unwrap());
    assert_eq!(allocations(|| encoder.frame(&auth)), 2);

    decoding_allocates_a_small_multiple_of_the_message();
}

// Bound the memory a peer can make a relay or client allocate, whatever
// the shape of the message.
fn decoding_allocates_a_small_multiple_of_the_message() {
    // An event object up to its last two members, which each case adds.
    let event_head = format!(
        r#"{{"id":"{ZEROS}","pubkey":"{ZEROS}","created_at":0,"kind":1,"sig":"{ZEROS}{ZEROS}","#
    );
    let client_messages = [
        ("REQ of empty filters", repeat(r#"["REQ","s","#, "{},", "]")),
        (
            "COUNT of empty filters",
            repeat(r#"["COUNT","s","#, "{},", "]"),
        ),
        (
            "REQ of 1000 empty filters",
            format!(r#"["REQ","s",{}]"#, ["{}"; 1000].join(",")),
        ),
        (
            "REQ of one filter with distinct kinds",
            numbered(
                r#"["REQ","s",{"kinds":["#,
                |i| format!("{},", i % 65536),
                "]}]",
            ),
        ),
        (
            "REQ of one filter with distinct tag values",
            numbered(r##"["REQ","s",{"#t":["##, |i| format!(r#""{i}","#), "]}]"),
        ),
        (
            "REQ of one filter with distinct IDs",
            numbered(
                r#"["REQ","s",{"ids":["#,
                |i| format!(r#""{i:064x}","#),
                "]}]",
            ),
        ),
        (
            "REQ of 1000 filters with one tag",
            format!(r#"["REQ","s",{}]"#, [r##"{"#t":[""]}"##; 1000].join(",")),
        ),
        (
            "REQ of filters with every tag letter",
            repeat(
                r#"["REQ","s","#,
                &format!(
                    "{{{}}},",
                    ('a'..='z')
                        .chain('A'..='Z')
                        .map(|c| format!(r##""#{c}":[""]"##))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                "]",
            ),
        ),
        (
            "REQ of one filter with distinct unknown fields",
            numbered(r#"["REQ","s",{"#, |i| format!(r#""{i}":0,"#), "}]"),
        ),
        (
            "REQ of 1000 filters with one unknown field",
            format!(r#"["REQ","s",{}]"#, [r#"{"a":0}"#; 1000].join(",")),
        ),
        (
            "EVENT of one-element tags",
            repeat(
                &format!(r#"["EVENT",{event_head}"content":"","tags":["#),
                r#"["t"],"#,
                "]}]",
            ),
        ),
        (
            "EVENT of one long tag",
            repeat(
                &format!(r#"["EVENT",{event_head}"content":"","tags":[["t","#),
                r#""","#,
                "]]}]",
            ),
        ),
        (
            "EVENT of long content",
            repeat(
                &format!(r#"["EVENT",{event_head}"tags":[],"content":""#),
                "x",
                r#""}]"#,
            ),
        ),
        (
            "NEG-OPEN of a long message",
            repeat(r#"["NEG-OPEN","s",{},""#, "61", r#""]"#),
        ),
    ];
    let relay_messages = [
        (
            "EVENT of one-element tags",
            repeat(
                &format!(r#"["EVENT","s",{event_head}"content":"","tags":["#),
                r#"["t"],"#,
                "]}]",
            ),
        ),
        ("EOSE of hints", repeat(r#"["EOSE","s",["#, r#""a","#, "]]")),
    ];

    let mut limits = Limits::default();
    limits.max_message_bytes = SIZE + 1024;
    let mut failures = Vec::new();
    // Up to max_filters filters are decoded however short their text, and
    // their vector holds twice their size while it grows.
    let filters = 2 * limits.max_filters * size_of::<Filter>();
    let mut check = |name: &str, len: usize, bytes: usize| {
        let allowed = 25 * len + filters;
        println!("{name}: {len} bytes, peak {bytes} bytes, allowed {allowed}");
        if bytes > allowed {
            failures.push(format!("{name}: {bytes} > {allowed}"));
        }
    };
    for (name, text) in &client_messages {
        let decoded = ClientMessage::parse_with_limits(text, &limits);
        assert!(
            decoded.is_ok() || name.ends_with("empty filters"),
            "{name}: {decoded:?}"
        );
        check(
            name,
            text.len(),
            peak(|| ClientMessage::parse_with_limits(text, &limits)),
        );
        // The same message as a frame from a client, through a relay.
        let (_, mut encoder) = client::Connection::upgraded([1; 32]);
        let frame = encoder.text(text);
        let bytes = peak(|| {
            let (connection, _) = relay::Connection::upgraded();
            let mut connection = connection.with_limits(limits);
            let mut input = &frame[..];
            std::iter::from_fn(|| connection.receive(&mut input)).collect::<Vec<_>>()
        });
        check(&format!("{name}, received by a relay"), text.len(), bytes);
    }
    for (name, text) in &relay_messages {
        assert!(RelayMessage::parse(text).is_ok(), "{name}");
        check(name, text.len(), peak(|| RelayMessage::parse(text)));
    }
    assert!(failures.is_empty(), "{failures:?}");
}
