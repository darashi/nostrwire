use nostrwire::relay::{Connection, Encoder, Received};
use nostrwire::websocket::Compression;
use nostrwire::{
    ClientMessage, Event, Filter, ParseError, Rejection, RelayMessage, SubscriptionId, Tag, client,
    hex, websocket,
};
use std::sync::Arc;

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

const EVENTS: &str = include_str!("data/events.jsonl");

fn event(index: usize) -> Event {
    let ClientMessage::Event(e) = ClientMessage::parse(EVENTS.lines().nth(index).unwrap()).unwrap()
    else {
        panic!("expected EVENT")
    };
    e
}

fn filter(json: &str) -> Filter {
    let ClientMessage::Req { filters, .. } =
        ClientMessage::parse(&format!(r#"["REQ","s",{json}]"#)).unwrap()
    else {
        panic!("expected REQ")
    };
    filters.into_iter().next().unwrap()
}

fn masked(first: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    match data.len() {
        0..=125 => out.push(128 | data.len() as u8),
        126..=65535 => {
            out.push(254);
            out.extend((data.len() as u16).to_be_bytes());
        }
        _ => {
            out.push(255);
            out.extend((data.len() as u64).to_be_bytes());
        }
    }
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    out.extend(mask);
    out.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

fn feed(connection: &mut Connection, mut input: &[u8]) -> Vec<Received> {
    let received = std::iter::from_fn(|| connection.receive(&mut input)).collect();
    assert!(input.is_empty());
    received
}

fn request(path: &str, extra: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: relay.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
}

fn open(mut connection: Connection, extra: &str) -> (Connection, Encoder, String) {
    let mut received = feed(&mut connection, request("/", extra).as_bytes());
    let Some(Received::Opened {
        response, encoder, ..
    }) = received.pop()
    else {
        panic!("expected an upgrade")
    };
    assert!(received.is_empty());
    (connection, encoder, String::from_utf8(response).unwrap())
}

#[test]
fn filters_match_nip01_conditions_and_leave_search_to_the_relay() {
    let note = event(0);
    let id = hex::encode(&note.id);
    let author = hex::encode(&note.pubkey);
    let (tag, value) = (&note.tags[0][0], &note.tags[0][1]);
    for (json, expected) in [
        ("{}".to_owned(), true),
        (format!(r#"{{"ids":["{id}"]}}"#), true),
        (format!(r#"{{"ids":["{}"]}}"#, "0".repeat(64)), false),
        (
            format!(r#"{{"authors":["{author}"],"kinds":[{}]}}"#, note.kind),
            true,
        ),
        (r#"{"kinds":[30023]}"#.to_owned(), false),
        (
            format!(r#"{{"since":{0},"until":{0}}}"#, note.created_at),
            true,
        ),
        (format!(r#"{{"since":{}}}"#, note.created_at + 1), false),
        (format!(r#"{{"until":{}}}"#, note.created_at - 1), false),
        (format!(r##"{{"#{tag}":["{value}","other"]}}"##), true),
        (format!(r##"{{"#{tag}":["other"]}}"##), false),
        (r##"{"#q":["x"]}"##.to_owned(), false),
        (r#"{"search":"no such words","limit":0}"#.to_owned(), true),
    ] {
        assert_eq!(filter(&json).matches(&note), expected, "{json}");
    }
}

#[test]
fn e_and_p_conditions_match_identical_tag_strings() {
    let mut note = event(0);
    let e = hex::encode(&[0xab; 32]);
    let p = hex::encode(&[0xcd; 32]);
    note.tags.push(Tag::new("e", [e.as_str()]));
    note.tags.push(Tag::new("p", [p.to_uppercase()]));
    note.tags.push(Tag::new("e", ["not hex"]));
    for (json, expected) in [
        (format!(r##"{{"#e":["{e}"]}}"##), true),
        (format!(r##"{{"#e":["{}","{e}"]}}"##, "0".repeat(64)), true),
        (format!(r##"{{"#e":["{}"]}}"##, "0".repeat(64)), false),
        (format!(r##"{{"#e":["{}"]}}"##, e.to_uppercase()), false),
        (r##"{"#e":[]}"##.to_owned(), false),
        (r##"{"#e":["not hex"]}"##.to_owned(), true),
        (r##"{"#e":["not"]}"##.to_owned(), false),
        // Values are compared as written, in either case.
        (format!(r##"{{"#p":["{p}"]}}"##), false),
        (format!(r##"{{"#p":["{}"]}}"##, p.to_uppercase()), true),
        (format!(r##"{{"#e":["{e}"],"#t":["rust"]}}"##), true),
        (format!(r##"{{"#e":["{e}"],"#t":["go"]}}"##), false),
    ] {
        assert_eq!(filter(&json).matches(&note), expected, "{json}");
    }
}

#[test]
fn tag_conditions_look_only_at_the_first_value() {
    let mut note = event(0);
    let id = hex::encode(&[0xab; 32]);
    note.tags = vec![Tag::new("e", ["x", &id]), Tag::new("t", ["x", "rust"])];
    for json in [
        format!(r##"{{"#e":["{id}"]}}"##),
        r##"{"#t":["rust"]}"##.to_owned(),
    ] {
        assert!(!filter(&json).matches(&note), "{json}");
    }
    note.tags = vec![Tag::new("e", [&id, "x"]), Tag::new("t", ["rust", "x"])];
    assert!(filter(&format!(r##"{{"#e":["{id}"],"#t":["rust"]}}"##)).matches(&note));
}

#[test]
fn hex_round_trips_lowercase_only() {
    let note = event(0);
    let text = hex::encode(&note.sig);
    assert_eq!(text.len(), 128);
    assert_eq!(hex::decode::<64>(&text), Some(note.sig));
    assert_eq!(hex::decode::<32>(&text), None);
    assert_eq!(hex::decode::<64>(&text.to_uppercase()), None);
    assert_eq!(hex::encode(&[]), "");
}

#[test]
fn parse_errors_are_matchable_and_readable() {
    let json = event(0).to_json();
    for (text, expected) in [
        (
            "{\"abc".to_owned(),
            ParseError::Json("unexpected end of JSON"),
        ),
        ("[]".to_owned(), ParseError::WrongType("an object")),
        (
            json.replace(r#""kind":1"#, r#""kind":"1""#),
            ParseError::WrongType("an integer"),
        ),
        (
            json.replace(r#""kind":1"#, r#""kind":70000"#),
            ParseError::InvalidInteger,
        ),
        (
            json.replace(r#""content""#, r#""body""#),
            ParseError::MissingField("content"),
        ),
        (
            json.replace(r#""sig":""#, r#""sig":"A"#),
            ParseError::InvalidHex,
        ),
    ] {
        assert_eq!(Event::from_json(&text), Err(expected), "{text}");
    }
    assert_eq!(
        ParseError::MissingField("sig").to_string(),
        "missing event field sig"
    );
    let malformed = format!(
        r#"["EVENT",{}]"#,
        json.replace(r#""kind":1"#, r#""kind":-1"#)
    );
    assert!(matches!(
        ClientMessage::parse(&malformed),
        Err(Rejection { reply: RelayMessage::Ok { message, .. }, .. }) if message == "invalid: integer out of range or invalid"
    ));
}

#[test]
fn constructors_fill_optional_fields_with_none() {
    let note = Arc::new(event(0));
    assert_eq!(
        RelayMessage::event(sid("s"), Arc::clone(&note)),
        RelayMessage::Event {
            subscription: sid("s"),
            event: note
        }
    );
    assert_eq!(
        RelayMessage::ok([1; 32], false, "blocked: no"),
        RelayMessage::Ok {
            id: [1; 32],
            accepted: false,
            message: "blocked: no".into(),
            params: None
        }
    );
    assert_eq!(RelayMessage::eose(sid("s")).to_json(), r#"["EOSE","s"]"#);
    assert_eq!(
        RelayMessage::closed(sid("s"), "error: x").to_json(),
        r#"["CLOSED","s","error: x"]"#
    );
    assert_eq!(RelayMessage::notice("hi").to_json(), r#"["NOTICE","hi"]"#);
    assert_eq!(RelayMessage::auth("c").to_json(), r#"["AUTH","c"]"#);
    assert_eq!(
        RelayMessage::count(sid("q"), 3).to_json(),
        r#"["COUNT","q",{"count":3}]"#
    );
    assert_eq!(
        RelayMessage::neg_err(sid("n"), "closed: x").to_json(),
        r#"["NEG-ERR","n","closed: x"]"#
    );
}

#[test]
fn paths_are_configurable_and_reported() {
    let handshake = |mut connection: Connection, path: &str| {
        feed(&mut connection, request(path, "").as_bytes())
    };
    let status = |received: &[Received]| match received {
        [Received::Opened { path, .. }] => format!("101 {path}"),
        [Received::WriteAndClose(bytes)] => String::from_utf8_lossy(&bytes[9..12]).into_owned(),
        other => panic!("{other:?}"),
    };
    let default = Connection::default;
    assert_eq!(status(&handshake(default(), "/")), "101 /");
    assert_eq!(status(&handshake(default(), "/?token=x")), "101 /?token=x");
    assert_eq!(status(&handshake(default(), "/nostr")), "404");
    let nostr = || default().with_path("/nostr");
    assert_eq!(status(&handshake(nostr(), "/nostr?a=b")), "101 /nostr?a=b");
    assert_eq!(status(&handshake(nostr(), "/")), "404");
    assert_eq!(status(&handshake(nostr(), "/nostr/")), "404");
    let any = || default().with_any_path();
    assert_eq!(status(&handshake(any(), "/a/b")), "101 /a/b");
    assert_eq!(status(&handshake(any(), "*")), "404");

    let mut connection = default().with_path("/info");
    let received = feed(
        &mut connection,
        b"GET /info HTTP/1.1\r\nHost: x\r\nAccept: application/nostr+json\r\n\r\n",
    );
    assert!(matches!(&received[..], [Received::HttpRequest { path, .. }] if path == "/info"));
}

#[test]
fn server_initiated_ping_and_close() {
    let (mut connection, encoder) = Connection::upgraded();
    assert_eq!(encoder.ping(b"k").unwrap(), [0x89, 1, b'k']);
    assert!(encoder.ping(&[0; 126]).is_err());
    assert!(connection.close(1006, "").is_err());
    assert!(connection.close(1000, &"x".repeat(124)).is_err());
    assert_eq!(
        connection.close(1008, "bye").unwrap(),
        [0x88, 5, 0x03, 0xf0, b'b', b'y', b'e']
    );
    assert!(connection.close(1000, "").is_err());
    // Messages sent before the client saw our Close still arrive.
    let input = [
        masked(0x81, br#"["CLOSE","s"]"#),
        masked(0x88, &1000u16.to_be_bytes()),
    ]
    .concat();
    assert_eq!(
        feed(&mut connection, &input),
        [
            Received::Message {
                message: ClientMessage::Close(sid("s")),
                text: r#"["CLOSE","s"]"#.into(),
            },
            Received::WriteAndClose(Vec::new()),
        ]
    );

    let mut handshaking = Connection::default();
    assert!(handshaking.close(1000, "").is_err());
}

#[test]
fn deflate_is_negotiated_only_when_enabled_and_offered() {
    let header = |connection: Connection, offer: &str| {
        let extra = if offer.is_empty() {
            String::new()
        } else {
            format!("Sec-WebSocket-Extensions: {offer}\r\n")
        };
        let (_, encoder, response) = open(connection, &extra);
        let agreed = response
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Extensions: "))
            .map(str::to_owned);
        assert_eq!(encoder.compresses(), agreed.is_some());
        agreed
    };
    let deflate = || Connection::default().with_compression(Compression::new(15));
    let offer = "permessage-deflate; client_max_window_bits";
    assert_eq!(
        header(Connection::default().without_compression(), offer),
        None
    );
    assert_eq!(header(deflate(), ""), None);
    assert_eq!(header(deflate(), "x-webkit-deflate-frame"), None);
    assert_eq!(
        header(deflate(), offer).as_deref(),
        Some("permessage-deflate")
    );
    assert_eq!(
        header(
            deflate(),
            "permessage-deflate; server_max_window_bits=\"10\"; client_no_context_takeover; server_no_context_takeover"
        )
        .as_deref(),
        Some("permessage-deflate; server_max_window_bits=10; client_no_context_takeover; server_no_context_takeover")
    );
    // Invalid offers are skipped in favour of a later valid one.
    for offer in [
        "permessage-deflate; server_max_window_bits=16, permessage-deflate",
        "permessage-deflate; server_max_window_bits, permessage-deflate",
        "permessage-deflate; client_max_window_bits=08, permessage-deflate",
        "permessage-deflate; server_max_window_bits=+9, permessage-deflate",
        "permessage-deflate; unknown, permessage-deflate",
        "permessage-deflate; client_no_context_takeover; client_no_context_takeover, permessage-deflate",
    ] {
        assert_eq!(
            header(deflate(), offer).as_deref(),
            Some("permessage-deflate"),
            "{offer}"
        );
    }
    for offer in [
        "permessage-deflate; server_max_window_bits=7",
        "permessage-deflate; client_max_window_bits=+9",
    ] {
        assert_eq!(header(deflate(), offer), None, "{offer}");
    }
}

fn fixture(text: &str) -> Vec<(Vec<u8>, String)> {
    let unhex = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    text.lines()
        .map(|line| {
            let (compressed, plain) = line.split_once(' ').unwrap();
            (unhex(compressed), String::from_utf8(unhex(plain)).unwrap())
        })
        .collect()
}

fn text_of(received: Vec<Received>) -> Vec<String> {
    received
        .into_iter()
        .map(|r| match r {
            Received::Message { message, .. } => format!("{message:?}"),
            Received::Invalid { reply, .. } => reply.to_json(),
            other => panic!("{other:?}"),
        })
        .collect()
}

fn expected_text(plain: &str) -> String {
    match ClientMessage::parse(plain) {
        Ok(m) => format!("{m:?}"),
        Err(rejection) => rejection.reply.to_json(),
    }
}

#[test]
fn messages_compressed_by_zlib_with_context_takeover() {
    let (mut connection, _, _) = open(
        Connection::default().with_compression(Compression::new(15)),
        "Sec-WebSocket-Extensions: permessage-deflate\r\n",
    );
    for (i, (compressed, plain)) in fixture(include_str!("data/deflate-takeover.txt"))
        .into_iter()
        .enumerate()
    {
        // Alternate between single frames and fragments with an interleaved Ping.
        let wire = if i % 2 == 0 {
            masked(0xc1, &compressed)
        } else {
            let (a, b) = compressed.split_at(compressed.len() / 2);
            [masked(0x41, a), masked(0x89, b"p"), masked(0x80, b)].concat()
        };
        let mut received = Vec::new();
        for chunk in wire.chunks(7) {
            received.extend(feed(&mut connection, chunk));
        }
        if i % 2 == 1 {
            assert_eq!(received.remove(0), Received::Write(vec![0x8a, 1, b'p']));
        }
        assert_eq!(text_of(received), [expected_text(&plain)]);
    }
}

#[test]
fn messages_compressed_without_context_takeover_and_small_windows() {
    let (mut connection, _, _) = open(
        Connection::default().with_compression(Compression::new(15)),
        "Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n",
    );
    for (compressed, plain) in fixture(include_str!("data/deflate-no-takeover.txt")) {
        let received = feed(&mut connection, &masked(0xc1, &compressed));
        assert_eq!(text_of(received), [expected_text(&plain)]);
    }
    // Uncompressed messages remain valid after the agreement.
    let received = feed(&mut connection, &masked(0x81, br#"["CLOSE","x"]"#));
    assert_eq!(
        received,
        [Received::Message {
            message: ClientMessage::Close(sid("x")),
            text: r#"["CLOSE","x"]"#.into(),
        }]
    );
}

#[test]
fn fragmented_compressed_messages_have_separate_wire_and_text_limits() {
    let offer = "Sec-WebSocket-Extensions: permessage-deflate\r\n";
    let limited = |max| {
        let mut limits = websocket::Limits::default();
        limits.max_message_bytes = max;
        open(Connection::default().with_limits(limits), offer).0
    };

    // The seven compressed bytes of "Hello" fit the five-byte text limit.
    let wire = [
        masked(0x41, &[0xf2, 0x48, 0xcd]),
        masked(0x89, b"p"),
        masked(0x80, &[0xc9, 0xc9, 0x07, 0x00]),
    ]
    .concat();
    for max in [5, usize::MAX] {
        assert!(matches!(
            &feed(&mut limited(max), &wire)[..],
            [Received::Write(_), Received::Invalid { text, .. }] if text == "Hello"
        ));
    }

    // Even before the final fragment, stop at 16 + 2 + 64 compressed bytes.
    let mut connection = limited(16);
    assert!(feed(&mut connection, &masked(0x41, &[0; 41])).is_empty());
    assert!(feed(&mut connection, &masked(0x00, &[0; 41])).is_empty());
    assert!(matches!(
        &feed(&mut connection, &masked(0x00, &[0]))[..],
        [Received::Failed { error, .. }] if error.code == 1009
    ));
}

#[test]
fn compression_violations_close_the_connection() {
    let offer = "Sec-WebSocket-Extensions: permessage-deflate\r\n";
    let hello = [0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
    let code = |connection: Connection, extra: &str, wire: Vec<u8>| {
        let (mut connection, _, _) = open(connection, extra);
        match &feed(&mut connection, &wire)[..] {
            [Received::Failed { error, bytes }] => {
                assert_eq!(bytes[2..], error.code.to_be_bytes());
                error.code
            }
            other => panic!("{other:?}"),
        }
    };
    let deflate = || Connection::default().with_compression(Compression::new(15));
    // RSV1 without an agreement, on a continuation, or on a control frame.
    assert_eq!(
        code(
            Connection::default().without_compression(),
            offer,
            masked(0xc1, &hello)
        ),
        1002
    );
    assert_eq!(code(deflate(), "", masked(0xc1, &hello)), 1002);
    assert_eq!(
        code(
            deflate(),
            offer,
            [masked(0x41, &hello[..3]), masked(0xc0, &hello[3..])].concat()
        ),
        1002
    );
    assert_eq!(code(deflate(), offer, masked(0xc9, b"")), 1002);
    // RSV2 and RSV3 stay reserved.
    assert_eq!(code(deflate(), offer, masked(0xe1, &hello)), 1002);
    assert_eq!(code(deflate(), offer, masked(0xd1, &hello)), 1002);
    assert_eq!(code(deflate(), offer, masked(0xc1, &[0xff, 0xff])), 1007);
    // The limit applies to the decompressed size.
    let mut limits = websocket::Limits::default();
    limits.max_message_bytes = 4;
    assert_eq!(
        code(deflate().with_limits(limits), offer, masked(0xc1, &hello)),
        1009
    );
}

#[test]
fn outgoing_frames_compress_when_agreed() {
    let message = RelayMessage::event(sid("feed"), event(0));
    let json = message.to_json();
    let plain = Connection::upgraded().1.frame(&message);
    let mut expected = vec![0x81, 126];
    expected.extend((json.len() as u16).to_be_bytes());
    expected.extend(json.as_bytes());
    assert_eq!(plain, expected);

    // Without context takeover each message stands alone, and short
    // messages are sent as they are.
    let (_, mut encoder, _) = open(
        Connection::default().with_compression(Compression::new(15)),
        "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover\r\n",
    );
    assert!(encoder.compresses() && !encoder.refers_back());
    let frame = encoder.frame(&message);
    assert_eq!(frame[0], 0xc1);
    assert!(frame.len() < json.len());
    assert_eq!(encoder.frame(&message), frame);
    assert_eq!(
        encoder.frame(&RelayMessage::eose(sid("s"))),
        b"\x81\x0c[\"EOSE\",\"s\"]"
    );

    // With context takeover a repeated message refers back to the first, and
    // a client that offered compression decodes every frame.
    let mut client = client::Connection::new("ws://relay.example/", [3; 32])
        .unwrap()
        .with_compression(Compression::new(15));
    let mut relay = Connection::default().with_compression(Compression::new(15));
    let Some(Received::Opened {
        response,
        mut encoder,
        ..
    }) = feed(&mut relay, &client.request()).pop()
    else {
        panic!("expected an upgrade");
    };
    assert!(encoder.refers_back());
    assert!(matches!(
        client.receive(&mut response.as_slice()),
        Some(client::Received::Opened { .. })
    ));
    let first = encoder.frame(&message);
    let again = encoder.frame(&message);
    let short = encoder.frame(&RelayMessage::eose(sid("s")));
    assert!(again.len() < first.len());
    assert_eq!(short[0], 0xc1);
    for (frame, message) in [
        (first, message.clone()),
        (again, message),
        (short, RelayMessage::eose(sid("s"))),
    ] {
        assert_eq!(
            client.receive(&mut frame.as_slice()),
            Some(client::Received::Message {
                text: message.to_json(),
                message,
            })
        );
    }
}
