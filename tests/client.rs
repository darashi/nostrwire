use nostrwire::client::{self, InvalidUrl};
use nostrwire::{ClientMessage, Filter, ParseError, RelayMessage, SubscriptionId, relay};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

const URL: &str = "ws://relay.example/nostr?token=x";

fn connect() -> client::Connection {
    client::Connection::new(URL, [5; 32]).unwrap()
}

fn relay_feed(relay: &mut relay::Connection, mut input: &[u8]) -> Vec<relay::Received> {
    let received = std::iter::from_fn(|| relay.receive(&mut input)).collect();
    assert!(input.is_empty());
    received
}

fn client_feed(client: &mut client::Connection, mut input: &[u8]) -> Vec<client::Received> {
    let received = std::iter::from_fn(|| client.receive(&mut input)).collect();
    assert!(input.is_empty());
    received
}

// The relay's upgrade response to the client's request.
fn upgrade_response(client: &client::Connection, relay: &mut relay::Connection) -> Vec<u8> {
    match &relay_feed(relay, &client.request())[..] {
        [relay::Received::Opened { response, .. }] => response.clone(),
        other => panic!("{other:?}"),
    }
}

fn open(
    client: client::Connection,
    relay: relay::Connection,
) -> (client::Connection, relay::Connection) {
    let (mut client, mut relay) = (client, relay.with_any_path());
    let response = upgrade_response(&client, &mut relay);
    let received = client_feed(&mut client, &response);
    assert!(
        matches!(&received[..], [client::Received::Opened { .. }]),
        "{received:?}"
    );
    (client, relay)
}

#[test]
fn urls_become_the_request_target_host_and_address() {
    let request = |url: &str| {
        let client = client::Connection::new(url, [0; 32]).unwrap();
        let request = String::from_utf8(client.request()).unwrap();
        let mut lines = request.lines();
        let target = lines.next().unwrap().to_owned();
        let host = lines.next().unwrap().to_owned();
        (
            target,
            host,
            client.address().map(|(h, p)| (h.to_owned(), p)),
        )
    };
    for (url, target, host, address) in [
        (
            "ws://relay.example",
            "/",
            "relay.example",
            ("relay.example", 80),
        ),
        (
            "wss://relay.example/",
            "/",
            "relay.example",
            ("relay.example", 443),
        ),
        (
            "WS://relay.example?a=b",
            "/?a=b",
            "relay.example",
            ("relay.example", 80),
        ),
        (
            URL,
            "/nostr?token=x",
            "relay.example",
            ("relay.example", 80),
        ),
        (
            "ws://127.0.0.1:8080/",
            "/",
            "127.0.0.1:8080",
            ("127.0.0.1", 8080),
        ),
        (
            "wss://relay.example:443/",
            "/",
            "relay.example:443",
            ("relay.example", 443),
        ),
        ("ws://[::1]:8080/a/b", "/a/b", "[::1]:8080", ("::1", 8080)),
        ("wss://[::1]", "/", "[::1]", ("::1", 443)),
        (
            "ws://relay.example:/",
            "/",
            "relay.example",
            ("relay.example", 80),
        ),
        ("wss://[::1]:", "/", "[::1]", ("::1", 443)),
        (
            "ws://a-b_c~1.example/",
            "/",
            "a-b_c~1.example",
            ("a-b_c~1.example", 80),
        ),
    ] {
        assert_eq!(
            request(url),
            (
                format!("GET {target} HTTP/1.1"),
                format!("Host: {host}"),
                Some((address.0.to_owned(), address.1))
            ),
            "{url}"
        );
    }
    let reason = |url| {
        client::Connection::new(url, [0; 32])
            .err()
            .as_ref()
            .map(InvalidUrl::to_string)
    };
    for (url, expected) in [
        ("http://relay.example/", "expected a ws:// or wss:// URL"),
        ("relay.example", "expected a ws:// or wss:// URL"),
        ("ws:///path", "URL has no host"),
        ("ws://:80/", "URL has no host"),
        (
            "ws://user@relay.example/",
            "URL user information is not supported",
        ),
        ("ws://relay.example/#top", "URL has a fragment"),
        (
            "ws://relay.example/a b",
            "URL contains whitespace, control or non-ASCII characters",
        ),
        (
            "ws://relay.example/\n",
            "URL contains whitespace, control or non-ASCII characters",
        ),
        (
            "ws://rélay.example/",
            "URL contains whitespace, control or non-ASCII characters",
        ),
        ("ws://[1.2.3.4]/", "invalid IPv6 host"),
        ("ws://[]/", "invalid IPv6 host"),
        ("ws://h\\x/", "invalid host"),
        ("ws://h%2fx/", "invalid host"),
        ("ws://h^x/", "invalid host"),
        ("ws://h]x/", "invalid host"),
        ("ws://relay.example:0/", "invalid port"),
        ("ws://relay.example:65536/", "invalid port"),
        ("ws://relay.example:+80/", "invalid port"),
        ("ws://[::1/", "invalid IPv6 host"),
        ("ws://[::1]x/", "invalid port"),
    ] {
        assert_eq!(reason(url).as_deref(), Some(expected), "{url}");
    }
    let error: Box<dyn std::error::Error> =
        Box::new(client::Connection::new("x", [0; 32]).err().unwrap());
    assert_eq!(error.to_string(), "expected a ws:// or wss:// URL");
}

#[test]
fn the_request_is_a_valid_upgrade_that_derives_its_key_from_the_seed() {
    let plain = connect();
    assert_eq!(plain.request(), plain.request());
    let request = String::from_utf8(plain.request()).unwrap();
    assert!(request.contains("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"));
    assert!(request.contains("\r\nSec-WebSocket-Version: 13\r\n"));
    assert!(!request.contains("Extensions"));
    assert!(request.ends_with("\r\n\r\n"));
    let other_seed = client::Connection::new(URL, [6; 32]).unwrap();
    assert_ne!(plain.request(), other_seed.request());

    let deflate = String::from_utf8(connect().with_deflate().request()).unwrap();
    assert!(
        deflate.contains(
            "\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        )
    );
    assert!(client::Connection::upgraded([0; 32]).request().is_empty());
    assert!(client::Connection::upgraded([0; 32]).address().is_none());

    let mut relay = relay::Connection::default().with_path("/nostr");
    let [relay::Received::Opened { path, headers, .. }] =
        &relay_feed(&mut relay, &plain.request())[..]
    else {
        panic!("expected an upgrade");
    };
    assert_eq!(path, "/nostr?token=x");
    assert_eq!(headers[0], ("host".into(), "relay.example".into()));
}

#[test]
fn messages_flow_both_ways_with_and_without_compression() {
    let note = {
        let line = include_str!("data/events.jsonl").lines().next().unwrap();
        let ClientMessage::Event(event) = ClientMessage::parse(line).unwrap() else {
            panic!()
        };
        event
    };
    for deflate in [false, true] {
        let (client, relay) = if deflate {
            (
                connect().with_deflate(),
                relay::Connection::default().with_deflate(),
            )
        } else {
            (connect(), relay::Connection::default())
        };
        let (mut client, mut relay) = open(client, relay);
        assert_eq!(client.encoder().compresses(), deflate);
        assert_eq!(relay.encoder().compresses(), deflate);

        let mut kinds = Filter::default();
        kinds.kinds = Some([1].into());
        kinds.limit = Some(10);
        let outgoing = [
            ClientMessage::Event(note.clone()),
            ClientMessage::req(sid("notes"), kinds),
            ClientMessage::close(sid("notes")),
        ];
        let wire: Vec<u8> = outgoing
            .iter()
            .flat_map(|m| m.to_frame(client.encoder()))
            .collect();
        if deflate {
            assert_eq!(wire[0], 0xc1, "a long EVENT is compressed");
        }
        let expected: Vec<_> = outgoing
            .into_iter()
            .map(|message| relay::Received::Message {
                text: message.to_json(),
                message,
            })
            .collect();
        assert_eq!(relay_feed(&mut relay, &wire), expected);

        let replies = [
            RelayMessage::ok(note.id, true, ""),
            RelayMessage::event(sid("notes"), note.clone()),
            RelayMessage::eose(sid("notes")),
            RelayMessage::notice("hello"),
        ];
        let wire: Vec<u8> = replies
            .iter()
            .flat_map(|m| m.to_frame(relay.encoder()))
            .collect();
        let expected: Vec<_> = replies
            .into_iter()
            .map(|message| client::Received::Message {
                text: message.to_json(),
                message,
            })
            .collect();
        for chunk in [1, 7, wire.len()] {
            let received: Vec<_> = wire
                .chunks(chunk)
                .flat_map(|c| client_feed(&mut client, c))
                .collect();
            assert_eq!(received, expected, "chunk {chunk}");
        }
        // Unknown relay messages do not end the connection.
        let unknown = relay.encoder().text(r#"["WHAT"]"#);
        assert!(matches!(
            &client_feed(&mut client, &unknown)[..],
            [client::Received::Invalid {
                error: ParseError::Shape(_),
                text,
            }] if text == r#"["WHAT"]"#
        ));
        assert_eq!(
            client_feed(
                &mut client,
                &RelayMessage::eose(sid("x")).to_frame(relay.encoder())
            ),
            [client::Received::Message {
                message: RelayMessage::eose(sid("x")),
                text: r#"["EOSE","x"]"#.into(),
            }]
        );
    }
}

#[test]
fn ping_pong_in_both_directions() {
    let (mut client, mut relay) = open(connect(), relay::Connection::default());
    // The relay answers the client's masked Ping with an unmasked Pong.
    let [relay::Received::Write(pong)] = &relay_feed(&mut relay, &client.ping(b"c").unwrap())[..]
    else {
        panic!("expected a Pong");
    };
    assert_eq!(pong, &[0x8a, 1, b'c']);
    assert!(client_feed(&mut client, pong).is_empty());
    // The client answers the relay's Ping with a masked Pong.
    let [client::Received::Write(pong)] = &client_feed(&mut client, &relay.ping(b"r").unwrap())[..]
    else {
        panic!("expected a Pong");
    };
    assert_eq!(pong[..2], [0x8a, 0x81]);
    assert!(relay_feed(&mut relay, pong).is_empty());
    assert!(client.ping(&[0; 126]).is_err());
}

#[test]
fn either_side_can_close() {
    // The client closes and the relay echoes.
    let (mut client, mut relay) = open(connect(), relay::Connection::default());
    let close = client.close(1000, "bye").unwrap();
    assert_eq!(close[..2], [0x88, 0x85]);
    assert!(client.close(1000, "").is_err());
    let [relay::Received::WriteAndClose(echo)] = &relay_feed(&mut relay, &close)[..] else {
        panic!("expected an echo");
    };
    assert_eq!(echo, b"\x88\x05\x03\xe8bye");
    assert_eq!(
        client_feed(&mut client, echo),
        [client::Received::WriteAndClose(vec![])]
    );
    assert!(client_feed(&mut client, echo).is_empty());

    // The relay closes and the client echoes with a mask.
    let (mut client, mut relay) = open(connect(), relay::Connection::default());
    let close = relay.close(1001, "").unwrap();
    let [client::Received::WriteAndClose(echo)] = &client_feed(&mut client, &close)[..] else {
        panic!("expected an echo");
    };
    assert_eq!(echo[..2], [0x88, 0x82]);
    assert_eq!(
        relay_feed(&mut relay, echo),
        [relay::Received::WriteAndClose(vec![])]
    );

    assert!(connect().close(1000, "").is_err());
}

#[test]
fn a_violation_after_our_own_close_sends_no_second_close() {
    // The relay violates the protocol by masking after the client's Close.
    let (mut client, _relay) = open(connect(), relay::Connection::default());
    client.close(1000, "").unwrap();
    let masked = [0x81, 0x81, 1, 2, 3, 4, b'x' ^ 1];
    assert!(matches!(
        &client_feed(&mut client, &masked)[..],
        [client::Received::Failed { error, bytes }] if error.code == 1002 && bytes.is_empty()
    ));

    // The client violates the protocol by not masking after the relay's Close.
    let (_client, mut relay) = open(connect(), relay::Connection::default());
    relay.close(1000, "").unwrap();
    assert!(matches!(
        &relay_feed(&mut relay, b"\x81\x01x")[..],
        [relay::Received::Failed { error, bytes }] if error.code == 1002 && bytes.is_empty()
    ));
}

#[test]
fn frames_after_the_upgrade_response_in_the_same_read_are_kept() {
    let base = connect();
    let response = upgrade_response(&base, &mut relay::Connection::default().with_any_path());
    let encoder = relay::Connection::upgraded().encoder();
    let data = [
        response,
        RelayMessage::auth("challenge").to_frame(encoder),
        vec![0x89, 0],
        RelayMessage::eose(sid("s")).to_frame(encoder),
    ]
    .concat();
    for split in 0..=data.len() {
        let mut client = connect();
        let mut received = client_feed(&mut client, &data[..split]);
        received.extend(client_feed(&mut client, &data[split..]));
        assert!(
            matches!(received[0], client::Received::Opened { .. }),
            "split {split}"
        );
        assert_eq!(
            received[1],
            client::Received::Message {
                message: RelayMessage::auth("challenge"),
                text: r#"["AUTH","challenge"]"#.into(),
            }
        );
        assert!(matches!(&received[2], client::Received::Write(pong) if pong[..2] == [0x8a, 0x80]));
        assert_eq!(
            received[3..],
            [client::Received::Message {
                message: RelayMessage::eose(sid("s")),
                text: r#"["EOSE","s"]"#.into(),
            }]
        );
    }
}

#[test]
fn the_relay_must_not_mask_and_must_follow_the_frame_rules() {
    let mut client = client::Connection::upgraded([0; 32]);
    let masked = [
        0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
    ];
    let [client::Received::Failed { error, bytes }] = &client_feed(&mut client, &masked)[..] else {
        panic!("expected a protocol error");
    };
    assert_eq!(error.code, 1002);
    // The client's Close frame is masked.
    assert_eq!(bytes[..2], [0x88, 0x82]);
    let mut close = bytes.clone();
    let mask: [u8; 4] = close[2..6].try_into().unwrap();
    close[6] ^= mask[0];
    close[7] ^= mask[1];
    assert_eq!(close[6..], 1002u16.to_be_bytes());
    assert!(client_feed(&mut client, b"\x81\x02{}").is_empty());

    for (wire, code) in [
        (vec![0x82, 0], 1003),
        (vec![0x81, 1, 0xff], 1007),
        (vec![0x80, 0], 1002),
        (vec![0xc1, 1, 0], 1002),
    ] {
        let mut client = client::Connection::upgraded([0; 32]);
        assert!(
            matches!(&client_feed(&mut client, &wire)[..], [client::Received::Failed { error, .. }] if error.code == code),
            "{wire:?}"
        );
    }
}

#[test]
fn relay_messages_compressed_by_zlib_arrive_through_the_client() {
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    for (fixture, response) in [
        (include_str!("data/deflate-takeover.txt"), ""),
        (
            include_str!("data/deflate-no-takeover.txt"),
            "; server_no_context_takeover",
        ),
    ] {
        let mut client = connect().with_deflate();
        let accepted = upgrade_response(&client, &mut relay::Connection::default().with_any_path());
        let accepted = String::from_utf8(accepted).unwrap().replace(
            "\r\n\r\n",
            &format!("\r\nSec-WebSocket-Extensions: permessage-deflate{response}\r\n\r\n"),
        );
        assert!(matches!(
            &client_feed(&mut client, accepted.as_bytes())[..],
            [client::Received::Opened { .. }]
        ));
        for line in fixture.lines() {
            let (compressed, plain) = line.split_once(' ').unwrap();
            let compressed = unhex(compressed);
            let mut frame = vec![0xc1];
            match compressed.len() {
                n @ 0..=125 => frame.push(n as u8),
                n => {
                    frame.push(126);
                    frame.extend((n as u16).to_be_bytes());
                }
            }
            frame.extend(compressed);
            let text = String::from_utf8(unhex(plain)).unwrap();
            let expected = match RelayMessage::parse(&text) {
                Ok(message) => client::Received::Message { message, text },
                Err(error) => client::Received::Invalid { error, text },
            };
            assert_eq!(client_feed(&mut client, &frame), [expected]);
        }
    }
}

#[test]
fn invalid_upgrade_responses_fail_with_1002() {
    let failure = |client: client::Connection, edit: &dyn Fn(String) -> String| {
        let mut client = client;
        let response = upgrade_response(&client, &mut relay::Connection::default().with_any_path());
        let response = edit(String::from_utf8(response).unwrap());
        match &client_feed(&mut client, response.as_bytes())[..] {
            [client::Received::Opened { .. }] => None,
            [client::Received::Failed { error, bytes }] => {
                assert_eq!(error.code, 1002);
                assert!(bytes.is_empty());
                assert!(client.close(1000, "").is_err());
                Some(error.reason)
            }
            other => panic!("{other:?}"),
        }
    };
    let extension = |value: &'static str| {
        move |response: String| {
            response.replace(
                "\r\n\r\n",
                &format!("\r\nSec-WebSocket-Extensions: {value}\r\n\r\n"),
            )
        }
    };
    let deflate = || connect().with_deflate();
    assert_eq!(failure(connect(), &|r| r), None);
    for (client, edit, reason) in [
        (
            connect(),
            Box::new(|r: String| {
                r.replace("Accept: s", "Accept: t")
                    .replace("Accept: ", "Accept: x")
            }) as Box<dyn Fn(String) -> String>,
            "invalid Sec-WebSocket-Accept",
        ),
        (
            connect(),
            Box::new(|r: String| r.replace("Upgrade: websocket\r\n", "")),
            "missing Upgrade: websocket",
        ),
        (
            connect(),
            Box::new(|r: String| r.replace("Connection: Upgrade", "Connection: close")),
            "missing Connection: upgrade",
        ),
        (
            connect(),
            Box::new(|r: String| r.replace("\r\n\r\n", "\r\nSec-WebSocket-Protocol: chat\r\n\r\n")),
            "unexpected Sec-WebSocket-Protocol",
        ),
        (
            connect(),
            Box::new(|r: String| r.replacen("HTTP/1.1", "HTTP/1.0", 1)),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replacen("101 ", "10 ", 1)),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replacen("101 ", "101x", 1)),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replacen("Switching", "Switch\0ing", 1)),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replacen("Switching", "Switch\ring", 1)),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replace("Upgrade: websocket", "Upgrade : websocket")),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(|r: String| r.replace("\r\n", "\n")),
            "malformed HTTP response",
        ),
        (
            connect(),
            Box::new(extension("permessage-deflate")),
            "unexpected Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("x-webkit-deflate-frame")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate, permessage-deflate")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; unknown")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension(
                "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
            )),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; client_max_window_bits")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; client_max_window_bits=16")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; server_max_window_bits=7")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; client_max_window_bits=+9")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension("permessage-deflate; server_max_window_bits=+9")),
            "invalid Sec-WebSocket-Extensions",
        ),
        (
            deflate(),
            Box::new(extension(
                "permessage-deflate; server_no_context_takeover=1",
            )),
            "invalid Sec-WebSocket-Extensions",
        ),
    ] {
        assert_eq!(failure(client, &*edit), Some(reason));
    }
    // Empty list elements and empty header fields are ignored.
    let empty_field = |r: String| r.replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions:\r\n\r\n");
    assert_eq!(failure(connect(), &empty_field), None);
    assert_eq!(failure(deflate(), &empty_field), None);
    assert_eq!(
        failure(deflate(), &|r| extension("permessage-deflate")(
            empty_field(r)
        )),
        None
    );
    for value in [
        "permessage-deflate,",
        ", permessage-deflate ,,",
        "permessage-deflate",
        "PerMessage-Deflate; client_no_context_takeover; server_no_context_takeover",
        "permessage-deflate; server_max_window_bits=10; client_max_window_bits=\"8\"",
    ] {
        assert_eq!(failure(deflate(), &extension(value)), None, "{value}");
    }

    let mut limits = nostrwire::websocket::Limits::default();
    limits.max_header_bytes = 64;
    assert_eq!(
        failure(connect().with_limits(limits), &|r| r),
        Some("response headers too long")
    );
}

#[test]
fn other_http_statuses_are_refusals() {
    let mut client = connect();
    let mut relay = relay::Connection::default();
    let [relay::Received::WriteAndClose(not_found)] =
        &relay_feed(&mut relay, &client.request())[..]
    else {
        panic!("expected 404");
    };
    assert_eq!(
        client_feed(&mut client, not_found),
        [client::Received::Refused {
            status: 404,
            headers: vec![
                ("connection".into(), "close".into()),
                ("content-length".into(), "0".into()),
            ],
        }]
    );
    // Status codes are three digits from 100 to 599 (RFC 9110 section 15).
    for status in ["000", "099", "600", "999"] {
        let mut client = connect();
        let response = format!("HTTP/1.1 {status} X\r\n\r\n");
        assert!(matches!(
            &client_feed(&mut client, response.as_bytes())[..],
            [client::Received::Failed { error, .. }] if error.reason == "malformed HTTP response"
        ));
    }
    let mut client = connect();
    assert!(matches!(
        &client_feed(&mut client, b"HTTP/1.1 599 X\r\n\r\n")[..],
        [client::Received::Refused { status: 599, .. }]
    ));
    let mut client = connect();
    let redirect = b"HTTP/1.0 301 Moved\r\nLocation: wss://relay.example/\r\n\r\nbody";
    assert!(matches!(
        &client_feed(&mut client, redirect)[..],
        [client::Received::Refused { status: 301, headers }] if headers[0].1 == "wss://relay.example/"
    ));
}

#[test]
fn interim_responses_before_the_upgrade_are_skipped() {
    let frame = RelayMessage::notice("hi").to_frame(relay::Connection::upgraded().encoder());
    let mut relay = relay::Connection::default().with_any_path();
    let response = upgrade_response(&connect(), &mut relay);
    let interim =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n";
    let wire = [&interim[..], &response, &frame].concat();
    for split in 0..=wire.len() {
        let mut client = connect();
        let mut received = client_feed(&mut client, &wire[..split]);
        received.extend(client_feed(&mut client, &wire[split..]));
        assert!(
            matches!(
                &received[..],
                [
                    client::Received::Opened { headers },
                    client::Received::Message { message: RelayMessage::Notice(text), .. },
                ] if text == "hi" && !headers.iter().any(|(name, _)| name == "link")
            ),
            "{split}: {received:?}"
        );
    }
    // A final status after an interim one is a refusal.
    let mut client = connect();
    assert!(matches!(
        &client_feed(
            &mut client,
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n"
        )[..],
        [client::Received::Refused { status: 404, .. }]
    ));
    // A malformed interim response fails the upgrade.
    let mut client = connect();
    assert!(matches!(
        &client_feed(&mut client, b"HTTP/1.1 103 Early\0Hints\r\n\r\n")[..],
        [client::Received::Failed { error, .. }] if error.reason == "malformed HTTP response"
    ));
    // Interim responses count toward the header limit, so a relay cannot
    // stall the upgrade with an endless stream of them.
    let mut limits = nostrwire::websocket::Limits::default();
    limits.max_header_bytes = 1024;
    let mut client = connect().with_limits(limits);
    let stall = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(1024 / 25 + 1);
    let mut input = &stall[..];
    let received: Vec<_> = std::iter::from_fn(|| client.receive(&mut input)).collect();
    assert!(
        matches!(
            &received[..],
            [client::Received::Failed { error, .. }] if error.reason == "response headers too long"
        ),
        "{received:?}"
    );
    let fits = [&b"HTTP/1.1 100 Continue\r\n\r\n"[..], &response].concat();
    limits.max_header_bytes = fits.len();
    let mut client = connect().with_limits(limits);
    assert!(matches!(
        &client_feed(&mut client, &fits)[..],
        [client::Received::Opened { .. }]
    ));
    limits.max_header_bytes = fits.len() - 1;
    let mut client = connect().with_limits(limits);
    assert!(matches!(
        &client_feed(&mut client, &fits)[..],
        [client::Received::Failed { error, .. }] if error.reason == "response headers too long"
    ));
}

// Insert a raw header line before the blank line that ends an HTTP head.
fn with_header(head: &[u8], line: &[u8]) -> Vec<u8> {
    let end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 2;
    [&head[..end], line, b"\r\n", &head[end..]].concat()
}

#[test]
fn header_values_may_contain_obs_text_in_both_roles() {
    let server = ("server".to_owned(), "caf\u{fffd}".to_owned());
    // The relay accepts a request whose header value is Latin-1.
    let client = connect();
    let mut relay = relay::Connection::default().with_any_path();
    let request = with_header(&client.request(), b"User-Agent: caf\xe9");
    let [
        relay::Received::Opened {
            headers, response, ..
        },
    ] = &relay_feed(&mut relay, &request)[..]
    else {
        panic!("expected an upgrade");
    };
    assert!(headers.contains(&("user-agent".into(), "caf\u{fffd}".into())));

    // The client accepts a 101 and a 404 with such a header.
    let mut client = connect();
    let response = with_header(response, b"Server: caf\xe9");
    let [client::Received::Opened { headers }] = &client_feed(&mut client, &response)[..] else {
        panic!("expected an upgrade");
    };
    assert!(headers.contains(&server));
    let mut client = connect();
    assert_eq!(
        client_feed(
            &mut client,
            b"HTTP/1.1 404 Not F\xf6und\r\nServer: caf\xe9\r\n\r\n"
        ),
        [client::Received::Refused {
            status: 404,
            headers: vec![server],
        }]
    );

    // The request target becomes `path`, so it must be UTF-8.
    let mut relay = relay::Connection::default().with_any_path();
    let request = [b"GET /caf\xe9 HTTP/1.1\r\nHost: x\r\n\r\n".as_slice()].concat();
    let [relay::Received::WriteAndClose(bad)] = &relay_feed(&mut relay, &request)[..] else {
        panic!("expected 400");
    };
    assert!(bad.starts_with(b"HTTP/1.1 400 "));
}

#[test]
fn the_relay_ignores_empty_extension_offer_elements() {
    for offer in [
        "Sec-WebSocket-Extensions: , permessage-deflate,\r\n",
        "Sec-WebSocket-Extensions:\r\nSec-WebSocket-Extensions: permessage-deflate\r\n",
    ] {
        let client = connect().with_deflate();
        let request = String::from_utf8(client.request()).unwrap().replace(
            "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n",
            offer,
        );
        let mut relay = relay::Connection::default().with_any_path().with_deflate();
        let [relay::Received::Opened { response, .. }] =
            &relay_feed(&mut relay, request.as_bytes())[..]
        else {
            panic!("expected an upgrade");
        };
        assert!(
            String::from_utf8_lossy(response).contains("permessage-deflate"),
            "{offer}"
        );
        assert!(relay.encoder().compresses());
    }
}

#[test]
fn hosts_that_upgrade_themselves_still_agree_on_compression() {
    // The relay host reads the offer from the request, the client host reads
    // the answer from the response, and both connections compress.
    for offer in [
        client::Connection::DEFLATE_OFFER,
        "x-unknown, permessage-deflate; client_no_context_takeover; server_max_window_bits=10",
    ] {
        let (mut relay, agreed) = relay::Connection::upgraded_with_deflate(offer);
        let agreed = agreed.expect("an acceptable offer");
        let mut client = client::Connection::upgraded_with_deflate([5; 32], &agreed).unwrap();
        assert!(relay.encoder().compresses() && client.encoder().compresses());

        // The same offer through the built-in handshake gets the same answer.
        let request = format!(
            "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: {offer}\r\n\r\n"
        );
        let mut handshaking = relay::Connection::default().with_deflate();
        let [relay::Received::Opened { response, .. }] =
            &relay_feed(&mut handshaking, request.as_bytes())[..]
        else {
            panic!("expected an upgrade");
        };
        let response = String::from_utf8(response.clone()).unwrap();
        assert!(response.contains(&format!("\r\nSec-WebSocket-Extensions: {agreed}\r\n")));

        let notice = RelayMessage::notice("x".repeat(300));
        let frame = notice.to_frame(relay.encoder());
        assert_eq!(frame[0], 0xc1, "compressed");
        assert!(frame.len() < 100);
        assert_eq!(
            client_feed(&mut client, &frame),
            [client::Received::Message {
                text: notice.to_json(),
                message: notice
            }]
        );
        let req = ClientMessage::req(sid("s"), Filter::default());
        let frame = req.to_frame(client.encoder());
        assert_eq!(
            relay_feed(&mut relay, &frame),
            [relay::Received::Message {
                text: req.to_json(),
                message: req
            }]
        );
    }
    // Without an acceptable offer nothing is compressed.
    for offer in [
        "",
        "x-unknown",
        "permessage-deflate; server_max_window_bits=7",
    ] {
        let (relay, agreed) = relay::Connection::upgraded_with_deflate(offer);
        assert_eq!(agreed, None, "{offer}");
        assert!(!relay.encoder().compresses());
    }
    let plain = client::Connection::upgraded_with_deflate([5; 32], " , ").unwrap();
    assert!(!plain.encoder().compresses());
    for answer in [
        "x-unknown",
        "permessage-deflate, permessage-deflate",
        "permessage-deflate; client_max_window_bits=16",
    ] {
        let error = client::Connection::upgraded_with_deflate([5; 32], answer).err();
        assert_eq!(error.map(|e| e.code), Some(1002), "{answer}");
    }
}
