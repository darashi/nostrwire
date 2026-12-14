use nostrwire::client::{self, InvalidUrl};
use nostrwire::websocket::Compression;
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

// Both ends of an open connection, each with its encoder.
struct Open {
    client: client::Connection,
    to_relay: client::Encoder,
    relay: relay::Connection,
    to_client: relay::Encoder,
}

fn open(client: client::Connection, relay: relay::Connection) -> Open {
    let (mut client, mut relay) = (client, relay.with_any_path());
    let Some(relay::Received::Opened {
        response,
        encoder: to_client,
        ..
    }) = relay_feed(&mut relay, &client.request()).pop()
    else {
        panic!("expected an upgrade");
    };
    let Some(client::Received::Opened {
        encoder: to_relay, ..
    }) = client_feed(&mut client, &response).pop()
    else {
        panic!("expected the client to open");
    };
    Open {
        client,
        to_relay,
        relay,
        to_client,
    }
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
            "wss://[2001:0DB8::1]:8443/",
            "/",
            "[2001:0DB8::1]:8443",
            ("2001:0DB8::1", 8443),
        ),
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
        ("ws://[:::]/", "invalid IPv6 host"),
        ("ws://[1:2]:8080/", "invalid IPv6 host"),
        ("ws://[2001::db8::1]/", "invalid IPv6 host"),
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
    let plain = connect().without_compression();
    assert_eq!(plain.request(), plain.request());
    let request = String::from_utf8(plain.request()).unwrap();
    assert!(request.contains("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"));
    assert!(request.contains("\r\nSec-WebSocket-Version: 13\r\n"));
    assert!(!request.contains("Extensions"));
    assert!(request.ends_with("\r\n\r\n"));
    let other_seed = client::Connection::new(URL, [6; 32])
        .unwrap()
        .without_compression();
    assert_ne!(plain.request(), other_seed.request());

    let deflate =
        String::from_utf8(connect().with_compression(Compression::new(15)).request()).unwrap();
    assert!(
        deflate.contains(
            "\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        )
    );
    let (upgraded, _) = client::Connection::upgraded([0; 32]);
    assert!(upgraded.request().is_empty());
    assert!(upgraded.address().is_none());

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
                connect().with_compression(Compression::new(15)),
                relay::Connection::default().with_compression(Compression::new(15)),
            )
        } else {
            (
                connect().without_compression(),
                relay::Connection::default().without_compression(),
            )
        };
        let Open {
            mut client,
            mut to_relay,
            mut relay,
            mut to_client,
        } = open(client, relay);
        assert_eq!(to_relay.compresses(), deflate);
        assert_eq!(to_client.compresses(), deflate);

        let kinds = Filter {
            kinds: Some([1].into()),
            limit: Some(10),
            ..Filter::default()
        };
        let outgoing = [
            ClientMessage::Event(note.clone()),
            ClientMessage::req(sid("notes"), kinds),
            ClientMessage::close(sid("notes")),
        ];
        let wire: Vec<u8> = outgoing.iter().flat_map(|m| to_relay.frame(m)).collect();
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
        let expected: Vec<_> = replies
            .iter()
            .map(|message| client::Received::Message {
                text: message.to_json(),
                message: message.clone(),
            })
            .collect();
        // Compressed frames refer to earlier ones, so each pass frames the
        // replies anew.
        for chunk in [1, 7, usize::MAX] {
            let wire: Vec<u8> = replies.iter().flat_map(|m| to_client.frame(m)).collect();
            let received: Vec<_> = wire
                .chunks(chunk)
                .flat_map(|c| client_feed(&mut client, c))
                .collect();
            assert_eq!(received, expected, "chunk {chunk}");
        }
        // Unknown relay messages do not end the connection.
        let unknown = to_client.text(r#"["WHAT"]"#);
        assert!(matches!(
            &client_feed(&mut client, &unknown)[..],
            [client::Received::Invalid {
                error: ParseError::Shape(_),
                text,
            }] if text == r#"["WHAT"]"#
        ));
        assert_eq!(
            client_feed(&mut client, &to_client.frame(&RelayMessage::eose(sid("x")))),
            [client::Received::Message {
                message: RelayMessage::eose(sid("x")),
                text: r#"["EOSE","x"]"#.into(),
            }]
        );
    }
}

#[test]
fn compressed_messages_can_expand_on_the_wire_at_the_text_limit() {
    let close = ClientMessage::close(sid("x"));
    let eose = RelayMessage::eose(sid("x"));
    let mut relay_limits = nostrwire::websocket::Limits::default();
    relay_limits.max_message_bytes = close.to_json().len();
    let mut client_limits = relay_limits;
    client_limits.max_message_bytes = eose.to_json().len();
    let Open {
        mut client,
        mut relay,
        mut to_relay,
        mut to_client,
    } = open(
        connect().with_limits(client_limits),
        relay::Connection::default().with_limits(relay_limits),
    );

    let request = to_relay.frame(&close);
    let reply = to_client.frame(&eose);
    assert_eq!(request[0], 0xc1);
    assert_eq!(reply[0], 0xc1);
    assert!(request.len() - 6 > relay_limits.max_message_bytes);
    assert!(reply.len() - 2 > client_limits.max_message_bytes);
    assert_eq!(
        relay_feed(&mut relay, &request),
        [relay::Received::Message {
            text: close.to_json(),
            message: close,
        }]
    );
    assert_eq!(
        client_feed(&mut client, &reply),
        [client::Received::Message {
            text: eose.to_json(),
            message: eose,
        }]
    );
}

#[test]
fn ping_pong_in_both_directions() {
    let Open {
        mut client,
        to_relay,
        mut relay,
        to_client,
    } = open(connect(), relay::Connection::default());
    // The relay answers the client's masked Ping with an unmasked Pong.
    let [relay::Received::Write(pong)] = &relay_feed(&mut relay, &to_relay.ping(b"c").unwrap())[..]
    else {
        panic!("expected a Pong");
    };
    assert_eq!(pong, &[0x8a, 1, b'c']);
    // The client hands the Pong payload back for matching against its Ping.
    let [client::Received::Pong(payload)] = &client_feed(&mut client, pong)[..] else {
        panic!("expected the Pong payload");
    };
    assert_eq!(payload, b"c");
    // The client answers the relay's Ping with a masked Pong.
    let [client::Received::Write(pong)] =
        &client_feed(&mut client, &to_client.ping(b"r").unwrap())[..]
    else {
        panic!("expected a Pong");
    };
    assert_eq!(pong[..2], [0x8a, 0x81]);
    let [relay::Received::Pong(payload)] = &relay_feed(&mut relay, pong)[..] else {
        panic!("expected the Pong payload");
    };
    assert_eq!(payload, b"r");
    assert!(to_relay.ping(&[0; 126]).is_err());
    assert!(to_client.ping(&[0; 126]).is_err());
}

#[test]
fn every_client_frame_gets_a_new_mask() {
    let Open { mut to_relay, .. } = open(connect(), relay::Connection::default());
    // Identical Pings and messages from one encoder must not share a mask
    // (RFC 6455 section 10.3).
    let mut frames: Vec<_> = (0..4).map(|_| to_relay.ping(b"same").unwrap()).collect();
    frames.extend((0..4).map(|_| to_relay.text("same")));
    let mut masks: Vec<[u8; 4]> = frames
        .iter()
        .map(|frame| {
            assert_eq!(frame[1] & 0x80, 0x80);
            frame[2..6].try_into().unwrap()
        })
        .collect();
    masks.sort();
    masks.dedup();
    assert_eq!(masks.len(), frames.len());
}

#[test]
fn either_side_can_close() {
    // The client closes and the relay echoes.
    let Open {
        mut client,
        mut relay,
        ..
    } = open(connect(), relay::Connection::default());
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
    let Open {
        mut client,
        mut relay,
        ..
    } = open(connect(), relay::Connection::default());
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
    let Open { mut client, .. } = open(connect(), relay::Connection::default());
    client.close(1000, "").unwrap();
    let masked = [0x81, 0x81, 1, 2, 3, 4, b'x' ^ 1];
    assert!(matches!(
        &client_feed(&mut client, &masked)[..],
        [client::Received::Failed { error, bytes }] if error.code == 1002 && bytes.is_empty()
    ));

    // The client violates the protocol by not masking after the relay's Close.
    let Open { mut relay, .. } = open(connect(), relay::Connection::default());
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
    let (_, mut encoder) = relay::Connection::upgraded();
    let data = [
        response,
        encoder.frame(&RelayMessage::auth("challenge")),
        vec![0x89, 0],
        encoder.frame(&RelayMessage::eose(sid("s"))),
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
fn eof_before_the_upgrade_response_ends_fails() {
    let response = upgrade_response(
        &connect(),
        &mut relay::Connection::default().with_any_path(),
    );
    for end in [0, 1, response.len() - 1] {
        let mut client = connect();
        assert!(client_feed(&mut client, &response[..end]).is_empty());
        assert!(matches!(
            client.receive_eof(),
            Some(client::Received::Failed { error, bytes })
                if error.code == 1002 && error.reason == "incomplete HTTP response" && bytes.is_empty()
        ));
        assert_eq!(client.receive_eof(), None);
    }
    let mut client = connect();
    assert!(matches!(
        &client_feed(&mut client, &response)[..],
        [client::Received::Opened { .. }]
    ));
    assert_eq!(client.receive_eof(), None);
}

#[test]
fn the_relay_must_not_mask_and_must_follow_the_frame_rules() {
    let (mut client, _) = client::Connection::upgraded([0; 32]);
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
        let (mut client, _) = client::Connection::upgraded([0; 32]);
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
        let mut client = connect().with_compression(Compression::new(15));
        let accepted = upgrade_response(
            &client,
            &mut relay::Connection::default()
                .with_any_path()
                .without_compression(),
        );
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
        let response = upgrade_response(
            &client,
            &mut relay::Connection::default()
                .with_any_path()
                .without_compression(),
        );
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
    let deflate = || connect().with_compression(Compression::new(15));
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
            connect().without_compression(),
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
    let frame = relay::Connection::upgraded()
        .1
        .frame(&RelayMessage::notice("hi"));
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
                    client::Received::Opened { headers, .. },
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
    let [client::Received::Opened { headers, .. }] = &client_feed(&mut client, &response)[..]
    else {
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
        let client = connect().with_compression(Compression::new(15));
        let request = String::from_utf8(client.request()).unwrap().replace(
            "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n",
            offer,
        );
        let mut relay = relay::Connection::default()
            .with_any_path()
            .with_compression(Compression::new(15));
        let Some(relay::Received::Opened {
            response, encoder, ..
        }) = relay_feed(&mut relay, request.as_bytes()).pop()
        else {
            panic!("expected an upgrade");
        };
        assert!(
            String::from_utf8_lossy(&response).contains("permessage-deflate"),
            "{offer}"
        );
        assert!(encoder.refers_back());
    }
}

#[test]
fn hosts_that_upgrade_themselves_still_agree_on_compression() {
    let compression = Compression::new(15);
    // The relay host reads the offer from the request, the client host reads
    // the answer from the response, and both connections compress.
    for offer in [
        client::Connection::DEFLATE_OFFER,
        "x-unknown, permessage-deflate; client_no_context_takeover; server_max_window_bits=10",
    ] {
        let (mut relay, mut to_client, agreed) =
            relay::Connection::upgraded_with_extensions(offer, compression);
        let agreed = agreed.expect("an acceptable offer");
        let (mut client, mut to_relay) =
            client::Connection::upgraded_with_extensions([5; 32], compression, &agreed).unwrap();
        assert!(to_client.compresses() && to_relay.compresses());

        // The same offer through the built-in handshake gets the same answer.
        let request = format!(
            "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: {offer}\r\n\r\n"
        );
        let mut handshaking = relay::Connection::default().with_compression(compression);
        let [relay::Received::Opened { response, .. }] =
            &relay_feed(&mut handshaking, request.as_bytes())[..]
        else {
            panic!("expected an upgrade");
        };
        let response = String::from_utf8(response.clone()).unwrap();
        assert!(response.contains(&format!("\r\nSec-WebSocket-Extensions: {agreed}\r\n")));

        let notice = RelayMessage::notice("x".repeat(300));
        let frame = to_client.frame(&notice);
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
        let frame = to_relay.frame(&req);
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
        let (_, encoder, agreed) = relay::Connection::upgraded_with_extensions(offer, compression);
        assert_eq!(agreed, None, "{offer}");
        assert!(!encoder.compresses());
    }
    let (_, plain) =
        client::Connection::upgraded_with_extensions([5; 32], compression, " , ").unwrap();
    assert!(!plain.compresses());
    for answer in [
        "x-unknown",
        "permessage-deflate, permessage-deflate",
        "permessage-deflate; client_max_window_bits=16",
    ] {
        let error =
            client::Connection::upgraded_with_extensions([5; 32], compression, answer).err();
        assert_eq!(error.map(|e| e.code), Some(1002), "{answer}");
    }
}

// A stream of similar relay messages, as search results are.
fn results(count: usize) -> Vec<RelayMessage> {
    (0..count)
        .map(|i| {
            RelayMessage::notice(format!(
                "result {i}: the same words about nostr relays and search"
            ))
        })
        .collect()
}

#[test]
fn compressed_messages_refer_back_in_both_directions() {
    let Open {
        mut client,
        mut to_relay,
        mut relay,
        mut to_client,
    } = open(connect(), relay::Connection::default());
    // Both sides compress by default, with a 12-bit window.
    assert_eq!(Compression::default().window_bits(), 12);
    assert!(to_client.refers_back() && to_relay.refers_back());
    let mut wire = Vec::new();
    for (i, message) in results(40).iter().enumerate() {
        wire.extend(to_client.frame(message));
        // Control frames may come in between.
        if i % 7 == 0 {
            wire.extend(to_client.ping(b"p").unwrap());
        }
    }
    let received = client_feed(&mut client, &wire);
    let (messages, pongs): (Vec<_>, Vec<_>) = received
        .iter()
        .partition(|r| matches!(r, client::Received::Message { .. }));
    assert_eq!(messages.len(), 40);
    assert!(
        pongs
            .iter()
            .all(|r| matches!(r, client::Received::Write(_)))
    );

    let req = ClientMessage::req(sid("s"), Filter::default());
    let frames: Vec<u8> = (0..20).flat_map(|_| to_relay.frame(&req)).collect();
    let received = relay_feed(&mut relay, &frames);
    assert_eq!(received.len(), 20);
    assert!(
        received
            .iter()
            .all(|r| matches!(r, relay::Received::Message { message, .. } if *message == req))
    );

    // Compression needs both sides.
    for (client, relay) in [
        (
            connect(),
            relay::Connection::default().without_compression(),
        ),
        (
            connect().without_compression(),
            relay::Connection::default(),
        ),
    ] {
        let Open {
            to_relay,
            to_client,
            ..
        } = open(client, relay);
        assert!(!to_relay.compresses() && !to_client.compresses());
    }
}

#[test]
fn each_message_is_compressed_alone_when_the_peer_forbids_takeover() {
    let compression = Compression::new(99);
    assert_eq!(compression.window_bits(), 15);
    assert_eq!(Compression::new(0).window_bits(), 8);
    // The client asks the relay not to refer back.
    let offer = "permessage-deflate; server_no_context_takeover";
    let (_, mut encoder, agreed) = relay::Connection::upgraded_with_extensions(offer, compression);
    assert!(encoder.compresses() && !encoder.refers_back());
    let (mut client, _) =
        client::Connection::upgraded_with_extensions([5; 32], compression, &agreed.unwrap())
            .unwrap();
    // Each message is compressed on its own, and only when that makes it
    // smaller.
    let message = &RelayMessage::notice("x".repeat(300));
    let frame = encoder.frame(message);
    assert_eq!(frame[0], 0xc1);
    assert_eq!(encoder.frame(message), frame);
    assert_eq!(encoder.text("[]"), b"\x81\x02[]");
    assert_eq!(
        client_feed(&mut client, &frame),
        [client::Received::Message {
            text: message.to_json(),
            message: message.clone()
        }]
    );
    // The relay asks the client not to refer back.
    let (_, encoder) = client::Connection::upgraded_with_extensions(
        [5; 32],
        compression,
        "permessage-deflate; client_no_context_takeover",
    )
    .unwrap();
    assert!(encoder.compresses() && !encoder.refers_back());
    // With takeover even short messages are compressed, because only
    // compressed messages enter the peer's window.
    let (_, mut encoder, _) =
        relay::Connection::upgraded_with_extensions(client::Connection::DEFLATE_OFFER, compression);
    assert_eq!(encoder.text("[]")[0], 0xc1);
    // Without compression nothing is offered.
    assert!(
        !String::from_utf8(connect().without_compression().request())
            .unwrap()
            .contains("Extensions")
    );
}

#[test]
fn frames_are_smaller_for_a_stream_of_similar_messages() {
    let alone = "permessage-deflate; server_no_context_takeover";
    let (_, mut encoder, _) =
        relay::Connection::upgraded_with_extensions(alone, Compression::new(15));
    let alone: usize = results(200).iter().map(|m| encoder.frame(m).len()).sum();
    let offer = client::Connection::DEFLATE_OFFER;
    let mut sizes = Vec::new();
    for window_bits in [8, 10, 15] {
        let compression = Compression::new(window_bits);
        let (_, mut encoder, agreed) =
            relay::Connection::upgraded_with_extensions(offer, compression);
        let (mut plain, _) = client::Connection::upgraded([5; 32]);
        let (mut client, _) =
            client::Connection::upgraded_with_extensions([5; 32], compression, &agreed.unwrap())
                .unwrap();
        let mut total = 0;
        for message in results(200) {
            let frame = encoder.frame(&message);
            total += frame.len();
            assert_eq!(
                client_feed(&mut client, &frame),
                [client::Received::Message {
                    text: message.to_json(),
                    message
                }]
            );
        }
        // A client that never agreed cannot read compressed frames.
        assert!(
            matches!(&client_feed(&mut plain, &encoder.frame(&results(1)[0]))[..],
            [client::Received::Failed { error, .. }] if error.code == 1002)
        );
        sizes.push(total);
    }
    assert!(sizes[0] < alone * 3 / 4, "{sizes:?} vs {alone}");
    assert!(sizes[2] < sizes[0], "{sizes:?}");
}

#[test]
fn added_headers_reach_the_relay_in_upgrade_and_information_requests() {
    let client = connect()
        .with_header("User-Agent", "searchnos/1.0 (+https://example.org)")
        .unwrap()
        .with_header("X-Trace", "a\tb")
        .unwrap();
    let mut relay = relay::Connection::default().with_any_path();
    let [relay::Received::Opened { headers, .. }] = &relay_feed(&mut relay, &client.request())[..]
    else {
        panic!("expected an upgrade");
    };
    let added: Vec<_> = headers
        .iter()
        .filter(|(name, _)| name == "user-agent" || name == "x-trace")
        .collect();
    assert_eq!(
        added,
        [
            &(
                "user-agent".into(),
                "searchnos/1.0 (+https://example.org)".into()
            ),
            &("x-trace".into(), "a\tb".into()),
        ]
    );

    let information = client::Connection::information_request(URL)
        .unwrap()
        .with_header("User-Agent", "searchnos/1.0")
        .unwrap();
    let mut relay = relay::Connection::default().with_any_path();
    let [
        relay::Received::HttpRequest {
            method, headers, ..
        },
    ] = &relay_feed(&mut relay, &information.request())[..]
    else {
        panic!("expected an HTTP request");
    };
    assert!(relay::is_information_request(method, headers));
    assert!(headers.contains(&("user-agent".into(), "searchnos/1.0".into())));
}

#[test]
fn headers_that_could_break_or_redirect_the_request_are_refused() {
    for (name, value) in [
        ("User-Agent", "x\r\nHost: evil"),
        ("User-Agent", "x\n"),
        ("User-Agent", "\0"),
        ("User-Agent", " padded"),
        ("User-Agent", "padded "),
        ("", "x"),
        ("User Agent", "x"),
        ("User-Agent:", "x"),
        ("host", "evil"),
        ("UPGRADE", "h2c"),
        ("Connection", "close"),
        ("Accept", "*/*"),
        ("Content-Length", "5"),
        ("Transfer-Encoding", "chunked"),
        ("Sec-WebSocket-Protocol", "nostr"),
        ("sec-websocket-key", "x"),
    ] {
        assert!(
            connect().with_header(name, value).is_err(),
            "{name:?}: {value:?}"
        );
    }
    assert!(connect().with_header("User-Agent", "").is_ok());
}
