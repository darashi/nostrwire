use nostrwire::relay::{Connection, Received};
use nostrwire::{ClientMessage, ParseError, RelayMessage, SubscriptionId, websocket};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

const REQUEST: &str = "GET / HTTP/1.1\r\nHost: example.org\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

fn frame(first: u8, data: &[u8]) -> Vec<u8> {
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
    let mask = [8, 3, 4, 5];
    out.extend(mask);
    out.extend(data.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

fn feed(connection: &mut Connection, mut input: &[u8]) -> Vec<Received> {
    let events = std::iter::from_fn(|| connection.receive(&mut input)).collect();
    assert!(input.is_empty());
    events
}

#[test]
fn socket_bytes_to_client_message_and_relay_message_to_socket_bytes() {
    let mut connection = Connection::default();
    let mut request = REQUEST.as_bytes();
    let Some(Received::Opened {
        response,
        headers,
        mut encoder,
        ..
    }) = connection.receive(&mut request)
    else {
        panic!("expected HTTP upgrade response");
    };
    assert!(response.starts_with(b"HTTP/1.1 101 "));
    assert_eq!(headers[0], ("host".into(), "example.org".into()));

    let data = [
        frame(0x01, br#"["REQ","notes","#),
        frame(0x89, b"hi"),
        frame(0x8a, b"pong"),
        frame(0x80, br#"{"kinds":[1],"limit":0}]"#),
        frame(0x81, br#"["REQ","bad",1]"#),
        frame(0x81, br#"["CLOSE","notes"]"#),
        frame(0x88, &1000u16.to_be_bytes()),
    ]
    .concat();
    let mut received = Vec::new();
    for chunk in data.chunks(3) {
        let mut input = chunk;
        while let Some(item) = connection.receive(&mut input) {
            received.push(item);
        }
        assert!(input.is_empty());
    }
    let [
        Received::Write(pong),
        Received::Pong(payload),
        Received::Message {
            message:
                ClientMessage::Req {
                    subscription,
                    filters,
                },
            ..
        },
        Received::Invalid {
            command,
            reply:
                RelayMessage::Closed {
                    subscription: invalid,
                    ..
                },
            error,
            text,
        },
        Received::Message {
            message: ClientMessage::Close(closed),
            ..
        },
        Received::WriteAndClose(close),
    ] = &received[..]
    else {
        panic!("unexpected messages: {received:?}");
    };
    assert_eq!(pong, b"\x8a\x02hi");
    assert_eq!(payload, b"pong");
    assert_eq!(subscription, "notes");
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0].limit, Some(0));
    assert_eq!(filters[0].kinds, Some([1].into()));
    assert_eq!(invalid, "bad");
    assert_eq!(command.as_deref(), Some("REQ"));
    assert_eq!(*error, ParseError::WrongType("an object"));
    assert_eq!(text, r#"["REQ","bad",1]"#);
    assert_eq!(closed, "notes");
    assert_eq!(close, &[0x88, 2, 3, 232]);

    let response = RelayMessage::eose(subscription.clone());
    assert_eq!(encoder.frame(&response), b"\x81\x10[\"EOSE\",\"notes\"]");
}

#[test]
fn extension_messages_share_an_open_websocket() {
    let (mut connection, mut encoder) = Connection::upgraded();
    let wire = [
        frame(0x01, br#"["COUNT","q","#),
        frame(0x80, br#"{"search":"rust"}]"#),
        frame(0x81, br#"["NEG-MSG","q","not hex"]"#),
        frame(0x81, br#"["NEG-CLOSE","q"]"#),
    ]
    .concat();
    let mut input = wire.as_slice();
    assert!(matches!(connection.receive(&mut input),
        Some(Received::Message { message: ClientMessage::Count { subscription, filters }, .. })
        if subscription == "q" && filters[0].search.as_deref() == Some("rust")));
    assert!(matches!(connection.receive(&mut input),
        Some(Received::Invalid { reply: RelayMessage::NegErr { subscription, .. }, .. }) if subscription == "q"));
    assert_eq!(
        connection.receive(&mut input),
        Some(Received::Message {
            message: ClientMessage::NegClose(sid("q")),
            text: r#"["NEG-CLOSE","q"]"#.into(),
        })
    );
    assert!(input.is_empty());
    assert_eq!(
        encoder.frame(&RelayMessage::Auth("xyz".into())),
        b"\x81\x0e[\"AUTH\",\"xyz\"]"
    );
}

#[test]
fn relay_connection_handles_http_and_transport_errors() {
    let mut connection = Connection::default();
    let mut input = &b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"[..];
    assert!(matches!(connection.receive(&mut input),
        Some(Received::HttpRequest { default_response, .. }) if default_response.starts_with(b"HTTP/1.1 200 ")));
    assert!(connection.receive_eof().is_none());

    let mut connection = Connection::default();
    assert!(connection.receive(&mut &b"GET /"[..]).is_none());
    assert!(
        connection
            .receive_eof()
            .unwrap()
            .starts_with(b"HTTP/1.1 400 ")
    );

    let mut connection = Connection::default();
    let mut input = &b"GET /missing HTTP/1.1\r\nHost: example.org\r\n\r\n"[..];
    assert!(matches!(connection.receive(&mut input),
        Some(Received::WriteAndClose(bytes)) if bytes.starts_with(b"HTTP/1.1 404 ")));

    // An unmasked client frame fails with 1002, and the Close frame says so.
    let (mut connection, _) = Connection::upgraded();
    let Some(Received::Failed { error, bytes }) = connection.receive(&mut &[0x81, 0][..]) else {
        panic!("expected a protocol error");
    };
    assert_eq!(error.code, 1002);
    assert_eq!(bytes, [0x88, 2, 0x03, 0xea]);
}

#[test]
fn pipelined_upgrade_fragmented_utf8_and_ping_at_every_split() {
    // Split the text inside the four-byte rocket.
    let text = r#"["CLOSE","🚀"]"#.as_bytes();
    let data = [
        REQUEST.as_bytes(),
        &frame(1, &text[..11]),
        &frame(0x89, b"hi"),
        &frame(0x80, &text[11..]),
        &frame(0x81, br#"["CLOSE","next"]"#),
    ]
    .concat();
    let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    let expected = [
        Received::Opened {
            response: response.to_vec(),
            headers: vec![
                ("host".into(), "example.org".into()),
                ("upgrade".into(), "WebSocket".into()),
                ("connection".into(), "keep-alive, Upgrade".into()),
                (
                    "sec-websocket-key".into(),
                    "dGhlIHNhbXBsZSBub25jZQ==".into(),
                ),
                ("sec-websocket-version".into(), "13".into()),
            ],
            path: "/".into(),
            encoder: Connection::upgraded().1,
        },
        Received::Write(vec![0x8a, 2, b'h', b'i']),
        Received::Message {
            message: ClientMessage::Close(sid("🚀")),
            text: r#"["CLOSE","🚀"]"#.into(),
        },
        Received::Message {
            message: ClientMessage::Close(sid("next")),
            text: r#"["CLOSE","next"]"#.into(),
        },
    ];

    for split in 0..=data.len() {
        let mut connection = Connection::default();
        let mut events = feed(&mut connection, &data[..split]);
        events.extend(feed(&mut connection, &data[split..]));
        assert_eq!(events, expected, "split at {split}");
    }
    let mut connection = Connection::default();
    let events: Vec<_> = data
        .chunks(1)
        .flat_map(|chunk| feed(&mut connection, chunk))
        .collect();
    assert_eq!(events, expected);
}

#[test]
fn ordinary_root_get_delivers_headers_once() {
    let request = b"GET / HTTP/1.1\r\nHost: example.org\r\nConnection: keep-alive\r\nUpgrade-Insecure-Requests: 1\r\nAccept: text/html\r\naCcEpT:\ttext/plain \r\n\r\n";
    let mut connection = Connection::default();
    for byte in &request[..request.len() - 1] {
        assert!(feed(&mut connection, std::slice::from_ref(byte)).is_empty());
    }
    let last = [&b"\n"[..], REQUEST.as_bytes()].concat();
    assert_eq!(
        feed(&mut connection, &last),
        [Received::HttpRequest {
            method: "GET".into(),
            headers: vec![
                ("host".into(), "example.org".into()),
                ("connection".into(), "keep-alive".into()),
                ("upgrade-insecure-requests".into(), "1".into()),
                ("accept".into(), "text/html".into()),
                ("accept".into(), "text/plain".into()),
            ],
            path: "/".into(),
            default_response: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, HEAD, OPTIONS\r\nAccess-Control-Allow-Headers: *\r\nConnection: close\r\n\r\nPlease use a Nostr client to connect.",
        }],
    );
    assert!(connection.receive_eof().is_none());
}

#[test]
fn bad_handshakes() {
    for (req, status) in [
        (REQUEST.replace("GET / ", "GET /extra "), "404"),
        (REQUEST.replace("Version: 13", "Version: 12"), "426"),
        (REQUEST.replace(" Upgrade\r\n", " keep-alive\r\n"), "400"),
        (REQUEST.replace("ZQ==", "ZR=="), "400"),
        (
            REQUEST.replace("Host:", "Host: example.org\r\nHost:"),
            "400",
        ),
        (REQUEST.replace("Connection:", "Connection :"), "400"),
        (REQUEST.replace("example.org", &"a".repeat(16384)), "400"),
        (REQUEST.replace("\r\n", "\n"), "400"),
        ("GET / HTTP/1.1\r\n\r\n".into(), "400"),
        (
            "GET /other HTTP/1.1\r\nHost: example.org\r\n\r\n".into(),
            "404",
        ),
        (REQUEST.replacen("GET", "POST", 1), "400"),
    ] {
        let mut connection = Connection::default();
        let replies = feed(&mut connection, req.as_bytes());
        let [Received::WriteAndClose(response)] = &replies[..] else {
            panic!("expected HTTP rejection")
        };
        assert!(response.starts_with(format!("HTTP/1.1 {status}").as_bytes()));
        assert!(feed(&mut connection, REQUEST.as_bytes()).is_empty());
    }
}

#[test]
fn hosts_must_be_valid_authorities() {
    for host in [
        "example.org",
        "example.org:8080",
        "example.org:",
        "127.0.0.1",
        "[::1]",
        "[::1]:443",
        "[::ffff:192.0.2.1]:443",
        "a-b_c~1!$&'()*+,;=",
    ] {
        let request = REQUEST.replace("example.org", host);
        let replies = feed(&mut Connection::default(), request.as_bytes());
        assert!(
            matches!(&replies[..], [Received::Opened { .. }]),
            "{host}: {replies:?}"
        );
    }
    for host in [
        "a b",
        "a/b@c",
        "user@example.org",
        "a%20b",
        "[1.2.3.4]",
        "[:::]",
        "[1:2]:8080",
        "[::ffff:192.0.2.256]",
        "[::1",
        "[::1]x",
        ":80",
        "example.org:0",
        "example.org:65536",
        "example.org:+80",
        "h^x",
    ] {
        for request in [
            REQUEST.replace("example.org", host),
            format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ] {
            let replies = feed(&mut Connection::default(), request.as_bytes());
            assert!(
                matches!(&replies[..], [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 ")),
                "{host}: {replies:?}"
            );
        }
    }
}

#[test]
fn request_targets_with_control_characters_are_bad_requests() {
    for target in ["/\r", "/\t", "/a\0", "/\x7f", "/\x1b"] {
        let request = REQUEST.replacen("GET / ", &format!("GET {target} "), 1);
        for mut connection in [Connection::default(), Connection::default().with_any_path()] {
            let replies = feed(&mut connection, request.as_bytes());
            assert!(
                matches!(&replies[..], [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 ")),
                "{target:?}: {replies:?}"
            );
        }
    }
}

#[test]
fn incomplete_upgrade_or_request_body_is_rejected_on_root_get() {
    for header in [
        "Upgrade: websocket",
        "Upgrade: websocket\r\nConnection: Upgrade",
        "Content-Length: 4",
        "Transfer-Encoding: chunked",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: example.org\r\n{header}\r\n\r\n");
        let events = feed(&mut Connection::default(), request.as_bytes());
        assert!(
            matches!(&events[..], [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 ")),
            "{header}"
        );
    }
}

#[test]
fn requests_without_upgrade_websocket_are_ordinary_requests() {
    // A proxy that always sends `Connection: upgrade`, an h2c offer and stray
    // WebSocket headers do not make a handshake, so NIP-11 still works.
    for header in [
        "Connection: upgrade",
        "Connection: keep-alive, Upgrade",
        "Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Protocol: chat",
    ] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.org\r\nAccept: application/nostr+json\r\n{header}\r\n\r\n"
        );
        let events = feed(&mut Connection::default(), request.as_bytes());
        let [
            Received::HttpRequest {
                method, headers, ..
            },
        ] = &events[..]
        else {
            panic!("{header}: {events:?}");
        };
        assert!(
            nostrwire::relay::is_information_request(method, headers),
            "{header}"
        );
    }
}

#[test]
fn frame_lengths_and_server_encoding() {
    // Trailing whitespace pads a valid message to each length boundary.
    for len in [13, 125, 126, 65535, 65536] {
        let text = format!(r#"["CLOSE","s"]{}"#, " ".repeat(len - 13));
        let data = frame(0x81, text.as_bytes());
        let (mut connection, mut encoder) = Connection::upgraded();
        let mut events = Vec::new();
        for chunk in data.chunks(3) {
            events.extend(feed(&mut connection, chunk));
        }
        assert_eq!(
            events,
            [Received::Message {
                message: ClientMessage::Close(sid("s")),
                text: text.clone(),
            }]
        );
        let output = encoder.text(&text);
        assert_eq!(output[0], 0x81);
        assert_eq!(output[1], data[1] & 127);
        let header = data.len() - len - 4;
        assert_eq!(&output[2..header], &data[2..header]);
        assert_eq!(&output[header..], text.as_bytes());
    }
    // An empty text frame decodes to an empty, malformed message.
    let empty = feed(&mut Connection::upgraded().0, &frame(0x81, b""));
    assert!(matches!(
        &empty[..],
        [Received::Invalid {
            reply: RelayMessage::Notice(_),
            ..
        }]
    ));
    assert_eq!(Connection::upgraded().1.text(""), [0x81, 0]);
}

#[test]
fn rejected_commands_keep_their_identity() {
    let (mut connection, _) = Connection::upgraded();
    for (text, expected) in [
        (r#"["C\u004fUNT","s",{"limit":1,"limit":2}]"#, Some("COUNT")),
        (r#"["REQ","s",{"limit":1,"lim\u0069t":2}]"#, Some("REQ")),
        ("[", None),
    ] {
        let [Received::Invalid { command, reply, .. }] =
            &feed(&mut connection, &frame(0x81, text.as_bytes()))[..]
        else {
            panic!("expected an invalid message")
        };
        assert_eq!(command.as_deref(), expected);
        if expected.is_some() {
            assert_eq!(
                reply,
                &RelayMessage::closed(sid("s"), "invalid: duplicate object key")
            );
        } else {
            assert!(matches!(reply, RelayMessage::Notice(_)));
        }
    }
}

#[test]
fn protocol_errors_return_a_close_code_and_stop_decoding() {
    let mut huge = vec![0x81, 255];
    huge.extend(2_000_000u64.to_be_bytes());
    for (data, expected) in [
        (vec![0x81, 0], 1002),
        (vec![0x81, 254, 0, 2], 1002),
        (huge, 1009),
        (frame(0x80, b""), 1002),
        (frame(0x82, b""), 1003),
        (frame(9, b""), 1002),
        (frame(0x81, &[255]), 1007),
        (frame(0x88, &[1]), 1002),
        (frame(0x88, &1006u16.to_be_bytes()), 1002),
    ] {
        let (mut connection, _) = Connection::upgraded();
        let input = [
            frame(0x81, br#"["CLOSE","before"]"#),
            data,
            frame(0x81, br#"["CLOSE","after"]"#),
        ]
        .concat();
        let events = feed(&mut connection, &input);
        assert!(
            matches!(&events[..], [Received::Message { message: ClientMessage::Close(s), .. }, Received::Failed { error, bytes }]
                if s == "before" && error.code == expected && bytes[2..] == expected.to_be_bytes())
        );
        assert!(connection.receive_eof().is_none());
    }
}

#[test]
fn close_and_eof() {
    assert!(Connection::default().receive_eof().is_none());

    let mut connection = Connection::default();
    assert!(feed(&mut connection, b"GET /").is_empty());
    assert!(matches!(connection.receive_eof(), Some(bytes) if bytes.starts_with(b"HTTP/1.1 400 ")));
    assert!(connection.receive_eof().is_none());

    let close = 1000u16.to_be_bytes();
    let (mut connection, _) = Connection::upgraded();
    let events = feed(
        &mut connection,
        &[frame(0x88, &close), frame(0x81, b"after close")].concat(),
    );
    // The Close is echoed and later frames are ignored.
    assert_eq!(events, [Received::WriteAndClose(vec![0x88, 2, 3, 232])]);
    assert!(connection.receive_eof().is_none());

    let (mut connection, _) = Connection::upgraded();
    let text = frame(0x81, b"truncated");
    assert!(feed(&mut connection, &text[..text.len() - 1]).is_empty());
    assert!(connection.receive_eof().is_none());
    assert!(feed(&mut connection, &text[text.len() - 1..]).is_empty());
}

#[test]
fn limits_are_configurable() {
    let mut limits = websocket::Limits::default();
    assert_eq!(
        (limits.max_header_bytes, limits.max_message_bytes),
        (16 * 1024, 1024 * 1024)
    );
    limits.max_message_bytes = 4;
    let data = frame(0x81, b"hello");
    let default = feed(&mut Connection::upgraded().0, &data);
    assert!(matches!(&default[..], [Received::Invalid { .. }]));
    let limited = feed(&mut Connection::upgraded().0.with_limits(limits), &data);
    assert!(matches!(&limited[..], [Received::Failed { error, .. }] if error.code == 1009));
    let fragments = [frame(0x01, b"he"), frame(0x80, b"llo")].concat();
    let limited = feed(
        &mut Connection::upgraded().0.with_limits(limits),
        &fragments,
    );
    assert!(matches!(&limited[..], [Received::Failed { error, .. }] if error.code == 1009));

    let mut limits = websocket::Limits::default();
    limits.max_header_bytes = 64;
    assert!(matches!(
        &feed(&mut Connection::default(), REQUEST.as_bytes())[..],
        [Received::Opened { .. }]
    ));
    let limited = feed(
        &mut Connection::default().with_limits(limits),
        REQUEST.as_bytes(),
    );
    assert!(
        matches!(&limited[..], [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 "))
    );
}

#[test]
fn ordinary_requests_of_any_method_get_a_fitting_default() {
    let request = |method: &str| {
        let mut connection = Connection::default();
        let input = format!("{method} /?q HTTP/1.1\r\nHost: example.org\r\n\r\n");
        feed(&mut connection, input.as_bytes())
    };
    for (method, status) in [
        ("GET", "200 OK"),
        ("HEAD", "200 OK"),
        ("OPTIONS", "204 No Content"),
        ("DELETE", "405 Method Not Allowed"),
        ("PROPFIND", "405 Method Not Allowed"),
    ] {
        let [
            Received::HttpRequest {
                method: received,
                path,
                default_response,
                ..
            },
        ] = &request(method)[..]
        else {
            panic!("{method}");
        };
        assert_eq!((received.as_str(), path.as_str()), (method, "/?q"));
        let response = std::str::from_utf8(default_response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}\r\n")),
            "{response}"
        );
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.is_empty(), method != "GET", "{method}");
        // NIP-11 requires CORS headers, and a browser's GET has no preflight.
        if !status.starts_with("405") {
            for header in ["Origin: *", "Methods: GET, HEAD, OPTIONS", "Headers: *"] {
                assert!(
                    head.contains(&format!("\r\nAccess-Control-Allow-{header}")),
                    "{method}"
                );
            }
        }
    }
    // Methods are tokens, and only a GET upgrades.
    for invalid in ["G@T", "\"GET\""] {
        assert!(
            matches!(&request(invalid)[..], [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 "))
        );
    }
    let mut connection = Connection::default();
    let upgrade = REQUEST.replacen("GET", "OPTIONS", 1);
    assert!(matches!(&feed(&mut connection, upgrade.as_bytes())[..],
        [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 ")));
    let mut connection = Connection::default();
    let post = b"POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\n\r\n{}";
    assert!(matches!(&feed(&mut connection, post)[..],
        [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 400 ")));
    let mut connection = Connection::default().with_path("/nostr");
    assert!(
        matches!(&feed(&mut connection, b"OPTIONS / HTTP/1.1\r\nHost: a\r\n\r\n")[..],
        [Received::WriteAndClose(bytes)] if bytes.starts_with(b"HTTP/1.1 404 "))
    );
}
