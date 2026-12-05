use nostrwire::{
    ClientMessage, Event, ParseError, Rejection, RelayMessage, SubscriptionId, VerifyError,
};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

const EVENTS: &str = include_str!("data/events.jsonl");

fn fixture(index: usize) -> &'static str {
    EVENTS.lines().nth(index).unwrap()
}
fn event(index: usize) -> Event {
    let ClientMessage::Event(e) = ClientMessage::parse(fixture(index)).unwrap() else {
        panic!()
    };
    e
}

#[test]
fn client_message_errors() {
    // Unknown filter fields are ignored, as a lenient relay does.
    assert!(ClientMessage::parse(r##"["REQ","x",{"unknown":42,"#ab":["y"]}]"##).is_ok());
    for size in [64, 65] {
        let close = format!(r#"["CLOSE","{}"]"#, "字".repeat(size));
        assert_eq!(ClientMessage::parse(&close).is_ok(), size == 64);
    }
    for filter in [
        r#"{"search":42}"#,
        r#"{"ids":["abc"]}"#,
        r#"{"authors":["ABC"]}"#,
        r#"{"limit":-1}"#,
        r#"{"kinds":[65536]}"#,
    ] {
        let req = format!(r#"["REQ","x",{filter}]"#);
        assert!(matches!(
            ClientMessage::parse(&req),
            Err(Rejection { reply: RelayMessage::Closed { subscription, .. }, .. }) if subscription == "x"
        ));
    }
    let non_string = (
        ParseError::WrongType("a string"),
        "invalid: expected a string",
    );
    for (command, filters, (error, reply)) in [
        ("REQ", r##",{"#t":[1]}"##, non_string),
        ("COUNT", r##",{},{"#t":[1]}"##, non_string),
    ] {
        assert_eq!(
            ClientMessage::parse(&format!(r#"["{command}","q"{filters}]"#)),
            Err(Rejection {
                error,
                reply: RelayMessage::closed(sid("q"), reply),
            })
        );
    }
    // NIP-01 sets no minimum number of filters.
    for request in [r#"["REQ","q"]"#, r#"["COUNT","q"]"#] {
        let parsed = ClientMessage::parse(request).unwrap();
        assert_eq!(parsed.to_json(), request);
        let (ClientMessage::Req { filters, .. } | ClientMessage::Count { filters, .. }) = parsed
        else {
            panic!("expected REQ or COUNT: {parsed:?}")
        };
        assert!(filters.is_empty());
    }
    for notice in [r#"["CLOSE",""]"#, r#"["WHAT"]"#, "[]", "not json"] {
        assert!(matches!(
            ClientMessage::parse(notice),
            Err(Rejection {
                reply: RelayMessage::Notice(_),
                ..
            })
        ));
    }
    let malformed = fixture(0).replace(r#""kind":1"#, r#""kind":-1"#);
    assert_eq!(
        ClientMessage::parse(&malformed),
        Err(Rejection {
            error: ParseError::InvalidInteger,
            reply: RelayMessage::ok(
                event(0).id,
                false,
                "invalid: integer out of range or invalid"
            ),
        })
    );
}

#[test]
fn relay_responses_encode_optional_parameters_as_strings() {
    let message = "rate-limited: try again later".to_owned();
    let params = Some("1000".to_owned());
    let ok = RelayMessage::Ok {
        id: [0; 32],
        accepted: false,
        message: message.clone(),
        params: params.clone(),
    };
    assert_eq!(
        ok.to_json(),
        format!(
            r#"["OK","{}",false,"rate-limited: try again later","1000"]"#,
            "0".repeat(64)
        )
    );
    let closed = RelayMessage::Closed {
        subscription: sid("notes"),
        message,
        params,
    };
    assert_eq!(
        closed.to_json(),
        r#"["CLOSED","notes","rate-limited: try again later","1000"]"#
    );
}

#[test]
fn event_json_round_trip() {
    let original = event(0);
    let json = original.to_json();
    let decoded = Event::from_json(&json).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.verify(), Ok(()));
    for malformed in [
        "",
        "[]",
        "{}",
        &json[..json.len() - 1],
        &json.replace(r#""kind":1"#, r#""kind":"1""#),
        &format!("{json} {{}}"),
    ] {
        assert!(Event::from_json(malformed).is_err(), "{malformed}");
    }
}

#[test]
fn signed_events_can_be_received_verified_and_sent() {
    for line in EVENTS.lines() {
        let ClientMessage::Event(event) = ClientMessage::parse(line).unwrap() else {
            panic!("expected EVENT");
        };
        assert_eq!(event.verify(), Ok(()));
        let reply = RelayMessage::Event {
            subscription: sid("notes"),
            event: event.clone().into(),
        };
        assert_eq!(
            reply.to_json(),
            format!(r#"["EVENT","notes",{}]"#, event.to_json())
        );
    }

    let mut event = event(0);
    event.sig[0] ^= 1;
    assert_eq!(event.verify(), Err(VerifyError::BadSignature));
    event.sig[0] ^= 1;
    event.content.push('x');
    // The ID is checked first, so a changed event reports the mismatch even
    // though its signature no longer fits either.
    assert_eq!(event.verify(), Err(VerifyError::IdMismatch));
}
