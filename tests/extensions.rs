use nostrwire::{
    AuthEvent, ClientMessage, ParseError, Rejection, RelayMessage, SubscriptionId, Tag,
};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

#[test]
fn eose_distinguishes_omitted_empty_and_multiple_hints() {
    let with_hints = |hints: &[&str]| RelayMessage::Eose {
        subscription: sid("s"),
        hints: Some(hints.iter().map(|&s| s.to_owned()).collect()),
    };
    assert_eq!(RelayMessage::eose(sid("s")).to_json(), r#"["EOSE","s"]"#);
    assert_eq!(with_hints(&[]).to_json(), r#"["EOSE","s",[]]"#);
    assert_eq!(
        with_hints(&["auth", "finish", "custom\"hint"]).to_json(),
        r#"["EOSE","s",["auth","finish","custom\"hint"]]"#
    );
    // Clients ignore unknown hints, so a malformed list still ends the
    // stored events: odd hints are dropped and a non-list counts as none.
    for (text, hints) in [
        (r#"["EOSE","s",["more",1,null]]"#, Some(&["more"][..])),
        (r#"["EOSE","s","more"]"#, None),
        (r#"["EOSE","s",null]"#, None),
        (r#"["EOSE","s",["more"],"later"]"#, Some(&["more"][..])),
    ] {
        assert_eq!(
            RelayMessage::parse(text),
            Ok(RelayMessage::Eose {
                subscription: sid("s"),
                hints: hints.map(|hints| hints.iter().map(|&s| s.to_owned()).collect()),
            }),
            "{text}"
        );
    }
}

#[test]
fn negentropy_errors_take_a_record_limit_as_a_number_or_a_string() {
    for text in [
        r#"["NEG-ERR","s","blocked: too many records",100000]"#,
        r#"["NEG-ERR","s","blocked: too many records","100000"]"#,
    ] {
        assert_eq!(
            RelayMessage::parse(text),
            Ok(RelayMessage::NegErr {
                subscription: sid("s"),
                message: "blocked: too many records".into(),
                max_records: Some(100_000),
            }),
            "{text}"
        );
    }
}

#[test]
fn auth_events_are_distinct_from_publications() {
    let wire = include_str!("data/events.jsonl").lines().next().unwrap();
    let ClientMessage::Event(mut event) = ClientMessage::parse(wire).unwrap() else {
        panic!("expected an event");
    };
    let auth = |text: String| ClientMessage::parse(&format!(r#"["AUTH",{text}]"#));
    let wrong_kind = ParseError::NotAuthEvent;
    assert_eq!(
        auth(event.to_json()),
        Err(Rejection {
            error: wrong_kind,
            reply: RelayMessage::ok(
                event.id,
                false,
                "invalid: expected a kind 22242 authentication event"
            ),
        })
    );
    let error = AuthEvent::try_from(event.clone()).unwrap_err();
    assert_eq!(error.to_string(), wrong_kind.to_string());
    assert_eq!(ParseError::from(error.clone()), wrong_kind);
    assert_eq!(error.into_event(), event);
    event.kind = AuthEvent::KIND;
    event.tags = vec![
        Tag::new("challenge", ["opaque challenge"]),
        Tag::new("relay", ["wss://relay.example/"]),
    ];
    assert_eq!(
        auth(event.to_json()),
        Ok(ClientMessage::Auth(AuthEvent::try_from(event).unwrap()))
    );
    assert!(matches!(
        auth("{}".into()),
        Err(Rejection {
            reply: RelayMessage::Notice(_),
            ..
        })
    ));
    assert_eq!(
        RelayMessage::Auth("a\"b\\c".into()).to_json(),
        r#"["AUTH","a\"b\\c"]"#
    );
}

#[test]
fn count_and_req_accept_search_filters() {
    for command in ["COUNT", "REQ"] {
        let wire = format!(
            r#"["{command}","query",{{"search":"日本語 \"nostr\" domain:example.com","limit":2}},{{"kinds":[1]}}]"#
        );
        let parsed = ClientMessage::parse(&wire).unwrap();
        let (subscription, filters) = match (command, parsed) {
            (
                "COUNT",
                ClientMessage::Count {
                    subscription,
                    filters,
                },
            )
            | (
                "REQ",
                ClientMessage::Req {
                    subscription,
                    filters,
                },
            ) => (subscription, filters),
            _ => panic!("wrong message type"),
        };
        assert_eq!(subscription, "query");
        assert_eq!(filters.len(), 2);
        assert_eq!(
            filters[0].search.as_deref(),
            Some("日本語 \"nostr\" domain:example.com")
        );
        assert_eq!(filters[0].limit, Some(2));
        assert_eq!(filters[1].search, None);
    }
    for invalid in [
        r#"["COUNT","query",{"search":1}]"#,
        r#"["COUNT","query",{},false]"#,
    ] {
        assert!(matches!(
            ClientMessage::parse(invalid),
            Err(Rejection { reply: RelayMessage::Closed { subscription, .. }, .. }) if subscription == "query"
        ));
    }
}

#[test]
fn count_replies_encode_only_the_supplied_fields() {
    let reply = |approximate, hll| {
        RelayMessage::Count {
            subscription: sid("q\""),
            count: 12,
            approximate,
            hll,
        }
        .to_json()
    };
    assert_eq!(reply(None, None), r#"["COUNT","q\"",{"count":12}]"#);
    assert_eq!(
        reply(Some(false), None),
        r#"["COUNT","q\"",{"count":12,"approximate":false}]"#
    );
    let registers = std::array::from_fn(|index| index as u8);
    let hex: String = registers.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(
        reply(Some(true), Some(Box::new(registers))),
        format!(r#"["COUNT","q\"",{{"count":12,"approximate":true,"hll":"{hex}"}}]"#)
    );
}
