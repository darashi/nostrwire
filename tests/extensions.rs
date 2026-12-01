use nostrwire::{ClientMessage, RelayMessage};

#[test]
fn eose_distinguishes_omitted_empty_and_multiple_hints() {
    let with_hints = |hints: &[&str]| RelayMessage::Eose {
        subscription: "s".into(),
        hints: Some(hints.iter().map(|&s| s.to_owned()).collect()),
    };
    assert_eq!(RelayMessage::eose("s").to_json(), r#"["EOSE","s"]"#);
    assert_eq!(with_hints(&[]).to_json(), r#"["EOSE","s",[]]"#);
    assert_eq!(
        with_hints(&["auth", "finish", "custom\"hint"]).to_json(),
        r#"["EOSE","s",["auth","finish","custom\"hint"]]"#
    );
}

#[test]
fn auth_events_are_distinct_from_publications() {
    let wire = include_str!("data/events.jsonl").lines().next().unwrap();
    let ClientMessage::Event(mut event) = ClientMessage::parse(wire).unwrap() else {
        panic!("expected an event");
    };
    let auth = |text: String| ClientMessage::parse(&format!(r#"["AUTH",{text}]"#));
    assert!(matches!(
        auth(event.to_json()),
        Err(RelayMessage::Ok { id, accepted: false, .. }) if id == event.id
    ));
    event.kind = 22242;
    event.tags = vec![
        vec!["challenge".into(), "opaque challenge".into()],
        vec!["relay".into(), "wss://relay.example/".into()],
    ];
    assert_eq!(auth(event.to_json()).unwrap(), ClientMessage::Auth(event));
    assert!(matches!(auth("{}".into()), Err(RelayMessage::Notice(_))));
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
        r#"["COUNT","query"]"#,
        r#"["COUNT","query",{"search":1}]"#,
        r#"["COUNT","query",{},false]"#,
    ] {
        assert!(matches!(
            ClientMessage::parse(invalid),
            Err(RelayMessage::Closed { subscription, .. }) if subscription == "query"
        ));
    }
}

#[test]
fn count_replies_encode_only_the_supplied_fields() {
    let reply = |approximate, hll| {
        RelayMessage::Count {
            subscription: "q\"".into(),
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
