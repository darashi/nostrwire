use nostrwire::{ClientMessage, Event, Filter, ParseError, RelayMessage};
use std::sync::Arc;

fn event(index: usize) -> Event {
    let line = include_str!("data/events.jsonl")
        .lines()
        .nth(index)
        .unwrap();
    let ClientMessage::Event(event) = ClientMessage::parse(line).unwrap() else {
        panic!("expected EVENT")
    };
    event
}

fn full_filter() -> Filter {
    let note = event(0);
    let mut filter = Filter::default();
    filter.ids = Some([note.id, [0; 32]].into());
    filter.authors = Some([note.pubkey].into());
    filter.kinds = Some([0, 1, 30023].into());
    filter
        .tags
        .insert("e".into(), [nostrwire::hex::encode(&note.id)].into());
    filter
        .tags
        .insert("t".into(), ["rust".into(), "a\"b".into()].into());
    filter.since = Some(-5);
    filter.until = Some(1_700_000_000);
    filter.limit = Some(0);
    filter.search = Some("日本語 \"nostr\" domain:example.com\n".into());
    filter
}

#[test]
fn every_client_message_round_trips_through_json() {
    let mut auth = event(0);
    auth.kind = 22242;
    let mut kinds = Filter::default();
    kinds.kinds = Some([1].into());
    let messages = [
        ClientMessage::Event(event(0)),
        ClientMessage::Auth(auth),
        ClientMessage::req("notes", [Filter::default()]),
        ClientMessage::req("notes", [full_filter(), kinds.clone()]),
        ClientMessage::close("notes"),
        ClientMessage::count("q", [kinds.clone()]),
        ClientMessage::NegOpen {
            subscription: "sync".into(),
            filter: kinds,
            message: vec![0x61, 0, 0, 2, 0],
        },
        ClientMessage::NegMsg {
            subscription: "sync".into(),
            message: vec![0x61, 0xaf],
        },
        ClientMessage::NegClose("sync".into()),
    ];
    for message in messages {
        let json = message.to_json();
        assert_eq!(ClientMessage::parse(&json), Ok(message), "{json}");
    }
}

#[test]
fn filters_round_trip_through_json() {
    for filter in [Filter::default(), full_filter()] {
        let json = filter.to_json();
        assert_eq!(Filter::from_json(&json), Ok(filter), "{json}");
    }
    assert_eq!(
        Filter::from_json(r#"{"kinds":[1],"x":2}"#),
        Err(ParseError::UnknownFilterField)
    );
    assert_eq!(
        Filter::from_json("[]"),
        Err(ParseError::WrongType("an object"))
    );
}

#[test]
fn client_messages_encode_as_nip01_json() {
    let mut filter = Filter::default();
    filter.kinds = Some([1].into());
    filter.limit = Some(10);
    filter.tags.insert("t".into(), ["rust".into()].into());
    assert_eq!(
        ClientMessage::req("notes", [filter, Filter::default()]).to_json(),
        r##"["REQ","notes",{"kinds":[1],"#t":["rust"],"limit":10},{}]"##
    );
    assert_eq!(
        ClientMessage::close("notes").to_json(),
        r#"["CLOSE","notes"]"#
    );
    assert_eq!(
        ClientMessage::NegClose("s".into()).to_json(),
        r#"["NEG-CLOSE","s"]"#
    );
}

#[test]
fn every_relay_message_round_trips_through_json() {
    let registers = Box::new(std::array::from_fn(|i| i as u8));
    let mut messages = vec![
        RelayMessage::event("notes", Arc::new(event(0))),
        RelayMessage::auth("challenge \"x\""),
        RelayMessage::notice("hi\n"),
        RelayMessage::eose("s"),
        RelayMessage::Eose {
            subscription: "s".into(),
            hints: Some(vec![]),
        },
        RelayMessage::Eose {
            subscription: "s".into(),
            hints: Some(vec!["auth".into(), "more".into()]),
        },
        RelayMessage::NegMsg {
            subscription: "sync".into(),
            message: vec![0x61, 0, 0xff],
        },
    ];
    for accepted in [false, true] {
        for params in [None, Some("1000".to_owned())] {
            messages.push(RelayMessage::Ok {
                id: [9; 32],
                accepted,
                message: "rate-limited: slow down".into(),
                params: params.clone(),
            });
            messages.push(RelayMessage::Closed {
                subscription: "notes".into(),
                message: "error: x".into(),
                params,
            });
        }
    }
    for approximate in [None, Some(false), Some(true)] {
        for hll in [None, Some(registers.clone())] {
            messages.push(RelayMessage::Count {
                subscription: "q".into(),
                count: u64::MAX,
                approximate,
                hll,
            });
        }
    }
    for max_records in [None, Some(50)] {
        messages.push(RelayMessage::NegErr {
            subscription: "sync".into(),
            message: "blocked: too big".into(),
            max_records,
        });
    }
    for message in messages {
        let json = message.to_json();
        assert_eq!(RelayMessage::parse(&json), Ok(message), "{json}");
    }
}

#[test]
fn malformed_relay_messages_name_the_problem() {
    let id = "0".repeat(64);
    for (text, expected) in [
        ("[", ParseError::Json("invalid JSON value")),
        ("{}", ParseError::WrongType("an array")),
        ("[]", ParseError::Shape("empty message")),
        (
            r#"["WHAT","x"]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["EOSE","s",[],[]]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (r#"["NOTICE",1]"#, ParseError::WrongType("a string")),
        (
            &format!(r#"["OK","{id}","true",""]"#),
            ParseError::WrongType("a boolean"),
        ),
        (r#"["OK","AB",true,""]"#, ParseError::InvalidHex),
        (
            r#"["COUNT","q",{"approximate":true}]"#,
            ParseError::Shape("expected a count"),
        ),
        (
            r#"["COUNT","q",{"count":1,"hll":"00"}]"#,
            ParseError::InvalidHex,
        ),
        (r#"["NEG-ERR","s","m",-1]"#, ParseError::InvalidInteger),
        (
            &format!(r#"["OK","{id}",true,"m","p","q"]"#),
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["CLOSED","s","m","p","q"]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["NEG-ERR","s","m",1,2]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["NOTICE","m","x"]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["AUTH","c","x"]"#,
            ParseError::Shape("unknown command or invalid message shape"),
        ),
        (
            r#"["COUNT","q",{"count":1,"approximate":"yes"}]"#,
            ParseError::WrongType("a boolean"),
        ),
        (
            r#"["NEG-MSG","s",""]"#,
            ParseError::Shape("expected a non-empty hex-encoded Negentropy message"),
        ),
        (r#"["EVENT","s",{}]"#, ParseError::MissingField("tags")),
    ] {
        assert_eq!(RelayMessage::parse(text), Err(expected), "{text}");
    }
    // HyperLogLog registers accept uppercase hex, like Negentropy messages.
    let Ok(RelayMessage::Count { hll: Some(hll), .. }) = RelayMessage::parse(&format!(
        r#"["COUNT","q",{{"count":1,"hll":"{}"}}]"#,
        "aB".repeat(256)
    )) else {
        panic!("expected registers");
    };
    assert_eq!(*hll, [0xab; 256]);
    assert_eq!(
        RelayMessage::parse(&format!(
            r#"["COUNT","q",{{"count":1,"hll":"{}"}}]"#,
            "0g".repeat(256)
        )),
        Err(ParseError::InvalidHex)
    );
    // Unknown COUNT fields are left for future NIPs.
    assert_eq!(
        RelayMessage::parse(r#"["COUNT","q",{"count":2,"extra":null}]"#),
        Ok(RelayMessage::count("q", 2))
    );
}
