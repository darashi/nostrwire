use nostrwire::{
    AuthEvent, ClientMessage, Event, Filter, Filters, KindClass, NegentropyMessage, ParseError,
    Rejection, RelayMessage, SubscriptionId, Tag, TagName, UnsignedEvent,
};
use std::collections::BTreeSet;
use std::sync::Arc;

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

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

// The command name of an encoded message.
fn command(json: &str) -> &str {
    json.split('"').nth(1).unwrap()
}

fn negentropy(bytes: &[u8]) -> NegentropyMessage {
    NegentropyMessage::try_from(bytes.to_vec()).unwrap()
}

fn tag(name: &str) -> TagName {
    TagName::new(name).unwrap()
}

// An event with boundary tags: a name alone, and empty strings.
fn tagged() -> Event {
    let mut event = event(1);
    event.tags = vec![
        Tag::try_from(vec![String::new()]).unwrap(),
        Tag::new("e", ["", "wss://relay.example/"]),
    ];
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
        .insert(tag("e"), [nostrwire::hex::encode(&note.id)].into());
    filter.tags.insert(tag("p"), BTreeSet::new());
    filter
        .tags
        .insert(tag("t"), ["rust".into(), "a\"b".into()].into());
    filter.tags.insert(tag("E"), BTreeSet::new());
    filter.since = Some(-5);
    filter.until = Some(1_700_000_000);
    filter.limit = Some(0);
    filter.search = Some("日本語 \"nostr\" domain:example.com\n".into());
    filter
}

#[test]
fn every_client_message_round_trips_through_json() {
    let mut auth = event(0);
    auth.kind = AuthEvent::KIND;
    let mut kinds = Filter::default();
    kinds.kinds = Some([1].into());
    let messages = [
        ClientMessage::Event(event(0)),
        ClientMessage::Event(tagged()),
        ClientMessage::Auth(AuthEvent::try_from(auth).unwrap()),
        ClientMessage::req(sid("notes"), Filter::default()),
        ClientMessage::req(sid("notes"), Filters::new(full_filter(), [kinds.clone()])),
        ClientMessage::close(sid("notes")),
        ClientMessage::close(sid(&"🚀".repeat(64))),
        ClientMessage::count(sid("q"), kinds.clone()),
        ClientMessage::NegOpen {
            subscription: sid("sync"),
            filter: kinds,
            message: negentropy(&[0x61, 0, 0, 2, 0]),
        },
        ClientMessage::NegMsg {
            subscription: sid("sync"),
            message: negentropy(&[0x61, 0xaf]),
        },
        ClientMessage::NegMsg {
            subscription: sid("sync"),
            message: negentropy(&[0x61]),
        },
        ClientMessage::NegClose(sid("sync")),
    ];
    let mut commands = BTreeSet::new();
    for message in messages {
        let json = message.to_json();
        commands.insert(command(&json).to_owned());
        assert_eq!(ClientMessage::parse(&json), Ok(message), "{json}");
    }
    let every = [
        "AUTH",
        "CLOSE",
        "COUNT",
        "EVENT",
        "NEG-CLOSE",
        "NEG-MSG",
        "NEG-OPEN",
        "REQ",
    ];
    assert_eq!(commands, every.map(str::to_owned).into());
}

#[test]
fn filters_round_trip_through_json() {
    for filter in [Filter::default(), full_filter()] {
        let json = filter.to_json();
        assert_eq!(Filter::from_json(&json), Ok(filter), "{json}");
    }
    // Unknown fields are ignored with whatever value they hold.
    let mut kinds = Filter::default();
    kinds.kinds = Some([1].into());
    assert_eq!(
        Filter::from_json(r##"{"kinds":[1],"x":2,"#ab":{"y":[null]},"#1":[3]}"##),
        Ok(kinds)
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
    filter.tags.insert(tag("t"), ["rust".into()].into());
    assert_eq!(
        ClientMessage::req(sid("notes"), Filters::new(filter, [Filter::default()])).to_json(),
        r##"["REQ","notes",{"kinds":[1],"#t":["rust"],"limit":10},{}]"##
    );
    assert_eq!(
        ClientMessage::close(sid("notes")).to_json(),
        r#"["CLOSE","notes"]"#
    );
    assert_eq!(
        ClientMessage::NegClose(sid("s")).to_json(),
        r#"["NEG-CLOSE","s"]"#
    );
}

#[test]
fn tag_conditions_encode_in_letter_order() {
    let mut filter = Filter::default();
    for name in ["q", "a", "Z", "f", "P", "E"] {
        filter.tags.insert(tag(name), [name.to_owned()].into());
    }
    filter.tags.insert(tag("e"), ["01".repeat(32)].into());
    filter.tags.insert(tag("p"), BTreeSet::new());
    let json = filter.to_json();
    assert_eq!(
        json,
        format!(
            r##"{{"#E":["E"],"#P":["P"],"#Z":["Z"],"#a":["a"],"#e":["{}"],"#f":["f"],"#p":[],"#q":["q"]}}"##,
            "01".repeat(32)
        )
    );
    assert_eq!(Filter::from_json(&json), Ok(filter));
}

#[test]
fn tag_names_are_one_letter_and_other_tag_fields_are_ignored() {
    for valid in ["t", "E", "P", "z", "A", "e", "p"] {
        assert_eq!(tag(valid).as_str(), valid);
    }
    for invalid in ["", "ab", "#t", "1", "é"] {
        assert_eq!(TagName::new(invalid), Err(ParseError::InvalidTagName));
        assert_eq!(
            Filter::from_json(&format!(r##"{{"#{invalid}":[]}}"##)),
            Ok(Filter::default()),
            "{invalid}"
        );
    }
}

#[test]
fn e_and_p_values_are_strings_from_the_wild() {
    let upper = "AB".repeat(32);
    for (name, value) in [
        ("e", "abc"),
        ("p", "AB"),
        ("e", upper.as_str()),
        ("p", upper.as_str()),
        ("e", "not hex"),
    ] {
        let json = format!(r##"{{"#{name}":["{value}"]}}"##);
        let parsed = Filter::from_json(&json).unwrap();
        assert_eq!(parsed.tags[&tag(name)], BTreeSet::from([value.to_owned()]));
        assert_eq!(parsed.to_json(), json);
        let req = format!(r#"["REQ","q",{json}]"#);
        assert!(
            matches!(ClientMessage::parse(&req), Ok(ClientMessage::Req { .. })),
            "{req}"
        );
    }
    // ids and authors stay typed lowercase hex.
    for invalid in [
        format!(r#"{{"ids":["{upper}"]}}"#),
        format!(r#"{{"authors":["{upper}"]}}"#),
        r#"{"ids":["abc"]}"#.to_owned(),
    ] {
        assert_eq!(
            Filter::from_json(&invalid),
            Err(ParseError::InvalidHex),
            "{invalid}"
        );
    }
}

#[test]
fn every_relay_message_round_trips_through_json() {
    let registers = Box::new(std::array::from_fn(|i| i as u8));
    let mut messages = vec![
        RelayMessage::event(sid("notes"), Arc::new(event(0))),
        RelayMessage::auth("challenge \"x\""),
        RelayMessage::notice("hi\n"),
        RelayMessage::eose(sid("s")),
        RelayMessage::event(sid(&"字".repeat(64)), tagged()),
        RelayMessage::Eose {
            subscription: sid("s"),
            hints: Some(vec![]),
        },
        RelayMessage::Eose {
            subscription: sid("s"),
            hints: Some(vec!["auth".into(), "more".into()]),
        },
        RelayMessage::NegMsg {
            subscription: sid("sync"),
            message: negentropy(&[0x61, 0, 0xff]),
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
                subscription: sid("notes"),
                message: "error: x".into(),
                params,
            });
        }
    }
    for approximate in [None, Some(false), Some(true)] {
        for hll in [None, Some(registers.clone())] {
            messages.push(RelayMessage::Count {
                subscription: sid("q"),
                count: u64::MAX,
                approximate,
                hll,
            });
        }
    }
    for max_records in [None, Some(50)] {
        messages.push(RelayMessage::NegErr {
            subscription: sid("sync"),
            message: "blocked: too big".into(),
            max_records,
        });
    }
    let mut commands = BTreeSet::new();
    for message in messages {
        let json = message.to_json();
        commands.insert(command(&json).to_owned());
        assert_eq!(RelayMessage::parse(&json), Ok(message), "{json}");
    }
    let every = [
        "AUTH", "CLOSED", "COUNT", "EOSE", "EVENT", "NEG-ERR", "NEG-MSG", "NOTICE", "OK",
    ];
    assert_eq!(commands, every.map(str::to_owned).into());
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
            ParseError::InvalidHll,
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
        (r#"["NEG-MSG","s",""]"#, ParseError::EmptyNegentropyMessage),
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
        Err(ParseError::InvalidHll)
    );
    // Unknown COUNT fields are left for future NIPs.
    assert_eq!(
        RelayMessage::parse(r#"["COUNT","q",{"count":2,"extra":null}]"#),
        Ok(RelayMessage::count(sid("q"), 2))
    );
}

#[test]
fn subscription_ids_follow_nip01_in_both_directions() {
    let longest = "字".repeat(64);
    assert_eq!(sid(&longest), longest.as_str());
    let event = event(0).to_json();
    for invalid in [String::new(), "字".repeat(65)] {
        assert_eq!(
            SubscriptionId::new(invalid.as_str()),
            Err(ParseError::InvalidSubscriptionId)
        );
        // A relay rejects the ID with the same error as the constructor.
        assert_eq!(
            ClientMessage::parse(&format!(r#"["REQ","{invalid}",{{}}]"#)),
            Err(Rejection {
                error: ParseError::InvalidSubscriptionId,
                reply: RelayMessage::notice("invalid subscription ID"),
            })
        );
        // A client rejects it in every relay message that carries one.
        for text in [
            format!(r#"["EVENT","{invalid}",{event}]"#),
            format!(r#"["EOSE","{invalid}"]"#),
            format!(r#"["CLOSED","{invalid}",""]"#),
            format!(r#"["COUNT","{invalid}",{{"count":1}}]"#),
            format!(r#"["NEG-MSG","{invalid}","61"]"#),
            format!(r#"["NEG-ERR","{invalid}",""]"#),
        ] {
            assert_eq!(
                RelayMessage::parse(&text),
                Err(ParseError::InvalidSubscriptionId),
                "{text}"
            );
        }
    }
}

#[test]
fn empty_tags_are_rejected_by_the_constructor_and_the_parser() {
    assert_eq!(Tag::try_from(Vec::new()), Err(ParseError::EmptyTag));
    let json = tagged().to_json().replacen(r#"[""]"#, "[]", 1);
    assert_eq!(Event::from_json(&json), Err(ParseError::EmptyTag));
}

fn unsigned(event: &Event) -> UnsignedEvent {
    UnsignedEvent {
        pubkey: event.pubkey,
        created_at: event.created_at,
        kind: event.kind,
        tags: event.tags.clone(),
        content: event.content.clone(),
    }
}

#[test]
fn signing_accepts_only_a_valid_signature_of_the_id() {
    let count = include_str!("data/events.jsonl").lines().count();
    for index in 0..count {
        let event = event(index);
        let note = unsigned(&event);
        assert_eq!(note.id(), event.id, "event {index}");
        assert_eq!(note.clone().sign(event.sig), Ok(event.clone()));

        let mut flipped = event.sig;
        flipped[index % 64] ^= 1;
        assert_eq!(
            note.clone().sign(flipped).unwrap_err().into_unsigned(),
            note
        );
        let other = self::event((index + 1) % count);
        assert!(note.clone().sign(other.sig).is_err(), "event {index}");
        let changed = UnsignedEvent {
            content: format!("{} ", note.content),
            ..note.clone()
        };
        assert!(changed.sign(event.sig).is_err(), "event {index}");
    }
}

#[test]
fn unsigned_events_encode_for_external_signers() {
    let note = unsigned(&event(0));
    let mut expected = event(0).to_json();
    // The signed event adds only its ID before and its signature after.
    let id = format!(r#""id":"{}","#, nostrwire::hex::encode(&event(0).id));
    let sig = format!(r#","sig":"{}""#, nostrwire::hex::encode(&event(0).sig));
    expected = expected.replace(&id, "").replace(&sig, "");
    assert_eq!(note.to_json(), expected);
}

#[test]
fn auth_events_answer_the_challenge_for_the_relay() {
    let note = UnsignedEvent::auth([1; 32], 1_700_000_000, "wss://relay.example/", "c\"1");
    assert_eq!(note.kind, AuthEvent::KIND);
    assert_eq!(
        note.tags,
        [
            Tag::new("relay", ["wss://relay.example/"]),
            Tag::new("challenge", ["c\"1"]),
        ]
    );
    assert!(note.content.is_empty());
    assert!(
        note.to_json()
            .ends_with(r#""kind":22242,"tags":[["relay","wss://relay.example/"],["challenge","c\"1"]],"content":""}"#)
    );
}

#[test]
fn stored_event_json_is_sent_and_extracted_as_written() {
    let count = include_str!("data/events.jsonl").lines().count();
    for index in 0..count {
        let event = event(index);
        let stored = event.to_json();
        let client = ClientMessage::event_json(&stored);
        assert_eq!(
            ClientMessage::parse(&client),
            Ok(ClientMessage::Event(event.clone()))
        );
        assert_eq!(ClientMessage::event_json_of(&client), Some(stored.as_str()));
        for id in ["s", r#"a"b"#, r#"{]["#, r"back\slash", "字"] {
            let relay = RelayMessage::event_json(&sid(id), &stored);
            assert_eq!(
                RelayMessage::parse(&relay),
                Ok(RelayMessage::event(sid(id), event.clone())),
                "{relay}"
            );
            assert_eq!(RelayMessage::event_json_of(&relay), Some(stored.as_str()));
        }
    }
    // The object comes back byte for byte, whatever the spacing and escapes.
    let spaced = format!(
        "[ \"\\u0045VENT\" ,\n {} \t]\r\n",
        include_str!("data/events.jsonl")
            .lines()
            .next()
            .unwrap()
            .strip_prefix(r#"["EVENT","#)
            .unwrap()
            .strip_suffix(']')
            .unwrap()
    );
    let object = ClientMessage::event_json_of(&spaced).unwrap();
    assert!(object.starts_with('{') && object.ends_with('}'));
    assert_eq!(Event::from_json(object), Ok(event(0)));
    let relay = format!(r#"[ "EVENT" , "x\"]" , {object} ]"#);
    assert_eq!(RelayMessage::event_json_of(&relay), Some(object));
    for other in [
        r#"["REQ","s",{}]"#,
        r#"["EVENT"]"#,
        r#"["EVENT","s",{}]"#,
        "[]",
        "not json",
        r#"["NOTICE","EVENT"]"#,
    ] {
        assert_eq!(ClientMessage::event_json_of(other), None, "{other}");
    }
    for other in [r#"["EVENT",{}]"#, r#"["OK","x",true,""]"#, "[]"] {
        assert_eq!(RelayMessage::event_json_of(other), None, "{other}");
    }
}

#[test]
fn filter_lists_encode_as_arrays_and_match_like_a_req() {
    let note = event(0);
    let mut by_kind = Filter::default();
    by_kind.kinds = Some([note.kind].into());
    let mut other_kind = Filter::default();
    other_kind.kinds = Some([note.kind + 1].into());
    let mut filters = Filters::new(other_kind.clone(), [by_kind.clone()]);
    assert!(filters.matches(&note));
    assert!(!Filters::from(other_kind.clone()).matches(&note));
    filters[1] = other_kind.clone();
    assert!(!filters.matches(&note));

    let json = filters.to_json();
    assert_eq!(
        json,
        format!("[{},{}]", other_kind.to_json(), other_kind.to_json())
    );
    assert_eq!(Filters::from_json(&json), Ok(filters));
    // The array form of a REQ's filters is what the REQ carries.
    let req = ClientMessage::req(sid("s"), Filters::new(by_kind.clone(), [Filter::default()]));
    let ClientMessage::Req { filters, .. } = ClientMessage::parse(&req.to_json()).unwrap() else {
        panic!("expected REQ")
    };
    assert_eq!(Filters::from_json(&filters.to_json()), Ok(filters));
    assert_eq!(Filters::from_json("[]"), Err(ParseError::NoFilters));
    assert_eq!(
        Filters::from_json("{}"),
        Err(ParseError::WrongType("an array"))
    );
    assert_eq!(
        Filters::from_json(r#"[{"limit":-1}]"#),
        Err(ParseError::InvalidInteger)
    );
}

#[test]
fn kind_classes_at_nip_01_boundaries() {
    use KindClass::*;
    let table = [
        (0, Replaceable),
        (1, Regular),
        (2, Regular),
        (3, Replaceable),
        (4, Regular),
        (44, Regular),
        (45, Regular),
        (999, Regular),
        (1000, Regular),
        (9999, Regular),
        (10000, Replaceable),
        (19999, Replaceable),
        (20000, Ephemeral),
        (29999, Ephemeral),
        (30000, Addressable),
        (39999, Addressable),
        (40000, Regular),
        (65535, Regular),
    ];
    for (kind, class) in table {
        assert_eq!(KindClass::of(kind), class, "kind {kind}");
    }
}
