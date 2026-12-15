use nostrwire::{
    AuthEvent, ClientMessage, Event, Filter, FilterExtraName, Filters, KindClass,
    NegentropyMessage, ParseError, RawJson, Rejection, RelayMessage, SortedSet, SubscriptionId,
    Tag, TagName, UnsignedEvent,
};
use std::collections::BTreeSet;
use std::sync::Arc;

fn extra(name: &str, text: &str) -> (FilterExtraName, RawJson) {
    (name.parse().unwrap(), RawJson::new(text).unwrap())
}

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
    let mut filter = Filter {
        ids: Some([note.id, [0; 32]].into()),
        authors: Some([note.pubkey].into()),
        kinds: Some([0, 1, 30023].into()),
        ..Filter::default()
    };
    filter
        .tags
        .insert(tag("e"), [nostrwire::hex::encode(&note.id)].into());
    filter.tags.insert(tag("p"), SortedSet::default());
    filter
        .tags
        .insert(tag("t"), ["rust".into(), "a\"b".into()].into());
    filter.tags.insert(tag("E"), SortedSet::default());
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
    let kinds = Filter {
        kinds: Some([1].into()),
        ..Filter::default()
    };
    let messages = [
        ClientMessage::Event(event(0)),
        ClientMessage::Event(tagged()),
        ClientMessage::Auth(AuthEvent::try_from(auth).unwrap()),
        ClientMessage::req(sid("notes"), Filter::default()),
        ClientMessage::req(sid("notes"), vec![full_filter(), kinds.clone()]),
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
    // Unknown fields are kept in order, with whatever value they hold, and
    // written back after the others.
    let text = r##"{"x":2,"kinds":[1],"#ab":{"y":[null]},"#1":[3],"#":"z"}"##;
    let filter = Filter::from_json(text).unwrap();
    assert_eq!(
        filter,
        Filter {
            kinds: Some([1].into()),
            extra: vec![
                extra("x", "2"),
                extra("#ab", r#"{"y":[null]}"#),
                extra("#1", "[3]"),
                extra("#", r#""z""#),
            ],
            ..Filter::default()
        }
    );
    let json = filter.to_json();
    assert_eq!(
        json,
        r##"{"kinds":[1],"x":2,"#ab":{"y":[null]},"#1":[3],"#":"z"}"##
    );
    assert_eq!(Filter::from_json(&json), Ok(filter));
    let mut full = full_filter();
    full.extra = vec![extra("x", "[1, 2]"), extra("x", "{}")];
    let json = full.to_json();
    assert_eq!(Filter::from_json(&json), Ok(full), "{json}");
    assert_eq!(
        Filter::from_json("[]"),
        Err(ParseError::WrongType("an object"))
    );
}

#[test]
fn extra_value_depth_is_independent_of_the_enclosing_message() {
    // The 31 arrays and the number inside them use all 32 levels.
    let value = format!("{}0{}", "[".repeat(31), "]".repeat(31));
    let filter = Filter {
        extra: vec![extra("deep", &value)],
        ..Filter::default()
    };
    assert_eq!(Filter::from_json(&filter.to_json()), Ok(filter.clone()));
    let filters = Filters::from(filter.clone());
    assert_eq!(Filters::from_json(&filters.to_json()), Ok(filters));

    let too_deep = format!("[{value}]");
    let error = ParseError::Json("nesting limit exceeded");
    assert_eq!(RawJson::new(&too_deep), Err(error));
    let invalid = format!(r#"{{"deep":{too_deep}}}"#);
    assert_eq!(Filter::from_json(&invalid), Err(error));
    assert_eq!(Filters::from_json(&format!("[{invalid}]")), Err(error));
    for message in [
        ClientMessage::req(sid("s"), filter.clone()),
        ClientMessage::count(sid("s"), filter.clone()),
        ClientMessage::NegOpen {
            subscription: sid("s"),
            filter,
            message: negentropy(&[0x61]),
        },
    ] {
        let json = message.to_json();
        assert_eq!(ClientMessage::parse(&json), Ok(message), "{json}");
        let invalid = json.replace(&value, &too_deep);
        assert_eq!(ClientMessage::parse(&invalid).unwrap_err().error, error);
    }
}

#[test]
fn client_messages_encode_as_nip01_json() {
    let filter = Filter {
        kinds: Some([1].into()),
        limit: Some(10),
        tags: [(tag("t"), ["rust".into()].into())].into(),
        ..Filter::default()
    };
    assert_eq!(
        ClientMessage::req(sid("notes"), vec![filter, Filter::default()]).to_json(),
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
    filter.tags.insert(tag("p"), SortedSet::default());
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

// Every count up to 300, so the search ends on every side of every value,
// for strings searched by `&str` and for kinds.
#[test]
fn sorted_sets_contain_exactly_what_they_were_given() {
    for count in 0..300 {
        let given: Vec<String> = (0..count).map(|i| format!("{:03}", 2 * i + 1)).collect();
        let values: SortedSet<String> = given.iter().rev().cloned().chain(given.clone()).collect();
        assert_eq!(*values, given[..]);
        let given: Vec<u16> = (0..count).map(|i| 2 * i + 1).collect();
        let kinds: SortedSet<u16> = given.iter().rev().chain(&given).copied().collect();
        assert_eq!(*kinds, given[..]);
        for i in 0..=2 * count {
            let member = i % 2 == 1;
            assert_eq!(
                values.contains(format!("{i:03}").as_str()),
                member,
                "{i} of {count}"
            );
            assert_eq!(kinds.contains(&i), member, "kind {i} of {count}");
        }
    }
}

#[test]
fn tag_names_are_one_letter_and_other_tag_fields_are_kept_as_extra() {
    for valid in ["t", "E", "P", "z", "A", "e", "p"] {
        assert_eq!(tag(valid).as_str(), valid);
    }
    for invalid in ["", "ab", "#t", "1", "é"] {
        assert_eq!(TagName::new(invalid), Err(ParseError::InvalidTagName));
        let json = format!(r##"{{"#{invalid}":[]}}"##);
        let filter = Filter::from_json(&json).unwrap();
        assert_eq!(
            filter,
            Filter {
                extra: vec![extra(&format!("#{invalid}"), "[]")],
                ..Filter::default()
            },
            "{invalid}"
        );
        assert_eq!(filter.to_json(), json);
    }
}

// A proxy writes extra members back upstream, so a name with a quote, a
// backslash or a control character must stay one name.
#[test]
fn extra_member_names_are_escaped_when_written() {
    let text = r#"{"a\"b":1,"c\u0001\\":[2]}"#;
    let filter = Filter::from_json(text).unwrap();
    assert_eq!(filter.extra[0].0.as_str(), "a\"b");
    assert_eq!(filter.extra[1].0.as_str(), "c\u{1}\\");
    assert_eq!(filter.to_json(), text);
    assert_eq!(Filter::from_json(&filter.to_json()).unwrap(), filter);
}

#[test]
fn filter_extra_names_exclude_fields_and_tag_conditions() {
    for name in [
        "ids", "authors", "kinds", "since", "until", "limit", "search",
    ] {
        assert_eq!(
            FilterExtraName::new(name),
            Err(ParseError::ReservedFieldName)
        );
    }
    for letter in ('a'..='z').chain('A'..='Z') {
        assert_eq!(
            format!("#{letter}").parse::<FilterExtraName>(),
            Err(ParseError::ReservedFieldName)
        );
    }
    let filter = Filter {
        kinds: Some([1].into()),
        extra: vec![extra("#tt", "[3]"), extra("name", "true")],
        ..Filter::default()
    };
    let json = filter.to_json();
    assert_eq!(json, r##"{"kinds":[1],"#tt":[3],"name":true}"##);
    assert_eq!(Filter::from_json(&json), Ok(filter));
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
        assert_eq!(*parsed.tags[&tag(name)], [value]);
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
        (r#"["NEG-ERR","s","m","1e5"]"#, ParseError::InvalidInteger),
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
        (r#"["EVENT","s",{}]"#, ParseError::MissingField("id")),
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
fn stored_event_json_is_sent_as_written() {
    let count = include_str!("data/events.jsonl").lines().count();
    for index in 0..count {
        let event = event(index);
        let stored = event.to_json();
        let client = ClientMessage::event_json(&stored);
        assert_eq!(
            ClientMessage::parse(&client),
            Ok(ClientMessage::Event(event.clone()))
        );
        for id in ["s", r#"a"b"#, r#"{]["#, r"back\slash", "字"] {
            let relay = RelayMessage::event_json(&sid(id), &stored);
            assert_eq!(
                RelayMessage::parse(&relay),
                Ok(RelayMessage::event(sid(id), event.clone())),
                "{relay}"
            );
        }
    }
}

#[test]
fn unsigned_members_and_padding_do_not_reach_the_stored_form() {
    // Anyone can add members, spacing or escapes outside the signed fields of
    // an event. NIP-01 lets the event through, and its JSON for storage holds
    // only what the signature covers.
    let canonical = event(0).to_json();
    let padded = format!(
        "[\"EVENT\", {{\"relays\":[\"wss://evil.example\"],{}{}]",
        " ".repeat(1000),
        canonical
            .strip_prefix('{')
            .unwrap()
            .replacen("\"kind\"", "\"\\u006bind\"", 1)
    );
    let Ok(ClientMessage::Event(parsed)) = ClientMessage::parse(&padded) else {
        panic!("expected the padded event to parse");
    };
    assert_eq!(parsed.verify(), Ok(()));
    assert_eq!(parsed.to_json(), canonical);
}

#[test]
fn filter_lists_encode_as_arrays_and_match_like_a_req() {
    let note = event(0);
    let by_kind = Filter {
        kinds: Some([note.kind].into()),
        ..Filter::default()
    };
    let other_kind = Filter {
        kinds: Some([note.kind + 1].into()),
        ..Filter::default()
    };
    let mut filters = Filters::from(vec![other_kind.clone(), by_kind.clone()]);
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
    let req = ClientMessage::req(sid("s"), vec![by_kind.clone(), Filter::default()]);
    let ClientMessage::Req { filters, .. } = ClientMessage::parse(&req.to_json()).unwrap() else {
        panic!("expected REQ")
    };
    assert_eq!(Filters::from_json(&filters.to_json()), Ok(filters));
    assert_eq!(Filters::from_json("[]"), Ok(Filters::default()));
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

#[test]
fn a_repeated_member_is_an_error_only_where_it_is_read() {
    let event = event(0);
    let json = event.to_json();
    let repeated = ParseError::Json("duplicate object key");
    // A member that a decoder reads may appear once.
    let twice = json.replacen('{', r#"{"kind":1,"#, 1);
    assert_eq!(Event::from_json(&twice), Err(repeated));
    let message = format!(r#"["EVENT",{twice}]"#);
    assert_eq!(
        ClientMessage::parse(&message),
        Err(Rejection {
            error: repeated,
            reply: RelayMessage::ok(event.id, false, "invalid: duplicate object key"),
        })
    );
    let ambiguous = json.replacen('{', &format!(r#"{{"i\u0064":"{}", "#, "f".repeat(64)), 1);
    assert_eq!(
        ClientMessage::parse(&format!(r#"["EVENT",{ambiguous}]"#)),
        Err(Rejection {
            error: repeated,
            reply: RelayMessage::notice("duplicate object key"),
        })
    );
    let req = r#"["REQ","s",{"kinds":[1],"kinds":[2]}]"#;
    assert_eq!(
        ClientMessage::parse(req),
        Err(Rejection {
            error: repeated,
            reply: RelayMessage::closed(sid("s"), "invalid: duplicate object key"),
        })
    );
    let count = r#"["COUNT","s",{"count":1,"count":2}]"#;
    assert_eq!(RelayMessage::parse(count), Err(repeated));
    // Other members are skipped, however often they appear.
    let unknown = json.replacen('{', r#"{"x":1,"x":{"a":[2],"a":3},"#, 1);
    assert_eq!(Event::from_json(&unknown), Ok(event.clone()));
    let message = format!(r#"["EVENT",{unknown}]"#);
    assert_eq!(
        ClientMessage::parse(&message),
        Ok(ClientMessage::Event(event))
    );
    // A filter keeps them, repeats too.
    let req = r##"["REQ","s",{"#ab":1,"#ab":2,"kinds":[1]}]"##;
    let filter = Filter {
        kinds: Some([1].into()),
        extra: vec![extra("#ab", "1"), extra("#ab", "2")],
        ..Filter::default()
    };
    assert_eq!(
        ClientMessage::parse(req),
        Ok(ClientMessage::req(sid("s"), filter))
    );
    let count = r#"["COUNT","s",{"count":1,"x":0,"x":0}]"#;
    assert_eq!(
        RelayMessage::parse(count),
        Ok(RelayMessage::count(sid("s"), 1))
    );
}

#[test]
fn an_invalid_filter_is_closed_and_unreadable_json_is_a_notice() {
    assert_eq!(
        ClientMessage::parse(r#"["REQ","s",{},{"kinds":1}]"#),
        Err(Rejection {
            error: ParseError::WrongType("an array"),
            reply: RelayMessage::closed(sid("s"), "invalid: expected an array"),
        })
    );
    // A repeated key leaves the reply a CLOSED when the rest of the message
    // nests extra values as deeply as decoding allows.
    let deep = format!("{}1{}", "[".repeat(31), "]".repeat(31));
    for command in ["REQ", "COUNT"] {
        let text = format!(r#"["{command}","s",{{"limit":1,"x":{deep}}}]"#);
        assert!(ClientMessage::parse(&text).is_ok(), "{text}");
        for text in [
            format!(r#"["{command}","s",{{"limit":1,"limit":2,"x":{deep}}}]"#),
            format!(r#"["{command}","s",{{"limit":1,"limit":2}},{{"x":{deep}}}]"#),
        ] {
            assert_eq!(
                ClientMessage::parse(&text),
                Err(Rejection {
                    error: ParseError::Json("duplicate object key"),
                    reply: RelayMessage::closed(sid("s"), "invalid: duplicate object key"),
                }),
                "{text}"
            );
        }
        // One level deeper is unreadable, with or without the repeat.
        let text = format!(r#"["{command}","s",{{"limit":1,"limit":2,"x":[{deep}]}}]"#);
        assert_eq!(
            ClientMessage::parse(&text),
            Err(Rejection {
                error: ParseError::Json("duplicate object key"),
                reply: RelayMessage::notice("duplicate object key"),
            }),
            "{text}"
        );
    }
    // A repeated key does not hide a syntax error later in the message.
    for (text, reason) in [
        (
            r#"["REQ","s",{"kinds":[1]},{"limit":1,"limit":2}"#,
            "duplicate object key",
        ),
        (
            r#"["REQ","s",{"kinds":[1]},{"limit":1}"#,
            "expected a comma",
        ),
    ] {
        assert_eq!(
            ClientMessage::parse(text),
            Err(Rejection {
                error: ParseError::Json(reason),
                reply: RelayMessage::notice(reason),
            }),
            "{text}"
        );
    }
}

#[test]
fn an_invalid_event_is_answered_with_its_id_wherever_the_id_is() {
    let event = event(0);
    let json = event.to_json();
    let kind = format!(r#","kind":{}"#, event.kind);
    // An invalid member before the ID, and one after it.
    for text in [
        json.replacen(&kind, "", 1)
            .replacen('{', r#"{"kind":"1","#, 1),
        json.replacen(&kind, r#","kind":-1"#, 1),
    ] {
        let message = format!(r#"["EVENT",{text}]"#);
        let Err(Rejection { reply, .. }) = ClientMessage::parse(&message) else {
            panic!("{text}")
        };
        assert!(
            matches!(reply, RelayMessage::Ok { id, accepted: false, .. } if id == event.id),
            "{text}"
        );
        // A message with another element, or that is not JSON after the
        // event, has the wrong shape, so the reply is a NOTICE.
        for message in [
            format!(r#"["EVENT",{text},1]"#),
            format!(r#"["EVENT",{text}"#),
        ] {
            let Err(Rejection { reply, .. }) = ClientMessage::parse(&message) else {
                panic!("{message}")
            };
            assert!(matches!(reply, RelayMessage::Notice(_)), "{message}");
        }
    }
    // Without a valid ID the reply is a NOTICE.
    let text = json.replacen(r#""id":""#, r#""id":"x"#, 1);
    assert_eq!(
        ClientMessage::parse(&format!(r#"["EVENT",{text}]"#)),
        Err(Rejection {
            error: ParseError::InvalidHex,
            reply: RelayMessage::notice("invalid lowercase hex or length"),
        })
    );
}
