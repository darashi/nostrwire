use nostrwire::client;
use nostrwire::relay::{self, Connection, Received};
use nostrwire::websocket::Limits;
use nostrwire::{
    Fee, Fees, Limitation, ParseError, RawJson, RelayInformation, RelayInformationExtraName, hex,
};

// The two example responses in NIP-11, as `jq` printed them.
const NOSTR_WINE: &str = r#"{
  "contact": "wino@nostr.wine",
  "description": "A paid nostr relay for wine enthusiasts and everyone else.",
  "fees": {
    "admission": [
      {
        "amount": 18888000,
        "unit": "msats"
      }
    ]
  },
  "icon": "https://image.nostr.build/30acdce4a81926f386622a07343228ae99fa68d012d54c538c0b2129dffe400c.png",
  "limitation": {
    "auth_required": false,
    "created_at_lower_limit": 94608000,
    "created_at_upper_limit": 300,
    "max_event_tags": 4000,
    "max_limit": 1000,
    "max_message_length": 524288,
    "max_subid_length": 71,
    "max_subscriptions": 50,
    "min_pow_difficulty": 0,
    "payment_required": true,
    "restricted_writes": true
  },
  "name": "nostr.wine",
  "payments_url": "https://nostr.wine/invoices",
  "pubkey": "4918eb332a41b71ba9a74b1dc64276cfff592e55107b93baae38af3520e55975",
  "software": "https://nostr.wine",
  "supported_nips": [ 1, 2, 4, 9, 11, 40, 42, 50, 70, 77 ],
  "terms_of_service": "https://nostr.wine/terms",
  "version": "0.3.3"
}"#;

const NOSTR_LAND: &str = r#"{
  "description": "[✨ NFDB] nostr.land family of relays (fi-01 [tiger])",
  "name": "[✨ NFDB] nostr.land",
  "pubkey": "52b4a076bcbbbdc3a1aefa3735816cf74993b1b8db202b01c883c58be7fad8bd",
  "software": "NFDB",
  "icon": "https://i.nostr.build/b3thno790aodH8lE.jpg",
  "supported_nips": [ 1, 2, 4, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 27, 28, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 42, 44, 46, 47, 48, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 64, 65, 68, 69, 71, 72, 73, 75, 78, 84, 88, 89, 90, 92, 99 ],
  "version": "1.0.0",
  "limitation": {
    "payment_required": true,
    "max_message_length": 65535,
    "max_event_tags": 2000,
    "max_subscriptions": 200,
    "auth_required": false
  },
  "payments_url": "https://nostr.land",
  "fees": {
    "subscription": [
      {
        "amount": 4000000,
        "unit": "msats",
        "period": 2592000
      }
    ]
  },
  "terms_of_service": "https://nostr.land/terms"
}"#;

fn key(text: &str) -> Option<[u8; 32]> {
    Some(hex::decode(text).unwrap())
}

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|&(name, value)| (name.into(), value.into()))
        .collect()
}

#[test]
fn the_examples_in_nip_11_parse() {
    let wine = RelayInformation {
        contact: Some("wino@nostr.wine".into()),
        description: Some("A paid nostr relay for wine enthusiasts and everyone else.".into()),
        fees: Fees {
            admission: vec![Fee::new(18_888_000, "msats")],
            ..Fees::default()
        },
        icon: Some("https://image.nostr.build/30acdce4a81926f386622a07343228ae99fa68d012d54c538c0b2129dffe400c.png".into()),
        limitation: Limitation {
            auth_required: Some(false),
            created_at_lower_limit: Some(94_608_000),
            created_at_upper_limit: Some(300),
            max_event_tags: Some(4000),
            max_limit: Some(1000),
            max_message_length: Some(524_288),
            max_subid_length: Some(71),
            max_subscriptions: Some(50),
            min_pow_difficulty: Some(0),
            payment_required: Some(true),
            restricted_writes: Some(true),
            ..Limitation::default()
        },
        name: Some("nostr.wine".into()),
        payments_url: Some("https://nostr.wine/invoices".into()),
        pubkey: key("4918eb332a41b71ba9a74b1dc64276cfff592e55107b93baae38af3520e55975"),
        software: Some("https://nostr.wine".into()),
        supported_nips: [1, 2, 4, 9, 11, 40, 42, 50, 70, 77].into(),
        terms_of_service: Some("https://nostr.wine/terms".into()),
        version: Some("0.3.3".into()),
        ..RelayInformation::default()
    };
    assert_eq!(RelayInformation::from_json(NOSTR_WINE), Ok(wine));

    let land = RelayInformation::from_json(NOSTR_LAND).unwrap();
    assert_eq!(land.name.as_deref(), Some("[✨ NFDB] nostr.land"));
    // Not a URL, though NIP-11 asks for one, so text is not checked.
    assert_eq!(land.software.as_deref(), Some("NFDB"));
    assert_eq!(land.supported_nips.len(), 62);
    assert!(land.supported_nips.contains(&99));
    assert_eq!(land.limitation.max_message_length, Some(65535));
    assert_eq!(land.limitation.max_limit, None);
    let mut monthly = Fee::new(4_000_000, "msats");
    monthly.period = Some(2_592_000);
    assert_eq!(land.fees.subscription, [monthly]);
    assert!(land.fees.admission.is_empty());
    assert!(land.extra.is_empty());
    // Encoding keeps everything the documents say.
    for text in [NOSTR_WINE, NOSTR_LAND] {
        let information = RelayInformation::from_json(text).unwrap();
        assert_eq!(
            RelayInformation::from_json(&information.to_json()),
            Ok(information)
        );
    }
}

#[test]
fn unknown_members_are_kept_as_written() {
    let text = r#"{
        "name": "old",
        "relay_countries": [ "JP", "US" ],
        "language_tags": ["ja"],
        "tags": ["sfw-only"],
        "posting_policy": "https://old.example/policy",
        "retention": [{"kinds": [0, 1, [5, 7]], "time": 3600}, {"count": 1000}],
        "nip50": {"e": null}
    }"#;
    let information = RelayInformation::from_json(text).unwrap();
    assert_eq!(information.name.as_deref(), Some("old"));
    let extra: Vec<_> = information
        .extra
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        extra,
        [
            ("language_tags", r#"["ja"]"#),
            ("nip50", r#"{"e": null}"#),
            ("posting_policy", r#""https://old.example/policy""#),
            ("relay_countries", r#"[ "JP", "US" ]"#),
            (
                "retention",
                r#"[{"kinds": [0, 1, [5, 7]], "time": 3600}, {"count": 1000}]"#
            ),
            ("tags", r#"["sfw-only"]"#),
        ]
    );
}

#[test]
fn fields_of_the_wrong_type_read_as_absent() {
    let text = r#"{
        "name": 7,
        "description": null,
        "banner": ["https://x"],
        "pubkey": "4918EB332A41B71BA9A74B1DC64276CFFF592E55107B93BAAE38AF3520E55975",
        "self": "4918eb33",
        "supported_nips": [1, "11", 1.5, -2, 70000, 42, null],
        "software": {"url": "https://x"},
        "limitation": {
            "max_limit": "500",
            "max_subscriptions": 20,
            "default_limit": 1e3,
            "max_event_tags": -1,
            "auth_required": "yes",
            "payment_required": true
        },
        "fees": {
            "admission": [
                {"amount": "1", "unit": "sats"},
                {"amount": 21, "unit": "sats", "period": "month"},
                {"unit": "sats"},
                {"amount": 5},
                5
            ],
            "subscription": {"amount": 1, "unit": "sats"},
            "publication": [{"kinds": [1, "4"], "amount": 3, "unit": "sats"}, {"kinds": 1, "amount": 2, "unit": "sats"}]
        }
    }"#;
    let information = RelayInformation::from_json(text).unwrap();
    let mut kinds = Fee::new(3, "sats");
    kinds.kinds = Some([1].into());
    let expected = RelayInformation {
        supported_nips: [1, 42].into(),
        limitation: Limitation {
            max_subscriptions: Some(20),
            payment_required: Some(true),
            ..Limitation::default()
        },
        fees: Fees {
            admission: vec![Fee::new(21, "sats")],
            publication: vec![kinds, Fee::new(2, "sats")],
            ..Fees::default()
        },
        ..RelayInformation::default()
    };
    assert_eq!(information, expected);

    let other = r#"{"limitation":"none","fees":[],"supported_nips":"1,11"}"#;
    assert_eq!(
        RelayInformation::from_json(other),
        Ok(RelayInformation::default())
    );
}

#[test]
fn text_that_is_not_a_json_object_is_an_error() {
    for text in [
        "",
        "<!doctype html><html></html>",
        "[]",
        r#""name""#,
        "null",
        r#"{"name":"a","name":"b"}"#,
        r#"{"x":1,"x":2}"#,
        r#"{"name":"relay","x_note":"\udc00"}"#,
        "{} {}",
        r#"{"name":"a""#,
    ] {
        assert!(
            matches!(RelayInformation::from_json(text), Err(ParseError::Json(_))),
            "{text}"
        );
    }
}

#[test]
fn a_repeated_member_is_an_error_where_it_is_kept() {
    let repeated = Err(ParseError::Json("duplicate object key"));
    // Members of the document are kept, unknown ones as written in extra.
    for text in [
        r#"{"name":"a","name":"b"}"#,
        r#"{"x":1,"x":1}"#,
        r#"{"limitation":{"max_limit":1,"max_limit":2}}"#,
        r#"{"fees":{"admission":[{"amount":1,"amount":1,"unit":"sats"}]}}"#,
    ] {
        assert_eq!(RelayInformation::from_json(text), repeated, "{text}");
    }
    // Unknown members inside limitation, fees or a fee are dropped, and a
    // value kept as written may repeat a member inside.
    let text = r#"{"limitation":{"x":1,"x":2,"max_limit":5},"y":{"a":1,"a":2}}"#;
    let information = RelayInformation::from_json(text).unwrap();
    assert_eq!(information.limitation.max_limit, Some(5));
    assert_eq!(information.extra["y"].as_str(), r#"{"a":1,"a":2}"#);
}

fn every_field() -> RelayInformation {
    RelayInformation {
        name: Some("Every \"field\"".into()),
        description: Some("Line one.\n\nLine two, 日本語.".into()),
        banner: Some("https://relay.example/banner.png".into()),
        icon: Some("https://relay.example/icon.png".into()),
        pubkey: Some([0xab; 32]),
        self_pubkey: Some([0x01; 32]),
        contact: Some("mailto:admin@relay.example".into()),
        supported_nips: [11, 1, 42].into(),
        software: Some("https://relay.example/software".into()),
        version: Some("1.2.3".into()),
        terms_of_service: Some("https://relay.example/terms".into()),
        payments_url: Some("https://relay.example/pay".into()),
        limitation: Limitation {
            max_message_length: Some(16384),
            max_subscriptions: Some(300),
            max_subid_length: Some(100),
            max_limit: Some(5000),
            max_event_tags: Some(100),
            max_content_length: Some(8196),
            min_pow_difficulty: Some(30),
            auth_required: Some(true),
            payment_required: Some(false),
            restricted_writes: Some(true),
            created_at_lower_limit: Some(31_536_000),
            created_at_upper_limit: Some(3),
            default_limit: Some(500),
        },
        fees: Fees {
            admission: vec![Fee::new(1_000_000, "msats")],
            subscription: vec![Fee {
                period: Some(2_592_000),
                ..Fee::new(5_000_000, "msats")
            }],
            publication: vec![Fee {
                kinds: Some([4].into()),
                ..Fee::new(100, "msats")
            }],
        },
        extra: [(
            "relay_countries".parse().unwrap(),
            RawJson::new(r#"["JP", "US"]"#).unwrap(),
        )]
        .into(),
    }
}

#[test]
fn every_field_encodes_and_parses_back() {
    let information = every_field();
    let json = information.to_json();
    assert_eq!(
        json,
        concat!(
            r#"{"name":"Every \"field\"","description":"Line one.\n\nLine two, 日本語.","#,
            r#""banner":"https://relay.example/banner.png","icon":"https://relay.example/icon.png","#,
            r#""pubkey":"abababababababababababababababababababababababababababababababab","#,
            r#""self":"0101010101010101010101010101010101010101010101010101010101010101","#,
            r#""contact":"mailto:admin@relay.example","supported_nips":[1,11,42],"#,
            r#""software":"https://relay.example/software","version":"1.2.3","#,
            r#""terms_of_service":"https://relay.example/terms","payments_url":"https://relay.example/pay","#,
            r#""limitation":{"max_message_length":16384,"max_subscriptions":300,"max_subid_length":100,"#,
            r#""max_limit":5000,"max_event_tags":100,"max_content_length":8196,"min_pow_difficulty":30,"#,
            r#""auth_required":true,"payment_required":false,"restricted_writes":true,"#,
            r#""created_at_lower_limit":31536000,"created_at_upper_limit":3,"default_limit":500},"#,
            r#""fees":{"admission":[{"amount":1000000,"unit":"msats"}],"#,
            r#""subscription":[{"amount":5000000,"unit":"msats","period":2592000}],"#,
            r#""publication":[{"kinds":[4],"amount":100,"unit":"msats"}]},"#,
            r#""relay_countries":["JP", "US"]}"#,
        )
    );
    assert_eq!(RelayInformation::from_json(&json), Ok(information));
    assert_eq!(RelayInformation::default().to_json(), "{}");
    assert_eq!(
        RelayInformation::from_json("{}"),
        Ok(RelayInformation::default())
    );
}

#[test]
fn relay_information_extra_names_exclude_document_fields() {
    for name in [
        "name",
        "description",
        "banner",
        "icon",
        "pubkey",
        "self",
        "contact",
        "supported_nips",
        "software",
        "version",
        "terms_of_service",
        "payments_url",
        "limitation",
        "fees",
    ] {
        assert_eq!(
            name.parse::<RelayInformationExtraName>(),
            Err(ParseError::ReservedFieldName)
        );
    }
    let mut info = RelayInformation::default();
    let key = RelayInformationExtraName::new("kinds").unwrap();
    info.extra.insert(key, RawJson::new("[1]").unwrap());
    assert_eq!(info.extra["kinds"].as_str(), "[1]");
    assert_eq!(RelayInformation::from_json(&info.to_json()), Ok(info));
}

#[test]
fn encoding_writes_each_member_once_and_parses_back() {
    // An empty array fits at level 32, but cannot hold another value.
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let too_deep = nested(33);
    let error = ParseError::Json("nesting limit exceeded");
    assert_eq!(RawJson::new(&too_deep), Err(error));
    assert_eq!(
        RelayInformation::from_json(&format!(r#"{{"deep":{too_deep}}}"#)),
        Err(error)
    );
    let mut deep = RelayInformation::default();
    deep.extra
        .insert("deep".parse().unwrap(), RawJson::new(&nested(32)).unwrap());
    assert_eq!(RelayInformation::from_json(&deep.to_json()), Ok(deep));
    // Empty lists and empty objects are the same as absent ones.
    let mut empty = RelayInformation::default();
    empty.fees.admission = Vec::new();
    let mut no_kinds = Fee::new(1, "sats");
    no_kinds.kinds = Some([].into());
    empty.fees.publication = vec![no_kinds];
    let json = empty.to_json();
    assert_eq!(
        json,
        r#"{"fees":{"publication":[{"kinds":[],"amount":1,"unit":"sats"}]}}"#
    );
    assert_eq!(RelayInformation::from_json(&json), Ok(empty));
    assert_eq!(
        RelayInformation::from_json(r#"{"supported_nips":[],"limitation":{},"fees":{}}"#),
        Ok(RelayInformation::default())
    );
}

#[test]
fn nip_11_requests_are_recognized_by_method_and_accept() {
    let nip11 = "application/nostr+json";
    for (method, accept, expected) in [
        ("GET", nip11, true),
        ("HEAD", nip11, true),
        ("GET", "Application/Nostr+JSON", true),
        ("GET", "text/html, application/nostr+json;q=0.9", true),
        (
            "GET",
            "application/json,\tapplication/nostr+json ; q=0.5",
            true,
        ),
        ("GET", "application/nostr+json; charset=utf-8", true),
        ("GET", "application/nostr+json;Q=1.0", true),
        ("GET", "application/nostr+json;q=0", false),
        ("GET", "application/nostr+json; q=0.000, text/html", false),
        // Commas and semicolons in a quoted value separate nothing.
        ("GET", r#"application/nostr+json;p="a,b";q=0"#, false),
        ("GET", r#"text/plain;p="x,application/nostr+json;y""#, false),
        ("GET", r#"application/nostr+json;p="a;q=0;b""#, true),
        ("GET", r#"application/nostr+json;p="\"a,b\"";q=0"#, false),
        ("GET", "text/html,application/xhtml+xml,*/*;q=0.8", false),
        ("GET", "application/*", false),
        ("GET", "application/json", false),
        ("GET", "application/nostr+jsonx", false),
        ("GET", "application/nostr", false),
        ("GET", "", false),
        ("OPTIONS", nip11, false),
        ("POST", nip11, false),
        ("get", nip11, false),
    ] {
        let headers = headers(&[("host", "relay.example"), ("accept", accept)]);
        assert_eq!(
            relay::is_information_request(method, &headers),
            expected,
            "{method} {accept}"
        );
    }
    // Any of several Accept headers may list it, and a request without one
    // does not ask for it.
    let two = headers(&[("accept", "text/html"), ("accept", nip11)]);
    assert!(relay::is_information_request("GET", &two));
    assert!(!relay::is_information_request(
        "GET",
        &headers(&[("host", "x")])
    ));
}

#[test]
fn the_response_carries_the_document_and_cors_headers() {
    let information = RelayInformation {
        name: Some("✨ relay".into()),
        ..RelayInformation::default()
    };
    // The JSON is 20 bytes, of which the sparkle is 3.
    let head = "HTTP/1.1 200 OK\r\n\
        Content-Type: application/nostr+json\r\n\
        Content-Length: 20\r\n\
        Access-Control-Allow-Origin: *\r\n\
        Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n\
        Access-Control-Allow-Headers: *\r\n\
        Connection: close\r\n\r\n";
    assert_eq!(
        String::from_utf8(relay::information_response("GET", &information)).unwrap(),
        format!(r#"{head}{{"name":"✨ relay"}}"#)
    );
    assert_eq!(
        String::from_utf8(relay::information_response("HEAD", &information)).unwrap(),
        head
    );
}

// Bytes from a socket reach the document only for a NIP-11 request.
#[test]
fn a_relay_serves_the_document_to_nip_11_requests_only() {
    let information = RelayInformation {
        supported_nips: [1, 11].into(),
        ..RelayInformation::default()
    };
    let respond = |request: &str| {
        let mut connection = Connection::default();
        let Some(Received::HttpRequest {
            method,
            headers,
            default_response,
            ..
        }) = connection.receive(&mut request.as_bytes())
        else {
            panic!("{request}");
        };
        if relay::is_information_request(&method, &headers) {
            relay::information_response(&method, &information)
        } else {
            default_response.to_vec()
        }
    };
    let request = |method: &str, accept: &str| {
        format!("{method} / HTTP/1.1\r\nHost: relay.example\r\nAccept: {accept}\r\n\r\n")
    };
    let document = respond(&request("GET", "application/nostr+json"));
    assert!(document.ends_with(br#"{"supported_nips":[1,11]}"#));
    let browser = respond(&request("GET", "text/html,*/*;q=0.8"));
    assert!(browser.ends_with(b"Please use a Nostr client to connect."));
    let preflight = respond(&request("OPTIONS", "application/nostr+json"));
    assert!(preflight.starts_with(b"HTTP/1.1 204 No Content\r\n"));
}

const URL: &str = "ws://relay.example/nostr?token=x";

fn fetcher() -> client::Connection {
    client::Connection::information_request(URL).unwrap()
}

// Every result of a NIP-11 client fed `pieces` of a response, then EOF.
fn fetch<'a>(
    client: &mut client::Connection,
    pieces: impl IntoIterator<Item = &'a [u8]>,
) -> Vec<client::Received> {
    let mut received = Vec::new();
    for mut piece in pieces {
        received.extend(std::iter::from_fn(|| client.receive(&mut piece)));
        assert!(piece.is_empty());
    }
    received.extend(client.receive_eof());
    received
}

// The document a NIP-11 client reads from `response`, fed in two pieces
// split at `split`.
fn fetched(response: &[u8], split: usize) -> RelayInformation {
    let (first, rest) = response.split_at(split);
    match fetch(&mut fetcher(), [first, rest]).as_slice() {
        [client::Received::Information { information, .. }] => (**information).clone(),
        other => panic!("{split}: {other:?}"),
    }
}

fn failure(received: &[client::Received]) -> (u16, &'static str) {
    match received {
        [client::Received::Failed { error, bytes }] if bytes.is_empty() => {
            (error.code, error.reason)
        }
        other => panic!("{other:?}"),
    }
}

// The relay's response to the client's request, which the relay must see as
// a NIP-11 request.
fn served(information: &RelayInformation) -> Vec<u8> {
    let request = fetcher().request();
    let mut relay = Connection::default().with_path("/nostr");
    let Some(Received::HttpRequest {
        method,
        headers,
        path,
        ..
    }) = relay.receive(&mut &request[..])
    else {
        panic!("expected an HTTP request");
    };
    assert_eq!(path, "/nostr?token=x");
    assert!(relay::is_information_request(&method, &headers));
    relay::information_response(&method, information)
}

// A document of about 200 KiB with text in several scripts.
fn large() -> RelayInformation {
    let mut information = every_field();
    information.description = Some("Line, 日本語, ✨ and \"quotes\".\n\n".repeat(6000));
    information.supported_nips = (0..2000).collect();
    information
}

#[test]
fn the_request_is_a_nip_11_get_for_the_url() {
    let client = fetcher();
    assert_eq!(
        String::from_utf8(client.request()).unwrap(),
        "GET /nostr?token=x HTTP/1.1\r\n\
        Host: relay.example\r\n\
        Accept: application/nostr+json\r\n\
        Connection: close\r\n\r\n"
    );
    assert_eq!(client.address(), Some(("relay.example", 80)));
    // The request offers no compression, because it upgrades nothing.
    let configured = fetcher().with_compression(nostrwire::websocket::Compression::new(12));
    assert_eq!(configured.request(), client.request());
    let secure = client::Connection::information_request("wss://[::1]:7777").unwrap();
    assert!(
        secure
            .request()
            .starts_with(b"GET / HTTP/1.1\r\nHost: [::1]:7777\r\n")
    );
    assert_eq!(secure.address(), Some(("::1", 7777)));
    for url in ["http://relay.example/", "ws://", "ws://user@relay.example/"] {
        assert!(
            client::Connection::information_request(url).is_err(),
            "{url}"
        );
    }
}

#[test]
fn a_client_reads_the_document_a_relay_serves() {
    let information = every_field();
    let response = served(&information);
    match fetch(&mut fetcher(), [&response[..]]).as_slice() {
        [
            client::Received::Information {
                information: got,
                headers,
            },
        ] => {
            assert_eq!(**got, information);
            assert!(headers.contains(&("content-type".into(), "application/nostr+json".into())));
        }
        other => panic!("{other:?}"),
    }
    for split in 0..=response.len() {
        assert_eq!(fetched(&response, split), information);
    }
    // The result arrives without waiting for EOF, and later input is
    // ignored.
    let mut client = fetcher();
    let wire = [&response[..], b"HTTP/1.1 200 OK\r\n\r\n"].concat();
    let mut input = &wire[..];
    assert!(matches!(
        client.receive(&mut input),
        Some(client::Received::Information { .. })
    ));
    assert_eq!(client.receive(&mut input), None);
    assert!(input.is_empty());
    assert_eq!(client.receive_eof(), None);
}

#[test]
fn a_large_document_arrives_in_small_reads() {
    let information = large();
    let response = served(&information);
    assert!(response.len() > 200 * 1024);
    for size in [1, 2, 3, 7, 1000, 4096] {
        match fetch(&mut fetcher(), response.chunks(size)).as_slice() {
            [
                client::Received::Information {
                    information: got, ..
                },
            ] => {
                assert_eq!(**got, information, "{size}");
            }
            other => panic!("{size}: {other:?}"),
        }
    }
}

// A 200 response whose body uses the chunked transfer coding, with chunks of
// `size` bytes.
fn chunked(body: &[u8], size: usize, trailer: &str) -> Vec<u8> {
    let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for (i, chunk) in body.chunks(size).enumerate() {
        let line = match i % 3 {
            0 => format!("{:X}\r\n", chunk.len()),
            1 => format!("{:04x};name=value\r\n", chunk.len()),
            _ => format!("{:x} ; a ; b=\"c;d\"\r\n", chunk.len()),
        };
        response.extend_from_slice(line.as_bytes());
        response.extend_from_slice(chunk);
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(format!("0\r\n{trailer}\r\n").as_bytes());
    response
}

#[test]
fn chunked_and_close_delimited_bodies_are_read() {
    let information = every_field();
    let json = information.to_json();
    let chunked_head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".len();
    let responses = [
        chunked(json.as_bytes(), 7, ""),
        chunked(json.as_bytes(), 100, "Expires: never\r\nX-Checksum: 1\r\n"),
        // Transfer-Encoding overrides Content-Length.
        [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: Chunked\r\n\r\n"[..],
            &chunked(json.as_bytes(), 300, "")[chunked_head..],
        ]
        .concat(),
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{json}").into_bytes(),
        format!("HTTP/1.0 200 OK\r\n\r\n{json}").into_bytes(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {0}, {0}\r\nContent-Length: {0}\r\n\r\n{json}",
            json.len()
        )
        .into_bytes(),
        format!("HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n{json}").into_bytes(),
    ];
    for response in &responses {
        for split in 0..=response.len() {
            assert_eq!(fetched(response, split), information);
        }
    }
    // A body without a length ends only at EOF.
    let mut client = fetcher();
    assert_eq!(client.receive(&mut &responses[3][..]), None);
    assert!(matches!(
        client.receive_eof(),
        Some(client::Received::Information { .. })
    ));
}

#[test]
fn bodies_over_the_limit_fail() {
    let json = every_field().to_json();
    let responses = [
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
            json.len()
        )
        .into_bytes(),
        chunked(json.as_bytes(), 10, ""),
        format!("HTTP/1.1 200 OK\r\n\r\n{json}").into_bytes(),
    ];
    for response in &responses {
        let mut limits = Limits::default();
        limits.max_message_bytes = json.len();
        let mut client = fetcher().with_limits(limits);
        assert!(matches!(
            fetch(&mut client, [&response[..]]).as_slice(),
            [client::Received::Information { .. }]
        ));
        limits.max_message_bytes = json.len() - 1;
        let mut client = fetcher().with_limits(limits);
        assert_eq!(
            failure(&fetch(&mut client, [&response[..]])),
            (1009, "information document too large")
        );
    }
    // A Content-Length over the limit fails before the body arrives.
    let mut client = fetcher();
    let mut head = &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n"[..];
    assert!(matches!(
        client.receive(&mut head),
        Some(client::Received::Failed { error, .. }) if error.code == 1009
    ));
}

#[test]
fn responses_cut_short_at_eof_fail() {
    let json = every_field().to_json();
    let with_length = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
        json.len()
    )
    .into_bytes();
    let chunked = chunked(json.as_bytes(), 10, "X-Trailer: 1\r\n");
    let mut cut = vec![&b""[..], b"HTTP/1.1 200 OK\r\n"];
    cut.push(&with_length[..with_length.len() - 1]);
    cut.extend((1..30).map(|end| &chunked[..chunked.len() - end]));
    for response in cut {
        assert_eq!(
            failure(&fetch(&mut fetcher(), [response])),
            (1002, "incomplete HTTP response"),
            "{}",
            String::from_utf8_lossy(response)
        );
    }
}

#[test]
fn malformed_framing_fails() {
    let chunked = "Transfer-Encoding: chunked\r\n\r\n";
    for (response, reason) in [
        (format!("{chunked}\r\n"), "malformed chunked body"),
        (format!("{chunked}g\r\n"), "malformed chunked body"),
        (format!("{chunked}+2\r\n{{}}\r\n"), "malformed chunked body"),
        (format!("{chunked}-2\r\n"), "malformed chunked body"),
        (format!("{chunked} 2\r\n"), "malformed chunked body"),
        (format!("{chunked}2 2\r\n"), "malformed chunked body"),
        (format!("{chunked}2\n{{}}\r\n"), "malformed chunked body"),
        (
            format!("{chunked}2\r\n{{}}}}\r\n"),
            "malformed chunked body",
        ),
        (format!("{chunked}2\r\n{{}}\n"), "malformed chunked body"),
        (
            format!("{chunked}2\r\n{{}}\r\n0\r\nX: y\n"),
            "malformed chunked body",
        ),
        (
            format!("{chunked}{}\r\n", "1".repeat(30)),
            "malformed chunked body",
        ),
        (
            "Transfer-Encoding: gzip, chunked\r\n\r\n".into(),
            "unsupported Transfer-Encoding",
        ),
        (
            "Transfer-Encoding: chunked, chunked\r\n\r\n".into(),
            "unsupported Transfer-Encoding",
        ),
        (
            "Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}".into(),
            "unsupported Content-Encoding",
        ),
        (
            "Content-Length: abc\r\n\r\n{}".into(),
            "invalid Content-Length",
        ),
        (
            "Content-Length: +2\r\n\r\n{}".into(),
            "invalid Content-Length",
        ),
        (
            "Content-Length: -2\r\n\r\n{}".into(),
            "invalid Content-Length",
        ),
        ("Content-Length:\r\n\r\n{}".into(), "invalid Content-Length"),
        (
            "Content-Length: 2, 3\r\n\r\n{}".into(),
            "invalid Content-Length",
        ),
        (
            "Content-Length: 2\r\nContent-Length: 02\r\n\r\n{}".into(),
            "invalid Content-Length",
        ),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{response}");
        assert_eq!(
            failure(&fetch(&mut fetcher(), [response.as_bytes()])),
            (1002, reason),
            "{response}"
        );
    }
    // A chunk-size line and the trailer section must fit in the header
    // limit.
    let mut limits = Limits::default();
    limits.max_header_bytes = 64;
    let x = "x".repeat(64);
    for response in [
        format!("HTTP/1.1 200 OK\r\n{chunked}2;{x}\r\n{{}}\r\n0\r\n\r\n"),
        format!("HTTP/1.1 200 OK\r\n{chunked}2\r\n{{}}\r\n0\r\nX: {x}\r\n\r\n"),
    ] {
        let mut client = fetcher().with_limits(limits);
        assert_eq!(
            failure(&fetch(&mut client, [response.as_bytes()])),
            (1002, "malformed chunked body")
        );
    }
}

#[test]
fn other_statuses_are_refusals_and_other_bodies_are_invalid() {
    // The relay's 404 for another path.
    let request = fetcher().request();
    let mut relay = Connection::default();
    let Some(Received::WriteAndClose(not_found)) = relay.receive(&mut &request[..]) else {
        panic!("expected 404");
    };
    assert_eq!(
        fetch(&mut fetcher(), [&not_found[..]]),
        [client::Received::Refused {
            status: 404,
            headers: headers(&[("connection", "close"), ("content-length", "0")]),
        }]
    );
    let redirect = b"HTTP/1.1 301 Moved\r\nLocation: wss://relay.example/\r\n\r\n<html>";
    assert_eq!(
        fetch(&mut fetcher(), [&redirect[..]]),
        [client::Received::Refused {
            status: 301,
            headers: headers(&[("location", "wss://relay.example/")]),
        }]
    );
    // A 101 to a request without Upgrade ends HTTP, so it is final too.
    let switching = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
    assert!(matches!(
        fetch(&mut fetcher(), [&switching[..]]).as_slice(),
        [client::Received::Refused { status: 101, .. }]
    ));
    // Interim responses are skipped.
    let interim = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
    let information = every_field();
    let response = [&interim[..], &served(&information)].concat();
    for split in 0..=response.len() {
        assert_eq!(fetched(&response, split), information);
    }

    // The relay's answer to a GET that does not ask for the document.
    let request = b"GET /nostr HTTP/1.1\r\nHost: relay.example\r\nAccept: text/html\r\n\r\n";
    let mut relay = Connection::default().with_path("/nostr");
    let Some(Received::HttpRequest {
        default_response, ..
    }) = relay.receive(&mut &request[..])
    else {
        panic!("expected an HTTP request");
    };
    assert!(matches!(
        fetch(&mut fetcher(), [default_response]).as_slice(),
        [client::Received::Invalid { error: ParseError::Json(_), text }]
            if text == "Please use a Nostr client to connect."
    ));
    let latin1 = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"name\":\"\xe9\"}";
    assert_eq!(
        fetch(&mut fetcher(), [&latin1[..]]),
        [client::Received::Invalid {
            error: ParseError::Json("invalid UTF-8"),
            text: "{\"name\":\"\u{fffd}\"}".into(),
        }]
    );
    let array = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]";
    assert!(matches!(
        fetch(&mut fetcher(), [&array[..]]).as_slice(),
        [client::Received::Invalid { error: ParseError::Json(_), text }] if text == "[]"
    ));

    // Malformed heads fail as they do for an upgrade.
    assert_eq!(
        failure(&fetch(&mut fetcher(), [&b"HTTP/1.1 2000 OK\r\n\r\n"[..]])),
        (1002, "malformed HTTP response")
    );
    let mut limits = Limits::default();
    limits.max_header_bytes = 64;
    let mut client = fetcher().with_limits(limits);
    assert_eq!(
        failure(&fetch(&mut client, [&served(&information)[..]])),
        (1002, "response headers too long")
    );
}

#[test]
fn documents_build_from_struct_literals() {
    let information = nostrwire::RelayInformation {
        name: Some("example".into()),
        limitation: nostrwire::Limitation {
            max_limit: Some(500),
            ..Default::default()
        },
        fees: nostrwire::Fees {
            admission: vec![nostrwire::Fee {
                amount: 1000,
                unit: "msats".into(),
                period: None,
                kinds: None,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        information.to_json(),
        r#"{"name":"example","limitation":{"max_limit":500},"fees":{"admission":[{"amount":1000,"unit":"msats"}]}}"#
    );
}
