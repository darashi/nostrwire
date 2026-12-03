use nostrwire::{
    ClientMessage, NegentropyMessage, ParseError, Rejection, RelayMessage, SubscriptionId,
};

fn sid(id: &str) -> SubscriptionId {
    SubscriptionId::new(id).unwrap()
}

fn negentropy(bytes: Vec<u8>) -> NegentropyMessage {
    NegentropyMessage::try_from(bytes).unwrap()
}

#[test]
fn open_continue_and_close_reconciliation() {
    let ClientMessage::NegOpen {
        subscription,
        filter,
        message,
    } = ClientMessage::parse(r#"["NEG-OPEN","sync",{"kinds":[1]},"6100000200"]"#).unwrap()
    else {
        panic!("expected NEG-OPEN");
    };
    assert_eq!(subscription, "sync");
    assert_eq!(filter.kinds, Some([1].into()));
    // Version 1, upper bound at infinity, empty list of event IDs.
    assert_eq!(message.as_bytes(), [0x61, 0, 0, 2, 0]);

    let wire = format!(r#"["NEG-MSG","sync","6100000201{}"]"#, "aF".repeat(32));
    let mut bytes = vec![0x61, 0, 0, 2, 1];
    bytes.extend([0xaf; 32]);
    let message = negentropy(bytes);
    assert_eq!(
        ClientMessage::parse(&wire),
        Ok(ClientMessage::NegMsg {
            subscription: subscription.clone(),
            message: message.clone()
        })
    );
    let reply = RelayMessage::NegMsg {
        subscription: subscription.clone(),
        message,
    };
    assert_eq!(reply.to_json(), wire.replace("aF", "af"));
    assert_eq!(
        ClientMessage::parse(r#"["NEG-CLOSE","sync"]"#),
        Ok(ClientMessage::NegClose(subscription))
    );
}

#[test]
fn versions_and_reconciliation_errors() {
    assert!(matches!(
        ClientMessage::parse(r#"["NEG-OPEN","sync",{},"62"]"#),
        Ok(ClientMessage::NegOpen { message, .. }) if message.version() == 0x62 && message.as_bytes().len() == 1
    ));
    assert_eq!(
        RelayMessage::NegMsg {
            subscription: sid("a\"b"),
            message: negentropy(vec![0x61])
        }
        .to_json(),
        r#"["NEG-MSG","a\"b","61"]"#
    );
    for (max_records, expected) in [
        (None, r#"["NEG-ERR","sync","blocked: query too big"]"#),
        (
            Some(50),
            r#"["NEG-ERR","sync","blocked: query too big",50]"#,
        ),
    ] {
        let error = RelayMessage::NegErr {
            subscription: sid("sync"),
            message: "blocked: query too big".into(),
            max_records,
        };
        assert_eq!(error.to_json(), expected);
    }
}

#[test]
fn malformed_reconciliation_requests() {
    for wire in [
        r#"["NEG-OPEN","sync", {}]"#,
        r#"["NEG-OPEN","sync", {}, {}, "61"]"#,
        r#"["NEG-OPEN","sync", {"kinds":[-1]}, "61"]"#,
        r#"["NEG-OPEN","sync", {}, ""]"#,
        r#"["NEG-MSG","sync","616"]"#,
        r#"["NEG-MSG","sync","61+1"]"#,
        r#"["NEG-MSG","sync","61💬"]"#,
        r#"["NEG-MSG","sync",61]"#,
        r#"["NEG-CLOSE","sync",{}]"#,
    ] {
        assert!(
            matches!(
                ClientMessage::parse(wire),
                Err(Rejection { reply: RelayMessage::NegErr { subscription, message, max_records: None }, .. })
                    if subscription == "sync" && message.starts_with("invalid: ")
            ),
            "{wire}"
        );
    }
    for wire in [
        r#"["NEG-OPEN",42,{},"61"]"#,
        r#"["NEG-MSG","","61"]"#,
        r#"["NEG-CLOSE"]"#,
    ] {
        assert!(
            matches!(
                ClientMessage::parse(wire),
                Err(Rejection {
                    reply: RelayMessage::Notice(_),
                    ..
                })
            ),
            "{wire}"
        );
    }
}

#[test]
fn invalid_hex_is_typed_in_both_directions() {
    let invalid = ParseError::InvalidNegentropyHex;
    for hex in ["616", "61+1", "6g"] {
        assert_eq!(
            ClientMessage::parse(&format!(r#"["NEG-MSG","sync","{hex}"]"#)),
            Err(Rejection {
                error: invalid,
                reply: RelayMessage::neg_err(
                    SubscriptionId::new("sync").unwrap(),
                    "invalid: invalid hex-encoded Negentropy message"
                ),
            })
        );
        assert_eq!(
            RelayMessage::parse(&format!(r#"["NEG-MSG","sync","{hex}"]"#)),
            Err(invalid)
        );
    }
}

#[test]
fn empty_messages_are_rejected_by_the_constructor_and_the_parser() {
    let empty = ParseError::EmptyNegentropyMessage;
    assert_eq!(NegentropyMessage::try_from(Vec::new()), Err(empty));
    assert!(matches!(
        ClientMessage::parse(r#"["NEG-MSG","sync",""]"#),
        Err(Rejection { error, .. }) if error == empty
    ));
    assert_eq!(RelayMessage::parse(r#"["NEG-MSG","sync",""]"#), Err(empty));
}
