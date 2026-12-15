//! A NIP-01 relay with in-memory event history.
#[path = "relay/store.rs"]
mod store;

use nostrwire::relay::{
    Connection, Encoder, Received, information_response, is_information_request,
};
use nostrwire::websocket::Limits;
use nostrwire::{
    ClientMessage, Event, Filters, Limitation, RelayInformation, RelayMessage, SubscriptionId,
};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use store::{Store, matches};

enum Outgoing {
    Bytes(Vec<u8>),
    // The upgrade response and the encoder agreed during the handshake.
    Opened(Vec<u8>, Encoder),
    Messages(Vec<RelayMessage>),
}

struct Peer {
    outbox: SyncSender<Outgoing>,
    subscriptions: HashMap<SubscriptionId, Filters>,
}

#[derive(Default)]
struct Relay {
    store: Store,
    peers: HashMap<usize, Peer>,
}

impl Relay {
    fn send(&mut self, id: usize, output: Outgoing) {
        if self
            .peers
            .get(&id)
            .is_some_and(|peer| peer.outbox.try_send(output).is_err())
        {
            self.peers.remove(&id);
        }
    }

    fn reply(&mut self, id: usize, reply: RelayMessage) {
        self.send(id, Outgoing::Messages(vec![reply]));
    }

    fn reject(&mut self, id: usize, command: Option<&str>, reply: RelayMessage) {
        if command == Some("REQ")
            && let RelayMessage::Closed { subscription, .. } = &reply
            && let Some(peer) = self.peers.get_mut(&id)
        {
            peer.subscriptions.remove(subscription);
        }
        self.reply(id, reply);
    }

    fn publish(&mut self, id: usize, event: Event) {
        if !self.peers.contains_key(&id) {
            return;
        }
        let event = Arc::new(event);
        if let Err((accepted, reason)) = self.store.insert(&event) {
            self.reply(id, RelayMessage::ok(event.id, accepted, reason));
            return;
        }
        self.peers.retain(|peer_id, peer| {
            let mut replies = Vec::new();
            if *peer_id == id {
                replies.push(RelayMessage::ok(event.id, true, ""));
            }
            for (subscription, filters) in &peer.subscriptions {
                if filters.iter().any(|filter| matches(filter, &event)) {
                    replies.push(RelayMessage::event(
                        subscription.clone(),
                        Arc::clone(&event),
                    ));
                }
            }
            replies.is_empty() || peer.outbox.try_send(Outgoing::Messages(replies)).is_ok()
        });
    }

    fn subscribe(&mut self, id: usize, subscription: SubscriptionId, filters: Filters) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let mut replies: Vec<_> = self
            .store
            .history(&filters)
            .into_iter()
            .map(|event| RelayMessage::event(subscription.clone(), Arc::clone(event)))
            .collect();
        peer.subscriptions.insert(subscription.clone(), filters);
        replies.push(RelayMessage::eose(subscription));
        // Queue history and EOSE together before a concurrent publish can deliver live events.
        self.send(id, Outgoing::Messages(replies));
    }
}

fn handle_message(relay: &Mutex<Relay>, id: usize, message: ClientMessage) {
    // Verify before locking the shared relay.
    if let ClientMessage::Event(event) = &message
        && let Err(error) = event.verify()
    {
        relay.lock().unwrap().reply(
            id,
            RelayMessage::ok(event.id, false, format!("invalid: {error}")),
        );
        return;
    }

    let mut relay = relay.lock().unwrap();
    match message {
        ClientMessage::Event(event) => relay.publish(id, event),
        ClientMessage::Req {
            subscription,
            filters,
        } => relay.subscribe(id, subscription, filters),
        ClientMessage::Close(subscription) => {
            if let Some(peer) = relay.peers.get_mut(&id) {
                peer.subscriptions.remove(&subscription);
            }
        }
        ClientMessage::Count {
            subscription,
            filters,
        } => {
            let count = relay.store.count(&filters);
            relay.reply(id, RelayMessage::count(subscription, count));
        }
        ClientMessage::Auth(event) => relay.reply(
            id,
            RelayMessage::ok(
                event.id,
                false,
                "invalid: no authentication challenge was issued",
            ),
        ),
        ClientMessage::NegOpen { subscription, .. }
        | ClientMessage::NegMsg { subscription, .. } => {
            relay.reply(
                id,
                RelayMessage::neg_err(subscription, "blocked: negentropy sync is unsupported"),
            );
        }
        ClientMessage::NegClose(_) => {}
        _ => relay.reply(id, RelayMessage::notice("unsupported message")),
    }
}

fn writer(mut socket: TcpStream) -> SyncSender<Outgoing> {
    let (outbox, queue) = mpsc::sync_channel(64);
    thread::spawn(move || {
        // Messages are queued only after the upgrade response.
        let mut encoder = None;
        for output in queue {
            let result = match output {
                Outgoing::Bytes(bytes) => socket.write_all(&bytes),
                Outgoing::Opened(response, agreed) => {
                    encoder = Some(agreed);
                    socket.write_all(&response)
                }
                Outgoing::Messages(messages) => match &mut encoder {
                    Some(encoder) => messages
                        .iter()
                        .try_for_each(|msg| socket.write_all(&encoder.frame(msg))),
                    None => break,
                },
            };
            if result.is_err() {
                break;
            }
        }
        let _ = socket.shutdown(Shutdown::Both);
    });
    outbox
}

// The NIP-11 document for clients that ask for it over HTTP. It lists the
// NIPs this relay answers, so not 42 or 77, which it declines.
fn information() -> RelayInformation {
    RelayInformation {
        name: Some("nostrwire example".into()),
        description: Some("An open relay that keeps events in memory until it exits.".into()),
        supported_nips: [1, 11, 45, 50].into(),
        version: Some(env!("CARGO_PKG_VERSION").into()),
        limitation: Limitation {
            max_message_length: u64::try_from(Limits::default().max_message_bytes).ok(),
            max_subid_length: Some(64),
            ..Limitation::default()
        },
        ..RelayInformation::default()
    }
}

fn serve(socket: &mut TcpStream, relay: &Mutex<Relay>, id: usize) -> io::Result<Option<Vec<u8>>> {
    let mut connection = Connection::default();
    let mut buffer = [0; 8192];
    loop {
        let size = match socket.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if size == 0 {
            return Ok(connection.receive_eof());
        }
        let mut input = &buffer[..size];
        while let Some(received) = connection.receive(&mut input) {
            match received {
                Received::Message { message, .. } => handle_message(relay, id, message),
                Received::Invalid { command, reply, .. } => {
                    relay.lock().unwrap().reject(id, command.as_deref(), reply)
                }
                Received::Opened {
                    response, encoder, ..
                } => {
                    let opened = Outgoing::Opened(response, encoder);
                    relay.lock().unwrap().send(id, opened);
                    socket.set_read_timeout(None)?;
                }
                Received::Write(bytes) => relay.lock().unwrap().send(id, Outgoing::Bytes(bytes)),
                Received::Pong(_) => {}
                Received::WriteAndClose(bytes) | Received::Failed { bytes, .. } => {
                    return Ok(Some(bytes));
                }
                Received::HttpRequest {
                    method,
                    headers,
                    default_response,
                    ..
                } => {
                    let response = if is_information_request(&method, &headers) {
                        information_response(&method, &information())
                    } else {
                        default_response.to_vec()
                    };
                    return Ok(Some(response));
                }
                _ => return Ok(None),
            }
        }
    }
}

fn run(mut socket: TcpStream, relay: &Mutex<Relay>, id: usize) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;
    let peer = Peer {
        outbox: writer(socket.try_clone()?),
        subscriptions: HashMap::new(),
    };
    relay.lock().unwrap().peers.insert(id, peer);
    let result = serve(&mut socket, relay, id);
    let peer = relay.lock().unwrap().peers.remove(&id);
    if let (Some(peer), Some(bytes)) = (peer, result?) {
        let _ = peer.outbox.try_send(Outgoing::Bytes(bytes));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let address = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let listener = TcpListener::bind(address)?;
    eprintln!("Listening on ws://{}/", listener.local_addr()?);
    let relay = Arc::new(Mutex::new(Relay::default()));
    for (id, socket) in listener.incoming().enumerate() {
        match socket {
            Ok(socket) => {
                let relay = Arc::clone(&relay);
                thread::spawn(move || {
                    if let Err(error) = run(socket, &relay, id) {
                        eprintln!("Connection: {error}");
                    }
                });
            }
            Err(error) => {
                eprintln!("Accept: {error}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostrwire::{AuthEvent, Filter};
    use std::sync::mpsc::Receiver;

    fn events() -> Vec<Event> {
        include_str!("../tests/data/events.jsonl")
            .lines()
            .map(|line| {
                let ClientMessage::Event(event) = ClientMessage::parse(line).unwrap() else {
                    panic!("expected EVENT");
                };
                event
            })
            .collect()
    }

    fn filters(req: &str) -> Filters {
        let ClientMessage::Req { filters, .. } = ClientMessage::parse(req).unwrap() else {
            panic!("expected REQ");
        };
        filters
    }

    fn sid(id: &str) -> SubscriptionId {
        SubscriptionId::new(id).unwrap()
    }

    fn connect(relay: &mut Relay, id: usize) -> Receiver<Outgoing> {
        let (outbox, queue) = mpsc::sync_channel(8);
        relay.peers.insert(
            id,
            Peer {
                outbox,
                subscriptions: HashMap::new(),
            },
        );
        queue
    }

    fn messages(queue: &Receiver<Outgoing>) -> Vec<RelayMessage> {
        let Outgoing::Messages(messages) = queue.try_recv().unwrap() else {
            panic!("expected messages");
        };
        messages
    }

    #[test]
    fn requests_without_filters_match_nothing() {
        let mut relay = Relay::default();
        let publisher = connect(&mut relay, 1);
        let subscriber = connect(&mut relay, 2);
        let events = events();
        relay.publish(1, events[0].clone());
        messages(&publisher);
        let none = sid("none");
        relay.subscribe(2, none.clone(), filters(r#"["REQ","none"]"#));
        assert_eq!(messages(&subscriber), [RelayMessage::eose(none)]);
        assert_eq!(relay.store.count(&Filters::default()), 0);
        relay.publish(1, events[1].clone());
        assert_eq!(
            messages(&publisher),
            [RelayMessage::ok(events[1].id, true, "")]
        );
        assert!(subscriber.try_recv().is_err());
    }

    #[test]
    fn history_and_live_delivery_across_connections() {
        let mut relay = Relay::default();
        let publisher = connect(&mut relay, 1);
        let subscriber = connect(&mut relay, 2);
        let events = events();
        relay.publish(1, events[0].clone());
        assert_eq!(
            messages(&publisher),
            [RelayMessage::ok(events[0].id, true, "")]
        );
        let notes = sid("notes");
        relay.subscribe(
            2,
            notes.clone(),
            filters(r##"["REQ","notes",{"#t":["rust"]},{"limit":0}]"##),
        );
        assert_eq!(
            messages(&subscriber),
            [
                RelayMessage::event(notes.clone(), events[0].clone()),
                RelayMessage::eose(notes.clone()),
            ]
        );
        relay.publish(1, events[0].clone());
        assert_eq!(
            messages(&publisher),
            [RelayMessage::ok(
                events[0].id,
                true,
                "duplicate: already stored"
            )]
        );
        relay.publish(1, events[5].clone());
        assert_eq!(
            messages(&subscriber),
            [RelayMessage::event(notes.clone(), events[5].clone())]
        );
        assert!(subscriber.try_recv().is_err());

        relay.subscribe(
            2,
            notes.clone(),
            filters(r#"["REQ","notes",{"kinds":[0]}]"#),
        );
        assert_eq!(messages(&subscriber), [RelayMessage::eose(notes.clone())]);
        relay.publish(1, events[1].clone());
        assert!(subscriber.try_recv().is_err());
        let closed = RelayMessage::closed(notes, "invalid: bad filter");
        relay.reject(2, Some("COUNT"), closed.clone());
        assert_eq!(messages(&subscriber), std::slice::from_ref(&closed));
        assert!(relay.peers[&2].subscriptions.contains_key("notes"));
        relay.reject(2, Some("REQ"), closed.clone());
        assert_eq!(messages(&subscriber), [closed]);
        relay.publish(1, events[3].clone());
        assert!(subscriber.try_recv().is_err());
    }

    #[test]
    fn stored_history_respects_addresses_order_and_per_filter_limits() {
        let mut store = Store::default();
        let events: Vec<_> = events().into_iter().map(Arc::new).collect();
        for event in &events {
            let _ = store.insert(event);
        }
        let query = |req| {
            store
                .history(&filters(req))
                .into_iter()
                .map(|e| e.id)
                .collect::<Vec<_>>()
        };
        let (a, b, c) = (events[0].id, events[1].id, events[2].id);
        assert_eq!(
            query(
                r#"["REQ","x",{"kinds":[1],"limit":1},{"since":11,"until":11,"limit":1},{"until":10}]"#
            ),
            [b.min(c), a]
        );
        assert_eq!(
            query(r#"["REQ","x",{"kinds":[0,20001,30001]}]"#),
            [events[8].id, events[7].id, events[3].id.min(events[4].id)]
        );
        assert_eq!(
            store.insert(&events[6]),
            Err((false, "invalid: a newer event is already stored"))
        );
    }

    #[test]
    fn count_and_search_share_matching_with_history_and_live_delivery() {
        let mut relay = Relay::default();
        let replies = connect(&mut relay, 1);
        let events = events();
        for i in [0, 1, 5, 6] {
            relay.store.insert(&Arc::new(events[i].clone())).unwrap();
        }
        let relay = Mutex::new(relay);
        let request = |text| handle_message(&relay, 1, ClientMessage::parse(text).unwrap());
        request(r#"["REQ","s",{"search":"VerSion language:en"}]"#);
        assert_eq!(
            messages(&replies),
            [
                RelayMessage::event(sid("s"), events[6].clone()),
                RelayMessage::eose(sid("s")),
            ]
        );
        request(
            r#"["COUNT","s",{"search":"NEW","limit":0},{"search":"VERSION"},{"kinds":[20001,30001]}]"#,
        );
        assert_eq!(messages(&replies), [RelayMessage::count(sid("s"), 2)]);

        for i in [2, 7] {
            handle_message(&relay, 1, ClientMessage::Event(events[i].clone()));
            let mut expected = vec![RelayMessage::ok(events[i].id, true, "")];
            if i == 7 {
                expected.push(RelayMessage::event(sid("s"), events[i].clone()));
            }
            assert_eq!(messages(&replies), expected);
        }
    }

    #[test]
    fn authentication_and_sync_do_not_publish_or_change_subscriptions() {
        let mut relay = Relay::default();
        let replies = connect(&mut relay, 1);
        relay.subscribe(1, sid("s"), Filter::default().into());
        assert_eq!(messages(&replies), [RelayMessage::eose(sid("s"))]);
        let relay = Mutex::new(relay);
        let mut auth = events().remove(0);
        auth.kind = AuthEvent::KIND;
        let auth = AuthEvent::try_from(auth).unwrap();
        let id = auth.id;
        handle_message(&relay, 1, ClientMessage::Auth(auth.clone()));
        assert_eq!(
            messages(&replies),
            [RelayMessage::ok(
                id,
                false,
                "invalid: no authentication challenge was issued"
            )]
        );
        relay.lock().unwrap().publish(1, auth.into_event());
        assert_eq!(
            messages(&replies),
            [RelayMessage::ok(
                id,
                false,
                "blocked: authentication events cannot be published"
            )]
        );

        for message in [r#"["NEG-OPEN","s",{},"61"]"#, r#"["NEG-MSG","s","61"]"#] {
            handle_message(&relay, 1, ClientMessage::parse(message).unwrap());
            assert!(
                matches!(messages(&replies).as_slice(), [RelayMessage::NegErr {subscription, ..}] if subscription == "s")
            );
        }
        handle_message(&relay, 1, ClientMessage::NegClose(sid("s")));
        assert!(replies.try_recv().is_err());
        assert!(
            relay.lock().unwrap().peers[&1]
                .subscriptions
                .contains_key("s")
        );
    }
}
