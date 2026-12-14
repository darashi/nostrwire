//! A Nostr client that prints the relay's NIP-11 document, publishes a note,
//! reads recent notes and closes.
use nostrwire::client::{Connection, Received};
use nostrwire::{ClientMessage, Filter, RelayMessage, SubscriptionId};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, SystemTime};

// The seed must be secret and unpredictable. `RandomState` draws its keys
// from the operating system on desktop platforms, which is enough for this
// example. A production client should use the system random number
// generator directly, and on wasm32-unknown-unknown, where `RandomState` keys
// are fixed, a source such as `crypto.getRandomValues`.
fn seed() -> [u8; 32] {
    let mut seed = [0; 32];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        let hash = RandomState::new().hash_one((i, SystemTime::now(), std::process::id()));
        chunk.copy_from_slice(&hash.to_le_bytes());
    }
    seed
}

fn main() -> io::Result<()> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "ws://127.0.0.1:8080/".into());
    if !url.starts_with("ws://") {
        return Err(io::Error::other("this example supports only ws:// URLs"));
    }
    print_information(&url)?;
    let mut connection = Connection::new(&url, seed())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let (host, port) = connection.address().expect("built from a URL");
    let mut socket = TcpStream::connect((host, port))?;
    socket.write_all(&connection.request())?;

    let line = include_str!("../tests/data/events.jsonl")
        .lines()
        .next()
        .unwrap();
    let Ok(ClientMessage::Event(note)) = ClientMessage::parse(line) else {
        unreachable!("the fixture is a signed EVENT");
    };
    let request = SubscriptionId::new("notes").expect("a short literal ID is valid");
    let mut buffer = [0; 8192];
    // The encoder comes with the upgrade, before any relay message.
    let mut encoder = None;
    loop {
        let size = match socket.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if size == 0 {
            eprintln!("The relay closed the socket.");
            return Ok(());
        }
        let mut input = &buffer[..size];
        while let Some(received) = connection.receive(&mut input) {
            match received {
                Received::Opened {
                    encoder: agreed, ..
                } => {
                    let compressed = agreed.compresses();
                    eprintln!("Connected to {url} (compression: {compressed})");
                    let encoder = encoder.insert(agreed);
                    socket.write_all(&encoder.frame(&ClientMessage::Event(note.clone())))?;
                }
                Received::Message { message, text } => {
                    println!("{text}");
                    match message {
                        RelayMessage::Ok { id, .. } if id == note.id => {
                            let notes = Filter {
                                kinds: Some([1].into()),
                                limit: Some(10),
                                ..Filter::default()
                            };
                            let req = ClientMessage::req(request.clone(), notes);
                            let encoder = encoder.as_mut().expect("opened before messages");
                            socket.write_all(&encoder.frame(&req))?;
                        }
                        RelayMessage::Eose { subscription, .. }
                        | RelayMessage::Closed { subscription, .. }
                            if subscription == request =>
                        {
                            // Send Close only once and keep reading for the reply.
                            if let Ok(close) = connection.close(1000, "") {
                                socket.write_all(&close)?;
                            }
                        }
                        _ => {}
                    }
                }
                Received::Invalid { error, text } => {
                    eprintln!("Invalid relay message ({error}): {text}");
                }
                Received::Write(bytes) => socket.write_all(&bytes)?,
                Received::WriteAndClose(bytes) => {
                    finish(&mut socket, &bytes)?;
                    eprintln!("Closed.");
                    return Ok(());
                }
                Received::Refused { status, .. } => {
                    return Err(io::Error::other(format!(
                        "the relay answered HTTP {status}"
                    )));
                }
                Received::Failed { error, bytes } => {
                    finish(&mut socket, &bytes)?;
                    return Err(io::Error::other(error));
                }
                _ => {}
            }
        }
    }
}

// Fetch the relay's NIP-11 document over its own socket and print it as JSON.
// A relay need not serve one, so another answer is only reported.
fn print_information(url: &str) -> io::Result<()> {
    let mut connection = Connection::information_request(url)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let mut socket = TcpStream::connect(connection.address().expect("built from a URL"))?;
    socket.write_all(&connection.request())?;
    let mut buffer = [0; 8192];
    let received = loop {
        let size = match socket.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        // A body without a length ends at EOF.
        if size == 0 {
            break connection.receive_eof();
        }
        if let Some(received) = connection.receive(&mut &buffer[..size]) {
            break Some(received);
        }
    };
    match received {
        Some(Received::Information { information, .. }) => println!("{}", information.to_json()),
        Some(Received::Refused { status, .. }) => {
            eprintln!("No relay information document: HTTP {status}");
        }
        other => eprintln!("No relay information document: {other:?}"),
    }
    Ok(())
}

// Write the last bytes, then let the relay close the TCP connection first
// (RFC 6455 section 7.1.1): shut down our write side and read until EOF, giving
// up after a timeout.
fn finish(socket: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    socket.write_all(bytes)?;
    // Some platforms report NotConnected when the relay has already closed.
    match socket.shutdown(Shutdown::Write) {
        Err(e) if e.kind() == io::ErrorKind::NotConnected => return Ok(()),
        result => result?,
    }
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut buffer = [0; 1024];
    loop {
        match socket.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}
