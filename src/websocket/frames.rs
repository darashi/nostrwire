use super::{
    Framer, OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, OPCODE_TEXT, ProtocolError, unmask,
    validate_close,
};
use crate::deflate::{InflateError, Inflater};
use crate::prelude::*;

// One complete incoming WebSocket message.
enum Message {
    // A text message after reassembly, decompression and UTF-8 validation.
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    // Empty, or a status code followed by a UTF-8 reason.
    Close(Vec<u8>),
}

// Transfer at most the missing bytes, leaving the next field or frame in input.
// The buffer grows by doubling, as it would, but never past `size`, so a frame
// that arrives in parts ends in a buffer of its own size.
fn fill(buffer: &mut Vec<u8>, size: usize, input: &mut &[u8]) -> bool {
    let count = size.saturating_sub(buffer.len()).min(input.len());
    let (part, rest) = input.split_at(count);
    let needed = buffer.len() + count;
    if needed > buffer.capacity() {
        let capacity = (2 * buffer.capacity()).max(needed).min(size);
        buffer.reserve_exact(capacity - buffer.len());
    }
    buffer.extend_from_slice(part);
    *input = rest;
    buffer.len() >= size
}

struct Frames {
    // Whether incoming frames must be masked, as they are from a client.
    masked: bool,
    header: Vec<u8>,
    payload: Vec<u8>,
    // The message being reassembled, and whether its first frame has RSV1 set.
    fragmented: Option<(Vec<u8>, bool)>,
    // Present when permessage-deflate was agreed.
    inflater: Option<Inflater>,
}

impl Frames {
    fn receive(&mut self, input: &mut &[u8], max: usize) -> Result<Option<Message>, ProtocolError> {
        loop {
            if !fill(&mut self.header, 2, input) {
                return Ok(None);
            }
            let first = self.header[0];
            let second = self.header[1];
            let fin = first & 0x80 != 0;
            let opcode = first & 15;
            let short_len = second & 0x7f;
            // RSV1 marks a compressed message and is valid only on its first frame.
            let rsv1 = first & 0x40 != 0 && self.inflater.is_some() && matches!(opcode, 1 | 2);
            if first & 0x30 != 0 || (first & 0x40 != 0 && !rsv1) {
                return Err(ProtocolError::new(1002, "invalid frame flags"));
            }
            if (second & 0x80 != 0) != self.masked {
                return Err(ProtocolError::new(
                    1002,
                    if self.masked {
                        "missing client mask"
                    } else {
                        "masked server frame"
                    },
                ));
            }
            let (used, compressed) = match opcode {
                0 => {
                    let Some((message, compressed)) = &self.fragmented else {
                        return Err(ProtocolError::new(1002, "unexpected continuation"));
                    };
                    (message.len(), *compressed)
                }
                1 | 2 if self.fragmented.is_some() => {
                    return Err(ProtocolError::new(1002, "expected continuation"));
                }
                2 => return Err(ProtocolError::new(1003, "expected a text message")),
                8..=10 if !fin || short_len > 125 => {
                    return Err(ProtocolError::new(1002, "invalid control frame"));
                }
                OPCODE_TEXT | OPCODE_CLOSE..=OPCODE_PONG => (0, rsv1),
                _ => return Err(ProtocolError::new(1002, "reserved opcode")),
            };

            let mask_start = match short_len {
                126 => 4,
                127 => 10,
                _ => 2,
            };
            if !fill(&mut self.header, mask_start, input) {
                return Ok(None);
            }
            let len = match short_len {
                126 => {
                    let n = u16::from_be_bytes(self.header[2..4].try_into().unwrap());
                    if n < 126 {
                        return Err(ProtocolError::new(1002, "nonminimal frame length"));
                    }
                    u64::from(n)
                }
                127 => {
                    let n = u64::from_be_bytes(self.header[2..10].try_into().unwrap());
                    if !(65536..=i64::MAX as u64).contains(&n) {
                        return Err(ProtocolError::new(1002, "invalid frame length"));
                    }
                    n
                }
                n => u64::from(n),
            };
            // A fixed Huffman literal can take nine bits. Allow one extra
            // bit per byte and 64 bytes for block headers and padding, while
            // still bounding the input even for a stream of empty blocks.
            let wire_limit = if compressed {
                max.saturating_add(max / 8).saturating_add(64)
            } else {
                max
            };
            if len > wire_limit.saturating_sub(used) as u64 {
                return Err(ProtocolError::new(1009, "message too large"));
            }
            let payload_start = mask_start + if self.masked { 4 } else { 0 };
            if !fill(&mut self.header, payload_start, input)
                || !fill(&mut self.payload, len as usize, input)
            {
                return Ok(None);
            }
            let mut data = core::mem::take(&mut self.payload);
            if self.masked {
                unmask(&mut data, *self.header.last_chunk().unwrap());
            }
            self.header.clear();
            match opcode {
                OPCODE_CLOSE => {
                    validate_close(&data)?;
                    return Ok(Some(Message::Close(data)));
                }
                OPCODE_PING => return Ok(Some(Message::Ping(data))),
                OPCODE_PONG => return Ok(Some(Message::Pong(data))),
                0 => {
                    let (message, _) = self.fragmented.as_mut().unwrap();
                    message.extend_from_slice(&data);
                    if !fin {
                        continue;
                    }
                    data = self.fragmented.take().unwrap().0;
                }
                _ if !fin => {
                    self.fragmented = Some((data, compressed));
                    continue;
                }
                _ => {}
            }
            if compressed {
                let inflater = self.inflater.as_mut().unwrap();
                data = inflater.inflate(&data, max).map_err(|error| match error {
                    InflateError::TooLarge => ProtocolError::new(1009, "message too large"),
                    InflateError::Invalid => ProtocolError::new(1007, "invalid compressed data"),
                })?;
            }
            let text =
                String::from_utf8(data).map_err(|_| ProtocolError::new(1007, "invalid UTF-8"))?;
            return Ok(Some(Message::Text(text)));
        }
    }
}

/// What an open connection asks of its caller, for either role.
pub(crate) enum Event {
    /// A text message for the Nostr layer.
    Text(String),
    /// Write these bytes (a Pong) and continue.
    Write(Vec<u8>),
    /// A Pong with its payload, for matching against a Ping sent earlier.
    Pong(Vec<u8>),
    /// Write these bytes (a Close echo, or nothing after our own Close) and close.
    WriteAndClose(Vec<u8>),
    /// Write the Close frame, or nothing after our own Close, and close.
    Failed(ProtocolError, Vec<u8>),
}

impl Event {
    /// Whether the connection ends after this event.
    pub(crate) fn ends(&self) -> bool {
        matches!(self, Self::WriteAndClose(_) | Self::Failed(..))
    }
}

/// The open phase of a connection: frames in, control replies out with this
/// role's framer.
pub(crate) struct Session {
    frames: Frames,
    framer: Framer,
    close_sent: bool,
}

impl Session {
    /// A session whose peer must mask exactly when this side does not.
    /// `inflate` is present when permessage-deflate was agreed, and true when
    /// later incoming messages may refer to earlier ones.
    pub(crate) fn new(framer: Framer, inflate: Option<bool>) -> Self {
        Self {
            frames: Frames {
                masked: !framer.masks(),
                header: Vec::new(),
                payload: Vec::new(),
                fragmented: None,
                inflater: inflate.map(Inflater::new),
            },
            framer,
            close_sent: false,
        }
    }

    pub(crate) fn receive(&mut self, input: &mut &[u8], max: usize) -> Option<Event> {
        Some(match self.frames.receive(input, max) {
            Ok(None) => return None,
            Ok(Some(Message::Text(text))) => Event::Text(text),
            Ok(Some(Message::Ping(payload))) => Event::Write(
                self.framer
                    .control(OPCODE_PONG, &payload)
                    .expect("validated Ping payload"),
            ),
            Ok(Some(Message::Pong(payload))) => Event::Pong(payload),
            Ok(Some(Message::Close(_))) if self.close_sent => Event::WriteAndClose(Vec::new()),
            Ok(Some(Message::Close(payload))) => Event::WriteAndClose(
                self.framer
                    .control(OPCODE_CLOSE, &payload)
                    .expect("validated Close payload"),
            ),
            // A second Close frame would break RFC 6455 section 5.5.1.
            Err(error) if self.close_sent => Event::Failed(error, Vec::new()),
            Err(error) => {
                let bytes = self
                    .framer
                    .control(OPCODE_CLOSE, &error.code.to_be_bytes())
                    .expect("valid error code");
                Event::Failed(error, bytes)
            }
        })
    }

    /// Encode a Close frame and remember it, so the peer's reply is not echoed.
    pub(crate) fn close(&mut self, code: u16, reason: &str) -> Result<Vec<u8>, ProtocolError> {
        if self.close_sent {
            return Err(ProtocolError::new(1002, "close already sent"));
        }
        let frame = self.framer.close(code, reason)?;
        self.close_sent = true;
        Ok(frame)
    }
}
