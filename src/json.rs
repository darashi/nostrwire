use crate::ParseError;
use crate::prelude::*;
use alloc::{borrow::Cow, collections::BTreeMap};
use core::fmt::Write;

pub(crate) type Result<T> = core::result::Result<T, ParseError>;

#[derive(Debug)]
pub(crate) enum Value<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    String(Cow<'a, str>),
    Array(Vec<Self>),
    Object(BTreeMap<Cow<'a, str>, Self>),
}

impl<'a> Value<'a> {
    pub(crate) fn string(&self) -> Result<&str> {
        match self {
            Self::String(s) => Ok(s),
            _ => Err(ParseError::WrongType("a string")),
        }
    }

    pub(crate) fn boolean(&self) -> Result<bool> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(ParseError::WrongType("a boolean")),
        }
    }

    pub(crate) fn array(&self) -> Result<&[Self]> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(ParseError::WrongType("an array")),
        }
    }

    pub(crate) fn object(&self) -> Result<&BTreeMap<Cow<'a, str>, Self>> {
        match self {
            Self::Object(o) => Ok(o),
            _ => Err(ParseError::WrongType("an object")),
        }
    }

    pub(crate) fn integer<T: core::str::FromStr>(&self) -> Result<T> {
        match self {
            Self::Number(s) => s.parse().map_err(|_| ParseError::InvalidInteger),
            _ => Err(ParseError::WrongType("an integer")),
        }
    }
}

// Flags the special bytes of eight little-endian bytes: control characters,
// quotes and backslashes. Subtracting sets the high bit of a byte below the
// subtrahend, and bytes that had it set already are not special. A borrow can
// raise a wrong flag only above a correct one, so the lowest flag marks the
// first special byte.
fn special_bytes(word: u64) -> u64 {
    const ONES: u64 = u64::MAX / 255;
    let below_space = word.wrapping_sub(ONES * 0x20);
    let quote = (word ^ (ONES * u64::from(b'"'))).wrapping_sub(ONES);
    let backslash = (word ^ (ONES * u64::from(b'\\'))).wrapping_sub(ONES);
    (below_space | quote | backslash) & !word & ONES << 7
}

// Whether 64 bytes hold a special byte. Byte comparisons vectorize where the
// target has SIMD; without it, each word tests eight bytes at once.
fn block_has_special(block: &[u8; 64]) -> bool {
    if crate::SIMD {
        // Non-short-circuiting operators: with matches! or ||, LLVM does not
        // vectorize the loop, and scanning gets about twice as slow.
        block.iter().fold(false, |found, &byte| {
            found | (byte < 0x20) | (byte == b'"') | (byte == b'\\')
        })
    } else {
        block_has_special_by_words(block)
    }
}

// The fallback of block_has_special, a separate function so that tests reach
// it on every target.
fn block_has_special_by_words(block: &[u8; 64]) -> bool {
    let (words, _) = block.as_chunks::<8>();
    words.iter().fold(0, |flags, word| {
        flags | special_bytes(u64::from_le_bytes(*word))
    }) != 0
}

// Each special byte is ASCII, so the split is always on a UTF-8 boundary.
fn split_plain(text: &str) -> (&str, &str) {
    let bytes = text.as_bytes();
    let mut tail = bytes;
    if let Some((first, rest)) = tail.split_first_chunk::<8>() {
        let flags = special_bytes(u64::from_le_bytes(*first));
        if flags != 0 {
            return text.split_at(flags.trailing_zeros() as usize / 8);
        }
        tail = rest;
        // Most strings end in the first word. Skip longer runs in blocks.
        while let Some((block, rest)) = tail.split_first_chunk::<64>() {
            if block_has_special(block) {
                break;
            }
            tail = rest;
        }
    }
    while let Some((word, rest)) = tail.split_first_chunk::<8>() {
        let flags = special_bytes(u64::from_le_bytes(*word));
        if flags != 0 {
            return text.split_at(bytes.len() - tail.len() + flags.trailing_zeros() as usize / 8);
        }
        tail = rest;
    }
    let end = tail
        .iter()
        .position(|&byte| is_special(byte))
        .unwrap_or(tail.len());
    text.split_at(bytes.len() - tail.len() + end)
}

/// The elements of a top-level JSON array as written, without surrounding
/// whitespace. It tracks strings and nesting only, so call it on text that
/// parsed. None when the text is not an array.
pub(crate) fn array_elements(text: &str) -> Option<Vec<&str>> {
    let body = text.trim_matches([' ', '\n', '\r', '\t']);
    let body = body.strip_prefix('[')?.strip_suffix(']')?;
    let mut elements = Vec::new();
    let (mut depth, mut in_string, mut escaped, mut start) = (0usize, false, false, 0);
    for (i, byte) in body.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            _ if in_string => {}
            b'[' | b'{' => depth += 1,
            b']' | b'}' => depth = depth.checked_sub(1)?,
            b',' if depth == 0 => {
                elements.push(&body[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    elements.push(&body[start..]);
    let elements: Vec<_> = elements
        .into_iter()
        .map(|element| element.trim_matches([' ', '\n', '\r', '\t']))
        .collect();
    if elements == [""] {
        return Some(Vec::new());
    }
    Some(elements)
}

fn is_special(byte: u8) -> bool {
    matches!(byte, 0..=0x1f | b'"' | b'\\')
}

// Writes the text before the special byte at `i` and the byte's escape, and
// returns where the next plain text starts. A byte that is not special stays
// in the plain text.
fn escape(out: &mut String, text: &str, start: usize, i: usize) -> usize {
    let byte = text.as_bytes()[i];
    let letter = match byte {
        b'"' | b'\\' => byte,
        0x08 => b'b',
        0x0c => b'f',
        b'\n' => b'n',
        b'\r' => b'r',
        b'\t' => b't',
        0..=0x1f => b'u',
        _ => return start,
    };
    out.push_str(&text[start..i]);
    if letter == b'u' {
        // NIP-01 says other characters are included verbatim. Escaping the
        // remaining control characters keeps the output valid JSON and
        // matches JSON serializers such as JSON.stringify.
        write!(out, "\\u{byte:04x}").unwrap();
    } else {
        out.push('\\');
        out.push(char::from(letter));
    }
    i + 1
}

pub(crate) fn quote(out: &mut String, text: &str) {
    out.push('"');
    // Each special byte is ASCII, so the slices between them are UTF-8.
    let mut start = 0;
    let (blocks, rest) = text.as_bytes().as_chunks::<64>();
    for (index, block) in blocks.iter().enumerate() {
        if block_has_special(block) {
            start = escape_words(out, text, start, 64 * index, block.as_chunks::<8>().0);
        }
    }
    let (words, tail) = rest.as_chunks::<8>();
    start = escape_words(out, text, start, text.len() - rest.len(), words);
    let offset = text.len() - tail.len();
    for (i, &byte) in tail.iter().enumerate() {
        if is_special(byte) {
            start = escape(out, text, start, offset + i);
        }
    }
    out.push_str(&text[start..]);
    out.push('"');
}

// Escapes the special bytes of words that start at byte `offset` of the text,
// and returns where the next plain text starts.
fn escape_words(
    out: &mut String,
    text: &str,
    mut start: usize,
    offset: usize,
    words: &[[u8; 8]],
) -> usize {
    for (index, word) in words.iter().enumerate() {
        // Flags above the lowest can be wrong, and escape skips those bytes.
        let mut flags = special_bytes(u64::from_le_bytes(*word));
        while flags != 0 {
            let i = offset + 8 * index + flags.trailing_zeros() as usize / 8;
            start = escape(out, text, start, i);
            flags &= flags - 1;
        }
    }
    start
}

pub(crate) struct Parser<'a> {
    rest: &'a str,
}

impl<'a> Parser<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self { rest: text }
    }

    // Whitespace, then the end of the text.
    pub(crate) fn end(&mut self) -> Result<()> {
        self.space();
        if !self.rest.is_empty() {
            return Err(ParseError::Json("trailing characters"));
        }
        Ok(())
    }

    pub(crate) fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    // The byte at `offset` of the rest of the text.
    pub(crate) fn peek(&self, offset: usize) -> Option<u8> {
        self.rest.as_bytes().get(offset).copied()
    }

    // Takes `text` in quotes, written without escapes.
    pub(crate) fn take_quoted(&mut self, text: &str) -> bool {
        let token = self.rest.as_bytes().get(..text.len() + 2);
        if let Some([b'"', inner @ .., b'"']) = token
            && inner == text.as_bytes()
        {
            self.rest = &self.rest[text.len() + 2..];
            return true;
        }
        false
    }

    // Takes the `len` bytes between quotes at the start of the text, without
    // checking them. The caller must reject anything but plain characters.
    pub(crate) fn take_raw_string(&mut self, len: usize) -> Option<&'a str> {
        let inner = self.rest.strip_prefix('"')?.get(..len)?;
        if self.rest.as_bytes().get(len + 1) != Some(&b'"') {
            return None;
        }
        self.rest = &self.rest[len + 2..];
        Some(inner)
    }

    pub(crate) fn space(&mut self) {
        // Compact JSON puts most tokens right after the one before.
        if self.peek(0).is_some_and(|byte| byte > b' ') {
            return;
        }
        let n = self
            .rest
            .bytes()
            .take_while(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
            .count();
        self.rest = &self.rest[n..];
    }

    fn next(&mut self) -> Result<char> {
        let c = self
            .rest
            .chars()
            .next()
            .ok_or(ParseError::Json("unexpected end of JSON"))?;
        self.rest = &self.rest[c.len_utf8()..];
        Ok(c)
    }

    fn hex4(&mut self) -> Result<u32> {
        if let Some(digits) = self.rest.as_bytes().first_chunk::<4>() {
            let [a, b, c, d] = digits.map(|byte| char::from(byte).to_digit(16).unwrap_or(16));
            if a | b | c | d < 16 {
                self.rest = &self.rest[4..];
                return Ok(a << 12 | b << 8 | c << 4 | d);
            }
        }
        // Character by character, for the error.
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16
                + self
                    .next()?
                    .to_digit(16)
                    .ok_or(ParseError::Json("invalid Unicode escape"))?;
        }
        Ok(n)
    }

    // Called from both kinds of string reading, it is otherwise no longer
    // inlined, and text dense with escapes reads about 15% slower.
    #[inline(always)]
    fn escape(&mut self) -> Result<char> {
        let letter = match self.rest.as_bytes().first() {
            Some(&byte) if byte.is_ascii() => byte,
            Some(_) => return Err(ParseError::Json("invalid string escape")),
            None => return Err(ParseError::Json("unexpected end of JSON")),
        };
        self.rest = &self.rest[1..];
        Ok(match letter {
            b'"' | b'\\' | b'/' => char::from(letter),
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let mut scalar = self.hex4()?;
                if (0xd800..=0xdbff).contains(&scalar) {
                    if !self.take("\\u") {
                        return Err(ParseError::Json("missing low surrogate"));
                    }
                    let low = self.hex4()?;
                    if !(0xdc00..=0xdfff).contains(&low) {
                        return Err(ParseError::Json("invalid low surrogate"));
                    }
                    scalar = 0x10000 + ((scalar - 0xd800) << 10) + low - 0xdc00;
                }
                char::from_u32(scalar).ok_or(ParseError::Json("invalid Unicode scalar"))?
            }
            _ => return Err(ParseError::Json("invalid string escape")),
        })
    }

    // string, taking a plain string of exactly 64 bytes, such as a key or
    // event ID in a tag, in one block test.
    pub(crate) fn string_of_64(&mut self) -> Result<Cow<'a, str>> {
        if let Some(body) = self.rest.strip_prefix('"')
            && let Some((block, [b'"', ..])) = body.as_bytes().split_first_chunk::<64>()
            && !block_has_special(block)
        {
            self.rest = &body[65..];
            return Ok(Cow::Borrowed(&body[..64]));
        }
        self.string()
    }

    // string, taking a plain string of one byte, such as a tag name, at once.
    pub(crate) fn short_string(&mut self) -> Result<Cow<'a, str>> {
        if let [b'"', byte, b'"', ..] = *self.rest.as_bytes()
            && byte >= 0x20
            && byte != b'"'
            && byte != b'\\'
            && byte.is_ascii()
        {
            let text = &self.rest[1..2];
            self.rest = &self.rest[3..];
            return Ok(Cow::Borrowed(text));
        }
        self.string()
    }

    pub(crate) fn string(&mut self) -> Result<Cow<'a, str>> {
        self.read_string::<true>()
    }

    // A string, decoded only with DECODE and otherwise checked the same.
    fn read_string<const DECODE: bool>(&mut self) -> Result<Cow<'a, str>> {
        if !self.take("\"") {
            return Err(ParseError::Json("expected a JSON string"));
        }
        let (plain, rest) = split_plain(self.rest);
        self.rest = rest;
        let mut out = Cow::Borrowed(plain);
        if DECODE {
            while self.take("\\") {
                let decoded = out.to_mut();
                decoded.push(self.escape()?);
                // Escapes often run together, as in \u escaped text.
                if !self.rest.starts_with(['\\', '"']) {
                    let (plain, rest) = split_plain(self.rest);
                    decoded.push_str(plain);
                    self.rest = rest;
                }
            }
        } else {
            while self.take("\\") {
                self.escape()?;
                self.rest = split_plain(self.rest).1;
            }
        }
        match self.next()? {
            '"' => Ok(out),
            _ => Err(ParseError::Json("unescaped control character")),
        }
    }

    fn digits(&mut self) -> Result<()> {
        let n = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return Err(ParseError::Json("expected digits"));
        }
        self.rest = &self.rest[n..];
        Ok(())
    }

    pub(crate) fn number(&mut self) -> Result<Value<'a>> {
        let start = self.rest;
        self.take("-");
        if !self.take("0") {
            self.digits()?;
        }
        if self.take(".") {
            self.digits()?;
        }
        if self.take("e") || self.take("E") {
            if !self.take("-") {
                self.take("+");
            }
            self.digits()?;
        }
        Ok(Value::Number(&start[..start.len() - self.rest.len()]))
    }

    // number and then Value::integer, with a number of exactly `DIGITS`
    // digits, the usual width of the field, converted without the grammar.
    pub(crate) fn integer<T: core::str::FromStr, const DIGITS: usize>(&mut self) -> Result<T> {
        let bytes = self.rest.as_bytes();
        if let Some(b',' | b'}' | b' ' | b'\n' | b'\r' | b'\t') = bytes.get(DIGITS)
            && bytes[0].is_ascii_digit()
            && (DIGITS == 1 || bytes[0] != b'0')
            && let Ok(value) = self.rest[..DIGITS].parse()
        {
            self.rest = &self.rest[DIGITS..];
            return Ok(value);
        }
        self.number()?.integer()
    }

    fn sequence(&mut self, end: &str, mut item: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.space();
        if self.take(end) {
            return Ok(());
        }
        loop {
            item(self)?;
            self.space();
            if self.take(end) {
                return Ok(());
            }
            if !self.take(",") {
                return Err(ParseError::Json("expected a comma"));
            }
            self.space();
        }
    }

    // Calls `element` at the start of each element of an array, which must
    // consume it.
    pub(crate) fn array(&mut self, element: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        if !self.take("[") {
            return Err(ParseError::Json("expected an array"));
        }
        self.sequence("]", element)
    }

    // Calls `field` with each key of an object, read by `key`, and the parser
    // at the start of its value, which it must consume.
    pub(crate) fn object(
        &mut self,
        key: impl Fn(&mut Self) -> Result<Cow<'a, str>>,
        mut field: impl FnMut(&mut Self, Cow<'a, str>) -> Result<()>,
    ) -> Result<()> {
        if !self.take("{") {
            return Err(ParseError::Json("expected an object"));
        }
        self.sequence("}", |p| {
            let key = key(p)?;
            p.space();
            if !p.take(":") {
                return Err(ParseError::Json("expected a colon"));
            }
            p.space();
            field(p, key)
        })
    }

    // Checks a value as value does, without building it. Objects of more than
    // eight members fail too, for value to decide.
    pub(crate) fn skip_value(&mut self, depth: u8) -> Result<()> {
        if depth > 32 {
            return Err(ParseError::Json("nesting limit exceeded"));
        }
        self.space();
        match self.rest.as_bytes().first() {
            Some(b'"') => self.read_string::<false>().map(drop),
            Some(b'[') => self.array(|p| p.skip_value(depth + 1)),
            Some(b'{') => {
                let mut keys = Vec::new();
                self.object(Self::string, |p, key| {
                    if keys.len() == 8 || keys.contains(&key) {
                        return Err(ParseError::Json("object to check in a tree"));
                    }
                    keys.push(key);
                    p.skip_value(depth + 1)
                })
            }
            _ => self.value(depth).map(drop),
        }
    }

    // A value, as value reads it, and its text as written.
    fn value_and_text(&mut self, depth: u8) -> Result<(Value<'a>, &'a str)> {
        self.space();
        let start = self.rest;
        let value = self.value(depth)?;
        Ok((value, &start[..start.len() - self.rest.len()]))
    }

    pub(crate) fn value(&mut self, depth: u8) -> Result<Value<'a>> {
        if depth > 32 {
            return Err(ParseError::Json("nesting limit exceeded"));
        }
        self.space();
        match self.rest.as_bytes().first() {
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => {
                let mut elements = Vec::new();
                self.array(|p| {
                    elements.push(p.value(depth + 1)?);
                    Ok(())
                })?;
                Ok(Value::Array(elements))
            }
            Some(b'{') => {
                let mut fields = BTreeMap::new();
                self.object(Self::string, |p, key| {
                    if fields.insert(key, p.value(depth + 1)?).is_some() {
                        return Err(ParseError::Json("duplicate object key"));
                    }
                    Ok(())
                })?;
                Ok(Value::Object(fields))
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ if self.take("null") => Ok(Value::Null),
            _ if self.take("false") => Ok(Value::Bool(false)),
            _ if self.take("true") => Ok(Value::Bool(true)),
            _ => Err(ParseError::Json("invalid JSON value")),
        }
    }
}

pub(crate) fn parse(input: &str) -> Result<Value<'_>> {
    let mut parser = Parser::new(input);
    let value = parser.value(0)?;
    parser.end()?;
    Ok(value)
}

/// Object members by name, each value with its text as written.
pub(crate) type Members<'a> = BTreeMap<Cow<'a, str>, (Value<'a>, &'a str)>;

/// The members of a top-level JSON object, for callers that keep some of them
/// as text. It accepts and rejects what [`parse`] does for an object.
pub(crate) fn members(input: &str) -> Result<Members<'_>> {
    let mut parser = Parser::new(input);
    let mut members = BTreeMap::new();
    parser.space();
    parser.object(Parser::string, |p, name| {
        if members.insert(name, p.value_and_text(1)?).is_some() {
            return Err(ParseError::Json("duplicate object key"));
        }
        Ok(())
    })?;
    parser.end()?;
    Ok(members)
}

/// One JSON value without surrounding whitespace, checked as the value of a
/// member that [`members`] reads, so nested one level deeper than alone.
pub(crate) fn member_text(input: &str) -> Result<&str> {
    let mut parser = Parser::new(input);
    let (_, text) = parser.value_and_text(1)?;
    parser.end()?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_roundtrip() {
        let input = r#""日本語\ud83d\ude80と\/\b\f\n\r\t\u0001\\\"終""#;
        let decoded = parse(input).unwrap();
        assert_eq!(
            decoded.string().unwrap(),
            "日本語🚀と/\u{8}\u{c}\n\r\t\x01\\\"終"
        );
        let mut encoded = String::new();
        quote(&mut encoded, decoded.string().unwrap());
        assert_eq!(encoded, r#""日本語🚀と/\b\f\n\r\t\u0001\\\"終""#);
    }

    // Every ASCII character and two Unicode spaces before JSON whitespace, as
    // in nostrjson.
    #[test]
    fn space_takes_only_json_whitespace() {
        for c in (0..=127).map(char::from).chain(['\u{a0}', '\u{3000}']) {
            let input = format!("{c} \t\r\n]");
            let mut parser = Parser::new(&input);
            parser.space();
            let expected = match c {
                ' ' | '\t' | '\r' | '\n' => "]",
                _ => &input,
            };
            assert_eq!(parser.rest, expected, "{c:?}");
        }
    }

    // Multibyte characters whose bytes differ from a special byte only in the
    // high bit, around special bytes at every offset within an 8-byte word.
    #[test]
    fn split_plain_stops_at_the_first_special_byte() {
        let pool = [
            'a', ' ', '\u{7f}', '¢', 'Ü', 'é', '日', '🚀', '\0', '\u{1f}', '\n', '"', '\\',
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..50_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // Long enough to cross 64-byte blocks.
            let len = state as usize % 200;
            let text: String = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    // Mostly plain characters, so runs cross word and block
                    // boundaries.
                    pool[state as usize % if state & 127 == 0 { pool.len() } else { 8 }]
                })
                .collect();
            let expected = text
                .bytes()
                .position(|b| matches!(b, 0..=0x1f | b'"' | b'\\'))
                .unwrap_or(text.len());
            assert_eq!(split_plain(&text).0.len(), expected, "{text:?}");
        }
    }

    // The quoting before it scanned words: copy up to the first special byte,
    // then escape character by character.
    fn reference_quote(text: &str) -> String {
        let mut out = String::from('"');
        let (plain, rest) = split_plain(text);
        out.push_str(plain);
        for c in rest.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\0'..='\u{1f}' => write!(out, "\\u{:04x}", c as u32).unwrap(),
                _ => out.push(c),
            }
        }
        out.push('"');
        out
    }

    // Strings of 62 to 66 bytes, with a special byte or a quote in or right
    // after the first 64, read the same way and end at the same place.
    #[test]
    fn strings_of_64_read_as_strings() {
        let plain = "0123456789abcdef".repeat(5);
        for len in 62..=66 {
            for at in [None, Some(0), Some(31), Some(63), Some(64)] {
                for special in ["\\n", "\\\"", "\"", "é"] {
                    let mut text = plain[..len].to_owned();
                    if let Some(at) = at.filter(|&at| at < len) {
                        text.replace_range(at..at + 1, special);
                    }
                    let input = format!("\"{text}\",\"x\"]");
                    let (mut fast, mut general) = (Parser::new(&input), Parser::new(&input));
                    assert_eq!(fast.string_of_64(), general.string(), "{input}");
                    assert_eq!(fast.rest, general.rest, "{input}");
                }
            }
        }
    }

    // Every byte value at every position of a block of spaces or of 0xff,
    // through both block tests, as in nostrjson.
    #[test]
    fn block_tests_find_every_special_byte() {
        for fill in [b' ', 0xff] {
            let mut block = [fill; 64];
            for position in 0..64 {
                for byte in 0..=u8::MAX {
                    block[position] = byte;
                    let expected = is_special(byte);
                    assert_eq!(block_has_special(&block), expected, "{position}: {byte}");
                    assert_eq!(
                        block_has_special_by_words(&block),
                        expected,
                        "{position}: {byte}"
                    );
                }
                block[position] = fill;
            }
        }
    }

    // Every control character, and the bytes a borrow can wrongly flag right
    // after a special byte (space, '#' and ']'), at every offset in a word.
    #[test]
    fn quote_matches_the_reference() {
        let pool: Vec<char> = (0..0x20)
            .filter_map(char::from_u32)
            .chain([
                '"', '\\', ' ', '#', ']', 'a', '\u{7f}', '¢', 'é', '日', '🚀',
            ])
            .collect();
        let mut state = 0x1234_5678_9abc_def1u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as usize
        };
        let plain = pool.len() - 5;
        for round in 0..100_000 {
            // Every other text is long and mostly plain, so some 64-byte
            // blocks hold no special byte.
            let text: String = if round % 2 == 0 {
                (0..next() % 40)
                    .map(|_| pool[next() % pool.len()])
                    .collect()
            } else {
                (0..next() % 200)
                    .map(|_| match next() % 64 {
                        0 => pool[next() % pool.len()],
                        n => pool[plain + n % 5],
                    })
                    .collect()
            };
            let mut quoted = String::new();
            quote(&mut quoted, &text);
            assert_eq!(quoted, reference_quote(&text), "{text:?}");
        }
    }

    #[test]
    fn rejects_invalid_json() {
        for text in [
            "[0,]",
            "[,0]",
            r#"{"k":1,"k":2}"#,
            r#"{"k":1,"\u006b":2}"#,
            "01",
            "1.",
            "1e+",
            "[1] true",
            r#""\ud800""#,
            r#""\udc00""#,
            r#""\ud800\u0041""#,
            "\"line\n\"",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse(&"[".repeat(100)).is_err());
    }
}
