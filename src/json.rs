use crate::ParseError;
use crate::prelude::*;
use alloc::borrow::Cow;
use core::fmt::Write;

pub(crate) type Result<T> = core::result::Result<T, ParseError>;

/// One JSON value kept as text for an extra member of a
/// [`Filter`](crate::Filter) or [`RelayInformation`](crate::RelayInformation).
///
/// Each value may span up to 32 levels, counting the value itself as level
/// one. Enclosing objects and messages do not count. Values compare as written.
///
/// ```
/// use nostrwire::RawJson;
///
/// let countries = RawJson::new(r#" ["JP", "US"] "#).unwrap();
/// assert_eq!(countries.as_str(), r#"["JP", "US"]"#);
/// for invalid in ["", r#"["JP""#, "1 2", "JP"] {
///     assert!(RawJson::new(invalid).is_err());
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawJson(String);

impl RawJson {
    /// Check that `text` is one JSON value and keep it without surrounding
    /// whitespace. Otherwise return the [`ParseError`] that names the problem.
    pub fn new(text: &str) -> core::result::Result<Self, ParseError> {
        decode(text, Parser::raw)
    }

    /// The JSON text.
    pub fn as_str(&self) -> &str {
        &self.0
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

fn is_special(byte: u8) -> bool {
    matches!(byte, 0..=0x1f | b'"' | b'\\')
}

// Writes the text before the special byte at `i` and the byte's escape, and
// returns where the next plain text starts. A byte that is not special stays
// in the plain text.
fn escape(out: &mut impl Write, text: &str, start: usize, i: usize) -> usize {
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
    out.write_str(&text[start..i]).unwrap();
    if letter == b'u' {
        // NIP-01 says other characters are included verbatim. Escaping the
        // remaining control characters keeps the output valid JSON and
        // matches JSON serializers such as JSON.stringify.
        write!(out, "\\u{byte:04x}").unwrap();
    } else {
        out.write_char('\\').unwrap();
        out.write_char(char::from(letter)).unwrap();
    }
    i + 1
}

pub(crate) fn quote(out: &mut impl Write, text: &str) {
    out.write_char('"').unwrap();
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
    out.write_str(&text[start..]).unwrap();
    out.write_char('"').unwrap();
}

// Escapes the special bytes of words that start at byte `offset` of the text,
// and returns where the next plain text starts.
fn escape_words(
    out: &mut impl Write,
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

    // The text that is not read yet.
    pub(crate) fn rest(&self) -> &'a str {
        self.rest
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
            return Err(self.wrong_type("a string"));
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

    // The error for a value that is not `expected`, or a syntax error when
    // no JSON value starts here.
    fn wrong_type(&self, expected: &'static str) -> ParseError {
        match self.peek(0) {
            Some(b'"' | b'[' | b'{' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n') => {
                ParseError::WrongType(expected)
            }
            _ => ParseError::Json("invalid JSON value"),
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

    pub(crate) fn number(&mut self) -> Result<&'a str> {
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
        Ok(&start[..start.len() - self.rest.len()])
    }

    // An integer, with a number of exactly `DIGITS` digits, the usual width of
    // the field, converted without the grammar.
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
        if !matches!(bytes.first(), Some(b'-' | b'0'..=b'9')) {
            return Err(self.wrong_type("an integer"));
        }
        self.number()?
            .parse()
            .map_err(|_| ParseError::InvalidInteger)
    }

    pub(crate) fn boolean(&mut self) -> Result<bool> {
        if self.take("true") {
            Ok(true)
        } else if self.take("false") {
            Ok(false)
        } else {
            Err(self.wrong_type("a boolean"))
        }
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
            return Err(self.wrong_type("an array"));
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
            return Err(self.wrong_type("an object"));
        }
        self.sequence("}", |p| {
            // A key that is not a string is a syntax error, where a value
            // that is not a string has the wrong type.
            if p.peek(0) != Some(b'"') {
                return Err(ParseError::Json("expected a JSON string"));
            }
            let key = key(p)?;
            p.space();
            if !p.take(":") {
                return Err(ParseError::Json("expected a colon"));
            }
            p.space();
            field(p, key)
        })
    }

    // Checks a value, nested at `depth`, without decoding it. Its objects may
    // repeat a member name, since nothing reads them.
    pub(crate) fn skip_value(&mut self, depth: u8) -> Result<()> {
        if depth > 32 {
            return Err(ParseError::Json("nesting limit exceeded"));
        }
        self.space();
        match self.rest.as_bytes().first() {
            Some(b'"') => self.read_string::<false>().map(drop),
            Some(b'[') => self.array(|p| p.skip_value(depth + 1)),
            Some(b'{') => self.object(Self::read_string::<false>, |p, _| p.skip_value(depth + 1)),
            Some(b'-' | b'0'..=b'9') => self.number().map(drop),
            _ if self.take("null") || self.take("false") || self.take("true") => Ok(()),
            _ => Err(ParseError::Json("invalid JSON value")),
        }
    }

    // Count levels from the extra value wherever it appears.
    pub(crate) fn raw(&mut self) -> Result<RawJson> {
        let start = self.rest;
        self.skip_value(1)?;
        Ok(RawJson(start[..start.len() - self.rest.len()].to_owned()))
    }

    // Reads a value nested at `depth` with `read`, for the fields that a spec
    // has readers ignore when malformed. A value that is JSON but that `read`
    // rejects is checked again from its start as skip_value does, since
    // `read` may have stopped anywhere in it, and reads as None.
    pub(crate) fn lenient<T>(
        &mut self,
        depth: u8,
        read: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<T>> {
        let start = self.rest;
        match read(self) {
            Ok(value) => Ok(Some(value)),
            Err(ParseError::Json(reason)) => Err(ParseError::Json(reason)),
            Err(_) => {
                self.rest = start;
                self.skip_value(depth).map(|()| None)
            }
        }
    }

    // The elements of an array, each read with `element`.
    pub(crate) fn collect<T, C: Default + Extend<T>>(
        &mut self,
        mut element: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<C> {
        let mut items = C::default();
        self.array(|p| {
            items.extend([element(p)?]);
            Ok(())
        })?;
        Ok(items)
    }
}

// Decodes `text`, one JSON value, with `read`.
pub(crate) fn decode<'a, T>(
    text: &'a str,
    read: impl FnOnce(&mut Parser<'a>) -> Result<T>,
) -> Result<T> {
    let mut parser = Parser::new(text);
    parser.space();
    let value = read(&mut parser)?;
    parser.end()?;
    Ok(value)
}

pub(crate) const DUPLICATE: ParseError = ParseError::Json("duplicate object key");

// The members of an object that a decoder reads, by index, as it reads them.
// A second one with the same index is a repeated member, rejected because
// JSON does not say which value counts. Repeats of skipped members pass.
#[derive(Default)]
pub(crate) struct Seen(u64);

impl Seen {
    pub(crate) fn insert(&mut self, member: u32) -> Result<()> {
        let bit = 1 << member;
        if self.0 & bit != 0 {
            return Err(DUPLICATE);
        }
        self.0 |= bit;
        Ok(())
    }

    // Stores the value of member `index`, read with `read` unless the member
    // was read before.
    pub(crate) fn set<T>(
        &mut self,
        index: u32,
        field: &mut T,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<()> {
        self.insert(index)?;
        *field = read()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_roundtrip() {
        let input = r#""日本語\ud83d\ude80と\/\b\f\n\r\t\u0001\\\"終""#;
        let decoded = Parser::new(input).string().unwrap();
        assert_eq!(decoded, "日本語🚀と/\u{8}\u{c}\n\r\t\x01\\\"終");
        let mut encoded = String::new();
        quote(&mut encoded, &decoded);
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
        let check = |text: &str| decode(text, |p| p.skip_value(0));
        for text in [
            "[0,]",
            "[,0]",
            r#"{"k":1,}"#,
            "{1:2}",
            "01",
            "1.",
            "1e+",
            "[1] true",
            r#""\ud800""#,
            r#""\udc00""#,
            r#""\ud800\u0041""#,
            "\"line\n\"",
        ] {
            assert!(check(text).is_err(), "{text}");
        }
        // Values nest 32 levels below the top one.
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(check(&nested(33)), Ok(()));
        assert!(check(&nested(34)).is_err());
    }
}
