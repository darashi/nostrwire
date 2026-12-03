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

// Each special byte is ASCII, so the split is always on a UTF-8 boundary.
fn split_plain(text: &str) -> (&str, &str) {
    let end = text
        .bytes()
        .position(|b| matches!(b, 0..=0x1f | b'"' | b'\\'))
        .unwrap_or(text.len());
    text.split_at(end)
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

pub(crate) fn quote(out: &mut String, text: &str) {
    out.push('"');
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
            // NIP-01 says other characters are included verbatim. Escaping the
            // remaining control characters keeps the output valid JSON and
            // matches JSON serializers such as JSON.stringify.
            '\0'..='\u{1f}' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    rest: &'a str,
}

impl<'a> Parser<'a> {
    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\n', '\r', '\t']);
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

    fn escape(&mut self) -> Result<char> {
        Ok(match self.next()? {
            c @ ('"' | '\\' | '/') => c,
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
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

    fn string(&mut self) -> Result<Cow<'a, str>> {
        if !self.take("\"") {
            return Err(ParseError::Json("expected a JSON string"));
        }
        let (plain, rest) = split_plain(self.rest);
        self.rest = rest;
        let mut out = Cow::Borrowed(plain);
        while self.take("\\") {
            let decoded = out.to_mut();
            decoded.push(self.escape()?);
            let (plain, rest) = split_plain(self.rest);
            decoded.push_str(plain);
            self.rest = rest;
        }
        match self.next()? {
            '"' => Ok(out),
            _ => Err(ParseError::Json("unescaped control character")),
        }
    }

    fn digits(&mut self) -> Result<()> {
        let rest = self.rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == self.rest.len() {
            return Err(ParseError::Json("expected digits"));
        }
        self.rest = rest;
        Ok(())
    }

    fn number(&mut self) -> Result<Value<'a>> {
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

    fn value(&mut self, depth: u8) -> Result<Value<'a>> {
        if depth > 32 {
            return Err(ParseError::Json("JSON nesting limit exceeded"));
        }
        self.space();
        match self.rest.as_bytes().first() {
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => {
                self.take("[");
                let mut elements = Vec::new();
                self.sequence("]", |p| {
                    elements.push(p.value(depth + 1)?);
                    Ok(())
                })?;
                Ok(Value::Array(elements))
            }
            Some(b'{') => {
                self.take("{");
                let mut fields = BTreeMap::new();
                self.sequence("}", |p| {
                    let key = p.string()?;
                    p.space();
                    if !p.take(":") {
                        return Err(ParseError::Json("expected a colon"));
                    }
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
    let mut parser = Parser { rest: input };
    let value = parser.value(0)?;
    parser.space();
    if !parser.rest.is_empty() {
        return Err(ParseError::Json("trailing characters"));
    }
    Ok(value)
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
