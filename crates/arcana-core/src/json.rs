//! Strict JSON reader and the canonical compact writer.
//!
//! The reader keeps duplicate keys and unpaired surrogates visible instead of failing on them, so
//! that one malformed queue entry can be isolated from its siblings.

use std::collections::BTreeSet;

pub type Object = Vec<(String, Value)>;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Always within the `i64`/`u64` range.
    Int(i128),
    /// A finite non-integer number. No contract carries one, so its value is not kept.
    Float,
    Str(String),
    /// A string holding an unpaired escaped UTF-16 surrogate.
    BadStr,
    Array(Vec<Value>),
    Object(Object),
}

impl Value {
    pub fn str(s: impl Into<String>) -> Self {
        Value::Str(s.into())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    /// No duplicate keys and no unpaired surrogates at any level.
    pub fn is_strict(&self) -> bool {
        match self {
            Value::BadStr => false,
            Value::Array(items) => items.iter().all(Value::is_strict),
            Value::Object(o) => unique_keys(o) && o.iter().all(|(_, v)| v.is_strict()),
            _ => true,
        }
    }
}

pub fn get<'a>(object: &'a Object, key: &str) -> Option<&'a Value> {
    object.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub fn unique_keys(object: &Object) -> bool {
    let mut seen = BTreeSet::new();
    object.iter().all(|(k, _)| seen.insert(k.as_str()))
}

/// Parses one JSON document whose container nesting is at most `max_depth` (root counts as 1).
pub fn parse(input: &[u8], max_depth: usize) -> Option<Value> {
    let text = std::str::from_utf8(input).ok()?;
    let mut p = Parser { text, pos: 0 };
    p.whitespace();
    let value = p.value(max_depth)?;
    p.whitespace();
    (p.pos == text.len()).then_some(value)
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn eat(&mut self, literal: &str) -> bool {
        let found = self.text.as_bytes()[self.pos..].starts_with(literal.as_bytes());
        if found {
            self.pos += literal.len();
        }
        found
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        match self.peek()? {
            b'{' => self.object(depth.checked_sub(1)?),
            b'[' => self.array(depth.checked_sub(1)?),
            b'"' => Some(self.string()?.map_or(Value::BadStr, Value::Str)),
            b't' => self.eat("true").then_some(Value::Bool(true)),
            b'f' => self.eat("false").then_some(Value::Bool(false)),
            b'n' => self.eat("null").then_some(Value::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value> {
        self.pos += 1;
        let mut members = Object::new();
        self.whitespace();
        if self.eat("}") {
            return Some(Value::Object(members));
        }
        loop {
            self.whitespace();
            let key = self.string()??;
            self.whitespace();
            if !self.eat(":") {
                return None;
            }
            self.whitespace();
            members.push((key, self.value(depth)?));
            self.whitespace();
            match self.next()? {
                b',' => {}
                b'}' => return Some(Value::Object(members)),
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Value> {
        self.pos += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.eat("]") {
            return Some(Value::Array(items));
        }
        loop {
            self.whitespace();
            items.push(self.value(depth)?);
            self.whitespace();
            match self.next()? {
                b',' => {}
                b']' => return Some(Value::Array(items)),
                _ => return None,
            }
        }
    }

    /// Outer `None`: invalid syntax. Inner `None`: unpaired surrogate.
    fn string(&mut self) -> Option<Option<String>> {
        if !self.eat("\"") {
            return None;
        }
        let mut out = String::new();
        let mut valid = true;
        loop {
            let start = self.pos;
            while matches!(self.peek(), Some(b) if b != b'"' && b != b'\\' && b >= 0x20) {
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            match self.next()? {
                b'"' => return Some(valid.then_some(out)),
                b'\\' => match self.next()? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => match self.unicode_escape()? {
                        Some(c) => out.push(c),
                        None => valid = false,
                    },
                    _ => return None,
                },
                _ => return None,
            }
        }
    }

    fn unicode_escape(&mut self) -> Option<Option<char>> {
        let first = self.hex4()?;
        if (0xD800..0xDC00).contains(&first) {
            let after_first = self.pos;
            if self.eat("\\u") {
                let second = self.hex4()?;
                if (0xDC00..0xE000).contains(&second) {
                    let scalar = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    return Some(char::from_u32(scalar));
                }
                self.pos = after_first;
            }
        }
        Some(char::from_u32(first))
    }

    fn hex4(&mut self) -> Option<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + (self.next()? as char).to_digit(16)?;
        }
        Some(value)
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        (self.pos > start).then_some(())
    }

    fn number(&mut self) -> Option<Value> {
        let start = self.pos;
        self.eat("-");
        if !self.eat("0") {
            self.digits()?;
        }
        let mut integer = true;
        if self.eat(".") {
            integer = false;
            self.digits()?;
        }
        if self.eat("e") || self.eat("E") {
            integer = false;
            let _ = self.eat("+") || self.eat("-");
            self.digits()?;
        }
        let token = &self.text[start..self.pos];
        if integer {
            let n: i128 = token.parse().ok()?;
            (i128::from(i64::MIN)..=i128::from(u64::MAX))
                .contains(&n)
                .then_some(Value::Int(n))
        } else {
            let n: f64 = token.parse().ok()?;
            n.is_finite().then_some(Value::Float)
        }
    }
}

/// Canonical compact JSON: keys in UTF-8 byte order, minimal escaping, no whitespace.
///
/// `Float` and `BadStr` never occur in an outgoing contract and are written as `null`.
pub fn to_canonical(value: &Value) -> String {
    let mut out = String::new();
    write(value, &mut out);
    out
}

fn write(value: &Value, out: &mut String) {
    match value {
        Value::Null | Value::Float | Value::BadStr => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => out.push_str(&i.to_string()),
        Value::Str(s) => write_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut members: Vec<_> = o.iter().collect();
            members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (key, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_str(key, out);
                out.push(':');
                write(item, out);
            }
            out.push('}');
        }
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_canonicalizes() {
        for (input, canonical) in [
            (
                r#" { "b" : 1 , "a" : [ true , null ] } "#,
                r#"{"a":[true,null],"b":1}"#,
            ),
            (r#""\u00e9\ud83d\ude00\/\n""#, "\"é😀/\\u000a\""),
            ("18446744073709551615", "18446744073709551615"),
            ("-9223372036854775808", "-9223372036854775808"),
            (r#""\"\\""#, r#""\"\\""#),
        ] {
            let value = parse(input.as_bytes(), 32).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(to_canonical(&value), canonical);
        }
    }

    #[test]
    fn rejects_invalid_documents() {
        for input in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "01",
            "1.",
            "-",
            "+1",
            "1e",
            "1e999",
            "nul",
            "[1] 2",
            "18446744073709551616",
            "-9223372036854775809",
            "\"\u{1}\"",
            r#""\x""#,
            r#""\u12g4""#,
            r#"{"\ud800":1}"#,
            "'a'",
        ] {
            assert_eq!(parse(input.as_bytes(), 32), None, "{input}");
        }
        assert_eq!(parse(b"\"\xff\"", 32), None);
    }

    #[test]
    fn flags_duplicates_and_unpaired_surrogates() {
        for (input, strict) in [
            (r#"{"a":1,"b":{"a":1}}"#, true),
            (r#"{"a":1,"\u0061":2}"#, false),
            (r#"[{"a":{"b":1,"b":1}}]"#, false),
            (r#"["\ud800"]"#, false),
            (r#"["\udc00\ud800"]"#, false),
            (r#"["\ud800\ud83d\ude00"]"#, false),
        ] {
            assert_eq!(
                parse(input.as_bytes(), 32).unwrap().is_strict(),
                strict,
                "{input}"
            );
        }
    }

    #[test]
    fn enforces_depth() {
        for max in [32, 127] {
            let nested = |n: usize| "[".repeat(n) + &"]".repeat(n);
            assert!(parse(nested(max).as_bytes(), max).is_some());
            assert!(parse(nested(max + 1).as_bytes(), max).is_none());
        }
    }
}
