//! JSON the way the protocol's JavaScript implementations read and write it.
//!
//! Two things rest on the details. The subject digest covers a compact
//! re-serialization of the parsed events (SPEC §2.2), so member order, repeated
//! names and number formatting must come out as `JSON.stringify` prints them.
//! And a ledger line that one implementation writes must be a line the others
//! can read. General-purpose JSON crates leave order, number precision and depth
//! to cargo features that any crate in the same build can turn on, so the
//! protocol keeps its own small reader and writer.
//!
//! It differs from JavaScript in three ways. Nesting stops at [`MAX_DEPTH`].
//! [`parse`] rejects an unpaired surrogate escape, which has no UTF-8 form to
//! hash. And a name like `"1"` keeps its place, as SPEC §2.2 requires, where a
//! JavaScript object would move it to the front.

use std::collections::hash_map::{Entry, HashMap};
use std::fmt;
use std::str::FromStr;

/// The deepest nesting accepted, so hostile input cannot exhaust the stack.
pub const MAX_DEPTH: usize = 256;

/// A JSON value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<Value>),
    Object(Object),
}

/// A number, kept as it was written.
#[derive(Clone, Debug, PartialEq)]
pub struct Number(String);

/// An object's members, in order and without repeated names.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Object(Vec<(String, Value)>);

/// The text is not JSON, or not JSON this module accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    /// Where reading stopped, in bytes.
    pub offset: usize,
    /// Whether it stopped because of [`MAX_DEPTH`]. The text may be JSON then.
    pub too_deep: bool,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.too_deep {
            true => write!(f, "JSON nested deeper than {MAX_DEPTH} levels at byte {}", self.offset),
            false => write!(f, "invalid JSON at byte {}", self.offset),
        }
    }
}

impl std::error::Error for ParseError {}

/// Reads one JSON value.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    Parser {
        text,
        pos: 0,
        lossy: false,
    }
    .document()
}

/// Like [`parse`], but an unpaired surrogate escape becomes U+FFFD instead of
/// an error. JavaScript producers write such escapes when they cut a string
/// through the middle of an emoji, and those lines are part of the ledger.
pub fn parse_lossy(text: &str) -> Result<Value, ParseError> {
    Parser {
        text,
        pos: 0,
        lossy: true,
    }
    .document()
}

impl Value {
    /// The member called `name`, if this is an object that has one.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.as_object()?.get(name)
    }

    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Value::Object(object) => Some(object),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The number as JavaScript reads it: a double, infinite when out of range.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Number(number) => Some(number.as_f64()),
            _ => None,
        }
    }

    /// The text `JSON.stringify` returns: compact, with numbers printed as the
    /// doubles JavaScript reads them into.
    pub fn stringify(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, &|number| number.to_js_string());
        out
    }

    fn write(&self, out: &mut String, number: &dyn Fn(&Number) -> String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Value::Number(value) => out.push_str(&number(value)),
            Value::String(value) => write_string(value, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out, number);
                }
                out.push(']');
            }
            Value::Object(Object(members)) => {
                out.push('{');
                for (i, (name, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(name, out);
                    out.push(':');
                    value.write(out, number);
                }
                out.push('}');
            }
        }
    }
}

/// Compact JSON that keeps every number exactly as it was written.
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::new();
        self.write(&mut out, &|number| number.0.clone());
        f.write_str(&out)
    }
}

impl Object {
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.iter().find(|(member, _)| *member == name).map(|(_, value)| value)
    }

    /// The members in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(name, value)| (name.as_str(), value))
    }
}

/// Reads an object, such as an event's payload.
impl FromStr for Object {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, ParseError> {
        match parse(text)? {
            Value::Object(object) => Ok(object),
            _ => Err(ParseError {
                offset: 0,
                too_deep: false,
            }),
        }
    }
}

impl Number {
    fn as_f64(&self) -> f64 {
        self.0.parse().expect("the JSON number grammar is a subset of Rust's")
    }

    /// `JSON.stringify` of this number (ECMA-262, Number::toString).
    fn to_js_string(&self) -> String {
        let value = self.as_f64();
        if !value.is_finite() {
            return "null".into();
        }
        if value == 0.0 {
            return "0".into(); // also for -0
        }
        // The fewest digits that read back as `value`, as d.ddd and a power of ten.
        // When two candidates are equally close JavaScript takes the even one,
        // which is how Rust rounds only when told how many digits to print. Next to
        // a power of two that rounding can land on another double, hence the check.
        let magnitude = value.abs();
        let shortest = format!("{magnitude:e}");
        let places = shortest
            .bytes()
            .take_while(|b| *b != b'e')
            .filter(u8::is_ascii_digit)
            .count()
            - 1;
        let nearest = format!("{magnitude:.places$e}");
        let scientific = if nearest.parse() == Ok(magnitude) {
            nearest
        } else {
            shortest
        };
        let (mantissa, exponent) = scientific.split_once('e').expect("{:e} prints an exponent");
        let digits = mantissa.replace('.', "");
        let exponent: i32 = exponent.parse().expect("{:e} prints a decimal exponent");
        let sign = if value < 0.0 { "-" } else { "" };
        match exponent {
            0..=20 => {
                let whole = exponent as usize + 1;
                if digits.len() <= whole {
                    format!("{sign}{digits:0<whole$}")
                } else {
                    format!("{sign}{}.{}", &digits[..whole], &digits[whole..])
                }
            }
            -6..=-1 => format!("{sign}0.{}{digits}", "0".repeat(-exponent as usize - 1)),
            _ => format!("{sign}{mantissa}e{exponent:+}"),
        }
    }
}

fn write_string(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    lossy: bool,
}

impl Parser<'_> {
    fn document(mut self) -> Result<Value, ParseError> {
        let value = self.value(0)?;
        self.skip_whitespace();
        if self.pos == self.text.len() {
            Ok(value)
        } else {
            self.fail()
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.word("true", Value::Bool(true)),
            Some(b'f') => self.word("false", Value::Bool(false)),
            Some(b'n') => self.word("null", Value::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut positions: HashMap<String, usize> = HashMap::new();
        self.items(depth, b'}', |parser| {
            let name = parser.string()?;
            parser.skip_whitespace();
            parser.expect(b':')?;
            let value = parser.value(depth)?;
            // A repeated name keeps its first position and its last value.
            match positions.entry(name.clone()) {
                Entry::Occupied(position) => members[*position.get()].1 = value,
                Entry::Vacant(position) => {
                    position.insert(members.len());
                    members.push((name, value));
                }
            }
            Ok(())
        })?;
        Ok(Value::Object(Object(members)))
    }

    fn array(&mut self, depth: usize) -> Result<Value, ParseError> {
        let mut items = Vec::new();
        self.items(depth, b']', |parser| {
            items.push(parser.value(depth)?);
            Ok(())
        })?;
        Ok(Value::Array(items))
    }

    /// Reads an opening bracket, comma-separated items, and `close`.
    fn items(
        &mut self,
        depth: usize,
        close: u8,
        mut item: impl FnMut(&mut Self) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError {
                offset: self.pos,
                too_deep: true,
            });
        }
        self.pos += 1;
        self.skip_whitespace();
        if self.eat(close) {
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            item(self)?;
            self.skip_whitespace();
            if self.eat(close) {
                return Ok(());
            }
            self.expect(b',')?;
        }
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while self.peek().is_some_and(|b| b >= b' ' && b != b'"' && b != b'\\') {
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            if self.eat(b'"') {
                return Ok(out);
            }
            self.expect(b'\\')?;
            out.push(self.escape()?);
        }
    }

    fn escape(&mut self) -> Result<char, ParseError> {
        let Some(code) = self.peek() else { return self.fail() };
        let simple = match code {
            b'"' | b'\\' | b'/' => code as char,
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                self.pos += 1;
                return self.unicode_escape();
            }
            _ => return self.fail(),
        };
        self.pos += 1;
        Ok(simple)
    }

    fn unicode_escape(&mut self) -> Result<char, ParseError> {
        let unit = self.hex4()?;
        if let Some(c) = char::from_u32(unit.into()) {
            return Ok(c);
        }
        // Half of a surrogate pair: the other half has to be the next escape.
        let after_first = self.pos;
        if self.eat(b'\\') && self.eat(b'u') {
            if let Ok(second) = self.hex4() {
                if let Some(Ok(c)) = char::decode_utf16([unit, second]).next() {
                    return Ok(c);
                }
            }
        }
        self.pos = after_first;
        if self.lossy {
            Ok(char::REPLACEMENT_CHARACTER)
        } else {
            self.fail()
        }
    }

    fn hex4(&mut self) -> Result<u16, ParseError> {
        let digits = self
            .text
            .get(self.pos..self.pos + 4)
            .filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
        let Some(digits) = digits else { return self.fail() };
        self.pos += 4;
        Ok(u16::from_str_radix(digits, 16).expect("four hex digits"))
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.pos;
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        if self.eat(b'.') {
            self.digits()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            let _ = self.eat(b'+') || self.eat(b'-');
            self.digits()?;
        }
        Ok(Value::Number(Number(self.text[start..self.pos].into())))
    }

    /// One or more decimal digits.
    fn digits(&mut self) -> Result<(), ParseError> {
        if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
            return self.fail();
        }
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        Ok(())
    }

    fn word(&mut self, word: &str, value: Value) -> Result<Value, ParseError> {
        if !self.text[self.pos..].starts_with(word) {
            return self.fail();
        }
        self.pos += word.len();
        Ok(value)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.pos += usize::from(found);
        found
    }

    fn expect(&mut self, byte: u8) -> Result<(), ParseError> {
        if self.eat(byte) {
            Ok(())
        } else {
            self.fail()
        }
    }

    fn fail<T>(&self) -> Result<T, ParseError> {
        Err(ParseError {
            offset: self.pos,
            too_deep: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `JSON.stringify(JSON.parse(text))` prints.
    fn round_trip(text: &str) -> String {
        parse(text).unwrap_or_else(|e| panic!("{text}: {e:?}")).stringify()
    }

    #[test]
    fn members_keep_their_order_and_a_duplicate_keeps_the_last_value() {
        assert_eq!(
            round_trip(r#" { "b" : 1 , "a" : [ true , null ] } "#),
            r#"{"b":1,"a":[true,null]}"#
        );
        assert_eq!(
            round_trip(r#"{"a":1,"b":2,"\u0061":3,"c":4,"b":5}"#),
            r#"{"a":3,"b":5,"c":4}"#
        );
    }

    #[test]
    fn strings_are_unescaped_and_escaped_like_json_stringify() {
        assert_eq!(round_trip(r#""\u0041\/\u00f1 ñ \ud83d\udd12 🔒""#), "\"A/ñ ñ 🔒 🔒\"");
        assert_eq!(
            round_trip(r#""\"\\\b\f\n\r\t\u0000\u001F\u007f""#),
            "\"\\\"\\\\\\b\\f\\n\\r\\t\\u0000\\u001f\u{7f}\""
        );
    }

    #[test]
    fn stringify_prints_numbers_as_javascript_doubles() {
        for (text, printed) in [
            ("0", "0"),
            ("-0", "0"),
            ("-12", "-12"),
            ("1.0", "1"),
            ("1E2", "100"),
            ("0.1", "0.1"),
            ("1.50", "1.5"),
            ("123456789012345680000", "123456789012345680000"),
            ("1e21", "1e+21"),
            ("-1.25e30", "-1.25e+30"),
            ("0.000001", "0.000001"),
            ("0.0000001", "1e-7"),
            ("9007199254740993", "9007199254740992"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("1e999", "null"),
            // The double is …99.25: both neighbours are as short and as close.
            ("900719925474099.3", "900719925474099.2"),
            ("-900719925474099.2", "-900719925474099.2"),
            // 2^-1017: the closest 16 digits, …044, read back as the double below it.
            ("7.120236347223045e-307", "7.120236347223045e-307"),
        ] {
            assert_eq!(round_trip(text), printed, "{text}");
        }
    }

    #[test]
    fn display_keeps_the_digits_a_producer_wrote() {
        let text = r#"{"id":12345678901234567890,"ratio":1.0,"tag":"ñ"}"#;
        assert_eq!(parse(text).unwrap().to_string(), text);
    }

    #[test]
    fn text_json_parse_rejects_is_rejected() {
        for text in [
            "",
            " ",
            "{",
            "[1",
            "[1,]",
            "{\"a\":1,}",
            "{a:1}",
            "{\"a\" 1}",
            "[1 2]",
            "1 2",
            "{}x",
            "nul",
            "True",
            "01",
            "-",
            "1.",
            ".5",
            "+1",
            "1e",
            "0x10",
            "NaN",
            "'a'",
            "\"a",
            "\"\\x\"",
            "\"\\u12\"",
            "\"\\u12g4\"",
            "\"\n\"",
            "\"\t\"",
            "\u{feff}{}",
            "\u{a0}1",
            "[1]\u{b}",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
            assert!(parse_lossy(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn an_unpaired_surrogate_is_an_error_or_a_replacement_character() {
        for (text, replaced) in [
            (r#""a\ud83d""#, "\"a\u{fffd}\""),
            (r#""\udd12b""#, "\"\u{fffd}b\""),
            (r#""\ud83dx\udd12""#, "\"\u{fffd}x\u{fffd}\""),
            (r#""\ud83d\ud83d\udd12""#, "\"\u{fffd}🔒\""),
            (r#""\ud83d\n""#, "\"\u{fffd}\\n\""),
        ] {
            assert!(parse(text).is_err(), "{text}");
            assert_eq!(parse_lossy(text).unwrap().stringify(), replaced, "{text}");
        }
    }

    #[test]
    fn nesting_is_bounded_so_hostile_input_cannot_exhaust_the_stack() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        assert_eq!(round_trip(&nested(MAX_DEPTH)), nested(MAX_DEPTH));
        for text in [nested(MAX_DEPTH + 1), "[".repeat(1_000_000)] {
            let error = parse(&text).unwrap_err();
            assert_eq!((error.offset, error.too_deep), (MAX_DEPTH, true));
        }
        assert!(!parse("[").unwrap_err().too_deep);
    }

    #[test]
    fn many_members_do_not_take_quadratic_time() {
        let members: Vec<String> = (0..200_000).map(|i| format!("\"k{i}\":{i}")).collect();
        let text = format!("{{{},\"k0\":1}}", members.join(","));
        let Value::Object(object) = parse(&text).unwrap() else {
            panic!("an object")
        };
        assert_eq!(object.0.len(), 200_000);
        assert_eq!(object.0[0], ("k0".into(), Value::Number(Number("1".into()))));
    }
}
