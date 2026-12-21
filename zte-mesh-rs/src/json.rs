//! A small self-contained JSON implementation (no external crates).
//!
//! The service has to cross-compile to `aarch64-unknown-linux-musl` for OpenWrt,
//! so the whole binary is built from the Rust standard library only.

use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, k: &str) -> Option<&Value> {
        match self { Value::Obj(m) => m.get(k), _ => None }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self { Value::Str(s) => Some(s), _ => None }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self { Value::Bool(b) => Some(*b), _ => None }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self { Value::Num(n) => Some(*n), _ => None }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self { Value::Arr(a) => Some(a), _ => None }
    }
    pub fn str_of(&self, k: &str) -> String {
        self.get(k).and_then(Value::as_str).unwrap_or("").to_string()
    }
    pub fn bool_of(&self, k: &str) -> Option<bool> {
        match self.get(k) {
            Some(Value::Bool(b)) => Some(*b),
            Some(Value::Num(n)) => Some(*n != 0),
            Some(Value::Str(s)) => Some(matches!(s.as_str(), "1" | "true" | "on" | "yes")),
            _ => None,
        }
    }
    pub fn int_of(&self, k: &str) -> Option<i64> {
        match self.get(k) {
            Some(Value::Num(n)) => Some(*n),
            Some(Value::Str(s)) => s.parse().ok(),
            _ => None,
        }
    }
    pub fn arr_of(&self, k: &str) -> Vec<Value> {
        self.get(k).and_then(Value::as_arr).cloned().unwrap_or_default()
    }
}

/// Anything that can be turned into a JSON value.  The `obj!` macro uses this so
/// callers can mix strings, numbers, bools, vectors and nested values freely.
pub trait ToJson {
    fn to_json(&self) -> Value;
}

impl<T: ToJson + ?Sized> ToJson for &T {
    fn to_json(&self) -> Value { (*self).to_json() }
}
impl ToJson for Value { fn to_json(&self) -> Value { self.clone() } }
impl ToJson for String { fn to_json(&self) -> Value { Value::Str(self.clone()) } }
impl ToJson for str { fn to_json(&self) -> Value { Value::Str(self.to_string()) } }
impl ToJson for bool { fn to_json(&self) -> Value { Value::Bool(*self) } }
impl ToJson for i8 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for i32 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for i64 { fn to_json(&self) -> Value { Value::Num(*self) } }
impl ToJson for isize { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for u8 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for u16 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for u32 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for u64 { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl ToJson for usize { fn to_json(&self) -> Value { Value::Num(*self as i64) } }
impl<T: ToJson> ToJson for Vec<T> {
    fn to_json(&self) -> Value { Value::Arr(self.iter().map(ToJson::to_json).collect()) }
}
impl<T: ToJson> ToJson for Option<T> {
    fn to_json(&self) -> Value {
        match self { Some(v) => v.to_json(), None => Value::Null }
    }
}
impl ToJson for HashMap<String, String> {
    fn to_json(&self) -> Value {
        Value::Obj(self.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect())
    }
}
impl ToJson for BTreeMap<String, String> {
    fn to_json(&self) -> Value {
        Value::Obj(self.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect())
    }
}
impl<K: ToJson, V: ToJson> ToJson for (K, V) {
    fn to_json(&self) -> Value { Value::Arr(vec![self.0.to_json(), self.1.to_json()]) }
}

#[macro_export]
macro_rules! obj {
    () => { $crate::json::Value::Obj(::std::collections::BTreeMap::new()) };
    ($($k:expr => $v:expr),* $(,)?) => {{
        let mut m: ::std::collections::BTreeMap<String, $crate::json::Value> =
            ::std::collections::BTreeMap::new();
        $( m.insert(::std::string::String::from($k), $crate::json::ToJson::to_json(&$v)); )*
        $crate::json::Value::Obj(m)
    }};
}

pub fn s(v: impl Into<String>) -> Value { Value::Str(v.into()) }
pub fn n(v: i64) -> Value { Value::Num(v) }
pub fn b(v: bool) -> Value { Value::Bool(v) }
pub fn arr(v: Vec<Value>) -> Value { Value::Arr(v) }

pub fn stringify(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, &mut out, 0, false);
    out
}

pub fn stringify_pretty(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, &mut out, 0, true);
    out
}

fn write_value(v: &Value, out: &mut String, level: usize, pretty: bool) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(x) => out.push_str(if *x { "true" } else { "false" }),
        Value::Num(x) => out.push_str(&x.to_string()),
        Value::Str(x) => write_string(x, out),
        Value::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 { out.push(','); }
                if pretty { out.push('\n'); indent(out, level + 1); }
                write_value(x, out, level + 1, pretty);
            }
            if pretty && !a.is_empty() { out.push('\n'); indent(out, level); }
            out.push(']');
        }
        Value::Obj(m) => {
            out.push('{');
            for (i, (k, x)) in m.iter().enumerate() {
                if i > 0 { out.push(','); }
                if pretty { out.push('\n'); indent(out, level + 1); }
                write_string(k, out);
                out.push(':');
                if pretty { out.push(' '); }
                write_value(x, out, level + 1, pretty);
            }
            if pretty && !m.is_empty() { out.push('\n'); indent(out, level); }
            out.push('}');
        }
    }
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level { out.push_str("  "); }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ------------------------------------------------------------------ parser

struct Parser<'a> { b: &'a [u8], i: usize, depth: usize }

const MAX_DEPTH: usize = 64;

pub fn parse(text: &str) -> Result<Value, String> {
    let mut p = Parser { b: text.as_bytes(), i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() { return Err(format!("trailing data at byte {}", p.i)); }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> { self.b.get(self.i).copied() }
    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("invalid JSON at byte {}: {}", self.i, what))
    }
    /// Guard recursion: deeply nested input must not overflow the stack
    /// (with panic=abort that would kill the whole controller).
    fn value(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_DEPTH { return self.err("JSON nesting too deep"); }
        self.depth += 1;
        let v = self.value_inner();
        self.depth -= 1;
        v
    }
    fn value_inner(&mut self) -> Result<Value, String> {
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => { self.lit(b"true")?; Ok(Value::Bool(true)) }
            Some(b'f') => { self.lit(b"false")?; Ok(Value::Bool(false)) }
            Some(b'n') => { self.lit(b"null")?; Ok(Value::Null) }
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            _ => self.err("expected a value"),
        }
    }
    fn lit(&mut self, word: &[u8]) -> Result<(), String> {
        if self.b.get(self.i..self.i + word.len()) == Some(word) {
            self.i += word.len();
            Ok(())
        } else { self.err("bad literal") }
    }
    fn object(&mut self) -> Result<Value, String> {
        self.i += 1;
        let mut m = BTreeMap::new();
        loop {
            self.ws();
            if self.peek() == Some(b'}') { self.i += 1; return Ok(Value::Obj(m)); }
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') { return self.err("expected ':'"); }
            self.i += 1;
            let v = self.value()?;
            m.insert(k, v);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => { self.i += 1; return Ok(Value::Obj(m)); }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }
    fn array(&mut self) -> Result<Value, String> {
        self.i += 1;
        let mut a = Vec::new();
        loop {
            self.ws();
            if self.peek() == Some(b']') { self.i += 1; return Ok(Value::Arr(a)); }
            a.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => { self.i += 1; return Ok(Value::Arr(a)); }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') { return self.err("expected string"); }
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or_else(|| "bad escape".to_string())?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'), b'\\' => out.push('\\'), b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'), b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'), b'r' => out.push('\r'), b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()? as u32;
                            if (0xd800..=0xdbff).contains(&cp) && self.b.get(self.i..self.i + 2) == Some(b"\\u") {
                                self.i += 2;
                                let lo = self.hex4()? as u32;
                                if (0xdc00..=0xdfff).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                                }
                            }
                            if let Some(ch) = char::from_u32(cp) { out.push(ch); }
                        }
                        _ => return self.err("bad escape"),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    // Decode one UTF-8 sequence (the input came from a Rust &str).
                    let start = self.i - 1;
                    let len = utf8_len(c);
                    self.i = start + len;
                    let chunk = self.b.get(start..self.i).ok_or_else(|| "bad utf8".to_string())?;
                    out.push_str(std::str::from_utf8(chunk).map_err(|e| e.to_string())?);
                }
            }
        }
        self.err("unterminated string")
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let c = *self.b.get(self.i).ok_or_else(|| "short unicode escape".to_string())?;
            self.i += 1;
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return self.err("bad hex digit"),
            };
            v = v * 16 + d as u16;
        }
        Ok(v)
    }
    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        if self.peek() == Some(b'-') { self.i += 1; }
        while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) { self.i += 1; }
        // The API only uses integers; accept and truncate a fractional part.
        if self.peek() == Some(b'.') {
            self.i += 1;
            while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) { self.i += 1; }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) { self.i += 1; }
            while self.peek().map(|c| c.is_ascii_digit()).unwrap_or(false) { self.i += 1; }
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("0");
        let v = match text.parse::<i64>() {
            Ok(x) => x,
            Err(_) => text.parse::<f64>().unwrap_or(0.0) as i64,
        };
        Ok(Value::Num(v))
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

// ------------------------------------------------------- typed field helpers

pub fn gs(v: &Value, k: &str, d: &str) -> String {
    match v.get(k) {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Num(n)) => n.to_string(),
        _ => d.to_string(),
    }
}
pub fn gb(v: &Value, k: &str, d: bool) -> bool {
    v.bool_of(k).unwrap_or(d)
}
pub fn gi(v: &Value, k: &str, d: i64) -> i64 {
    v.int_of(k).unwrap_or(d)
}
pub fn ga(v: &Value, k: &str) -> Vec<Value> { v.arr_of(k) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let v = obj! {
            "a" => 1,
            "b" => "中文 \"quoted\"\n",
            "c" => vec![true, false],
            "d" => obj! { "x" => -3 }
        };
        let text = stringify(&v);
        assert_eq!(parse(&text).unwrap(), v);
    }
}
