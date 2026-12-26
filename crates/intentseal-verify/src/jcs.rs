//! `#![no_std]` + `alloc` RFC 8785 JSON Canonicalization Scheme (JCS) encoder.
//!
//! Uses `ryu-js` for exact ECMAScript ES6 finite number serialization, sorts object
//! property names by UTF-16 code units per RFC 8785 §3.2.3, enforces a hard nesting
//! depth cap (`MAX_JCS_DEPTH`), and rejects non-finite floats and duplicate object keys.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::Serialize;
use serde_json::{Map, Number, Value};

use crate::error::JcsError;

/// Hard maximum container nesting depth permitted during RFC 8785 JCS canonicalization.
///
/// Mirrors `serde_json`'s default recursion limit (128 nested arrays/objects) so hostile
/// deeply nested inputs fail closed without risking stack exhaustion in `#![no_std]` contexts.
pub const MAX_JCS_DEPTH: usize = 128;

/// Serializes any `Serialize` value into its canonical RFC 8785 JCS UTF-8 JSON string.
///
/// Unlike `serde_json::to_value` (which silently coerces `NaN`/`±Inf` floats to `null` and
/// overwrites duplicate object keys), this encoder strictly rejects non-finite floats,
/// duplicate object keys, and nesting beyond [`MAX_JCS_DEPTH`].
///
/// # Errors
/// Returns [`JcsError::Serialize`], [`JcsError::NonFiniteNumber`],
/// [`JcsError::UnsupportedNumber`], [`JcsError::MaxDepthExceeded`], or
/// [`JcsError::DuplicateKey`].
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let val = to_jcs_value(value)?;
    canonicalize_jcs_value(&val)
}

/// Canonicalizes an already-constructed `serde_json::Value` according to RFC 8785 (JCS).
///
/// # Errors
/// Returns [`JcsError::NonFiniteNumber`] if a float is `NaN` or `±Inf`,
/// [`JcsError::UnsupportedNumber`] if a JSON number cannot be converted to `i64`/`u64`/`f64`,
/// or [`JcsError::MaxDepthExceeded`] if container nesting exceeds [`MAX_JCS_DEPTH`].
pub fn canonicalize_jcs_value(val: &Value) -> Result<String, JcsError> {
    let mut out = String::with_capacity(256);
    write_jcs_value(val, 0, &mut out)?;
    Ok(out)
}

/// Appends the canonical RFC 8785 JCS encoding of `val` directly into `out`.
///
/// Reuses the caller's buffer to avoid intermediate allocations on hot signing paths.
///
/// # Errors
/// Returns [`JcsError::NonFiniteNumber`], [`JcsError::UnsupportedNumber`], or
/// [`JcsError::MaxDepthExceeded`] if `val` violates RFC 8785 constraints.
pub fn write_jcs_value_into(val: &Value, out: &mut String) -> Result<(), JcsError> {
    write_jcs_value_generic(val, 0, out)
}

/// Streams the canonical RFC 8785 JCS encoding of `val` directly into any [`core::fmt::Write`]
/// sink (e.g. a stack buffer or streaming cryptographic hasher) without intermediate allocations.
///
/// # Errors
/// Returns [`JcsError::NonFiniteNumber`], [`JcsError::UnsupportedNumber`],
/// [`JcsError::MaxDepthExceeded`], or [`JcsError::Serialize`] if the sink returns [`fmt::Error`].
pub fn write_jcs_value_to<W: fmt::Write>(val: &Value, out: &mut W) -> Result<(), JcsError> {
    write_jcs_value_generic(val, 0, out)
}

/// Appends `s` encoded as an RFC 8785 JCS JSON string literal (including surrounding quotes)
/// directly into `out`.
pub fn write_jcs_string_into(s: &str, out: &mut String) {
    let _ = write_jcs_string_to(s, out);
}

/// Streams `s` encoded as an RFC 8785 JCS JSON string literal (including surrounding quotes)
/// directly into any [`core::fmt::Write`] sink.
///
/// # Errors
/// Returns [`JcsError::Serialize`] if `out` returns [`fmt::Error`].
pub fn write_jcs_string_to<W: fmt::Write>(s: &str, out: &mut W) -> Result<(), JcsError> {
    out.write_char('"').map_err(|_| JcsError::Serialize)?;
    let bytes = s.as_bytes();
    let mut run_start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if run_start < i {
                out.write_str(&s[run_start..i])
                    .map_err(|_| JcsError::Serialize)?;
            }
            match b {
                b'"' => out.write_str("\\\"").map_err(|_| JcsError::Serialize)?,
                b'\\' => out.write_str("\\\\").map_err(|_| JcsError::Serialize)?,
                0x08 => out.write_str("\\b").map_err(|_| JcsError::Serialize)?,
                0x0C => out.write_str("\\f").map_err(|_| JcsError::Serialize)?,
                b'\n' => out.write_str("\\n").map_err(|_| JcsError::Serialize)?,
                b'\r' => out.write_str("\\r").map_err(|_| JcsError::Serialize)?,
                b'\t' => out.write_str("\\t").map_err(|_| JcsError::Serialize)?,
                ctrl => {
                    write!(out, "\\u{:04x}", u32::from(ctrl)).map_err(|_| JcsError::Serialize)?;
                }
            }
            run_start = i + 1;
        }
    }
    if run_start < bytes.len() {
        out.write_str(&s[run_start..])
            .map_err(|_| JcsError::Serialize)?;
    }
    out.write_char('"').map_err(|_| JcsError::Serialize)?;
    Ok(())
}

#[inline]
fn cmp_utf16_code_units(a: &str, b: &str) -> core::cmp::Ordering {
    if a.is_ascii() && b.is_ascii() {
        a.as_bytes().cmp(b.as_bytes())
    } else {
        a.encode_utf16().cmp(b.encode_utf16())
    }
}

/// Strictly converts any `Serialize` value into a `serde_json::Value` while enforcing
/// RFC 8785 finite-number rules, duplicate-key rejection, and [`MAX_JCS_DEPTH`].
pub(crate) fn to_jcs_value<T: Serialize>(value: &T) -> Result<Value, JcsError> {
    value
        .serialize(JcsValueSerializer { depth: 0 })
        .map_err(|e| e.0)
}

fn write_jcs_value(val: &Value, depth: usize, out: &mut String) -> Result<(), JcsError> {
    write_jcs_value_generic(val, depth, out)
}

fn write_jcs_value_generic<W: fmt::Write>(
    val: &Value,
    depth: usize,
    out: &mut W,
) -> Result<(), JcsError> {
    match val {
        Value::Null => out.write_str("null").map_err(|_| JcsError::Serialize)?,
        Value::Bool(b) => out
            .write_str(if *b { "true" } else { "false" })
            .map_err(|_| JcsError::Serialize)?,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                write!(out, "{i}").map_err(|_| JcsError::Serialize)?;
            } else if let Some(u) = n.as_u64() {
                write!(out, "{u}").map_err(|_| JcsError::Serialize)?;
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JcsError::NonFiniteNumber);
                }
                if f == 0.0 {
                    out.write_char('0').map_err(|_| JcsError::Serialize)?;
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.write_str(buf.format_finite(f))
                        .map_err(|_| JcsError::Serialize)?;
                }
            } else {
                return Err(JcsError::UnsupportedNumber);
            }
        }
        Value::String(s) => write_jcs_string_to(s, out)?,
        Value::Array(arr) => {
            let next_depth = depth
                .checked_add(1)
                .ok_or(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))?;
            if next_depth > MAX_JCS_DEPTH {
                return Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
            }
            out.write_char('[').map_err(|_| JcsError::Serialize)?;
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.write_char(',').map_err(|_| JcsError::Serialize)?;
                }
                write_jcs_value_generic(item, next_depth, out)?;
            }
            out.write_char(']').map_err(|_| JcsError::Serialize)?;
        }
        Value::Object(map) => {
            let next_depth = depth
                .checked_add(1)
                .ok_or(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))?;
            if next_depth > MAX_JCS_DEPTH {
                return Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH));
            }
            write_jcs_object_generic(map, next_depth, out)?;
        }
    }
    Ok(())
}

fn write_jcs_object_generic<W: fmt::Write>(
    map: &Map<String, Value>,
    next_depth: usize,
    out: &mut W,
) -> Result<(), JcsError> {
    out.write_char('{').map_err(|_| JcsError::Serialize)?;
    let len = map.len();
    if len == 0 {
        // Empty object fast path: zero stack init and zero allocation.
    } else if len <= 16 {
        // Stack-resident zero-allocation path for <= 16 keys (common MCP/EBDP objects).
        let mut stack_entries: [(&str, &Value); 16] = [("", &Value::Null); 16];
        let mut count = 0_usize;
        let mut already_sorted = true;
        let mut prev_key: Option<&str> = None;
        for (k, v) in map {
            let ks = k.as_str();
            if let Some(prev) = prev_key {
                if cmp_utf16_code_units(prev, ks) == core::cmp::Ordering::Greater {
                    already_sorted = false;
                }
            }
            prev_key = Some(ks);
            stack_entries[count] = (ks, v);
            count += 1;
        }
        let slice = &mut stack_entries[..count];
        if !already_sorted {
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            slice.sort_unstable_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
        }
        for (idx, &(k, v)) in slice.iter().enumerate() {
            if idx > 0 {
                out.write_char(',').map_err(|_| JcsError::Serialize)?;
            }
            write_jcs_string_to(k, out)?;
            out.write_char(':').map_err(|_| JcsError::Serialize)?;
            write_jcs_value_generic(v, next_depth, out)?;
        }
    } else {
        // Check if map iteration order already matches RFC 8785 UTF-16 ordering
        // (avoids allocating a Vec for all ASCII BTreeMap objects of any size).
        let mut already_sorted = true;
        let mut prev_key: Option<&str> = None;
        for k in map.keys() {
            let ks = k.as_str();
            if let Some(prev) = prev_key {
                if cmp_utf16_code_units(prev, ks) == core::cmp::Ordering::Greater {
                    already_sorted = false;
                    break;
                }
            }
            prev_key = Some(ks);
        }
        if already_sorted {
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.write_char(',').map_err(|_| JcsError::Serialize)?;
                }
                write_jcs_string_to(k, out)?;
                out.write_char(':').map_err(|_| JcsError::Serialize)?;
                write_jcs_value_generic(v, next_depth, out)?;
            }
        } else {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            entries.sort_unstable_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.write_char(',').map_err(|_| JcsError::Serialize)?;
                }
                write_jcs_string_to(k, out)?;
                out.write_char(':').map_err(|_| JcsError::Serialize)?;
                write_jcs_value_generic(v, next_depth, out)?;
            }
        }
    }
    out.write_char('}').map_err(|_| JcsError::Serialize)?;
    Ok(())
}

#[derive(Debug)]
struct JcsSerError(JcsError);

impl fmt::Display for JcsSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl core::error::Error for JcsSerError {}

impl ser::Error for JcsSerError {
    fn custom<T: fmt::Display>(_msg: T) -> Self {
        Self(JcsError::Serialize)
    }
}

#[derive(Clone, Copy)]
struct JcsValueSerializer {
    depth: usize,
}

impl JcsValueSerializer {
    fn descend(self, levels: usize) -> Result<usize, JcsSerError> {
        let next = self
            .depth
            .checked_add(levels)
            .ok_or(JcsSerError(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH)))?;
        if next > MAX_JCS_DEPTH {
            return Err(JcsSerError(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH)));
        }
        Ok(next)
    }
}

impl ser::Serializer for JcsValueSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    type SerializeSeq = JcsSeqSerializer;
    type SerializeTuple = JcsSeqSerializer;
    type SerializeTupleStruct = JcsSeqSerializer;
    type SerializeTupleVariant = JcsTupleVariantSerializer;
    type SerializeMap = JcsMapSerializer;
    type SerializeStruct = JcsMapSerializer;
    type SerializeStructVariant = JcsStructVariantSerializer;

    fn serialize_bool(self, v: bool) -> Result<Value, JcsSerError> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_i16(self, v: i16) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_i32(self, v: i32) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_i64(self, v: i64) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_i128(self, v: i128) -> Result<Value, JcsSerError> {
        i64::try_from(v)
            .map(|n| Value::Number(Number::from(n)))
            .map_err(|_| JcsSerError(JcsError::UnsupportedNumber))
    }

    fn serialize_u8(self, v: u8) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_u16(self, v: u16) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_u32(self, v: u32) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_u64(self, v: u64) -> Result<Value, JcsSerError> {
        Ok(Value::Number(Number::from(v)))
    }

    fn serialize_u128(self, v: u128) -> Result<Value, JcsSerError> {
        u64::try_from(v)
            .map(|n| Value::Number(Number::from(n)))
            .map_err(|_| JcsSerError(JcsError::UnsupportedNumber))
    }

    fn serialize_f32(self, v: f32) -> Result<Value, JcsSerError> {
        self.serialize_f64(f64::from(v))
    }

    fn serialize_f64(self, v: f64) -> Result<Value, JcsSerError> {
        if !v.is_finite() {
            return Err(JcsSerError(JcsError::NonFiniteNumber));
        }
        let normalized = if v == 0.0 { 0.0 } else { v };
        Number::from_f64(normalized)
            .map(Value::Number)
            .ok_or(JcsSerError(JcsError::NonFiniteNumber))
    }

    fn serialize_char(self, v: char) -> Result<Value, JcsSerError> {
        let mut s = String::new();
        s.push(v);
        Ok(Value::String(s))
    }

    fn serialize_str(self, v: &str) -> Result<Value, JcsSerError> {
        Ok(Value::String(String::from(v)))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Value, JcsSerError> {
        let _ = self.descend(1)?;
        let vec = v.iter().map(|&b| Value::Number(Number::from(b))).collect();
        Ok(Value::Array(vec))
    }

    fn serialize_none(self) -> Result<Value, JcsSerError> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value, JcsSerError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, JcsSerError> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, JcsSerError> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Value, JcsSerError> {
        Ok(Value::String(String::from(variant)))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value, JcsSerError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, JcsSerError> {
        let next_depth = self.descend(1)?;
        let mut map = Map::new();
        map.insert(
            String::from(variant),
            value.serialize(Self { depth: next_depth })?,
        );
        Ok(Value::Object(map))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, JcsSerError> {
        let next_depth = self.descend(1)?;
        Ok(JcsSeqSerializer {
            vec: Vec::with_capacity(len.unwrap_or(0).min(64)),
            depth: next_depth,
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, JcsSerError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, JcsSerError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, JcsSerError> {
        let inner_depth = self.descend(2)?;
        Ok(JcsTupleVariantSerializer {
            variant: String::from(variant),
            vec: Vec::with_capacity(len.min(64)),
            depth: inner_depth,
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, JcsSerError> {
        let next_depth = self.descend(1)?;
        Ok(JcsMapSerializer {
            map: Map::new(),
            next_key: None,
            depth: next_depth,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, JcsSerError> {
        self.serialize_map(Some(len))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, JcsSerError> {
        let inner_depth = self.descend(2)?;
        Ok(JcsStructVariantSerializer {
            variant: String::from(variant),
            map: Map::new(),
            depth: inner_depth,
        })
    }
}

struct JcsSeqSerializer {
    vec: Vec<Value>,
    depth: usize,
}

impl SerializeSeq for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), JcsSerError> {
        self.vec
            .push(value.serialize(JcsValueSerializer { depth: self.depth })?);
        Ok(())
    }

    fn end(self) -> Result<Value, JcsSerError> {
        Ok(Value::Array(self.vec))
    }
}

impl SerializeTuple for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), JcsSerError> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, JcsSerError> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), JcsSerError> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, JcsSerError> {
        SerializeSeq::end(self)
    }
}

struct JcsTupleVariantSerializer {
    variant: String,
    vec: Vec<Value>,
    depth: usize,
}

impl SerializeTupleVariant for JcsTupleVariantSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), JcsSerError> {
        self.vec
            .push(value.serialize(JcsValueSerializer { depth: self.depth })?);
        Ok(())
    }

    fn end(self) -> Result<Value, JcsSerError> {
        let mut map = Map::new();
        map.insert(self.variant, Value::Array(self.vec));
        Ok(Value::Object(map))
    }
}

struct JcsMapSerializer {
    map: Map<String, Value>,
    next_key: Option<String>,
    depth: usize,
}

impl SerializeMap for JcsMapSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), JcsSerError> {
        self.next_key = Some(key.serialize(JcsMapKeySerializer)?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), JcsSerError> {
        let Some(key) = self.next_key.take() else {
            return Err(JcsSerError(JcsError::Serialize));
        };
        if self.map.contains_key(&key) {
            return Err(JcsSerError(JcsError::DuplicateKey(key)));
        }
        let val = value.serialize(JcsValueSerializer { depth: self.depth })?;
        self.map.insert(key, val);
        Ok(())
    }

    fn end(self) -> Result<Value, JcsSerError> {
        Ok(Value::Object(self.map))
    }
}

impl SerializeStruct for JcsMapSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), JcsSerError> {
        if self.map.contains_key(key) {
            return Err(JcsSerError(JcsError::DuplicateKey(String::from(key))));
        }
        let val = value.serialize(JcsValueSerializer { depth: self.depth })?;
        self.map.insert(String::from(key), val);
        Ok(())
    }

    fn end(self) -> Result<Value, JcsSerError> {
        Ok(Value::Object(self.map))
    }
}

struct JcsStructVariantSerializer {
    variant: String,
    map: Map<String, Value>,
    depth: usize,
}

impl SerializeStructVariant for JcsStructVariantSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), JcsSerError> {
        if self.map.contains_key(key) {
            return Err(JcsSerError(JcsError::DuplicateKey(String::from(key))));
        }
        let val = value.serialize(JcsValueSerializer { depth: self.depth })?;
        self.map.insert(String::from(key), val);
        Ok(())
    }

    fn end(self) -> Result<Value, JcsSerError> {
        let mut outer = Map::new();
        outer.insert(self.variant, Value::Object(self.map));
        Ok(Value::Object(outer))
    }
}

struct JcsMapKeySerializer;

impl ser::Serializer for JcsMapKeySerializer {
    type Ok = String;
    type Error = JcsSerError;

    type SerializeSeq = ser::Impossible<String, JcsSerError>;
    type SerializeTuple = ser::Impossible<String, JcsSerError>;
    type SerializeTupleStruct = ser::Impossible<String, JcsSerError>;
    type SerializeTupleVariant = ser::Impossible<String, JcsSerError>;
    type SerializeMap = ser::Impossible<String, JcsSerError>;
    type SerializeStruct = ser::Impossible<String, JcsSerError>;
    type SerializeStructVariant = ser::Impossible<String, JcsSerError>;

    fn serialize_bool(self, _v: bool) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_i8(self, v: i8) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_i16(self, v: i16) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_i32(self, v: i32) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_i64(self, v: i64) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_i128(self, v: i128) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_u8(self, v: u8) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_u16(self, v: u16) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_u32(self, v: u32) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_u64(self, v: u64) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_u128(self, v: u128) -> Result<String, JcsSerError> {
        Ok(v.to_string())
    }

    fn serialize_f32(self, _v: f32) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_f64(self, _v: f64) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_char(self, v: char) -> Result<String, JcsSerError> {
        let mut s = String::new();
        s.push(v);
        Ok(s)
    }

    fn serialize_str(self, v: &str) -> Result<String, JcsSerError> {
        Ok(String::from(v))
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_none(self) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<String, JcsSerError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, JcsSerError> {
        Ok(String::from(variant))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, JcsSerError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, JcsSerError> {
        Err(JcsSerError(JcsError::Serialize))
    }
}
