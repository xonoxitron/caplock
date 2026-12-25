//! `#![no_std]` + `alloc` RFC 8785 JSON Canonicalization Scheme (JCS) encoder.
//!
//! Uses `ryu-js` for exact ECMAScript ES6 finite number serialization and sorts object
//! property names by UTF-16 code units per RFC 8785 §3.2.3.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use serde::Serialize;
use serde_json::Value;

use crate::error::JcsError;

/// Serializes any `Serialize` value into its canonical RFC 8785 JCS UTF-8 JSON string.
///
/// # Errors
/// Returns [`JcsError::Serialize`] if `serde_json::to_value` fails, or
/// [`JcsError::NonFiniteNumber`] / [`JcsError::UnsupportedNumber`] if any floating-point
/// value is non-finite or unrepresentable in RFC 8785.
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, JcsError> {
    let val = serde_json::to_value(value).map_err(|_| JcsError::Serialize)?;
    canonicalize_jcs_value(&val)
}

/// Canonicalizes an already-constructed `serde_json::Value` according to RFC 8785 (JCS).
///
/// # Errors
/// Returns [`JcsError::NonFiniteNumber`] if a float is `NaN` or `±Inf`, or
/// [`JcsError::UnsupportedNumber`] if a JSON number cannot be converted to `i64`/`u64`/`f64`.
pub fn canonicalize_jcs_value(val: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_jcs_value(val, &mut out)?;
    Ok(out)
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_jcs_value(val: &Value, out: &mut String) -> Result<(), JcsError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JcsError::NonFiniteNumber);
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.push_str(buf.format_finite(f));
                }
            } else {
                return Err(JcsError::UnsupportedNumber);
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
