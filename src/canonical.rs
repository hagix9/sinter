//! Typed, deterministic canonical form of variable values (v1.18.0 LOW-3
//! stage 1, DESIGN §43.4, design `vars-facts-when-register-template.md`
//! §5.8.1). This is the one canonicaliser for values that are bound by a
//! digest; nothing else may build its own (V2 reuses it, see the contract).
//!
//! # Contract
//!
//! * [`typed_json`] maps a [`Value`] to JSON in which **every node carries its
//!   type**, at every depth: each node is an object with exactly one key from
//!   the closed set `null`, `bool`, `int`, `float`, `str`, `list`, `map`:
//!
//!   | value            | node                                  |
//!   |------------------|---------------------------------------|
//!   | `null`           | `{"null":null}`                       |
//!   | `true`           | `{"bool":true}`                       |
//!   | `1`              | `{"int":1}` (i64, exact)               |
//!   | `1.5`            | `{"float":"1.5"}` ([`float_text`])     |
//!   | `"1"`            | `{"str":"1"}` (bytes as given)         |
//!   | `[x, ...]`       | `{"list":[node, ...]}` (order kept)    |
//!   | `{k: x, ...}`    | `{"map":{"k":node, ...}}`              |
//!
//!   So `"1"`, `1`, `1.0`, `true`, `null`, `""`, `[]`, `{}`, `[1]`, `["1"]`,
//!   `[1.5]` and `["1.5"]` all differ, nested or not.
//! * [`canonical_json`] writes JSON canonically: object keys sorted by their
//!   UTF-8 bytes, no whitespace, serde_json's string escaping, integers as
//!   written. It is the same writer every approval digest uses
//!   (`crate::risk::approval::canonical`), re-exported here so callers need one
//!   module. Strings are not Unicode-normalised: NFC and NFD text differ (a
//!   difference fails closed, it never collides).
//! * Floats: [`float_text`] is Rust's shortest round-trip decimal text
//!   (`1.5`, `1` for 1.0, `-0` for -0.0, `NaN`, `inf`, `-inf`); it is the
//!   same on every platform. Distinct finite values give distinct text;
//!   `0.0` and `-0.0` differ.
//! * Depth: at most [`MAX_DEPTH`] nested lists/maps; deeper input is an
//!   error ([`TooDeep`]), never truncated. Callers that accept values (V2)
//!   enforce their own, lower limits before calling.
//! * Digests that can contain a value are keyed: [`keyed_digest`] is
//!   HMAC-SHA256 with the controller key over
//!   `canonical_json({"domain": <domain>, "body": <body>})`, so two uses with
//!   different domains never share a digest, and no unkeyed digest of a
//!   value (which would let a low-entropy secret be guessed) is produced
//!   here. There is deliberately no unkeyed digest function in this module.
//!
//! The legacy `crate::varsresolve::value_json` (the display digest
//! `sinter-resolved-vars/1`) and the tunnel's own value JSON are left as they
//! were (OD-L3-3); new code binds values through this module only.

use crate::value::Value;
use serde_json::{json, Map, Value as J};

/// Version of this canonical form, for schemas that embed it.
pub const SCHEMA: &str = "sinter-typed-value/1";

/// Most nested lists and maps one value may have.
pub const MAX_DEPTH: usize = 128;

/// A value nested deeper than [`MAX_DEPTH`]. Carries no part of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooDeep;

impl std::fmt::Display for TooDeep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a value is nested more than {MAX_DEPTH} levels deep (the value is not shown)"
        )
    }
}

/// The canonical text of a float (see the module contract).
pub fn float_text(f: f64) -> String {
    format!("{}", f)
}

/// The typed JSON of a value (see the module contract).
pub fn typed_json(v: &Value) -> Result<J, TooDeep> {
    typed_at(v, 0)
}

fn typed_at(v: &Value, depth: usize) -> Result<J, TooDeep> {
    Ok(match v {
        Value::Null => json!({"null": null}),
        Value::Bool(b) => json!({"bool": b}),
        Value::Int(i) => json!({"int": i}),
        Value::Float(f) => json!({"float": float_text(*f)}),
        Value::Str(s) => json!({"str": s}),
        Value::List(l) => {
            if depth >= MAX_DEPTH {
                return Err(TooDeep);
            }
            let items = l
                .iter()
                .map(|x| typed_at(x, depth + 1))
                .collect::<Result<Vec<J>, TooDeep>>()?;
            json!({"list": items})
        }
        Value::Map(m) => {
            if depth >= MAX_DEPTH {
                return Err(TooDeep);
            }
            let mut out = Map::new();
            for (k, x) in m {
                out.insert(k.clone(), typed_at(x, depth + 1)?);
            }
            json!({"map": J::Object(out)})
        }
    })
}

/// Canonical JSON text (see the module contract).
pub fn canonical_json(v: &J) -> String {
    crate::risk::approval::canonical(v)
}

/// The canonical text of a value's typed JSON.
pub fn canonical_value(v: &Value) -> Result<String, TooDeep> {
    Ok(canonical_json(&typed_json(v)?))
}

/// HMAC-SHA256 (lowercase hex) with `key` over the canonical JSON of
/// `{"domain": domain, "body": body}` (see the module contract).
pub fn keyed_digest(key: &[u8], domain: &str, body: &J) -> String {
    crate::risk::approval::keyed(key, &json!({"domain": domain, "body": body}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn canon(v: &Value) -> String {
        canonical_value(v).unwrap()
    }

    fn map(entries: &[(&str, Value)]) -> Value {
        Value::Map(
            entries
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
        )
    }

    /// No two values of different type or content share a canonical form,
    /// at the top level or nested (the G-4 collision of the legacy JSON).
    #[test]
    fn values_of_different_types_never_collide() {
        let s = |x: &str| Value::Str(x.to_string());
        let samples = vec![
            Value::Null,
            s(""),
            s("null"),
            s("1"),
            s("1.5"),
            s("true"),
            s("[]"),
            s("{}"),
            Value::Int(1),
            Value::Int(0),
            Value::Float(1.0),
            Value::Float(1.5),
            Value::Float(0.0),
            Value::Float(-0.0),
            Value::Bool(true),
            Value::Bool(false),
            Value::List(vec![]),
            Value::Map(BTreeMap::new()),
            Value::List(vec![Value::Int(1)]),
            Value::List(vec![s("1")]),
            Value::List(vec![Value::Float(1.5)]),
            Value::List(vec![s("1.5")]),
            Value::List(vec![Value::Null]),
            Value::List(vec![s("")]),
            Value::List(vec![Value::List(vec![])]),
            Value::List(vec![Value::Map(BTreeMap::new())]),
            map(&[("k", Value::Int(1))]),
            map(&[("k", s("1"))]),
            map(&[("k", Value::Null)]),
            map(&[("k", Value::List(vec![]))]),
            map(&[("k", Value::Map(BTreeMap::new()))]),
            Value::List(vec![map(&[("list", Value::List(vec![]))])]),
            map(&[("list", Value::List(vec![]))]),
            s("caf\u{e9}"),
            s("cafe\u{301}"),
        ];
        let forms: Vec<String> = samples.iter().map(canon).collect();
        for (i, a) in forms.iter().enumerate() {
            for (j, b) in forms.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b, "{:?} and {:?} collide", samples[i], samples[j]);
                }
            }
        }
    }

    #[test]
    fn the_form_is_fixed_and_deterministic() {
        let v = map(&[
            ("b", Value::List(vec![Value::Float(1.5), Value::Int(-3)])),
            ("a", Value::Str("x\"y".into())),
            ("\u{e9}", Value::Bool(false)),
            ("Z", Value::Null),
        ]);
        let want = r#"{"map":{"Z":{"null":null},"a":{"str":"x\"y"},"b":{"list":[{"float":"1.5"},{"int":-3}]},"é":{"bool":false}}}"#;
        assert_eq!(canon(&v), want);
        // The same value built in another order gives the same bytes.
        let w = map(&[
            ("Z", Value::Null),
            ("\u{e9}", Value::Bool(false)),
            ("a", Value::Str("x\"y".into())),
            ("b", Value::List(vec![Value::Float(1.5), Value::Int(-3)])),
        ]);
        assert_eq!(canon(&w), want);
        // List order is meaningful.
        assert_ne!(
            canon(&Value::List(vec![Value::Int(1), Value::Int(2)])),
            canon(&Value::List(vec![Value::Int(2), Value::Int(1)]))
        );
    }

    #[test]
    fn float_text_is_shortest_round_trip() {
        assert_eq!(float_text(1.5), "1.5");
        assert_eq!(float_text(1.0), "1");
        assert_eq!(float_text(-0.0), "-0");
        assert_eq!(float_text(0.1 + 0.2), "0.30000000000000004");
        assert_eq!(float_text(f64::NAN), "NaN");
        assert_eq!(float_text(f64::INFINITY), "inf");
        assert_eq!(float_text(f64::NEG_INFINITY), "-inf");
        assert_eq!(float_text(1e300), format!("1{}", "0".repeat(300)));
        assert_eq!(
            canon(&Value::Int(i64::MIN)),
            r#"{"int":-9223372036854775808}"#
        );
    }

    #[test]
    fn depth_is_bounded_and_never_truncated() {
        let mut v = Value::Int(1);
        for _ in 0..MAX_DEPTH {
            v = Value::List(vec![v]);
        }
        assert!(typed_json(&v).is_ok());
        let deeper = Value::List(vec![v.clone()]);
        assert_eq!(typed_json(&deeper), Err(TooDeep));
        let mut m = Value::Int(1);
        for _ in 0..=MAX_DEPTH {
            m = map(&[("k", m)]);
        }
        assert_eq!(typed_json(&m), Err(TooDeep));
        assert!(TooDeep.to_string().contains("the value is not shown"));
    }

    #[test]
    fn keyed_digests_are_domain_separated_and_keyed() {
        let body = json!({"x": 1});
        let k1 = [7u8; 32];
        let k2 = [8u8; 32];
        let a = keyed_digest(&k1, "sinter-test/a", &body);
        assert_eq!(a.len(), 64);
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(a, keyed_digest(&k1, "sinter-test/a", &body));
        assert_ne!(a, keyed_digest(&k1, "sinter-test/b", &body));
        assert_ne!(a, keyed_digest(&k2, "sinter-test/a", &body));
        // Not the unkeyed SHA-256 of the same bytes.
        let plain = crate::risk::approval::sha256_hex(
            canonical_json(&json!({"domain": "sinter-test/a", "body": body})).as_bytes(),
        );
        assert_ne!(a, plain);
    }
}
