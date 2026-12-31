//! One ledger line: its fields (SPEC §1.2) and its content hash (§1.5).

use sha2::{Digest, Sha256};

use crate::json::Value;

/// The integers JavaScript numbers hold exactly; the protocol's upper bound for
/// `seq` and `schemaVersion` (SPEC §2.3.1).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// sha256 over the concatenation of `parts`.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The same digest as the protocol writes it, in lowercase hex.
pub(crate) fn sha256_hex(parts: &[&[u8]]) -> String {
    hex(&sha256(parts))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `text` is a sha256 as the protocol writes it: 64 lowercase hex digits.
pub(crate) fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A non-negative integer that every implementation reads exactly.
pub(crate) fn safe_integer(value: Option<&Value>) -> Option<u64> {
    let number = value?.as_f64()?;
    (number.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(&number)).then_some(number as u64)
}

/// The required fields of §1.2 with their types, and the types of the optional
/// ones. `seq`, `prevHash` and `hash` are common to stubs and checked apart.
pub(crate) fn is_event(event: &Value) -> bool {
    event.get("ts").is_some_and(is_integer)
        && text(event, "caseId").is_some()
        && text(event, "kind").is_some()
        && text(event, "actor").is_some_and(|actor| !actor.is_empty())
        && event
            .get("payload")
            .is_some_and(|payload| payload.as_object().is_some())
        && optional(event.get("schemaVersion"), |v| safe_integer(Some(v)) >= Some(1))
        && ["turnId", "termId", "sessionId"]
            .iter()
            .all(|name| optional(event.get(name), |v| v.as_str().is_some()))
}

/// A member that may be absent but not malformed. `null` is not absence (§1.2).
pub(crate) fn optional(value: Option<&Value>, check: impl FnOnce(&Value) -> bool) -> bool {
    value.is_none_or(check)
}

pub(crate) fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name)?.as_str()
}

pub(crate) fn is_integer(value: &Value) -> bool {
    value.as_f64().is_some_and(|number| number.fract() == 0.0)
}

/// The line around its content hash: everything before the value of the final
/// `hash` member, the value, and everything after it. `None` when `hash` is not
/// the final member or its value is not a sha256.
fn split_at_hash(line: &str) -> Option<(&str, &str, &str)> {
    const WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];
    let until_quote = line
        .trim_end_matches(WHITESPACE)
        .strip_suffix('}')?
        .trim_end_matches(WHITESPACE);
    let until_value = until_quote.strip_suffix('"')?;
    let (before, hash) = until_value.split_at_checked(until_value.len().checked_sub(64)?)?;
    let name = before
        .strip_suffix('"')?
        .trim_end_matches(WHITESPACE)
        .strip_suffix(':')?
        .trim_end_matches(WHITESPACE);
    (is_hash(hash) && name.ends_with("\"hash\"")).then_some((before, hash, &line[until_value.len()..]))
}

/// Whether the line's bytes still match `hash`, the content hash it parses to.
/// Every byte except the 64 digits of the value is covered.
pub(crate) fn recomputes(line: &str, hash: &str) -> bool {
    split_at_hash(line).is_some_and(|(before, value, after)| {
        value == hash && sha256_hex(&[before.as_bytes(), after.as_bytes()]) == hash
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_covers_the_parts_as_one_text() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex(&[b"abc"]), abc);
        assert_eq!(sha256_hex(&[b"a", b"", b"bc"]), abc);
    }

    #[test]
    fn hash_has_to_be_the_final_member_and_nothing_around_it_changes() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        for (before, after) in [
            (format!(r#"{{"seq":0,"payload":{{"hash":"{b}"}},"hash":""#), "\"}"),
            (r#"{"seq":0,"hash" : ""#.to_string(), "\" } \t"),
            (r#"{"hash":""#.to_string(), "\"}"),
        ] {
            let line = format!("{before}{a}{after}");
            assert_eq!(
                split_at_hash(&line),
                Some((before.as_str(), a.as_str(), after)),
                "{line}"
            );
        }
        for line in [
            format!(r#"{{"seq":0,"hash":"{a}","extra":1}}"#),
            format!(r#"{{"seq":0,"hash":"{a}","payload":{{"tampered":true}}}}"#),
            format!(r#"{{"seq":0,"hash":"{}"}}"#, "A".repeat(64)),
            format!(r#"{{"seq":0,"hash":"{}"}}"#, "a".repeat(63)),
            format!(r#"{{"seq":0,"hash":"{}"}}"#, "a".repeat(65)),
            format!(r#"{{"seq":0,"digest":"{a}"}}"#),
            format!(r#"{{"seq":0,"payload":{{"hash":"{a}"}}}}"#),
            format!(r#"{{"seq":0,"hash":"{a}""#),
            format!(r#"{{"hash":"ñ{}"}}"#, "a".repeat(63)),
            String::new(),
            "}".to_string(),
        ] {
            assert_eq!(split_at_hash(&line), None, "{line}");
        }
    }
}
