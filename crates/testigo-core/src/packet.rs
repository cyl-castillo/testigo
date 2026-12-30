//! Proof-packet verification (SPEC §2.4), Testigo profile.

use std::fmt;

use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::json::{self, Value};
use crate::line::{hex, is_event, is_hash, is_integer, optional, recomputes, safe_integer, sha256, sha256_hex, text};

const FORMAT: &str = "testigo-proofpack/v0.1";
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE: &str = "https://github.com/cyl-castillo/testigo/attestation/v0.1";

/// What a verified packet has to say. A packet embeds its own public key, so
/// `key_id` proves who signed only after comparing it with the publisher over
/// another channel (SPEC §2.1).
#[derive(Clone, Debug, PartialEq)]
pub struct Verified {
    /// sha256 of the signer's public key.
    pub key_id: String,
    /// Redacted entries and stubs must be shown to the reader (SPEC §2.4, step 7).
    pub counts: Counts,
    pub timestamp: Timestamp,
    /// The signed in-toto statement.
    pub statement: Value,
}

/// How many entries the packet carries, and how each was checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub entries: usize,
    /// Full lines whose content hash was recomputed.
    pub recomputed: usize,
    /// Lines the producer declares redacted: linkage only.
    pub redacted: usize,
    /// Events of another case, reduced to their hashes: linkage only.
    pub stubs: usize,
}

/// The packet's RFC 3161 timestamp (SPEC §2.5). It is never verified here: that
/// takes the token's CMS signature and the authority's certificate chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timestamp {
    None,
    /// Present, and it names this packet's signature.
    Declared,
    /// Present, but for some other signature.
    Mismatch,
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Timestamp::None => "none",
            Timestamp::Declared => "declared",
            Timestamp::Mismatch => "mismatch",
        })
    }
}

/// The first check a packet failed. Displays as the suite's `firstFailure` code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Format,
    Payload,
    PayloadType,
    KeyId,
    Signature,
    StatementType,
    PredicateType,
    Predicate,
    RedactionCount,
    Subject,
    Events,
    Range,
    Entry,
    Sequence,
    Digest,
    Linkage,
    ContentHash,
    ProcessContext,
    Timestamps,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Failure::Format => "format",
            Failure::Payload => "payload",
            Failure::PayloadType => "payloadType",
            Failure::KeyId => "keyid",
            Failure::Signature => "signature",
            Failure::StatementType => "statementType",
            Failure::PredicateType => "predicateType",
            Failure::Predicate => "predicate",
            Failure::RedactionCount => "redactionCount",
            Failure::Subject => "subject",
            Failure::Events => "events",
            Failure::Range => "range",
            Failure::Entry => "entry",
            Failure::Sequence => "sequence",
            Failure::Digest => "digest",
            Failure::Linkage => "linkage",
            Failure::ContentHash => "contentHash",
            Failure::ProcessContext => "processContext",
            Failure::Timestamps => "timestamps",
        })
    }
}

impl std::error::Error for Failure {}

/// Verifies a parsed packet against SPEC §2.4, steps 1–8.
pub fn verify(packet: &Value) -> Result<Verified, Failure> {
    ensure(text(packet, "format") == Some(FORMAT), Failure::Format)?;
    let envelope = open_envelope(packet)?;

    // `parse`, not `parse_lossy`: the digest below covers these exact strings.
    let statement = json::parse(&String::from_utf8_lossy(&envelope.payload)).map_err(|_| Failure::Payload)?;
    let segment = check_structure(&statement)?;
    let digest = sha256_hex(&[segment.events.stringify().as_bytes()]);
    ensure(segment.digest == Some(digest.as_str()), Failure::Digest)?;

    let counts = check_chain(&segment)?;
    ensure(
        segment.redaction_count == counts.redacted as f64,
        Failure::RedactionCount,
    )?;
    check_process_context(segment.predicate)?;
    check_window(segment.predicate, &segment.entries)?;

    Ok(Verified {
        key_id: envelope.key_id,
        counts,
        timestamp: timestamp(packet.get("timestamp"), &envelope.signature),
        statement,
    })
}

struct Envelope {
    key_id: String,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// Steps 1–3: the envelope's shape, key id and signature.
fn open_envelope(packet: &Value) -> Result<Envelope, Failure> {
    let public_key = text(packet, "publicKey").ok_or(Failure::Payload)?;
    let envelope = packet.get("envelope").ok_or(Failure::Payload)?;
    let payload = text(envelope, "payload").ok_or(Failure::Payload)?;
    let signatures = envelope
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or(Failure::Payload)?;
    ensure(
        text(envelope, "payloadType") == Some(PAYLOAD_TYPE),
        Failure::PayloadType,
    )?;

    let public_key = decode_base64(public_key).ok_or(Failure::KeyId)?;
    let key_id = sha256_hex(&[&public_key]);
    let entry = signatures.first().unwrap_or(&Value::Null);
    ensure(text(entry, "keyid") == Some(key_id.as_str()), Failure::KeyId)?;

    let payload = decode_base64(payload).ok_or(Failure::Signature)?;
    let signature = text(entry, "sig").and_then(decode_base64).ok_or(Failure::Signature)?;
    let mut signed = format!("DSSEv1 {} {PAYLOAD_TYPE} {} ", PAYLOAD_TYPE.len(), payload.len()).into_bytes();
    signed.extend_from_slice(&payload);
    ensure(signature_holds(&public_key, &signed, &signature), Failure::Signature)?;
    Ok(Envelope {
        key_id,
        payload,
        signature,
    })
}

/// Plain `verify` would accept small-order keys, under which one signature can fit
/// every payload (SPEC §2.4).
fn signature_holds(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match (VerifyingKey::try_from(public_key), Signature::from_slice(signature)) {
        (Ok(key), Ok(signature)) => key.verify_strict(message, &signature).is_ok(),
        _ => false,
    }
}

/// DSSE accepts both base64 alphabets. Padding is optional and ASCII whitespace
/// is skipped.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let standard: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    ENGINE.decode(standard).ok()
}

/// The parts of a structurally valid statement that the later steps check.
struct Segment<'a> {
    predicate: &'a Value,
    digest: Option<&'a str>,
    events: &'a Value,
    entries: Vec<Entry<'a>>,
    prev_hash_before: &'a str,
    redaction_count: f64,
}

struct Entry<'a> {
    prev_hash: String,
    hash: String,
    /// `None` for a stub.
    line: Option<Line<'a>>,
}

struct Line<'a> {
    raw: &'a str,
    redacted: bool,
    ts: f64,
}

/// Step 4: types, required fields, inclusive range and every sequence (§2.3.1).
/// Unknown members, kinds, actors and newer line versions are allowed.
fn check_structure(statement: &Value) -> Result<Segment<'_>, Failure> {
    ensure(statement.as_object().is_some(), Failure::Payload)?;
    ensure(text(statement, "_type") == Some(STATEMENT_TYPE), Failure::StatementType)?;
    ensure(
        text(statement, "predicateType") == Some(PREDICATE_TYPE),
        Failure::PredicateType,
    )?;

    let predicate = statement.get("predicate").ok_or(Failure::Predicate)?;
    let head = predicate.get("ledgerHead");
    ensure(
        text(predicate, "project").is_some()
            && text(predicate, "generator").is_some()
            && predicate.get("exportedAtMs").is_some_and(is_integer)
            && optional(predicate.get("caseId"), |v| *v == Value::Null || v.as_str().is_some())
            && optional(head, |head| {
                head.as_object().is_some()
                    && optional(head.get("seq"), |v| *v == Value::Null || is_integer(v))
                    && optional(head.get("hash"), |v| *v == Value::Null || v.as_str().is_some())
            }),
        Failure::Predicate,
    )?;

    // Omitted means zero (§2.3.1).
    let redaction_count = predicate.get("redactionCount");
    ensure(
        optional(redaction_count, |v| is_integer(v) && v.as_f64() >= Some(0.0)),
        Failure::RedactionCount,
    )?;
    let redaction_count = redaction_count.and_then(Value::as_f64).unwrap_or(0.0);

    let subject = statement.get("subject").and_then(Value::as_array).unwrap_or_default();
    ensure(
        !subject.is_empty() && subject.iter().all(is_descriptor),
        Failure::Subject,
    )?;
    let digest = subject[0].get("digest").and_then(|digest| text(digest, "sha256"));

    let events = predicate.get("events").ok_or(Failure::Events)?;
    let items = events.as_array().ok_or(Failure::Events)?;
    let (from_seq, prev_hash_before) = check_range(predicate.get("range"), items.len()).ok_or(Failure::Range)?;
    let entries = items
        .iter()
        .zip(from_seq..)
        .map(|(item, seq)| check_entry(item, seq))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Segment {
        predicate,
        digest,
        events,
        entries,
        prev_hash_before,
        redaction_count,
    })
}

fn is_descriptor(value: &Value) -> bool {
    let digest = value.get("digest").and_then(Value::as_object);
    text(value, "name").is_some()
        && digest.is_some_and(|d| d.iter().next().is_some() && d.iter().all(|(_, v)| v.as_str().is_some()))
}

/// The first sequence and the hash before it, if the range is inclusive,
/// nonempty and spans exactly `entries` events.
fn check_range(range: Option<&Value>, entries: usize) -> Option<(u64, &str)> {
    let range = range?;
    let (from, to) = (safe_integer(range.get("fromSeq"))?, safe_integer(range.get("toSeq"))?);
    let before = text(range, "prevHashBefore")?;
    let anchored = if from == 0 {
        before == "genesis"
    } else {
        is_hash(before)
    };
    (to >= from && entries as u64 == to - from + 1 && anchored).then_some((from, before))
}

fn check_entry(entry: &Value, seq: u64) -> Result<Entry<'_>, Failure> {
    let members = entry.as_object().ok_or(Failure::Entry)?;
    let only = |allowed: &[&str]| members.iter().all(|(name, _)| allowed.contains(&name));
    let (event, line) = if members.get("line").is_some() {
        let raw = text(entry, "line").ok_or(Failure::Entry)?;
        let redacted = entry.get("redacted").and_then(Value::as_bool).ok_or(Failure::Entry)?;
        ensure(only(&["line", "redacted"]), Failure::Entry)?;
        let event = json::parse_lossy(raw).map_err(|_| Failure::Entry)?;
        ensure(is_event(&event), Failure::Entry)?;
        let ts = event.get("ts").and_then(Value::as_f64).ok_or(Failure::Entry)?;
        (event, Some(Line { raw, redacted, ts }))
    } else {
        let stub = entry
            .get("stub")
            .filter(|stub| stub.as_object().is_some())
            .ok_or(Failure::Entry)?;
        // `kind` is optional on legacy stubs, as in the published schema.
        ensure(
            only(&["stub"]) && optional(stub.get("kind"), |v| v.as_str().is_some()),
            Failure::Entry,
        )?;
        (stub.clone(), None)
    };
    ensure(safe_integer(event.get("seq")) == Some(seq), Failure::Sequence)?;
    match (text(&event, "prevHash"), text(&event, "hash")) {
        (Some(prev_hash), Some(hash)) if is_hash(hash) && (prev_hash == "genesis" || is_hash(prev_hash)) => Ok(Entry {
            prev_hash: prev_hash.into(),
            hash: hash.into(),
            line,
        }),
        _ => Err(Failure::Entry),
    }
}

/// Steps 5 and 6: every entry links to the previous one, and every line that is
/// not redacted still matches its content hash.
fn check_chain(segment: &Segment<'_>) -> Result<Counts, Failure> {
    let mut counts = Counts {
        entries: segment.entries.len(),
        ..Counts::default()
    };
    let mut previous = segment.prev_hash_before;
    for entry in &segment.entries {
        ensure(entry.prev_hash == previous, Failure::Linkage)?;
        match &entry.line {
            None => counts.stubs += 1,
            Some(line) if line.redacted => counts.redacted += 1,
            Some(line) => {
                ensure(recomputes(line.raw, &entry.hash), Failure::ContentHash)?;
                counts.recomputed += 1;
            }
        }
        previous = &entry.hash;
    }
    Ok(counts)
}

/// Step 6c, shapes: every process-context member is optional, and well-formed
/// when present (§2.6).
fn check_process_context(predicate: &Value) -> Result<(), Failure> {
    let named = |v: &Value, name| text(v, name).is_some_and(|text| !text.is_empty());
    let nonempty = |v: &Value| v.as_str().is_some_and(|text| !text.is_empty());
    let every = |v: &Value, check: &dyn Fn(&Value) -> bool| v.as_array().is_some_and(|items| items.iter().all(check));
    let is_object = |v: &Value| v.as_object().is_some();

    let provider = optional(predicate.get("provider"), |provider| {
        provider
            .get("harness")
            .is_some_and(|harness| named(harness, "name") && named(harness, "version"))
            && optional(provider.get("agent"), is_object)
            && optional(provider.get("languageModels"), |models| every(models, &is_object))
    });
    let artifacts = optional(predicate.get("contextArtifacts"), |artifacts| {
        every(artifacts, &|artifact| {
            let content = match (artifact.get("uri"), artifact.get("data")) {
                (Some(content), None) | (None, Some(content)) => nonempty(content),
                _ => false,
            };
            content
                && optional(artifact.get("digest"), |digest| {
                    text(digest, "sha256").is_some_and(is_hash)
                })
                && optional(artifact.get("tags"), |tags| every(tags, &nonempty))
        })
    });
    ensure(
        provider && artifacts && optional(predicate.get("owner"), nonempty),
        Failure::ProcessContext,
    )
}

/// Step 6c, window: declared together, and equal to the `ts` of the first and
/// last entries that carry a line.
fn check_window(predicate: &Value, entries: &[Entry<'_>]) -> Result<(), Failure> {
    let (start, end) = match (predicate.get("startTimestamp"), predicate.get("endTimestamp")) {
        (None, None) => return Ok(()),
        (Some(start), Some(end)) => (start, end),
        _ => return Err(Failure::Timestamps),
    };
    let mut times = entries
        .iter()
        .filter_map(|entry| entry.line.as_ref())
        .map(|line| line.ts);
    let first = times.next();
    let last = times.next_back().or(first);
    let declared = |value: &Value| value.as_str().and_then(epoch_ms).map(|ms| ms as f64);
    ensure(
        first.is_some() && declared(start) == first && declared(end) == last,
        Failure::Timestamps,
    )
}

/// Milliseconds since the epoch for an RFC 3339 time in UTC (`Z`). Digits past
/// the millisecond are dropped, as `Date.parse` does.
fn epoch_ms(text: &str) -> Option<i64> {
    const DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());

    let text = text.strip_suffix('Z')?;
    let (clock, fraction) = text.split_once('.').unwrap_or((text, "0"));
    let punctuated = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if clock.len() != 19 || !digits(fraction) || punctuated.iter().any(|(at, byte)| clock.as_bytes()[*at] != *byte) {
        return None;
    }
    let field = |from: usize, to: usize| clock.get(from..to).filter(|t| digits(t))?.parse::<i64>().ok();
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    let millisecond: i64 = format!("{fraction:0<3}")[..3].parse().ok()?;

    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let length = |month: i64| DAYS[month as usize - 1] + i64::from(month == 2 && leap);
    if !(1..=12).contains(&month) || !(1..=length(month)).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let past = year - 1;
    let days = past * 365 + past.div_euclid(4) - past.div_euclid(100)
        + past.div_euclid(400)
        + (1..month).map(length).sum::<i64>()
        + day
        - 719_163; // 1970-01-01, counted from 0001-01-01 as day 1
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millisecond)
}

/// Step 8. Checks only that the token is about this signature.
fn timestamp(timestamp: Option<&Value>, signature: &[u8]) -> Timestamp {
    let Some(timestamp) = timestamp.filter(|t| text(t, "type") == Some("rfc3161")) else {
        return Timestamp::None;
    };
    let digest = sha256(&[signature]);
    let imprint = text(timestamp, "messageImprint").is_some_and(|imprint| imprint.eq_ignore_ascii_case(&hex(&digest)));
    let token = text(timestamp, "token").and_then(decode_base64).unwrap_or_default();
    let named = token.windows(digest.len()).any(|window| window == digest);
    if imprint && named {
        Timestamp::Declared
    } else {
        Timestamp::Mismatch
    }
}

fn ensure(holds: bool, failure: Failure) -> Result<(), Failure> {
    if holds {
        Ok(())
    } else {
        Err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_may_use_either_alphabet_and_leave_out_the_padding() {
        // The bits after the last whole byte do not count: 8 and 9 differ in one.
        for text in ["+/8=", "-_8=", "+/8", " +\n/8=\t", "+/9="] {
            assert_eq!(decode_base64(text), Some(vec![0xfb, 0xff]), "{text:?}");
        }
        for text in ["+/8*", "+", "=+/8"] {
            assert_eq!(decode_base64(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_subject_needs_a_digest() {
        let failure = |digest: &str| {
            let statement = format!(
                r#"{{"_type":"{STATEMENT_TYPE}","subject":[{{"name":"ledger","digest":{digest}}}],"predicateType":"{PREDICATE_TYPE}","predicate":{{"project":"p","generator":"g","exportedAtMs":1}}}}"#
            );
            check_structure(&json::parse(&statement).unwrap()).err()
        };
        for digest in ["{}", "[]", "null", r#"{"sha256":1}"#] {
            assert_eq!(failure(digest), Some(Failure::Subject), "{digest}");
        }
        // Good enough to go on to the next check: there are no events.
        assert_eq!(failure(r#"{"sha256":"x"}"#), Some(Failure::Events));
    }

    #[test]
    fn a_time_is_a_real_moment_in_utc() {
        // As `Date.parse` computes them.
        for (text, ms) in [
            ("1970-01-01T00:00:00Z", 0),
            ("1969-12-31T23:59:59.999Z", -1),
            ("2000-02-29T00:00:00Z", 951_782_400_000),
            ("2024-02-29T23:59:59.9999Z", 1_709_251_199_999),
            ("9999-12-31T23:59:59.999Z", 253_402_300_799_999),
            ("0001-01-01T00:00:00Z", -62_135_596_800_000),
            ("0000-01-01T00:00:00Z", -62_167_219_200_000),
        ] {
            assert_eq!(epoch_ms(text), Some(ms), "{text}");
        }
        for text in [
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-32T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+00:00",
            "2026-01-01T00:00:00",
            "2026-01-01 00:00:00Z",
            "+026-01-01T00:00:00Z",
            "2026-1-1T00:00:00Z",
        ] {
            assert_eq!(epoch_ms(text), None, "{text}");
        }
    }
}
