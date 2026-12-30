//! The verifier against the conformance suite: the same vectors, the same
//! verdicts and the same failure codes as the other implementations.

use std::fs;
use std::path::{Path, PathBuf};

use testigo_core::json::{self, Value};
use testigo_core::packet::{self, Verified};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: PathBuf) -> Value {
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    json::parse(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The file name, packet and expected verdict of every vector in a manifest.
fn vectors(dir: &str) -> Vec<(String, Value, Value)> {
    let dir = repo().join(dir);
    let manifest = read(dir.join("manifest.json"));
    let vectors = manifest
        .get("vectors")
        .and_then(Value::as_array)
        .expect("a list of vectors");
    vectors
        .iter()
        .map(|vector| {
            let file = vector
                .get("file")
                .and_then(Value::as_str)
                .expect("a file name")
                .to_string();
            let packet = read(dir.join(&file));
            (file, packet, vector.get("expect").expect("an expected verdict").clone())
        })
        .collect()
}

/// `{"valid":…}` in the manifest's shape, with only the members `like` has.
fn verdict(result: Result<Verified, packet::Failure>, like: &Value) -> Value {
    let text = match result {
        Err(failure) => format!(r#"{{"valid":false,"firstFailure":"{failure}"}}"#),
        Ok(verified) => {
            let mut text = r#"{"valid":true"#.to_string();
            if like.get("counts").is_some() {
                let counts = verified.counts;
                text += &format!(
                    r#","counts":{{"entries":{},"recomputed":{},"redacted":{},"stubs":{}}}"#,
                    counts.entries, counts.recomputed, counts.redacted, counts.stubs
                );
            }
            text + &format!(r#","timestamp":"{}"}}"#, verified.timestamp)
        }
    };
    json::parse(&text).unwrap()
}

#[test]
fn every_testigo_vector_gets_its_verdict() {
    let vectors = vectors("conformance/vectors");
    assert!(vectors.len() >= 83, "only {} vectors", vectors.len());
    let wrong: Vec<String> = vectors
        .iter()
        .filter_map(|(file, packet, expect)| {
            let got = verdict(packet::verify(packet), expect);
            (got != *expect).then(|| format!("{file}: got {got}, want {expect}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {}:\n{}",
        wrong.len(),
        vectors.len(),
        wrong.join("\n")
    );
}

/// This verifier implements the Testigo profile only, and a packet cannot pick
/// a more permissive one (§2.3.1). Same codes as the CLI, see hash.test.mjs.
#[test]
fn session_chain_drafts_do_not_pass_as_testigo_packets() {
    for (file, packet, _) in vectors("predicate/vectors") {
        let expected = match file.as_str() {
            "sc-invalid-payload-type.proofpack.json" => "payloadType",
            "sc-invalid-statement-type.proofpack.json" => "statementType",
            "sc-invalid-predicate-type.proofpack.json" => "predicate",
            _ => "predicateType",
        };
        let failure = packet::verify(&packet).expect_err(&file);
        assert_eq!(failure.to_string(), expected, "{file}");
    }
}

#[test]
fn published_examples_verify_and_name_their_signer() {
    for name in ["demo", "fixy-deploy-verification"] {
        let packet = read(repo().join(format!("examples/{name}.proofpack.json")));
        let verified = packet::verify(&packet).unwrap_or_else(|e| panic!("{name}: {e}"));
        let signature = packet
            .get("envelope")
            .and_then(|e| e.get("signatures"))
            .and_then(Value::as_array)
            .unwrap();
        assert_eq!(
            signature[0].get("keyid").and_then(Value::as_str),
            Some(verified.key_id.as_str()),
            "{name}"
        );
        assert!(
            verified.statement.get("predicate").is_some(),
            "{name}: the statement is returned"
        );
    }
}

#[test]
fn text_that_is_not_a_packet_fails_without_panicking() {
    for text in [
        "null",
        "[]",
        "{}",
        "7",
        r#""testigo-proofpack/v0.1""#,
        r#"{"format":"testigo-proofpack/v0.1"}"#,
        r#"{"format":"testigo-proofpack/v0.1","envelope":null}"#,
        r#"{"format":"testigo-proofpack/v0.1","publicKey":"","envelope":{"payload":"","payloadType":"application/vnd.in-toto+json","signatures":[]}}"#,
        r#"{"format":"testigo-proofpack/v0.1","publicKey":"*","envelope":{"payload":"","payloadType":"application/vnd.in-toto+json","signatures":[null]}}"#,
    ] {
        assert!(packet::verify(&json::parse(text).unwrap()).is_err(), "{text}");
    }
}
