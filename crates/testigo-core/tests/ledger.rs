//! The ledger as a producer uses it: what is written, what survives a crash,
//! and what is refused.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use testigo_core::ledger::{Error, Event, Ledger, NewEvent};

/// A ledger path in a directory no other test uses.
fn ledger(name: &str) -> Ledger {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ledger").join(name);
    let _ = fs::remove_dir_all(&dir);
    Ledger::at(dir.join("events.jsonl"))
}

fn event(text: &str) -> NewEvent {
    NewEvent {
        ts: Some(1),
        case_id: "case".into(),
        kind: "prompt".into(),
        actor: "human".into(),
        payload: format!(r#"{{"text":"{text}"}}"#).parse().unwrap(),
        ..NewEvent::default()
    }
}

fn append(ledger: &Ledger, text: &str) -> Result<Event, Error> {
    ledger.append(|_| vec![event(text)]).map(|mut events| events.remove(0))
}

fn bytes(ledger: &Ledger) -> Vec<u8> {
    fs::read(ledger.path()).unwrap()
}

/// Adds bytes behind the library's back.
fn tamper(ledger: &Ledger, bytes: &[u8]) {
    let mut contents = fs::read(ledger.path()).unwrap_or_default();
    contents.extend_from_slice(bytes);
    fs::create_dir_all(ledger.path().parent().unwrap()).unwrap();
    fs::write(ledger.path(), contents).unwrap();
}

fn lock_of(ledger: &Ledger) -> PathBuf {
    PathBuf::from(format!("{}.lock", ledger.path().display()))
}

/// The chain holds, the file is exactly `events`, and no lock is left behind.
fn check(ledger: &Ledger, events: &[Event]) {
    let contents = ledger.read().unwrap();
    assert_eq!(contents.events, events);
    assert!(!contents.torn_tail);
    let report = contents.verify();
    assert_eq!((report.total, report.broken_at_seq), (events.len(), None));
    assert!(!lock_of(ledger).exists());
}

#[test]
fn events_are_sealed_byte_for_byte_as_the_javascript_core_seals_them() {
    let ledger = ledger("golden");
    let written = ledger
        .append(|_| {
            vec![
                NewEvent {
                    ts: Some(1789000000000),
                    case_id: "jira:CONF-1".into(),
                    turn_id: Some("turn-1".into()),
                    kind: "prompt".into(),
                    term_id: Some("t-1".into()),
                    session_id: Some("s-1".into()),
                    actor: "human".into(),
                    payload: r#"{ "prompt": "fix \"it\" — ñ 🔒\n", "n": 1.5 }"#.parse().unwrap(),
                },
                NewEvent {
                    ts: Some(0),
                    case_id: "unbound".into(),
                    kind: "snapshot".into(),
                    actor: "system".into(),
                    // As in JavaScript, an empty optional field is an absent one.
                    turn_id: Some(String::new()),
                    ..NewEvent::default()
                },
            ]
        })
        .unwrap();
    let golden = concat!(
        r#"{"schemaVersion":2,"seq":0,"ts":1789000000000,"caseId":"jira:CONF-1","turnId":"turn-1","kind":"prompt","termId":"t-1","sessionId":"s-1","actor":"human","payload":{"prompt":"fix \"it\" — ñ 🔒\n","n":1.5},"prevHash":"genesis","hash":"1354625c94e4add8f44e31051fe64d85a083d24b0db724d287b53ce3f78b15fa"}"#,
        "\n",
        r#"{"schemaVersion":2,"seq":1,"ts":0,"caseId":"unbound","kind":"snapshot","actor":"system","payload":{},"prevHash":"1354625c94e4add8f44e31051fe64d85a083d24b0db724d287b53ce3f78b15fa","hash":"dfb2fc67f275720dddf5984d17396b646fdfb43eae1a2bdc96da7a6b30aee756"}"#,
        "\n",
    );
    assert_eq!(String::from_utf8(bytes(&ledger)).unwrap(), golden);
    assert_eq!(
        written.iter().map(|e| format!("{}\n", e.line())).collect::<String>(),
        golden
    );
    check(&ledger, &written);
}

#[test]
fn a_payload_is_recorded_with_the_digits_it_came_with() {
    let ledger = ledger("digits");
    // JavaScript would round the first and shorten the second.
    let payload = r#"{"id":1234567890123456789,"cost":1.50}"#;
    let recorded = ledger.append(|_| {
        vec![NewEvent {
            payload: payload.parse().unwrap(),
            ..event("")
        }]
    });
    let line = recorded.unwrap().remove(0).line().to_string();
    assert!(line.contains(&format!(r#""payload":{payload},"#)), "{line}");
}

#[test]
fn an_event_without_a_time_gets_the_current_one() {
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as f64;
    let before = now();
    let written = ledger("clock")
        .append(|_| {
            vec![NewEvent {
                ts: None,
                ..event("now")
            }]
        })
        .unwrap();
    let ts = written[0].get("ts").and_then(|ts| ts.as_f64()).unwrap();
    assert!((before..=now()).contains(&ts), "{ts}");
}

#[test]
fn building_no_events_writes_nothing() {
    let ledger = ledger("nothing");
    let mut asked = false;
    let written = ledger.append(|_| {
        asked = true;
        Vec::new()
    });
    assert_eq!(written.unwrap(), []);
    assert!(asked);
    assert!(!ledger.path().exists());
    check(&ledger, &[]);
}

#[test]
fn a_complete_last_line_without_a_newline_is_kept() {
    let ledger = ledger("missing-newline");
    let mut events = vec![append(&ledger, "evidence ñ 🔒").unwrap()];
    let mut before = bytes(&ledger);
    assert_eq!(before.pop(), Some(b'\n'));
    fs::write(ledger.path(), &before).unwrap();
    check(&ledger, &events);
    assert_eq!(bytes(&ledger), before, "reading repairs nothing");

    events.push(append(&ledger, "next").unwrap());
    events.push(append(&ledger, "next again").unwrap());
    check(&ledger, &events);
    before.push(b'\n');
    assert!(bytes(&ledger).starts_with(&before));
}

#[test]
fn only_an_unterminated_partial_line_is_removed() {
    for written in [0, 2] {
        let ledger = ledger(&format!("torn-{written}"));
        let mut events: Vec<Event> = (0..written)
            .map(|i| append(&ledger, &format!("{i}: ñ 🔒")).unwrap())
            .collect();
        tamper(&ledger, b"\n \t\n");
        let prefix = bytes(&ledger);
        // Cut inside a UTF-8 character, which reads as more bytes than it is.
        tamper(
            &ledger,
            &[br#"{"seq":2,"payload":""#.as_slice(), &"🔒".as_bytes()[..2]].concat(),
        );
        let torn = bytes(&ledger);

        let contents = ledger.read().unwrap();
        assert!(contents.torn_tail);
        assert_eq!(contents.events, events);
        assert_eq!(bytes(&ledger), torn, "reading repairs nothing");

        events.push(append(&ledger, "after the crash").unwrap());
        check(&ledger, &events);
        assert!(bytes(&ledger).starts_with(&prefix));
    }
}

#[test]
fn a_blank_unterminated_tail_is_separated_without_changing_it() {
    let ledger = ledger("blank-tail");
    let first = append(&ledger, "first").unwrap();
    tamper(&ledger, b" \t");
    let before = bytes(&ledger);
    let second = append(&ledger, "second").unwrap();
    check(&ledger, &[first, second]);
    assert!(bytes(&ledger).starts_with(&[&before[..], b"\n"].concat()));
}

#[test]
fn a_blank_line_is_what_javascript_trims_to_nothing() {
    let ledger = ledger("blank-lines");
    let first = append(&ledger, "first").unwrap();
    // Rust's own `trim` keeps U+FEFF and removes U+0085; JavaScript's is the
    // other way around.
    tamper(&ledger, " \t\u{b}\u{c}\r\u{a0}\u{2003}\u{2028}\u{feff}\n".as_bytes());
    let second = append(&ledger, "second").unwrap();
    check(&ledger, &[first, second]);
    tamper(&ledger, "\u{85}\n".as_bytes());
    assert!(matches!(ledger.read(), Err(Error::Unparseable { index: 3 })));
}

#[test]
fn a_line_that_nests_too_deeply_is_not_taken_for_a_torn_one() {
    for (i, end) in ["", "\n"].iter().enumerate() {
        let ledger = ledger(&format!("deep-{i}"));
        append(&ledger, "first").unwrap();
        // The JavaScript core reads it, so it may be evidence.
        tamper(
            &ledger,
            format!("{}{}{end}", "[".repeat(300), "]".repeat(300)).as_bytes(),
        );
        let before = bytes(&ledger);
        let refused = append(&ledger, "refused").map_err(|error| error.to_string());
        assert_eq!(bytes(&ledger), before);
        assert_eq!(
            refused.unwrap_err(),
            "ledger line at index 1 nests deeper than 256 levels, more than this version reads"
        );
    }
}

#[test]
fn a_complete_line_that_is_not_json_is_corruption_not_a_crash() {
    for (i, suffix) in ["\n", "\n\n \t", "\n{\"seq\":1}\n"].iter().enumerate() {
        let ledger = ledger(&format!("corrupt-{i}"));
        append(&ledger, "kept").unwrap();
        tamper(&ledger, format!("{{\"seq\":1{suffix}").as_bytes());
        let before = bytes(&ledger);
        assert!(
            matches!(ledger.read(), Err(Error::Unparseable { index: 1 })),
            "{suffix:?}"
        );
        let error = append(&ledger, "refused").unwrap_err();
        assert_eq!(
            error.to_string(),
            "unparseable ledger line at index 1 — tampering or corruption"
        );
        assert_eq!(bytes(&ledger), before);
        assert!(!lock_of(&ledger).exists());
    }
}

#[test]
fn a_ledger_that_does_not_end_in_an_event_is_not_continued() {
    let hash = "a".repeat(64);
    for (i, last) in [
        "null".to_string(),
        "{}".to_string(),
        format!(r#"{{"seq":1,"hash":"{}"}}"#, "A".repeat(64)),
        format!(r#"{{"seq":-1,"hash":"{hash}"}}"#),
        format!(r#"{{"seq":"1","hash":"{hash}"}}"#),
    ]
    .iter()
    .enumerate()
    {
        let ledger = ledger(&format!("no-event-{i}"));
        append(&ledger, "kept").unwrap();
        tamper(&ledger, format!("{last}\n").as_bytes());
        let before = bytes(&ledger);
        let refused = append(&ledger, "refused");
        assert!(matches!(refused, Err(Error::BrokenTail)), "{last}: {refused:?}");
        assert_eq!(bytes(&ledger), before);
    }
}

/// A line in some other version, sealed by hand after the last one.
fn append_version(ledger: &Ledger, version: &str) {
    append_sealed(ledger, version, ledger.read().unwrap().events.len());
}

fn append_sealed(ledger: &Ledger, version: &str, seq: usize) {
    let events = ledger.read().unwrap().events;
    let previous = events.last().and_then(|e| e.text("hash")).unwrap_or("genesis");
    let before = format!(
        r#"{{"schemaVersion":{version},"seq":{seq},"ts":1,"caseId":"case","kind":"prompt","actor":"human","payload":{{}},"prevHash":"{previous}","hash":""#
    );
    let hash = sha256(&format!("{before}\"}}"));
    tamper(ledger, format!("{before}{hash}\"}}\n").as_bytes());
}

fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_ledger_with_a_newer_line_version_is_neither_continued_nor_healed() {
    for (i, (version, tail)) in [("3", ""), ("3", r#"{"schemaVersion":3,"se"#), ("2.5", "")]
        .iter()
        .enumerate()
    {
        let ledger = ledger(&format!("newer-{i}"));
        append(&ledger, "first").unwrap();
        append_version(&ledger, version);
        tamper(&ledger, tail.as_bytes());
        let before = bytes(&ledger);

        let mut built = false;
        let refused = ledger.append(|_| {
            built = true;
            vec![event("refused")]
        });
        let refused = refused.expect_err("a newer version").to_string();
        assert!(
            refused.starts_with(&format!(
                "ledger has line version {version}; this producer implements up to 2."
            )),
            "{refused}"
        );
        assert!(!built, "no event is built for a ledger that cannot take it");
        assert_eq!(bytes(&ledger), before);
        assert!(!lock_of(&ledger).exists());

        let contents = ledger.read().unwrap();
        assert_eq!(contents.torn_tail, !tail.is_empty());
        let report = contents.verify();
        assert_eq!(
            (report.total, report.broken_at_seq, report.newer_version_at_seq),
            (2, None, Some(1))
        );
    }
}

#[test]
fn older_line_versions_are_continued() {
    let ledger = ledger("older");
    for version in ["1", "2"] {
        append_version(&ledger, version);
    }
    append(&ledger, "third").unwrap();
    let report = ledger.read().unwrap().verify();
    assert_eq!(
        (report.total, report.broken_at_seq, report.newer_version_at_seq),
        (3, None, None)
    );
}

#[test]
fn verification_names_the_first_event_that_does_not_hold() {
    let original = ledger("tampered");
    for i in 0..4 {
        append(&original, &format!("event {i}")).unwrap();
    }
    let text = String::from_utf8(bytes(&original)).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    // Whole events with the right sequence and the right link, respectively.
    let other = ledger("tampered-other");
    append(&other, "another first").unwrap();
    let foreign = append(&other, "foreign").unwrap();
    let skipping = ledger("tampered-skipping");
    append(&skipping, "first").unwrap();
    append_sealed(&skipping, "2", 5);
    let skipping = String::from_utf8(bytes(&skipping)).unwrap();
    let edits: [(&str, String, u64); 9] = [
        ("an edited payload", text.replace("event 1", "event X"), 1),
        ("a removed line", [lines[0], lines[2], lines[3]].join("\n"), 2),
        ("a removed first line", lines[1..].join("\n"), 1),
        ("swapped lines", [lines[0], lines[2], lines[1], lines[3]].join("\n"), 2),
        ("a member after hash", text.replacen("\"}\n", "\",\"extra\":1}\n", 1), 0),
        ("a repeated line", [lines[0], lines[1], lines[1]].join("\n"), 1),
        ("a line that is no event", format!("{}\nnull\n", lines[0]), 1),
        ("an event of another ledger", [lines[0], foreign.line()].join("\n"), 1),
        ("a skipped sequence", skipping, 5),
    ];
    for (edit, text, seq) in edits {
        let ledger = ledger("tampered-copy");
        tamper(&ledger, text.as_bytes());
        assert_eq!(ledger.read().unwrap().verify().broken_at_seq, Some(seq), "{edit}");
    }
}

#[test]
fn an_event_no_verifier_would_accept_is_not_written() {
    let ledger = ledger("invalid");
    let first = append(&ledger, "first").unwrap();
    let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(255), "]".repeat(255));
    for invalid in [
        NewEvent {
            actor: String::new(),
            ..event("nobody")
        },
        // Parses on its own, but not one level further down inside the line.
        NewEvent {
            payload: deep.parse().unwrap(),
            ..event("deep")
        },
    ] {
        let batch = ledger.append(|_| vec![event("valid"), invalid.clone()]);
        assert!(matches!(batch, Err(Error::InvalidEvent)), "{batch:?}");
    }
    check(&ledger, &[first]);
}

#[test]
fn the_case_and_the_open_turn_come_from_the_locked_ledger() {
    let ledger = ledger("state");
    let in_session = |kind: &str, turn: &str, session: &str| NewEvent {
        turn_id: Some(turn.into()),
        kind: kind.into(),
        session_id: Some(session.into()),
        ..event(kind)
    };
    let link = |case: &str, term: &str| NewEvent {
        case_id: case.into(),
        kind: "case_link".into(),
        term_id: Some(term.into()),
        ..event("link")
    };
    // What a producer sees while it holds the lock, reported from inside.
    let seen = |events: Vec<NewEvent>| {
        let mut seen = Vec::new();
        ledger
            .append(|locked| {
                seen.push(locked.events().len().to_string());
                seen.extend(["t1", "t2"].map(|term| locked.case_for(term)));
                seen.extend(["s1", "s2", "s3"].map(|session| locked.open_turn(session).unwrap_or("-").to_string()));
                events
            })
            .unwrap();
        seen
    };
    let before = seen(vec![
        link("jira:ONE", "t1"),
        link("jira:TWO", "t1"),
        in_session("prompt", "turn-1", "s1"),
        in_session("prompt", "turn-2", "s2"),
        in_session("turn_end", "turn-2", "s2"),
        // The end of a turn that a later prompt already replaced.
        in_session("prompt", "turn-3", "s3"),
        in_session("prompt", "turn-4", "s3"),
        in_session("turn_end", "turn-3", "s3"),
    ]);
    assert_eq!(before, ["0", "term:t1", "term:t2", "-", "-", "-"]);
    assert_eq!(seen(Vec::new()), ["8", "jira:TWO", "term:t2", "turn-1", "-", "turn-4"]);
}

#[test]
fn concurrent_appends_never_fork_the_chain() {
    let ledger = ledger("threads");
    thread::scope(|scope| {
        for writer in 0..6 {
            let ledger = &ledger;
            scope.spawn(move || {
                for i in 0..8 {
                    append(ledger, &format!("{writer}-{i}")).unwrap();
                }
            });
        }
    });
    let contents = ledger.read().unwrap();
    check(&ledger, &contents.events);
    let mut texts: Vec<&str> = contents
        .events
        .iter()
        .map(|e| e.get("payload").and_then(|p| p.get("text")).unwrap().as_str().unwrap())
        .collect();
    texts.sort_unstable();
    texts.dedup();
    assert_eq!(texts.len(), 48, "every event is there once");
}
