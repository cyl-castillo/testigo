//! The library against the JavaScript implementation, which is the one that
//! wrote every ledger and packet so far. Needs `node` on the PATH.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use testigo_core::json::{self, Value};
use testigo_core::ledger::{Ledger, NewEvent};
use testigo_core::packet;

/// A script in tests/javascript.
fn script(name: &str, args: &[&str]) -> Command {
    let mut command = Command::new("node");
    command
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/javascript")
                .join(name),
        )
        .args(args);
    command
}

/// Runs a script and reads the JSON it prints, line by line.
fn node(name: &str, args: &[&str]) -> Vec<Value> {
    run(&mut script(name, args))
}

fn run(command: &mut Command) -> Vec<Value> {
    let output = command.output().expect("node runs");
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = String::from_utf8(output.stdout).expect("node prints UTF-8");
    lines
        .lines()
        .map(|line| json::parse(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect()
}

/// The seed of the random cases. Another one is another set:
/// `TESTIGO_SEED=7 cargo test --test javascript`.
fn seed() -> String {
    std::env::var("TESTIGO_SEED").unwrap_or_else(|_| "1".into())
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value
        .get(name)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no {name} in {value}"))
}

#[test]
fn json_is_read_and_written_as_javascript_does() {
    let cases = node("json.mjs", &[&seed(), "20000"]);
    let mut accepted = 0;
    for case in &cases {
        let input = text(case, "text");
        let expected = case.get("out").and_then(Value::as_str);
        accepted += usize::from(expected.is_some());
        let lossy = json::parse_lossy(input).ok().map(|value| value.stringify());
        assert_eq!(lossy.as_deref(), expected, "{input:?}");
        let strict = case.get("strict") == Some(&Value::Bool(true));
        assert_eq!(json::parse(input).is_ok(), strict, "{input:?}");
    }
    assert!(
        (5_000..15_000).contains(&accepted),
        "{accepted} of {} texts parse",
        cases.len()
    );
}

#[test]
fn damaged_packets_get_the_verdict_of_the_reference_verifier() {
    let mut seen = BTreeMap::new();
    for case in node("packets.mjs", &[&seed(), "2000"]) {
        let packet = case.get("packet").expect("a packet");
        let verdict = match packet::verify(packet) {
            Err(failure) => format!(r#"{{"valid":false,"firstFailure":"{failure}"}}"#),
            Ok(packet::Verified { counts, timestamp, .. }) => format!(
                r#"{{"valid":true,"counts":{{"entries":{},"recomputed":{},"redacted":{},"stubs":{}}},"timestamp":"{timestamp}"}}"#,
                counts.entries, counts.recomputed, counts.redacted, counts.stubs
            ),
        };
        let expected = case.get("verdict").expect("a verdict");
        assert_eq!(verdict, expected.to_string(), "{packet}");
        let outcome = expected.get("firstFailure").and_then(Value::as_str).unwrap_or("valid");
        *seen.entry(outcome.to_string()).or_insert(0) += 1;
    }
    // Agreement on packets that all fail the same check would prove little.
    assert!(seen.len() >= 19 && seen["valid"] >= 300, "{seen:?}");
}

/// A project whose ledger, for the JavaScript core, is in a directory no other
/// test uses.
struct Project {
    data: PathBuf,
}

impl Project {
    fn new(name: &str) -> Self {
        let data = Path::new(env!("CARGO_TARGET_TMPDIR")).join("javascript").join(name);
        let _ = fs::remove_dir_all(&data);
        Project { data }
    }

    fn javascript(&self, command: &str, args: &[&str]) -> Command {
        let mut script = script("ledger.mjs", &[command, "project"]);
        script.args(args).env("XDG_DATA_HOME", &self.data);
        script
    }

    fn ledger(&self) -> Ledger {
        let path = run(&mut self.javascript("path", &[]));
        Ledger::at(path[0].as_str().expect("a path"))
    }
}

fn append(ledger: &Ledger, text: &str) {
    let event = NewEvent {
        case_id: "case".into(),
        kind: "prompt".into(),
        actor: "agent".into(),
        payload: format!(r#"{{"text":"{text}"}}"#).parse().unwrap(),
        ..NewEvent::default()
    };
    ledger.append(|_| vec![event]).unwrap();
}

#[test]
fn both_implementations_can_write_to_one_ledger_at_the_same_time() {
    const EACH: usize = 8;
    let project = Project::new("together");
    let ledger = &project.ledger();
    let mut node_writers = ["node0", "node1", "node2"].map(|name| {
        let mut command = project.javascript("append", &[name, &EACH.to_string()]);
        let mut writer = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node runs");
        let mut ready = String::new();
        BufReader::new(writer.stdout.as_mut().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), r#""ready""#);
        writer
    });
    thread::scope(|scope| {
        // They all start while the lock is taken, so they all compete for it.
        let locked = ledger.append(|_| {
            for writer in &mut node_writers {
                drop(writer.stdin.take());
            }
            for name in ["rust0", "rust1", "rust2"] {
                scope.spawn(move || (0..EACH).for_each(|i| append(ledger, &format!("{name}-{i}"))));
            }
            thread::sleep(Duration::from_millis(300));
            assert!(!ledger.path().exists(), "someone wrote without the lock");
            Vec::new()
        });
        locked.unwrap();
    });
    for writer in &mut node_writers {
        assert!(writer.wait().unwrap().success());
    }

    let contents = ledger.read().unwrap();
    let report = contents.verify();
    assert_eq!((report.total, report.broken_at_seq), (6 * EACH, None));
    let verdict = &run(&mut project.javascript("verify", &[]))[0];
    assert_eq!(
        verdict.to_string(),
        format!(r#"{{"ok":true,"total":{},"tornTail":false}}"#, 6 * EACH)
    );
    let texts = contents
        .events
        .iter()
        .map(|event| text(event.get("payload").unwrap(), "text"));
    for name in ["node0", "node1", "node2", "rust0", "rust1", "rust2"] {
        let own: Vec<_> = texts.clone().filter(|text| text.starts_with(name)).collect();
        let expected: Vec<_> = (0..EACH).map(|i| format!("{name}-{i}")).collect();
        assert_eq!(own, expected);
    }
}

#[test]
fn a_lock_left_by_a_crashed_javascript_writer_is_reclaimed() {
    let project = Project::new("crashed");
    let ledger = project.ledger();
    run(&mut project.javascript("crash", &[]));
    let lock = PathBuf::from(format!("{}.lock", ledger.path().display()));
    assert!(lock.exists(), "the crash left the lock");
    append(&ledger, "after the crash");
    assert!(!lock.exists());
}

#[test]
fn a_project_has_the_same_ledger_in_both_implementations() {
    let absolute = env!("CARGO_TARGET_TMPDIR");
    for root in ["", ".", "..", "src/../My Project ñ🔒", "/srv/app/", absolute] {
        let expected = node("ledger.mjs", &["path", root]);
        let ledger = Ledger::for_project(root).unwrap();
        assert_eq!(ledger.path().to_str(), expected[0].as_str(), "{root:?}");
    }
}
