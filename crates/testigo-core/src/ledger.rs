//! The event ledger (SPEC §1): one append-only, hash-chained file per project.
//!
//! It is the file the JavaScript core reads and writes, and both can use it at the
//! same time.

use std::error;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::json::{self, Object, Value};
use crate::line::{is_event, is_hash, recomputes, safe_integer, sha256_hex};
use crate::lock::Lock;
use crate::project;

/// The line version written here, and the newest one understood (SPEC §1.2.2).
pub const LINE_VERSION: u64 = 2;

/// The `prevHash` of the first event.
const GENESIS: &str = "genesis";

/// How long a writer waits for the others before it gives up.
const LOCK_PATIENCE: Duration = Duration::from_secs(5);

/// A ledger file. It does not exist until the first event is written.
#[derive(Clone, Debug)]
pub struct Ledger {
    path: PathBuf,
}

impl Ledger {
    /// The ledger of the project in the directory `root`, which every Testigo
    /// producer of this user shares: a file in `$XDG_DATA_HOME/testigo/ledgers`, or
    /// in `~/.local/share/testigo/ledgers` when the variable is not set.
    pub fn for_project(root: impl AsRef<Path>) -> Result<Self, Error> {
        Ok(Ledger::at(project::ledger_path(root.as_ref())?))
    }

    /// The ledger in the file `path`.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Ledger { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Everything recorded so far. Reading repairs nothing.
    pub fn read(&self) -> Result<Contents, Error> {
        let bytes = match fs::read(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            result => result?,
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut events = Vec::new();
        let mut torn_tail = false;
        let mut lines = text.split('\n').enumerate().peekable();
        while let Some((index, line)) = lines.next() {
            if is_blank(line) {
                continue;
            }
            match json::parse_lossy(line) {
                Ok(value) => events.push(Event {
                    line: line.into(),
                    value,
                }),
                Err(error) if error.too_deep => return Err(Error::TooDeep { index }),
                // Whatever follows the last newline was still being written.
                Err(_) if lines.peek().is_none() => torn_tail = true,
                Err(_) => return Err(Error::Unparseable { index }),
            }
        }
        let tail = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |newline| newline + 1);
        Ok(Contents {
            events,
            torn_tail,
            missing_newline: tail < bytes.len() && !torn_tail,
            tail_offset: tail as u64,
        })
    }

    /// Writes the events that `build` returns, in that order.
    ///
    /// `build` runs while no one else can write, so what it learns from
    /// [`Locked`] still holds when its events are recorded. If any of them is
    /// invalid, none is written.
    pub fn append(&self, build: impl FnOnce(&Locked<'_>) -> Vec<NewEvent>) -> Result<Vec<Event>, Error> {
        let _lock = Lock::acquire(&self.path, LOCK_PATIENCE)?;
        let contents = self.read()?;
        // Before building anything and before any repair: what looks like a torn
        // tail or a familiar member may mean something else in a newer version.
        if let Some(found) = contents.events.iter().find_map(Event::newer_version) {
            return Err(Error::NewerVersion { found });
        }
        let new = build(&Locked {
            events: &contents.events,
        });
        if new.is_empty() {
            return Ok(Vec::new());
        }

        let (first_seq, previous) = contents.next()?;
        let mut previous = previous.to_string();
        let mut events = Vec::with_capacity(new.len());
        let mut batch = String::new();
        for (event, seq) in new.into_iter().zip(first_seq..) {
            let (event, hash) = event.seal(seq, &previous)?;
            previous = hash;
            batch.push_str(&event.line);
            batch.push('\n');
            events.push(event);
        }

        if contents.torn_tail {
            let file = OpenOptions::new().write(true).open(&self.path)?;
            file.set_len(contents.tail_offset)?;
            file.sync_all()?;
        }
        let mut file = OpenOptions::new().append(true).create(true).open(&self.path)?;
        if contents.missing_newline {
            // On disk before any byte of the next line can be.
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        file.write_all(batch.as_bytes())?;
        file.sync_all()?;
        Ok(events)
    }
}

/// An event to record (SPEC §1.2). `seq`, `prevHash` and `hash` come from the
/// ledger.
#[derive(Clone, Debug, Default)]
pub struct NewEvent {
    /// Milliseconds since the epoch; the current time when `None`.
    pub ts: Option<i64>,
    pub case_id: String,
    pub turn_id: Option<String>,
    pub kind: String,
    pub term_id: Option<String>,
    pub session_id: Option<String>,
    /// Who acted (SPEC §1.2.1). Only `human` says that a person did.
    pub actor: String,
    /// Its producer bounds the size (SPEC §1.7).
    pub payload: Object,
}

impl NewEvent {
    /// The finished event and its hash, which covers every other byte of the line.
    fn seal(self, seq: u64, previous: &str) -> Result<(Event, String), Error> {
        let present = |text: Option<String>| text.filter(|text| !text.is_empty()).map(Value::String);
        let members = [
            ("caseId", Some(Value::String(self.case_id))),
            ("turnId", present(self.turn_id)),
            ("kind", Some(Value::String(self.kind))),
            ("termId", present(self.term_id)),
            ("sessionId", present(self.session_id)),
            ("actor", Some(Value::String(self.actor))),
            ("payload", Some(Value::Object(self.payload))),
            ("prevHash", Some(Value::String(previous.into()))),
        ];
        let ts = self.ts.unwrap_or_else(now);
        let mut line = format!(r#"{{"schemaVersion":{LINE_VERSION},"seq":{seq},"ts":{ts}"#);
        for (name, value) in members {
            if let Some(value) = value {
                line.push_str(&format!(r#","{name}":{value}"#));
            }
        }
        line.push_str(r#","hash":""#);
        let hash = sha256_hex(&[line.as_bytes(), br#""}"#]);
        line.push_str(&hash);
        line.push_str(r#""}"#);

        // Read back as any verifier will read it.
        match json::parse_lossy(&line) {
            Ok(value) if is_event(&value) => Ok((Event { line, value }, hash)),
            _ => Err(Error::InvalidEvent),
        }
    }
}

fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    elapsed.as_millis() as i64
}

/// A recorded event.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    line: String,
    value: Value,
}

impl Event {
    /// The line as it is in the file, without its newline. The hashes cover these
    /// bytes, so a packet has to carry them unchanged.
    pub fn line(&self) -> &str {
        &self.line
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.value.get(name)
    }

    /// The member called `name`, if it is a string.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    fn newer_version(&self) -> Option<f64> {
        let version = self.get("schemaVersion")?.as_f64()?;
        (version > LINE_VERSION as f64).then_some(version)
    }
}

/// Whether JavaScript's `trim` leaves nothing of the line.
fn is_blank(line: &str) -> bool {
    line.chars()
        .all(|c| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

/// What a ledger file holds.
#[derive(Clone, Debug, Default)]
pub struct Contents {
    pub events: Vec<Event>,
    /// Whether the file ends in part of a line, as a crash in the middle of a write
    /// leaves it. The next append removes that part.
    pub torn_tail: bool,
    /// Whether the last line is whole and only its newline is missing.
    missing_newline: bool,
    /// Where the text after the last newline starts, in bytes.
    tail_offset: u64,
}

impl Contents {
    /// Checks the hash chain (SPEC §1.5).
    pub fn verify(&self) -> Report {
        let mut previous = GENESIS;
        let mut broken = None;
        for (index, event) in self.events.iter().enumerate() {
            let hash = event.text("hash").unwrap_or_default();
            let holds = safe_integer(event.get("seq")) == Some(index as u64)
                && event.text("prevHash") == Some(previous)
                && recomputes(&event.line, hash);
            if !holds {
                broken = Some(index);
                break;
            }
            previous = hash;
        }
        let newer = self.events.iter().position(|event| event.newer_version().is_some());
        let seq = |index: usize| safe_integer(self.events[index].get("seq")).unwrap_or(index as u64);
        Report {
            total: self.events.len(),
            broken_at_seq: broken.map(seq),
            newer_version_at_seq: newer.map(seq),
        }
    }

    /// The `seq` and the `prevHash` of the next event.
    fn next(&self) -> Result<(u64, &str), Error> {
        let Some(last) = self.events.last() else {
            return Ok((0, GENESIS));
        };
        let hash = last.text("hash").filter(|hash| is_hash(hash));
        match (safe_integer(last.get("seq")), hash) {
            (Some(seq), Some(hash)) => Ok((seq + 1, hash)),
            _ => Err(Error::BrokenTail),
        }
    }
}

/// The result of checking a ledger's hash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub total: usize,
    /// The first event whose sequence, link or content hash does not hold. It is
    /// the event's own `seq`, or its position if it has none.
    pub broken_at_seq: Option<u64>,
    /// The first event in a newer version than [`LINE_VERSION`]. Its hashes can be
    /// checked, but what its members mean cannot be vouched for (SPEC §1.2.2).
    pub newer_version_at_seq: Option<u64>,
}

/// The ledger as it stands while its writer holds the lock.
#[derive(Debug)]
pub struct Locked<'a> {
    events: &'a [Event],
}

impl Locked<'_> {
    pub fn events(&self) -> &[Event] {
        self.events
    }

    /// The case that events of this terminal belong to: the last one it was linked
    /// to, or its own (SPEC §1.4).
    pub fn case_for(&self, term_id: &str) -> String {
        let is_link = |event: &&Event| event.text("kind") == Some("case_link") && event.text("termId") == Some(term_id);
        let linked = self.events.iter().rev().find(is_link);
        match linked.and_then(|event| event.text("caseId")) {
            Some(case) => case.into(),
            None => format!("term:{term_id}"),
        }
    }

    /// The turn that this session has started and not ended (SPEC §1.3).
    pub fn open_turn(&self, session_id: &str) -> Option<&str> {
        let mut open = None;
        for event in self.events {
            if event.text("sessionId") != Some(session_id) {
                continue;
            }
            let turn = event.text("turnId").filter(|turn| !turn.is_empty());
            match event.text("kind") {
                Some("prompt") if turn.is_some() => open = turn,
                Some("turn_end") if turn == open => open = None,
                _ => {}
            }
        }
        open
    }
}

/// Why a ledger could not be read or written. Whatever the reason, the events
/// already recorded are untouched.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// A whole line is not JSON, which no crash can cause. `index` counts the
    /// lines of the file from 0.
    Unparseable {
        index: usize,
    },
    /// A line nests deeper than [`json::MAX_DEPTH`]. It may be a whole event, so
    /// it is never cleared away as a torn one.
    TooDeep {
        index: usize,
    },
    /// The last line has no valid `seq` and `hash` to continue from.
    BrokenTail,
    /// The ledger holds a line in a newer version than [`LINE_VERSION`].
    NewerVersion {
        found: f64,
    },
    /// Verifiers would reject the event: its actor is empty, or its payload nests
    /// deeper than [`json::MAX_DEPTH`] allows.
    InvalidEvent,
    /// Another writer kept the ledger locked, or left a lock with no known owner.
    LockTimeout {
        lock: PathBuf,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => error.fmt(f),
            Error::Unparseable { index } => {
                write!(f, "unparseable ledger line at index {index} — tampering or corruption")
            }
            Error::TooDeep { index } => write!(
                f,
                "ledger line at index {index} nests deeper than {} levels, more than this version reads",
                json::MAX_DEPTH
            ),
            Error::BrokenTail => f.write_str("the last ledger line is not an event — tampering or corruption"),
            Error::NewerVersion { found } => write!(
                f,
                "ledger has line version {found}; this producer implements up to {LINE_VERSION}. \
                 Nothing was changed — update testigo to keep recording"
            ),
            Error::InvalidEvent => f.write_str("the event has no actor or nests too deeply; nothing was recorded"),
            Error::LockTimeout { lock } => write!(f, "ledger lock stuck: {}", lock.display()),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Error::Io(error) => error.source(),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Error::Io(error)
    }
}
