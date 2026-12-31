//! The lock that keeps one writer at a time on a ledger.
//!
//! `<ledger>.lock` is a directory, because creating one either succeeds or finds
//! it taken. Inside, an empty file named `<pid>-<unique id>` says who holds it.
//! The JavaScript core takes the same lock, so both can write to one ledger, as
//! long as every writer runs on the same host and in the same container.
//!
//! Between creating the directory and putting the file in it, a writer does not
//! hold the lock yet. The directory is empty then, and a contender that is late in
//! clearing up after a dead owner may remove it: on Windows, several contenders can
//! all be told that they deleted the dead owner's file. Another writer may even
//! create the directory again. So a writer holds the lock once its file is in the
//! directory and it has seen that file alone there. From then on nobody can remove
//! the directory, and whoever adds a file later sees this one and gives way.
//!
//! The JavaScript core does not look again after adding its file. If its directory
//! was removed just before, its event fails, or it writes at the same time as the
//! writer that has created the directory since.

use std::collections::hash_map::RandomState;
use std::fs::{self, DirEntry, File};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::ledger::Error;

const RETRY_EVERY: Duration = Duration::from_millis(10);

/// How long a directory without an owner may still get one.
const ABANDONED_AFTER: Duration = Duration::from_secs(1);

/// How long a finished owner tries to delete its file.
const RELEASE_PATIENCE: Duration = Duration::from_secs(1);

/// Held until dropped.
#[derive(Debug)]
pub(crate) struct Lock {
    dir: PathBuf,
    owner: PathBuf,
}

impl Lock {
    /// Waits up to `patience` for the lock of `ledger`.
    pub(crate) fn acquire(ledger: &Path, patience: Duration) -> Result<Lock, Error> {
        let mut dir = ledger.as_os_str().to_owned();
        dir.push(".lock");
        let dir = PathBuf::from(dir);
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)?;
        }

        let owner = dir.join(format!("{}-{}", std::process::id(), unique_id()));

        let started = Instant::now();
        loop {
            let refusal = match take(&dir, &owner) {
                Ok(true) => return Ok(Lock { dir, owner }),
                Ok(false) => Error::LockTimeout { lock: dir.clone() },
                // Windows also denies access to a directory that is still being
                // removed. Only time tells that from a missing permission.
                Err(error) if cfg!(windows) && error.kind() == ErrorKind::PermissionDenied => error.into(),
                Err(error) => return Err(error.into()),
            };
            reclaim(&dir);
            if started.elapsed() >= patience {
                return Err(refusal);
            }
            thread::sleep(RETRY_EVERY);
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        release(&self.dir, &self.owner);
    }
}

/// Takes the lock, unless someone else has it.
fn take(dir: &Path, owner: &Path) -> io::Result<bool> {
    match fs::create_dir(dir) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
        Ok(()) => claim(dir, owner),
    }
}

/// Puts the owner's file in the directory it has just created. That may be too
/// late: the directory may be gone, or another writer's file may be in it.
fn claim(dir: &Path, owner: &Path) -> io::Result<bool> {
    let alone = match File::create_new(owner) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        // What macOS may answer if the directory is removed at that very moment.
        Err(error) if cfg!(target_os = "macos") && error.kind() == ErrorKind::InvalidInput => return Ok(false),
        Err(error) => Err(error),
        Ok(_) => fs::read_dir(dir).map(|entries| entries.count() == 1),
    };
    if !matches!(alone, Ok(true)) {
        release(dir, owner);
    }
    alone
}

/// Deletes the owner's file and then the directory. Windows refuses while another
/// program, such as a virus scanner, has the file open. Giving up at once would
/// leave the lock taken for as long as this process runs.
fn release(dir: &Path, owner: &Path) {
    let started = Instant::now();
    while let Err(error) = fs::remove_file(owner) {
        if error.kind() == ErrorKind::NotFound || started.elapsed() >= RELEASE_PATIENCE {
            return;
        }
        thread::sleep(RETRY_EVERY);
    }
    let _ = fs::remove_dir(dir);
}

/// Clears what writers that died at the wrong moment left: their files, or a
/// directory that never got one. A slow owner keeps the lock however long it
/// takes, and so does one that cannot be identified.
fn reclaim(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let entries: Vec<_> = entries.flatten().collect();
    let is_dead_owner = |entry: &&DirEntry| entry.file_name().to_str().and_then(owner_pid).is_some_and(is_dead);
    let dead: Vec<_> = entries.iter().filter(is_dead_owner).collect();
    // After a failure another contender is doing the same, or a later try will.
    let cleared = !dead.is_empty() && dead.iter().all(|entry| fs::remove_file(entry.path()).is_ok());
    if cleared || (entries.is_empty() && is_abandoned(dir)) {
        // Fails if there is an owner's file in it.
        let _ = fs::remove_dir(dir);
    }
}

fn is_abandoned(dir: &Path) -> bool {
    let modified = fs::metadata(dir).and_then(|metadata| metadata.modified());
    modified.is_ok_and(|time| time.elapsed().is_ok_and(|age| age > ABANDONED_AFTER))
}

fn owner_pid(name: &str) -> Option<u32> {
    let (pid, id) = name.split_once('-')?;
    let is_id = id.len() == 36 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'));
    let is_pid = pid.bytes().all(|b| b.is_ascii_digit());
    pid.parse().ok().filter(|pid| is_id && is_pid && *pid > 0)
}

/// Random digits in the shape of a UUID, which is what the JavaScript core looks
/// for in an owner's name.
fn unique_id() -> String {
    let random = || RandomState::new().build_hasher().finish();
    let id = format!("{:016x}{:016x}", random(), random());
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

#[cfg(unix)]
fn is_dead(pid: u32) -> bool {
    use rustix::io::Errno;
    use rustix::process::{test_kill_process, Pid};

    let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
    pid.is_some_and(|pid| test_kill_process(pid) == Err(Errno::SRCH))
}

#[cfg(windows)]
fn is_dead(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};

    // SAFETY: these calls take no pointers, and the handle is valid from the null
    // check until it is closed, once.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            // How Windows says that no process has this id.
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        // Something may keep an exited process around; its handle is signaled.
        let exited = WaitForSingleObject(process, 0) == WAIT_OBJECT_0;
        CloseHandle(process);
        exited
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    use super::*;

    const BRIEFLY: Duration = Duration::from_millis(200);
    const ID: &str = "0123abcd-0123-4567-89ab-0123456789ab";

    /// A ledger path in a fresh directory, and its lock directory.
    fn paths(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("testigo-lock-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        (dir.join("events.jsonl"), dir.join("events.jsonl.lock"))
    }

    fn entries(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// A process that has already exited.
    fn exited() -> Child {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        child
    }

    #[test]
    fn the_lock_names_its_owner_and_is_gone_when_released() {
        let (ledger, dir) = paths("owner");
        let lock = Lock::acquire(&ledger, BRIEFLY).unwrap();
        let [owner] = &entries(&dir)[..] else {
            panic!("one owner: {:?}", entries(&dir))
        };
        let (pid, id) = owner.split_once('-').unwrap();
        assert_eq!(pid, std::process::id().to_string());
        // What the JavaScript core requires before it reclaims a dead owner's lock.
        assert!(
            id.len() == 36 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-')),
            "{id}"
        );

        drop(lock);
        assert!(!dir.exists());
        let again = Lock::acquire(&ledger, BRIEFLY).unwrap();
        assert_ne!(&entries(&dir)[0], owner, "every acquisition has its own name");
        drop(again);
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_held_lock_is_waited_for_and_then_reported() {
        let (ledger, dir) = paths("held");
        let held = Lock::acquire(&ledger, BRIEFLY).unwrap();
        let started = Instant::now();
        let refused = Lock::acquire(&ledger, BRIEFLY).expect_err("the lock is taken");
        assert!(started.elapsed() >= BRIEFLY);
        assert_eq!(refused.to_string(), format!("ledger lock stuck: {}", dir.display()));
        assert_eq!(entries(&dir).len(), 1, "the owner keeps it");

        thread::scope(|scope| {
            let waiting = scope.spawn(|| Lock::acquire(&ledger, Duration::from_secs(10)).map(drop));
            thread::sleep(Duration::from_millis(50));
            drop(held);
            waiting.join().unwrap().expect("taken over once released");
        });
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_directory_that_is_gone_or_shared_is_not_a_held_lock() {
        let (_, dir) = paths("claim");
        let own = dir.join(format!("{}-{ID}", std::process::id()));
        assert!(!claim(&dir, &own).unwrap(), "the directory is gone");

        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("other"), "").unwrap();
        assert!(!claim(&dir, &own).unwrap(), "someone else is there");
        assert_eq!(entries(&dir), ["other"], "the late one gives way");

        fs::remove_file(dir.join("other")).unwrap();
        assert!(claim(&dir, &own).unwrap());
        release(&dir, &own);
        assert!(!dir.exists());
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    /// Contenders clearing up after a dead owner may remove the directory late,
    /// when it is already the next writer's.
    #[test]
    fn late_removals_neither_stop_a_writer_nor_let_two_in() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
        let (ledger, dir) = paths("late");
        let (inside, finished) = (AtomicU32::new(0), AtomicBool::new(false));
        thread::scope(|scope| {
            scope.spawn(|| {
                while !finished.load(SeqCst) {
                    let _ = fs::remove_dir(&dir);
                    thread::sleep(Duration::from_micros(100));
                }
            });
            let writers = [0; 3].map(|_| {
                scope.spawn(|| -> Result<(), Error> {
                    for _ in 0..50 {
                        let lock = Lock::acquire(&ledger, Duration::from_secs(20))?;
                        assert_eq!(inside.fetch_add(1, SeqCst), 0, "two writers at once");
                        thread::yield_now();
                        inside.fetch_sub(1, SeqCst);
                        drop(lock);
                    }
                    Ok(())
                })
            });
            let results = writers.map(|writer| writer.join());
            finished.store(true, SeqCst);
            for result in results {
                result
                    .expect("one writer at a time")
                    .expect("every writer gets its turn");
            }
        });
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_lock_whose_file_is_open_elsewhere_is_still_released() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;

        let (ledger, dir) = paths("scanned");
        let lock = Lock::acquire(&ledger, BRIEFLY).unwrap();
        // Without FILE_SHARE_DELETE nobody can delete the file meanwhile.
        let scanner = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&lock.owner)
            .unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(100));
                drop(scanner);
            });
            drop(lock);
        });
        assert!(!dir.exists());
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_lock_still_being_removed_is_waited_for() {
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE: u32 = 0x0001_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // for directories
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

        let (ledger, dir) = paths("removing");
        fs::create_dir_all(&dir).unwrap();
        let open = |flags| {
            let mut options = File::options();
            options
                .access_mode(DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | flags);
            options.open(&dir).unwrap()
        };
        // Removed, but not gone while someone else still has it open.
        let viewer = open(0);
        drop(open(FILE_FLAG_DELETE_ON_CLOSE));
        // It looks like a directory without permission, and is reported as one.
        let denied = Lock::acquire(&ledger, BRIEFLY).expect_err("it cannot be created");
        assert!(
            matches!(&denied, Error::Io(error) if error.kind() == ErrorKind::PermissionDenied),
            "{denied:?}"
        );

        thread::scope(|scope| {
            let waiting = scope.spawn(|| Lock::acquire(&ledger, Duration::from_secs(10)).map(drop));
            thread::sleep(Duration::from_millis(50));
            drop(viewer);
            waiting.join().unwrap().expect("taken once it is gone");
        });
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_lock_of_a_dead_process_is_reclaimed() {
        let (ledger, dir) = paths("dead");
        // On Windows, whoever holds a handle to an exited process keeps it around.
        for handle_open in [false, true] {
            let process = exited();
            let pid = process.id();
            let _handle = handle_open.then_some(process);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(format!("{pid}-{ID}")), "").unwrap();
            drop(Lock::acquire(&ledger, BRIEFLY).expect("nobody holds it"));
            assert!(!dir.exists());
        }
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn the_files_of_several_dead_owners_are_cleared() {
        let (ledger, dir) = paths("several");
        let dead = exited().id();
        fs::create_dir_all(&dir).unwrap();
        for id in [ID, &ID.replace('0', "f")] {
            fs::write(dir.join(format!("{dead}-{id}")), "").unwrap();
        }
        drop(Lock::acquire(&ledger, BRIEFLY).expect("nobody holds it"));
        assert!(!dir.exists());
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_directory_without_an_owner_is_cleared_after_a_second() {
        let (ledger, dir) = paths("empty");
        fs::create_dir_all(&dir).unwrap();
        // Its writer may be about to put its file there.
        let early = Lock::acquire(&ledger, BRIEFLY).expect_err("too early to tell");
        assert!(matches!(early, Error::LockTimeout { .. }), "{early:?}");
        drop(Lock::acquire(&ledger, Duration::from_secs(10)).expect("nobody holds it"));
        assert!(!dir.exists());
        fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_lock_whose_owner_is_alive_or_unknown_is_left_alone() {
        let dead = exited().id();
        for (name, owner) in [
            ("alive", format!("{}-{ID}", std::process::id())),
            // The system's own process, which may not be inspected.
            ("protected", format!("{}-{ID}", if cfg!(windows) { 4 } else { 1 })),
            ("pid zero", format!("0-{ID}")),
            ("no pid", "owner".into()),
            ("short id", format!("{dead}-0123")),
        ] {
            let (ledger, dir) = paths(&format!("unknown-{}", name.replace(' ', "-")));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(&owner), "").unwrap();
            assert!(
                matches!(Lock::acquire(&ledger, Duration::ZERO), Err(Error::LockTimeout { .. })),
                "{name}"
            );
            assert_eq!(entries(&dir), [owner], "{name}");
            fs::remove_dir_all(dir.parent().unwrap()).unwrap();
        }
    }
}
