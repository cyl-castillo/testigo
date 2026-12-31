//! Which file holds a project's ledger.
//!
//! The name comes from the project's path as Node's `path.resolve` spells it. A
//! path resolved any other way names another file, and the project would appear
//! to have lost its history, so the rules of `path.resolve` are kept here instead
//! of those of `std::path`.

use std::ffi::OsString;
use std::io;
use std::iter::repeat_n;
use std::path::{Path, PathBuf};

use crate::line::sha256_hex;

/// `<data dir>/ledgers/<key>.jsonl` for a project directory, absolute or
/// relative to the current one.
pub(crate) fn ledger_path(root: &Path) -> io::Result<PathBuf> {
    let data = data_dir(std::env::var_os("XDG_DATA_HOME"), std::env::home_dir())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory for the ledger"))?;
    let root = root.to_string_lossy();
    let cwd = || Ok(std::env::current_dir()?.to_string_lossy().into_owned());
    let key = if cfg!(windows) {
        ledger_key(&resolve_windows(cwd, &root)?, '\\')
    } else {
        ledger_key(&resolve_posix(cwd, &root)?, '/')
    };
    Ok(data.join("ledgers").join(format!("{key}.jsonl")))
}

/// `$XDG_DATA_HOME/testigo`, or `~/.local/share/testigo` when the variable is
/// unset or blank. The same on every platform.
fn data_dir(xdg_data_home: Option<OsString>, home: Option<PathBuf>) -> Option<PathBuf> {
    let base = match xdg_data_home {
        Some(dir) if !dir.to_string_lossy().trim().is_empty() => PathBuf::from(dir),
        _ => home?.join(".local").join("share"),
    };
    Some(base.join("testigo"))
}

/// A readable slug plus a hash of the whole path, so two directories with the
/// same name never share a ledger. `root` is a resolved path.
fn ledger_key(root: &str, separator: char) -> String {
    let after_drive = if has_drive(root) { &root[2..] } else { root };
    let name = after_drive
        .rsplit(separator)
        .find(|part| !part.is_empty())
        .unwrap_or("root");
    // JavaScript counts UTF-16 units: an emoji becomes two underscores.
    let slug = name.chars().flat_map(|c| match c.is_ascii_alphanumeric() {
        true => repeat_n(c, 1),
        false => repeat_n('_', c.len_utf16()),
    });
    format!(
        "{}-{}",
        slug.take(24).collect::<String>(),
        &sha256_hex(&[root.as_bytes()])[..16]
    )
}

/// `path.posix.resolve(cwd, path)`. The current directory is asked for only when
/// the result depends on it: it may have been deleted.
fn resolve_posix(cwd: impl FnOnce() -> io::Result<String>, path: &str) -> io::Result<String> {
    let from = if path.starts_with('/') { String::new() } else { cwd()? };
    Ok(format!("/{}", join(&[&from, path], &['/'], "/")))
}

/// `path.win32.resolve(cwd, path)`. A path relative to another drive (`D:app`)
/// starts at that drive's root.
fn resolve_windows(cwd: impl FnOnce() -> io::Result<String>, path: &str) -> io::Result<String> {
    let (device, absolute, rest) = split_device(path);
    let complete = absolute && !device.is_empty();
    let cwd = if complete { String::new() } else { cwd()? };
    let (cwd_device, _, cwd_rest) = split_device(&cwd);
    let inside_cwd = !absolute && (device.is_empty() || device.eq_ignore_ascii_case(&cwd_device));
    let from = if inside_cwd { cwd_rest } else { "" };
    let device = if device.is_empty() { cwd_device } else { device };
    Ok(format!("{device}\\{}", join(&[from, rest], &['/', '\\'], "\\")))
}

/// The device of a Windows path (`C:`, `\\server\share`, `\\?`, or nothing),
/// whether the path starts at the device's root, and the path after the device.
fn split_device(path: &str) -> (String, bool, &str) {
    let separators = ['/', '\\'];
    if has_drive(path) {
        let (drive, rest) = path.split_at(2);
        return (drive.into(), rest.starts_with(separators), rest);
    }
    let unc = path
        .strip_prefix(separators)
        .and_then(|path| path.strip_prefix(separators));
    if let Some((server, rest)) = unc.and_then(|unc| unc.split_once(separators)) {
        let rest = rest.trim_start_matches(separators);
        if matches!(server, "." | "?") && !rest.is_empty() {
            return (format!(r"\\{server}"), true, rest);
        }
        if !server.is_empty() && !rest.is_empty() {
            let (share, rest) = rest.split_at(rest.find(separators).unwrap_or(rest.len()));
            return (format!(r"\\{server}\{share}"), true, rest);
        }
    }
    (String::new(), path.starts_with(separators), path)
}

fn has_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
}

/// Joins paths, dropping empty and `.` components and applying `..`.
fn join(paths: &[&str], separators: &[char], joiner: &str) -> String {
    let mut components = Vec::new();
    for component in paths.iter().flat_map(|path| path.split(separators)) {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            name => components.push(name),
        }
    }
    components.join(joiner)
}

#[cfg(test)]
mod tests {
    use super::*;

    // (path, resolved, ledger key), as Node.js 24 computes them.
    const WINDOWS: &[(&str, &str, &str)] = &[
        ("", r"C:\Users\Ana\work", "work-038c120f726e3c4e"),
        (".", r"C:\Users\Ana\work", "work-038c120f726e3c4e"),
        ("..", r"C:\Users\Ana", "Ana-3457fa61164c8d6f"),
        ("app", r"C:\Users\Ana\work\app", "app-c69d58dac37d805a"),
        (r"app\", r"C:\Users\Ana\work\app", "app-c69d58dac37d805a"),
        ("./app//src/../", r"C:\Users\Ana\work\app", "app-c69d58dac37d805a"),
        (r"..\..\..\..\up", r"C:\up", "up-86503210adeb71b6"),
        (
            r"C:\Users\Ana\My Project",
            r"C:\Users\Ana\My Project",
            "My_Project-6b0c66b5498b1fe2",
        ),
        ("c:/Users/ana/app/", r"c:\Users\ana\app", "app-f31cb0ad20a31592"),
        (r"D:\", r"D:\", "root-25176a6232369140"),
        ("D:", r"D:\", "root-25176a6232369140"),
        ("D:app", r"D:\app", "app-03fcb31f80662bc2"),
        ("C:app", r"C:\Users\Ana\work\app", "app-c69d58dac37d805a"),
        ("c:app", r"c:\Users\Ana\work\app", "app-08c02e2f8e52bb6d"),
        (r"\srv\app", r"C:\srv\app", "app-a8b4e149516564de"),
        ("/srv/app", r"C:\srv\app", "app-a8b4e149516564de"),
        (r"\\server\share\app", r"\\server\share\app", "app-0fb5a562793749f5"),
        ("//server/share", r"\\server\share\", "share-af69ebc65f06522e"),
        (r"\\server\share\..\x", r"\\server\share\x", "x-f76ec4a3f2a1b826"),
        (r"\\server", r"C:\server", "server-9d46e5614b09bfeb"),
        (r"\\\server\\share\x", r"C:\server\share\x", "x-28acfa692c8bae48"),
        (r"\\?\C:\app", r"\\?\C:\app", "app-0efc1b899f0bc1af"),
        (r"\\.\pipe\x", r"\\.\pipe\x", "x-6cf349c987f59aa7"),
        (r"\", r"C:\", "root-28f709d79730058e"),
        (r"C:\...", r"C:\...", "___-cbd81220ac2c0457"),
        (r"1:\x", r"C:\Users\Ana\work\1:\x", "x-c278598f4ae572b5"),
        (r"C:\app. ", r"C:\app. ", "app__-e7a5019a5679fe71"),
        (r"C:\a.b-c\ñandú🔒", r"C:\a.b-c\ñandú🔒", "_and___-283231a7ff035521"),
        (
            r"C:\this-directory-name-is-longer-than-24",
            r"C:\this-directory-name-is-longer-than-24",
            "this_directory_name_is_l-73112ef549acc38a",
        ),
    ];
    const WINDOWS_SHARE: &[(&str, &str, &str)] = &[
        ("app", r"\\server\share\home\app", "app-e586a90c5c2181b4"),
        (r"\x", r"\\server\share\x", "x-f76ec4a3f2a1b826"),
        ("D:x", r"D:\x", "x-2e641e969e8ee638"),
        ("..", r"\\server\share\", "share-af69ebc65f06522e"),
    ];
    const POSIX: &[(&str, &str, &str)] = &[
        ("", "/home/ana/work", "work-fa27a359f8caf6e3"),
        (".", "/home/ana/work", "work-fa27a359f8caf6e3"),
        ("..", "/home/ana", "ana-9997adee761e8c2e"),
        ("app/", "/home/ana/work/app", "app-435ccd9eedeffd10"),
        ("./app//src/../", "/home/ana/work/app", "app-435ccd9eedeffd10"),
        ("../../../../up", "/up", "up-e7fb5626385408ef"),
        ("/srv/My Project", "/srv/My Project", "My_Project-b220ac69b6161f72"),
        ("//srv//app/", "/srv/app", "app-dae668e4084f07b6"),
        ("/", "/", "root-8a5edab282632443"),
        (r"/a\b", r"/a\b", "a_b-8d1b8c42a2fbb612"),
        ("/srv/ñandú🔒", "/srv/ñandú🔒", "_and___-1ad868d69bc43ed5"),
        ("/srv/...", "/srv/...", "___-5f681403b6747a01"),
        ("~/app", "/home/ana/work/~/app", "app-52c8342a11a6b99f"),
    ];

    #[test]
    fn paths_resolve_as_node_resolves_them() {
        let from = |cwd: &'static str| move || Ok(cwd.to_string());
        for (path, resolved, _) in WINDOWS {
            let got = resolve_windows(from(r"C:\Users\Ana\work"), path).unwrap();
            assert_eq!(got, *resolved, "{path:?}");
        }
        for (path, resolved, _) in WINDOWS_SHARE {
            let got = resolve_windows(from(r"\\server\share\home"), path).unwrap();
            assert_eq!(got, *resolved, "{path:?}");
        }
        for (path, resolved, _) in POSIX {
            assert_eq!(
                resolve_posix(from("/home/ana/work"), path).unwrap(),
                *resolved,
                "{path:?}"
            );
        }
    }

    #[test]
    fn an_absolute_path_resolves_where_the_current_directory_is_gone() {
        let gone = || Err(io::ErrorKind::NotFound.into());
        for path in ["/", "/srv/app", "//srv//app/.."] {
            assert!(resolve_posix(gone, path).is_ok(), "{path:?}");
        }
        for path in [r"C:\app", "c:/app", r"\\server\share", r"\\?\C:\app"] {
            assert!(resolve_windows(gone, path).is_ok(), "{path:?}");
        }
        for path in ["", "app", ".."] {
            assert!(resolve_posix(gone, path).is_err(), "{path:?}");
            assert!(resolve_windows(gone, path).is_err(), "{path:?}");
        }
        // These need its drive.
        for path in [r"\app", "/app", "C:app"] {
            assert!(resolve_windows(gone, path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn keys_name_the_ledgers_node_already_wrote() {
        for (_, resolved, key) in WINDOWS.iter().chain(WINDOWS_SHARE) {
            assert_eq!(ledger_key(resolved, '\\'), *key, "{resolved:?}");
        }
        for (_, resolved, key) in POSIX {
            assert_eq!(ledger_key(resolved, '/'), *key, "{resolved:?}");
        }
    }

    #[test]
    fn a_blank_xdg_data_home_counts_as_unset() {
        let home = || Some(PathBuf::from("home"));
        let default = PathBuf::from("home").join(".local").join("share").join("testigo");
        assert_eq!(
            data_dir(Some("data".into()), home()),
            Some(PathBuf::from("data").join("testigo"))
        );
        for blank in [None, Some("".into()), Some(" \t".into())] {
            assert_eq!(data_dir(blank, home()), Some(default.clone()));
        }
        assert_eq!(data_dir(None, None), None);
    }
}
