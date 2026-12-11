//! Small, portable helpers for finding and running external programs.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Finds an executable named `name` on the `PATH`, like `which`.
///
/// On Windows each `PATHEXT` extension (`.exe`, `.cmd`, …) is tried too, so
/// `which("git")` finds `git.exe`. Doesn't run a shell, so it works the same on
/// every platform and is safe for any `name`.
pub fn which(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    let exts = windows_exts(std::env::var_os("PATHEXT").as_deref());
    std::env::split_paths(&paths).find_map(|dir| find_in(&dir, name, &exts))
}

/// Whether an executable named `name` is on the `PATH`.
pub fn on_path(name: &str) -> bool {
    which(name).is_some()
}

/// `name` in `dir`, as-is or with one of `exts` appended.
fn find_in(dir: &Path, name: &str, exts: &[String]) -> Option<PathBuf> {
    let plain = dir.join(name);
    if plain.is_file() {
        return Some(plain);
    }
    exts.iter().map(|ext| dir.join(format!("{name}{ext}"))).find(|p| p.is_file())
}

/// The executable extensions to try: `PATHEXT` on Windows (with a sane default),
/// none elsewhere.
fn windows_exts(pathext: Option<&OsStr>) -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let list = pathext.and_then(OsStr::to_str).unwrap_or(".COM;.EXE;.BAT;.CMD");
    list.split(';').filter(|e| !e.is_empty()).map(str::to_ascii_lowercase).collect()
}

/// Stops a spawned helper process from flashing a console window on Windows
/// (`CREATE_NO_WINDOW`). A no-op elsewhere.
pub fn hide_console(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// A [`Command`] for `program` that won't flash a console window on Windows.
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    hide_console(&mut cmd);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_files_and_skips_missing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tool"), b"").unwrap();
        assert_eq!(find_in(dir.path(), "tool", &[]), Some(dir.path().join("tool")));
        assert_eq!(find_in(dir.path(), "nope", &[]), None);
        // A directory with the name isn't an executable.
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        assert_eq!(find_in(dir.path(), "subdir", &[]), None);
    }

    #[test]
    fn tries_extensions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("git.exe"), b"").unwrap();
        let exts = vec![".com".to_owned(), ".exe".to_owned()];
        assert_eq!(find_in(dir.path(), "git", &exts), Some(dir.path().join("git.exe")));
    }

    #[test]
    fn pathext_only_applies_on_windows() {
        let exts = windows_exts(Some(OsStr::new(".EXE;;.Cmd")));
        if cfg!(windows) {
            assert_eq!(exts, [".exe", ".cmd"]);
        } else {
            assert!(exts.is_empty());
        }
    }

    #[test]
    fn which_finds_a_real_program() {
        // Every supported OS ships a shell on PATH.
        assert!(which(if cfg!(windows) { "cmd" } else { "sh" }).is_some());
        assert!(!on_path("definitely-not-a-real-program-wazowski"));
    }
}
