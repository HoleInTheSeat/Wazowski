//! User-defined macros: named sequences of steps sent to terminals.
//!
//! A [`Macro`] is an ordered list of [`Step`]s — literal text, a key chord, a
//! pause, or an "expect" that waits for the terminal to show some output before
//! continuing. [`MacroStore`] persists them to `macros.toml`. Running a macro is
//! driven frame by frame by the app via a run-state machine; this module
//! provides the data model plus the key-chord-to-bytes translation.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use wazowski_core::folders;

fn default_timeout() -> u64 {
    10_000
}

/// One action in a macro.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    /// Send literal text, optionally followed by Enter.
    Text {
        text: String,
        #[serde(default)]
        enter: bool,
    },
    /// Send a key chord, e.g. `Enter`, `Ctrl+C`, `Up`, `Tab`.
    Key { chord: String },
    /// Wait until the terminal's visible text contains `text`, or `timeout_ms`
    /// elapses, before the next step.
    Expect {
        text: String,
        #[serde(default = "default_timeout")]
        timeout_ms: u64,
    },
    /// Pause for `ms` milliseconds.
    Delay { ms: u64 },
}

impl Step {
    /// A one-line summary for the confirmation dialog and editor.
    pub fn summary(&self) -> String {
        match self {
            Step::Text { text, enter } => {
                let tail = if *enter { " ⏎" } else { "" };
                format!("Type \"{}\"{tail}", truncate(text))
            }
            Step::Key { chord } => format!("Press {chord}"),
            Step::Expect { text, timeout_ms } => {
                format!("Wait for \"{}\" (≤{}s)", truncate(text), timeout_ms / 1000)
            }
            Step::Delay { ms } => format!("Wait {ms} ms"),
        }
    }
}

fn truncate(s: &str) -> String {
    const MAX: usize = 32;
    if s.chars().count() > MAX {
        format!("{}…", s.chars().take(MAX).collect::<String>())
    } else {
        s.to_owned()
    }
}

/// A named sequence of steps.
#[derive(Clone, Serialize, Deserialize)]
pub struct Macro {
    pub name: String,
    #[serde(default, rename = "step")]
    pub steps: Vec<Step>,
    /// Custom icon glyph; empty means the default gear icon.
    #[serde(default)]
    pub icon: String,
    /// Custom RGB tint; `None` means the theme's default text color.
    #[serde(default)]
    pub color: Option<[u8; 3]>,
    /// Optional free-text description, shown as the macro's hover tooltip in the
    /// list. Empty means no tooltip.
    #[serde(default)]
    pub description: String,
    /// `/`-separated folder path this macro lives in; empty means the root.
    #[serde(default)]
    pub folder: String,
    /// Optional keyboard shortcut (e.g. `Ctrl+Shift+P`) that runs this macro on
    /// the active terminal — only while a terminal tab has keyboard focus.
    /// `None`/empty means unbound.
    #[serde(default)]
    pub shortcut: Option<String>,
}

/// A macro folder's optional icon, color and hover description (like a
/// session folder's).
#[derive(Clone, Default, PartialEq, Debug, Serialize, Deserialize)]
pub struct FolderLook {
    /// Custom icon glyph; empty means the default folder icon.
    #[serde(default)]
    pub icon: String,
    /// Custom RGB tint; `None` means the theme's default text color.
    #[serde(default)]
    pub color: Option<[u8; 3]>,
    /// Shown as the folder's hover tooltip; empty means none.
    #[serde(default)]
    pub description: String,
}

impl FolderLook {
    fn is_empty(&self) -> bool {
        self.icon.is_empty() && self.color.is_none() && self.description.is_empty()
    }
}

/// Persisted list of macros (`macros.toml`).
#[derive(Default, Serialize, Deserialize)]
struct MacrosFile {
    /// Explicit folders, so empty ones persist (macros also imply their folders).
    #[serde(default)]
    folders: Vec<String>,
    /// Per-folder icon/color/description, keyed by folder path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    folder_looks: BTreeMap<String, FolderLook>,
    #[serde(default, rename = "macro")]
    macros: Vec<Macro>,
}

fn write_file(file: &MacrosFile, path: &std::path::Path) -> Result<()> {
    let text = toml::to_string_pretty(file).context("could not serialize macros")?;
    fs::write(path, text).with_context(|| format!("could not write {}", path.display()))
}

/// What a macros file holds, for importing.
pub struct MacrosImport {
    pub macros: Vec<Macro>,
    pub folders: Vec<String>,
    pub folder_looks: BTreeMap<String, FolderLook>,
}

pub struct MacroStore {
    path: Option<PathBuf>,
    pub macros: Vec<Macro>,
    folders: Vec<String>,
    folder_looks: BTreeMap<String, FolderLook>,
}

impl MacroStore {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = directories::ProjectDirs::from("org", "wazowski", "wazowski")
            .context("could not determine a config directory")?;
        Ok(dirs.config_dir().join("macros.toml"))
    }

    pub fn load(path: PathBuf) -> Result<Self> {
        let file = match fs::read_to_string(&path) {
            Ok(text) => toml::from_str::<MacrosFile>(&text)
                .with_context(|| format!("could not parse {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => MacrosFile::default(),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        Ok(Self {
            path: Some(path),
            macros: file.macros,
            folders: file.folders,
            folder_looks: file.folder_looks,
        })
    }

    pub fn empty() -> Self {
        Self { path: None, macros: Vec::new(), folders: Vec::new(), folder_looks: BTreeMap::new() }
    }

    fn to_file(&self) -> MacrosFile {
        MacrosFile {
            folders: self.folders.clone(),
            folder_looks: self.folder_looks.clone(),
            macros: self.macros.clone(),
        }
    }

    /// A folder's icon/color/description, if any were set.
    pub fn folder_look(&self, path: &str) -> Option<&FolderLook> {
        self.folder_looks.get(path)
    }

    /// Sets (or, when blank, clears) a folder's icon/color/description.
    pub fn set_folder_look(&mut self, path: &str, look: FolderLook) {
        if look.is_empty() {
            self.folder_looks.remove(path);
        } else {
            self.folder_looks.insert(path.to_owned(), look);
        }
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = self.to_file();
        let text = toml::to_string_pretty(&file).context("could not serialize macros")?;
        fs::write(path, text).with_context(|| format!("could not write {}", path.display()))
    }

    /// All non-root folder paths, sorted and de-duplicated: explicit folders plus
    /// any implied by a macro's folder and all of their ancestors.
    pub fn folders(&self) -> Vec<String> {
        folders::with_ancestors(
            self.folders.iter().map(String::as_str).chain(self.macros.iter().map(|m| m.folder.as_str())),
        )
    }

    /// Creates an empty folder (no-op if it already exists). Returns whether new.
    pub fn add_folder(&mut self, name: &str) -> bool {
        folders::add(&mut self.folders, name)
    }

    /// Removes a folder and all its subfolders, moving affected macros to root.
    pub fn remove_folder(&mut self, name: &str) {
        folders::remove(&mut self.folders, name);
        self.folder_looks.retain(|f, _| !folders::is_within(f, name));
        for m in &mut self.macros {
            if folders::is_within(&m.folder, name) {
                m.folder.clear();
            }
        }
    }

    /// Renames a folder (and re-paths its subfolders and the macros within).
    pub fn rename_folder(&mut self, old: &str, new: &str) {
        let Some(new) = folders::rename(&mut self.folders, old, new) else { return };
        for m in &mut self.macros {
            if let Some(updated) = folders::repath(&m.folder, old, new) {
                m.folder = updated;
            }
        }
        let looks = std::mem::take(&mut self.folder_looks);
        self.folder_looks = looks
            .into_iter()
            .map(|(path, look)| (folders::repath(&path, old, new).unwrap_or(path), look))
            .collect();
    }

    /// Moves the macro at `index` to `folder` (empty string for the root).
    pub fn move_to_folder(&mut self, index: usize, folder: &str) {
        if let Some(m) = self.macros.get_mut(index) {
            m.folder = folder.to_owned();
        }
    }

    /// Writes all macros to `path` as a standalone macros file (plain TOML). The
    /// steps are stored verbatim, so the file is not encrypted.
    pub fn export_to(&self, path: &std::path::Path) -> Result<()> {
        write_file(&self.to_file(), path)
    }

    /// Like [`export_to`](Self::export_to) but only the macros at `indices`,
    /// with the folders they sit in (and those folders' looks).
    pub fn export_selected(&self, path: &std::path::Path, indices: &[usize]) -> Result<()> {
        let macros: Vec<Macro> = indices.iter().filter_map(|&i| self.macros.get(i).cloned()).collect();
        let folders = folders::with_ancestors(macros.iter().map(|m| m.folder.as_str()));
        let folder_looks = self
            .folder_looks
            .iter()
            .filter(|(path, _)| folders.contains(path))
            .map(|(path, look)| (path.clone(), look.clone()))
            .collect();
        write_file(&MacrosFile { folders, folder_looks, macros }, path)
    }

    /// Reads macros and folders from a standalone macros file at `path` (does not
    /// modify the store — the caller decides how to merge them in). The folder
    /// list carries empty folders that no macro implies.
    pub fn import_from(path: &std::path::Path) -> Result<MacrosImport> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?;
        let file: MacrosFile = toml::from_str(&text)
            .with_context(|| format!("could not parse {}", path.display()))?;
        Ok(MacrosImport { macros: file.macros, folders: file.folders, folder_looks: file.folder_looks })
    }
}

/// Translates a key chord like `Ctrl+C`, `Enter`, or `Up` into the bytes a
/// terminal expects. Returns `None` for an unrecognised chord.
pub fn chord_to_bytes(chord: &str) -> Option<Vec<u8>> {
    let mut ctrl = false;
    let mut alt = false;
    let mut key = None;
    for token in chord.split('+') {
        let token = token.trim();
        match token.to_ascii_lowercase().as_str() {
            "" => {}
            "ctrl" | "control" => ctrl = true,
            "alt" | "option" | "meta" => alt = true,
            "shift" => {} // folded into the key itself
            _ => key = Some(token.to_owned()),
        }
    }
    let key = key?;
    let lower = key.to_ascii_lowercase();
    let mut bytes: Vec<u8> = match lower.as_str() {
        "enter" | "return" => vec![b'\r'],
        "tab" => vec![b'\t'],
        "esc" | "escape" => vec![0x1b],
        "space" => vec![b' '],
        "backspace" => vec![0x7f],
        "delete" | "del" => b"\x1b[3~".to_vec(),
        "up" => b"\x1b[A".to_vec(),
        "down" => b"\x1b[B".to_vec(),
        "right" => b"\x1b[C".to_vec(),
        "left" => b"\x1b[D".to_vec(),
        "home" => b"\x1b[H".to_vec(),
        "end" => b"\x1b[F".to_vec(),
        "pageup" => b"\x1b[5~".to_vec(),
        "pagedown" => b"\x1b[6~".to_vec(),
        // A single printable character.
        _ if key.chars().count() == 1 => {
            let c = key.chars().next().unwrap();
            if ctrl {
                // Control code: C-a = 0x01 .. C-z = 0x1a, and a few symbols.
                let upper = c.to_ascii_uppercase();
                let code = match upper {
                    'A'..='Z' => (upper as u8) - b'A' + 1,
                    '@' => 0,
                    '[' => 0x1b,
                    '\\' => 0x1c,
                    ']' => 0x1d,
                    '^' => 0x1e,
                    '_' => 0x1f,
                    ' ' => 0,
                    _ => return None,
                };
                vec![code]
            } else {
                let mut b = [0u8; 4];
                c.encode_utf8(&mut b).as_bytes().to_vec()
            }
        }
        _ => return None,
    };
    if alt {
        // Alt sends an ESC prefix.
        let mut out = vec![0x1b];
        out.append(&mut bytes);
        return Some(out);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chords_translate() {
        assert_eq!(chord_to_bytes("Enter"), Some(vec![b'\r']));
        assert_eq!(chord_to_bytes("Ctrl+C"), Some(vec![0x03]));
        assert_eq!(chord_to_bytes("Up"), Some(b"\x1b[A".to_vec()));
        assert_eq!(chord_to_bytes("Alt+x"), Some(vec![0x1b, b'x']));
        assert_eq!(chord_to_bytes("a"), Some(vec![b'a']));
        assert_eq!(chord_to_bytes("Ctrl+Shift+C"), Some(vec![0x03]));
        assert_eq!(chord_to_bytes("nonsense-key"), None);
    }

    #[test]
    fn macros_round_trip() {
        let m = Macro {
            name: "demo".into(),
            steps: vec![
                Step::Text { text: "ls".into(), enter: true },
                Step::Expect { text: "$".into(), timeout_ms: 5000 },
                Step::Key { chord: "Ctrl+C".into() },
                Step::Delay { ms: 200 },
            ],
            icon: String::new(),
            color: None,
            description: String::new(),
            folder: String::new(),
            shortcut: None,
        };
        let mut looks = BTreeMap::new();
        let look = FolderLook { icon: "🔧".into(), color: Some([1, 2, 3]), description: "d".into() };
        looks.insert("Ops/Core".to_owned(), look.clone());
        let file = MacrosFile { folders: vec!["Ops/Core".into()], folder_looks: looks, macros: vec![m] };
        let text = toml::to_string_pretty(&file).unwrap();
        let back: MacrosFile = toml::from_str(&text).unwrap();
        assert_eq!(back.macros.len(), 1);
        assert_eq!(back.macros[0].steps.len(), 4);
        assert_eq!(back.folder_looks.get("Ops/Core"), Some(&look));
        // Older files without folder looks still load.
        let old: MacrosFile = toml::from_str("folders = [\"a\"]\n").unwrap();
        assert!(old.folder_looks.is_empty());
    }

    #[test]
    fn export_selected_writes_only_those_macros_and_their_folders() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = MacroStore::empty();
        let mk = |name: &str, folder: &str| Macro {
            name: name.into(),
            steps: Vec::new(),
            icon: String::new(),
            color: None,
            description: String::new(),
            folder: folder.into(),
            shortcut: None,
        };
        store.macros = vec![mk("a", "Ops/Core"), mk("b", "Other"), mk("c", "")];
        store.add_folder("Empty");
        store.set_folder_look("Ops", FolderLook { icon: "o".into(), ..Default::default() });
        store.set_folder_look("Other", FolderLook { icon: "x".into(), ..Default::default() });
        let path = dir.path().join("m.toml");
        store.export_selected(&path, &[0, 2]).unwrap();
        let back = MacroStore::import_from(&path).unwrap();
        let names: Vec<_> = back.macros.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["a", "c"]);
        assert_eq!(back.folders, ["Ops", "Ops/Core"]);
        assert_eq!(back.folder_looks.keys().collect::<Vec<_>>(), ["Ops"]);
    }

    #[test]
    fn folder_looks_follow_renames_and_deletes() {
        let mut store = MacroStore::empty();
        store.add_folder("a/b");
        store.set_folder_look("a/b", FolderLook { icon: "x".into(), ..Default::default() });
        store.rename_folder("a", "z");
        assert!(store.folder_look("a/b").is_none());
        assert_eq!(store.folder_look("z/b").map(|l| l.icon.as_str()), Some("x"));
        store.remove_folder("z");
        assert!(store.folder_look("z/b").is_none());
        // A blank look clears the entry.
        store.set_folder_look("q", FolderLook { icon: "y".into(), ..Default::default() });
        store.set_folder_look("q", FolderLook::default());
        assert!(store.folder_look("q").is_none());
    }
}
