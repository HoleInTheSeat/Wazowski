//! What the remote file browsers (SFTP for SSH sessions, SMB for RDP sessions)
//! have in common. [`BrowserView`] owns the listing, selection, quick-filter
//! highlight, error, new-folder prompt and auto-refresh timer, and draws the
//! whole browser chrome (toolbar, location, prompt, error, entry list), turning
//! clicks into [`Act`]s. Each browser embeds one and only implements the acts
//! against its backend. [`RemoteFiles`] lets the Files pane drive either.

use std::time::{Duration, Instant};

use egui::{Color32, Context, RichText, Ui};

use crate::dialogs::{self, Choice};
use crate::icons;

/// One entry in a remote directory listing.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

impl From<wazowski_ssh::FileEntry> for Entry {
    fn from(e: wazowski_ssh::FileEntry) -> Self {
        Self { name: e.name, is_dir: e.is_dir, size: e.size }
    }
}

/// Puts folders first, then sorts each group case-insensitively by name.
pub fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase(), e.name.clone()));
}

/// A compact human-readable byte size (e.g. `1.4 KB`).
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{size:.1} {}", UNITS[unit]) }
}

/// Something the user asked the browser to do; its backend carries it out.
#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    Up,
    Refresh,
    /// Pick a local file and upload it into the current folder.
    Upload,
    /// Create a folder with this (trimmed, non-empty) name.
    NewFolder(String),
    /// Enter a folder, or open a file locally (when the browser can).
    Open(String),
    Download(String),
    Duplicate(String),
    /// Delete a file or folder (`true` = folder).
    Delete(String, bool),
}

/// What a browser's backend supports beyond list/upload/download/delete/mkdir.
#[derive(Clone, Copy)]
pub struct Abilities {
    /// Files can be opened locally (double-click opens instead of downloading).
    pub open_files: bool,
    pub duplicate: bool,
}

/// How often auto-refresh re-lists the current folder.
const AUTO_REFRESH_EVERY: Duration = Duration::from_secs(5);

/// The highlight for names matching the quick filter.
const MATCH_COLOR: Color32 = Color32::from_rgb(240, 200, 80);

/// The browser state and chrome shared by every remote file browser.
pub struct BrowserView {
    entries: Vec<Entry>,
    selected: Option<usize>,
    /// Lowercased quick-filter text (matches are highlighted, not hidden).
    highlight: String,
    /// The last failure, shown under the toolbar until the next operation.
    error: Option<String>,
    /// The inline "New folder" name, while that prompt is open.
    new_folder: Option<String>,
    /// Re-list the current folder periodically (while the pane is visible).
    pub auto_refresh: bool,
    last_refresh: Instant,
    started: bool,
}

impl BrowserView {
    pub fn new(auto_refresh: bool) -> Self {
        Self {
            entries: Vec::new(),
            selected: None,
            highlight: String::new(),
            error: None,
            new_folder: None,
            auto_refresh,
            last_refresh: Instant::now(),
            started: false,
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Replaces the listing (a fresh folder, or a refresh of the current one).
    pub fn set_listing(&mut self, entries: Vec<Entry>) {
        self.entries = entries;
        self.selected = None;
        self.last_refresh = Instant::now();
    }

    pub fn set_highlight(&mut self, text: &str) {
        self.highlight = text.to_lowercase();
    }

    pub fn set_error(&mut self, error: Option<String>) {
        self.error = error;
    }

    /// True on the first frame, when the browser should list its start folder.
    pub fn take_start(&mut self) -> bool {
        !std::mem::replace(&mut self.started, true)
    }

    /// Whether auto-refresh wants a re-list now; also schedules the next check.
    pub fn refresh_due(&mut self, ctx: &Context, busy: bool) -> bool {
        if !self.auto_refresh {
            return false;
        }
        ctx.request_repaint_after(AUTO_REFRESH_EVERY);
        !busy && self.last_refresh.elapsed() >= AUTO_REFRESH_EVERY
    }

    /// Draws the toolbar (with the auto-refresh toggle and, while `busy`, a
    /// spinner), the current `location`, the new-folder prompt and any error.
    /// `can_up` is false at the top of the tree.
    pub fn header(&mut self, ui: &mut Ui, busy: bool, can_up: bool, location: &str) -> Option<Act> {
        let mut act = None;
        let selected_file =
            self.selected.and_then(|i| self.entries.get(i)).filter(|e| !e.is_dir).map(|e| e.name.clone());
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                let button = |ui: &mut Ui, enabled: bool, icon: &str, tip: &str| {
                    ui.add_enabled(enabled, egui::Button::new(icon)).on_hover_text(tip).clicked()
                };
                if button(ui, can_up, icons::ARROW_UP, "Parent folder") {
                    act = Some(Act::Up);
                }
                if button(ui, true, icons::SYNC, "Refresh") {
                    act = Some(Act::Refresh);
                }
                if button(ui, true, icons::UPLOAD, "Upload a file here…") {
                    act = Some(Act::Upload);
                }
                if button(ui, selected_file.is_some(), icons::DOWNLOAD, "Download the selected file…")
                    && let Some(name) = &selected_file
                {
                    act = Some(Act::Download(name.clone()));
                }
                if button(ui, true, icons::FOLDER_PLUS, "New folder") {
                    self.new_folder = Some(String::new());
                }
            });
            // A toggle: highlighted while on. Usable even mid-operation.
            let tip = if self.auto_refresh {
                "Auto-refresh is on: re-lists this folder every few seconds while visible. Click to turn off."
            } else {
                "Auto-refresh is off. Click to re-list this folder every few seconds while visible."
            };
            if ui
                .add(egui::Button::selectable(self.auto_refresh, icons::CLOCK_CLOCKWISE))
                .on_hover_text(tip)
                .clicked()
            {
                self.auto_refresh = !self.auto_refresh;
                self.last_refresh = Instant::now();
            }
            if busy {
                ui.spinner();
            }
        });
        ui.add_space(2.0);
        ui.label(RichText::new(location).monospace().weak());

        if let Some(name) = &mut self.new_folder {
            match inline_prompt(ui, "New folder:", name, "Create") {
                Choice::Open => {}
                Choice::Cancel => self.new_folder = None,
                Choice::Ok => {
                    let name = self.new_folder.take().unwrap_or_default().trim().to_owned();
                    if !name.is_empty() {
                        act = Some(Act::NewFolder(name));
                    }
                }
            }
        }
        if let Some(e) = &self.error {
            dialogs::error_label(ui, e);
        }
        act
    }

    /// The entry list in a two-axis scroll area. Returns the chosen action, if
    /// any, and the list's natural width so the pane can size to it.
    pub fn list(&mut self, ui: &mut Ui, abilities: Abilities) -> (Option<Act>, f32) {
        let mut act = None;
        let out = egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            for (i, entry) in self.entries.iter().enumerate() {
                let label = if entry.is_dir {
                    format!("{} {}", icons::FOLDER, entry.name)
                } else {
                    format!("{} {}  ({})", icons::FILE, entry.name, human_size(entry.size))
                };
                let mut text = RichText::new(label);
                if !self.highlight.is_empty() && entry.name.to_lowercase().contains(&self.highlight) {
                    text = text.color(MATCH_COLOR).strong();
                }
                let resp = ui.selectable_label(self.selected == Some(i), text);
                if resp.clicked() {
                    self.selected = Some(i);
                }
                let name = &entry.name;
                // Enter a folder; open a file locally, or download it when the
                // browser can't open files.
                let openable = entry.is_dir || abilities.open_files;
                if resp.double_clicked() {
                    act = Some(if openable { Act::Open(name.clone()) } else { Act::Download(name.clone()) });
                }
                let hint = match (entry.is_dir, abilities.open_files) {
                    (true, _) => "Double-click to open; right-click for actions",
                    (false, true) => "Double-click to open locally; right-click for actions",
                    (false, false) => "Double-click to download; right-click for actions",
                };
                resp.on_hover_text(hint).context_menu(|ui| {
                    if openable && ui.button("Open").clicked() {
                        act = Some(Act::Open(name.clone()));
                        ui.close();
                    }
                    if !entry.is_dir && ui.button("Download…").clicked() {
                        act = Some(Act::Download(name.clone()));
                        ui.close();
                    }
                    ui.separator();
                    // Generic actions, in alphanumeric order.
                    if ui.button("Delete").clicked() {
                        act = Some(Act::Delete(name.clone(), entry.is_dir));
                        ui.close();
                    }
                    if abilities.duplicate && !entry.is_dir && ui.button("Duplicate…").clicked() {
                        act = Some(Act::Duplicate(name.clone()));
                        ui.close();
                    }
                });
            }
        });
        (act, out.content_size.x)
    }
}

/// An inline single-line prompt (e.g. "New folder:"): Enter submits, Escape
/// cancels.
pub fn inline_prompt(ui: &mut Ui, label: &str, text: &mut String, ok: &str) -> Choice {
    let mut choice = Choice::Open;
    ui.horizontal(|ui| {
        ui.label(label);
        let resp = ui.text_edit_singleline(text);
        dialogs::autofocus(ui, &resp);
        if dialogs::entered(ui, &resp) || ui.button(ok).clicked() {
            choice = Choice::Ok;
        }
        if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            choice = Choice::Cancel;
        }
    });
    choice
}

/// A remote file browser, as the Files pane sees it.
pub trait RemoteFiles {
    /// "SFTP" / "SMB", for the pane heading.
    fn protocol(&self) -> &'static str;
    /// Its shared view state.
    fn view(&self) -> &BrowserView;
    fn view_mut(&mut self) -> &mut BrowserView;
    /// Draws the browser; returns the list's natural width.
    fn ui(&mut self, ui: &mut Ui, ctx: &Context) -> f32;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(name: &str, is_dir: bool) -> Entry {
        Entry { name: name.into(), is_dir, size: 0 }
    }

    #[test]
    fn folders_first_then_case_insensitive() {
        let mut v = vec![e("b.txt", false), e("Zeta", true), e("A.txt", false), e("alpha", true)];
        sort_entries(&mut v);
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zeta", "A.txt", "b.txt"]);
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
    }

    #[test]
    fn start_fires_once() {
        let mut view = BrowserView::new(false);
        assert!(view.take_start());
        assert!(!view.take_start());
    }
}
