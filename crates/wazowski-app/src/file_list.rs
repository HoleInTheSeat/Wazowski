//! UI shared by the remote file browsers (SFTP for SSH sessions, SMB for RDP
//! sessions): the entry type and its ordering, the toolbar, the entry list, the
//! inline name prompt, and the busy/error line — so both browsers look and
//! behave the same and only their backends differ.

use egui::{Color32, RichText, Ui};

use crate::dialogs::{self, Choice};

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

/// A toolbar button press.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Up,
    Refresh,
    Upload,
    Download,
    NewFolder,
}

/// The browser toolbar. Everything is disabled while `busy`, when a spinner
/// shows at the end of the row (in place, so the list below doesn't jump); Up
/// needs a parent (`can_up`) and Download a selected file (`can_download`).
pub fn toolbar(ui: &mut Ui, busy: bool, can_up: bool, can_download: bool) -> Option<Tool> {
    let mut pressed = None;
    ui.horizontal(|ui| {
        ui.add_enabled_ui(!busy, |ui| {
            let mut button = |ui: &mut Ui, enabled: bool, icon: &str, tip: &str, tool: Tool| {
                if ui.add_enabled(enabled, egui::Button::new(icon)).on_hover_text(tip).clicked() {
                    pressed = Some(tool);
                }
            };
            button(ui, can_up, "⬆", "Parent folder", Tool::Up);
            button(ui, true, "⟳", "Refresh", Tool::Refresh);
            button(ui, true, "📤", "Upload a file here…", Tool::Upload);
            button(ui, can_download, "📥", "Download the selected file…", Tool::Download);
            button(ui, true, "📁", "New folder", Tool::NewFolder);
        });
        if busy {
            ui.spinner();
        }
    });
    pressed
}

/// The last error, if any.
pub fn error_line(ui: &mut Ui, error: Option<&str>) {
    if let Some(e) = error {
        dialogs::error_label(ui, e);
    }
}

/// An inline single-line prompt (e.g. "New folder:"), Enter submits and Escape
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

/// What the user did to an entry in the list.
#[derive(Clone, Debug, PartialEq)]
pub enum RowAct {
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

/// The highlight for names matching the quick filter.
const MATCH_COLOR: Color32 = Color32::from_rgb(240, 200, 80);

/// The entry list in a two-axis scroll area. `highlight` is the lowercased
/// quick-filter text (matches are highlighted, not hidden). Returns the chosen
/// action, if any, and the list's natural width so the pane can size to it.
pub fn entry_list(
    ui: &mut Ui,
    entries: &[Entry],
    selected: &mut Option<usize>,
    highlight: &str,
    abilities: Abilities,
) -> (Option<RowAct>, f32) {
    let mut act = None;
    let out = egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        for (i, entry) in entries.iter().enumerate() {
            let label = if entry.is_dir {
                format!("📁 {}", entry.name)
            } else {
                format!("📄 {}  ({})", entry.name, human_size(entry.size))
            };
            let mut text = RichText::new(label);
            if !highlight.is_empty() && entry.name.to_lowercase().contains(highlight) {
                text = text.color(MATCH_COLOR).strong();
            }
            let resp = ui.selectable_label(*selected == Some(i), text);
            if resp.clicked() {
                *selected = Some(i);
            }
            let name = &entry.name;
            // Double-click: enter a folder; open a file locally, or download it
            // when the browser can't open files.
            let open_or_download = || {
                if entry.is_dir || abilities.open_files {
                    RowAct::Open(name.clone())
                } else {
                    RowAct::Download(name.clone())
                }
            };
            if resp.double_clicked() {
                act = Some(open_or_download());
            }
            let hint = match (entry.is_dir, abilities.open_files) {
                (true, _) => "Double-click to open; right-click for actions",
                (false, true) => "Double-click to open locally; right-click for actions",
                (false, false) => "Double-click to download; right-click for actions",
            };
            resp.on_hover_text(hint).context_menu(|ui| {
                if (entry.is_dir || abilities.open_files) && ui.button("Open").clicked() {
                    act = Some(RowAct::Open(name.clone()));
                    ui.close();
                }
                if !entry.is_dir && ui.button("Download…").clicked() {
                    act = Some(RowAct::Download(name.clone()));
                    ui.close();
                }
                ui.separator();
                // Generic actions, in alphanumeric order.
                if ui.button("Delete").clicked() {
                    act = Some(RowAct::Delete(name.clone(), entry.is_dir));
                    ui.close();
                }
                if abilities.duplicate && !entry.is_dir && ui.button("Duplicate…").clicked() {
                    act = Some(RowAct::Duplicate(name.clone()));
                    ui.close();
                }
            });
        }
    });
    (act, out.content_size.x)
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
}
