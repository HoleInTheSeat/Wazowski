//! Shared building blocks for the app's modal dialogs, so every name prompt and
//! confirmation looks and behaves the same: autofocused field, Enter submits,
//! Escape cancels, one error style, OK/Cancel buttons in the same order.

use eframe::egui::{self, Key, RichText, Ui, WidgetText};

/// What the user did with a dialog this frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    /// Still open; nothing chosen.
    Open,
    /// Pressed the confirm button (or Enter in a name field).
    Ok,
    /// Pressed Cancel or Escape.
    Cancel,
}

/// Focuses a text field when nothing else has focus (e.g. as a dialog opens).
pub fn autofocus(ui: &Ui, resp: &egui::Response) {
    // Don't re-grab on the frame the field surrendered focus (Enter): doing so
    // would clear `lost_focus`, which is how we detect the Enter submit.
    if !resp.lost_focus() && ui.memory(|m| m.focused().is_none()) {
        resp.request_focus();
    }
}

/// True if Enter was pressed to submit this single-line field.
pub fn entered(ui: &Ui, resp: &egui::Response) -> bool {
    resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))
}

/// The color for inline error text: a soft red that reads well on the dark
/// theme, a deeper one on the light theme. (egui's own `error_fg_color` is pure
/// red, which is harsh on dark backgrounds.)
pub fn error_color(ui: &Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::LIGHT_RED
    } else {
        egui::Color32::from_rgb(190, 30, 30)
    }
}

/// The color for warning text: light yellow on dark themes, a dark amber on
/// light ones (light yellow is unreadable on a light background).
pub fn warn_color(ui: &Ui) -> egui::Color32 {
    if ui.visuals().dark_mode {
        egui::Color32::LIGHT_YELLOW
    } else {
        egui::Color32::from_rgb(150, 95, 0)
    }
}

/// An inline error message in the shared error color.
pub fn error_label(ui: &mut Ui, text: &str) -> egui::Response {
    let color = error_color(ui);
    ui.colored_label(color, text)
}

/// The confirm/Cancel button row, plus Escape-to-cancel.
fn buttons(ui: &mut Ui, ok: impl Into<WidgetText>) -> Choice {
    let mut choice = Choice::Open;
    ui.horizontal(|ui| {
        if ui.button(ok).clicked() {
            choice = Choice::Ok;
        }
        if ui.button("Cancel").clicked() {
            choice = Choice::Cancel;
        }
    });
    if choice == Choice::Open && ui.input(|i| i.key_pressed(Key::Escape)) {
        choice = Choice::Cancel;
    }
    choice
}

/// A confirmation dialog: `title`, then whatever `body` draws, then the `ok`
/// and Cancel buttons.
pub fn confirm(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    title: impl Into<RichText>,
    body: impl FnOnce(&mut Ui),
    ok: impl Into<WidgetText>,
) -> Choice {
    egui::Modal::new(egui::Id::unique(("confirm", id)))
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.heading(title);
            ui.add_space(6.0);
            body(ui);
            ui.add_space(8.0);
            buttons(ui, ok)
        })
        .inner
}

/// A warning-styled title (⚠ + text in the error color) for destructive confirms.
pub fn danger_title(text: &str) -> RichText {
    RichText::new(format!("⚠ {text}")).color(egui::Color32::LIGHT_RED)
}

/// A single-line name prompt: `title`, an optional `label` above the field, the
/// field itself (autofocused; Enter submits), `extra` controls below it, the
/// current `error` if any, then the `ok` and Cancel buttons.
#[allow(clippy::too_many_arguments)]
pub fn name_prompt(
    ctx: &egui::Context,
    id: &str,
    title: impl Into<RichText>,
    label: &str,
    name: &mut String,
    error: Option<&str>,
    extra: impl FnOnce(&mut Ui),
    ok: impl Into<WidgetText>,
) -> Choice {
    egui::Modal::new(egui::Id::unique(("name-prompt", id)))
        .show(ctx, |ui| {
            ui.set_width(340.0);
            ui.heading(title);
            ui.add_space(6.0);
            if !label.is_empty() {
                ui.label(label);
            }
            let resp = ui.text_edit_singleline(name);
            autofocus(ui, &resp);
            let submitted = entered(ui, &resp);
            extra(ui);
            if let Some(e) = error {
                ui.add_space(4.0);
                error_label(ui, e);
            }
            ui.add_space(8.0);
            match buttons(ui, ok) {
                Choice::Open if submitted => Choice::Ok,
                other => other,
            }
        })
        .inner
}

/// Checks a folder name typed into a dialog: trimmed, non-empty, and a single
/// name (moving a folder is done by dragging or the Move menu, not by typing a
/// path). Returns the trimmed name or the message to show.
pub fn folder_name(input: &str) -> Result<&str, String> {
    let name = input.trim();
    if name.is_empty() {
        Err("Name cannot be empty".into())
    } else if name.contains('/') {
        Err("Name can't contain “/” — drag the folder to move it".into())
    } else {
        Ok(name)
    }
}

/// `name` placed under `parent` (`parent/name`, or just `name` at the root).
pub fn join_folder(parent: &str, name: &str) -> String {
    if parent.is_empty() { name.to_owned() } else { format!("{parent}/{name}") }
}

/// The last segment of a `/`-separated folder path, and its parent path.
pub fn split_folder(path: &str) -> (&str, &str) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_are_single_trimmed_segments() {
        assert_eq!(folder_name("  Lab  "), Ok("Lab"));
        assert!(folder_name("   ").is_err());
        assert!(folder_name("a/b").is_err());
        assert!(folder_name("/a").is_err());
    }

    #[test]
    fn folder_paths_join_and_split() {
        assert_eq!(join_folder("", "a"), "a");
        assert_eq!(join_folder("a/b", "c"), "a/b/c");
        assert_eq!(split_folder("a/b/c"), ("a/b", "c"));
        assert_eq!(split_folder("top"), ("", "top"));
    }

    #[test]
    fn escape_cancels_and_enter_submits() {
        fn run(events: Vec<egui::Event>) -> Choice {
            let ctx = egui::Context::default();
            let mut name = "x".to_owned();
            let mut choice = Choice::Open;
            for evs in [Vec::new(), events] {
                let input = egui::RawInput { events: evs, ..Default::default() };
                let mut out = ctx.run_ui(input, |ui| {
                    choice = name_prompt(ui.ctx(), "t", "T", "", &mut name, None, |_| {}, "OK");
                });
                out.textures_delta.clear();
            }
            choice
        }
        let key = |key| egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        assert_eq!(run(Vec::new()), Choice::Open);
        assert_eq!(run(vec![key(Key::Escape)]), Choice::Cancel);
        assert_eq!(run(vec![key(Key::Enter)]), Choice::Ok);
    }
}
