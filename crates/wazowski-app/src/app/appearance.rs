//! Settings → Appearance: theme picker and the custom theme editor.

use super::{App, RichText};
use crate::dialogs::{self, Choice};
use crate::jobs::{Job, JobState};
use crate::theme_images;
use crate::theme::{self, Anchor, BgImage, FontChoice, ImageFit, Rgb, Theme};
use eframe::egui;

/// UI state for the Appearance page.
#[derive(Default)]
pub(super) struct AppearanceState {
    /// Monospace fonts found on the system (scanned once, in the background).
    fonts: Option<Vec<FontChoice>>,
    fonts_job: Option<Job<Vec<FontChoice>>>,
    /// The theme was edited but not yet written to disk: saved once the mouse
    /// is released, so dragging a color picker doesn't rewrite the file every frame.
    unsaved: bool,
    prompt: Option<NamePrompt>,
    confirm_delete: bool,
}

/// Name prompt for "Duplicate…" / "Rename…".
struct NamePrompt {
    rename: bool,
    name: String,
    error: Option<String>,
}

const ANSI_NAMES: [&str; 8] = ["Black", "Red", "Green", "Yellow", "Blue", "Magenta", "Cyan", "White"];

impl App {
    /// Switches to the theme called `name` and remembers the choice.
    pub(super) fn set_theme(&mut self, ctx: &egui::Context, name: String) {
        let theme = theme::find(&name, &self.settings.custom_themes);
        self.settings.theme = Some(theme.name.clone());
        self.settings.dark_mode = theme.dark;
        self.install_theme(ctx, theme, true);
        self.save_settings_or_report();
    }

    /// Makes `theme` the live look. `fonts` re-installs the font set (only
    /// needed when the font or monospace setting changed; it's not free).
    fn install_theme(&mut self, ctx: &egui::Context, theme: Theme, fonts: bool) {
        if fonts {
            if let Some(e) = theme::apply(ctx, &theme) {
                self.error = Some(e);
            }
        } else {
            ctx.set_visuals(theme.visuals());
        }
        self.term_palette = theme.terminal.palette();
        let keep: Vec<&std::path::Path> =
            [&theme.terminal_image, &theme.sidebar_image].into_iter().flatten().map(|i| i.path.as_path()).collect();
        self.bg_images.retain(&keep);
        self.theme = theme;
    }

    /// Removes stored images no custom theme uses any more.
    fn cleanup_theme_images(&self) {
        if let Some(dir) = self.settings.theme_images_dir() {
            theme_images::cleanup(&self.settings.custom_themes, &dir);
        }
    }

    /// Every theme name in use (built-in and custom).
    fn theme_names(&self) -> Vec<String> {
        theme::builtins()
            .into_iter()
            .map(|t| t.name)
            .chain(self.settings.custom_themes.iter().map(|t| t.name.clone()))
            .collect()
    }

    /// `base`, or `base 2`, `base 3`… — the first name not already taken.
    fn unique_theme_name(&self, base: &str) -> String {
        let taken = self.theme_names();
        let free = |n: &str| !taken.iter().any(|t| t.eq_ignore_ascii_case(n));
        if free(base) {
            return base.to_owned();
        }
        (2..).map(|i| format!("{base} {i}")).find(|n| free(n)).unwrap_or_default()
    }

    /// Checks a typed theme name; `current` is the name being renamed (allowed).
    fn check_theme_name(&self, input: &str, current: Option<&str>) -> Result<String, String> {
        let name = input.trim();
        if name.is_empty() {
            return Err("Enter a name.".into());
        }
        if current != Some(name) && self.theme_names().iter().any(|t| t.eq_ignore_ascii_case(name)) {
            return Err(format!("A theme called \"{name}\" already exists."));
        }
        Ok(name.to_owned())
    }

    /// Stores an edited theme. A built-in can't change, so editing one turns it
    /// into a custom copy ("Dark custom") that becomes the active theme.
    fn commit_theme_edit(&mut self, ctx: &egui::Context, mut edited: Theme) {
        let fonts = edited.terminal_font != self.theme.terminal_font
            || edited.monospace_ui != self.theme.monospace_ui;
        if theme::is_builtin(&edited.name) {
            edited.name = self.unique_theme_name(&format!("{} custom", edited.name));
            self.settings.custom_themes.push(edited.clone());
            self.settings.theme = Some(edited.name.clone());
        } else if let Some(slot) = self.settings.custom_themes.iter_mut().find(|t| t.name == edited.name) {
            *slot = edited.clone();
        }
        self.settings.dark_mode = edited.dark;
        self.install_theme(ctx, edited, fonts);
        self.appearance.unsaved = true;
    }

    pub(super) fn settings_appearance(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.appearance_poll_fonts();
        if self.appearance.unsaved && !ui.input(|i| i.pointer.any_down()) {
            self.appearance.unsaved = false;
            self.save_settings_or_report();
            self.cleanup_theme_images();
        }

        // ── Theme picker and actions ─────────────────────────────────────
        let current = self.theme.name.clone();
        let builtin = theme::is_builtin(&current);
        let mut pick = None;
        ui.horizontal(|ui| {
            ui.label("Theme:");
            egui::ComboBox::from_id_salt("theme-picker").selected_text(&current).show_ui(ui, |ui| {
                for name in self.theme_names() {
                    let label = if theme::is_builtin(&name) { name.clone() } else { format!("{name}  (custom)") };
                    if ui.selectable_label(name == current, label).clicked() {
                        pick = Some(name);
                    }
                }
            });
            if ui.button("Duplicate…").on_hover_text("Copy this theme to make your own").clicked() {
                let name = self.unique_theme_name(&format!("{current} copy"));
                self.appearance.prompt = Some(NamePrompt { rename: false, name, error: None });
            }
            if ui.add_enabled(!builtin, egui::Button::new("Rename…")).clicked() {
                self.appearance.prompt = Some(NamePrompt { rename: true, name: current.clone(), error: None });
            }
            if ui.add_enabled(!builtin, egui::Button::new("Delete")).clicked() {
                self.appearance.confirm_delete = true;
            }
            ui.separator();
            if ui.button("Import…").on_hover_text("Load a theme from a .wztheme file").clicked() {
                self.import_theme(&ctx);
            }
            if ui.button("Export…").on_hover_text("Save this theme, with its images, to a .wztheme file to share it").clicked() {
                self.export_theme();
            }
        });
        if let Some(name) = pick {
            self.set_theme(&ctx, name);
        }
        ui.label(
            RichText::new(if builtin {
                "Built-in theme. Changing anything below saves your changes as a new custom theme."
            } else {
                "Custom theme. Changes apply right away and are saved automatically."
            })
            .weak(),
        );
        self.appearance_dialogs(&ctx);

        // ── Editors ──────────────────────────────────────────────────────
        let mut t = self.theme.clone();
        ui.add_space(10.0);
        ui.label(RichText::new("Interface").strong());
        egui::Grid::new("theme-ui-colors").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            ui.label("Base:");
            ui.horizontal(|ui| {
                ui.radio_value(&mut t.dark, true, "Dark");
                ui.radio_value(&mut t.dark, false, "Light");
            });
            ui.end_row();
            for (label, hint, color) in [
                ("Accent", "Selection, hovered outlines, links and the text cursor", &mut t.accent),
                ("Background", "Side panels, tab bar and the area around terminals", &mut t.background),
                ("Surface", "Dialogs, menus and popups", &mut t.surface),
                ("Input fields", "Text boxes and lists", &mut t.input),
                ("Text", "Interface text", &mut t.text),
            ] {
                ui.label(format!("{label}:")).on_hover_text(hint);
                color_button(ui, color).on_hover_text(hint);
                ui.end_row();
            }
        });
        ui.checkbox(&mut t.monospace_ui, "Monospace interface font");
        let images_dir = self.settings.theme_images_dir();
        image_editor(ui, "sidebar-image", "Side panel image:", &mut t.sidebar_image, images_dir.as_deref(), &mut self.error);
        ui.label(
            RichText::new(format!(
                "The side panel is {} × {} pixels right now (its width is fixed; its height follows the window).",
                self.sidebar_px.x.round(),
                self.sidebar_px.y.round()
            ))
            .weak(),
        );
        ui.checkbox(&mut t.digital_rain, "Digital rain on the empty screen");

        ui.add_space(10.0);
        ui.label(RichText::new("Terminal").strong());
        self.terminal_font_picker(ui, &mut t);
        ui.add_space(4.0);
        egui::Grid::new("theme-term-colors").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            for (label, color) in [
                ("Text", &mut t.terminal.foreground),
                ("Background", &mut t.terminal.background),
                ("Cursor", &mut t.terminal.cursor),
                ("Selection", &mut t.terminal.selection),
            ] {
                ui.label(format!("{label}:"));
                color_button(ui, color);
                ui.end_row();
            }
            for (row, label) in [(0, "Colors:"), (1, "Bright colors:")] {
                ui.label(label);
                ui.horizontal(|ui| {
                    for (name, color) in ANSI_NAMES.iter().zip(&mut t.terminal.ansi[row * 8..row * 8 + 8]) {
                        let hint = if row == 0 { (*name).to_owned() } else { format!("Bright {}", name.to_lowercase()) };
                        color_button(ui, color).on_hover_text(hint);
                    }
                });
                ui.end_row();
            }
        });
        image_editor(ui, "terminal-image", "Background image:", &mut t.terminal_image, images_dir.as_deref(), &mut self.error);
        if t.terminal_image.is_some() {
            ui.checkbox(&mut t.welcome_image, "Also show it on the welcome screen (no tabs open)");
        }
        ui.add_space(6.0);
        terminal_preview(ui, &t, self.settings.terminal_font_size);

        if t != self.theme {
            self.commit_theme_edit(&ctx, t);
        }
    }

    fn terminal_font_picker(&mut self, ui: &mut egui::Ui, t: &mut Theme) {
        ui.horizontal(|ui| {
            ui.label("Font:");
            let selected = t.terminal_font.as_ref().map_or("Built-in (Hack)", |f| f.family.as_str()).to_owned();
            egui::ComboBox::from_id_salt("terminal-font").selected_text(selected).width(220.0).show_ui(ui, |ui| {
                if ui.selectable_label(t.terminal_font.is_none(), "Built-in (Hack)").clicked() {
                    t.terminal_font = None;
                }
                match &self.appearance.fonts {
                    Some(fonts) => {
                        for f in fonts {
                            let on = t.terminal_font.as_ref().is_some_and(|c| c.family == f.family);
                            if ui.selectable_label(on, &f.family).clicked() {
                                t.terminal_font = Some(f.clone());
                            }
                        }
                    }
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Looking for installed fonts…");
                        });
                    }
                }
            });
            if ui.button("Font file…").on_hover_text("Use a .ttf/.otf file").clicked()
                && let Some(path) = rfd::FileDialog::new().add_filter("Fonts", &["ttf", "otf", "ttc"]).pick_file()
            {
                match theme::font_from_file(&path) {
                    Ok(choice) => t.terminal_font = Some(choice),
                    Err(e) => self.error = Some(e),
                }
            }
            if self.appearance.fonts.is_some_and_empty() {
                ui.label(RichText::new("No monospace fonts found on this system.").weak());
            }
        });
        ui.label(RichText::new("Size is under Settings → Terminal (and Ctrl+scroll).").weak());
    }

    /// Starts the system font scan the first time the page opens; collects it.
    fn appearance_poll_fonts(&mut self) {
        let st = &mut self.appearance;
        if st.fonts.is_none() && st.fonts_job.is_none() {
            st.fonts_job = Some(crate::jobs::spawn_job(theme::scan_monospace_fonts));
        }
        if let Some(job) = &st.fonts_job {
            match job.check() {
                JobState::Pending => {}
                JobState::Done(fonts) => {
                    st.fonts = Some(fonts);
                    st.fonts_job = None;
                }
                JobState::Lost => {
                    st.fonts = Some(Vec::new());
                    st.fonts_job = None;
                }
            }
        }
    }

    fn appearance_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(mut p) = self.appearance.prompt.take() {
            let title = if p.rename { "Rename theme" } else { "Duplicate theme" };
            let ok = if p.rename { "Rename" } else { "Create" };
            match dialogs::name_prompt(ctx, "theme-name", title, "Name:", &mut p.name, p.error.as_deref(), |_| {}, ok) {
                Choice::Open => self.appearance.prompt = Some(p),
                Choice::Cancel => {}
                Choice::Ok => {
                    let current = self.theme.name.clone();
                    match self.check_theme_name(&p.name, p.rename.then_some(current.as_str())) {
                        Err(e) => {
                            p.error = Some(e);
                            self.appearance.prompt = Some(p);
                        }
                        Ok(name) if p.rename => {
                            if let Some(slot) = self.settings.custom_themes.iter_mut().find(|t| t.name == current) {
                                slot.name = name.clone();
                            }
                            self.theme.name = name.clone();
                            self.settings.theme = Some(name);
                            self.save_settings_or_report();
                        }
                        Ok(name) => {
                            self.settings.custom_themes.push(self.theme.renamed(name.clone()));
                            self.set_theme(ctx, name);
                        }
                    }
                }
            }
        }
        if self.appearance.confirm_delete {
            let name = self.theme.name.clone();
            match dialogs::confirm(
                ctx,
                "delete-theme",
                340.0,
                dialogs::danger_title("Delete theme"),
                |ui| {
                    ui.label(format!("Delete the theme \"{name}\"? You'll switch back to Dark."));
                },
                "Delete",
            ) {
                Choice::Open => {}
                Choice::Cancel => self.appearance.confirm_delete = false,
                Choice::Ok => {
                    self.appearance.confirm_delete = false;
                    self.settings.custom_themes.retain(|t| t.name != name);
                    self.set_theme(ctx, theme::DARK.into());
                    self.cleanup_theme_images();
                }
            }
        }
    }

    fn import_theme(&mut self, ctx: &egui::Context) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Wazowski theme", &[theme_images::EXTENSION, "toml"])
            .pick_file()
        else {
            return;
        };
        let Some(dir) = self.settings.theme_images_dir() else {
            self.error = Some("Could not find the config folder to store theme images in.".into());
            return;
        };
        match theme_images::import(&path, &dir) {
            Ok((t, warnings)) => {
                let base = if t.name.trim().is_empty() {
                    path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or("Imported".into())
                } else {
                    t.name.trim().to_owned()
                };
                let name = self.unique_theme_name(&base);
                self.settings.custom_themes.push(t.renamed(name.clone()));
                self.set_theme(ctx, name);
                if !warnings.is_empty() {
                    self.error = Some(format!("Imported the theme, but: {}", warnings.join(" ")));
                }
            }
            Err(e) => self.error = Some(format!("Could not import {}: {e}", path.display())),
        }
    }

    /// Exports the active theme, with its images, as one `.wztheme` file.
    fn export_theme(&mut self) {
        let file = format!("{}.{}", self.theme.name, theme_images::EXTENSION);
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Wazowski theme", &[theme_images::EXTENSION])
            .set_file_name(file)
            .save_file()
        else {
            return;
        };
        if let Err(e) = theme_images::export(&self.theme, &path) {
            self.error = Some(format!("Could not export the theme: {e}"));
        }
    }
}

trait EmptyFonts {
    fn is_some_and_empty(&self) -> bool;
}

impl EmptyFonts for Option<Vec<FontChoice>> {
    fn is_some_and_empty(&self) -> bool {
        self.as_ref().is_some_and(Vec::is_empty)
    }
}

/// Picks, adjusts or clears a background image (static or animated).
/// A chosen image is copied into Wazowski's theme-images folder (`store`), so
/// the theme doesn't depend on the original file and can be exported with it.
fn image_editor(
    ui: &mut egui::Ui,
    id: &str,
    label: &str,
    image: &mut Option<BgImage>,
    store: Option<&std::path::Path>,
    error: &mut Option<String>,
) {
    ui.horizontal(|ui| {
        ui.label(label);
        // Stored copies have content-hash names, so show the format and size.
        let name = match image.as_ref() {
            None => "None".to_owned(),
            Some(img) => {
                let ext = img.path.extension().map(|e| e.to_string_lossy().to_uppercase()).unwrap_or_default();
                match std::fs::metadata(&img.path) {
                    Ok(m) => format!("{ext} image, {}", crate::file_list::human_size(m.len())),
                    Err(_) => "Missing image".to_owned(),
                }
            }
        };
        ui.label(RichText::new(name).weak());
        if ui.button("Choose…").on_hover_text("PNG, JPEG, BMP, WebP, or an animated GIF/WebP/APNG").clicked()
            && let Some(path) = rfd::FileDialog::new()
                .add_filter("Images", &["png", "jpg", "jpeg", "gif", "webp", "bmp", "apng"])
                .pick_file()
        {
            let stored = match store {
                Some(dir) => theme_images::store_file(dir, &path),
                None => Err("could not find the config folder to store it in".into()),
            };
            match stored {
                Ok(path) => match image {
                    Some(img) => img.path = path,
                    None => *image = Some(BgImage::new(path)),
                },
                Err(e) => *error = Some(format!("Could not use that image: {e}")),
            }
        }
        if image.is_some() && ui.button("Clear").clicked() {
            *image = None;
        }
    });
    if let Some(img) = image {
        ui.horizontal(|ui| {
            ui.add_space(16.0);
            ui.label("Strength:");
            ui.add(egui::Slider::new(&mut img.opacity, 0.05..=1.0).fixed_decimals(2))
                .on_hover_text("How strongly the image shows. Lower keeps text easier to read.");
            egui::ComboBox::from_id_salt(id).selected_text(img.fit.label()).show_ui(ui, |ui| {
                for fit in ImageFit::ALL {
                    ui.selectable_value(&mut img.fit, fit, fit.label());
                }
            });
        });
        if img.fit == ImageFit::Place {
            ui.horizontal(|ui| {
                ui.add_space(16.0);
                ui.label("Position:");
                egui::ComboBox::from_id_salt((id, "anchor")).selected_text(img.anchor.label()).show_ui(ui, |ui| {
                    for anchor in Anchor::ALL {
                        ui.selectable_value(&mut img.anchor, anchor, anchor.label());
                    }
                });
                ui.label("Size:");
                let mut pct = img.scale * 100.0;
                if ui
                    .add(egui::Slider::new(&mut pct, 1.0..=100.0).suffix("%").fixed_decimals(0))
                    .on_hover_text("Roughly how much of the background the image covers (it keeps its aspect ratio and scales with the window)")
                    .changed()
                {
                    img.scale = pct / 100.0;
                }
            });
        }
    }
}

fn color_button(ui: &mut egui::Ui, color: &mut Rgb) -> egui::Response {
    egui::color_picker::color_edit_button_srgb(ui, &mut color.0)
}

/// A small fake terminal showing the theme's terminal colors and font.
fn terminal_preview(ui: &mut egui::Ui, t: &Theme, size: f32) {
    let font = egui::FontId::new(size, theme::terminal_family());
    let c = |rgb: Rgb| rgb.color();
    let lines: Vec<Vec<(String, egui::Color32)>> = vec![
        vec![
            ("user@host".into(), c(t.terminal.ansi[2])),
            (":".into(), c(t.terminal.foreground)),
            ("~/projects".into(), c(t.terminal.ansi[4])),
            ("$ ls --color".into(), c(t.terminal.foreground)),
        ],
        vec![
            ("build  ".into(), c(t.terminal.ansi[12])),
            ("run.sh  ".into(), c(t.terminal.ansi[10])),
            ("notes.txt  ".into(), c(t.terminal.foreground)),
            ("link -> x".into(), c(t.terminal.ansi[14])),
        ],
        vec![
            ("error: ".into(), c(t.terminal.ansi[9])),
            ("connection refused  ".into(), c(t.terminal.foreground)),
            ("warning: ".into(), c(t.terminal.ansi[11])),
            ("slow".into(), c(t.terminal.foreground)),
        ],
        (0..8).map(|i| ("██".to_owned(), c(t.terminal.ansi[i]))).collect(),
        (8..16).map(|i| ("██".to_owned(), c(t.terminal.ansi[i]))).collect(),
    ];
    let row_h = ui.fonts_mut(|f| f.row_height(&font));
    let width = ui.available_width().min(560.0);
    let pad = 10.0;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, row_h * (lines.len() + 1) as f32 + pad * 2.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 4.0, c(t.terminal.background));
    let mut y = rect.top() + pad;
    for line in &lines {
        let mut x = rect.left() + pad;
        for (text, color) in line {
            let r = painter.text(egui::pos2(x, y), egui::Align2::LEFT_TOP, text, font.clone(), *color);
            x = r.right();
        }
        y += row_h;
    }
    // Selected text and the cursor.
    let sel = painter.text(egui::pos2(rect.left() + pad, y), egui::Align2::LEFT_TOP, "selected", font.clone(), c(t.terminal.foreground));
    painter.rect_filled(sel.expand(1.0), 0.0, c(t.terminal.selection));
    painter.text(sel.min, egui::Align2::LEFT_TOP, "selected", font.clone(), c(t.terminal.foreground));
    let cursor = egui::Rect::from_min_size(egui::pos2(sel.right() + row_h * 0.6, y), egui::vec2(row_h * 0.55, row_h));
    painter.rect_filled(cursor, 0.0, c(t.terminal.cursor));
}
