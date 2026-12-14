//! Color themes: the built-in Dark / Light / Midnight / Matrix looks plus
//! user-made custom themes (interface colors, terminal colors and font).
//!
//! A theme is a handful of base colors; [`Theme::visuals`] derives the full egui
//! style from them so a custom theme only has to pick a few colors to look
//! consistent everywhere.

use egui::{Color32, FontFamily, Stroke};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use wazowski_term::Palette;

/// An opaque RGB color, stored as `"#rrggbb"` in the settings file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    pub const fn hex(v: u32) -> Self {
        Self([(v >> 16) as u8, (v >> 8) as u8, v as u8])
    }

    pub fn color(self) -> Color32 {
        Color32::from_rgb(self.0[0], self.0[1], self.0[2])
    }
}

impl Serialize for Rgb {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let [r, g, b] = self.0;
        s.serialize_str(&format!("#{r:02x}{g:02x}{b:02x}"))
    }
}

impl<'de> Deserialize<'de> for Rgb {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let hex = s.trim().trim_start_matches('#');
        if hex.len() != 6 {
            return Err(serde::de::Error::custom(format!("expected #rrggbb, got {s:?}")));
        }
        u32::from_str_radix(hex, 16)
            .map(Rgb::hex)
            .map_err(|_| serde::de::Error::custom(format!("expected #rrggbb, got {s:?}")))
    }
}

/// A font picked for terminals: a system font file (and face index for
/// collections). `family` is what the picker shows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FontChoice {
    pub family: String,
    pub path: PathBuf,
    #[serde(default)]
    pub index: u32,
}

/// How a background image fills its area.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageFit {
    /// Fill the area, cropping the overflow (keeps the aspect ratio).
    #[default]
    Cover,
    /// Fit entirely inside the area (keeps the aspect ratio).
    Contain,
    /// Fill the area exactly (may distort).
    Stretch,
    /// Repeat at natural size.
    Tile,
    /// At [`BgImage::anchor`], sized to [`BgImage::scale`] of the area.
    Place,
}

impl ImageFit {
    pub const ALL: [ImageFit; 5] =
        [ImageFit::Cover, ImageFit::Contain, ImageFit::Stretch, ImageFit::Tile, ImageFit::Place];

    pub fn label(self) -> &'static str {
        match self {
            ImageFit::Cover => "Fill (crop)",
            ImageFit::Contain => "Fit",
            ImageFit::Stretch => "Stretch",
            ImageFit::Tile => "Tile",
            ImageFit::Place => "Position & size",
        }
    }
}

/// Where a placed image sits: one of nine spots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Anchor {
    TopLeft,
    TopCenter,
    TopRight,
    CenterLeft,
    #[default]
    Center,
    CenterRight,
    BottomLeft,
    BottomCenter,
    BottomRight,
}

impl Anchor {
    pub const ALL: [Anchor; 9] = [
        Anchor::TopLeft,
        Anchor::TopCenter,
        Anchor::TopRight,
        Anchor::CenterLeft,
        Anchor::Center,
        Anchor::CenterRight,
        Anchor::BottomLeft,
        Anchor::BottomCenter,
        Anchor::BottomRight,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Anchor::TopLeft => "Top left",
            Anchor::TopCenter => "Top middle",
            Anchor::TopRight => "Top right",
            Anchor::CenterLeft => "Left middle",
            Anchor::Center => "Center",
            Anchor::CenterRight => "Right middle",
            Anchor::BottomLeft => "Bottom left",
            Anchor::BottomCenter => "Bottom middle",
            Anchor::BottomRight => "Bottom right",
        }
    }

    /// The anchor as egui alignment (x, y each 0 = start, 0.5 = middle, 1 = end).
    pub fn align(self) -> egui::Align2 {
        use egui::Align2 as A;
        match self {
            Anchor::TopLeft => A::LEFT_TOP,
            Anchor::TopCenter => A::CENTER_TOP,
            Anchor::TopRight => A::RIGHT_TOP,
            Anchor::CenterLeft => A::LEFT_CENTER,
            Anchor::Center => A::CENTER_CENTER,
            Anchor::CenterRight => A::RIGHT_CENTER,
            Anchor::BottomLeft => A::LEFT_BOTTOM,
            Anchor::BottomCenter => A::CENTER_BOTTOM,
            Anchor::BottomRight => A::RIGHT_BOTTOM,
        }
    }
}

/// A background image (static, or animated GIF/WebP/APNG).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BgImage {
    pub path: PathBuf,
    /// How strongly the image shows over the background color (0–1). Low
    /// values keep text readable.
    #[serde(default = "default_image_opacity")]
    pub opacity: f32,
    #[serde(default)]
    pub fit: ImageFit,
    /// Position, for [`ImageFit::Place`].
    #[serde(default)]
    pub anchor: Anchor,
    /// Size for [`ImageFit::Place`], as a fraction of the area's size (0–1):
    /// the image covers roughly this share of it, keeping its aspect ratio.
    #[serde(default = "default_image_scale")]
    pub scale: f32,
}

fn default_image_scale() -> f32 {
    0.2
}

fn default_image_opacity() -> f32 {
    0.3
}

impl BgImage {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            opacity: default_image_opacity(),
            fit: ImageFit::Cover,
            anchor: Anchor::default(),
            scale: default_image_scale(),
        }
    }
}

/// Terminal colors of a theme.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TermColors {
    pub foreground: Rgb,
    pub background: Rgb,
    pub cursor: Rgb,
    pub selection: Rgb,
    /// The 16 ANSI colors: 8 normal followed by 8 bright.
    pub ansi: [Rgb; 16],
}

impl TermColors {
    pub fn palette(&self) -> Palette {
        Palette {
            ansi: self.ansi.map(Rgb::color),
            foreground: self.foreground.color(),
            background: self.background.color(),
            cursor: self.cursor.color(),
            selection: self.selection.color(),
        }
    }
}

/// A complete theme. Built-in themes come from [`builtins`]; custom ones are
/// stored in the settings file and edited in Settings → Appearance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Theme {
    pub name: String,
    /// Dark or light base: decides egui's defaults for anything not derived
    /// from the colors below (shadows, warning colors, …).
    pub dark: bool,
    /// Highlights: selection, hovered/active outlines, links, text cursor.
    pub accent: Rgb,
    /// Side panels, the tab bar and the terminal area surround.
    pub background: Rgb,
    /// Dialogs, menus and popups.
    pub surface: Rgb,
    /// Text fields and other "well" backgrounds.
    pub input: Rgb,
    pub text: Rgb,
    /// Use the monospace font for the whole interface.
    pub monospace_ui: bool,
    /// Falling-code animation on the empty (no tabs) screen.
    pub digital_rain: bool,
    pub terminal: TermColors,
    /// Terminal font; `None` uses the built-in one.
    pub terminal_font: Option<FontChoice>,
    /// Image behind the terminals (blended over the terminal background color).
    pub terminal_image: Option<BgImage>,
    /// Also show the terminal image on the empty (no tabs) screen, under the
    /// digital rain if that's on.
    pub welcome_image: bool,
    /// Image behind the left side panel.
    pub sidebar_image: Option<BgImage>,
}

impl Default for Theme {
    fn default() -> Self {
        dark()
    }
}

pub const DARK: &str = "Dark";
pub const LIGHT: &str = "Light";
pub const MIDNIGHT: &str = "Midnight";
pub const MATRIX: &str = "Matrix";

/// The built-in themes, in picker order.
pub fn builtins() -> [Theme; 4] {
    [dark(), light(), midnight(), matrix()]
}

pub fn is_builtin(name: &str) -> bool {
    [DARK, LIGHT, MIDNIGHT, MATRIX].contains(&name)
}

fn ansi(v: [u32; 16]) -> [Rgb; 16] {
    v.map(Rgb::hex)
}

fn dark() -> Theme {
    Theme {
        name: DARK.into(),
        dark: true,
        accent: Rgb::hex(0x5aaaff),
        background: Rgb::hex(0x1b1b1b),
        surface: Rgb::hex(0x1b1b1b),
        input: Rgb::hex(0x0a0a0a),
        text: Rgb::hex(0xc8c8c8),
        monospace_ui: false,
        digital_rain: false,
        terminal: TermColors {
            foreground: Rgb::hex(0xc5c8c6),
            background: Rgb::hex(0x161719),
            cursor: Rgb::hex(0xc5c8c6),
            selection: Rgb::hex(0x373b41),
            ansi: ansi([
                0x1d1f21, 0xcc6666, 0xb5bd68, 0xf0c674, 0x81a2be, 0xb294bb, 0x8abeb7, 0xc5c8c6,
                0x666666, 0xd54e53, 0xb9ca4a, 0xe7c547, 0x7aa6da, 0xc397d8, 0x70c0b1, 0xeaeaea,
            ]),
        },
        terminal_font: None,
        terminal_image: None,
        welcome_image: false,
        sidebar_image: None,
    }
}

/// Soft greys instead of pure white (which glares and washes out text), and
/// near-black text for contrast. Terminals are a shade lighter than the panels
/// around them so their edges stay visible.
fn light() -> Theme {
    Theme {
        name: LIGHT.into(),
        dark: false,
        accent: Rgb::hex(0x2f6fd6),
        background: Rgb::hex(0xdfe1e5),
        surface: Rgb::hex(0xe8eaed),
        input: Rgb::hex(0xf5f6f8),
        text: Rgb::hex(0x16181c),
        monospace_ui: false,
        digital_rain: false,
        terminal: TermColors {
            foreground: Rgb::hex(0x111111),
            background: Rgb::hex(0xf2f3f5),
            cursor: Rgb::hex(0x16181c),
            selection: Rgb::hex(0xbcd0f0),
            // Darker-than-usual hues so every color stays readable on the light
            // background ("white" is a mid grey for the same reason).
            ansi: ansi([
                0x1d1f21, 0xc02a2a, 0x3f7f00, 0x8f6400, 0x2d5fa8, 0x8240a8, 0x15808a, 0x5c5f66,
                0x6e7178, 0xd63a3a, 0x4f9400, 0xa87600, 0x2f6fd6, 0x9b4fc4, 0x13959c, 0x2a2c30,
            ]),
        },
        terminal_font: None,
        terminal_image: None,
        welcome_image: false,
        sidebar_image: None,
    }
}

fn midnight() -> Theme {
    Theme {
        name: MIDNIGHT.into(),
        dark: true,
        accent: Rgb::hex(0x9d4edd),
        background: Rgb::hex(0x14111d),
        surface: Rgb::hex(0x1b1727),
        input: Rgb::hex(0x0b0912),
        text: Rgb::hex(0xd9d2ea),
        monospace_ui: false,
        digital_rain: false,
        terminal: TermColors {
            foreground: Rgb::hex(0xd8d0ea),
            background: Rgb::hex(0x0e0b15),
            cursor: Rgb::hex(0xb45cff),
            selection: Rgb::hex(0x3d2a5e),
            ansi: ansi([
                0x1d1928, 0xff4f7b, 0x5af7b0, 0xffd866, 0x6c8cff, 0xc77dff, 0x4cdbe6, 0xcfc6e0,
                0x4d4560, 0xff7a9c, 0x8affc8, 0xffe599, 0x94adff, 0xdca6ff, 0x7ff0f7, 0xf5f0ff,
            ]),
        },
        terminal_font: None,
        terminal_image: None,
        welcome_image: false,
        sidebar_image: None,
    }
}

/// Phosphor green on black, a monospace interface, and code rain on the empty
/// screen. Red and yellow keep a hint of their hue so errors still stand out.
fn matrix() -> Theme {
    Theme {
        name: MATRIX.into(),
        dark: true,
        accent: Rgb::hex(0x00ff41),
        background: Rgb::hex(0x020b05),
        surface: Rgb::hex(0x04140a),
        input: Rgb::hex(0x000000),
        text: Rgb::hex(0x5cff8a),
        monospace_ui: true,
        digital_rain: true,
        terminal: TermColors {
            foreground: Rgb::hex(0x35f06a),
            background: Rgb::hex(0x000000),
            cursor: Rgb::hex(0x00ff41),
            selection: Rgb::hex(0x0f4d22),
            ansi: ansi([
                0x0a1f10, 0xe0573f, 0x00d23a, 0xc8e64a, 0x1fa86b, 0x6fdc8c, 0x2ee6a8, 0x9cf5b0,
                0x2a6b3c, 0xff6a55, 0x3dff6e, 0xe0ff70, 0x4cd99a, 0xa2ffb8, 0x6bffd0, 0xdcffe6,
            ]),
        },
        terminal_font: None,
        terminal_image: None,
        welcome_image: false,
        sidebar_image: None,
    }
}

/// Linear blend of `a` toward `b` (`t` = 0 → `a`, 1 → `b`).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

impl Theme {
    /// The full egui style for this theme.
    pub fn visuals(&self) -> egui::Visuals {
        let mut v = if self.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
        let bg = self.background.color();
        let text = self.text.color();
        let accent = self.accent.color();
        let toward_text = |t: f32| mix(bg, text, t);

        v.panel_fill = bg;
        v.window_fill = self.surface.color();
        v.extreme_bg_color = self.input.color();
        v.text_edit_bg_color = Some(self.input.color());
        v.faint_bg_color = toward_text(0.04);
        v.code_bg_color = toward_text(0.08);
        v.window_stroke = Stroke::new(1.0, toward_text(0.22));
        v.hyperlink_color = mix(accent, text, 0.2);
        v.text_cursor.stroke = Stroke::new(2.0, accent);

        // Selection (selected rows, selectable buttons, text selection) is the
        // accent blended into the background, so text stays readable on it.
        v.selection.bg_fill = mix(bg, accent, if self.dark { 0.45 } else { 0.32 });
        v.selection.stroke = Stroke::new(1.0, text);

        let w = &mut v.widgets;
        w.noninteractive.bg_fill = bg;
        w.noninteractive.weak_bg_fill = bg;
        w.noninteractive.bg_stroke = Stroke::new(1.0, toward_text(0.18));
        w.noninteractive.fg_stroke = Stroke::new(1.0, mix(text, bg, 0.15));

        w.inactive.bg_fill = toward_text(0.12);
        w.inactive.weak_bg_fill = toward_text(0.10);
        // A visible outline on inactive widgets so text fields and buttons have
        // an obvious border before you hover them.
        w.inactive.bg_stroke = Stroke::new(1.0, toward_text(0.35));
        w.inactive.fg_stroke = Stroke::new(1.0, text);

        w.hovered.bg_fill = toward_text(0.2);
        w.hovered.weak_bg_fill = toward_text(0.18);
        w.hovered.bg_stroke = Stroke::new(1.0, accent);
        w.hovered.fg_stroke = Stroke::new(1.5, text);

        w.active.bg_fill = mix(bg, accent, 0.55);
        w.active.weak_bg_fill = mix(bg, accent, 0.45);
        w.active.bg_stroke = Stroke::new(1.0, accent);
        w.active.fg_stroke = Stroke::new(2.0, text);

        w.open.bg_fill = toward_text(0.14);
        w.open.weak_bg_fill = toward_text(0.14);
        w.open.bg_stroke = Stroke::new(1.0, mix(bg, accent, 0.6));
        w.open.fg_stroke = Stroke::new(1.0, text);
        v
    }

    /// A copy with a new name, for "Duplicate".
    pub fn renamed(&self, name: String) -> Theme {
        Theme { name, ..self.clone() }
    }
}

/// Looks up a theme by name among the built-ins and the user's custom themes
/// (custom ones first, so they can't be shadowed by a later built-in name).
/// Unknown names fall back to Dark.
pub fn find(name: &str, custom: &[Theme]) -> Theme {
    custom
        .iter()
        .find(|t| t.name == name)
        .cloned()
        .or_else(|| builtins().into_iter().find(|t| t.name == name))
        .unwrap_or_else(dark)
}

/// Name of the egui font family terminals draw with.
pub const TERMINAL_FAMILY: &str = "terminal";

pub fn terminal_family() -> FontFamily {
    FontFamily::Name(TERMINAL_FAMILY.into())
}

/// Installs the app's fonts for `theme`: the fallback/icon fonts, the terminal
/// family (the theme's chosen font first, then the built-in monospace font),
/// and — for a monospace interface — monospace as the proportional family.
/// Returns an error message if the chosen terminal font couldn't be loaded (the
/// built-in font is used instead).
pub fn install_fonts(ctx: &egui::Context, theme: &Theme) -> Option<String> {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "dejavu-sans".to_owned(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!("../assets/DejaVuSans.ttf"))),
    );
    fonts.font_data.insert(
        "phosphor".to_owned(),
        std::sync::Arc::new(egui::FontData::from_static(crate::icons::FONT)),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        let fam = fonts.families.entry(family).or_default();
        fam.push("dejavu-sans".to_owned());
        // Phosphor is icons-only (private-use codepoints), so as the last fallback
        // it renders our icon glyphs without affecting any normal text.
        fam.push("phosphor".to_owned());
    }

    let mut terminal = fonts.families[&FontFamily::Monospace].clone();
    let mut error = None;
    if let Some(choice) = &theme.terminal_font {
        match std::fs::read(&choice.path) {
            Ok(bytes) if ttf_parser::Face::parse(&bytes, choice.index).is_ok() => {
                let mut data = egui::FontData::from_owned(bytes);
                data.index = choice.index;
                fonts.font_data.insert("terminal-custom".to_owned(), std::sync::Arc::new(data));
                terminal.insert(0, "terminal-custom".to_owned());
            }
            Ok(_) => error = Some(format!("{} is not a usable font file.", choice.path.display())),
            Err(e) => error = Some(format!("Could not load the terminal font {}: {e}", choice.path.display())),
        }
    }
    if theme.monospace_ui {
        let mono = fonts.families[&FontFamily::Monospace].clone();
        fonts.families.insert(FontFamily::Proportional, mono);
    }
    fonts.families.insert(terminal_family(), terminal);
    ctx.set_fonts(fonts);
    error
}

/// Applies `theme` to the whole UI (style and fonts). Returns a font error, if any.
pub fn apply(ctx: &egui::Context, theme: &Theme) -> Option<String> {
    // Pin the theme preference so egui stops following the OS theme. Without this
    // it resolves the theme from the system each frame (the default is
    // `System`), which clobbers the user's saved choice on the next repaint.
    ctx.set_theme(if theme.dark { egui::ThemePreference::Dark } else { egui::ThemePreference::Light });
    ctx.set_visuals(theme.visuals());
    install_fonts(ctx, theme)
}

/// Monospace font families installed on this system, for the terminal font
/// picker. Slow (reads every font file), so call it from a background job.
pub fn scan_monospace_fonts() -> Vec<FontChoice> {
    let mut found: std::collections::BTreeMap<String, FontChoice> = Default::default();
    for dir in font_dirs() {
        scan_dir(&dir, 0, &mut found);
    }
    found.into_values().collect()
}

fn font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf());
    if cfg!(windows) {
        if let Some(win) = std::env::var_os("WINDIR") {
            dirs.push(PathBuf::from(win).join("Fonts"));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("Microsoft").join("Windows").join("Fonts"));
        }
    } else if cfg!(target_os = "macos") {
        dirs.push("/System/Library/Fonts".into());
        dirs.push("/Library/Fonts".into());
        if let Some(h) = &home {
            dirs.push(h.join("Library/Fonts"));
        }
    } else {
        dirs.push("/usr/share/fonts".into());
        dirs.push("/usr/local/share/fonts".into());
        if let Some(h) = &home {
            dirs.push(h.join(".local/share/fonts"));
            dirs.push(h.join(".fonts"));
        }
    }
    dirs
}

fn scan_dir(dir: &Path, depth: u32, found: &mut std::collections::BTreeMap<String, FontChoice>) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir(&path, depth + 1, found);
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if !matches!(ext.as_str(), "ttf" | "otf" | "ttc") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let faces = ttf_parser::fonts_in_collection(&bytes).unwrap_or(1);
        for index in 0..faces {
            if let Some(family) = monospace_family(&bytes, index) {
                found.entry(family.clone()).or_insert(FontChoice { family, path: path.clone(), index });
            }
        }
    }
}

/// The family name of a regular-weight, upright monospace face (or `None`).
fn monospace_family(bytes: &[u8], index: u32) -> Option<String> {
    let face = ttf_parser::Face::parse(bytes, index).ok()?;
    if !face.is_monospaced() || face.is_italic() || face.is_bold() || face.is_oblique() {
        return None;
    }
    if face.weight() != ttf_parser::Weight::Normal {
        return None;
    }
    font_family_name(&face)
}

/// The face's family name (typographic family preferred).
pub fn font_family_name(face: &ttf_parser::Face) -> Option<String> {
    use ttf_parser::name_id;
    let names = face.names();
    [name_id::TYPOGRAPHIC_FAMILY, name_id::FAMILY]
        .into_iter()
        .find_map(|id| names.into_iter().filter(|n| n.name_id == id).find_map(|n| n.to_string()))
}

/// Reads a user-picked font file into a [`FontChoice`] (first face).
pub fn font_from_file(path: &Path) -> Result<FontChoice, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Could not read {}: {e}", path.display()))?;
    let face = ttf_parser::Face::parse(&bytes, 0)
        .map_err(|_| format!("{} is not a TrueType/OpenType font.", path.display()))?;
    let family = font_family_name(&face).unwrap_or_else(|| {
        path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
    });
    Ok(FontChoice { family, path: path.to_path_buf(), index: 0 })
}

/// Falling-code ("digital rain") backdrop, painted behind the empty screen.
/// Deterministic from time, so it needs no state.
pub fn paint_digital_rain(ui: &egui::Ui, rect: egui::Rect, color: Color32) {
    // ASCII, Greek and Cyrillic: covered by the bundled fonts (no CJK font ships).
    const GLYPHS: &[char] = &[
        '0', '1', '2', '3', '4', '5', '7', '8', '9', 'Z', ':', '.', '=', '*', '+', '<', '>', '|',
        'Ξ', 'Ψ', 'Λ', 'Σ', 'Δ', 'Π', 'Ж', 'Ч', 'Щ', 'Ф', 'Я', 'Ю', 'ψ', 'λ', 'ξ', 'ζ', 'ж', 'ф',
    ];
    let time = ui.input(|i| i.time);
    let font = egui::FontId::monospace(15.0);
    let step = egui::vec2(16.0, 18.0);
    let cols = (rect.width() / step.x).ceil() as u32;
    let rows = (rect.height() / step.y).ceil() as i64;
    let hash = |a: u32, b: u32| {
        let mut x = a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_mul(0x85EB_CA77);
        x ^= x >> 15;
        x = x.wrapping_mul(0x2C1B_3C6D);
        x ^ (x >> 12)
    };
    let painter = ui.painter_at(rect);
    for col in 0..cols {
        let h = hash(col, 7);
        // Each column falls at its own speed, with a tail of fading glyphs.
        let speed = 6.0 + (h % 1000) as f64 / 1000.0 * 10.0; // rows per second
        let tail = 8 + (h >> 10) % 18;
        let period = rows + tail as i64 + 10 + ((h >> 20) % 30) as i64;
        let head = ((time * speed + (h % 997) as f64) as i64).rem_euclid(period);
        for k in 0..tail as i64 {
            let row = head - k;
            if row < 0 || row >= rows {
                continue;
            }
            // Glyphs flicker as they change every so often.
            let tick = (time * 4.0) as u32 / (1 + (k as u32 % 3));
            let g = GLYPHS[(hash(col.wrapping_mul(131) ^ row as u32, tick) as usize) % GLYPHS.len()];
            let fade = 1.0 - k as f32 / tail as f32;
            let c = if k == 0 {
                Color32::from_rgb(200, 255, 210).gamma_multiply(0.55)
            } else {
                color.gamma_multiply(0.35 * fade)
            };
            let pos = rect.min + egui::vec2(col as f32 * step.x, row as f32 * step.y);
            painter.text(pos, egui::Align2::LEFT_TOP, g, font.clone(), c);
        }
    }
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rgb_round_trips_as_hex() {
        let t = matrix();
        let text = toml::to_string(&t).unwrap();
        assert!(text.contains("accent = \"#00ff41\""));
        let back: Theme = toml::from_str(&text).unwrap();
        assert_eq!(back, t);
        assert!(toml::from_str::<Theme>("accent = \"#12345\"").is_err());
    }

    #[test]
    fn find_prefers_custom_and_falls_back_to_dark() {
        let custom = [midnight().renamed("Mine".into())];
        assert_eq!(find("Mine", &custom).accent, midnight().accent);
        assert_eq!(find(LIGHT, &custom).name, LIGHT);
        assert_eq!(find("nope", &custom).name, DARK);
    }

    #[test]
    fn builtins_have_unique_names() {
        let names: Vec<String> = builtins().iter().map(|t| t.name.clone()).collect();
        assert!(names.iter().all(|n| is_builtin(n)));
        let mut d = names.clone();
        d.dedup();
        assert_eq!(d.len(), 4);
    }
}
