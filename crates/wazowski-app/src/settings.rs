//! Global, persisted application settings (`settings.toml`).

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// What Wazowski opens in the first tab at startup.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "session", rename_all = "snake_case")]
pub enum StartupTab {
    /// Start with no tab (the welcome screen).
    None,
    /// Start with a local shell (the historical default).
    #[default]
    LocalShell,
    /// Start by connecting to the saved session with this id.
    Session(String),
}

/// Where a newly opened tab is placed in the tab strip.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewTabPlacement {
    /// Always append at the far right.
    #[default]
    Never,
    /// Only a duplicated tab opens next to the current one; others append.
    WhenDuplicating,
    /// Always open directly next to the current tab.
    Always,
}

/// Which URL scheme "Open web GUI" uses for a session's host.
#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebScheme {
    /// `https://host` — the default for modern device management pages.
    #[default]
    Https,
    /// `http://host` — for devices that only serve plain HTTP.
    Http,
}

impl WebScheme {
    /// The scheme prefix including `://`.
    pub fn prefix(self) -> &'static str {
        match self {
            WebScheme::Https => "https://",
            WebScheme::Http => "http://",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            WebScheme::Https => "https://",
            WebScheme::Http => "http://",
        }
    }
}

/// Automatic vault-backup configuration.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct VaultBackup {
    pub enabled: bool,
    /// How often to back up, in days.
    #[serde(default = "default_backup_days")]
    pub every_days: u32,
    /// Destination folder; falls back to the config dir's `backups` when unset.
    pub dir: Option<PathBuf>,
    /// When the last automatic backup ran.
    pub last_backup: Option<SystemTime>,
}

fn default_backup_days() -> u32 {
    7
}

/// All persisted global settings.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Allow a second Wazowski process to run alongside this one.
    pub allow_multiple_instances: bool,
    pub startup_tab: StartupTab,
    pub new_tab_placement: NewTabPlacement,
    /// Whether the dark theme is active. Persisted so the chosen theme is restored
    /// on the next launch instead of following the OS theme.
    /// Legacy theme flag (before named themes); still written, so an older
    /// Wazowski keeps a matching light/dark look. `theme` takes precedence.
    #[serde(default = "default_dark_mode")]
    pub dark_mode: bool,
    /// Name of the active theme (built-in or custom). `None` in settings files
    /// from before themes existed: then `dark_mode` picks Dark or Light.
    #[serde(default)]
    pub theme: Option<String>,
    /// User-made themes (Settings → Appearance).
    #[serde(default)]
    pub custom_themes: Vec<crate::theme::Theme>,
    pub vault_backup: VaultBackup,
    /// Ids of recently connected sessions, most recent first (for the launcher).
    #[serde(default)]
    pub recent: Vec<String>,
    /// Terminal font size in points.
    #[serde(default = "default_font_size")]
    pub terminal_font_size: f32,
    /// Global interface scale (egui zoom factor); 1.0 = 100%. Scales the whole UI
    /// — text, widgets and spacing — on top of the OS display scaling.
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    /// Scheme used by the session "Open web GUI" action.
    #[serde(default)]
    pub web_scheme: WebScheme,
    /// When on, a terminal tab's right-click menu offers "Paste password…",
    /// which asks for the master password and types a chosen vault password into
    /// the session. Off by default.
    #[serde(default)]
    pub paste_password_enabled: bool,
    /// Saved URLs for the JSON/jq puller (most-recent first).
    #[serde(default)]
    pub json_urls: Vec<String>,
    /// Saved jq filters for the JSON/jq puller (most-recent first).
    #[serde(default)]
    pub jq_filters: Vec<String>,
    /// Saved URLs for the API tool (most-recent first).
    #[serde(default)]
    pub api_urls: Vec<String>,
    /// When on, the window reopens at its last size and position instead of
    /// centering fresh on the main monitor each launch. Off by default.
    #[serde(default)]
    pub remember_window: bool,
    /// Last window inner size in points `[w, h]` (only used when
    /// `remember_window` is on).
    #[serde(default)]
    pub window_size: Option<[f32; 2]>,
    /// Last window top-left position in points `[x, y]` (only used when
    /// `remember_window` is on).
    #[serde(default)]
    pub window_pos: Option<[f32; 2]>,
    /// When on, opening a saved session that's already open in a tab switches to
    /// that tab instead of opening a second connection. Off by default.
    #[serde(default)]
    pub reuse_session_tab: bool,
    /// Ask before closing a tab whose session is still running (a disconnected
    /// or exited tab always closes right away). On by default.
    #[serde(default = "default_true")]
    pub confirm_close_live_tab: bool,
    /// Ask before "Close others" closes the other tabs. On by default.
    #[serde(default = "default_true")]
    pub confirm_close_others: bool,
    /// Check GitHub for a new release automatically: at startup and then every
    /// few hours. On by default; turning it off makes no network requests until
    /// the user picks "Check for updates…".
    #[serde(default = "default_true")]
    pub auto_update_check: bool,
    /// Pop up the update dialog when the startup check finds a new version.
    /// Off = "Do not alert for future versions" (the menu dot still shows).
    #[serde(default = "default_true")]
    pub update_alerts: bool,
    /// A version the user chose to ignore ("Ignore this version"): no pop-up or
    /// menu dot for it, until a newer one is released.
    #[serde(default)]
    pub ignored_update_version: Option<String>,
    #[serde(skip)]
    path: Option<PathBuf>,
}

fn default_font_size() -> f32 {
    14.0
}

fn default_ui_scale() -> f32 {
    1.0
}

/// Clamps an interface scale to a sane range (50%–300%).
pub fn clamp_ui_scale(scale: f32) -> f32 {
    scale.clamp(0.5, 3.0)
}

impl Settings {
    /// The active theme's name (migrating the old light/dark flag).
    pub fn theme_name(&self) -> &str {
        match &self.theme {
            Some(name) => name,
            None if self.dark_mode => crate::theme::DARK,
            None => crate::theme::LIGHT,
        }
    }

    /// Where custom themes' images are stored (next to the settings file).
    pub fn theme_images_dir(&self) -> Option<PathBuf> {
        let path = self.path.clone().or_else(|| Self::default_path().ok())?;
        Some(path.parent()?.join("theme-images"))
    }

    /// The active theme, resolved among built-ins and custom themes.
    pub fn active_theme(&self) -> crate::theme::Theme {
        crate::theme::find(self.theme_name(), &self.custom_themes)
    }
}

fn default_dark_mode() -> bool {
    true
}

fn default_true() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            allow_multiple_instances: false,
            startup_tab: StartupTab::default(),
            new_tab_placement: NewTabPlacement::default(),
            dark_mode: default_dark_mode(),
            theme: None,
            custom_themes: Vec::new(),
            vault_backup: VaultBackup::default(),
            recent: Vec::new(),
            terminal_font_size: default_font_size(),
            ui_scale: default_ui_scale(),
            web_scheme: WebScheme::default(),
            paste_password_enabled: false,
            json_urls: Vec::new(),
            jq_filters: Vec::new(),
            api_urls: Vec::new(),
            remember_window: false,
            window_size: None,
            window_pos: None,
            reuse_session_tab: false,
            confirm_close_live_tab: true,
            confirm_close_others: true,
            auto_update_check: true,
            update_alerts: true,
            ignored_update_version: None,
            path: None,
        }
    }
}

impl Settings {
    /// Records a session id as most-recently used, keeping at most ten.
    pub fn remember_recent(&mut self, id: &str) {
        self.recent.retain(|r| r != id);
        self.recent.insert(0, id.to_owned());
        self.recent.truncate(10);
    }
}

/// Adds `value` to a most-recent-first history list (deduped, capped at 50).
pub fn remember_in(list: &mut Vec<String>, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    list.retain(|v| v != value);
    list.insert(0, value.to_owned());
    list.truncate(50);
}

impl Settings {
    pub fn default_path() -> Result<PathBuf> {
        let dirs = directories::ProjectDirs::from("org", "wazowski", "wazowski")
            .context("could not determine a config directory")?;
        Ok(dirs.config_dir().join("settings.toml"))
    }

    /// Loads settings from `path`, or defaults (remembering the path) if missing.
    pub fn load(path: PathBuf) -> Result<Self> {
        let mut settings = match fs::read_to_string(&path) {
            Ok(text) => toml::from_str::<Settings>(&text)
                .with_context(|| format!("could not parse {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
            Err(e) => return Err(e).with_context(|| format!("could not read {}", path.display())),
        };
        settings.path = Some(path);
        Ok(settings)
    }

    /// Loads from the default path, falling back to in-memory defaults on error.
    pub fn load_or_default() -> Self {
        Self::default_path().and_then(Self::load).unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self).context("could not serialize settings")?;
        fs::write(path, text).with_context(|| format!("could not write {}", path.display()))
    }

    /// The effective backup directory (configured, or `backups` beside the config).
    pub fn backup_dir(&self) -> PathBuf {
        self.vault_backup.dir.clone().unwrap_or_else(|| {
            self.path
                .as_ref()
                .and_then(|p| p.parent())
                .map(|p| p.join("backups"))
                .unwrap_or_else(|| PathBuf::from("backups"))
        })
    }

    #[cfg(test)]
    fn with_path(mut self, path: PathBuf) -> Self {
        self.path = Some(path);
        self
    }

    /// Whether an automatic vault backup is due.
    pub fn auto_backup_due(&self) -> bool {
        if !self.vault_backup.enabled {
            return false;
        }
        match self.vault_backup.last_backup {
            None => true,
            Some(last) => {
                let interval = Duration::from_secs(u64::from(self.vault_backup.every_days) * 86_400);
                last.elapsed().map(|e| e >= interval).unwrap_or(true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_mode_defaults_true_and_persists() {
        // A brand-new config defaults to dark (the app's intended default).
        assert!(Settings::default().dark_mode);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");

        // Save with the theme set to light, then reload: the choice is restored.
        let mut s = Settings::default().with_path(path.clone());
        s.dark_mode = false;
        s.save().unwrap();
        assert!(!Settings::load(path.clone()).unwrap().dark_mode);

        // An older settings file without the field loads as the default (dark).
        fs::write(&path, "allow_multiple_instances = false\n").unwrap();
        assert!(Settings::load(path.clone()).unwrap().dark_mode);
    }

    #[test]
    fn theme_migrates_from_dark_mode_and_persists_custom_themes() {
        use crate::theme;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        // A pre-themes file picks Dark or Light from the old flag.
        fs::write(&path, "dark_mode = false\n").unwrap();
        assert_eq!(Settings::load(path.clone()).unwrap().theme_name(), theme::LIGHT);
        assert_eq!(Settings::default().theme_name(), theme::DARK);

        let mut s = Settings::default().with_path(path.clone());
        s.custom_themes.push(theme::find(theme::MIDNIGHT, &[]).renamed("Mine".into()));
        s.theme = Some("Mine".into());
        s.save().unwrap();
        let back = Settings::load(path).unwrap();
        assert_eq!(back.theme_name(), "Mine");
        assert_eq!(back.active_theme().accent, theme::find(theme::MIDNIGHT, &[]).accent);
    }
}
