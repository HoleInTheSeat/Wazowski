//! The Wazowski application: tabs, the session-manager sidebar, the encrypted
//! vault, and the dialogs that tie them together.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use eframe::egui::{self, Color32, Key, KeyboardShortcut, RichText};
use wazowski_core::session::Auth;
use wazowski_core::tmux::TmuxSession;
use wazowski_core::{
    EntryInfo, FolderStyle, Protocol, RdpQuality, Secret, SecretCategory, Session, SessionStore,
    Vault, VaultError, VncQuality,
};
use wazowski_remote::{
    RdpQuality as RemoteRdpQuality, RemoteOptions, VncQuality as RemoteQuality, connect_rdp,
    connect_vnc,
};
use wazowski_ssh::{
    AuthMaterial, ConnectParams, Exec, ExecOutput, HostKeyPolicy, UnknownHostKey, trust_host,
};
use wazowski_term::{
    COMMON_BAUDS, LocalPty, SearchQuery, SerialBackend, SerialConfig, SerialDevice, SerialFlow,
    SerialKind, SerialParity, TermSize, Terminal, available_ports, available_ports_detailed,
};

use crate::connect::{Connected, PendingConnect, Progress};
use crate::git::GitAuth;
use crate::highlights::{HighlightStore, HighlightRule};
use crate::icons;
use crate::keybinds::{Action, Keymap, format_shortcut, parse_shortcut};
use crate::macros::{Macro, MacroStore, Step, chord_to_bytes};
use crate::dialogs::{self, Choice, autofocus, entered};
use crate::file_list::RemoteFiles;
use crate::jobs;
use wazowski_core::folders;
use crate::network::{self, HostHit, LocalPort, PortHit, ScanHandle};
use crate::panes::{Home, PaneAction, Panes, SplitDir, SwapTarget, TermLook};
use crate::remote_view::{RemoteKind, RemoteTab};
use crate::settings::{NewTabPlacement, Settings, StartupTab, WebScheme};
use crate::sftp_ui::FileBrowser;
use crate::servers_ui::{ServerEntry, ServersStore};
use crate::sources::{
    self, GitAuthKind, SharedSource, SourceDef, SourceKind, SourcesConfig,
};
use wazowski_servers::{ServerConfig, ServerKind};


/// An open tab: either an established terminal, or a connection in progress.
struct Tab {
    /// Stable id, used to route host-key decisions back to the right tab.
    id: u64,
    /// Label shown on the tab; a session name or "Shell".
    label: String,
    content: TabContent,
    /// Present for SSH tabs: the SFTP file browser for the same session.
    files: Option<FileBrowser>,
    /// Present for SSH tabs: a handle to run one-shot commands on the session,
    /// used by the tmux pane's Remote folder.
    exec: Option<Exec>,
    /// Present for RDP tabs: the SMB file browser for `\\host\C$`.
    smb: Option<crate::smb_ui::SmbBrowser>,
    /// How to restart this tab's session once it ends. SSH/serial tabs stay open
    /// when their session closes; local shells auto-close.
    restart: Option<RestartKind>,
    /// Terminal id of this tab's own (original) session, so that when it ends,
    /// any sessions borrowed into split panes can be sent back to their tabs.
    origin_term: Option<u64>,
    /// The saved session this tab connects to (for persisting per-session UI
    /// state like SFTP auto-refresh). `None` for shells and ad-hoc connects.
    session_id: Option<String>,
    /// When this tab's session connected, for the "connected for …" tooltip.
    connected_at: Option<std::time::Instant>,
    /// This tab's terminal font size (seeded from the settings default).
    font_size: f32,
    /// The tmux session this tab is currently attached to, if any. Set when the
    /// tmux pane attaches (a local `tmux: …` tab, or an SSH tab the shell was
    /// told to attach). Lets a click re-focus an existing tab, avoid re-attaching
    /// the session you're already in, and switch sessions without nesting.
    tmux_attached: Option<String>,
    /// Our best guess at whether this tmux tab's window has `synchronize-panes`
    /// on, so the broadcast button reflects it. Toggled when the user clicks it;
    /// may drift from tmux if changed elsewhere.
    tmux_sync: bool,
    /// Cached tmux prefix control byte for this tab's host (e.g. 0x02 for `C-b`),
    /// so the tmux shortcut buttons can send the right chord without re-querying.
    /// The prefix is a server-global, stable option, so caching per tab is safe.
    tmux_prefix: Option<u8>,
    /// Whether we've already checked, for the current alternate-screen episode,
    /// which tmux session this tab is attached to (so a `.bashrc` auto-attach is
    /// discovered without the user re-triggering it). Reset when it leaves the
    /// alternate screen. See `App::reconcile_tmux_state`.
    tmux_checked: bool,
}

/// How a terminal tab's session can be restarted after it ends.
enum RestartKind {
    /// A local shell — auto-closes rather than lingering.
    Shell,
    /// An SSH session; reconnect with these parameters.
    Ssh(Box<ConnectParams>),
    /// A serial connection; reopen this port.
    Serial(Box<SerialConfig>),
}

impl RestartKind {
    /// Whether an ended tab of this kind should stay open (vs. auto-close).
    fn keep_open(&self) -> bool {
        !matches!(self, RestartKind::Shell)
    }
}

impl Tab {
    /// This tab's remote file browser for the Files pane: SMB for an RDP tab,
    /// SFTP for an unsplit SSH tab (a split tab has no single host to browse).
    fn remote_files(&self) -> Option<&dyn RemoteFiles> {
        if let Some(smb) = &self.smb {
            return Some(smb);
        }
        let single = matches!(&self.content, TabContent::Terminal(p) if p.count() == 1);
        self.files.as_ref().filter(|_| single).map(|f| f as &dyn RemoteFiles)
    }

    fn remote_files_mut(&mut self) -> Option<&mut dyn RemoteFiles> {
        if let Some(smb) = &mut self.smb {
            return Some(smb);
        }
        let single = matches!(&self.content, TabContent::Terminal(p) if p.count() == 1);
        self.files.as_mut().filter(|_| single).map(|f| f as &mut dyn RemoteFiles)
    }
}

enum TabContent {
    /// A connection is being established; shows a live, copyable log.
    Connecting(Box<Connecting>),
    /// One or more working terminals, arranged as a splittable layout.
    Terminal(Box<Panes>),
    /// An in-window remote desktop (RDP/VNC) rendered from a native client.
    Remote(Box<RemoteTab>),
    /// This tab's session has been moved into a split pane on another tab.
    Detached { host_tab: u64 },
}

/// Mode for the port scanner: curated common ports or a user spec.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PortMode {
    Common,
    Custom,
}

/// State for the web/API tools (JSON puller, API tool) and IP viewer.
#[derive(Default)]
struct WebToolsState {
    // JSON/jq puller.
    json_url: String,
    json_filter: String,
    json_job: Option<jobs::Job<Result<String, String>>>,
    json_raw: String,
    json_output: String,
    json_error: Option<String>,
    /// Optional vault entry id whose token is sent as `Authorization: Bearer`.
    json_token: String,
    json_token_picker: VaultPickerState,
    // API tool.
    api_method: ApiMethod,
    api_url: String,
    api_headers: String,
    api_body: String,
    api_job: Option<jobs::Job<Result<network::HttpResponse, String>>>,
    api_response: Option<network::HttpResponse>,
    api_error: Option<String>,
    /// Optional vault entry id whose token is sent as `Authorization: Bearer`.
    api_token: String,
    api_token_picker: VaultPickerState,
    // IP address viewer.
    ip_info: Option<network::IpInfo>,
    public_ip: Option<String>,
    public_ip_job: Option<jobs::Job<Result<String, String>>>,
}

/// HTTP method for the API tool.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ApiMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl ApiMethod {
    fn as_str(self) -> &'static str {
        match self {
            ApiMethod::Get => "GET",
            ApiMethod::Post => "POST",
            ApiMethod::Put => "PUT",
            ApiMethod::Patch => "PATCH",
            ApiMethod::Delete => "DELETE",
        }
    }
    fn has_body(self) -> bool {
        matches!(self, ApiMethod::Post | ApiMethod::Put | ApiMethod::Patch)
    }
}

/// State for the network toolbox tab.
struct NetworkState {
    port_target: String,
    port_mode: PortMode,
    port_spec: String,
    port_scan: Option<ScanHandle<PortHit>>,
    port_open: Vec<(u16, &'static str)>,
    port_error: Option<String>,
    ping: Option<ScanHandle<String>>,
    ping_status: Option<String>,
    subnet_cidr: String,
    subnet_scan: Option<ScanHandle<HostHit>>,
    subnet_hosts: Vec<HostHit>,
    subnet_error: Option<String>,
    local_ports: Option<Vec<LocalPort>>,
    wol_mac: String,
    wol_status: Option<String>,
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            port_target: String::new(),
            port_mode: PortMode::Common,
            port_spec: "1-1024".into(),
            port_scan: None,
            port_open: Vec::new(),
            port_error: None,
            ping: None,
            ping_status: None,
            subnet_cidr: String::new(),
            subnet_scan: None,
            subnet_hosts: Vec::new(),
            subnet_error: None,
            local_ports: None,
            wol_mac: String::new(),
            wol_status: None,
        }
    }
}

/// A split-pane action requested from the tab strip, applied after the UI pass.
enum SplitButton {
    Split(SplitDir),
}

/// Live tab drag-to-reorder state. Tracked ourselves (keyed by tab id) rather
/// than via egui's per-widget drag, which drops when the tab reorders out from
/// under the pointer. `offset` is the x-distance from the pointer to the tab's
/// center at grab time, so the floating copy tracks the cursor without jumping.
struct TabDrag {
    id: u64,
    offset: f32,
}

/// The tmux prefix-chord buttons shown (left of split/broadcast) while attached
/// to a tmux session, in left-to-right order: (button label, the key sent after
/// the prefix, tooltip). Each sends the prefix + key to your own client.
const TMUX_CHORDS: &[(&str, u8, &str)] = &[
    ("?", b'?', "Show all tmux keybinds (prefix ?)"),
    ("o", b'o', "Cycle between panes (prefix o)"),
    ("s", b's', "List sessions (prefix s)"),
    ("w", b'w', "List windows (prefix w)"),
    ("c", b'c', "Create window (prefix c)"),
    ("n", b'n', "Next window (prefix n)"),
    ("p", b'p', "Previous window (prefix p)"),
    ("$", b'$', "Rename session (prefix $)"),
    (",", b',', "Rename window (prefix ,)"),
    ("[", b'[', "Scroll / copy mode (prefix [)"),
    ("&", b'&', "Close current window (prefix &)"),
];

/// Which saved-history list an entry belongs to (for deletion).
#[derive(Clone, Copy)]
enum HistoryList {
    JsonUrl,
    JqFilter,
    ApiUrl,
}

/// A remote-desktop toolbar action for the active RDP/VNC tab.
#[derive(Clone, Copy)]
enum RemoteOp {
    Screenshot,
    TypeClipboard,
    CtrlAltDel,
    WinKey,
}

/// A tab context-menu action, applied after the tab strip is drawn.
enum TabAct {
    Duplicate(usize),
    CloseOthers(usize),
    SaveOutput(usize),
    PrintOutput(usize),
    PastePassword(usize),
}

/// An Extras-settings action, applied after the settings page is drawn.
enum ExtrasAction {
    GrantLowPort,
    InstallIperf,
    InstallJq,
    InstallSmbclient,
    InstallGit,
    Recheck,
}

/// A per-session network tool, launched from the session context menu against
/// the session's host.
#[derive(Clone, Copy)]
enum NetTool {
    Ping,
    PortScanCommon,
    PortScanWellKnown,
    SubnetScan,
}

/// Lower-case search terms for the settings a category contains, so the
/// settings filter can match on content (e.g. "highlights" → Terminal).
fn settings_category_terms(cat: SettingsCategory) -> &'static [&'static str] {
    match cat {
        SettingsCategory::General => &[
            "multiple instances",
            "single instance",
            "startup",
            "open a local shell on startup",
            "open web gui",
            "http",
            "https",
            "scheme",
            "browser",
            "update",
            "check for updates",
            "alert",
            "ignore version",
        ],
        SettingsCategory::Appearance => &[
            "theme", "dark", "light", "midnight", "matrix", "colors", "accent", "font",
            "custom theme", "palette", "terminal colors", "monospace",
        ],
        SettingsCategory::Tabs => &[
            "new tab", "placement", "duplicate", "far right", "switch", "open tab", "reconnect",
            "reuse", "confirm", "close tab",
        ],
        SettingsCategory::Vault => &[
            "vault",
            "credentials",
            "secrets",
            "manage secrets",
            "generate key",
            "key pair",
            "automatic backup",
            "back up",
            "backup folder",
            "import",
            "delete",
            "paste password",
        ],
        SettingsCategory::Terminal => {
            &["font size", "highlights", "highlight", "regex", "colors", "color rules", "patterns"]
        }
        SettingsCategory::Keybindings => {
            &["keybindings", "shortcuts", "keys", "rebind", "hotkeys"]
        }
        SettingsCategory::Extras => &[
            "environment",
            "low port",
            "privileged port",
            "setcap",
            "iperf3",
            "bandwidth",
            "printing",
            "cups",
            "lp",
            "rdp client",
            "default web browser",
        ],
        SettingsCategory::Backup => &[
            "backup",
            "back up",
            "restore",
            "export",
            "import",
            "settings file",
            "migrate",
            "transfer settings",
        ],
    }
}

/// A small show/hide toggle button: an eye, struck through when the value is
/// currently shown. Returns whether it was clicked.
fn eye_button(ui: &mut egui::Ui, shown: bool) -> bool {
    let (text, tip) = if shown {
        (RichText::new("👁").strikethrough(), "Hide password/key")
    } else {
        (RichText::new("👁"), "Show password/key (asks for the master password)")
    };
    ui.button(text).on_hover_text(tip).clicked()
}

/// Renders a vault entry's stable id (slug) in gray next to its name box, with a
/// tooltip. `id` is the entry's fixed id when editing, or the live preview slug a
/// new entry's name would get. Empty renders nothing.
fn vault_id_label(ui: &mut egui::Ui, id: &str) {
    if id.is_empty() {
        return;
    }
    ui.add(egui::Label::new(RichText::new(format!("id: {id}")).weak().monospace()).truncate())
        .on_hover_text(
            "The entry's stable id, used to reference it. It's set when the entry is \
             created and never changes, even if you rename it.",
        );
}

/// The stable id to show for a vault-entry form: the fixed `original` id when
/// editing, or the live slug the current `name` would get for a new entry
/// (de-duplicated against `existing_ids`). New entries — including duplicates —
/// follow their name until saved, then keep the id forever.
fn form_entry_id(original: Option<&str>, name: &str, existing_ids: &[String]) -> String {
    match original {
        Some(id) => id.to_owned(),
        None => wazowski_core::preview_slug(name, existing_ids),
    }
}

/// A collapsed-by-default disclosure that previews the pending commit subjects a
/// push would send, so the outgoing changes can be inspected without the list
/// always taking up space. `salt` disambiguates multiple previews on screen.
fn changes_preview(ui: &mut egui::Ui, salt: &str, header: &str, changes: &[String]) {
    egui::CollapsingHeader::new(header)
        .id_salt(("changes-preview", salt))
        .default_open(false)
        .show(ui, |ui| {
            if changes.is_empty() {
                ui.label(RichText::new("(no change details available)").weak());
                return;
            }
            egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                for c in changes {
                    ui.label(format!("• {c}"));
                }
            });
        });
}

/// A full-width quick-filter text field with a magnifier hint. When `focus` is
/// set it grabs keyboard focus, so opening a sidebar section lands the cursor in
/// its filter (type to filter immediately, instead of into the terminal tab).
fn filter_box(ui: &mut egui::Ui, buf: &mut String, focus: bool) {
    let resp = ui.add(
        egui::TextEdit::singleline(buf)
            .hint_text(format!("{}  filter", crate::icons::SEARCH))
            .desired_width(f32::INFINITY),
    );
    if focus {
        resp.request_focus();
    }
}

/// A single-line field with history autocomplete: as the user types, a dropdown
/// of saved `options` matching the text appears; a ▾ button browses them all.
/// A left-clicked entry is written into `buf`; a right-clicked entry is returned
/// (so the caller can confirm and delete it).
fn history_box(
    ui: &mut egui::Ui,
    id_salt: &str,
    buf: &mut String,
    options: &[String],
    hint: &str,
) -> Option<String> {
    ui.push_id(id_salt, |ui| {
        let mut cmd: Option<egui::SetOpenCommand> = None;
        let (resp, toggled) = ui
            .horizontal(|ui| {
                let resp = ui
                    .add(egui::TextEdit::singleline(buf).desired_width(360.0).hint_text(hint));
                let toggled = ui.button("▾").on_hover_text("Saved entries").clicked();
                (resp, toggled)
            })
            .inner;
        // Open while typing; the ▾ button toggles browsing them all.
        if resp.changed() {
            cmd = Some(egui::SetOpenCommand::Bool(true));
        }
        if toggled {
            cmd = Some(egui::SetOpenCommand::Toggle);
        }
        let needle = buf.to_lowercase();
        let matches: Vec<&String> = options
            .iter()
            .filter(|o| needle.is_empty() || o.to_lowercase().contains(&needle))
            .collect();
        if matches.is_empty() {
            return None;
        }
        let width = resp.rect.width().max(320.0);
        let mut delete = None;
        egui::Popup::from_response(&resp)
            .open_memory(cmd)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .gap(2.0)
            .show(|ui| {
                ui.set_min_width(width);
                // Each entry fills the row and truncates with an ellipsis rather
                // than wrapping onto multiple lines.
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    let row_w = ui.available_width();
                    let row_h = ui.spacing().interact_size.y;
                    for opt in &matches {
                        let r = ui
                            .add_sized([row_w, row_h], egui::Button::selectable(false, opt.as_str()))
                            .on_hover_ui(|ui| {
                                // Show the full entry untruncated on one line (may
                                // extend past the screen edge for long values).
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                ui.label(opt.as_str());
                                ui.label(
                                    egui::RichText::new("Click to use · right-click to delete")
                                        .weak()
                                        .small(),
                                );
                            });
                        if r.clicked() {
                            *buf = (*opt).clone();
                            ui.close();
                        } else if r.secondary_clicked() {
                            delete = Some((*opt).clone());
                            ui.close();
                        }
                    }
                });
            });
        delete
    })
    .inner
}

/// Loads the embedded app icon as an egui texture, for the custom title bar.
fn load_app_icon(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../../icon.png")).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    Some(ctx.load_texture("app-icon", image, egui::TextureOptions::LINEAR))
}

/// The stable config id used for the single server of each protocol kind.
fn kind_id(kind: ServerKind) -> String {
    match kind {
        ServerKind::Http => "server-http",
        ServerKind::Tftp => "server-tftp",
        ServerKind::Sftp => "server-sftp",
        ServerKind::Iperf => "server-iperf",
    }
    .to_owned()
}

/// A fresh default configuration for a protocol's single server.
fn default_server_config(kind: ServerKind) -> ServerConfig {
    ServerConfig {
        id: kind_id(kind),
        name: kind.label().to_owned(),
        kind,
        root: directories::UserDirs::new()
            .map(|d| d.home_dir().to_path_buf())
            .unwrap_or_default(),
        bind: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        port: kind.default_port(),
        writable: false,
        username: String::new(),
        password: String::new(),
    }
}

/// The four protocol kinds, in display order.
const SERVER_KINDS: [ServerKind; 4] =
    [ServerKind::Http, ServerKind::Tftp, ServerKind::Sftp, ServerKind::Iperf];

use wazowski_core::process::on_path as has_bin;

/// Whether this binary already has the `cap_net_bind_service` capability (Linux).
#[cfg(target_os = "linux")]
fn low_port_granted() -> Option<bool> {
    let exe = std::env::current_exe().ok()?;
    let out = std::process::Command::new("getcap").arg(&exe).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).contains("cap_net_bind_service"))
}
#[cfg(not(target_os = "linux"))]
fn low_port_granted() -> Option<bool> {
    None
}

/// Best-effort name of the user's default web browser. `None` where it can't
/// be determined (currently anything but Linux, or a missing `xdg-settings`).
fn detect_default_browser() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("xdg-settings")
            .args(["get", "default-web-browser"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let name = String::from_utf8_lossy(&out.stdout).trim().trim_end_matches(".desktop").to_owned();
        (!name.is_empty()).then_some(name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Runs the Extras environment checks.
fn compute_env_checks() -> EnvChecks {
    EnvChecks {
        iperf3: has_bin("iperf3"),
        printing: has_bin("lp") || has_bin("lpr"),
        jq: has_bin("jq"),
        git: has_bin("git"),
        smbclient: has_bin("smbclient"),
        low_port: low_port_granted(),
        default_browser: detect_default_browser(),
    }
}

/// State of a connecting tab.
struct Connecting {
    /// Parameters, kept so the attempt can be retried (e.g. after trusting a host).
    params: ConnectParams,
    title: String,
    /// The running attempt; `None` once it has failed or is awaiting a host-key decision.
    pending: Option<PendingConnect>,
    /// Captured handshake log lines.
    log: Vec<String>,
    status: String,
    /// Set when the attempt failed; enables Retry.
    error: Option<String>,
    /// Set when the attempt is awaiting a host-key decision. The prompt renders
    /// inline in this tab (not as a global overlay), so quick-connecting to several
    /// untrusted hosts at once gives each tab its own prompt instead of one
    /// clobbering another.
    host_key: Option<HostKeyPrompt>,
}

/// A pending host-key confirmation shown inline in a connecting tab.
struct HostKeyPrompt {
    info: UnknownHostKey,
    /// Whether the key *changed* from a previously trusted one (vs. simply unknown).
    changed: bool,
}

/// A decision taken in a connecting tab's inline UI, applied after rendering.
enum ConnectingAction {
    /// Retry the attempt (the Retry button after a failure).
    Retry(u64),
    /// Trust the awaited host key, then reconnect.
    TrustHost(u64),
    /// Reject the awaited host key, marking the tab cancelled.
    RejectHost(u64),
}

/// Where the encrypted vault stands this session.
enum VaultState {
    /// No vault file exists yet.
    Absent,
    /// A vault file exists but has not been unlocked.
    Locked,
    /// The vault is open for this session.
    Unlocked(Box<Vault>),
}

impl VaultState {
    fn unlocked(&self) -> Option<&Vault> {
        match self {
            VaultState::Unlocked(v) => Some(v),
            _ => None,
        }
    }

    fn unlocked_mut(&mut self) -> Option<&mut Vault> {
        match self {
            VaultState::Unlocked(v) => Some(v),
            _ => None,
        }
    }
}

/// A modal dialog, at most one at a time.
/// The stage of the software-update dialog.
/// The description box and icon/color picker shared by the New/Edit folder dialogs.
fn folder_extras(
    ui: &mut egui::Ui,
    id: &str,
    icon: &mut String,
    color: &mut Option<[u8; 3]>,
    description: &mut String,
) {
    ui.add_space(6.0);
    ui.add(
        egui::TextEdit::multiline(description)
            .desired_rows(2)
            .desired_width(f32::INFINITY)
            .hint_text("Optional description (shown on hover; travels in the .folder)"),
    );
    ui.add_space(6.0);
    appearance_picker(ui, id, icon, color, "📁");
}

/// Draws the "update available" badge on the top-right corner of the menu icon.
fn paint_update_dot(ui: &egui::Ui, rect: egui::Rect, color: Option<Color32>) {
    let Some(color) = color else { return };
    let center = egui::pos2(rect.right() - 3.0, rect.top() + 3.0);
    let painter = ui.painter();
    // A ring in the panel color separates the dot from the icon underneath.
    painter.circle_filled(center, 4.5, ui.visuals().panel_fill);
    painter.circle_filled(center, 3.5, color);
}

/// Color for security-update indicators (menu dot, menu item, dialog banner).
const UPDATE_SECURITY_COLOR: Color32 = Color32::from_rgb(235, 90, 70);
/// Color for ordinary update indicators.
const UPDATE_COLOR: Color32 = Color32::from_rgb(120, 200, 120);

enum UpdatePhase {
    Checking,
    UpToDate,
    Available(crate::update::Release),
    Downloading,
    Installed,
    Error(String),
}

enum Dialog {
    None,
    UnlockVault { password: String, remember: bool, error: Option<String> },
    CreateVault { password: String, confirm: String, remember: bool, error: Option<String> },
    /// Re-authenticate the master password to reveal a stored secret's value.
    RevealSecret { name: String, password: String, error: Option<String> },
    EditSession(SessionForm),
    QuickConnect(ConnectAuthForm),
    VaultManager(VaultManagerState),
    CreateCredential(CredentialPrompt),
    NewFolder {
        target: StoreId,
        parent: String,
        name: String,
        icon: String,
        color: Option<[u8; 3]>,
        description: String,
        error: Option<String>,
    },
    /// Edit a folder: rename it and/or change its icon/color/description, in one dialog.
    EditFolder {
        target: StoreId,
        /// The folder's full path before editing.
        old: String,
        /// Its own name (last path segment); renaming keeps it in place.
        name: String,
        icon: String,
        color: Option<[u8; 3]>,
        description: String,
        error: Option<String>,
    },
    ConfirmDeleteVault,
    ConfirmQuit,
    /// Confirm closing a tab whose session is still running.
    ConfirmCloseTab { tab_id: u64, dont_ask: bool },
    /// Confirm "Close others": closes every tab except `keep_id`.
    ConfirmCloseOthers { keep_id: u64, dont_ask: bool },
    /// Confirm typing multi-line clipboard text into a remote session (the
    /// embedded newlines act as Enter presses, which can run commands).
    ConfirmTypeText(String),
    /// Confirm deleting a saved URL/filter history entry.
    ConfirmDeleteHistory { list: HistoryList, value: String },
    ConfirmImportVault { src: PathBuf },
    SerialConnect(SerialForm),
    StartServer { id: String, auto_stop: bool, minutes: String },
    ServerFix {
        title: String,
        message: String,
        command: Option<Vec<String>>,
        retry_id: String,
        /// The remedy only takes effect after a restart (e.g. setcap).
        restart_required: bool,
    },
    AskUsername(UsernamePrompt),
    AddSource(AddSourceForm),
    MissingShare { id: String },
    /// Confirm pushing a shared source's local changes to its remote (on "Sync
    /// now"). `changes` are the pending commit subjects, for the preview.
    ConfirmSyncPush { id: String, changes: Vec<String> },
    /// Confirm importing a settings backup (overwrites the current config).
    ImportSettings { path: PathBuf },
    /// A plain informational modal (title + body) with an OK button.
    Notice { title: String, body: String },
    /// The software-update dialog.
    Update(UpdatePhase),
    DropMenu { payload: DragPayload, to: StoreId, folder: String },
    /// The macro editor (new or existing).
    MacroEdit(MacroForm),
    /// Confirm running a macro, showing its steps and where they go.
    ConfirmMacro { index: usize, target: MacroTarget },
    /// Warn that exporting macros writes plain, unencrypted text before saving.
    /// Confirm exporting macros: all of them, or just these indices.
    ConfirmExportMacros(Option<Vec<usize>>),
    /// Create a macro folder under `parent` ("" = root) with the entered name
    /// and optional icon/color/description.
    MacroFolder { parent: String, name: String, look: crate::macros::FolderLook, error: Option<String> },
    /// Edit the macro folder at `path`: rename it in place and/or change its
    /// icon/color/description.
    EditMacroFolder { path: String, name: String, look: crate::macros::FolderLook, error: Option<String> },
    /// Program info and links.
    About,
    /// Prompt for a username/password at connect time.
    ConnectCreds(Box<ConnectCredsForm>),
    /// Apply a color and/or icon to several selected sessions, macros, or
    /// folders of either at once.
    BulkStyle {
        target: StyleTarget,
        icon: String,
        color: Option<[u8; 3]>,
        set_icon: bool,
        set_color: bool,
    },
    /// Apply one auth choice (and optional username) to several selected sessions.
    BulkCredentials(Box<BulkCredsForm>),
    /// Type a vault password into a terminal tab: first confirm the master
    /// password, then pick the entry.
    PastePassword(Box<PastePasswordState>),
    /// Rename a tmux session (`old` → the edited `name`).
    TmuxRename { scope: TmuxScope, old: String, name: String, error: Option<String> },
    /// Create a new, detached tmux session with the entered name. `switch`
    /// attaches to it right after creating (the default).
    TmuxNew { scope: TmuxScope, name: String, switch: bool, error: Option<String> },
    /// Confirm terminating (killing) a tmux session.
    ConfirmTmuxKill { scope: TmuxScope, name: String },
}

/// State for the "Paste password" dialog (tab right-click menu).
struct PastePasswordState {
    /// The terminal tab to type into (by stable id).
    tab_id: u64,
    phase: PastePhase,
    /// Filter text for the entry picker.
    filter: String,
    /// "Remember for this session" — when the master password checks out, don't
    /// ask again for the rest of the session.
    remember: bool,
}

/// The two steps of the "Paste password" dialog.
enum PastePhase {
    /// Confirm the master password before anything is revealed.
    Unlock { password: String, error: Option<String> },
    /// Master password confirmed; pick which password to type.
    Pick { vault: Box<Vault>, error: Option<String> },
}

/// Fields for the bulk "Set credentials" dialog.
struct BulkCredsForm {
    store: StoreId,
    ids: Vec<String>,
    auth: AuthChoice,
    /// Selected vault entry id when `auth` is `Vault` (empty = none).
    entry: String,
    picker: VaultPickerState,
    /// Whether to also overwrite each session's username.
    set_username: bool,
    username: String,
    error: Option<String>,
}

/// Fields for the macro editor dialog.
struct MacroForm {
    /// Index in the store if editing an existing macro; `None` for a new one.
    index: Option<usize>,
    name: String,
    steps: Vec<Step>,
    icon: String,
    color: Option<[u8; 3]>,
    /// Optional free-text description, shown as the macro's hover tooltip.
    description: String,
    /// Folder a *new* macro is created in ("" = root); ignored when editing
    /// (an edit keeps the macro's existing folder).
    folder: String,
    /// Optional keyboard shortcut string (e.g. `Ctrl+Shift+P`); `None` = unbound.
    shortcut: Option<String>,
    /// True while the editor is waiting for a key press to set the shortcut.
    capturing_shortcut: bool,
    error: Option<String>,
}

/// Fields for the "Add/Edit shared source" dialog (folder or git).
struct AddSourceForm {
    /// `Some` when editing an existing source (keeps its id); `None` to add.
    edit_id: Option<String>,
    name: String,
    /// Optional free-text description, surfaced in the source's hover tooltip.
    description: String,
    kind: SourceKind,
    // Folder:
    path: String,
    // Git:
    url: String,
    branch: String,
    file: String,
    auth: GitAuthKind,
    username: String,
    key_path: String,
    /// Name of the vault entry to authenticate with (for `GitAuthKind::Vault`).
    vault_entry: String,
    /// Expand state for the vault picker groups (collapsed each open).
    picker: VaultPickerState,
    icon: String,
    color: Option<[u8; 3]>,
}

impl Default for AddSourceForm {
    fn default() -> Self {
        Self {
            edit_id: None,
            name: String::new(),
            description: String::new(),
            kind: SourceKind::Folder,
            path: String::new(),
            url: String::new(),
            branch: String::new(),
            file: "wazowski-sessions.toml".into(),
            auth: GitAuthKind::None,
            username: String::new(),
            key_path: String::new(),
            vault_entry: String::new(),
            picker: VaultPickerState::default(),
            icon: String::new(),
            color: None,
        }
    }
}

impl AddSourceForm {
    /// Prefills the form from an existing source. The description, icon and color
    /// live in the shared file, so they're passed in from the live store (with the
    /// SourceDef as the migration fallback, resolved by the caller).
    fn from_def(def: &SourceDef, description: &str, icon: &str, color: Option<[u8; 3]>) -> Self {
        Self {
            edit_id: Some(def.id.clone()),
            name: def.name.clone(),
            description: description.to_owned(),
            kind: def.kind,
            path: def.path.to_string_lossy().into_owned(),
            url: def.url.clone(),
            branch: def.branch.clone(),
            file: def.file.clone(),
            auth: def.auth,
            username: def.username.clone(),
            key_path: def.key_path.clone(),
            vault_entry: def.vault_entry.clone(),
            picker: VaultPickerState::default(),
            icon: icon.to_owned(),
            color,
        }
    }
}

/// Fields for the "New serial connection" dialog.
struct SerialForm {
    ports: Vec<String>,
    /// Case-insensitive substring filter for the port list (e.g. "usb").
    filter: String,
    /// When true the port was chosen by double-clicking a device, so the picker
    /// is replaced by a read-only label.
    locked_port: bool,
    path: String,
    baud: String,
    data_bits: u8,
    parity: SerialParity,
    stop_bits: u8,
    flow: SerialFlow,
    error: Option<String>,
}

impl SerialForm {
    fn new() -> Self {
        let ports = available_ports();
        let path = ports.first().cloned().unwrap_or_default();
        Self {
            ports,
            filter: String::new(),
            locked_port: false,
            path,
            baud: "115200".into(),
            data_bits: 8,
            parity: SerialParity::None,
            stop_bits: 1,
            flow: SerialFlow::None,
            error: None,
        }
    }
}

/// Prompt for a username at connect time when the session has none.
struct UsernamePrompt {
    title: String,
    session: Session,
    material: AuthMaterial,
    username: String,
}

/// How a quick connection should authenticate.
#[derive(PartialEq, Eq, Clone, Copy)]
enum ConnectAuth {
    /// Type a password now (one-off).
    Password,
    /// Use a vault entry.
    Vault,
}

/// State of the quick-connect auth chooser.
struct ConnectAuthForm {
    session: Session,
    method: ConnectAuth,
    password: String,
    /// Selected vault entry id, when using `Vault` (empty = none chosen).
    entry: String,
    /// Expand state for the vault picker groups (collapsed each open).
    picker: VaultPickerState,
    error: Option<String>,
}

impl ConnectAuthForm {
    fn new(session: Session) -> Self {
        Self {
            session,
            method: ConnectAuth::Vault,
            password: String::new(),
            entry: String::new(),
            picker: VaultPickerState::default(),
            error: None,
        }
    }
}

/// State of the vault manager dialog.
#[derive(Default)]
struct VaultManagerState {
    /// An open add/edit form, if any.
    form: Option<SecretForm>,
    /// An open key-generation form, if any.
    gen_form: Option<GenForm>,
    /// The public key from the most recent generation, shown for copying.
    last_public: Option<(String, String)>,
    error: Option<String>,
}

/// Fields for generating a new key pair.
#[derive(Default)]
struct GenForm {
    name: String,
    comment: String,
    algo: wazowski_ssh::KeyAlgo,
    passphrase: String,
}

/// Fields for adding or editing one vault entry.
#[derive(Clone)]
struct SecretForm {
    /// Id of the entry being edited, or `None` when adding a new one.
    original: Option<String>,
    /// When duplicating, the id of the entry to copy the secret from. The form is
    /// otherwise a *new* entry (`original` is `None`, so the slug follows the new
    /// name), but its secret is prefilled by reference — never shown in plaintext,
    /// and still gated behind the master password to reveal.
    dup_from: Option<String>,
    name: String,
    kind: SecretKind,
    /// Optional username stored with the credential (overrides the session's).
    username: String,
    value: String,
    /// For a keypair: the optional public key (OpenSSH single-line form).
    public: String,
    /// For a keypair: the comment to put on an auto-derived public key
    /// (`<os-username>-wazowski` by default, like the generate flow).
    comment: String,
    /// Whether the public-key box was filled by deriving it from the private key
    /// (so editing the comment or passphrase can refresh it, but a public key the
    /// user typed themselves is left alone).
    public_derived: bool,
    passphrase: String,
    /// For an existing private key: whether it has a passphrase (so the field
    /// can hint one is set before the value is revealed). Not used when saving.
    has_passphrase: bool,
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum SecretKind {
    Password,
    Key,
    Token,
}

/// Expand state for a vault-entry picker's collapsible groups. Defaults to
/// all-collapsed, so each time a form opens the groups start closed.
#[derive(Clone, Default)]
struct VaultPickerState {
    open_password: bool,
    open_key: bool,
    open_token: bool,
}

impl SecretForm {
    fn new() -> Self {
        Self {
            original: None,
            dup_from: None,
            name: String::new(),
            kind: SecretKind::Password,
            username: String::new(),
            value: String::new(),
            public: String::new(),
            comment: default_key_comment(),
            public_derived: false,
            passphrase: String::new(),
            has_passphrase: false,
        }
    }

    /// Derives the public key from the entered private key (using the comment and
    /// passphrase) and fills the public-key box. A no-op if there's no private key
    /// yet or it can't be parsed/decrypted (e.g. an encrypted key before its
    /// passphrase is typed); marks the box as derived so later edits refresh it.
    fn derive_public_key(&mut self) {
        if self.value.trim().is_empty() {
            return;
        }
        let passphrase = (!self.passphrase.is_empty()).then_some(self.passphrase.as_str());
        if let Ok(public) =
            wazowski_ssh::public_from_private(&self.value, passphrase, self.comment.trim())
        {
            self.public = public;
            self.public_derived = true;
        }
    }

    /// The optional public key as an `Option`, trimmed and empty-filtered.
    fn public_opt(&self) -> Option<String> {
        (!self.public.trim().is_empty()).then(|| self.public.trim().to_owned())
    }

    /// Whether the form has a secret the user hasn't typed: an existing entry
    /// being edited, or a duplicate's prefilled source. Such a secret is shown as
    /// dots and only revealed after the master password.
    fn has_hidden_secret(&self) -> bool {
        self.original.is_some() || self.dup_from.is_some()
    }

    /// The entry id whose secret backs this form (for reveal): the edited entry,
    /// or a duplicate's source.
    fn secret_source_id(&self) -> Option<&str> {
        self.original.as_deref().or(self.dup_from.as_deref())
    }

    /// Builds the vault secret this form describes (value assumed non-empty).
    fn to_secret(&self) -> Secret {
        let username = (!self.username.trim().is_empty()).then(|| self.username.trim().to_owned());
        match self.kind {
            SecretKind::Password => Secret::Password { username, password: self.value.clone() },
            SecretKind::Key => Secret::PrivateKey {
                pem: self.value.clone(),
                public: self.public_opt(),
                passphrase: (!self.passphrase.is_empty()).then(|| self.passphrase.clone()),
                username,
            },
            SecretKind::Token => Secret::Token { token: self.value.clone(), username },
        }
    }

}

/// Editable fields for the new/edit-session dialog.
struct SessionForm {
    /// Id of the session being edited, or `None` when creating.
    id: Option<String>,
    name: String,
    folder: String,
    /// The connection protocol (SSH / RDP / VNC).
    protocol: Protocol,
    host: String,
    port: String,
    username: String,
    /// Optional Windows domain (RDP only).
    domain: String,
    /// Auth choice: prompt each connect, or use the vault.
    auth: AuthChoice,
    /// In Vault mode: reference an existing entry or create a new one.
    source: SecretSource,
    /// Selected existing vault entry id (when `source` is `Existing`; empty = none).
    entry: String,
    /// Expand state for the vault picker groups (collapsed each open).
    picker: VaultPickerState,
    /// When creating a new credential, its kind (Password or Key for sessions).
    new_kind: SecretKind,
    /// Name to store a new credential under (blank → a per-session default).
    new_name: String,
    /// New credential value (password or PEM); blank keeps the existing one when editing.
    secret_input: String,
    key_passphrase: String,
    legacy: bool,
    /// Custom icon (emoji) and label color for the sidebar.
    icon: String,
    color: Option<[u8; 3]>,
    /// VNC: observe only (don't send input).
    vnc_view_only: bool,
    /// VNC: encoding/quality preference.
    vnc_quality: VncQuality,
    /// RDP: desired width/height in pixels as text; blank/"0" means fit window.
    rdp_width: String,
    rdp_height: String,
    /// RDP: visual-quality / bandwidth trade-off.
    rdp_quality: RdpQuality,
    /// RDP: match the remote resolution to the window (Display Control).
    rdp_smart_sizing: bool,
    /// RDP: smart-sizing DPI scale percent; `0` = auto (follow the display).
    rdp_scale: u16,
    error: Option<String>,
    /// Which store to save into.
    target: StoreId,
}

/// Session-editor auth choice: prompt each connect, or use a vault entry.
#[derive(PartialEq, Eq, Clone, Copy)]
enum AuthChoice {
    Prompt,
    Vault,
}

impl AuthChoice {
    fn label(self) -> &'static str {
        match self {
            AuthChoice::Prompt => "Prompt Everytime",
            AuthChoice::Vault => "From Vault",
        }
    }
}

/// Where a session's credential comes from.
#[derive(PartialEq, Eq, Clone, Copy)]
enum SecretSource {
    /// Reference an existing named vault entry (shareable across sessions).
    Existing,
    /// Create and store a new credential.
    New,
}

/// A successfully resolved credential for a connection.
struct ResolvedAuth {
    material: AuthMaterial,
    /// Username override from the vault entry, if it carried one.
    username: Option<String>,
}

/// Why a session's credential could not be resolved.
enum AuthProblem {
    /// The referenced vault entry does not exist yet; prompt to create it
    /// (MobaXterm-style placeholder: created on first use).
    Missing { name: String, kind: SecretKind },
    /// The session has no stored password (blank): prompt for it each connect.
    NeedPassword,
    /// Any other problem, already phrased for display.
    Message(String),
}

/// Prompt for a username/password at connect time (blank-password sessions and
/// the "Connect as…" one-off).
#[derive(Clone)]
struct ConnectCredsForm {
    session: Session,
    title: String,
    username: String,
    password: String,
    /// Whether to save the entered credential to the vault.
    save: bool,
    save_name: String,
    /// When saved, also rebind the session to the new vault entry (blank-password
    /// case only, not a one-off "Connect as").
    rebind: bool,
    error: Option<String>,
}

/// Prompt to create a missing named credential, then continue connecting.
struct CredentialPrompt {
    form: SecretForm,
    /// The exact vault-entry id the session references. The created entry is given
    /// this id regardless of the display name, so the session (and any shared
    /// session that references the same id) resolves afterwards.
    expected_id: String,
    /// The session to connect once the credential exists.
    then_connect: Session,
}

/// In-flight remote-tmux prefix query for a detach: the target tab id, the job,
/// and the session to attach once the detach lands (`Some` for a switch).
type TmuxDetachJob = (u64, jobs::Job<Result<ExecOutput, String>>, Option<String>);

/// In-flight prefix query for a pending prefix chord: the target tab id, the key
/// to send after the prefix, and the query job.
type TmuxChordJob = (u64, u8, jobs::Job<Result<ExecOutput, String>>);

/// A `tmux attach` deferred until a switch's detach has been *confirmed* — so
/// the command can never land in a session you were only observing.
struct TmuxAttachPending {
    /// The SSH tab to attach in.
    tab_id: u64,
    /// The session to attach to.
    name: String,
    /// Whether the tab was in tmux's alternate screen when the detach was sent
    /// (the normal case). We then attach once the alternate screen clears;
    /// otherwise we fall back to watching for tmux's `[detached` message.
    alt_at_start: bool,
    /// Give-up time: if the detach can't be confirmed by now, we type nothing.
    deadline: std::time::Instant,
}

pub struct App {
    tabs: Vec<Tab>,
    active: usize,
    error: Option<String>,
    sessions: SessionStore,
    vault: VaultState,
    vault_path: PathBuf,
    dialog: Dialog,
    /// Whether legacy vault-entry references have been migrated to ids this
    /// session (runs once the vault first becomes available).
    vault_migrated: bool,
    /// How this build was installed (fixed at startup; drives the updater).
    install_kind: crate::update::InstallKind,
    /// An in-flight "check for updates" worker, if any.
    update_check: Option<jobs::Job<crate::update::CheckOutcome>>,
    /// An in-flight download+install worker, if any.
    update_apply: Option<jobs::Job<crate::update::ApplyOutcome>>,
    /// A newer release found by a check (for the menu's "update available" hint).
    update_available: Option<crate::update::Release>,
    /// Whether the in-flight `update_check` is the quiet startup one — the only
    /// check whose result may pop up the update dialog unasked.
    update_check_is_startup: bool,
    /// When the last update check started (drives the periodic re-check).
    last_update_check: Option<std::time::Instant>,
    /// A release the startup check found, waiting for no other dialog to be open
    /// before its pop-up shows.
    update_popup_pending: Option<crate::update::Release>,
    /// Whether the open update dialog was popped up automatically (it then offers
    /// "Ignore this version" / "Do not alert for future versions").
    update_prompted: bool,
    quick_connect: String,
    next_tab_id: u64,
    /// Set once the user has confirmed quitting, so the window is allowed to close.
    quitting: bool,
    /// Shared sources with unpushed changes at the last close attempt, as
    /// `(id, name, changes)` — `changes` are the pending commit subjects, so the
    /// quit dialog can offer to push or discard them and preview what would push.
    quit_pending: Vec<(String, String, Vec<String>)>,
    /// Configured shared sources and their live state.
    sources_config: SourcesConfig,
    shared: Vec<SharedSource>,
    /// Quick-server configs plus their running state.
    servers_store: ServersStore,
    servers: Vec<ServerEntry>,
    /// A privileged command (install/setcap) running in the background.
    admin_task: Option<AdminTask>,
    /// Multi-exec: mirror typing in the active terminal to all other terminals.
    broadcast: bool,
    /// The active-tab index seen last frame, to notice tab switches (which turn
    /// broadcast off so it can't fire into a tab the user just moved away from).
    last_active: usize,
    /// The title-bar panel rect from the last frame, used to overlay a window
    /// drag strip above modals so the window can still be moved with a box open.
    titlebar_rect: egui::Rect,
    /// Frames remaining to wait for a requested clipboard paste (for the remote
    /// "Paste text" op). `0` means no paste is pending. We use the windowing
    /// system's clipboard (via `RequestPaste`) rather than a separate crate so it
    /// works across X11/Wayland compositors.
    pending_remote_paste: u8,
    /// Configurable keyboard shortcuts.
    keymap: Keymap,
    /// User-defined macros.
    macros: MacroStore,
    /// The macro currently playing, if any.
    macro_run: Option<MacroRun>,
    /// Global, persisted settings.
    settings: Settings,
    /// Held for the process lifetime to enforce single-instance; `None` when
    /// multiple instances are allowed.
    _instance_lock: Option<std::fs::File>,
    /// A connection URI passed at launch (ssh:// / telnet://), handled on the
    /// first frame.
    pending_uri: Option<String>,
    /// URIs handed off by a second instance (via the inbox), drained each frame.
    uri_rx: std::sync::mpsc::Receiver<String>,
    /// The find-in-terminals bar, when open.
    find: Option<FindState>,
    /// Which list the left pane is showing.
    sidebar_view: SidebarView,
    /// When true (and a tab is showing), the left pane's content is hidden to give
    /// the tab more room; the icon rail stays. Toggled by re-clicking the current
    /// view's rail icon.
    sidebar_collapsed: bool,
    /// The network toolbox state.
    network: NetworkState,
    webtools: WebToolsState,
    /// Serial devices detected on the system, refreshed periodically for the
    /// sidebar's "Serial connections" group.
    serial_ports: Vec<SerialDevice>,
    serial_ports_at: std::time::Instant,
    /// In-flight serial device scan (a udev/sysfs or registry walk — kept off
    /// the UI thread).
    serial_ports_job: Option<jobs::Job<Vec<SerialDevice>>>,
    /// The active theme (resolved from settings) and its terminal palette.
    theme: crate::theme::Theme,
    term_palette: wazowski_term::Palette,
    /// Loaded theme background images (terminal area, side panel).
    bg_images: crate::bg_image::BgImages,
    /// Settings → Appearance state: the system font scan and unsaved edits.
    appearance: AppearanceState,
    /// Terminal highlight rules (regex → color).
    highlights: HighlightStore,
    /// Which settings category is shown.
    settings_category: SettingsCategory,
    /// Cached Extras environment checks; recomputed on demand.
    env_checks: Option<EnvChecks>,
    /// Which tool the Tools pane is showing.
    tools_item: ToolsItem,
    /// The credential selected in the Vault pane (its secret name), if any.
    vault_selected: Option<String>,
    /// Editable form for the selected credential.
    vault_form: Option<SecretForm>,
    /// Whether the selected credential's value is currently shown (vs. masked).
    vault_show_value: bool,
    /// Whether the selected key's passphrase is currently shown (vs. masked).
    vault_show_passphrase: bool,
    /// The window/app icon as a texture, for the custom title bar.
    app_icon: Option<egui::TextureHandle>,
    /// The keybinding action awaiting a new key press (Settings ▸ Keybindings).
    keybind_capturing: Option<Action>,
    /// Multi-selection in the sessions pane. Selection lives in exactly one store
    /// at a time (`sel_store`); `sel_ids` are the chosen session ids within it, and
    /// `sel_anchor` is the pivot for Shift-range selection. Folder selection
    /// (`sel_folders`/`sel_folder_anchor`, keyed by folder path) is mutually
    /// exclusive with session selection — you select sessions *or* folders.
    sel_store: Option<StoreId>,
    sel_ids: HashSet<String>,
    sel_anchor: Option<String>,
    sel_folders: HashSet<String>,
    sel_folder_anchor: Option<String>,
    /// Multi-selection in the macros tree (macro indices / folder paths), with
    /// Shift-range anchors. Macros and folders are selected exclusively.
    macro_sel: HashSet<usize>,
    macro_sel_anchor: Option<usize>,
    macro_folder_sel: HashSet<String>,
    macro_folder_anchor: Option<String>,
    /// Set when keyboard navigation moves the cursor, so the newly selected row
    /// scrolls into view on the next render (then cleared).
    scroll_to_selected: bool,
    /// Whether the sessions tree owns the keyboard (arrow nav active). Cleared when
    /// a session is launched or a terminal is clicked; set by clicking a row or the
    /// "Sessions pane" shortcut.
    tree_focus: bool,
    /// One-shot: hand keyboard focus to the active pane on the next render (e.g.
    /// after launching a session from the keyboard).
    focus_active_pane: bool,
    /// Set when a sidebar section is opened, so its filter box grabs focus on the
    /// next frame (the cursor lands in the filter, not the active terminal tab).
    focus_filter: bool,
    /// Per-pane quick-filter text (Sessions/Macros/Files/Tools/Vault/Settings).
    filter_sessions: String,
    filter_macros: String,
    filter_files: String,
    filter_tools: String,
    filter_vault: String,
    filter_settings: String,
    filter_tmux: String,
    /// Cached local tmux sessions, refreshed on a short interval while the tmux
    /// pane is visible and whenever an action changes them.
    tmux_local: Vec<wazowski_core::tmux::TmuxSession>,
    /// Last error from listing local tmux sessions, surfaced in the pane.
    tmux_local_err: Option<String>,
    /// Whether a local `tmux` binary was found. `None` until first checked; the
    /// value (and tmux's version banner) is cached so detection runs once.
    tmux_version: Option<Option<String>>,
    /// In-flight local tmux detect+list job: `(version if it was detected,
    /// session list or error)`. Runs off the UI thread (`tmux` is a process).
    tmux_local_job: Option<jobs::Job<TmuxLocalResult>>,
    /// A refresh was asked for while a job was running (e.g. right after a
    /// rename/kill): start another when it lands, so the list isn't stale.
    tmux_local_again: bool,
    /// When the local tmux list was last refreshed, driving the auto-poll.
    tmux_last_refresh: Option<std::time::Instant>,
    /// Cached remote tmux sessions (for the active SSH tab's host).
    tmux_remote: Vec<TmuxSession>,
    /// Last error from listing remote tmux sessions.
    tmux_remote_err: Option<String>,
    /// The SSH tab id the remote cache belongs to; `None` when no SSH tab is
    /// active. A change resets the cache.
    tmux_remote_tab: Option<u64>,
    /// The host of the active SSH tab, shown as the Remote folder's subheading.
    tmux_remote_host: Option<String>,
    /// In-flight remote `list-sessions` job.
    tmux_remote_job: Option<jobs::Job<Result<Vec<TmuxSession>, String>>>,
    /// In-flight remote action (kill/rename/new) job; its error is surfaced.
    tmux_remote_action: Option<jobs::Job<Result<(), String>>>,
    /// In-flight query of the remote tmux prefix key for a pending detach, with
    /// the target tab id. On completion the prefix + `d` keystroke is sent so
    /// only this client detaches. The trailing `Option<String>` is the session
    /// to attach once the detach lands — set when the detach is really a
    /// *switch* between sessions, `None` for a plain detach.
    tmux_detach_job: Option<TmuxDetachJob>,
    /// A `tmux attach` deferred until a switch's detach is confirmed (the tab
    /// has returned to its shell), so it can't land in an observed session.
    tmux_attach_pending: Option<TmuxAttachPending>,
    /// Session name to attach to once the in-flight remote create completes, set
    /// when "New session" was created with its switch-to-it box ticked.
    tmux_attach_after_create: Option<String>,
    /// A tmux prefix chord (tab id + the key byte after the prefix) waiting on a
    /// remote prefix query, so the right prefix is used even on the first click
    /// before it's cached. Sent and cached when the query returns.
    tmux_chord_job: Option<TmuxChordJob>,
    /// In-flight query discovering which tmux session the active SSH tab is
    /// attached to (for a `.bashrc` auto-attach), with the target tab id.
    tmux_discover_job: Option<(u64, jobs::Job<Result<ExecOutput, String>>)>,
    /// When the remote list was last refreshed, driving the auto-poll.
    tmux_remote_last: Option<std::time::Instant>,
    /// Filter text for the Settings ▸ Keybindings list.
    filter_keybinds: String,
    /// Natural width (points) of the current left pane's list content, measured
    /// each frame so the pane can auto-size to it (clamped to a min/max).
    pane_content_w: f32,
    /// The exact width (points) the left panel was given this frame, so the pane
    /// content can measure the chrome around it.
    panel_w: f32,
    /// Measured non-content width of the pane (icon rail + separator + frame
    /// margins), so the panel can be sized to *exactly* fit its content instead
    /// of guessing with a constant. Updated each frame from the live layout.
    pane_chrome: f32,
    /// Measured width (points) of the icon rail, so the collapsed pane can size
    /// to it with equal padding on both sides.
    rail_w: f32,
    /// Live tab drag-reorder state, while a tab is being dragged in the strip.
    tab_drag: Option<TabDrag>,
    /// Master password remembered for "Paste password" this session (when the
    /// user ticked "Remember for this session"). Not persisted; cleared on quit.
    paste_pw_master: Option<String>,
}

/// Natural (numeric-aware) comparison of two serial device names, so `ttyUSB2`
/// sorts before `ttyUSB10`.
fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (mut ai, mut bi) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (ai.peek().copied(), bi.peek().copied()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let xn: String = std::iter::from_fn(|| ai.next_if(|c| c.is_ascii_digit())).collect();
                let yn: String = std::iter::from_fn(|| bi.next_if(|c| c.is_ascii_digit())).collect();
                // Compare by numeric value, then by length (leading zeros).
                let ord = xn
                    .trim_start_matches('0')
                    .len()
                    .cmp(&yn.trim_start_matches('0').len())
                    .then_with(|| xn.cmp(&yn));
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            (Some(x), Some(y)) => {
                let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
                ai.next();
                bi.next();
            }
        }
    }
}

/// Detected serial devices, naturally sorted by name.
fn sorted_serial_devices() -> Vec<SerialDevice> {
    let mut devices = available_ports_detailed();
    devices.sort_by(|a, b| natural_cmp(&a.name, &b.name));
    devices
}

/// The left-pane view selector.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SidebarView {
    #[default]
    Sessions,
    Macros,
    Files,
    Tools,
    Vault,
    Tmux,
    Settings,
}

/// Which tmux a pane action targets: this machine, or the active SSH tab's host.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TmuxScope {
    Local,
    Remote,
}

/// An item selected in the Tools pane. Category headers aren't selectable.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ToolsItem {
    #[default]
    ServerHttp,
    ServerTftp,
    ServerSftp,
    ServerIperf,
    IpScanner,
    PortScan,
    WakeOnLan,
    JsonPull,
    ApiTool,
    OpenPorts,
    IpInfo,
}

/// A settings page category (left-rail selection).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum SettingsCategory {
    #[default]
    General,
    Appearance,
    Tabs,
    Vault,
    Terminal,
    Keybindings,
    Extras,
    Backup,
}

/// Cached results of the Extras environment checks.
#[derive(Clone, Default)]
struct EnvChecks {
    iperf3: bool,
    printing: bool,
    /// `jq` for the JSON/jq puller's filter box.
    jq: bool,
    /// `git` for git-backed shared sources (not installed by default on Windows).
    git: bool,
    /// `smbclient` for browsing an RDP host's files over SMB.
    smbclient: bool,
    /// `Some(granted)` on Linux; `None` where not applicable.
    low_port: Option<bool>,
    /// Best-effort default web browser name; `None` if it couldn't be determined.
    default_browser: Option<String>,
}

/// State of the find-in-terminals bar.
#[derive(Default)]
struct FindState {
    query: String,
    case_sensitive: bool,
    /// Set to focus the input on the frame the bar opens.
    just_opened: bool,
}

/// Where a macro's steps are sent.
#[derive(Clone, Copy, PartialEq)]
enum MacroTarget {
    /// The focused pane of the active tab.
    ActivePane,
    /// Every pane in the active tab.
    TabPanes,
    /// Every open terminal.
    AllTerminals,
}

impl MacroTarget {
    fn describe(self, count: usize) -> String {
        match self {
            MacroTarget::ActivePane => "the active terminal".to_owned(),
            MacroTarget::TabPanes => format!("all panes in this tab ({count})"),
            MacroTarget::AllTerminals => format!("all open terminals ({count})"),
        }
    }
}

/// A macro being played, advanced one phase at a time from `update`.
struct MacroRun {
    name: String,
    steps: Vec<Step>,
    index: usize,
    /// Terminals the steps are sent to.
    target_ids: Vec<u64>,
    /// Terminal watched by `Expect` steps.
    primary: u64,
    phase: RunPhase,
}

/// What a running macro is doing between steps.
#[derive(Clone)]
enum RunPhase {
    /// Ready to run `steps[index]`.
    Send,
    /// Pausing until this instant (a Delay step).
    Waiting { until: std::time::Instant },
    /// Waiting for `text` to appear, or the deadline to pass (an Expect step).
    Expecting { text: String, deadline: std::time::Instant },
}

/// Which panes a *broadcasting* macro should write to, scoped to one tab.
///
/// `panes` describes the panes of a single tab as `(id, excluded)`; callers pass
/// only the currently active tab, so panes elsewhere are never candidates.
/// `targets` are the macro's original target ids.
///
/// A pane receives when it is an explicit target (even if excluded — an explicit
/// target is honoured), or when broadcast expansion is in effect and the pane is
/// not excluded. Expansion happens only when the tab has more than one pane and
/// holds at least one original target, so a macro never "spreads" into a tab it
/// was never aimed at (e.g. after the user switches tabs mid-run).
fn broadcast_macro_recipients(panes: &[(u64, bool)], targets: &[u64]) -> Vec<u64> {
    let has_target = panes.iter().any(|(id, _)| targets.contains(id));
    let expand = panes.len() > 1 && has_target;
    panes
        .iter()
        .filter(|(id, excluded)| targets.contains(id) || (expand && !*excluded))
        .map(|(id, _)| *id)
        .collect()
}

/// Which panes typed/pasted input should mirror to while broadcast is on,
/// scoped to one tab. `panes` is the active tab's `(id, excluded)` list and
/// `source` is the pane the input came from. Every non-excluded pane other than
/// the source receives; the source already has the input.
fn broadcast_typed_recipients(panes: &[(u64, bool)], source: u64) -> Vec<u64> {
    panes
        .iter()
        .filter(|(id, excluded)| *id != source && !*excluded)
        .map(|(id, _)| *id)
        .collect()
}

/// A privileged helper command running via a worker thread.
struct AdminTask {
    label: String,
    job: jobs::Job<Result<(), String>>,
    /// Server to retry starting if the command succeeds (and no restart needed).
    retry_id: Option<String>,
    /// If set, the grant only applies after restarting Wazowski.
    restart_required: bool,
}

/// Result of a local tmux refresh job: `(version if detection ran, sessions)`.
type TmuxLocalResult = (Option<Option<String>>, Result<Vec<wazowski_core::tmux::TmuxSession>, String>);

/// Which session store an action targets.
#[derive(Clone, Debug, PartialEq, Eq)]
enum StoreId {
    /// The user's personal local store.
    Local,
    /// A shared source, by its id.
    Shared(String),
}

/// What is being dragged in the session tree.
#[derive(Clone)]
enum DragPayload {
    Session { store: StoreId, id: String },
    Folder { store: StoreId, path: String },
}

impl App {
    pub fn new(
        ctx: &egui::Context,
        instance_lock: Option<std::fs::File>,
        launch_uri: Option<String>,
    ) -> Self {
        // Watch the URI inbox on a background thread so a second instance's
        // ssh://… hand-off opens here. Only wakes the UI when one arrives, so it
        // costs nothing while idle.
        let (uri_tx, uri_rx) = std::sync::mpsc::channel();
        if let Some(dir) = crate::uri::inbox_dir() {
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let _ = std::fs::create_dir_all(&dir);
                loop {
                    let mut got = false;
                    if let Ok(entries) = std::fs::read_dir(&dir) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path.extension().is_some_and(|e| e == "uri") {
                                if let Ok(uri) = std::fs::read_to_string(&path) {
                                    let _ = uri_tx.send(uri.trim().to_owned());
                                    got = true;
                                }
                                let _ = std::fs::remove_file(&path);
                            }
                        }
                    }
                    if got {
                        ctx.request_repaint();
                    }
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            });
        }
        let tree_dir = SessionStore::default_tree_dir().unwrap_or_else(|_| "sessions".into());
        let legacy = SessionStore::default_path().unwrap_or_else(|_| "sessions.toml".into());
        let sessions = SessionStore::open_local(tree_dir, legacy);
        let vault_path = Vault::default_path().unwrap_or_else(|_| "vault.enc".into());
        let vault = initial_vault_state(&vault_path);

        // Load shared sources from their local caches immediately, then refresh
        // each from the share in the background (so startup never blocks on a
        // network git fetch).
        let sources_config = SourcesConfig::default_path()
            .and_then(SourcesConfig::load)
            .or_else(|_| SourcesConfig::load("sources.toml".into()))
            .expect("loading a missing sources file yields an empty config");
        let cache = sources::cache_dir().unwrap_or_else(|_| "shared-cache".into());
        let shared = sources_config
            .defs
            .iter()
            .map(|def| {
                let auth = vault_git_auth(def, vault.unlocked());
                SharedSource::open_deferred(def.clone(), &cache, auth)
            })
            .collect();

        let servers_store = ServersStore::default_path()
            .and_then(ServersStore::load)
            .or_else(|_| ServersStore::load("servers.toml".into()))
            .expect("loading a missing servers file yields an empty store");
        let servers = servers_store.configs.iter().cloned().map(ServerEntry::new).collect();

        let keymap = Keymap::default_path()
            .and_then(Keymap::load)
            .unwrap_or_else(|_| Keymap::defaults());
        let macros =
            MacroStore::default_path().and_then(MacroStore::load).unwrap_or_else(|_| MacroStore::empty());
        let mut settings = Settings::load_or_default();
        // Custom themes made before images were stored in Wazowski's own folder
        // still point at files elsewhere: copy those in.
        if let Some(dir) = settings.theme_images_dir()
            && crate::theme_images::adopt(&mut settings.custom_themes, &dir)
        {
            let _ = settings.save();
        }
        // Captured before `settings` is moved into the struct below.
        let theme = settings.active_theme();

        let mut app = Self {
            tabs: Vec::new(),
            active: 0,
            error: None,
            sessions,
            vault,
            vault_path,
            dialog: Dialog::None,
            vault_migrated: false,
            install_kind: crate::update::install_kind(),
            // A quiet check on startup (unless turned off) marks the menu if an
            // update is out, and may pop up the update dialog.
            update_check: settings
                .auto_update_check
                .then(|| crate::update::spawn_check(crate::update::current_version().to_owned())),
            update_apply: None,
            update_available: None,
            update_check_is_startup: settings.auto_update_check,
            last_update_check: settings.auto_update_check.then(std::time::Instant::now),
            update_popup_pending: None,
            update_prompted: false,
            quick_connect: String::new(),
            next_tab_id: 1,
            quitting: false,
            quit_pending: Vec::new(),
            sources_config,
            shared,
            servers_store,
            servers,
            admin_task: None,
            broadcast: false,
            last_active: 0,
            titlebar_rect: egui::Rect::NOTHING,
            pending_remote_paste: 0,
            keymap,
            macros,
            macro_run: None,
            settings,
            _instance_lock: instance_lock,
            pending_uri: launch_uri,
            uri_rx,
            find: None,
            sidebar_view: SidebarView::Sessions,
            sidebar_collapsed: false,
            network: NetworkState::default(),
            webtools: WebToolsState::default(),
            serial_ports: Vec::new(),
            serial_ports_at: std::time::Instant::now(),
            serial_ports_job: Some(jobs::spawn_job(sorted_serial_devices)),
            term_palette: theme.terminal.palette(),
            bg_images: Default::default(),
            theme,
            appearance: AppearanceState::default(),
            highlights: HighlightStore::load_or_default(),
            settings_category: SettingsCategory::General,
            env_checks: None,
            tools_item: ToolsItem::default(),
            vault_selected: None,
            vault_form: None,
            vault_show_value: false,
            vault_show_passphrase: false,
            app_icon: load_app_icon(ctx),
            keybind_capturing: None,
            sel_store: None,
            sel_ids: HashSet::new(),
            sel_anchor: None,
            sel_folders: HashSet::new(),
            sel_folder_anchor: None,
            macro_sel: HashSet::new(),
            macro_sel_anchor: None,
            macro_folder_sel: HashSet::new(),
            macro_folder_anchor: None,
            scroll_to_selected: false,
            tree_focus: true,
            focus_active_pane: false,
            focus_filter: false,
            filter_sessions: String::new(),
            filter_macros: String::new(),
            filter_files: String::new(),
            filter_tools: String::new(),
            filter_vault: String::new(),
            filter_settings: String::new(),
            filter_tmux: String::new(),
            tmux_local: Vec::new(),
            tmux_local_err: None,
            tmux_version: None,
            tmux_local_job: None,
            tmux_local_again: false,
            tmux_last_refresh: None,
            tmux_remote: Vec::new(),
            tmux_remote_err: None,
            tmux_remote_tab: None,
            tmux_remote_host: None,
            tmux_remote_job: None,
            tmux_remote_action: None,
            tmux_detach_job: None,
            tmux_attach_pending: None,
            tmux_attach_after_create: None,
            tmux_chord_job: None,
            tmux_discover_job: None,
            tmux_remote_last: None,
            filter_keybinds: String::new(),
            paste_pw_master: None,
            pane_content_w: 180.0,
            panel_w: 240.0,
            pane_chrome: 58.0,
            rail_w: 40.0,
            tab_drag: None,
        };
        app.migrate_servers_one_per_kind();
        if let Some(e) = crate::theme::apply(ctx, &app.theme) {
            app.error = Some(e);
        }
        // Restore the saved interface scale (egui resets zoom to 1.0 each launch).
        ctx.set_zoom_factor(crate::settings::clamp_ui_scale(app.settings.ui_scale));
        app.open_startup_tab(ctx);
        app
    }

    fn new_tab_id(&mut self) -> u64 {
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        id
    }

    // --- Tabs ---------------------------------------------------------------

    fn open_local_shell(&mut self, ctx: &egui::Context) {
        let size = TermSize::default();
        let ctx = ctx.clone();
        match LocalPty::spawn(size, move || ctx.request_repaint()) {
            Ok((pty, output)) => {
                let terminal = Terminal::new(Box::new(pty), output, size);
                let panes = Panes::new(Box::new(terminal));
                self.push_tab("Shell", TabContent::Terminal(Box::new(panes)), None);
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.restart = Some(RestartKind::Shell);
                }
            }
            Err(e) => self.error = Some(format!("Could not start a shell: {e:#}")),
        }
    }

    /// Splits the active tab's focused pane, opening a local shell beside it.
    fn split_active_pane(&mut self, dir: SplitDir, ctx: &egui::Context) {
        let size = TermSize::default();
        let ctx = ctx.clone();
        let term = match LocalPty::spawn(size, move || ctx.request_repaint()) {
            Ok((pty, output)) => Terminal::new(Box::new(pty), output, size),
            Err(e) => {
                self.error = Some(format!("Could not start a shell: {e:#}"));
                return;
            }
        };
        if let Some(tab) = self.tabs.get_mut(self.active)
            && let TabContent::Terminal(panes) = &mut tab.content
        {
            panes.split(dir, Box::new(term));
        }
    }

    /// Closes the active tab's focused pane (no effect if it's the only one). A
    /// moved-in session is returned to its home tab rather than dropped.
    fn close_active_pane(&mut self) {
        let taken = if let Some(tab) = self.tabs.get_mut(self.active)
            && let TabContent::Terminal(panes) = &mut tab.content
        {
            panes.close_focused()
        } else {
            None
        };
        if let Some((term, Some(home))) = taken {
            self.return_home(home, term);
        }
    }

    /// Returns a moved-in terminal to its home tab, restoring it as that tab's
    /// session. If the home tab is gone, the terminal is simply dropped.
    fn return_home(&mut self, home: Home, term: Box<Terminal>) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == home.tab_id) {
            tab.origin_term = Some(term.id());
            tab.content = TabContent::Terminal(Box::new(Panes::new(term)));
            tab.connected_at.get_or_insert_with(std::time::Instant::now);
        }
    }

    /// Applies a split-pane title-bar request on the active tab.
    fn handle_pane_action(&mut self, action: PaneAction, ctx: &egui::Context) {
        match action {
            PaneAction::NewShell(leaf) => {
                let size = TermSize::default();
                let repaint = ctx.clone();
                let term = match LocalPty::spawn(size, move || repaint.request_repaint()) {
                    Ok((pty, output)) => Terminal::new(Box::new(pty), output, size),
                    Err(e) => {
                        self.error = Some(format!("Could not start a shell: {e:#}"));
                        return;
                    }
                };
                let old = self.active_panes_mut().and_then(|p| {
                    p.replace_leaf(leaf, Box::new(term), None)
                });
                if let Some((old_term, Some(home))) = old {
                    self.return_home(home, old_term);
                }
            }
            PaneAction::Return(leaf) | PaneAction::ClosePane(leaf) => {
                let taken = self.active_panes_mut().and_then(|p| p.remove_leaf(leaf));
                if let Some((term, Some(home))) = taken {
                    self.return_home(home, term);
                }
            }
            PaneAction::CloseOthers(leaf) => {
                let others = self.active_panes_mut().map(|p| p.keep_only(leaf)).unwrap_or_default();
                for (term, home) in others {
                    if let Some(home) = home {
                        self.return_home(home, term);
                    }
                }
            }
            PaneAction::Swap { leaf, from_tab } => self.swap_into_pane(leaf, from_tab),
        }
    }

    /// The active tab's panes, if it is a terminal tab.
    fn active_panes_mut(&mut self) -> Option<&mut Panes> {
        match self.tabs.get_mut(self.active).map(|t| &mut t.content) {
            Some(TabContent::Terminal(panes)) => Some(panes),
            _ => None,
        }
    }

    /// Moves `from_tab`'s session into the active tab's `leaf` pane. The old pane
    /// occupant is returned home (if moved-in) or dropped (an owned shell).
    fn swap_into_pane(&mut self, leaf: u64, from_tab: u64) {
        let host_id = match self.tabs.get(self.active) {
            Some(t) => t.id,
            None => return,
        };
        let Some(from_idx) = self.tabs.iter().position(|t| t.id == from_tab) else { return };
        if self.tabs[from_idx].id == host_id {
            return;
        }
        let label = self.tabs[from_idx].label.clone();
        let term = match &mut self.tabs[from_idx].content {
            TabContent::Terminal(panes) => panes.take_single(),
            _ => None,
        };
        let Some(term) = term else { return };
        // The source tab becomes a placeholder pointing at its new host. Its SFTP
        // browser (if any) is kept so the Files panel returns when the session
        // comes back; it just isn't shown while the tab is a placeholder.
        self.tabs[from_idx].content = TabContent::Detached { host_tab: host_id };

        let home = Home { tab_id: from_tab, label };
        let old = self.active_panes_mut().and_then(|p| p.replace_leaf(leaf, term, Some(home)));
        if let Some((old_term, Some(old_home))) = old {
            self.return_home(old_home, old_term);
        }
    }

    /// Steps the active serial tab's baud rate up (`delta > 0`) or down through
    /// the common rates, applying it live and remembering it for a restart.
    fn adjust_baud(&mut self, delta: i32) {
        let Some(tab) = self.tabs.get_mut(self.active) else { return };
        let current = match &tab.restart {
            Some(RestartKind::Serial(cfg)) => cfg.baud,
            _ => return,
        };
        let idx = COMMON_BAUDS.iter().position(|&b| b == current).unwrap_or_else(|| {
            COMMON_BAUDS
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| (i64::from(**b) - i64::from(current)).abs())
                .map(|(i, _)| i)
                .unwrap_or(0)
        });
        let new_idx = (idx as i32 + delta).clamp(0, COMMON_BAUDS.len() as i32 - 1) as usize;
        let new_baud = COMMON_BAUDS[new_idx];
        if new_baud == current {
            return;
        }
        let applied = match &mut tab.content {
            TabContent::Terminal(panes) => {
                let focused = panes.focused_id();
                panes.get_mut(focused).is_some_and(|t| t.set_baud(new_baud))
            }
            _ => false,
        };
        if applied && let Some(RestartKind::Serial(cfg)) = &mut tab.restart {
            cfg.baud = new_baud;
        }
    }

    /// Sets the active tab's terminal font size (clamped). Per-tab, so it doesn't
    /// disturb other tabs or the configured default.
    fn set_active_font_size(&mut self, size: f32) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.font_size = size.clamp(8.0, 40.0);
        }
    }

    /// Adjusts the active tab's font size by `delta` points.
    fn nudge_active_font_size(&mut self, delta: f32) {
        if let Some(tab) = self.tabs.get(self.active) {
            self.set_active_font_size(tab.font_size + delta);
        }
    }

    /// The active tab's live serial baud rate, if it is a serial terminal.
    fn active_serial_baud(&self) -> Option<u32> {
        let tab = self.tabs.get(self.active)?;
        match (&tab.content, &tab.restart) {
            (TabContent::Terminal(_), Some(RestartKind::Serial(cfg))) => Some(cfg.baud),
            _ => None,
        }
    }

    /// Opens the first tab at startup per the user's setting.
    fn open_startup_tab(&mut self, ctx: &egui::Context) {
        match self.settings.startup_tab.clone() {
            StartupTab::None => {}
            StartupTab::LocalShell => self.open_local_shell(ctx),
            StartupTab::Session(id) => match self.sessions.get(&id).cloned() {
                Some(session) => {
                    self.remember_recent(&id);
                    self.connect_session(&session, ctx);
                }
                None => self.open_local_shell(ctx),
            },
        }
    }

    /// Switches the left rail to the Tools view, showing a specific tool.
    fn show_tool(&mut self, item: ToolsItem) {
        self.sidebar_view = SidebarView::Tools;
        self.tools_item = item;
    }

    fn push_tab(&mut self, label: impl Into<String>, content: TabContent, files: Option<FileBrowser>) {
        self.push_tab_at(label, content, files, false);
    }

    /// Inserts a tab and focuses it. With `force_adjacent` (a duplicate) or the
    /// "Always" placement setting, it opens right after the current tab;
    /// otherwise it appends at the end.
    fn push_tab_at(
        &mut self,
        label: impl Into<String>,
        content: TabContent,
        files: Option<FileBrowser>,
        force_adjacent: bool,
    ) {
        let id = self.new_tab_id();
        let origin_term = match &content {
            TabContent::Terminal(panes) => panes.ids().first().copied(),
            _ => None,
        };
        let connected_at =
            matches!(content, TabContent::Terminal(_)).then(std::time::Instant::now);
        let tab = Tab {
            id,
            label: label.into(),
            content,
            files,
            exec: None,
            smb: None,
            restart: None,
            origin_term,
            session_id: None,
            connected_at,
            font_size: self.settings.terminal_font_size,
            tmux_attached: None,
            tmux_sync: false,
            tmux_prefix: None,
            tmux_checked: false,
        };
        let adjacent = force_adjacent || self.settings.new_tab_placement == NewTabPlacement::Always;
        let index = if adjacent && !self.tabs.is_empty() {
            (self.active + 1).min(self.tabs.len())
        } else {
            self.tabs.len()
        };
        self.tabs.insert(index, tab);
        self.active = index;
    }

    /// A hover tooltip for a tab: session info plus connection duration/status.
    fn tab_hint(&self, tab: &Tab) -> String {
        let mut lines = Vec::new();
        if let Some(sid) = &tab.session_id
            && let Some(session) = self.find_session_ref(sid)
        {
            lines.push(session_hint(session));
        } else {
            match &tab.restart {
                Some(RestartKind::Ssh(p)) => {
                    lines.push(format!("SSH · {}@{}:{}", p.username, p.host, p.port))
                }
                Some(RestartKind::Serial(c)) => {
                    lines.push(format!("Serial · {} @ {} baud", c.path, c.baud))
                }
                Some(RestartKind::Shell) => lines.push("Local shell".to_owned()),
                None => {}
            }
        }
        let ended = matches!(&tab.content, TabContent::Terminal(p) if p.all_exited());
        if matches!(&tab.content, TabContent::Connecting(_)) {
            lines.push("connecting…".to_owned());
        } else if ended {
            lines.push("disconnected".to_owned());
        } else if let Some(at) = tab.connected_at {
            lines.push(format!("connected for {}", fmt_duration(at.elapsed())));
        }
        lines.join("\n")
    }

    /// Opens the same session as `index` in a new tab.
    fn duplicate_tab(&mut self, index: usize, ctx: &egui::Context) {
        let Some(tab) = self.tabs.get(index) else { return };
        let title = tab.label.clone();
        let session_id = tab.session_id.clone();
        match &tab.restart {
            Some(RestartKind::Ssh(p)) => {
                let params = (**p).clone();
                self.open_connecting_tab(title, params, session_id, ctx);
            }
            Some(RestartKind::Serial(c)) => {
                let config = (**c).clone();
                if let Err(e) = self.open_serial_config(config, ctx) {
                    self.error = Some(format!("Could not reopen the serial port: {e:#}"));
                }
            }
            Some(RestartKind::Shell) | None => self.open_local_shell(ctx),
        }
        // Honour the "when duplicating" placement by moving the new tab adjacent.
        if self.settings.new_tab_placement == NewTabPlacement::WhenDuplicating {
            let new = self.active;
            let dest = (index + 1).min(self.tabs.len().saturating_sub(1));
            if new != dest {
                let t = self.tabs.remove(new);
                self.tabs.insert(dest, t);
                self.active = dest;
            }
        }
    }

    /// Whether the tab's session is still running (a live terminal or remote
    /// desktop). Ended, connecting and detached-placeholder tabs aren't.
    fn tab_is_live(&self, index: usize) -> bool {
        match self.tabs.get(index).map(|t| &t.content) {
            Some(TabContent::Terminal(panes)) => !panes.all_exited(),
            Some(TabContent::Remote(remote)) => !remote.ended(),
            _ => false,
        }
    }

    /// Closes a tab from the ✕ button or the close shortcut: asks first if its
    /// session is still running, otherwise closes right away.
    fn request_close_tab(&mut self, index: usize) {
        if self.settings.confirm_close_live_tab && self.tab_is_live(index) {
            self.dialog = Dialog::ConfirmCloseTab { tab_id: self.tabs[index].id, dont_ask: false };
        } else {
            self.close_tab(index);
        }
    }

    fn show_confirm_close_tab(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmCloseTab { tab_id, mut dont_ask } = self.dialog else { return };
        let Some(index) = self.tabs.iter().position(|t| t.id == tab_id) else {
            // The tab went away on its own meanwhile.
            self.dialog = Dialog::None;
            return;
        };
        let label = self.tabs[index].label.clone();
        let choice = dialogs::confirm(
            ctx,
            "close-live-tab",
            360.0,
            "Close tab?",
            |ui| {
                ui.label(format!("\"{label}\" is still running. Closing the tab ends its session."));
                ui.add_space(4.0);
                ui.checkbox(&mut dont_ask, "Don't ask again");
            },
            "Close",
        );
        match choice {
            Choice::Open => self.dialog = Dialog::ConfirmCloseTab { tab_id, dont_ask },
            Choice::Cancel => self.dialog = Dialog::None,
            Choice::Ok => {
                self.dialog = Dialog::None;
                if dont_ask {
                    self.settings.confirm_close_live_tab = false;
                    self.save_settings_or_report();
                }
                self.close_tab(index);
            }
        }
    }

    /// Closes every tab except the one with id `keep_id`.
    fn close_other_tabs(&mut self, keep_id: u64) {
        let mut j = 0;
        while j < self.tabs.len() {
            if self.tabs[j].id != keep_id {
                self.close_tab(j);
            } else {
                j += 1;
            }
        }
    }

    fn show_confirm_close_others(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmCloseOthers { keep_id, mut dont_ask } = self.dialog else { return };
        let count = self.tabs.iter().filter(|t| t.id != keep_id).count();
        if count == 0 || !self.tabs.iter().any(|t| t.id == keep_id) {
            self.dialog = Dialog::None;
            return;
        }
        let live = (0..self.tabs.len()).filter(|&i| self.tabs[i].id != keep_id && self.tab_is_live(i)).count();
        let title = if count == 1 { "Close 1 tab?".to_owned() } else { format!("Close {count} tabs?") };
        let choice = dialogs::confirm(
            ctx,
            "close-other-tabs",
            360.0,
            title,
            |ui| {
                ui.label("Every tab except this one will be closed.");
                if live > 0 {
                    let which = if live == 1 { "1 of them is".to_owned() } else { format!("{live} of them are") };
                    ui.label(format!("{which} still running; closing ends those sessions."));
                }
                ui.add_space(4.0);
                ui.checkbox(&mut dont_ask, "Don't ask again");
            },
            "Close",
        );
        match choice {
            Choice::Open => self.dialog = Dialog::ConfirmCloseOthers { keep_id, dont_ask },
            Choice::Cancel => self.dialog = Dialog::None,
            Choice::Ok => {
                self.dialog = Dialog::None;
                if dont_ask {
                    self.settings.confirm_close_others = false;
                    self.save_settings_or_report();
                }
                self.close_other_tabs(keep_id);
            }
        }
    }

    fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        match &mut self.tabs[index].content {
            // Send any moved-in sessions back to their home tabs first.
            TabContent::Terminal(panes) => {
                let moved = panes.drain_moved();
                for (term, home) in moved {
                    self.return_home(home, term);
                }
            }
            // Closing a detached placeholder: keep its session alive in the host
            // by making that pane the host's own.
            TabContent::Detached { host_tab } => {
                let host = *host_tab;
                let my_id = self.tabs[index].id;
                if let Some(host_tab) = self.tabs.iter_mut().find(|t| t.id == host)
                    && let TabContent::Terminal(panes) = &mut host_tab.content
                {
                    panes.clear_home(my_id);
                }
            }
            _ => {}
        }
        self.tabs.remove(index);
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len().saturating_sub(1);
        }
    }

    // --- Connecting ---------------------------------------------------------

    /// Starts connecting to `session`, resolving its credentials from the vault.
    /// A missing named credential opens a prompt to create it, then continues.
    /// Connects a saved session according to its protocol: SSH opens a terminal
    /// tab, RDP/VNC open a native in-window session tab.
    fn connect_session(&mut self, session: &Session, ctx: &egui::Context) {
        // Launching a session hands the keyboard to it (like clicking into its tab):
        // tree arrow-nav pauses and the opened terminal grabs focus once it renders.
        // The "Sessions pane" shortcut (Ctrl+Shift+1) brings focus back to the tree.
        self.tree_focus = false;
        self.focus_active_pane = true;
        // With "switch to an open tab" on, a session that's already open just
        // brings its tab forward instead of connecting a second time.
        if self.settings.reuse_session_tab
            && let Some(i) =
                self.tabs.iter().position(|t| t.session_id.as_deref() == Some(session.id.as_str()))
        {
            self.active = i;
            self.leave_overlay_view();
            return;
        }
        // Prompt-everytime (or a vault session with no entry chosen) asks for
        // credentials before connecting. SSH handles this itself inside
        // `start_connect`; RDP/VNC need the prompt raised here.
        let needs_prompt = matches!(&session.auth, Auth::Prompt | Auth::Agent)
            || matches!(&session.auth, Auth::Vault { entry } if entry.is_empty());
        if needs_prompt && session.protocol != Protocol::Ssh {
            self.prompt_connect_creds(session);
            return;
        }
        // For RDP/VNC with a vault entry that doesn't resolve, surface the same
        // create-credential / unlock prompts SSH gets — instead of connecting with
        // no credentials (SSH gets this inside `start_connect`).
        if session.protocol != Protocol::Ssh
            && matches!(&session.auth, Auth::Vault { entry } if !entry.is_empty())
        {
            match self.resolve_auth(&session.auth) {
                Ok(_) => {} // the entry resolves — fall through and connect
                Err(AuthProblem::Missing { name, kind }) => {
                    return self.prompt_create_credential(session, name, kind);
                }
                Err(AuthProblem::Message(m)) => {
                    self.error = Some(m);
                    return;
                }
                // An empty entry is handled above; prompt defensively otherwise.
                Err(AuthProblem::NeedPassword) => return self.prompt_connect_creds(session),
            }
        }
        match session.protocol {
            Protocol::Ssh => self.start_connect(session, ctx),
            Protocol::Rdp => {
                let (user, password) = self.resolve_launch_creds(session);
                let smb = crate::smb_ui::SmbBrowser::new(
                    &session.host,
                    &user,
                    password.as_deref().unwrap_or(""),
                    &session.domain,
                    session.sftp_auto_refresh,
                );
                let handle = connect_rdp(
                    &session.host,
                    session.port,
                    &user,
                    password,
                    &session.domain,
                    session.rdp_width,
                    session.rdp_height,
                    false,
                    to_remote_rdp_quality(session.rdp_quality),
                    session.rdp_smart_sizing,
                );
                let tab = RemoteTab::new(handle, false, RemoteKind::Rdp, session.rdp_smart_sizing, session.rdp_scale);
                // Link the tab to its saved session (if any) so it gets a tooltip.
                let sid = self.saved_session_id(session);
                self.push_tab(session.name.clone(), TabContent::Remote(Box::new(tab)), None);
                self.tabs[self.active].session_id = sid;
                self.tabs[self.active].smb = Some(smb);
            }
            Protocol::Vnc => {
                let (_user, password) = self.resolve_launch_creds(session);
                let options = RemoteOptions {
                    view_only: session.vnc_view_only,
                    shared: true,
                    quality: match session.vnc_quality {
                        VncQuality::Auto => RemoteQuality::Auto,
                        VncQuality::High => RemoteQuality::High,
                        VncQuality::Low => RemoteQuality::Low,
                    },
                };
                let handle = connect_vnc(&session.host, session.port, password, options);
                let tab = RemoteTab::new(handle, session.vnc_view_only, RemoteKind::Vnc, false, 0);
                let sid = self.saved_session_id(session);
                self.push_tab(session.name.clone(), TabContent::Remote(Box::new(tab)), None);
                self.tabs[self.active].session_id = sid;
            }
        }
    }

    /// The active tab's remote-desktop view, if it is one.
    fn active_remote_tab(&mut self) -> Option<&mut RemoteTab> {
        match self.tabs.get_mut(self.active).map(|t| &mut t.content) {
            Some(TabContent::Remote(r)) => Some(r.as_mut()),
            _ => None,
        }
    }

    /// Runs a remote-desktop toolbar action against the active RDP/VNC tab.
    fn apply_remote_op(&mut self, op: RemoteOp, ctx: &egui::Context) {
        match op {
            RemoteOp::Screenshot => self.remote_screenshot(),
            RemoteOp::TypeClipboard => self.remote_type_clipboard(ctx),
            // Ctrl, Alt, Delete.
            RemoteOp::CtrlAltDel => {
                if let Some(r) = self.active_remote_tab() {
                    r.send_chord(&[0xffe3, 0xffe9, 0xffff]);
                }
            }
            // Super / Windows key.
            RemoteOp::WinKey => {
                if let Some(r) = self.active_remote_tab() {
                    r.send_chord(&[0xffeb]);
                }
            }
        }
    }

    /// Captures the active session's framebuffer and saves it as a PNG.
    fn remote_screenshot(&mut self) {
        let snap = self.active_remote_tab().and_then(|r| r.snapshot());
        let Some((w, h, rgba)) = snap else {
            self.error = Some("No frame to capture yet — wait for the session to draw.".into());
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("screenshot.png")
            .add_filter("PNG image", &["png"])
            .save_file()
        else {
            return;
        };
        if let Err(e) = save_png(&path, w as u32, h as u32, &rgba) {
            self.error = Some(format!("Could not save screenshot: {e:#}"));
        }
    }

    /// Begins the remote "Paste text" op: asks the windowing system for the
    /// clipboard (delivered as an `Event::Paste` over the next few frames, handled
    /// in [`Self::drain_remote_paste`]). Using the window system's clipboard keeps
    /// this working across X11/Wayland compositors.
    fn remote_type_clipboard(&mut self, ctx: &egui::Context) {
        self.pending_remote_paste = 10;
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        ctx.request_repaint();
    }

    /// If a remote paste is pending, consume any `Event::Paste` and type it into
    /// the active session (confirming first when it spans multiple lines).
    fn drain_remote_paste(&mut self, ctx: &egui::Context) {
        if self.pending_remote_paste == 0 {
            return;
        }
        let pasted = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Paste(text) => Some(text.clone()),
                _ => None,
            })
        });
        match pasted {
            Some(text) => {
                self.pending_remote_paste = 0;
                if text.is_empty() {
                    self.error = Some("The clipboard has no text to type.".into());
                } else if text.contains('\n') {
                    self.dialog = Dialog::ConfirmTypeText(text);
                } else if let Some(r) = self.active_remote_tab() {
                    r.type_text(&text);
                }
            }
            None => {
                self.pending_remote_paste -= 1;
                if self.pending_remote_paste == 0 {
                    self.error = Some("Could not read the clipboard (no text available).".into());
                }
                ctx.request_repaint();
            }
        }
    }

    fn start_connect(&mut self, session: &Session, ctx: &egui::Context) {
        match self.resolve_auth(&session.auth) {
            Ok(resolved) => self.connect_with(&session.name, session, resolved, ctx),
            Err(AuthProblem::Missing { name, kind }) => {
                self.prompt_create_credential(session, name, kind);
            }
            Err(AuthProblem::NeedPassword) => self.prompt_connect_creds(session),
            Err(AuthProblem::Message(m)) => self.error = Some(m),
        }
    }

    /// Opens the create-credential dialog for a session referencing a vault entry
    /// id (`missing_id`) that doesn't exist yet. The entry is created under that
    /// exact id, then the connection resumes (for any protocol).
    fn prompt_create_credential(&mut self, session: &Session, missing_id: String, kind: SecretKind) {
        let mut form = SecretForm::new();
        // Prefill the display name with the expected id (editable); the id itself
        // is kept exactly so the session still resolves.
        form.name = missing_id.clone();
        form.username = session.username.clone();
        form.kind = kind;
        self.dialog = Dialog::CreateCredential(CredentialPrompt {
            form,
            expected_id: missing_id,
            then_connect: session.clone(),
        });
    }

    /// Opens the connect-time credential prompt for a Prompt-Everytime session,
    /// prefilling the (editable) username. Nothing is saved unless the user ticks
    /// "Save to vault", which then rebinds the session to the new entry.
    fn prompt_connect_creds(&mut self, session: &Session) {
        self.dialog = Dialog::ConnectCreds(Box::new(ConnectCredsForm {
            username: session.username.clone(),
            password: String::new(),
            save: false,
            save_name: self.default_secret_name(&session.name, &session.host),
            rebind: true,
            error: None,
            title: session.name.clone(),
            session: session.clone(),
        }));
    }

    /// Handles a connection URI (`ssh://` / `telnet://`, both SSH): connects a
    /// matching saved session (local or shared) using its stored credentials, or
    /// falls back to a quick-connect prompt prefilled from the URI. Raises the
    /// window so a browser hand-off comes to the front.
    fn handle_connect_uri(&mut self, raw: &str, ctx: &egui::Context) {
        let Some(target) = crate::uri::parse_connect_uri(raw) else {
            self.error = Some(format!("Unrecognized connection URI: {raw}"));
            return;
        };
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        if let Some(session) = self.find_session_for_host(&target.host, target.user.as_deref()) {
            // A saved SSH session for this host exists — use it (and its credentials).
            self.connect_session(&session, ctx);
        } else {
            // No saved session: quick-connect, prefilled, prompting for login.
            let mut session = Session::new(String::new(), &target.host, target.user.unwrap_or_default());
            session.port = target.port.unwrap_or(22);
            self.dialog = Dialog::QuickConnect(ConnectAuthForm::new(session));
        }
    }

    /// Finds a saved SSH session (local or in any shared source) whose host
    /// matches `host` (case-insensitive). When `user` is given, a session with a
    /// matching username is preferred; otherwise the first host match is used.
    fn find_session_for_host(&self, host: &str, user: Option<&str>) -> Option<Session> {
        let is_match = |s: &&Session| {
            s.protocol == Protocol::Ssh && s.host.eq_ignore_ascii_case(host)
        };
        let local = self.sessions.all().iter();
        let shared = self.shared.iter().flat_map(|src| src.store().all().iter());
        let candidates: Vec<&Session> = local.chain(shared).filter(is_match).collect();
        if candidates.is_empty() {
            return None;
        }
        if let Some(u) = user.filter(|u| !u.is_empty())
            && let Some(s) = candidates.iter().find(|s| s.username.eq_ignore_ascii_case(u))
        {
            return Some((*s).clone());
        }
        Some(candidates[0].clone())
    }

    /// Opens the "Connect as…" one-off credential prompt for a session.
    fn connect_as(&mut self, session: &Session) {
        self.dialog = Dialog::ConnectCreds(Box::new(ConnectCredsForm {
            username: String::new(),
            password: String::new(),
            save: false,
            save_name: self.default_secret_name(&session.name, &session.host),
            rebind: false,
            error: None,
            title: format!("{} (connect as…)", session.name),
            session: session.clone(),
        }));
    }

    /// Spawns a connection to `session` with already-resolved credentials,
    /// letting the vault entry's username override the session's. If no username
    /// is available anywhere, prompts for one (without persisting it).
    fn connect_with(
        &mut self,
        title: &str,
        session: &Session,
        resolved: ResolvedAuth,
        ctx: &egui::Context,
    ) {
        let username = resolved.username.unwrap_or_else(|| session.username.clone());
        if username.trim().is_empty() {
            self.dialog = Dialog::AskUsername(UsernamePrompt {
                title: title.to_owned(),
                session: session.clone(),
                material: resolved.material,
                username: String::new(),
            });
            return;
        }
        let mut session = session.clone();
        session.username = username;
        let session_id = self.saved_session_id(&session);
        let params = self.params_for(&session, resolved.material);
        self.open_connecting_tab(title.to_owned(), params, session_id, ctx);
    }

    /// Builds connect parameters for a session with resolved auth material.
    fn params_for(&self, session: &Session, material: AuthMaterial) -> ConnectParams {
        ConnectParams {
            host: session.host.clone(),
            port: session.port,
            username: session.username.clone(),
            auth: material,
            policy: HostKeyPolicy::Strict,
            size: TermSize::default(),
            known_hosts: None,
            legacy_algorithms: session.legacy,
        }
    }

    /// Opens a tab that shows connection progress and the handshake log.
    /// `session_id` is the saved session (if any) for persisting per-session UI.
    fn open_connecting_tab(
        &mut self,
        title: String,
        params: ConnectParams,
        session_id: Option<String>,
        ctx: &egui::Context,
    ) {
        let pending = PendingConnect::spawn(params.clone(), ctx);
        let connecting = Connecting {
            params,
            title: title.clone(),
            pending: Some(pending),
            log: Vec::new(),
            status: "Connecting…".into(),
            error: None,
            host_key: None,
        };
        self.push_tab(title, TabContent::Connecting(Box::new(connecting)), None);
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.session_id = session_id;
        }
    }

    /// The saved-session id for a session, if it exists in some store (so ad-hoc
    /// quick connects, whose ids aren't stored, don't persist state).
    fn saved_session_id(&self, session: &Session) -> Option<String> {
        self.find_session_anywhere(&session.id).map(|_| session.id.clone())
    }

    /// Opens the auth chooser for a quick `user@host[:port]` connection.
    fn quick_connect(&mut self) {
        let input = self.quick_connect.trim();
        if input.is_empty() {
            return;
        }
        match parse_target(input) {
            Ok(session) => {
                self.dialog = Dialog::QuickConnect(ConnectAuthForm::new(session));
                self.quick_connect.clear();
            }
            Err(e) => self.error = Some(e),
        }
    }

    /// Resolves a quick-connect auth choice into connect material.
    fn resolve_form_auth(&self, form: &ConnectAuthForm) -> Result<ResolvedAuth, String> {
        match form.method {
            ConnectAuth::Password => {
                if form.password.is_empty() {
                    return Err("Enter a password.".into());
                }
                Ok(ResolvedAuth {
                    material: AuthMaterial::Password(form.password.clone()),
                    username: None,
                })
            }
            ConnectAuth::Vault => {
                if form.entry.is_empty() {
                    return Err("Choose a vault entry.".into());
                }
                let vault = self.vault.unlocked().ok_or("Unlock the vault first.".to_string())?;
                let secret = vault
                    .resolve(&form.entry)
                    .ok_or("That vault entry no longer exists.".to_string())?;
                Ok(ResolvedAuth {
                    material: material_from(secret),
                    username: secret.username().map(str::to_owned),
                })
            }
        }
    }

    /// Turns a session's stored auth choice into connect-ready material, or a
    /// problem the caller can act on (e.g. a missing credential to create).
    fn resolve_auth(&self, auth: &Auth) -> Result<ResolvedAuth, AuthProblem> {
        let entry = match auth {
            // Prompt-everytime (and any non-vault legacy) asks at connect time.
            Auth::Prompt | Auth::Agent => return Err(AuthProblem::NeedPassword),
            Auth::Vault { entry } | Auth::Password { secret: entry } | Auth::Key { secret: entry }
                if entry.is_empty() =>
            {
                return Err(AuthProblem::NeedPassword);
            }
            Auth::Vault { entry } | Auth::Password { secret: entry } | Auth::Key { secret: entry } => {
                entry
            }
        };
        let vault = self
            .vault
            .unlocked()
            .ok_or(AuthProblem::Message("Unlock the vault to use saved credentials.".into()))?;
        match vault.resolve(entry) {
            Some(secret) => Ok(ResolvedAuth {
                material: material_from(secret),
                username: secret.username().map(str::to_owned),
            }),
            None => Err(AuthProblem::Missing { name: entry.clone(), kind: SecretKind::Password }),
        }
    }

    /// Polls connecting tabs, turning them into terminals or raising prompts.
    fn poll_connections(&mut self, ctx: &egui::Context) {
        let mut any_active = false;
        for index in 0..self.tabs.len() {
            if !matches!(self.tabs[index].content, TabContent::Connecting(_)) {
                continue;
            }
            // Precompute (needs &self) before taking the &mut Connecting borrow.
            let auto_refresh = self.tabs[index]
                .session_id
                .as_ref()
                .and_then(|id| self.find_session_ref(id))
                .is_some_and(|s| s.sftp_auto_refresh);
            let TabContent::Connecting(c) = &mut self.tabs[index].content else { continue };
            let Some(pending) = &c.pending else { continue };
            pending.drain_log(&mut c.log);
            match pending.poll() {
                Progress::Waiting => any_active = true,
                Progress::Ready(Connected { backend, output }) => {
                    // Grab SFTP and exec handles before the backend is boxed into
                    // the terminal.
                    // Restores this session's remembered auto-refresh setting.
                    let files = FileBrowser::new(backend.sftp(), auto_refresh);
                    let exec = backend.exec();
                    let params = c.params.clone();
                    let term = Terminal::new(Box::new(backend), output, TermSize::default());
                    let term_id = term.id();
                    let tab = &mut self.tabs[index];
                    tab.content = TabContent::Terminal(Box::new(Panes::new(Box::new(term))));
                    tab.files = Some(files);
                    tab.exec = Some(exec);
                    tab.restart = Some(RestartKind::Ssh(Box::new(params)));
                    tab.origin_term = Some(term_id);
                    tab.connected_at = Some(std::time::Instant::now());
                }
                Progress::Failed(message) => {
                    c.pending = None;
                    c.status = "Connection failed".into();
                    c.error = Some(message);
                }
                Progress::PromptUnknownHost(info) => {
                    c.pending = None;
                    c.status = "Awaiting host-key confirmation".into();
                    c.host_key = Some(HostKeyPrompt { info, changed: false });
                }
                Progress::PromptChangedHost(info) => {
                    c.pending = None;
                    c.status = "Awaiting host-key confirmation".into();
                    c.host_key = Some(HostKeyPrompt { info, changed: true });
                }
            }
        }
        // The worker repaints when it finishes or needs a prompt; this paced
        // repaint only keeps the live handshake log scrolling meanwhile (it was
        // an every-frame repaint loop).
        if any_active {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
    }

    /// Restarts a connecting tab's attempt (used after trusting a host key).
    fn retry_tab(&mut self, tab_id: u64, ctx: &egui::Context) {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else { return };
        let TabContent::Connecting(c) = &mut tab.content else { return };
        c.log.clear();
        c.error = None;
        c.host_key = None;
        c.status = "Connecting…".into();
        c.pending = Some(PendingConnect::spawn(c.params.clone(), ctx));
    }

    // --- Quick servers ------------------------------------------------------

    /// Collapses stored servers to exactly one per protocol kind, keeping the
    /// most recent config of each kind and filling in defaults for any missing.
    /// Running handles and logs are carried over by kind. Persists the result.
    fn migrate_servers_one_per_kind(&mut self) {
        let configs: Vec<ServerConfig> = SERVER_KINDS
            .iter()
            .map(|&kind| {
                self.servers_store
                    .configs
                    .iter()
                    .rev()
                    .find(|c| c.kind == kind)
                    .cloned()
                    .map(|mut c| {
                        c.id = kind_id(kind);
                        c.name = kind.label().to_owned();
                        c
                    })
                    .unwrap_or_else(|| default_server_config(kind))
            })
            .collect();
        let mut entries: Vec<ServerEntry> = Vec::with_capacity(configs.len());
        for cfg in &configs {
            if let Some(pos) = self.servers.iter().position(|e| e.config.kind == cfg.kind) {
                let mut entry = self.servers.remove(pos);
                entry.config = cfg.clone();
                entries.push(entry);
            } else {
                entries.push(ServerEntry::new(cfg.clone()));
            }
        }
        self.servers = entries;
        self.servers_store.configs = configs;
        let _ = self.servers_store.save();
    }

    fn poll_servers(&mut self) -> bool {
        let now = std::time::Instant::now();
        let mut any = false;
        let mut expired = Vec::new();
        for entry in &mut self.servers {
            if let Some(running) = &entry.running {
                running.drain_log(&mut entry.log);
                any = true;
                if entry.stop_at.is_some_and(|t| now >= t) {
                    entry.log.push("Auto-stop timer elapsed.".into());
                    expired.push(entry.config.id.clone());
                }
            }
        }
        for id in expired {
            self.stop_server(&id);
        }
        any
    }

    /// Starts a server; `auto_stop` schedules an automatic stop after `minutes`.
    /// A typed failure opens a fix-it prompt (privileged port, missing iperf3).
    fn start_server(&mut self, id: &str, auto_stop: Option<u64>, ctx: &egui::Context) {
        let Some(entry) = self.servers.iter_mut().find(|e| e.config.id == id) else { return };
        if entry.is_running() {
            return;
        }
        entry.log.clear();
        let ctx2 = ctx.clone();
        match wazowski_servers::start(&entry.config, move || ctx2.request_repaint()) {
            Ok(running) => {
                entry.running = Some(running);
                entry.stop_at = auto_stop
                    .map(|m| std::time::Instant::now() + std::time::Duration::from_secs(m * 60));
            }
            Err(e) => self.handle_start_error(id, e),
        }
    }

    /// Turns a start failure into a helpful fix-it dialog where possible.
    fn handle_start_error(&mut self, id: &str, e: wazowski_servers::StartError) {
        use wazowski_servers::StartError;
        match e {
            StartError::PrivilegedPort(port) => {
                let command = wazowski_servers::low_port_setcap_command();
                let mut message = format!(
                    "Port {port} is privileged (below 1024). Pick a port of 1024 or higher, \
                     or grant this app permission to use low ports."
                );
                if command.is_none() {
                    message.push_str("\n\nGranting low-port permission isn't available on this platform.");
                }
                self.dialog = Dialog::ServerFix {
                    title: "Privileged port".into(),
                    message,
                    command,
                    retry_id: id.to_owned(),
                    restart_required: true,
                };
            }
            StartError::NotInstalled(bin) => {
                let command = wazowski_servers::iperf_install_command();
                let message = match &command {
                    Some(cmd) => format!("{bin} isn't installed. Install it with: {}", cmd.join(" ")),
                    None => format!(
                        "{bin} isn't installed, and no package manager was detected. Install it \
                         with your system's package manager, then try again."
                    ),
                };
                self.dialog = Dialog::ServerFix {
                    title: format!("{bin} not installed"),
                    message,
                    command,
                    retry_id: id.to_owned(),
                    restart_required: false,
                };
            }
            StartError::Other(m) => {
                if let Some(entry) = self.servers.iter_mut().find(|e| e.config.id == id) {
                    entry.log.push(format!("Failed to start: {m}"));
                }
                self.error = Some(format!("Could not start the server: {m}"));
            }
        }
    }

    fn stop_server(&mut self, id: &str) {
        if let Some(entry) = self.servers.iter_mut().find(|e| e.config.id == id) {
            if let Some(running) = entry.running.take() {
                running.stop();
                entry.log.push("Stopped.".into());
            }
            entry.stop_at = None;
            // Re-arm the auto-stop default for the next run (the user can uncheck
            // it again before starting).
            entry.auto_stop = true;
        }
    }

    /// Runs a privileged command (via pkexec on Linux) on a worker thread.
    fn run_admin(
        &mut self,
        label: String,
        mut command: Vec<String>,
        retry_id: Option<String>,
        restart_required: bool,
    ) {
        if command.is_empty() {
            return;
        }
        if wazowski_servers::needs_pkexec() {
            command.insert(0, "pkexec".into());
        }
        let job = jobs::spawn_job(move || {
            // A GUI / .app launch has no controlling terminal, so the installer must
            // never prompt: force non-interactive, feed stdin from /dev/null, and
            // capture output so a failure is reported in-app instead of lost to a
            // terminal that may not exist. (dnf/apt already pass an assume-yes flag.)
            let out = wazowski_core::process::hidden_command(&command[0])
                .args(&command[1..])
                .stdin(std::process::Stdio::null())
                .env("NONINTERACTIVE", "1") // Homebrew: never prompt
                .env("HOMEBREW_NO_AUTO_UPDATE", "1") // and skip the slow auto-update
                .env("DEBIAN_FRONTEND", "noninteractive")
                .output();
            match out {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => {
                    // Report the tail of stderr (the useful part) instead of a bare code.
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let lines: Vec<&str> =
                        stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                    let detail = lines[lines.len().saturating_sub(3)..].join("; ");
                    Err(if detail.is_empty() {
                        format!("command failed ({})", o.status)
                    } else {
                        detail
                    })
                }
                Err(e) => Err(e.to_string()),
            }
        });
        self.admin_task = Some(AdminTask { label, job, retry_id, restart_required });
    }

    /// Polls a running privileged command. On success, either retries the start
    /// (install) or tells the user to restart (setcap takes effect on re-exec).
    fn poll_admin(&mut self, ctx: &egui::Context) {
        let Some(task) = &self.admin_task else { return };
        match task.job.check() {
            jobs::JobState::Pending => {
                ctx.request_repaint_after(std::time::Duration::from_millis(300));
            }
            jobs::JobState::Done(Ok(())) => {
                let task = self.admin_task.take().expect("just checked");
                if task.restart_required {
                    self.dialog = Dialog::ServerFix {
                        title: "Permission granted".into(),
                        message: "Low-port permission was granted, but it only takes effect after \
                                  a restart. Restart Wazowski, then start the server — or use a \
                                  port of 1024 or higher to avoid needing this."
                            .into(),
                        command: None,
                        retry_id: String::new(),
                        restart_required: false,
                    };
                } else if let Some(id) = task.retry_id {
                    self.dialog =
                        Dialog::StartServer { id, auto_stop: true, minutes: "60".into() };
                }
            }
            jobs::JobState::Done(Err(e)) => {
                let label = self.admin_task.take().map(|t| t.label).unwrap_or_default();
                self.error = Some(format!("{label} failed: {e}"));
            }
            jobs::JobState::Lost => {
                let label = self.admin_task.take().map(|t| t.label).unwrap_or_default();
                self.error = Some(format!("{label} stopped unexpectedly"));
            }
        }
    }

    // --- Rendering ----------------------------------------------------------

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let triggered = |action: Action, ctx: &egui::Context, map: &Keymap| {
            consume_shortcut_physical(ctx, &map.get(action))
        };
        if triggered(Action::NewShell, ctx, &self.keymap) {
            self.open_local_shell(ctx);
        }
        if triggered(Action::CloseTab, ctx, &self.keymap) && !self.tabs.is_empty() {
            self.request_close_tab(self.active);
        }
        if !self.tabs.is_empty() {
            let n = self.tabs.len();
            if triggered(Action::NextTab, ctx, &self.keymap) {
                self.active = (self.active + 1) % n;
            }
            if triggered(Action::PrevTab, ctx, &self.keymap) {
                self.active = (self.active + n - 1) % n;
            }
        }
        // In tmux, split/broadcast keybinds drive tmux itself, matching the
        // toolbar buttons, so keys and buttons never disagree.
        if triggered(Action::SplitRight, ctx, &self.keymap) {
            if self.active_tmux_session().is_some() {
                self.tmux_split(SplitDir::Horizontal);
            } else {
                self.split_active_pane(SplitDir::Horizontal, ctx);
            }
        }
        if triggered(Action::SplitDown, ctx, &self.keymap) {
            if self.active_tmux_session().is_some() {
                self.tmux_split(SplitDir::Vertical);
            } else {
                self.split_active_pane(SplitDir::Vertical, ctx);
            }
        }
        if triggered(Action::ClosePane, ctx, &self.keymap) {
            self.close_active_pane();
        }
        if triggered(Action::ToggleBroadcast, ctx, &self.keymap) {
            if let Some((tab_id, _, _)) = self.active_tmux_session() {
                let on = !self.tabs.iter().find(|t| t.id == tab_id).is_some_and(|t| t.tmux_sync);
                self.tmux_set_sync(on);
            } else {
                self.broadcast = !self.broadcast;
            }
        }
        if triggered(Action::Find, ctx, &self.keymap) {
            match &self.find {
                Some(_) => self.find = None,
                None => self.find = Some(FindState { just_opened: true, ..Default::default() }),
            }
        }
        if triggered(Action::BaudUp, ctx, &self.keymap) {
            self.adjust_baud(1);
        }
        if triggered(Action::BaudDown, ctx, &self.keymap) {
            self.adjust_baud(-1);
        }
        if triggered(Action::ViewSessions, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Sessions, ctx);
        }
        if triggered(Action::ViewFiles, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Files, ctx);
        }
        if triggered(Action::ViewMacros, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Macros, ctx);
        }
        if triggered(Action::ViewTools, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Tools, ctx);
        }
        if triggered(Action::ViewVault, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Vault, ctx);
        }
        if triggered(Action::ViewTmux, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Tmux, ctx);
        }
        if triggered(Action::ViewSettings, ctx, &self.keymap) {
            self.switch_pane(SidebarView::Settings, ctx);
        }
        if triggered(Action::SaveTab, ctx, &self.keymap) {
            self.save_active_tab();
        }
        // F11 toggles window fullscreen (read the current state and flip it).
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::F11)) {
            let fs = ctx.input(|i| i.viewport().fullscreen.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(!fs));
        }
        if triggered(Action::FontSizeUp, ctx, &self.keymap) {
            self.nudge_active_font_size(1.0);
        }
        if triggered(Action::FontSizeDown, ctx, &self.keymap) {
            self.nudge_active_font_size(-1.0);
        }
        if triggered(Action::FontSizeReset, ctx, &self.keymap) {
            self.set_active_font_size(self.settings.terminal_font_size);
        }
        // Macro shortcuts fire only while a terminal tab owns the keyboard.
        self.handle_macro_keybinds(ctx);
    }

    /// Switches the left pane to `view` and focuses its input: the sessions tree
    /// (for arrow-key navigation) for Sessions, or the pane's filter box for the
    /// others. Expands the pane if it was collapsed.
    fn switch_pane(&mut self, view: SidebarView, ctx: &egui::Context) {
        self.sidebar_view = view;
        self.sidebar_collapsed = false;
        if view == SidebarView::Sessions {
            self.focus_tree(ctx);
            self.ensure_tree_cursor(ctx);
        } else {
            self.focus_filter = true;
        }
        if view == SidebarView::Tmux {
            // Fetch a current list the moment the pane opens, rather than waiting
            // for the first auto-poll tick.
            self.refresh_tmux_local();
        }
    }

    /// Re-reads the local tmux session list, caching the result (or the error)
    /// for the tmux pane. Detects the `tmux` binary once and remembers the
    /// outcome. Cheap enough to call on a short interval.
    /// Starts a background refresh of the local tmux session list (detecting
    /// tmux first if not yet known). The result is folded in by
    /// [`Self::poll_tmux_local`].
    fn refresh_tmux_local(&mut self) {
        // Counts as a refresh now, so the auto-poll doesn't re-fire meanwhile.
        self.tmux_last_refresh = Some(std::time::Instant::now());
        if self.tmux_local_job.is_some() {
            self.tmux_local_again = true;
            return;
        }
        let detect = self.tmux_version.is_none();
        let known_missing = matches!(self.tmux_version, Some(None));
        self.tmux_local_job = Some(jobs::spawn_job(move || {
            let version = detect.then(wazowski_core::tmux::detect_local);
            // No tmux binary → nothing to list; the pane shows an install hint.
            let missing = known_missing || matches!(version, Some(None));
            let list = if missing {
                Ok(Vec::new())
            } else {
                wazowski_core::tmux::local_sessions().map_err(|e| e.to_string())
            };
            (version, list)
        }));
    }

    /// Folds in a finished local tmux refresh.
    fn poll_tmux_local(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.tmux_local_job else { return };
        let Some((version, list)) = job.poll() else {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
            return;
        };
        self.tmux_local_job = None;
        if let Some(version) = version {
            self.tmux_version = Some(version);
        }
        match list {
            Ok(sessions) => {
                self.tmux_local = sessions;
                self.tmux_local_err = None;
            }
            Err(e) => {
                self.tmux_local.clear();
                self.tmux_local_err = Some(e);
            }
        }
        if std::mem::take(&mut self.tmux_local_again) {
            self.refresh_tmux_local();
        }
    }

    /// Opens a terminal tab attached to a local tmux session. Detaching (or the
    /// session ending) exits `tmux attach`, so the tab auto-closes like a shell
    /// while the tmux session itself lives on.
    fn open_tmux_attach(&mut self, name: &str, ctx: &egui::Context) {
        // Already open in a tab? Just switch to it (a no-op if it's the active
        // tab — clicking the session you're already in does nothing).
        if let Some(i) = self
            .tabs
            .iter()
            .position(|t| t.tmux_attached.as_deref() == Some(name))
        {
            self.active = i;
            return;
        }
        let size = TermSize::default();
        let repaint = ctx.clone();
        let args = wazowski_core::tmux::attach_args(name);
        match LocalPty::spawn_program(size, "tmux", &args, move || repaint.request_repaint()) {
            Ok((pty, output)) => {
                let terminal = Terminal::new(Box::new(pty), output, size);
                let panes = Panes::new(Box::new(terminal));
                self.push_tab(
                    format!("tmux: {name}"),
                    TabContent::Terminal(Box::new(panes)),
                    None,
                );
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.restart = Some(RestartKind::Shell);
                    tab.tmux_attached = Some(name.to_owned());
                }
            }
            Err(e) => self.error = Some(format!("Could not attach to tmux session: {e:#}")),
        }
    }

    /// If the active tab is a connected SSH terminal, returns its id, a display
    /// name for it, and a cloned exec handle for running tmux commands on that
    /// host. The display name is the tab's friendly label (the saved-session
    /// name / hostname), falling back to the raw connect host (an IP) when
    /// there's nothing friendlier.
    fn active_ssh_exec(&self) -> Option<(u64, String, Exec)> {
        let tab = self.tabs.get(self.active)?;
        if !matches!(tab.content, TabContent::Terminal(_)) {
            return None;
        }
        let exec = tab.exec.clone()?;
        let host = if !tab.label.trim().is_empty() {
            tab.label.clone()
        } else {
            match &tab.restart {
                Some(RestartKind::Ssh(p)) => p.host.clone(),
                _ => String::new(),
            }
        };
        Some((tab.id, host, exec))
    }

    /// Kicks off a background listing of the active SSH tab's tmux sessions.
    /// Resets the cache when the active SSH tab changes, and never piles up more
    /// than one in-flight listing.
    fn refresh_tmux_remote(&mut self) {
        let Some((tab_id, host, exec)) = self.active_ssh_exec() else {
            // No SSH tab active: forget any previous host's cache.
            self.tmux_remote.clear();
            self.tmux_remote_err = None;
            self.tmux_remote_tab = None;
            self.tmux_remote_host = None;
            self.tmux_remote_last = None;
            return;
        };
        if self.tmux_remote_tab != Some(tab_id) {
            // Switched to a different SSH tab — drop the old host's sessions.
            self.tmux_remote.clear();
            self.tmux_remote_err = None;
        }
        self.tmux_remote_tab = Some(tab_id);
        self.tmux_remote_host = Some(host);
        self.tmux_remote_last = Some(std::time::Instant::now());
        if self.tmux_remote_job.is_some() {
            return; // A listing is already running.
        }
        let cmd = wazowski_core::tmux::remote_list_command();
        self.tmux_remote_job = Some(jobs::spawn_job(move || match exec.run(&cmd) {
            Ok(o) => wazowski_core::tmux::interpret_list(&o.stdout, &o.stderr, o.exit),
            Err(e) => Err(e),
        }));
    }

    /// Polls the in-flight remote listing and action jobs, folding their results
    /// into the cache. Called each frame while the tmux pane is visible.
    fn poll_tmux_remote(&mut self) {
        if let Some(job) = &self.tmux_remote_job
            && let Some(result) = job.poll()
        {
            self.tmux_remote_job = None;
            match result {
                Ok(sessions) => {
                    self.tmux_remote = sessions;
                    self.tmux_remote_err = None;
                }
                Err(e) => {
                    self.tmux_remote.clear();
                    self.tmux_remote_err = Some(e);
                }
            }
        }
        if let Some(job) = &self.tmux_remote_action
            && let Some(result) = job.poll()
        {
            self.tmux_remote_action = None;
            match result {
                Err(e) => {
                    self.error = Some(format!("tmux: {e}"));
                    // The create failed — don't try to attach to it.
                    self.tmux_attach_after_create = None;
                }
                Ok(()) => {
                    // "New session" with switch-to-it ticked: now that it exists,
                    // attach to it (which detaches any current session first).
                    if let Some(name) = self.tmux_attach_after_create.take() {
                        self.attach_tmux_remote(&name);
                    }
                }
            }
            // Re-list now so the change shows without waiting for the next tick.
            self.tmux_remote_last = None;
        }
    }

    /// Runs a one-shot tmux command on the active SSH tab's host in the
    /// background. Returns false if no SSH tab is active.
    fn start_remote_tmux_cmd(&mut self, cmd: String) -> bool {
        let Some((_, _, exec)) = self.active_ssh_exec() else {
            return false;
        };
        self.tmux_remote_action = Some(jobs::spawn_job(move || match exec.run(&cmd) {
            Ok(o) if o.exit == 0 => Ok(()),
            Ok(o) => {
                let msg = o.stderr.trim();
                Err(if msg.is_empty() {
                    format!("command exited with status {}", o.exit)
                } else {
                    msg.to_string()
                })
            }
            Err(e) => Err(e),
        }));
        true
    }

    /// Attaches to a remote tmux session over the active SSH tab's shell.
    ///
    /// - Clicking the session the shell is already in does nothing.
    /// - If the shell is in a full-screen view (an attached tmux client — its
    ///   alternate screen — or an editor), we never type a command into it: we
    ///   detach our client first (a prefix + `d` keystroke, the only input ever
    ///   sent while attached, which drops only our own client) and attach to the
    ///   new session once the shell is *confirmed* back at a prompt (see
    ///   [`poll_tmux_attach_pending`]). The live screen state is used, not just
    ///   our own tracking, so this is right even for a session we didn't open.
    /// - Otherwise, at a shell prompt, it types a plain `tmux attach`.
    fn attach_tmux_remote(&mut self, name: &str) {
        let Some((tab_id, _, exec)) = self.active_ssh_exec() else { return };
        // A detach/switch is already in flight — let it finish first.
        if self.tmux_detach_job.is_some() || self.tmux_attach_pending.is_some() {
            return;
        }
        // Already in this session — leave the shell alone.
        let current = self
            .tabs
            .get(self.active)
            .and_then(|t| t.tmux_attached.as_deref());
        if current == Some(name) {
            return;
        }
        if self.tab_in_alt_screen(tab_id) == Some(true) {
            // In a full-screen view: detach first, then attach once confirmed
            // back. Never type a command into the alternate screen.
            self.start_tmux_detach(tab_id, exec, Some(name.to_owned()));
            return;
        }
        // At a shell prompt — safe to type a plain attach.
        if self.paste_shell_command(tab_id, &wazowski_core::tmux::remote_attach_command(name))
            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
        {
            tab.tmux_attached = Some(name.to_owned());
        }
    }

    /// Detaches the active SSH tab's shell from tmux (back to the plain login
    /// shell), so clicking the host returns you to the real SSH session. Only
    /// acts when the tab is actually in tmux's full-screen (alternate-screen)
    /// view; otherwise there's nothing to detach, so it just surfaces the shell
    /// tab rather than sending a stray keystroke. The detach itself is a
    /// prefix + `d` chord — see [`start_tmux_detach`].
    fn detach_tmux_remote(&mut self) {
        let Some((tab_id, _, exec)) = self.active_ssh_exec() else { return };
        // A detach/switch is already in flight — let it finish first.
        if self.tmux_detach_job.is_some() || self.tmux_attach_pending.is_some() {
            return;
        }
        if self.tab_in_alt_screen(tab_id) != Some(true) {
            // Not in a full-screen view — nothing to detach. Surface the tab and
            // keep our tracking honest.
            if let Some(i) = self.tabs.iter().position(|t| t.id == tab_id) {
                self.active = i;
            }
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.tmux_attached = None;
            }
            return;
        }
        self.start_tmux_detach(tab_id, exec, None);
    }

    /// Kicks off the async tmux-prefix query a detach needs, and brings the SSH
    /// tab to the front so the shell you drop into is visible. Detaches **only
    /// this client**: rather than running `detach-client` (which, as a command,
    /// can drop every attached client), the prefix is read from the host and
    /// then [`poll_tmux_detach`] sends the prefix + `d` keystroke — the same
    /// thing you'd type by hand. When `next` is set the detach is a switch, and
    /// that session is attached once the detach lands.
    fn start_tmux_detach(&mut self, tab_id: u64, exec: Exec, next: Option<String>) {
        if let Some(i) = self.tabs.iter().position(|t| t.id == tab_id) {
            self.active = i;
        }
        let cmd = wazowski_core::tmux::remote_prefix_query_command();
        self.tmux_detach_job = Some((tab_id, jobs::spawn_job(move || exec.run(&cmd)), next));
    }

    /// Finishes a pending detach once its prefix query returns: sends the
    /// `prefix` then `d` keystroke to the target tab, falling back to the default
    /// prefix if the query failed. If the detach was a switch, schedules the
    /// follow-up `tmux attach` for just after the terminal hand-off settles.
    fn poll_tmux_detach(&mut self) {
        let Some((tab_id, job, _)) = self.tmux_detach_job.as_ref() else { return };
        let Some(result) = job.poll() else { return };
        let tab_id = *tab_id;
        let next = self.tmux_detach_job.take().and_then(|(_, _, n)| n);
        let out = result.map(|o| o.stdout).unwrap_or_default(); // unreachable → default C-b
        let prefix = wazowski_core::tmux::prefix_control_byte(&out);
        self.paste_into_tab(tab_id, &[prefix, b'd']);
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.tmux_attached = None;
        }
        if let Some(name) = next {
            // Don't type the attach yet: wait until we can confirm the shell is
            // actually back (see poll_tmux_attach_pending), so the command can't
            // land in a session you were only observing. Record whether we're in
            // tmux's alternate screen now, which is how we'll know it detached.
            let alt_at_start = self.tab_in_alt_screen(tab_id).unwrap_or(false);
            self.tmux_attach_pending = Some(TmuxAttachPending {
                tab_id,
                name,
                alt_at_start,
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(3),
            });
        }
    }

    /// Finishes a switch once its detach is *confirmed*: types `tmux attach` only
    /// after the tab has left tmux's alternate screen (so it's back at the real
    /// shell), never into a session you might only be observing. If it can't be
    /// confirmed before the deadline, it types nothing and says so.
    fn poll_tmux_attach_pending(&mut self) {
        let Some(p) = self.tmux_attach_pending.as_ref() else { return };
        let tab_id = p.tab_id;
        let alt_at_start = p.alt_at_start;
        let deadline = p.deadline;
        // Confirm we're back at the shell. Normal case: the tab has left tmux's
        // alternate screen. If tmux wasn't using it, fall back to its message.
        let confirmed = if alt_at_start {
            self.tab_in_alt_screen(tab_id) == Some(false)
        } else {
            self.tab_screen_text(tab_id)
                .is_some_and(|s| s.contains("[detached"))
        };
        if confirmed {
            let name = self.tmux_attach_pending.take().expect("pending").name;
            // paste_shell_command re-checks we're at a shell prompt — upholding
            // the invariant that a command is never typed into the alt screen.
            if self.paste_shell_command(tab_id, &wazowski_core::tmux::remote_attach_command(&name))
                && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
            {
                tab.tmux_attached = Some(name);
            }
        } else if std::time::Instant::now() >= deadline {
            // Fail safe: couldn't confirm the detach, so don't type into a
            // possibly-observed session — tell the user to attach by hand.
            let name = self.tmux_attach_pending.take().expect("pending").name;
            self.error = Some(format!(
                "Detached from tmux, but couldn't confirm the shell was back \
                 before attaching, so nothing was typed. Run `tmux attach -t \
                 {name}` in the SSH tab to open that session."
            ));
        }
    }

    /// Whether the focused pane of the tab with `id` is showing the alternate
    /// screen (e.g. an attached tmux client). `None` if it isn't a terminal tab.
    fn tab_in_alt_screen(&self, id: u64) -> Option<bool> {
        let tab = self.tabs.iter().find(|t| t.id == id)?;
        let TabContent::Terminal(panes) = &tab.content else {
            return None;
        };
        Some(panes.get(panes.focused_id())?.in_alt_screen())
    }

    /// The visible text of the focused pane of the tab with `id`, if it's a
    /// terminal tab.
    fn tab_screen_text(&self, id: u64) -> Option<String> {
        let tab = self.tabs.iter().find(|t| t.id == id)?;
        let TabContent::Terminal(panes) = &tab.content else {
            return None;
        };
        Some(panes.get(panes.focused_id())?.screen_text())
    }

    /// Types a command line (a trailing newline is added) into the focused pane
    /// of tab `id`, but **only while that pane is at a shell prompt** — never
    /// while it's in the alternate screen (an attached tmux client, or any
    /// full-screen program). This is the safety invariant for remote tmux: the
    /// only input ever injected while attached is a prefix-key chord; every typed
    /// command waits until we're confirmed back at the shell. Returns true only
    /// if it was actually sent.
    fn paste_shell_command(&mut self, id: u64, cmd: &str) -> bool {
        if self.tab_in_alt_screen(id) != Some(false) {
            return false; // in a full-screen view (or not a terminal) — refuse.
        }
        let line = format!("{cmd}\n");
        self.paste_into_tab(id, line.as_bytes())
    }

    /// If the active tab is genuinely inside a tmux session — attached (our
    /// tracking) *and* still in the alternate screen (tmux owns it while
    /// attached) — returns its (tab id, session name, is-remote). This combines
    /// the live screen state with our tracking so it's never true for a plain
    /// editor with no tmux. Remote tabs drive tmux over the SSH exec side
    /// channel; local tabs over a local command.
    fn active_tmux_session(&self) -> Option<(u64, String, bool)> {
        let tab = self.tabs.get(self.active)?;
        let name = tab.tmux_attached.clone()?;
        if self.tab_in_alt_screen(tab.id) != Some(true) {
            return None;
        }
        Some((tab.id, name, tab.exec.is_some()))
    }

    /// Splits the current window of the active tmux session, via a tmux command
    /// on the side channel (SSH exec for remote, a local command for local) — no
    /// keys are typed into the session. Drives the split buttons while attached.
    fn tmux_split(&mut self, dir: SplitDir) {
        let Some((_, name, remote)) = self.active_tmux_session() else { return };
        let horizontal = matches!(dir, SplitDir::Horizontal);
        if remote {
            let cmd = wazowski_core::tmux::remote_split_command(&name, horizontal);
            self.start_remote_tmux_cmd(cmd);
        } else if let Err(e) = wazowski_core::tmux::local_split(&name, horizontal) {
            self.error = Some(format!("tmux: {e}"));
        }
    }

    /// Turns `synchronize-panes` on or off for the active tmux session's window
    /// (via a side-channel command — not typed into the session). This is the one
    /// tmux action that mirrors typed input across panes; the broadcast button
    /// drives it while you're attached to tmux.
    fn tmux_set_sync(&mut self, on: bool) {
        let Some((tab_id, name, remote)) = self.active_tmux_session() else { return };
        let ok = if remote {
            let cmd = wazowski_core::tmux::remote_sync_panes_command(&name, on);
            self.start_remote_tmux_cmd(cmd)
        } else {
            match wazowski_core::tmux::local_sync_panes(&name, on) {
                Ok(()) => true,
                Err(e) => {
                    self.error = Some(format!("tmux: {e}"));
                    false
                }
            }
        };
        if ok
            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
        {
            tab.tmux_sync = on;
        }
    }

    /// Sends a tmux prefix chord — the prefix key followed by `key` — to the
    /// active tmux session's client (e.g. `key = b'c'` for prefix + c, a new
    /// window). This is the sole category of input allowed while attached, and it
    /// goes only to our own client. The prefix is cached per tab; the first use
    /// on a remote host queries it so a remapped prefix (e.g. `C-a`) still works.
    fn send_tmux_chord(&mut self, key: u8) {
        let Some((tab_id, _, remote)) = self.active_tmux_session() else { return };
        if let Some(prefix) = self.tabs.iter().find(|t| t.id == tab_id).and_then(|t| t.tmux_prefix) {
            self.paste_into_tab(tab_id, &[prefix, key]);
            return;
        }
        if remote {
            // Query the prefix once, then send (and cache) when it returns.
            if self.tmux_chord_job.is_some() {
                return; // a query is already in flight
            }
            let Some((_, _, exec)) = self.active_ssh_exec() else { return };
            let cmd = wazowski_core::tmux::remote_prefix_query_command();
            self.tmux_chord_job = Some((tab_id, key, jobs::spawn_job(move || exec.run(&cmd))));
        } else {
            // Local: the query is a fast local command — run it inline.
            let prefix = wazowski_core::tmux::local_prefix()
                .map(|s| wazowski_core::tmux::prefix_control_byte(&s))
                .unwrap_or(0x02);
            if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                tab.tmux_prefix = Some(prefix);
            }
            self.paste_into_tab(tab_id, &[prefix, key]);
        }
    }

    /// Completes a pending prefix chord once its remote prefix query returns:
    /// caches the prefix on the tab and sends the prefix + key chord.
    fn poll_tmux_chord(&mut self) {
        let Some((tab_id, key, job)) = self.tmux_chord_job.as_ref() else { return };
        let Some(result) = job.poll() else { return };
        let (tab_id, key) = (*tab_id, *key);
        self.tmux_chord_job = None;
        let out = result.map(|o| o.stdout).unwrap_or_default();
        let prefix = wazowski_core::tmux::prefix_control_byte(&out);
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.tmux_prefix = Some(prefix);
        }
        self.paste_into_tab(tab_id, &[prefix, key]);
    }

    /// Keeps the active terminal tab's tmux state honest without the user having
    /// to trigger it: when the tab is in the alternate screen but we don't know
    /// which session it's in, it asks the host which session the connection is
    /// attached to (once per alternate-screen episode). This makes a `.bashrc`
    /// that auto-attaches to tmux on login light up the tmux controls on its own.
    /// A result means it really is tmux (not a plain full-screen editor); no
    /// attached client means it isn't, so the controls stay off.
    fn reconcile_tmux_state(&mut self) {
        // Don't interfere while an explicit tmux op (detach/switch) is mid-flight,
        // or while a discovery query is already running.
        if self.tmux_detach_job.is_some()
            || self.tmux_attach_pending.is_some()
            || self.tmux_discover_job.is_some()
        {
            return;
        }
        let Some(tab) = self.tabs.get(self.active) else { return };
        if !matches!(tab.content, TabContent::Terminal(_)) {
            return;
        }
        let tab_id = tab.id;
        match self.tab_in_alt_screen(tab_id) {
            // Back at the shell — allow a fresh check next time a full-screen view
            // appears. (The session name is left as-is; it's only ever read while
            // the alternate screen is active, so a stale value is harmless.)
            Some(false) => {
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    t.tmux_checked = false;
                }
            }
            // In a full-screen view we haven't identified yet: find out whether
            // it's tmux, and which session.
            Some(true) => {
                let unchecked = self
                    .tabs
                    .iter()
                    .find(|t| t.id == tab_id)
                    .is_some_and(|t| !t.tmux_checked);
                if !unchecked {
                    return;
                }
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                    t.tmux_checked = true;
                }
                if let Some((_, _, exec)) = self.active_ssh_exec() {
                    let cmd = wazowski_core::tmux::remote_list_clients_command();
                    self.tmux_discover_job =
                        Some((tab_id, jobs::spawn_job(move || exec.run(&cmd))));
                } else {
                    // Local tmux tab: the query is a quick local command.
                    let found = wazowski_core::tmux::local_attached_session();
                    self.adopt_or_clear_tmux_session(tab_id, found);
                }
            }
            None => {}
        }
    }

    /// Completes a pending discovery: adopts the found session (or clears it when
    /// nothing is attached, i.e. a full-screen app that isn't tmux).
    fn poll_tmux_discover(&mut self) {
        let Some((tab_id, job)) = self.tmux_discover_job.as_ref() else { return };
        let Some(result) = job.poll() else { return };
        let tab_id = *tab_id;
        self.tmux_discover_job = None;
        // Ignore a stale result if the tab has since left the alternate screen.
        if self.tab_in_alt_screen(tab_id) != Some(true) {
            return;
        }
        let found = result.ok().and_then(|o| wazowski_core::tmux::newest_client_session(&o.stdout));
        self.adopt_or_clear_tmux_session(tab_id, found);
    }

    /// Sets (or clears) a tab's known tmux session from a discovery result.
    fn adopt_or_clear_tmux_session(&mut self, tab_id: u64, session: Option<String>) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.tmux_attached = session;
        }
    }

    /// Saves the active tab: a terminal's scrollback output, or an RDP/VNC tab's
    /// current frame as a screenshot. Both prompt for a destination. A no-op for
    /// any other tab (or none).
    fn save_active_tab(&mut self) {
        match self.tabs.get(self.active).map(|t| &t.content) {
            Some(TabContent::Terminal(_)) => self.save_tab_output(self.active),
            Some(TabContent::Remote(_)) => self.remote_screenshot(),
            _ => {}
        }
    }

    /// Ensures the sessions tree shows a keyboard cursor when nothing is selected,
    /// so focusing the pane highlights where arrow-key navigation will start.
    /// Leaves any existing (possibly multi-item) selection alone.
    fn ensure_tree_cursor(&mut self, ctx: &egui::Context) {
        // Keep an existing selection but scroll it into view (visible feedback);
        // otherwise select the first item so focusing the pane always shows where
        // arrow navigation will start.
        if self.sel_store.is_some() && (!self.sel_ids.is_empty() || !self.sel_folders.is_empty()) {
            self.scroll_to_selected = true;
            return;
        }
        let store = self.first_nav_store(ctx);
        if let Some(first) = self.nav_items(ctx, &store).first().cloned() {
            self.set_cursor(&store, &first);
        }
    }

    /// Runs a macro whose shortcut is pressed — but only while keyboard focus is
    /// in a terminal tab (no dialog open, not typing in a filter/field, and the
    /// sessions tree doesn't hold focus), so a macro bind never clashes with
    /// typing elsewhere in the app.
    fn handle_macro_keybinds(&mut self, ctx: &egui::Context) {
        if !matches!(self.dialog, Dialog::None) {
            return;
        }
        let in_terminal = !self.tree_focus
            && !ctx.text_edit_focused()
            && matches!(
                self.tabs.get(self.active).map(|t| &t.content),
                Some(TabContent::Terminal(_))
            );
        if !in_terminal {
            return;
        }
        let mut fire: Option<usize> = None;
        for (i, m) in self.macros.macros.iter().enumerate() {
            let Some(sc) = m.shortcut.as_deref().and_then(parse_shortcut) else { continue };
            if consume_shortcut_physical(ctx, &sc) {
                fire = Some(i);
                break;
            }
        }
        if let Some(i) = fire {
            self.start_macro(i, MacroTarget::ActivePane);
        }
    }

    /// The custom window title bar (native decorations are off): app-icon menu,
    /// title, theme toggle, and window controls. Dragging it moves the window.
    /// Draw invisible grab strips along the window border so a borderless
    /// (undecorated) window can still be resized by dragging its edges/corners.
    /// Each strip is its own foreground `Area` sitting over the border, showing
    /// the matching resize cursor and starting a native resize on drag.
    fn window_resize_handles(ctx: &egui::Context) {
        use egui::{
            Area, CursorIcon, Id, Order, Rect, ResizeDirection, Sense, ViewportCommand, pos2,
        };
        // No edge resizing while maximized/fullscreen — the OS owns the bounds.
        let fixed = ctx.input(|i| {
            i.viewport().maximized.unwrap_or(false) || i.viewport().fullscreen.unwrap_or(false)
        });
        if fixed {
            return;
        }
        let r = ctx.viewport_rect();
        const B: f32 = 6.0; // border grab thickness (corners are B×B)
        // (direction, grab rect, cursor). Edges stop short of the corners so the
        // corner squares win where they overlap.
        let handles = [
            (
                ResizeDirection::NorthWest,
                Rect::from_min_max(r.left_top(), pos2(r.left() + B, r.top() + B)),
                CursorIcon::ResizeNorthWest,
            ),
            (
                ResizeDirection::NorthEast,
                Rect::from_min_max(pos2(r.right() - B, r.top()), pos2(r.right(), r.top() + B)),
                CursorIcon::ResizeNorthEast,
            ),
            (
                ResizeDirection::SouthWest,
                Rect::from_min_max(pos2(r.left(), r.bottom() - B), pos2(r.left() + B, r.bottom())),
                CursorIcon::ResizeSouthWest,
            ),
            (
                ResizeDirection::SouthEast,
                Rect::from_min_max(pos2(r.right() - B, r.bottom() - B), r.right_bottom()),
                CursorIcon::ResizeSouthEast,
            ),
            (
                ResizeDirection::North,
                Rect::from_min_max(pos2(r.left() + B, r.top()), pos2(r.right() - B, r.top() + B)),
                CursorIcon::ResizeNorth,
            ),
            (
                ResizeDirection::South,
                Rect::from_min_max(
                    pos2(r.left() + B, r.bottom() - B),
                    pos2(r.right() - B, r.bottom()),
                ),
                CursorIcon::ResizeSouth,
            ),
            (
                ResizeDirection::West,
                Rect::from_min_max(pos2(r.left(), r.top() + B), pos2(r.left() + B, r.bottom() - B)),
                CursorIcon::ResizeWest,
            ),
            (
                ResizeDirection::East,
                Rect::from_min_max(
                    pos2(r.right() - B, r.top() + B),
                    pos2(r.right(), r.bottom() - B),
                ),
                CursorIcon::ResizeEast,
            ),
        ];
        for (i, (dir, rect, cursor)) in handles.into_iter().enumerate() {
            let resp = Area::new(Id::unique(("wz-resize", i)))
                .order(Order::Foreground)
                .fixed_pos(rect.min)
                .show(ctx, |ui| ui.allocate_response(rect.size(), Sense::drag()))
                .inner;
            if resp.hovered() || resp.dragged() {
                ctx.set_cursor_icon(cursor);
            }
            if resp.drag_started() {
                ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
            }
        }
    }

    /// Starts a "check for updates" worker and opens the update dialog.
    fn start_update_check(&mut self) {
        self.update_check =
            Some(crate::update::spawn_check(crate::update::current_version().to_owned()));
        self.update_check_is_startup = false;
        self.update_prompted = false;
        self.last_update_check = Some(std::time::Instant::now());
        self.dialog = Dialog::Update(UpdatePhase::Checking);
    }

    /// Whether the user chose "Ignore this version" for `version`.
    fn update_ignored(&self, version: &str) -> bool {
        self.settings.ignored_update_version.as_deref() == Some(version)
    }

    /// Polls the background update check / download workers and advances the UI.
    /// Drains output for every open terminal, on screen or not (the visible
    /// pane also processes as it draws; a second call is a cheap no-op). Without
    /// this, a background tab's output piles up unbounded and its session's
    /// exit goes unnoticed until the tab is shown.
    fn process_all_terminals(&mut self, ctx: &egui::Context) {
        for tab in &mut self.tabs {
            if let TabContent::Terminal(panes) = &mut tab.content {
                panes.for_each(|t| t.process(ctx));
            }
        }
    }

    fn poll_updates(&mut self, ctx: &egui::Context) {
        // Periodic quiet re-check, so an app left open for days still notices.
        if self.settings.auto_update_check && self.update_check.is_none() && self.update_apply.is_none() {
            let due = self
                .last_update_check
                .map(|t| t.elapsed() >= crate::update::CHECK_INTERVAL)
                .unwrap_or(true);
            if due {
                self.update_check =
                    Some(crate::update::spawn_check(crate::update::current_version().to_owned()));
                self.update_check_is_startup = false;
                self.last_update_check = Some(std::time::Instant::now());
            } else if let Some(t) = self.last_update_check {
                ctx.request_repaint_after(crate::update::CHECK_INTERVAL.saturating_sub(t.elapsed()));
            }
        }
        // The startup pop-up waits until no other dialog (e.g. vault unlock) is up.
        if self.update_popup_pending.is_some() && matches!(self.dialog, Dialog::None) {
            let rel = self.update_popup_pending.take().expect("checked above");
            self.dialog = Dialog::Update(UpdatePhase::Available(rel));
            self.update_prompted = true;
        }
        if let Some(check) = &self.update_check {
            // A worker that died without answering counts as a failed check, so a
            // user-started check can't hang on "Checking…".
            let outcome = match check.check() {
                jobs::JobState::Pending => None,
                jobs::JobState::Done(outcome) => Some(outcome),
                jobs::JobState::Lost => Some(crate::update::CheckOutcome::Error(
                    "the update check stopped unexpectedly".into(),
                )),
            };
            if let Some(outcome) = outcome {
                self.update_check = None;
                let user_initiated = matches!(self.dialog, Dialog::Update(UpdatePhase::Checking));
                let startup = std::mem::take(&mut self.update_check_is_startup);
                match outcome {
                    crate::update::CheckOutcome::Available(rel) => {
                        self.update_available = Some(rel.clone());
                        if user_initiated {
                            self.dialog = Dialog::Update(UpdatePhase::Available(rel));
                        } else if startup
                            && self.settings.update_alerts
                            && !self.update_ignored(&rel.version)
                        {
                            self.update_popup_pending = Some(rel);
                        }
                    }
                    crate::update::CheckOutcome::UpToDate => {
                        if user_initiated {
                            self.dialog = Dialog::Update(UpdatePhase::UpToDate);
                        }
                    }
                    // A silent startup check that errors is ignored; a user-started
                    // one shows the error.
                    crate::update::CheckOutcome::Error(e) => {
                        if user_initiated {
                            self.dialog = Dialog::Update(UpdatePhase::Error(e));
                        }
                    }
                }
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(400));
            }
        }
        if let Some(apply) = &self.update_apply {
            let outcome = match apply.check() {
                jobs::JobState::Pending => None,
                jobs::JobState::Done(outcome) => Some(outcome),
                jobs::JobState::Lost => Some(crate::update::ApplyOutcome::Error(
                    "the update stopped unexpectedly".into(),
                )),
            };
            if let Some(outcome) = outcome {
                self.update_apply = None;
                self.dialog = match outcome {
                    crate::update::ApplyOutcome::Done => Dialog::Update(UpdatePhase::Installed),
                    crate::update::ApplyOutcome::Error(e) => {
                        Dialog::Update(UpdatePhase::Error(e))
                    }
                };
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(400));
            }
        }
    }

    /// A transparent drag strip over the title bar, drawn above modals so the
    /// window can still be moved (and double-clicked to maximize) while a dialog
    /// box is open — the title bar's own buttons are inert behind the modal then.
    fn titlebar_drag_overlay(&self, ctx: &egui::Context) {
        use egui::{Area, Id, Order, Rect, Sense, ViewportCommand, pos2};
        let bar = self.titlebar_rect;
        if !bar.is_finite() || bar.width() <= 0.0 {
            return;
        }
        // Leave the top few pixels to the north resize grip.
        let strip = Rect::from_min_max(pos2(bar.left(), bar.top() + 6.0), bar.right_bottom());
        let resp = Area::new(Id::unique("wz-titlebar-drag"))
            .order(Order::Foreground)
            .fixed_pos(strip.min)
            .show(ctx, |ui| {
                ui.allocate_response(strip.size(), Sense::click_and_drag())
            })
            .inner;
        if resp.double_clicked() {
            let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(ViewportCommand::Maximized(!max));
        } else if resp.drag_started() {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
    }

    fn title_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut about = false;
        let mut quit = false;
        let mut toggle_max = false;
        let mut minimize = false;
        let mut pick_theme: Option<String> = None;
        let mut check_update = false;
        // The menu item for an available update, and the dot on the menu icon
        // (hidden for a version the user chose to ignore). Security updates are red.
        let can_self_update = self.install_kind.can_self_update();
        let update_label = self.update_available.as_ref().map(|r| {
            let text = match (r.security, can_self_update) {
                (true, true) => format!("⚠ Security update to v{}…", r.version),
                (true, false) => format!("⚠ Security update v{} available…", r.version),
                (false, true) => format!("⬆ Update to v{}…", r.version),
                // Package-managed installs update out-of-band; the dialog says how.
                (false, false) => format!("⬆ v{} available…", r.version),
            };
            (text, if r.security { UPDATE_SECURITY_COLOR } else { UPDATE_COLOR })
        });
        let update_dot = self
            .update_available
            .as_ref()
            .filter(|r| !self.update_ignored(&r.version))
            .map(|r| if r.security { UPDATE_SECURITY_COLOR } else { UPDATE_COLOR });

        let bar = ui.horizontal(|ui| {
            ui.set_height(28.0);
            ui.add_space(6.0);
            let app_menu = |ui: &mut egui::Ui,
                            about: &mut bool,
                            quit: &mut bool,
                            check_update: &mut bool,
                            update_label: &Option<(String, Color32)>| {
                ui.set_min_width(150.0);
                if ui.button("About Wazowski").clicked() {
                    *about = true;
                    ui.close();
                }
                ui.separator();
                match update_label {
                    Some((label, color)) => {
                        if ui
                            .button(RichText::new(label).color(*color))
                            .clicked()
                        {
                            *check_update = true;
                            ui.close();
                        }
                    }
                    None => {
                        if ui.button("Check for updates…").clicked() {
                            *check_update = true;
                            ui.close();
                        }
                    }
                }
                ui.separator();
                if ui.button("Quit").clicked() {
                    *quit = true;
                    ui.close();
                }
            };
            if let Some(tex) = &self.app_icon {
                let img = egui::Image::new(egui::load::SizedTexture::new(
                    tex.id(),
                    egui::vec2(18.0, 18.0),
                ));
                let resp = ui
                    .menu_image_button(img, |ui| {
                        app_menu(ui, &mut about, &mut quit, &mut check_update, &update_label)
                    })
                    .response;
                paint_update_dot(ui, resp.rect, update_dot);
                resp.on_hover_text(if update_dot.is_some() { "Menu — update available" } else { "Menu" });
            } else {
                let resp = ui
                    .menu_button(icons::LIST, |ui| {
                        app_menu(ui, &mut about, &mut quit, &mut check_update, &update_label)
                    })
                    .response;
                paint_update_dot(ui, resp.rect, update_dot);
            }
            ui.label(RichText::new("Wazowski").strong());

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button(icons::X).on_hover_text("Close").clicked() {
                    quit = true;
                }
                if ui.button(icons::SQUARE).on_hover_text("Maximize / restore").clicked() {
                    toggle_max = true;
                }
                if ui.button(icons::MINUS).on_hover_text("Minimize").clicked() {
                    minimize = true;
                }
                let current = self.theme.name.clone();
                ui.menu_button(icons::PALETTE, |ui| {
                    let builtins = crate::theme::builtins();
                    for t in builtins.iter().chain(&self.settings.custom_themes) {
                        if ui.radio(t.name == current, &t.name).clicked() {
                            pick_theme = Some(t.name.clone());
                            ui.close();
                        }
                    }
                    ui.separator();
                    if ui.button("Customize…").clicked() {
                        pick_theme = Some(String::new());
                        ui.close();
                    }
                })
                .response
                .on_hover_text("Theme");
            });
        });

        // Dragging the bar (or double-clicking it) moves/maximizes the window.
        let resp = bar.response.interact(egui::Sense::click_and_drag());
        if resp.double_clicked() {
            toggle_max = true;
        }
        if resp.drag_started() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        if about {
            self.dialog = Dialog::About;
        }
        if check_update {
            self.start_update_check();
        }
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if minimize {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        if toggle_max {
            let max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!max));
        }
        match pick_theme.as_deref() {
            // "Customize…": open Settings → Appearance.
            Some("") => {
                self.sidebar_view = SidebarView::Settings;
                self.sidebar_collapsed = false;
                self.settings_category = SettingsCategory::Appearance;
            }
            Some(name) => self.set_theme(ctx, name.to_owned()),
            None => {}
        }
    }

    /// Copies the vault file to a user-chosen location.
    fn backup_vault(&mut self) {
        if !Vault::exists(&self.vault_path) {
            self.error = Some("There is no vault to back up.".into());
            return;
        }
        let Some(dest) = rfd::FileDialog::new()
            .set_file_name("vault.enc.backup")
            .save_file()
        else {
            return;
        };
        if let Err(e) = std::fs::copy(&self.vault_path, &dest) {
            self.error = Some(format!("Backup failed: {e}"));
        }
    }

    /// Copies the vault into the backup folder with a timestamped name. Updates
    /// `last_backup` up front so an auto-backup won't retry every frame on error.
    fn run_vault_backup(&mut self, manual: bool) {
        if !Vault::exists(&self.vault_path) {
            if manual {
                self.error = Some("There is no vault to back up.".into());
            }
            return;
        }
        let dir = self.settings.backup_dir();
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.error = Some(format!("Could not create backup folder: {e}"));
            return;
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.settings.vault_backup.last_backup = Some(std::time::SystemTime::now());
        self.save_settings_or_report();
        let dest = dir.join(format!("vault-{stamp}.enc"));
        if let Err(e) = std::fs::copy(&self.vault_path, &dest) {
            self.error = Some(format!("Backup failed: {e}"));
        }
    }

    /// Renders the global settings page with a category rail on the left.
    fn render_settings(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut hl_changed = false;
        let mut backup_now = false;
        let mut extras_action: Option<ExtrasAction> = None;

        // The category is selected in the left pane; show its content here.
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(8.0);
            match self.settings_category {
                SettingsCategory::General => self.settings_general(ui, &mut changed),
                SettingsCategory::Appearance => self.settings_appearance(ui),
                SettingsCategory::Tabs => self.settings_tabs(ui, &mut changed),
                SettingsCategory::Vault => self.settings_vault(ui, &mut changed, &mut backup_now),
                SettingsCategory::Terminal => {
                    self.settings_terminal(ui, &mut changed, &mut hl_changed)
                }
                SettingsCategory::Keybindings => self.settings_keybindings(ui),
                SettingsCategory::Extras => self.settings_extras(ui, &mut extras_action),
                SettingsCategory::Backup => self.settings_backup(ui),
            }
        });

        if changed && let Err(e) = self.settings.save() {
            self.error = Some(format!("Could not save settings: {e:#}"));
        }
        if hl_changed {
            self.highlights.recompile();
            if let Err(e) = self.highlights.save() {
                self.error = Some(format!("Could not save highlights: {e:#}"));
            }
        }
        if backup_now {
            self.run_vault_backup(true);
        }
        match extras_action {
            Some(ExtrasAction::GrantLowPort) => {
                if let Some(cmd) = wazowski_servers::low_port_setcap_command() {
                    self.run_admin("Grant low-port permission".into(), cmd, None, true);
                }
                self.env_checks = None;
            }
            Some(ExtrasAction::InstallIperf) => {
                if let Some(cmd) = wazowski_servers::iperf_install_command() {
                    self.run_admin("Install iperf3".into(), cmd, None, false);
                }
                self.env_checks = None;
            }
            Some(ExtrasAction::InstallJq) => {
                if let Some(cmd) = wazowski_servers::jq_install_command() {
                    self.run_admin("Install jq".into(), cmd, None, false);
                }
                self.env_checks = None;
            }
            Some(ExtrasAction::InstallSmbclient) => {
                if let Some(cmd) = wazowski_servers::smbclient_install_command() {
                    self.run_admin("Install smbclient".into(), cmd, None, false);
                }
                self.env_checks = None;
            }
            Some(ExtrasAction::InstallGit) => {
                if let Some(cmd) = wazowski_servers::git_install_command() {
                    self.run_admin("Install git".into(), cmd, None, false);
                }
                self.env_checks = None;
            }
            Some(ExtrasAction::Recheck) => self.env_checks = None,
            None => {}
        }
    }

    fn settings_general(&mut self, ui: &mut egui::Ui, changed: &mut bool) {
        if ui
            .checkbox(&mut self.settings.allow_multiple_instances, "Allow multiple instances")
            .on_hover_text("Takes effect at the next launch")
            .changed()
        {
            *changed = true;
        }
        let mut shell_on_startup = matches!(self.settings.startup_tab, StartupTab::LocalShell);
        if ui
            .checkbox(&mut shell_on_startup, "Open a local shell on startup")
            .changed()
        {
            self.settings.startup_tab =
                if shell_on_startup { StartupTab::LocalShell } else { StartupTab::None };
            *changed = true;
        }
        if ui
            .checkbox(&mut self.settings.remember_window, "Remember window size and position")
            .on_hover_text(
                "On: reopen at the last size and position.\n\
                 Off (default): center on the main monitor at a standard size each launch.",
            )
            .changed()
        {
            *changed = true;
        }
        ui.horizontal(|ui| {
            ui.label("Open web GUI with:");
            egui::ComboBox::from_id_salt("web-scheme")
                .selected_text(self.settings.web_scheme.label())
                .show_ui(ui, |ui| {
                    for value in [WebScheme::Https, WebScheme::Http] {
                        if ui
                            .selectable_value(&mut self.settings.web_scheme, value, value.label())
                            .changed()
                        {
                            *changed = true;
                        }
                    }
                });
        })
        .response
        .on_hover_text("Scheme used by a session's right-click \"Open web GUI\" action");

        ui.horizontal(|ui| {
            ui.label("Interface scale:");
            let pct = (self.settings.ui_scale * 100.0).round() as i32;
            egui::ComboBox::from_id_salt("ui-scale")
                .selected_text(format!("{pct}%"))
                .show_ui(ui, |ui| {
                    for p in [75, 90, 100, 110, 125, 150, 175, 200] {
                        let v = p as f32 / 100.0;
                        if ui
                            .selectable_value(&mut self.settings.ui_scale, v, format!("{p}%"))
                            .changed()
                        {
                            *changed = true;
                            ui.ctx()
                                .set_zoom_factor(crate::settings::clamp_ui_scale(self.settings.ui_scale));
                        }
                    }
                });
        })
        .response
        .on_hover_text("Scales the whole interface — text, widgets and spacing. Applies immediately.");

        ui.add_space(12.0);
        ui.label(RichText::new("Updates").strong());
        if ui
            .checkbox(&mut self.settings.auto_update_check, "Check for updates automatically")
            .on_hover_text(
                "At startup and every 3 hours, ask GitHub whether a newer release is out. \
                 When off, Wazowski only checks when you pick \"Check for updates…\".",
            )
            .changed()
        {
            *changed = true;
        }
        ui.add_enabled_ui(self.settings.auto_update_check, |ui| {
            let mut no_alerts = !self.settings.update_alerts;
            if ui
                .checkbox(&mut no_alerts, "Do not alert for future versions")
                .on_hover_text(
                    "Don't pop up the update dialog at startup. A dot on the menu icon still \
                     shows when an update is out.",
                )
                .changed()
            {
                self.settings.update_alerts = !no_alerts;
                *changed = true;
            }
        });
        if let Some(v) = self.settings.ignored_update_version.clone() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Ignoring version {v}")).weak());
                if ui.small_button("Stop ignoring").clicked() {
                    self.settings.ignored_update_version = None;
                    *changed = true;
                }
            });
        }
    }

    fn settings_tabs(&mut self, ui: &mut egui::Ui, changed: &mut bool) {
        ui.horizontal(|ui| {
            ui.label("New tab opens:");
            let text = match self.settings.new_tab_placement {
                NewTabPlacement::Never => "At the far right",
                NewTabPlacement::WhenDuplicating => "Next to current when duplicating",
                NewTabPlacement::Always => "Always next to current",
            };
            egui::ComboBox::from_id_salt("new-tab-placement").selected_text(text).show_ui(ui, |ui| {
                for (value, label) in [
                    (NewTabPlacement::Never, "At the far right"),
                    (NewTabPlacement::WhenDuplicating, "Next to current when duplicating"),
                    (NewTabPlacement::Always, "Always next to current"),
                ] {
                    if ui
                        .selectable_value(&mut self.settings.new_tab_placement, value, label)
                        .changed()
                    {
                        *changed = true;
                    }
                }
            });
        });
        ui.add_space(6.0);
        if ui
            .checkbox(
                &mut self.settings.reuse_session_tab,
                "Switch to an open tab instead of reconnecting",
            )
            .on_hover_text(
                "When a saved session is already open in a tab, opening it again from \
                 the Sessions pane switches to that tab rather than starting a second \
                 connection.",
            )
            .changed()
        {
            *changed = true;
        }
        if ui
            .checkbox(&mut self.settings.confirm_close_others, "Confirm \"Close others\"")
            .on_hover_text("Ask before the tab menu's \"Close others\" closes the other tabs.")
            .changed()
        {
            *changed = true;
        }
        if ui
            .checkbox(&mut self.settings.confirm_close_live_tab, "Confirm closing a connected tab")
            .on_hover_text(
                "Ask before closing a tab whose session is still running. Tabs whose \
                 session has ended or disconnected always close right away.",
            )
            .changed()
        {
            *changed = true;
        }
    }

    fn settings_vault(&mut self, ui: &mut egui::Ui, changed: &mut bool, backup_now: &mut bool) {
        let vault_exists = Vault::exists(&self.vault_path);

        ui.label(RichText::new("Paste password").strong());
        if ui
            .checkbox(
                &mut self.settings.paste_password_enabled,
                "Enable \"Paste password\" in a tab's right-click menu",
            )
            .changed()
        {
            *changed = true;
        }
        ui.label(
            RichText::new(
                "Lets you type a vault password into a connected session from its tab menu. \
                 Always asks for the master password first.",
            )
            .weak(),
        );
        ui.add_space(10.0);

        // Create/unlock/import/back up/delete live in the Vault left-rail pane.
        // Keep the advanced secrets manager (SSH key generation) here.
        if matches!(self.vault, VaultState::Unlocked(_)) {
            ui.label(RichText::new("Advanced").strong());
            if ui
                .button("Manage secrets (advanced)…")
                .on_hover_text("Includes generating SSH key pairs")
                .clicked()
            {
                self.dialog = Dialog::VaultManager(VaultManagerState::default());
            }
            ui.add_space(10.0);
        }

        ui.label(RichText::new("Automatic vault backup").strong());
        if !vault_exists {
            ui.label(RichText::new("No vault exists yet.").weak());
        }
        if ui
            .checkbox(&mut self.settings.vault_backup.enabled, "Back up the vault automatically")
            .changed()
        {
            *changed = true;
        }
        ui.horizontal(|ui| {
            ui.label("Every");
            if ui
                .add(egui::DragValue::new(&mut self.settings.vault_backup.every_days).range(1..=365))
                .changed()
            {
                *changed = true;
            }
            ui.label("day(s)");
        });
        ui.horizontal(|ui| {
            ui.label("Folder:");
            ui.label(self.settings.backup_dir().display().to_string());
            if ui.button("Choose…").clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                self.settings.vault_backup.dir = Some(dir);
                *changed = true;
            }
            if ui.button("Open directory").clicked() {
                let dir = self.settings.backup_dir();
                if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| open::that(&dir)) {
                    self.error = Some(format!("Could not open the backup folder: {e}"));
                }
            }
        });
        if let Some(when) = self.settings.vault_backup.last_backup {
            ui.label(RichText::new(format!("Last backup: {}", time_ago(when))).weak());
        }
        if ui.add_enabled(vault_exists, egui::Button::new("Back up now")).clicked() {
            *backup_now = true;
        }
    }

    fn settings_terminal(&mut self, ui: &mut egui::Ui, changed: &mut bool, hl_changed: &mut bool) {
        ui.horizontal(|ui| {
            ui.label("Default font size:");
            if ui
                .add(egui::DragValue::new(&mut self.settings.terminal_font_size).range(8.0..=40.0))
                .on_hover_text("Also: Ctrl+scroll in a terminal, or Ctrl+= / Ctrl+- / Ctrl+0")
                .changed()
            {
                *changed = true;
            }
            ui.label("pt");
        });

        ui.add_space(10.0);
        ui.label(RichText::new("Highlights").strong());
        ui.label(
            RichText::new("Regex patterns colored in terminal output. Toggle, recolor, or edit any rule.")
                .weak(),
        );
        let mut remove: Option<usize> = None;
        for (i, rule) in self.highlights.rules.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                if ui
                    .checkbox(&mut rule.enabled, "")
                    .on_hover_text("Enable or disable this highlight rule")
                    .changed()
                {
                    *hl_changed = true;
                }
                if ui.button(icons::X).on_hover_text("Delete rule").clicked() {
                    remove = Some(i);
                }
                if ui.color_edit_button_srgb(&mut rule.color).changed() {
                    *hl_changed = true;
                }
                let valid = HighlightStore::is_valid(&rule.pattern);
                let edit = egui::TextEdit::singleline(&mut rule.pattern)
                    .desired_width(ui.available_width())
                    .hint_text("regex, e.g. .*error.*")
                    .text_color_opt((!valid).then_some(Color32::from_rgb(230, 80, 80)));
                if ui.add(edit).on_hover_text("Regex pattern (red text = invalid)").changed() {
                    *hl_changed = true;
                }
            });
        }
        ui.horizontal(|ui| {
            if ui.button("Add rule").clicked() {
                self.highlights.rules.push(HighlightRule {
                    pattern: String::new(),
                    color: [200, 200, 120],
                    enabled: true,
                });
                *hl_changed = true;
            }
            if ui
                .button("Restore defaults")
                .on_hover_text("Replace with the built-in rules")
                .clicked()
            {
                self.highlights.rules = crate::highlights::default_rules();
                *hl_changed = true;
            }
        });
        if let Some(i) = remove {
            self.highlights.rules.remove(i);
            *hl_changed = true;
        }
    }

    fn settings_extras(&mut self, ui: &mut egui::Ui, action: &mut Option<ExtrasAction>) {
        if self.env_checks.is_none() {
            self.env_checks = Some(compute_env_checks());
        }
        let checks = self.env_checks.clone().unwrap_or_default();
        ui.label(RichText::new("Environment").strong());
        ui.label(RichText::new("Checks for optional tools and permissions Wazowski can use.").weak());
        ui.add_space(6.0);

        // macOS has no built-in package manager, so the Install buttons below rely
        // on Homebrew. If none is present, guide the user to install it.
        if cfg!(target_os = "macos") && !wazowski_servers::has_package_manager() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("The Install buttons below use Homebrew, which isn't installed.")
                        .color(ui.visuals().warn_fg_color),
                );
                if ui.button("Get Homebrew…").clicked() {
                    let _ = open::that_detached("https://brew.sh");
                }
            });
            ui.label(
                RichText::new(
                    "Or run this in a terminal, then re-check:  /bin/bash -c \"$(curl -fsSL \
                     https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"",
                )
                .weak()
                .monospace(),
            );
            ui.add_space(6.0);
        }

        let status = |ui: &mut egui::Ui, label: &str, ok: bool| {
            let (mark, color) = if ok {
                ("✔", Color32::from_rgb(120, 200, 120))
            } else {
                ("✘", Color32::from_rgb(230, 120, 120))
            };
            ui.label(RichText::new(mark).color(color));
            ui.label(label);
        };

        egui::Grid::new("extras-checks").num_columns(3).spacing([8.0, 6.0]).show(ui, |ui| {
            // Low-port permission (Linux).
            if let Some(granted) = checks.low_port {
                status(ui, "Low-port permission (bind < 1024)", granted);
                // Exactly one widget per cell: a shown-but-unclicked button must
                // not also add an empty label (that pushed the row out of line).
                if !granted && wazowski_servers::low_port_setcap_command().is_some() {
                    if ui.button("Grant").clicked() {
                        *action = Some(ExtrasAction::GrantLowPort);
                    }
                } else {
                    ui.label("");
                }
                ui.end_row();
            }
            // iperf3.
            status(ui, "iperf3 (bandwidth server)", checks.iperf3);
            if checks.iperf3 {
                ui.label("");
            } else if wazowski_servers::iperf_install_command().is_some() {
                if ui.button("Install").clicked() {
                    *action = Some(ExtrasAction::InstallIperf);
                }
            } else {
                ui.label(RichText::new("install iperf3 to run the bandwidth server").weak());
            }
            ui.end_row();
            // Printing.
            status(ui, "Printing service (lp / lpr)", checks.printing);
            if checks.printing {
                ui.label("");
            } else {
                ui.label(RichText::new("install CUPS to enable Print output").weak());
            }
            ui.end_row();
            // jq (for the JSON/jq puller's filter box).
            status(ui, "jq (JSON filtering)", checks.jq);
            if checks.jq {
                ui.label("");
            } else if wazowski_servers::jq_install_command().is_some() {
                if ui.button("Install").clicked() {
                    *action = Some(ExtrasAction::InstallJq);
                }
            } else {
                ui.label(RichText::new("install jq to filter in the JSON puller").weak());
            }
            ui.end_row();
            // git (for git-backed shared sources).
            status(ui, "git (shared-session sync)", checks.git);
            if checks.git {
                ui.label("");
            } else if wazowski_servers::git_install_command().is_some() {
                if ui.button("Install").clicked() {
                    *action = Some(ExtrasAction::InstallGit);
                }
            } else {
                ui.label(
                    RichText::new("install Git for Windows to use git-backed shared sources").weak(),
                );
            }
            ui.end_row();
            // smbclient (for browsing an RDP host's files over SMB).
            status(ui, "smbclient (SMB file browser)", checks.smbclient);
            if checks.smbclient {
                ui.label("");
            } else if wazowski_servers::smbclient_install_command().is_some() {
                if ui.button("Install").clicked() {
                    *action = Some(ExtrasAction::InstallSmbclient);
                }
            } else {
                ui.label(RichText::new("install Samba's client for RDP file browsing").weak());
            }
            ui.end_row();
            // Default web browser (used by "Open web GUI").
            status(ui, "Default web browser", checks.default_browser.is_some());
            match &checks.default_browser {
                Some(name) => ui.label(RichText::new(name.as_str()).weak()),
                None => ui.label(RichText::new("could not determine").weak()),
            };
            ui.end_row();
        });

        ui.add_space(6.0);
        if ui.button("Re-check").clicked() {
            *action = Some(ExtrasAction::Recheck);
        }

        // Diagnostics: a persistent log file for troubleshooting (handy on
        // Windows, where the app has no visible console for stderr output).
        ui.add_space(14.0);
        ui.separator();
        ui.label(RichText::new("Diagnostics").strong());
        ui.label(
            RichText::new(
                "Wazowski writes a rolling log of connections and shared-source syncs. \
                 Check it to see why something failed (e.g. a git sync).",
            )
            .weak(),
        );
        ui.add_space(6.0);
        match crate::conn_log::log_path() {
            Some(path) => {
                ui.horizontal(|ui| {
                    if ui.button(format!("{}  Open log file", icons::FILE)).clicked()
                        && let Err(e) = open::that_detached(path)
                    {
                        self.error = Some(format!("Could not open the log: {e:#}"));
                    }
                    if ui.button(format!("{}  Open log folder", icons::FOLDER_OPEN)).clicked()
                        && let Some(dir) = path.parent()
                        && let Err(e) = open::that_detached(dir)
                    {
                        self.error = Some(format!("Could not open the log folder: {e:#}"));
                    }
                });
                ui.label(RichText::new(path.display().to_string()).weak().monospace());
            }
            None => {
                ui.label(RichText::new("No log file this session.").weak());
            }
        }
    }

    /// The Backup category: export all settings to one portable file, or import
    /// such a file into this instance.
    fn settings_backup(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Backup & restore").strong());
        ui.label(
            RichText::new(
                "Export your settings — general preferences, shared-source setup, sessions, \
                 macros, quick servers, keybindings and highlights — to a single file you can \
                 back up or import into another Wazowski instance.",
            )
            .weak(),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "The encrypted vault (passwords and keys) is not included — back it up from \
                 the Vault section. Git tokens live in your OS keyring and are re-entered after \
                 importing.",
            )
            .weak(),
        );
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui.button(format!("{}  Export settings…", icons::EXPORT)).clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name(crate::backup::DEFAULT_FILENAME)
                    .add_filter("TOML", &["toml"])
                    .save_file()
            {
                match crate::backup::export_to(&path) {
                    Ok(()) => {
                        self.dialog = Dialog::Notice {
                            title: "Settings exported".into(),
                            body: format!("Saved your settings backup to:\n{}", path.display()),
                        };
                    }
                    Err(e) => self.error = Some(format!("Export failed: {e:#}")),
                }
            }
            if ui.button(format!("{}  Import settings…", icons::IMPORT)).clicked()
                && let Some(path) =
                    rfd::FileDialog::new().add_filter("TOML", &["toml"]).pick_file()
            {
                self.dialog = Dialog::ImportSettings { path };
            }
        });

        ui.add_space(14.0);
        ui.label(RichText::new("Turn local sessions into a shared source").strong());
        ui.label(
            RichText::new(
                "Export your local sessions as a .zip of the shared-source tree. Extract it into \
                 a git repo or shared folder, then add that as a shared source — everyone gets \
                 your sessions. No usernames or secrets are included.",
            )
            .weak(),
        );
        ui.add_space(6.0);
        if ui.button(format!("{}  Export local sessions (.zip)…", icons::EXPORT)).clicked()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Export local sessions")
                .set_file_name("wazowski-local-sessions.zip")
                .add_filter("Zip", &["zip"])
                .save_file()
        {
            let count = self.sessions.all().len();
            match self.export_local_zip(&path) {
                Ok(()) => {
                    self.dialog = Dialog::Notice {
                        title: "Local sessions exported".into(),
                        body: format!(
                            "Saved {count} local session(s) as a shared-source tree to:\n{}\n\n\
                             Extract it into a git repo or shared folder, then add that as a \
                             shared source.",
                            path.display()
                        ),
                    };
                }
                Err(e) => self.error = Some(format!("Export failed: {e:#}")),
            }
        }
    }

    /// Confirms importing a settings backup, then applies it and reloads.
    fn show_import_settings(&mut self, ctx: &egui::Context) {
        let Dialog::ImportSettings { path } = &self.dialog else { return };
        let path = path.clone();
        let mut import = false;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("import-settings")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading("Import settings?");
            ui.label(format!("From: {}", path.display()));
            ui.add_space(6.0);
            ui.label(
                "This replaces your current settings, shared sources, sessions, macros, \
                 quick servers, keybindings and highlights with the ones in the backup. Your \
                 vault is left untouched.",
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                import |= ui.button("Import").clicked();
                cancel |= ui.button("Cancel").clicked();
            });
        });
        if import {
            match crate::backup::import_from(&path) {
                Ok(restored) => {
                    self.reload_all_config();
                    self.dialog = Dialog::Notice {
                        title: "Settings imported".into(),
                        body: format!(
                            "Restored {} file(s). Everything is applied now; restart Wazowski \
                             if anything looks out of date.",
                            restored.len()
                        ),
                    };
                }
                Err(e) => {
                    self.error = Some(format!("Import failed: {e:#}"));
                    self.dialog = Dialog::None;
                }
            }
        } else if cancel {
            self.dialog = Dialog::None;
        }
    }

    /// A plain informational modal with a single OK button.
    fn show_notice(&mut self, ctx: &egui::Context) {
        let Dialog::Notice { title, body } = &self.dialog else { return };
        let (title, body) = (title.clone(), body.clone());
        let mut close = false;
        egui::Modal::new(egui::Id::unique("notice")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading(title);
            ui.add_space(4.0);
            ui.label(body);
            ui.add_space(8.0);
            close |= ui.button("OK").clicked();
        });
        if close {
            self.dialog = Dialog::None;
        }
    }

    /// The software-update dialog: check result, release notes, download/install,
    /// and restart.
    fn show_update(&mut self, ctx: &egui::Context) {
        enum Act {
            Close,
            Download,
            Restart,
            OpenUrl(String),
            Recheck,
            IgnoreVersion(String),
            StopAlerts,
        }
        let mut act: Option<Act> = None;
        let prompted = self.update_prompted;
        let can_update = self.install_kind.can_self_update();
        let is_rpm = matches!(self.install_kind, crate::update::InstallKind::Rpm(_));
        let current = crate::update::current_version();
        if let Dialog::Update(phase) = &self.dialog {
            egui::Modal::new(egui::Id::unique("update")).show(ctx, |ui| {
                ui.set_width(460.0);
                ui.heading("Software update");
                ui.add_space(4.0);
                match phase {
                    UpdatePhase::Checking => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Checking for updates…");
                        });
                    }
                    UpdatePhase::UpToDate => {
                        ui.label(format!("You're on the latest version (v{current})."));
                        ui.add_space(8.0);
                        act = ui.button("OK").clicked().then_some(Act::Close);
                    }
                    UpdatePhase::Available(rel) => {
                        if rel.security {
                            ui.label(
                                RichText::new("⚠ Security update")
                                    .strong()
                                    .color(UPDATE_SECURITY_COLOR),
                            );
                            ui.label(
                                RichText::new(
                                    "This update (or one since your version) fixes a security \
                                     issue. Updating soon is recommended.",
                                )
                                .color(UPDATE_SECURITY_COLOR),
                            );
                            ui.add_space(4.0);
                        }
                        ui.label(format!(
                            "Version {} is available — you have {current}.",
                            rel.version
                        ));
                        if !rel.notes.trim().is_empty() {
                            ui.add_space(6.0);
                            ui.label(RichText::new("Release notes").strong());
                            egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                ui.label(RichText::new(rel.notes.as_str()).weak());
                            });
                        }
                        if !can_update {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "This copy is managed by your package manager — update it \
                                     there (e.g. dnf upgrade).",
                                )
                                .weak(),
                            );
                        } else if is_rpm {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "Installs the new system package — you'll be asked for your \
                                     admin password.",
                                )
                                .weak(),
                            );
                        }
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            let btn = if is_rpm { "⬇ Download & install (admin)" } else { "⬇ Download & install" };
                            if can_update && ui.button(btn).clicked() {
                                act = Some(Act::Download);
                            }
                            if ui.button("View release").clicked() {
                                act = Some(Act::OpenUrl(rel.url.clone()));
                            }
                            if !prompted && ui.button("Later").clicked() {
                                act = Some(Act::Close);
                            }
                        });
                        // Popped up unasked: offer ways to quiet it down.
                        if prompted {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button("Maybe later").clicked() {
                                    act = Some(Act::Close);
                                }
                                if ui
                                    .button("Ignore this version")
                                    .on_hover_text(
                                        "No pop-up or menu dot for this version; you'll hear \
                                         about the next one.",
                                    )
                                    .clicked()
                                {
                                    act = Some(Act::IgnoreVersion(rel.version.clone()));
                                }
                                if ui
                                    .button("Do not alert for future versions")
                                    .on_hover_text(
                                        "Stops this pop-up. The menu still shows a dot when an \
                                         update is out. Re-enable in Settings → General.",
                                    )
                                    .clicked()
                                {
                                    act = Some(Act::StopAlerts);
                                }
                            });
                        }
                    }
                    UpdatePhase::Downloading => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Downloading and installing…");
                        });
                    }
                    UpdatePhase::Installed => {
                        ui.label("Update installed. Relaunch Wazowski to use the new version.");
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Relaunch now").clicked() {
                                act = Some(Act::Restart);
                            }
                            if ui.button("Later").clicked() {
                                act = Some(Act::Close);
                            }
                        });
                    }
                    UpdatePhase::Error(e) => {
                        dialogs::error_label(ui, e);
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if ui.button("Retry").clicked() {
                                act = Some(Act::Recheck);
                            }
                            if ui.button("Close").clicked() {
                                act = Some(Act::Close);
                            }
                        });
                    }
                }
            });
        }
        match act {
            Some(Act::Close) => self.dialog = Dialog::None,
            Some(Act::Download) => {
                if let Dialog::Update(UpdatePhase::Available(rel)) = &self.dialog {
                    let rel = rel.clone();
                    self.update_apply = Some(crate::update::spawn_apply(
                        rel,
                        self.install_kind.clone(),
                    ));
                    self.dialog = Dialog::Update(UpdatePhase::Downloading);
                }
            }
            Some(Act::Restart) => crate::update::relaunch(&self.install_kind),
            Some(Act::OpenUrl(url)) => {
                let _ = open::that_detached(url);
                // Viewing the release in the browser dismisses the update popup.
                self.dialog = Dialog::None;
            }
            Some(Act::Recheck) => self.start_update_check(),
            Some(Act::IgnoreVersion(v)) => {
                self.settings.ignored_update_version = Some(v);
                self.save_settings_or_report();
                self.dialog = Dialog::None;
            }
            Some(Act::StopAlerts) => {
                self.settings.update_alerts = false;
                self.save_settings_or_report();
                self.dialog = Dialog::None;
            }
            None => {}
        }
    }

    /// Saves settings, surfacing a failure in the error bar instead of dropping it.
    fn save_settings_or_report(&mut self) {
        if let Err(e) = self.settings.save() {
            self.error = Some(format!("Could not save settings: {e:#}"));
        }
    }

    /// Reloads every on-disk config into the running app (after a settings
    /// import). Running quick-servers keep their handles so they aren't orphaned.
    fn reload_all_config(&mut self) {
        self.sessions = SessionStore::open_local(
            SessionStore::default_tree_dir().unwrap_or_else(|_| "sessions".into()),
            SessionStore::default_path().unwrap_or_else(|_| "sessions.toml".into()),
        );
        self.settings = Settings::load_or_default();
        self.highlights = HighlightStore::load_or_default();
        self.keymap = Keymap::default_path().and_then(Keymap::load).unwrap_or_else(|_| Keymap::defaults());
        self.macros =
            MacroStore::default_path().and_then(MacroStore::load).unwrap_or_else(|_| MacroStore::empty());

        // Shared sources: reopen each from the (possibly new) config.
        self.sources_config = SourcesConfig::default_path()
            .and_then(SourcesConfig::load)
            .or_else(|_| SourcesConfig::load("sources.toml".into()))
            .expect("loading a missing sources file yields an empty config");
        let cache = sources::cache_dir().unwrap_or_else(|_| "shared-cache".into());
        let vault = self.vault.unlocked();
        self.shared = self
            .sources_config
            .defs
            .iter()
            .map(|def| SharedSource::open_deferred(def.clone(), &cache, vault_git_auth(def, vault)))
            .collect();

        // Quick servers: reload configs, but carry over any still-running server's
        // handle so importing settings doesn't orphan a running server.
        self.servers_store = ServersStore::default_path()
            .and_then(ServersStore::load)
            .or_else(|_| ServersStore::load("servers.toml".into()))
            .expect("loading a missing servers file yields an empty store");
        let mut old: std::collections::HashMap<String, ServerEntry> = std::mem::take(&mut self.servers)
            .into_iter()
            .map(|e| (e.config.id.clone(), e))
            .collect();
        self.servers = self
            .servers_store
            .configs
            .iter()
            .cloned()
            .map(|cfg| match old.remove(&cfg.id) {
                // Keep the running handle; refresh the config from the import.
                Some(mut existing) if existing.is_running() => {
                    existing.config = cfg;
                    existing
                }
                _ => ServerEntry::new(cfg),
            })
            .collect();
        // Preserve any running server whose config the import dropped.
        for (_, entry) in old {
            if entry.is_running() {
                self.servers.push(entry);
            }
        }
    }

    /// Deletes the vault file and any saved key, after confirmation.
    fn delete_vault(&mut self) {
        let _ = Vault::disable_keyring_unlock();
        if let Err(e) = std::fs::remove_file(&self.vault_path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            self.error = Some(format!("Could not delete the vault: {e}"));
            return;
        }
        self.vault = VaultState::Absent;
        self.dialog = Dialog::None;
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.add_space(4.0);
        let prev = self.sidebar_view;
        let collapsed = self.sidebar_collapsed && self.can_collapse_sidebar();
        let mut clicked: Option<SidebarView> = None;
        // A vertical icon rail to switch views, beside the view's content.
        ui.horizontal_top(|ui| {
            let rail = ui.vertical(|ui| {
                const SIZE: f32 = 26.0;
                let icon = |glyph: &str, color: Color32| RichText::new(glyph).size(SIZE).color(color);
                // Fill the full column height so Settings can pin to the bottom.
                let full_height = ui.available_height();
                ui.set_min_height(full_height);
                // Track the widest button so the collapsed pane can size to it.
                // Measuring the buttons (not the rail container, whose width depends
                // on the panel width we derive from it) avoids a feedback wiggle.
                let mut max_btn_w = 0.0f32;
                let mut rail_button = |ui: &mut egui::Ui, view, glyph: &str, color, tip: &str| {
                    let hint = if prev == view && self.can_collapse_sidebar() {
                        let verb = if collapsed { "show" } else { "hide" };
                        format!("{tip} — click to {verb} the pane")
                    } else {
                        tip.to_owned()
                    };
                    // Measure the glyph itself (galley + button padding) rather than
                    // the response rect, which grows on hover (widget expansion) and
                    // would make the collapsed pane wiggle as the mouse moves.
                    let gw = ui
                        .painter()
                        .layout_no_wrap(
                            glyph.to_owned(),
                            egui::FontId::proportional(SIZE),
                            Color32::WHITE,
                        )
                        .size()
                        .x;
                    max_btn_w = max_btn_w.max(gw + 2.0 * ui.spacing().button_padding.x);
                    let resp =
                        ui.selectable_label(prev == view, icon(glyph, color)).on_hover_text(hint);
                    if resp.clicked() {
                        clicked = Some(view);
                    }
                };
                // Top group; new buttons are added just before the gap.
                for (view, glyph, color, tip) in [
                    (SidebarView::Sessions, icons::DESKTOP, Color32::from_rgb(90, 170, 255), "Sessions"),
                    (SidebarView::Files, icons::FOLDER, Color32::from_rgb(120, 200, 120), "Files (SFTP)"),
                    (SidebarView::Tmux, icons::GRID, Color32::from_rgb(130, 200, 180), "tmux sessions"),
                    (SidebarView::Macros, icons::SCROLL, Color32::from_rgb(240, 170, 60), "Macros"),
                    (SidebarView::Tools, icons::WRENCH, Color32::from_rgb(200, 150, 110), "Tools (servers & network)"),
                    (SidebarView::Vault, icons::LOCK_KEY, Color32::from_rgb(210, 190, 90), "Vault (credentials)"),
                ] {
                    rail_button(ui, view, glyph, color, tip);
                }
                // Settings stays pinned to the bottom of the window.
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    // Bottom-up: this space sits below the button, lifting it off
                    // the window edge.
                    ui.add_space(10.0);
                    rail_button(
                        ui,
                        SidebarView::Settings,
                        icons::GEAR,
                        Color32::from_rgb(170, 170, 180),
                        "Settings",
                    );
                });
                max_btn_w
            });
            // Record the widest rail button so the collapsed pane can size to it.
            self.rail_w = rail.inner;
            // Hide the content pane when collapsed; the rail stays.
            if !collapsed {
                ui.separator();
                ui.vertical(|ui| {
                    // The content area starts here; the difference from the whole
                    // panel is the chrome (rail + separator + frame margins), which
                    // the next frame's width calc uses to fit the content exactly.
                    self.pane_chrome = (self.panel_w - ui.available_width()).max(0.0);
                    match self.sidebar_view {
                    SidebarView::Sessions => self.sidebar_sessions(ui, ctx),
                    SidebarView::Macros => self.sidebar_macros(ui),
                    SidebarView::Files => self.sidebar_files(ui, ctx),
                    SidebarView::Tools => self.sidebar_tools(ui),
                    SidebarView::Vault => self.sidebar_vault(ui),
                    SidebarView::Tmux => self.sidebar_tmux(ui, ctx),
                    SidebarView::Settings => self.sidebar_settings_categories(ui),
                    }
                });
            }
        });
        if let Some(view) = clicked {
            if view == prev {
                // Re-clicking the current view toggles the pane (where applicable).
                if self.can_collapse_sidebar() {
                    self.sidebar_collapsed = !self.sidebar_collapsed;
                    // Expanding the pane focuses its filter; collapsing doesn't.
                    self.focus_filter = !self.sidebar_collapsed;
                }
            } else {
                self.sidebar_view = view;
                self.sidebar_collapsed = false;
                // Opening a different section lands the cursor in its filter box.
                self.focus_filter = true;
            }
        }
    }

    /// The Settings view's left pane: the category selector.
    fn sidebar_settings_categories(&mut self, ui: &mut egui::Ui) {
        let header_w = ui.heading("Settings").rect.width();
        let focus = std::mem::take(&mut self.focus_filter);
        filter_box(ui, &mut self.filter_settings, focus);
        ui.separator();
        let needle = self.filter_settings.to_lowercase();
        let all = [
            (SettingsCategory::General, "General"),
            (SettingsCategory::Appearance, "Appearance"),
            (SettingsCategory::Tabs, "Tabs"),
            (SettingsCategory::Vault, "Vault"),
            (SettingsCategory::Terminal, "Terminal"),
            (SettingsCategory::Keybindings, "Keybindings"),
            (SettingsCategory::Extras, "Extras"),
            (SettingsCategory::Backup, "Backup"),
        ];
        // A category matches on its name or the terms of the settings it holds.
        let matches = |cat: SettingsCategory, label: &str| {
            needle.is_empty()
                || label.to_lowercase().contains(&needle)
                || settings_category_terms(cat).iter().any(|t| t.contains(needle.as_str()))
        };
        // If the active category is filtered out, jump to the first match so the
        // matching setting is actually shown in the content pane.
        if !needle.is_empty()
            && !all.iter().any(|&(c, l)| c == self.settings_category && matches(c, l))
            && let Some(&(first, _)) = all.iter().find(|&&(c, l)| matches(c, l))
        {
            self.settings_category = first;
        }
        let category = &mut self.settings_category;
        let w = pane_scroll(ui, |ui| {
            for (cat, label) in all {
                if matches(cat, label) {
                    ui.selectable_value(category, cat, label);
                }
            }
        });
        self.pane_content_w = w.max(header_w);
    }

    /// The Tools view's left pane: server/network/host tool categories.
    fn sidebar_tools(&mut self, ui: &mut egui::Ui) {
        let header_w = ui.heading("Tools").rect.width();
        let focus = std::mem::take(&mut self.focus_filter);
        filter_box(ui, &mut self.filter_tools, focus);
        ui.separator();
        let needle = self.filter_tools.to_lowercase();
        let item = &mut self.tools_item;
        let categories: [(&str, &[(ToolsItem, &str)]); 3] = [
            (
                "Servers",
                &[
                    (ToolsItem::ServerHttp, "HTTP"),
                    (ToolsItem::ServerTftp, "TFTP"),
                    (ToolsItem::ServerSftp, "SFTP"),
                    (ToolsItem::ServerIperf, "iperf3"),
                ],
            ),
            (
                "Network Tools",
                &[
                    (ToolsItem::IpScanner, "IP Scanner"),
                    (ToolsItem::PortScan, "Port Scan"),
                    (ToolsItem::WakeOnLan, "Wake-on-LAN"),
                    (ToolsItem::JsonPull, "JSON/jq Puller"),
                    (ToolsItem::ApiTool, "API Tool"),
                ],
            ),
            (
                "Host Tools",
                &[
                    (ToolsItem::OpenPorts, "Open Ports"),
                    (ToolsItem::IpInfo, "IP Address Viewer"),
                ],
            ),
        ];
        let w = pane_scroll(ui, |ui| {
            for (category, items) in categories {
                let matches: Vec<_> = items
                    .iter()
                    .filter(|(_, label)| {
                        needle.is_empty() || label.to_lowercase().contains(&needle)
                    })
                    .collect();
                if matches.is_empty() {
                    continue;
                }
                ui.add_space(2.0);
                ui.label(RichText::new(category).strong());
                for (value, label) in matches {
                    ui.selectable_value(item, *value, format!("    {label}"));
                }
                ui.add_space(6.0);
            }
        });
        self.pane_content_w = w.max(header_w);
    }

    /// The tmux pane: live tmux sessions grouped into **Local** (this machine)
    /// and **Remote** (the active SSH tab's host — wired up in a later phase).
    /// Clicking a session attaches to it in a new terminal tab.
    fn sidebar_tmux(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Fold in any finished local/remote list and action jobs first.
        self.poll_tmux_local(ctx);
        self.poll_tmux_remote();

        // Auto-poll: tmux can't push list changes, so refresh on a short interval
        // while the pane is visible. A manual Refresh button forces it too.
        let interval = std::time::Duration::from_secs(2);
        if self.tmux_last_refresh.map(|t| t.elapsed() >= interval).unwrap_or(true) {
            self.refresh_tmux_local();
        }
        // Remote: refresh when the interval elapses or the active SSH tab changes.
        let active_ssh = self.active_ssh_exec().map(|(id, _, _)| id);
        let remote_stale =
            self.tmux_remote_last.map(|t| t.elapsed() >= interval).unwrap_or(true);
        if active_ssh != self.tmux_remote_tab || (active_ssh.is_some() && remote_stale) {
            self.refresh_tmux_remote();
        }
        // Keep polling while this pane is on screen.
        ctx.request_repaint_after(interval);

        let mut action: Option<TmuxAction> = None;
        let header_w = ui
            .horizontal(|ui| {
                ui.heading("tmux");
                if ui.small_button(icons::SYNC).on_hover_text("Refresh").clicked() {
                    action = Some(TmuxAction::Refresh);
                }
            })
            .response
            .rect
            .width();
        let focus = std::mem::take(&mut self.focus_filter);
        filter_box(ui, &mut self.filter_tmux, focus);
        ui.separator();

        // Snapshot what the (self-free) scroll body needs.
        let needle = self.filter_tmux.to_lowercase();
        let filter = |list: &[TmuxSession]| -> Vec<TmuxSession> {
            list.iter()
                .filter(|s| needle.is_empty() || s.name.to_lowercase().contains(&needle))
                .cloned()
                .collect()
        };
        let not_installed = matches!(self.tmux_version, Some(None));
        let local_err = self.tmux_local_err.clone();
        let local = filter(&self.tmux_local);
        let has_ssh = active_ssh.is_some();
        let remote_host = self.tmux_remote_host.clone();
        let remote_err = self.tmux_remote_err.clone();
        let remote_loading = self.tmux_remote_job.is_some() && self.tmux_remote.is_empty();
        let remote = filter(&self.tmux_remote);

        let w = pane_scroll(ui, |ui| {
            egui::CollapsingHeader::new(RichText::new("Local").strong())
                .default_open(true)
                .show(ui, |ui| {
                    if not_installed {
                        ui.add_space(2.0);
                        ui.colored_label(Color32::from_rgb(200, 150, 90), "tmux not found on PATH");
                    } else {
                        if let Some(e) = &local_err {
                            ui.add_space(2.0);
                            dialogs::error_label(ui, e);
                        } else if local.is_empty() {
                            ui.add_space(2.0);
                            ui.weak("No sessions");
                        } else {
                            tmux_rows(ui, &local, TmuxScope::Local, &mut action);
                        }
                        ui.add_space(2.0);
                        if ui
                            .selectable_label(false, format!("    {} New session…", icons::PLUS))
                            .clicked()
                        {
                            action = Some(TmuxAction::New(TmuxScope::Local));
                        }
                    }
                });
            ui.add_space(6.0);
            egui::CollapsingHeader::new(RichText::new("Remote").strong())
                .default_open(true)
                .show(ui, |ui| {
                    if !has_ssh {
                        ui.add_space(2.0);
                        ui.weak("Open an SSH tab to see its tmux sessions");
                        return;
                    }
                    if let Some(host) = &remote_host {
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            ui.add_space(4.0);
                            if ui
                                .link(host.as_str())
                                .on_hover_text(
                                    "Detach from tmux — back to the SSH shell",
                                )
                                .clicked()
                            {
                                action = Some(TmuxAction::DetachRemote);
                            }
                        });
                    }
                    if let Some(e) = &remote_err {
                        ui.add_space(2.0);
                        dialogs::error_label(ui, e);
                    } else if remote_loading {
                        ui.add_space(2.0);
                        ui.weak("Loading…");
                    } else if remote.is_empty() {
                        ui.add_space(2.0);
                        ui.weak("No sessions");
                    } else {
                        tmux_rows(ui, &remote, TmuxScope::Remote, &mut action);
                    }
                    ui.add_space(2.0);
                    if ui
                        .selectable_label(false, format!("    {} New session…", icons::PLUS))
                        .clicked()
                    {
                        action = Some(TmuxAction::New(TmuxScope::Remote));
                    }
                });
        });
        self.pane_content_w = w.max(header_w);

        match action {
            Some(TmuxAction::Attach(TmuxScope::Local, name)) => self.open_tmux_attach(&name, ctx),
            Some(TmuxAction::Attach(TmuxScope::Remote, name)) => self.attach_tmux_remote(&name),
            Some(TmuxAction::Rename(scope, name)) => {
                self.dialog = Dialog::TmuxRename { scope, old: name.clone(), name, error: None };
            }
            Some(TmuxAction::Kill(scope, name)) => {
                self.dialog = Dialog::ConfirmTmuxKill { scope, name };
            }
            Some(TmuxAction::New(scope)) => {
                self.dialog =
                    Dialog::TmuxNew { scope, name: String::new(), switch: true, error: None };
            }
            Some(TmuxAction::Refresh) => {
                self.refresh_tmux_local();
                // Force a remote re-list on the next frame too.
                self.tmux_remote_last = None;
            }
            Some(TmuxAction::DetachRemote) => self.detach_tmux_remote(),
            None => {}
        }
    }

    /// The Vault view's left pane: credentials grouped by type.
    fn sidebar_vault(&mut self, ui: &mut egui::Ui) {
        let vault_exists = Vault::exists(&self.vault_path);
        let unlocked = matches!(self.vault, VaultState::Unlocked(_));
        let mut new_credential = false;
        let mut import = false;
        let mut backup = false;
        let mut delete = false;
        // The header row (title + action buttons) is often wider than the
        // credential list below, so measure it and feed it into the pane's
        // auto-width — otherwise a short/empty list sizes the pane too narrow and
        // clips the trailing buttons (e.g. Delete vault).
        let header_w = ui
            .horizontal(|ui| {
                ui.heading("Vault");
            if unlocked
                && ui.small_button(icons::PLUS).on_hover_text("New credential").clicked()
            {
                new_credential = true;
            }
            if ui.small_button(icons::IMPORT).on_hover_text("Import a vault file…").clicked() {
                import = true;
            }
            if vault_exists {
                if ui.small_button(icons::EXPORT).on_hover_text("Back up the vault…").clicked() {
                    backup = true;
                }
                if ui.small_button(icons::TRASH).on_hover_text("Delete the vault…").clicked() {
                    delete = true;
                }
            }
            })
            .response
            .rect
            .width();
        if new_credential {
            self.vault_selected = None;
            self.vault_form = Some(SecretForm::new());
            // Start masked — the eye button reveals it.
            self.vault_show_value = false;
            self.vault_show_passphrase = false;
        }
        if import {
            self.import_vault();
        }
        if backup {
            self.backup_vault();
        }
        if delete {
            self.dialog = Dialog::ConfirmDeleteVault;
        }
        if unlocked {
            let focus = std::mem::take(&mut self.focus_filter);
            filter_box(ui, &mut self.filter_vault, focus);
        }
        ui.separator();
        // Baseline the pane width on the header so the buttons never clip, even in
        // the Absent/Locked states below that don't measure a list.
        self.pane_content_w = header_w;
        match &self.vault {
            VaultState::Absent => {
                ui.label(RichText::new("No vault yet.").weak());
                if ui.button("Create vault…").clicked() {
                    self.dialog = Dialog::CreateVault {
                        password: String::new(),
                        confirm: String::new(),
                        remember: false,
                        error: None,
                    };
                }
                return;
            }
            VaultState::Locked => {
                ui.label(RichText::new("Vault is locked.").weak());
                if ui.button(format!("{} Unlock vault…", icons::LOCK_KEY)).clicked() {
                    self.dialog = Dialog::UnlockVault {
                        password: String::new(),
                        remember: false,
                        error: None,
                    };
                }
                return;
            }
            VaultState::Unlocked(_) => {}
        }

        // Collect entries (id + name) by type, then render (drops the vault borrow).
        let needle = self.filter_vault.to_lowercase();
        let (passwords, keys, tokens): (Vec<EntryInfo>, Vec<EntryInfo>, Vec<EntryInfo>) = {
            let vault = self.vault.unlocked().expect("unlocked");
            let (mut p, mut k, mut t) = (Vec::new(), Vec::new(), Vec::new());
            for info in vault.entries() {
                if !needle.is_empty() && !info.name.to_lowercase().contains(&needle) {
                    continue;
                }
                match info.category {
                    SecretCategory::Password => p.push(info),
                    SecretCategory::Key => k.push(info),
                    SecretCategory::Token => t.push(info),
                }
            }
            (p, k, t)
        };

        // Each action carries the entry's id.
        enum RowAct {
            Open(String),
            Duplicate(String),
            Delete(String),
        }
        let mut act: Option<RowAct> = None;
        let selected_id = self.vault_selected.clone();
        let w = pane_scroll(ui, |ui| {
            if passwords.is_empty() && keys.is_empty() && tokens.is_empty() {
                let msg = if needle.is_empty() {
                    format!("No credentials yet. Click {} to add one.", icons::PLUS)
                } else {
                    "No credentials match the filter.".to_owned()
                };
                ui.label(RichText::new(msg).weak());
            }
            // One credential row with its right-click menu.
            let mut row = |ui: &mut egui::Ui, label: String, id: &str| {
                let selected = selected_id.as_deref() == Some(id);
                let resp = ui.selectable_label(selected, label);
                if resp.clicked() {
                    act = Some(RowAct::Open(id.to_owned()));
                }
                resp.context_menu(|ui| {
                    // Generic actions only, in alphanumeric order.
                    if ui.button("Delete").clicked() {
                        act = Some(RowAct::Delete(id.to_owned()));
                        ui.close();
                    }
                    if ui.button("Duplicate").clicked() {
                        act = Some(RowAct::Duplicate(id.to_owned()));
                        ui.close();
                    }
                    if ui.button("Edit").clicked() {
                        act = Some(RowAct::Open(id.to_owned()));
                        ui.close();
                    }
                });
            };
            if !passwords.is_empty() {
                ui.add_space(2.0);
                ui.label(RichText::new("Passwords").strong());
                for e in &passwords {
                    row(ui, format!("{} {}", icons::LOCK_KEY, e.name), &e.id);
                }
            }
            if !keys.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new("SSH keypairs").strong());
                for e in &keys {
                    row(ui, format!("{} {}", icons::KEY, e.name), &e.id);
                }
            }
            if !tokens.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new("Tokens").strong());
                for e in &tokens {
                    row(ui, format!("{} {}", icons::TAG, e.name), &e.id);
                }
            }
        });
        self.pane_content_w = w.max(header_w);
        match act {
            Some(RowAct::Open(id)) => self.select_credential(&id),
            Some(RowAct::Duplicate(id)) => self.duplicate_credential(&id),
            Some(RowAct::Delete(id)) => self.delete_credential_named(&id),
            None => {}
        }
    }

    /// Copies a credential (by id) to a new, uniquely-named entry and selects it.
    /// Opens the editor to duplicate an entry: a *new* entry (so its slug follows
    /// the name the user saves) with the original's non-secret fields prefilled and
    /// its secret carried by reference (`dup_from`) — never shown in plaintext, and
    /// still requiring the master password to reveal.
    fn duplicate_credential(&mut self, id: &str) {
        let Some(vault) = self.vault.unlocked() else { return };
        let Some(secret) = vault.get(id) else { return };
        // Copy only the non-secret metadata; the secret value stays by reference.
        let (kind, username, public, has_passphrase) = match secret {
            Secret::Password { username, .. } => {
                (SecretKind::Password, username.clone().unwrap_or_default(), String::new(), false)
            }
            Secret::PrivateKey { username, public, passphrase, .. } => (
                SecretKind::Key,
                username.clone().unwrap_or_default(),
                public.clone().unwrap_or_default(),
                passphrase.is_some(),
            ),
            Secret::Token { username, .. } => {
                (SecretKind::Token, username.clone().unwrap_or_default(), String::new(), false)
            }
        };
        // Default the name to "<name> copy", deduped against existing names.
        let base = vault.name_of(id).unwrap_or(id).to_owned();
        let taken: HashSet<String> =
            vault.entries().into_iter().map(|e| e.name.to_lowercase()).collect();
        let mut new_name = format!("{base} copy");
        let mut n = 2;
        while taken.contains(&new_name.to_lowercase()) {
            new_name = format!("{base} copy {n}");
            n += 1;
        }
        // All vault reads are done; drop the borrow before mutating self.
        self.vault_show_value = false;
        self.vault_show_passphrase = false;
        self.vault_selected = None;
        self.vault_form = Some(SecretForm {
            original: None,
            dup_from: Some(id.to_owned()),
            name: new_name,
            kind,
            username,
            value: String::new(),
            public,
            comment: default_key_comment(),
            public_derived: false,
            passphrase: String::new(),
            has_passphrase,
        });
    }

    /// Deletes a credential by id, clearing the editor if it was selected.
    fn delete_credential_named(&mut self, id: &str) {
        if let Some(vault) = self.vault.unlocked_mut()
            && let Err(e) = vault.remove(id)
        {
            self.error = Some(format!("{e:#}"));
            return;
        }
        if self.vault_selected.as_deref() == Some(id) {
            self.vault_selected = None;
            self.vault_form = None;
        }
    }

    /// Loads the selected credential (by id) into an editable form (value blank).
    fn select_credential(&mut self, id: &str) {
        self.vault_show_value = false;
        self.vault_show_passphrase = false;
        let Some(vault) = self.vault.unlocked() else { return };
        let Some(secret) = vault.get(id) else { return };
        let display_name = vault.name_of(id).unwrap_or(id).to_owned();
        let (kind, username, public, has_passphrase) = match secret {
            Secret::Password { username, .. } => {
                (SecretKind::Password, username.clone(), String::new(), false)
            }
            Secret::PrivateKey { username, public, passphrase, .. } => (
                SecretKind::Key,
                username.clone(),
                public.clone().unwrap_or_default(),
                passphrase.is_some(),
            ),
            Secret::Token { username, .. } => {
                (SecretKind::Token, username.clone(), String::new(), false)
            }
        };
        self.vault_selected = Some(id.to_owned());
        self.vault_form = Some(SecretForm {
            original: Some(id.to_owned()),
            dup_from: None,
            name: display_name,
            kind,
            username: username.unwrap_or_default(),
            value: String::new(),
            public,
            comment: default_key_comment(),
            public_derived: false,
            passphrase: String::new(),
            has_passphrase,
        });
    }

    /// The Files view: the SFTP browser for the active single-pane SSH tab.
    fn sidebar_files(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Whichever browser renders, its filter box grabs focus on open.
        let focus = std::mem::take(&mut self.focus_filter);
        let protocol = self.tabs.get(self.active).and_then(Tab::remote_files).map(|f| f.protocol());
        let title = match protocol {
            Some(p) => format!("Files ({p})"),
            None => "Files".to_owned(),
        };
        let header_w = ui.heading(title).rect.width();
        filter_box(ui, &mut self.filter_files, focus);
        ui.separator();
        // No session to browse leaves the body empty and lets the pane shrink.
        let mut measured = 0.0;
        if let Some(files) = self.tabs.get_mut(self.active).and_then(Tab::remote_files_mut) {
            files.view_mut().set_highlight(&self.filter_files);
            measured = files.ui(ui, ctx);
        }
        self.pane_content_w = measured.max(header_w);
    }

    fn sidebar_sessions(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let header_w = ui
            .horizontal(|ui| {
                ui.heading("Sessions");
                if ui.small_button(icons::PLUS).on_hover_text("New session").clicked() {
                    self.dialog = Dialog::EditSession(SessionForm::new());
                }
                if ui
                    .small_button(icons::LINK)
                    .on_hover_text("Add shared source")
                    .clicked()
                {
                    self.dialog = Dialog::AddSource(AddSourceForm::default());
                }
            })
            .response
            .rect
            .width();
        let focus = std::mem::take(&mut self.focus_filter);
        filter_box(ui, &mut self.filter_sessions, focus);

        match &self.vault {
            VaultState::Locked => {
                if ui.button(format!("{} Unlock vault", icons::LOCK_KEY)).clicked() {
                    self.dialog = Dialog::UnlockVault { password: String::new(), remember: false, error: None };
                }
            }
            VaultState::Absent => {
                ui.label(RichText::new("No vault — passwords/keys disabled").weak());
            }
            VaultState::Unlocked(_) => {}
        }

        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Quick:");
            let edit = ui.add(
                egui::TextEdit::singleline(&mut self.quick_connect)
                    .hint_text("user@host")
                    .desired_width(f32::INFINITY),
            );
            if edit.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.quick_connect();
            }
        });
        ui.separator();

        // Serial connections: a short panel fixed below the sessions list, with a
        // separator line across its top. It spans the pane's full width, and the
        // sessions list (with its scroll bar) stays within the area above it.
        egui::Panel::bottom("serial-panel")
            .resizable(false)
            .show_separator_line(true)
            .frame(
                egui::Frame::new()
                    // Let a side-panel background image show through.
                    .fill(if self.theme.sidebar_image.is_some() {
                        Color32::TRANSPARENT
                    } else {
                        ui.visuals().panel_fill
                    })
                    .inner_margin(egui::Margin::symmetric(6, 4)),
            )
            .show(ui, |ui| {
                self.serial_bar(ui);
            });

        egui::CentralPanel::default().frame(egui::Frame::NONE).show(ui, |ui| {
            let w = pane_scroll(ui, |ui| self.session_tree(ui, ctx));
            self.pane_content_w = w.max(header_w);
        });
    }

    /// The Macros view: a list of macros to run (double-click) or manage.
    fn sidebar_macros(&mut self, ui: &mut egui::Ui) {
        let mut act: Option<MacroAct> = None;
        let header_w = ui
            .horizontal(|ui| {
                ui.heading("Macros");
                if ui.small_button(icons::PLUS).on_hover_text("New macro").clicked() {
                    act = Some(MacroAct::New(String::new()));
                }
                if ui.small_button(icons::FOLDER).on_hover_text("New folder").clicked() {
                    act = Some(MacroAct::NewFolder(String::new()));
                }
                if ui.small_button(icons::IMPORT).on_hover_text("Import macros…").clicked() {
                    act = Some(MacroAct::Import);
                }
                if ui.small_button(icons::EXPORT).on_hover_text("Export macros…").clicked() {
                    act = Some(MacroAct::Export);
                }
            })
            .response
            .rect
            .width();
        let focus = std::mem::take(&mut self.focus_filter);
        filter_box(ui, &mut self.filter_macros, focus);
        ui.separator();
        let needle = self.filter_macros.to_lowercase();

        // Snapshot the matching macros and build the folder tree.
        let (rows, _, _) = self.macro_tree();
        // Drop selected indices that no longer exist (e.g. after an edit).
        let count = self.macros.macros.len();
        self.macro_sel.retain(|&i| i < count);
        let folders = self.macros.folders();
        let empty_store = self.macros.macros.is_empty();
        let mut root = MacroNode::default();
        if needle.is_empty() {
            // Keep empty folders visible when not filtering.
            for f in &folders {
                root.at(f);
            }
        }
        for (ri, row) in rows.iter().enumerate() {
            root.at(&row.folder).items.push(ri);
        }

        let cx = MacroTreeCx {
            store: &self.macros,
            rows: &rows,
            filter: &needle,
            sel: &self.macro_sel,
            folder_sel: &self.macro_folder_sel,
            folders: &folders,
        };
        let w = pane_scroll(ui, |ui| {
            if empty_store && folders.is_empty() {
                ui.label(RichText::new("No macros yet. Click + to add one.").weak());
            }
            for &ri in &root.items {
                macro_row_ui(ui, &cx, &rows[ri], &mut act);
            }
            for (seg, child) in root.sorted_children() {
                render_macro_folder(ui, &cx, seg, seg, child, &mut act);
            }
            // Right-click the blank area below the list for New macro / New folder.
            // `interact` (not an allocation) so it doesn't affect the pane's width.
            let blank = ui.available_rect_before_wrap();
            if blank.height() > 1.0 {
                ui.interact(blank, egui::Id::unique("macro-blank"), egui::Sense::click())
                    .context_menu(|ui| {
                        if ui.button("New macro…").clicked() {
                            act = Some(MacroAct::New(String::new()));
                            ui.close();
                        }
                        if ui.button("New folder…").clicked() {
                            act = Some(MacroAct::NewFolder(String::new()));
                            ui.close();
                        }
                    });
            }
        });
        self.pane_content_w = w.max(header_w);

        match act {
            Some(MacroAct::Run(i, target)) => {
                self.dialog = Dialog::ConfirmMacro { index: i, target }
            }
            Some(MacroAct::Edit(i)) => {
                let m = &self.macros.macros[i];
                self.dialog = Dialog::MacroEdit(MacroForm {
                    index: Some(i),
                    name: m.name.clone(),
                    steps: m.steps.clone(),
                    icon: m.icon.clone(),
                    color: m.color,
                    description: m.description.clone(),
                    folder: m.folder.clone(),
                    shortcut: m.shortcut.clone(),
                    capturing_shortcut: false,
                    error: None,
                });
            }
            Some(MacroAct::Duplicate(i)) => {
                let mut copy = self.macros.macros[i].clone();
                copy.name = format!("{} copy", copy.name);
                self.macros.macros.push(copy);
                self.save_macros();
            }
            Some(MacroAct::Delete(i)) => {
                self.macros.macros.remove(i);
                // Indices after `i` shifted; a stale selection would point elsewhere.
                self.clear_macro_selection();
                self.save_macros();
            }
            Some(MacroAct::Select { idx, ctrl, shift }) => self.update_macro_selection(idx, ctrl, shift),
            Some(MacroAct::SelectFolder { path, ctrl, shift }) => {
                self.update_macro_folder_selection(path, ctrl, shift);
            }
            Some(MacroAct::BulkDelete(mut indices)) => {
                // Highest first, so earlier removals don't shift later indices.
                indices.sort_unstable_by(|a, b| b.cmp(a));
                for i in indices {
                    if i < self.macros.macros.len() {
                        self.macros.macros.remove(i);
                    }
                }
                self.clear_macro_selection();
                self.save_macros();
            }
            Some(MacroAct::BulkDuplicate(indices)) => {
                for i in indices {
                    if let Some(original) = self.macros.macros.get(i) {
                        let mut copy = original.clone();
                        copy.name = format!("{} copy", copy.name);
                        self.macros.macros.push(copy);
                    }
                }
                self.clear_macro_selection();
                self.save_macros();
            }
            Some(MacroAct::BulkExport(indices)) => {
                self.dialog = Dialog::ConfirmExportMacros(Some(indices));
            }
            Some(MacroAct::BulkMove(indices, folder)) => {
                for i in indices {
                    self.macros.move_to_folder(i, &folder);
                }
                self.save_macros();
            }
            Some(MacroAct::BulkStyle(indices)) => {
                self.dialog = Dialog::BulkStyle {
                    target: StyleTarget::Macros(indices),
                    icon: String::new(),
                    color: None,
                    set_icon: false,
                    set_color: false,
                };
            }
            Some(MacroAct::BulkMoveFolders(paths, parent)) => {
                // Each selected subtree once (a selected ancestor carries its
                // selected descendants along).
                for path in top_level_folders(&paths) {
                    let new = dialogs::join_folder(&parent, dialogs::split_folder(&path).1);
                    if new == path {
                        continue;
                    }
                    if folders::is_within(&parent, &path) {
                        self.error = Some(format!("Can't move “{path}” into itself"));
                        continue;
                    }
                    self.macros.rename_folder(&path, &new);
                }
                self.clear_macro_selection();
                self.save_macros();
            }
            Some(MacroAct::BulkStyleFolders(paths)) => {
                self.dialog = Dialog::BulkStyle {
                    target: StyleTarget::MacroFolders(paths),
                    icon: String::new(),
                    color: None,
                    set_icon: false,
                    set_color: false,
                };
            }
            Some(MacroAct::New(folder)) => {
                self.dialog = Dialog::MacroEdit(MacroForm {
                    index: None,
                    name: String::new(),
                    steps: Vec::new(),
                    icon: String::new(),
                    color: None,
                    description: String::new(),
                    folder,
                    shortcut: None,
                    capturing_shortcut: false,
                    error: None,
                });
            }
            Some(MacroAct::Import) => self.import_macros(),
            Some(MacroAct::Export) => self.dialog = Dialog::ConfirmExportMacros(None),
            Some(MacroAct::MoveTo(i, folder)) => {
                self.macros.move_to_folder(i, &folder);
                self.save_macros();
            }
            Some(MacroAct::NewFolder(parent)) => {
                self.dialog = Dialog::MacroFolder {
                    parent,
                    name: String::new(),
                    look: Default::default(),
                    error: None,
                };
            }
            Some(MacroAct::EditFolder(path)) => {
                let name = dialogs::split_folder(&path).1.to_owned();
                let look = self.macros.folder_look(&path).cloned().unwrap_or_default();
                self.dialog = Dialog::EditMacroFolder { path, name, look, error: None };
            }
            Some(MacroAct::DeleteFolder(path)) => {
                self.macros.remove_folder(&path);
                self.clear_macro_selection();
                self.save_macros();
            }
            None => {}
        }
    }

    /// Picks a macros `.toml` file and appends its macros to the store.
    fn import_macros(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Import macros")
            .add_filter("TOML", &["toml"])
            .pick_file()
        else {
            return;
        };
        match MacroStore::import_from(&path) {
            Ok(mut imported) => {
                let n = imported.macros.len();
                self.macros.macros.append(&mut imported.macros);
                // Bring in empty folders too, so the structure round-trips.
                for f in &imported.folders {
                    self.macros.add_folder(f);
                }
                // Folder icons/colors/descriptions, without overwriting ones the
                // user already set on a same-named folder.
                for (path, look) in imported.folder_looks {
                    if self.macros.folder_look(&path).is_none() {
                        self.macros.set_folder_look(&path, look);
                    }
                }
                self.save_macros();
                self.dialog = Dialog::Notice {
                    title: "Macros imported".into(),
                    body: format!("Added {n} macro(s) from:\n{}", path.display()),
                };
            }
            Err(e) => self.error = Some(format!("Import failed: {e:#}")),
        }
    }

    fn session_tree(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // Handle arrow/Enter navigation before rendering, so the selection and
        // collapse changes show this frame and the keys don't reach row widgets.
        self.handle_tree_keys(ctx);
        let scroll = std::mem::take(&mut self.scroll_to_selected);
        let mut action: Option<TreeAction> = None;
        let filter = self.filter_sessions.to_lowercase();

        // Destinations for move/copy: the local store plus every reachable share.
        let mut destinations = vec![Destination {
            store: StoreId::Local,
            label: "Local".into(),
            folders: self.sessions.folders(),
        }];
        for source in &self.shared {
            if source.available() {
                destinations.push(Destination {
                    store: StoreId::Shared(source.id().to_owned()),
                    label: source.name().to_owned(),
                    folders: source.store().folders(),
                });
            }
        }

        // Which saved sessions are open in tabs (id → (tabs, tabs still live)),
        // for the dot on their rows: green while live, red once ended.
        let mut open: HashMap<String, (usize, usize)> = HashMap::new();
        for tab in &self.tabs {
            if let Some(sid) = &tab.session_id {
                let live = match &tab.content {
                    TabContent::Terminal(p) => !p.all_exited(),
                    TabContent::Remote(r) => !r.ended(),
                    TabContent::Connecting(c) => c.error.is_none(),
                    TabContent::Detached { .. } => true,
                };
                let e = open.entry(sid.clone()).or_default();
                e.0 += 1;
                if live {
                    e.1 += 1;
                }
            }
        }

        // Local sessions. The selection is passed only to the store that owns it.
        let local_is_sel = self.sel_store == Some(StoreId::Local);
        let local_sel = local_is_sel.then_some(&self.sel_ids);
        let local_fsel = local_is_sel.then_some(&self.sel_folders);
        render_store(
            ui, &StoreId::Local, &self.sessions, true, &destinations, &mut action, &filter,
            local_sel, local_fsel, scroll, &open,
        );

        // Each shared source as its own collapsible section.
        for source in &self.shared {
            // Icon/color live in the shared file (travelling to every user), with
            // the local SourceDef as a fallback for not-yet-migrated sources.
            let glyph = source.display_icon();
            let icon = if glyph.is_empty() { "🌐" } else { glyph };
            let title = {
                let t = RichText::new(format!("{icon} {}", source.display_name()));
                match source.display_color() {
                    Some([r, g, b]) => t.color(Color32::from_rgb(r, g, b)),
                    None => t,
                }
            };
            let header = egui::CollapsingHeader::new(title)
                .id_salt(("shared-source", source.id()))
                .default_open(true);
            let store = StoreId::Shared(source.id().to_owned());
            let editable = source.available();
            let share_is_sel = self.sel_store.as_ref() == Some(&store);
            let share_sel = share_is_sel.then_some(&self.sel_ids);
            let share_fsel = share_is_sel.then_some(&self.sel_folders);
            let resp = header.show(ui, |ui| {
                render_store(
                    ui, &store, source.store(), editable, &destinations, &mut action, &filter,
                    share_sel, share_fsel, scroll, &open,
                );
            });
            // Offline/errored sources: a right-aligned warning triangle whose
            // tooltip carries the error text, instead of a "(offline)" badge and
            // an inline block of error text.
            if let Some(note) = source.status() {
                let row = resp.header_response.rect;
                let sz = row.height();
                // Anchor to the panel's right edge (the header rect only spans the
                // arrow + name), so the triangle sits in the empty tail of the row
                // and never overlaps the source name.
                let right = ui.max_rect().right().min(ui.clip_rect().right()) - 6.0;
                let tri = egui::Rect::from_center_size(
                    egui::pos2(right - sz * 0.5, row.center().y),
                    egui::vec2(sz, sz),
                );
                let warn = ui.visuals().warn_fg_color;
                ui.painter().text(
                    tri.center(),
                    egui::Align2::CENTER_CENTER,
                    icons::WARNING,
                    egui::FontId::proportional(sz * 0.85),
                    warn,
                );
                ui.interact(
                    tri,
                    ui.make_persistent_id(("offline-warn", source.id())),
                    egui::Sense::hover(),
                )
                .on_hover_text(RichText::new(note).color(warn));
            }
            let desc = source.description().to_owned();
            let remote = source.remote_label();
            let hint = source_hint(source.def());
            delayed_tooltip_ui(ui, &resp.header_response, |ui| {
                // Optional description on top, then the remote identity (so the
                // repo is recognizable even after a rename), then the details.
                if !desc.is_empty() {
                    ui.label(&desc);
                    ui.separator();
                }
                ui.label(RichText::new(&remote).strong());
                ui.label(hint);
            });
            // Dropping onto the source header targets that store's root.
            if editable
                && let Some(payload) = resp.header_response.dnd_release_payload::<DragPayload>()
            {
                action = Some(TreeAction::Dropped {
                    payload: (*payload).clone(),
                    to: store.clone(),
                    folder: String::new(),
                });
            }
            let open_label = match source.def().kind {
                SourceKind::Folder => "Open file location",
                SourceKind::Git => "Open repository in browser",
            };
            resp.header_response.context_menu(|ui| {
                if ui.button("Sync now").clicked() {
                    action = Some(TreeAction::SyncSource(source.id().to_owned()));
                    ui.close();
                }
                if ui.button(open_label).clicked() {
                    action = Some(TreeAction::OpenSource(source.id().to_owned()));
                    ui.close();
                }
                if editable {
                    if ui.button("New session here").clicked() {
                        action = Some(TreeAction::NewSessionIn(store.clone(), String::new()));
                        ui.close();
                    }
                    if ui.button("New folder").clicked() {
                        action = Some(TreeAction::NewFolderIn(store.clone(), String::new()));
                        ui.close();
                    }
                }
                ui.separator();
                if ui.button("Edit…").clicked() {
                    action = Some(TreeAction::EditSource(source.id().to_owned()));
                    ui.close();
                }
                if ui.button("Remove source").clicked() {
                    action = Some(TreeAction::RemoveSource(source.id().to_owned()));
                    ui.close();
                }
            });
        }

        // Fill the remaining blank space as a drop zone + right-click menu for
        // the local store, so the whole empty pane is usable.
        let bg = ui.allocate_response(ui.available_size(), egui::Sense::click());
        // Clicking empty space clears the multi-selection.
        if bg.clicked() {
            self.clear_selection();
        }
        if let Some(payload) = bg.dnd_release_payload::<DragPayload>() {
            action = Some(TreeAction::Dropped {
                payload: (*payload).clone(),
                to: StoreId::Local,
                folder: String::new(),
            });
        }
        let mut add_source = false;
        bg.context_menu(|ui| {
            if ui.button("New session").clicked() {
                action = Some(TreeAction::NewSessionIn(StoreId::Local, String::new()));
                ui.close();
            }
            if ui.button("New folder").clicked() {
                action = Some(TreeAction::NewFolderIn(StoreId::Local, String::new()));
                ui.close();
            }
            ui.separator();
            if ui.button("Add shared source…").clicked() {
                add_source = true;
                ui.close();
            }
        });
        if add_source {
            self.dialog = Dialog::AddSource(AddSourceForm::default());
        }

        self.apply_tree_action(action, ctx);
    }

    /// The contents of the serial-connections panel: a button that opens a menu
    /// with a submenu per device kind (USB, Bluetooth, …); clicking a device
    /// starts a serial connection.
    fn serial_bar(&mut self, ui: &mut egui::Ui) {
        // Snapshot the device list (kind, short name, full path) so the menu
        // closure borrows nothing from `self`.
        let devices: Vec<(SerialKind, String, String)> = self
            .serial_ports
            .iter()
            .map(|d| {
                let short = d.name.rsplit(['/', '\\']).next().unwrap_or(&d.name).to_owned();
                (d.kind, short, d.name.clone())
            })
            .collect();

        let mut open_serial: Option<String> = None;
        ui.menu_button("🔌 Serial connections", |ui| {
            if devices.is_empty() {
                ui.label(RichText::new("No serial devices detected.").weak());
            }
            for kind in [SerialKind::Usb, SerialKind::Bluetooth, SerialKind::Pci, SerialKind::Other] {
                let group: Vec<&(SerialKind, String, String)> =
                    devices.iter().filter(|d| d.0 == kind).collect();
                if group.is_empty() {
                    continue;
                }
                ui.menu_button(kind.label(), |ui| {
                    for (_, short, full) in group {
                        if ui.button(format!("🔌 {short}")).on_hover_text(full.as_str()).clicked() {
                            open_serial = Some(full.clone());
                            ui.close();
                        }
                    }
                });
            }
        });
        if let Some(port) = open_serial {
            let mut form = SerialForm::new();
            form.path = port;
            form.locked_port = true;
            self.dialog = Dialog::SerialConnect(form);
        }
    }

    fn apply_tree_action(&mut self, action: Option<TreeAction>, ctx: &egui::Context) {
        let Some(action) = action else { return };
        let result = match action {
            TreeAction::Connect(store, id) => {
                if let Some(session) = self.session_in(&store, &id) {
                    self.remember_recent(&id);
                    self.connect_session(&session, ctx);
                }
                Ok(())
            }
            TreeAction::ConnectAs(store, id) => {
                if let Some(session) = self.session_in(&store, &id) {
                    self.connect_as(&session);
                }
                Ok(())
            }
            TreeAction::OpenWebGui(store, id) => {
                if let Some(session) = self.session_in(&store, &id) {
                    let url = web_gui_url(&session.host, self.settings.web_scheme);
                    open::that_detached(&url)
                        .map_err(|e| anyhow::anyhow!("could not open the browser: {e}"))
                } else {
                    Ok(())
                }
            }
            TreeAction::NetworkTool(store, id, tool) => {
                if let Some(session) = self.session_in(&store, &id) {
                    self.session_network_tool(&session.host, tool);
                }
                Ok(())
            }
            TreeAction::Edit(store, id) => {
                if let Some(session) = self.session_in(&store, &id) {
                    let mut form = SessionForm::from_session(&session);
                    form.target = store;
                    self.dialog = Dialog::EditSession(form);
                }
                Ok(())
            }
            TreeAction::Delete(store, id) => self.store_remove(&store, &id),
            TreeAction::Duplicate(store, id) => {
                // Don't create the copy outright; open the New-session dialog
                // pre-populated from the original so the user can tweak and save.
                if let Some(original) = self.session_in(&store, &id) {
                    let mut form = SessionForm::from_session(&original);
                    form.id = None; // a fresh session on save, not an edit
                    form.name = format!("{} copy", original.name);
                    form.target = store;
                    self.dialog = Dialog::EditSession(form);
                }
                Ok(())
            }
            TreeAction::MoveTo { from, id, to, folder } => {
                if from == to {
                    self.store_move(&from, &id, &folder)
                } else if let Some(mut session) = self.session_in(&from, &id) {
                    session.folder = folder;
                    self.store_upsert(&to, session).and_then(|()| self.store_remove(&from, &id))
                } else {
                    Ok(())
                }
            }
            TreeAction::CopyTo { from, id, to, folder } => {
                if let Some(original) = self.session_in(&from, &id) {
                    let mut copy = original.clone();
                    copy.id = Session::new("", "", "").id; // fresh id so it's independent
                    copy.folder = folder;
                    self.store_upsert(&to, copy)
                } else {
                    Ok(())
                }
            }
            TreeAction::MoveFolder { from, folder, to, parent } => {
                self.transfer_folder(&from, &folder, &to, &parent, false)
            }
            TreeAction::CopyFolder { from, folder, to, parent } => {
                self.transfer_folder(&from, &folder, &to, &parent, true)
            }
            TreeAction::NewSessionIn(store, folder) => {
                let mut form = SessionForm::new();
                form.folder = folder;
                form.target = store;
                self.dialog = Dialog::EditSession(form);
                Ok(())
            }
            TreeAction::NewFolderIn(store, parent) => {
                self.dialog = Dialog::NewFolder {
                    target: store,
                    parent,
                    name: String::new(),
                    icon: String::new(),
                    color: None,
                    description: String::new(),
                    error: None,
                };
                Ok(())
            }
            TreeAction::EditFolder(store, folder) => {
                let style = self.store_folder_style(&store, &folder);
                let description = self.store_folder_description(&store, &folder);
                self.dialog = Dialog::EditFolder {
                    target: store,
                    name: dialogs::split_folder(&folder).1.to_owned(),
                    old: folder,
                    icon: style.as_ref().map(|s| s.icon.clone()).unwrap_or_default(),
                    color: style.and_then(|s| s.color),
                    description,
                    error: None,
                };
                Ok(())
            }
            TreeAction::DeleteFolder(store, name) => self.store_remove_folder(&store, &name),
            TreeAction::SyncSource(id) => {
                if let Some(source) = self.shared.iter_mut().find(|s| s.id() == id) {
                    // Pull incoming changes first.
                    source.reload();
                    if !source.available() {
                        self.dialog = Dialog::MissingShare { id };
                    } else if source.has_pending() {
                        // There are outgoing changes to push — confirm first. If the
                        // sync was purely incoming, has_pending() is false and we're done.
                        let changes = source.pending_commits();
                        self.dialog = Dialog::ConfirmSyncPush { id, changes };
                    }
                }
                Ok(())
            }
            TreeAction::OpenSource(id) => {
                if let Some(source) = self.shared.iter().find(|s| s.id() == id) {
                    sources::open_source(source.def())
                } else {
                    Ok(())
                }
            }
            TreeAction::EditSource(id) => {
                if let Some(source) = self.shared.iter().find(|s| s.id() == id) {
                    let def = source.def().clone();
                    let description = source.description().to_owned();
                    let icon = source.display_icon().to_owned();
                    let color = source.display_color();
                    self.dialog = Dialog::AddSource(AddSourceForm::from_def(
                        &def,
                        &description,
                        &icon,
                        color,
                    ));
                }
                Ok(())
            }
            TreeAction::RemoveSource(id) => self.remove_source(&id),
            TreeAction::Dropped { payload, to, folder } => {
                // Ignore no-op or invalid drops; otherwise ask Move or Copy.
                if is_noop_drop(&payload, &to, &folder) {
                    Ok(())
                } else {
                    self.dialog = Dialog::DropMenu { payload, to, folder };
                    Ok(())
                }
            }
            TreeAction::Select { store, id, ctrl, shift } => {
                self.update_selection(store, id, ctrl, shift);
                self.focus_tree(ctx);
                Ok(())
            }
            TreeAction::BulkConnect(store, ids) => {
                for id in ids {
                    if let Some(session) = self.session_in(&store, &id) {
                        self.connect_session(&session, ctx);
                    }
                }
                Ok(())
            }
            TreeAction::BulkDelete(store, ids) => {
                let mut last = Ok(());
                for id in &ids {
                    if let Err(e) = self.store_remove(&store, id) {
                        last = Err(e);
                    }
                }
                self.clear_selection();
                last
            }
            TreeAction::BulkDuplicate(store, ids) => {
                let mut last = Ok(());
                for id in &ids {
                    if let Some(original) = self.session_in(&store, id) {
                        let mut copy = original.clone();
                        copy.id = Session::new("", "", "").id; // fresh id
                        copy.name = format!("{} copy", original.name);
                        if let Err(e) = self.store_upsert(&store, copy) {
                            last = Err(e);
                        }
                    }
                }
                last
            }
            TreeAction::BulkMoveTo { from, ids, to, folder } => {
                let mut last = Ok(());
                for id in &ids {
                    let r = if from == to {
                        self.store_move(&from, id, &folder)
                    } else if let Some(mut session) = self.session_in(&from, id) {
                        session.folder = folder.clone();
                        self.store_upsert(&to, session).and_then(|()| self.store_remove(&from, id))
                    } else {
                        Ok(())
                    };
                    if let Err(e) = r {
                        last = Err(e);
                    }
                }
                self.clear_selection();
                last
            }
            TreeAction::BulkCopyTo { from, ids, to, folder } => {
                let mut last = Ok(());
                for id in &ids {
                    if let Some(original) = self.session_in(&from, id) {
                        let mut copy = original.clone();
                        copy.id = Session::new("", "", "").id; // fresh id so it's independent
                        copy.folder = folder.clone();
                        if let Err(e) = self.store_upsert(&to, copy) {
                            last = Err(e);
                        }
                    }
                }
                last
            }
            TreeAction::BulkStyle(store, ids) => {
                self.dialog = Dialog::BulkStyle {
                    target: StyleTarget::Sessions(store, ids),
                    icon: String::new(),
                    color: None,
                    set_icon: false,
                    set_color: false,
                };
                Ok(())
            }
            TreeAction::BulkCredentials(store, ids) => {
                self.dialog = Dialog::BulkCredentials(Box::new(BulkCredsForm {
                    store,
                    ids,
                    auth: AuthChoice::Vault,
                    entry: String::new(),
                    picker: VaultPickerState::default(),
                    set_username: false,
                    username: String::new(),
                    error: None,
                }));
                Ok(())
            }
            TreeAction::BulkExport(store, ids) => self.export_sessions(&store, &ids),
            TreeAction::SelectFolder { store, path, ctrl, shift } => {
                self.update_folder_selection(store, path, ctrl, shift);
                self.focus_tree(ctx);
                Ok(())
            }
            TreeAction::BulkMoveFolders { from, folders, to, parent } => {
                let mut last = Ok(());
                for folder in top_level_folders(&folders) {
                    if let Err(e) = self.transfer_folder(&from, &folder, &to, &parent, false) {
                        last = Err(e);
                    }
                }
                self.clear_selection();
                last
            }
            TreeAction::BulkCopyFolders { from, folders, to, parent } => {
                let mut last = Ok(());
                for folder in top_level_folders(&folders) {
                    if let Err(e) = self.transfer_folder(&from, &folder, &to, &parent, true) {
                        last = Err(e);
                    }
                }
                last
            }
            TreeAction::BulkStyleFolders(store, folders) => {
                self.dialog = Dialog::BulkStyle {
                    target: StyleTarget::SessionFolders(store, folders),
                    icon: String::new(),
                    color: None,
                    set_icon: false,
                    set_color: false,
                };
                Ok(())
            }
        };
        if let Err(e) = result {
            self.error = Some(format!("{e:#}"));
        }
    }

    // --- Session multi-selection -------------------------------------------

    /// Clears the sessions-pane multi-selection (sessions and folders).
    fn clear_selection(&mut self) {
        self.sel_store = None;
        self.sel_ids.clear();
        self.sel_anchor = None;
        self.sel_folders.clear();
        self.sel_folder_anchor = None;
    }

    /// Applies a click on `id` in `store` to the selection. `ctrl` toggles the one
    /// row, `shift` selects the range from the anchor, neither selects just it.
    /// Selection is confined to a single store, so clicking in another store first
    /// resets it.
    fn update_selection(&mut self, store: StoreId, id: String, ctrl: bool, shift: bool) {
        // Session and folder selection are mutually exclusive.
        self.sel_folders.clear();
        self.sel_folder_anchor = None;
        if self.sel_store.as_ref() != Some(&store) {
            // Selection moves to the newly clicked store.
            self.sel_store = Some(store.clone());
            self.sel_ids.clear();
            self.sel_anchor = None;
        }
        let order = if shift && self.sel_anchor.is_some() {
            self.session_visible_order(&store)
        } else {
            Vec::new()
        };
        click_select(&mut self.sel_ids, &mut self.sel_anchor, id, ctrl, shift, &order);
        if self.sel_ids.is_empty() {
            self.clear_selection();
        }
    }

    /// The session ids of `store` in the order the tree renders them (root
    /// sessions, then folders alphabetically, recursing), honouring the active
    /// name filter — the order Shift-range selection walks.
    fn session_visible_order(&self, store: &StoreId) -> Vec<String> {
        let Some(data) = self.store_ref(store) else { return Vec::new() };
        let filter = self.filter_sessions.to_lowercase();
        let mut root = FolderNode::default();
        for folder in data.folders() {
            root.at(&folder);
        }
        for session in data.all() {
            if !filter.is_empty() && !session.name.to_lowercase().contains(&filter) {
                continue;
            }
            root.at(&session.folder).items.push(session);
        }
        let mut out = Vec::new();
        fn walk(node: &FolderNode, out: &mut Vec<String>) {
            for s in &node.items {
                out.push(s.id.clone());
            }
            for child in node.children.values() {
                walk(child, out);
            }
        }
        walk(&root, &mut out);
        out
    }

    /// Applies a click on folder `path` in `store` to the folder selection, mirroring
    /// [`update_selection`] for sessions. Mutually exclusive with session selection.
    fn update_folder_selection(&mut self, store: StoreId, path: String, ctrl: bool, shift: bool) {
        self.sel_ids.clear();
        self.sel_anchor = None;
        if self.sel_store.as_ref() != Some(&store) {
            self.sel_store = Some(store.clone());
            self.sel_folders.clear();
            self.sel_folder_anchor = None;
        }
        let order = if shift && self.sel_folder_anchor.is_some() {
            self.folder_visible_order(&store)
        } else {
            Vec::new()
        };
        click_select(&mut self.sel_folders, &mut self.sel_folder_anchor, path, ctrl, shift, &order);
        if self.sel_folders.is_empty() {
            self.clear_selection();
        }
    }

    /// Clears the macro and macro-folder multi-selection.
    fn clear_macro_selection(&mut self) {
        self.macro_sel.clear();
        self.macro_sel_anchor = None;
        self.macro_folder_sel.clear();
        self.macro_folder_anchor = None;
    }

    /// Applies a click on macro `idx` to the macro selection (Ctrl toggles,
    /// Shift selects a range in display order). Clears any folder selection.
    fn update_macro_selection(&mut self, idx: usize, ctrl: bool, shift: bool) {
        self.macro_folder_sel.clear();
        self.macro_folder_anchor = None;
        let order = if shift && self.macro_sel_anchor.is_some() {
            self.macro_tree().1
        } else {
            Vec::new()
        };
        click_select(&mut self.macro_sel, &mut self.macro_sel_anchor, idx, ctrl, shift, &order);
    }

    /// Applies a click on macro folder `path` to the folder selection.
    fn update_macro_folder_selection(&mut self, path: String, ctrl: bool, shift: bool) {
        self.macro_sel.clear();
        self.macro_sel_anchor = None;
        let order = if shift && self.macro_folder_anchor.is_some() {
            self.macro_tree().2
        } else {
            Vec::new()
        };
        click_select(&mut self.macro_folder_sel, &mut self.macro_folder_anchor, path, ctrl, shift, &order);
    }

    /// The macro tree as drawn (honouring the filter): its rows, the macro
    /// indices in display order, and the folder paths in display order — the
    /// orders Shift-range selection walks.
    fn macro_tree(&self) -> (Vec<MacroRow>, Vec<usize>, Vec<String>) {
        let needle = self.filter_macros.to_lowercase();
        let rows: Vec<MacroRow> = self
            .macros
            .macros
            .iter()
            .enumerate()
            .filter(|(_, m)| needle.is_empty() || m.name.to_lowercase().contains(&needle))
            .map(|(idx, m)| MacroRow {
                idx,
                name: m.name.clone(),
                icon: m.icon.clone(),
                color: m.color,
                desc: m.description.clone(),
                folder: m.folder.clone(),
            })
            .collect();
        let mut root = MacroNode::default();
        if needle.is_empty() {
            // Keep empty folders visible when not filtering.
            for f in self.macros.folders() {
                root.at(&f);
            }
        }
        for (ri, row) in rows.iter().enumerate() {
            root.at(&row.folder).items.push(ri);
        }
        let (mut macros, mut folders) = (Vec::new(), Vec::new());
        fn walk(prefix: &str, node: &MacroNode, rows: &[MacroRow], m: &mut Vec<usize>, f: &mut Vec<String>) {
            m.extend(node.items.iter().map(|&ri| rows[ri].idx));
            for (seg, child) in node.sorted_children() {
                let full = dialogs::join_folder(prefix, seg);
                f.push(full.clone());
                walk(&full, child, rows, m, f);
            }
        }
        walk("", &root, &rows, &mut macros, &mut folders);
        (rows, macros, folders)
    }

    /// Folder paths of `store` in the order the tree renders them (depth-first,
    /// alphanumeric) — the order Shift-range folder selection walks.
    fn folder_visible_order(&self, store: &StoreId) -> Vec<String> {
        let Some(data) = self.store_ref(store) else { return Vec::new() };
        let mut root = FolderNode::default();
        for folder in data.folders() {
            root.at(&folder);
        }
        let mut out = Vec::new();
        fn walk(prefix: &str, node: &FolderNode, out: &mut Vec<String>) {
            for (segment, child) in node.sorted_children() {
                let full = if prefix.is_empty() {
                    segment.clone()
                } else {
                    format!("{prefix}/{segment}")
                };
                out.push(full.clone());
                walk(&full, child, out);
            }
        }
        walk("", &root, &mut out);
        out
    }

    /// Gives keyboard focus to the sessions tree: re-enables arrow nav and releases
    /// any widget (e.g. a terminal) that currently holds egui focus, so it stops
    /// receiving input.
    fn focus_tree(&mut self, ctx: &egui::Context) {
        self.tree_focus = true;
        ctx.memory_mut(|m| {
            if let Some(id) = m.focused() {
                m.surrender_focus(id);
            }
        });
    }

    /// The flattened list of keyboard-navigable items in `store`, in render order
    /// (sessions first, then subfolders; a collapsed folder hides its descendants),
    /// honouring the active filter. The order Up/Down arrows walk.
    fn nav_items(&self, ctx: &egui::Context, store: &StoreId) -> Vec<NavItem> {
        let Some(data) = self.store_ref(store) else { return Vec::new() };
        let filter = self.filter_sessions.to_lowercase();
        let mut root = FolderNode::default();
        for folder in data.folders() {
            root.at(&folder);
        }
        for session in data.all() {
            if !filter.is_empty() && !session.name.to_lowercase().contains(&filter) {
                continue;
            }
            root.at(&session.folder).items.push(session);
        }
        sort_sessions(&mut root);

        let mut out = Vec::new();
        for s in &root.items {
            out.push(NavItem::Session(s.id.clone()));
        }
        self.nav_walk(ctx, store, "", &root, &filter, &mut out);
        out
    }

    fn nav_walk(
        &self,
        ctx: &egui::Context,
        store: &StoreId,
        prefix: &str,
        node: &FolderNode,
        filter: &str,
        out: &mut Vec<NavItem>,
    ) {
        for (segment, child) in node.sorted_children() {
            if !filter.is_empty() && !child.has_items() {
                continue;
            }
            let full =
                if prefix.is_empty() { segment.clone() } else { format!("{prefix}/{segment}") };
            out.push(NavItem::Folder(full.clone()));
            let has_content = !child.is_empty();
            // Filtering forces folders open; otherwise honour the stored state.
            let open =
                has_content && (!filter.is_empty() || self.folder_is_open(ctx, store, &full));
            if open {
                for s in &child.items {
                    out.push(NavItem::Session(s.id.clone()));
                }
                self.nav_walk(ctx, store, &full, child, filter, out);
            }
        }
    }

    /// The first store with any navigable items — Local, then shared sources in
    /// order; Local if none has any. The starting point for arrow nav.
    fn first_nav_store(&self, ctx: &egui::Context) -> StoreId {
        if !self.nav_items(ctx, &StoreId::Local).is_empty() {
            return StoreId::Local;
        }
        self.shared
            .iter()
            .map(|s| StoreId::Shared(s.id().to_owned()))
            .find(|st| !self.nav_items(ctx, st).is_empty())
            .unwrap_or(StoreId::Local)
    }

    /// Whether a folder is currently expanded (reads egui's stored collapse state).
    fn folder_is_open(&self, ctx: &egui::Context, store: &StoreId, full: &str) -> bool {
        use egui::containers::collapsing_header::CollapsingState;
        let id = egui::Id::unique((store_salt(store), "folder", full));
        CollapsingState::load(ctx, id).map(|s| s.is_open()).unwrap_or(false)
    }

    /// Expands or collapses a folder (writes egui's stored collapse state).
    fn set_folder_open(&self, ctx: &egui::Context, store: &StoreId, full: &str, open: bool) {
        use egui::containers::collapsing_header::CollapsingState;
        let id = egui::Id::unique((store_salt(store), "folder", full));
        let mut state = CollapsingState::load_with_default_open(ctx, id, false);
        state.set_open(open);
        state.store(ctx);
    }

    /// The index of the current single-selection cursor within `items`, if any.
    fn cursor_index(&self, store: &StoreId, items: &[NavItem]) -> Option<usize> {
        if self.sel_store.as_ref() != Some(store) {
            return None;
        }
        if self.sel_folders.len() == 1 {
            let path = self.sel_folders.iter().next().unwrap();
            return items.iter().position(|it| matches!(it, NavItem::Folder(f) if f == path));
        }
        if self.sel_ids.len() == 1 {
            let id = self.sel_ids.iter().next().unwrap();
            return items.iter().position(|it| matches!(it, NavItem::Session(s) if s == id));
        }
        None
    }

    /// Moves the keyboard cursor to a single item (replacing any selection) and
    /// asks for it to be scrolled into view.
    fn set_cursor(&mut self, store: &StoreId, item: &NavItem) {
        self.clear_selection();
        self.sel_store = Some(store.clone());
        match item {
            NavItem::Session(id) => {
                self.sel_ids.insert(id.clone());
                self.sel_anchor = Some(id.clone());
            }
            NavItem::Folder(path) => {
                self.sel_folders.insert(path.clone());
                self.sel_folder_anchor = Some(path.clone());
            }
        }
        self.scroll_to_selected = true;
    }

    /// Handles arrow/Enter keys for the sessions tree: Up/Down move the cursor,
    /// Right/Left expand/collapse a folder, Enter connects a session or toggles a
    /// folder. A no-op while a text field (the filter box) has focus. Called before
    /// the tree renders, and consumes the keys so row widgets don't also react.
    fn handle_tree_keys(&mut self, ctx: &egui::Context) {
        if !self.tree_focus
            || self.sidebar_view != SidebarView::Sessions
            || !matches!(self.dialog, Dialog::None)
            || ctx.text_edit_focused()
        {
            return;
        }
        let (down, up, right, left, enter, escape) = ctx.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowRight),
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowLeft),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        });
        // Escape leaves the tree: hand focus back to the active terminal (the
        // counterpart to the Sessions-pane shortcut). Only consumed while the tree
        // has focus, so terminals keep their own Escape.
        if escape {
            if !self.tabs.is_empty() {
                self.tree_focus = false;
                self.focus_active_pane = true;
                ctx.request_repaint();
            }
            return;
        }
        if !(down || up || right || left || enter) {
            return;
        }
        // Navigate within the store that holds the selection; with none, start in
        // the first store that has any items (Local, then shared sources in order).
        let store = self.sel_store.clone().unwrap_or_else(|| self.first_nav_store(ctx));
        let items = self.nav_items(ctx, &store);
        if items.is_empty() {
            return;
        }
        let cursor = self.cursor_index(&store, &items);
        if down {
            let next = cursor.map(|i| (i + 1).min(items.len() - 1)).unwrap_or(0);
            let item = items[next].clone();
            self.set_cursor(&store, &item);
        } else if up {
            let prev = cursor.map(|i| i.saturating_sub(1)).unwrap_or(items.len() - 1);
            let item = items[prev].clone();
            self.set_cursor(&store, &item);
        } else if let Some(i) = cursor {
            match &items[i] {
                NavItem::Folder(path) => {
                    let path = path.clone();
                    if right {
                        self.set_folder_open(ctx, &store, &path, true);
                    } else if left {
                        self.set_folder_open(ctx, &store, &path, false);
                    } else if enter {
                        let open = self.folder_is_open(ctx, &store, &path);
                        self.set_folder_open(ctx, &store, &path, !open);
                    }
                    self.scroll_to_selected = true;
                }
                NavItem::Session(id) => {
                    if enter
                        && let Some(session) = self.session_in(&store, id)
                    {
                        // connect_session hands keyboard focus to the opened session.
                        self.connect_session(&session, ctx);
                    }
                }
            }
        }
        ctx.request_repaint();
    }

    /// Exports the given sessions to a JSON file the user picks.
    fn export_sessions(&mut self, store: &StoreId, ids: &[String]) -> anyhow::Result<()> {
        let sessions: Vec<Session> =
            ids.iter().filter_map(|id| self.session_in(store, id)).collect();
        if sessions.is_empty() {
            return Ok(());
        }
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export selected sessions")
            .set_file_name("wazowski-sessions.json")
            .add_filter("JSON", &["json"])
            .save_file()
        else {
            return Ok(());
        };
        let json = serde_json::to_string_pretty(&sessions)?;
        std::fs::write(&path, json)?;
        Ok(())
    }

    /// Writes the Local sessions as a `.zip` of the exploded shared-source tree
    /// (`.folder` + `.wzsession` files). Extracting it into a git repo or shared
    /// folder yields a ready-to-use shared source. No usernames/secrets travel.
    fn export_local_zip(&self, dest: &std::path::Path) -> anyhow::Result<()> {
        let files = wazowski_core::tree::explode(&self.sessions);
        write_session_zip(&files, dest)
    }

    // --- Store routing ------------------------------------------------------

    fn shared_mut(&mut self, id: &str) -> Option<&mut SharedSource> {
        self.shared.iter_mut().find(|s| s.id() == id)
    }

    /// A read-only reference to the given store.
    fn store_ref(&self, store: &StoreId) -> Option<&SessionStore> {
        match store {
            StoreId::Local => Some(&self.sessions),
            StoreId::Shared(id) => self.shared.iter().find(|s| s.id() == id).map(|s| s.store()),
        }
    }

    /// Moves or copies a folder (with all its subfolders and sessions) to a new
    /// parent, possibly in a different store.
    fn transfer_folder(
        &mut self,
        from: &StoreId,
        folder: &str,
        to: &StoreId,
        parent: &str,
        copy: bool,
    ) -> anyhow::Result<()> {
        let new_base = dialogs::join_folder(parent, dialogs::split_folder(folder).1);
        if new_base == folder && from == to {
            return Ok(()); // no-op
        }
        // Can't move a folder into itself or its own subtree (same store).
        if !copy && from == to && folders::is_within(&new_base, folder) {
            anyhow::bail!("can't move a folder into itself");
        }
        let repath =
            |f: &str| -> String { folders::repath(f, folder, &new_base).unwrap_or_else(|| f.to_owned()) };

        // Same-store move is just a re-path (handles subtree + collisions).
        if !copy && from == to {
            return self.store_rename_folder(from, folder, &new_base);
        }

        // Snapshot the subtree from the source.
        let src = self.store_ref(from).ok_or_else(|| anyhow::anyhow!("source is gone"))?;
        let folders: Vec<String> =
            src.folders().into_iter().filter(|f| folders::is_within(f, folder)).collect();
        let sessions: Vec<Session> = src
            .all()
            .iter()
            .filter(|s| folders::is_within(&s.folder, folder))
            .cloned()
            .collect();

        // Recreate in the destination.
        self.store_add_folder(to, &new_base)?;
        for f in &folders {
            self.store_add_folder(to, &repath(f))?;
        }
        for session in &sessions {
            let mut moved = session.clone();
            if copy {
                moved.id = Session::new("", "", "").id;
            }
            moved.folder = repath(&session.folder);
            self.store_upsert(to, moved)?;
        }

        // For a move, remove the originals.
        if !copy {
            for session in &sessions {
                self.store_remove(from, &session.id)?;
            }
            self.store_remove_folder(from, folder)?;
        }
        Ok(())
    }

    /// Records a recently connected session and persists the change.
    fn remember_recent(&mut self, id: &str) {
        self.settings.remember_recent(id);
        self.save_settings_or_report();
    }

    /// Finds a session by id in the local store or any shared source.
    fn find_session_anywhere(&self, id: &str) -> Option<(StoreId, Session)> {
        if let Some(s) = self.sessions.get(id) {
            return Some((StoreId::Local, s.clone()));
        }
        for source in &self.shared {
            if let Some(s) = source.store().get(id) {
                return Some((StoreId::Shared(source.id().to_owned()), s.clone()));
            }
        }
        None
    }

    /// Finds a session by id anywhere (local or a shared source) without cloning
    /// it — for read-only uses like building a tooltip, where the owned `Session`
    /// and its `StoreId` from [`find_session_anywhere`] aren't needed.
    fn find_session_ref(&self, id: &str) -> Option<&Session> {
        if let Some(s) = self.sessions.get(id) {
            return Some(s);
        }
        self.shared.iter().find_map(|source| source.store().get(id))
    }

    /// The recent sessions that still exist, as (store, id, name), newest first.
    fn recent_sessions(&self) -> Vec<(StoreId, String, String)> {
        self.settings
            .recent
            .iter()
            .filter_map(|id| {
                self.find_session_anywhere(id).map(|(store, s)| (store, id.clone(), s.name))
            })
            .collect()
    }

    /// A cloned session from the given store.
    fn session_in(&self, store: &StoreId, id: &str) -> Option<Session> {
        match store {
            StoreId::Local => self.sessions.get(id).cloned(),
            StoreId::Shared(sid) => {
                self.shared.iter().find(|s| s.id() == sid).and_then(|s| s.store().get(id).cloned())
            }
        }
    }

    fn store_upsert(&mut self, store: &StoreId, session: Session) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.upsert(session),
            StoreId::Shared(id) => self.offline_guard(id)?.upsert(session),
        }
    }

    fn store_remove(&mut self, store: &StoreId, id: &str) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.remove(id).map(|_| ()),
            StoreId::Shared(sid) => self.offline_guard(sid)?.remove(id),
        }
    }

    fn store_move(&mut self, store: &StoreId, id: &str, folder: &str) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.move_to_folder(id, folder),
            StoreId::Shared(sid) => self.offline_guard(sid)?.move_to_folder(id, folder),
        }
    }

    fn store_add_folder(&mut self, store: &StoreId, name: &str) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.add_folder(name).map(|_| ()),
            StoreId::Shared(sid) => self.offline_guard(sid)?.add_folder(name),
        }
    }

    fn store_rename_folder(&mut self, store: &StoreId, old: &str, new: &str) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.rename_folder(old, new),
            StoreId::Shared(sid) => self.offline_guard(sid)?.rename_folder(old, new),
        }
    }

    fn store_remove_folder(&mut self, store: &StoreId, name: &str) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.remove_folder(name),
            StoreId::Shared(sid) => self.offline_guard(sid)?.remove_folder(name),
        }
    }

    fn store_folder_style(&self, store: &StoreId, folder: &str) -> Option<FolderStyle> {
        match store {
            StoreId::Local => self.sessions.folder_style(folder).cloned(),
            StoreId::Shared(sid) => {
                self.shared.iter().find(|s| s.id() == sid)?.store().folder_style(folder).cloned()
            }
        }
    }

    fn store_set_folder_style(
        &mut self,
        store: &StoreId,
        folder: &str,
        style: FolderStyle,
    ) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.set_folder_style(folder, style),
            StoreId::Shared(sid) => self.offline_guard(sid)?.set_folder_style(folder, style),
        }
    }

    /// A folder's description in the given store (empty if none).
    fn store_folder_description(&self, store: &StoreId, folder: &str) -> String {
        self.store_ref(store).map(|s| s.folder_description(folder).to_owned()).unwrap_or_default()
    }

    fn store_set_folder_description(
        &mut self,
        store: &StoreId,
        folder: &str,
        description: &str,
    ) -> anyhow::Result<()> {
        match store {
            StoreId::Local => self.sessions.set_folder_description(folder, description),
            StoreId::Shared(sid) => {
                self.offline_guard(sid)?.set_folder_description(folder, description)
            }
        }
    }

    /// Returns the shared source for writing, or an error if it is offline.
    fn offline_guard(&mut self, id: &str) -> anyhow::Result<&mut SharedSource> {
        let source = self
            .shared_mut(id)
            .ok_or_else(|| anyhow::anyhow!("that shared source is gone"))?;
        if !source.available() {
            anyhow::bail!("the share is offline; changes are disabled until it is reachable");
        }
        Ok(source)
    }

    fn remove_source(&mut self, id: &str) -> anyhow::Result<()> {
        self.sources_config.remove(id)?;
        self.shared.retain(|s| s.id() != id);
        sources::delete_git_token(id);
        Ok(())
    }

    /// Moves the tab at `from` to insertion slot `to` in the current ordering
    /// (a slot in `0..=len`), and keeps the moved tab active. Tabs reference each
    /// other by id, not index, so reordering the `Vec` is safe.
    fn move_tab(&mut self, from: usize, to: usize) {
        if from >= self.tabs.len() {
            return;
        }
        let tab = self.tabs.remove(from);
        // Removing `from` shifts every later slot down by one.
        let ins = (if to > from { to - 1 } else { to }).min(self.tabs.len());
        self.tabs.insert(ins, tab);
        self.active = ins;
    }

    fn tab_strip(&mut self, ui: &mut egui::Ui) {
        let mut close = None;
        let mut pane_action: Option<SplitButton> = None;
        let mut baud_delta: Option<i32> = None;
        let mut tab_action: Option<TabAct> = None;
        // Precompute everything the two Sides closures read, so neither needs to
        // borrow `self` (Sides takes both closures at once).
        let active = self.active;
        let tab_count = self.tabs.len();
        let hints: Vec<String> = self.tabs.iter().map(|t| self.tab_hint(t)).collect();
        // Which tabs can save/print output: terminal tabs with a live pane.
        // Cheap structural check — never materialize the scrollback just to probe
        // it (that String is rebuilt on demand when the user actually saves/prints).
        let has_output: Vec<bool> = self
            .tabs
            .iter()
            .map(|t| matches!(&t.content, TabContent::Terminal(p) if p.count() > 0))
            .collect();
        // "Paste password" is offered on terminal tabs when the feature is on and
        // a vault exists to read from.
        let paste_pw_enabled =
            self.settings.paste_password_enabled && Vault::exists(&self.vault_path);
        let is_terminal: Vec<bool> =
            self.tabs.iter().map(|t| matches!(t.content, TabContent::Terminal(_))).collect();
        let labels: Vec<String> = self
            .tabs
            .iter()
            .map(|tab| {
                let name: String = tab.label.chars().take(28).collect();
                match &tab.content {
                    TabContent::Connecting(c) if c.error.is_some() => format!("⚠ {name}"),
                    TabContent::Connecting(_) => format!("⏳ {name}"),
                    TabContent::Terminal(_) => name,
                    TabContent::Remote(_) => name,
                    TabContent::Detached { .. } => format!("⇄ {name}"),
                }
            })
            .collect();
        // Stable tab ids, so drag-reordering can keep the right tab active and
        // give each tab a drag id that doesn't shift as tabs move.
        let tab_ids: Vec<u64> = self.tabs.iter().map(|t| t.id).collect();
        // Each tab's text color matches its saved session's color in the tree.
        let tab_colors: Vec<Option<Color32>> = self
            .tabs
            .iter()
            .map(|t| {
                let sid = t.session_id.as_deref()?;
                session_text_color(self.find_session_ref(sid)?)
            })
            .collect();
        let serial_baud = self.active_serial_baud();
        let (show_split, has_multiple_panes) = match self.tabs.get(self.active).map(|t| &t.content) {
            Some(TabContent::Terminal(p)) => (true, p.count() > 1),
            _ => (false, false),
        };
        let mut broadcast = self.broadcast;
        // When the active tab is attached to tmux, the split/broadcast buttons
        // drive tmux itself instead of egui panes (see tmux_split / tmux_set_sync).
        let in_tmux = self.active_tmux_session().is_some();
        let tmux_sync = in_tmux && self.tabs.get(self.active).is_some_and(|t| t.tmux_sync);
        let mut toggle_sync = false;
        let mut chord: Option<u8> = None;
        // Remote-desktop (RDP/VNC) toolbar ops for the active tab, if any.
        let active_remote: Option<RemoteKind> = match self.tabs.get(self.active).map(|t| &t.content) {
            Some(TabContent::Remote(r)) => Some(r.kind()),
            _ => None,
        };
        let mut remote_op: Option<RemoteOp> = None;
        let mut clicked_tab = None;
        // A drag-to-reorder of the tab strip, applied after the UI pass: (from, to)
        // where `to` is the insertion slot in the current ordering.
        let mut reorder: Option<(usize, usize)> = None;
        // Live tab-drag state, read before the closures (which can't borrow self)
        // and committed after.
        let drag_id: Option<u64> = self.tab_drag.as_ref().map(|d| d.id);
        let drag_offset: f32 = self.tab_drag.as_ref().map_or(0.0, |d| d.offset);
        let mut start_drag: Option<(u64, f32)> = None; // (tab id, pointer→center offset)
        let mut end_drag = false;
        let mut new_shell = false;
        // The new-shell "+" only makes sense where the tab area is showing; in the
        // full-area rail views (Settings / Tools / Vault) the tabs are hidden.
        let show_new_shell = !matches!(
            self.sidebar_view,
            SidebarView::Settings | SidebarView::Tools | SidebarView::Vault
        );

        egui::containers::Sides::new().shrink_left().spacing(6.0).show(
            ui,
            |ui| {
                // A solid (non-floating) bar that shows when the tabs overflow,
                // drawn under the tabs rather than over them.
                ui.style_mut().spacing.scroll = egui::style::ScrollStyle::solid();
                // The strip only scrolls horizontally, so let a plain (vertical)
                // mouse wheel scroll it — no need to hold Shift to move through tabs.
                ui.style_mut().always_scroll_the_only_direction = true;
                egui::ScrollArea::horizontal()
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            // Tab rects (index-aligned), for computing where a
                            // dragged tab should drop.
                            let mut tab_rects: Vec<egui::Rect> = Vec::with_capacity(labels.len());
                            for (i, label) in labels.iter().enumerate() {
                                // The tab being dragged is faded to a placeholder; a
                                // floating copy is painted at the cursor below.
                                let is_dragged = drag_id == Some(tab_ids[i]);
                                ui.scope(|ui| {
                                if is_dragged {
                                    ui.set_opacity(0.35);
                                }
                                // A selectable tab that also senses dragging, so it
                                // can be clicked to switch *and* dragged to reorder.
                                // Keyed by stable tab id so the drag id is steady.
                                let resp = ui
                                    .push_id(tab_ids[i], |ui| {
                                        let text = match tab_colors[i] {
                                            Some(c) => RichText::new(label.as_str()).color(c),
                                            None => RichText::new(label.as_str()),
                                        };
                                        // No selected fill (it drowned out colored
                                        // labels); the active tab gets an outline.
                                        // The close ✕ sits inside the tab, right of
                                        // the name: the tab reserves a slot for it and
                                        // a small button is placed over that slot (the
                                        // later widget wins the click).
                                        let x_slot = egui::IdSalt::new(("tab-close", tab_ids[i]));
                                        let atom = egui::Button::selectable(
                                            false,
                                            (text, egui::Atom::custom(x_slot, egui::Vec2::splat(16.0))),
                                        )
                                        .sense(egui::Sense::click_and_drag())
                                        .atom_ui(ui);
                                        let resp = atom.response.clone();
                                        if let Some(slot) = atom.rect(x_slot)
                                            && tab_close_button(ui, slot, resp.rect, tab_ids[i])
                                        {
                                            close = Some(i);
                                        }
                                        if i == active {
                                            let v = ui.visuals();
                                            ui.painter().rect_stroke(
                                                resp.rect,
                                                v.widgets.inactive.corner_radius,
                                                // Match the session's color; plain tabs
                                                // use the theme's selection color.
                                                egui::Stroke::new(
                                                    1.5,
                                                    tab_colors[i].unwrap_or(v.selection.bg_fill),
                                                ),
                                                egui::StrokeKind::Inside,
                                            );
                                        }
                                        resp
                                    })
                                    .inner;
                                tab_rects.push(resp.rect);
                                // Ignore clicks while a drag is in progress so the
                                // release doesn't select a tab.
                                if resp.clicked() && drag_id.is_none() {
                                    clicked_tab = Some(i);
                                }
                                // Middle-click duplicates the tab.
                                if resp.middle_clicked() && drag_id.is_none() {
                                    tab_action = Some(TabAct::Duplicate(i));
                                }
                                if resp.drag_started() && drag_id.is_none() {
                                    let press_x = ui
                                        .input(|inp| inp.pointer.press_origin().map(|p| p.x))
                                        .unwrap_or(resp.rect.center().x);
                                    start_drag = Some((tab_ids[i], resp.rect.center().x - press_x));
                                }
                                delayed_tooltip(ui, &resp, &hints[i]);
                                resp.context_menu(|ui| {
                                    if tab_count > 1 && ui.button("Close others").clicked() {
                                        tab_action = Some(TabAct::CloseOthers(i));
                                        ui.close();
                                    }
                                    if has_output[i] {
                                        if ui.button("Save output…").clicked() {
                                            tab_action = Some(TabAct::SaveOutput(i));
                                            ui.close();
                                        }
                                        if ui
                                            .button("Print output")
                                            .on_hover_text("Send the output to a printer")
                                            .clicked()
                                        {
                                            tab_action = Some(TabAct::PrintOutput(i));
                                            ui.close();
                                        }
                                    }
                                    if paste_pw_enabled
                                        && is_terminal[i]
                                        && ui
                                            .button("Paste password…")
                                            .on_hover_text(
                                                "Type a vault password into this session \
                                                 (asks for the master password)",
                                            )
                                            .clicked()
                                    {
                                        tab_action = Some(TabAct::PastePassword(i));
                                        ui.close();
                                    }
                                    ui.separator();
                                    // Generic actions, in alphanumeric order.
                                    if ui.button("Duplicate").clicked() {
                                        tab_action = Some(TabAct::Duplicate(i));
                                        ui.close();
                                    }
                                });
                                ui.separator();
                                });
                            }
                            // While a tab is being dragged (tracked by id in
                            // self.tab_drag, so it survives the live reorder), move it
                            // to the slot under the cursor each frame so the other tabs
                            // shift aside, and paint a floating copy that follows the
                            // pointer smoothly. The drag ends when the button is up.
                            if let Some(did) = drag_id {
                                let didx = tab_ids.iter().position(|&id| id == did);
                                let px = ui.input(|inp| inp.pointer.latest_pos().map(|p| p.x));
                                if let (Some(didx), Some(px)) = (didx, px) {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
                                    let slot = tab_rects.iter().filter(|r| r.center().x < px).count();
                                    if slot != didx && slot != didx + 1 {
                                        reorder = Some((didx, slot));
                                    }
                                    if let Some(&rect) = tab_rects.get(didx) {
                                        let ghost = egui::Rect::from_center_size(
                                            egui::pos2(px + drag_offset, rect.center().y),
                                            rect.size(),
                                        );
                                        let fill = ui.visuals().selection.bg_fill;
                                        let text_color = tab_colors[didx]
                                            .unwrap_or_else(|| ui.visuals().strong_text_color());
                                        let font = egui::TextStyle::Button.resolve(ui.style());
                                        ui.painter().rect_filled(ghost, 4.0, fill);
                                        ui.painter().text(
                                            ghost.center(),
                                            egui::Align2::CENTER_CENTER,
                                            &labels[didx],
                                            font,
                                            text_color,
                                        );
                                    }
                                }
                                if !ui.input(|inp| inp.pointer.primary_down()) {
                                    end_drag = true;
                                }
                            }
                            // New-tab button at the end of the tab list (only where
                            // the tab area is visible, not in Settings/Tools/Vault).
                            if show_new_shell
                                && ui
                                    .button("+")
                                    .on_hover_text("New local shell (Ctrl+Shift+T)")
                                    .clicked()
                            {
                                new_shell = true;
                            }
                        });
                    });
            },
            |ui| {
                // Sides adds right widgets right-to-left, so add in reverse order.
                if let Some(baud) = serial_baud {
                    if ui.button("+").on_hover_text("Raise baud (Ctrl+Shift+Up)").clicked() {
                        baud_delta = Some(1);
                    }
                    ui.label(format!("{baud} baud"));
                    if ui.button("−").on_hover_text("Lower baud (Ctrl+Shift+Down)").clicked() {
                        baud_delta = Some(-1);
                    }
                    ui.separator();
                }
                // Sides renders right-to-left, so the first widget added is the
                // rightmost. Add Broadcast first so the visible order reads
                // Split right | Split down | Broadcast, with Broadcast on the right.
                if show_split {
                    // In tmux, Broadcast toggles the session's synchronize-panes
                    // (the one tmux action that mirrors typed input across panes),
                    // and is always available. Otherwise it broadcasts to egui
                    // panes and only makes sense with more than one pane; when
                    // there's one it's greyed out but its state and a tooltip show.
                    let bc_enabled = in_tmux || has_multiple_panes;
                    let bc_selected = if in_tmux { tmux_sync } else { broadcast && has_multiple_panes };
                    let resp =
                        ui.add_enabled(bc_enabled, egui::Button::new("⇉").selected(bc_selected));
                    let resp = if in_tmux {
                        resp.on_hover_text(
                            "Broadcast: toggle tmux synchronize-panes (type into every pane at once)",
                        )
                    } else {
                        resp.on_hover_text("Broadcast: send input to eligible panes in this tab")
                            .on_disabled_hover_text(
                                "Broadcast sends input to eligible panes in this tab. \
                                 Split this tab into multiple panes to enable it.",
                            )
                    };
                    if resp.clicked() {
                        if in_tmux {
                            toggle_sync = true;
                        } else {
                            broadcast = !broadcast;
                        }
                    }
                    let (down_tip, right_tip) = if in_tmux {
                        ("Split the tmux pane top/bottom", "Split the tmux pane left/right")
                    } else {
                        ("Split pane down", "Split pane right")
                    };
                    if ui.button("⇩").on_hover_text(down_tip).clicked() {
                        pane_action = Some(SplitButton::Split(SplitDir::Vertical));
                    }
                    if ui.button("⇥").on_hover_text(right_tip).clicked() {
                        pane_action = Some(SplitButton::Split(SplitDir::Horizontal));
                    }
                    // tmux prefix-chord shortcuts sit to the left of the split
                    // group. Sides renders right-to-left, so add them in reverse
                    // of their intended left-to-right order.
                    if in_tmux {
                        for &(label, key, tip) in TMUX_CHORDS.iter().rev() {
                            if ui.button(label).on_hover_text(tip).clicked() {
                                chord = Some(key);
                            }
                        }
                    }
                }
                // Remote-desktop ops. Sides is right-to-left, so add rightmost
                // first; visible order ends up Screenshot | Paste text | (RDP:
                // Ctrl+Alt+Del | Win).
                if let Some(kind) = active_remote {
                    if kind == RemoteKind::Rdp {
                        if ui.button("Win").on_hover_text("Send the Windows (Super) key").clicked() {
                            remote_op = Some(RemoteOp::WinKey);
                        }
                        if ui
                            .button("Ctrl+Alt+Del")
                            .on_hover_text("Send Ctrl+Alt+Delete to the session")
                            .clicked()
                        {
                            remote_op = Some(RemoteOp::CtrlAltDel);
                        }
                    }
                    if ui
                        .button("Paste text")
                        .on_hover_text("Type this computer's clipboard text into the session")
                        .clicked()
                    {
                        remote_op = Some(RemoteOp::TypeClipboard);
                    }
                    if ui
                        .button("Screenshot")
                        .on_hover_text("Save a PNG image of the session")
                        .clicked()
                    {
                        remote_op = Some(RemoteOp::Screenshot);
                    }
                }
            },
        );
        if let Some(op) = remote_op {
            let ctx = ui.ctx().clone();
            self.apply_remote_op(op, &ctx);
        }
        self.broadcast = broadcast;
        if toggle_sync {
            self.tmux_set_sync(!tmux_sync);
        }
        if let Some(key) = chord {
            self.send_tmux_chord(key);
        }
        if let Some((id, offset)) = start_drag {
            self.tab_drag = Some(TabDrag { id, offset });
            // Grabbing a tab selects it.
            if let Some(i) = self.tabs.iter().position(|t| t.id == id) {
                self.active = i;
                self.leave_overlay_view();
            }
        }
        if let Some((from, to)) = reorder {
            self.move_tab(from, to);
            self.leave_overlay_view();
        } else if let Some(i) = clicked_tab {
            self.active = i;
            // Leave a full-area rail view so the clicked tab is shown.
            self.leave_overlay_view();
        }
        if end_drag {
            self.tab_drag = None;
        }
        if new_shell {
            self.leave_overlay_view();
            self.open_local_shell(ui.ctx());
        }
        match pane_action {
            // In tmux, split tmux itself; otherwise split the egui panes.
            Some(SplitButton::Split(dir)) if in_tmux => self.tmux_split(dir),
            Some(SplitButton::Split(dir)) => self.split_active_pane(dir, ui.ctx()),
            None => {}
        }
        if let Some(delta) = baud_delta {
            self.adjust_baud(delta);
        }
        match tab_action {
            Some(TabAct::Duplicate(i)) => {
                let ctx = ui.ctx().clone();
                self.duplicate_tab(i, &ctx);
            }
            Some(TabAct::SaveOutput(i)) => self.save_tab_output(i),
            Some(TabAct::PrintOutput(i)) => self.print_tab_output(i),
            Some(TabAct::PastePassword(i)) => {
                if let Some(tab) = self.tabs.get(i) {
                    let tab_id = tab.id;
                    self.open_paste_password(tab_id);
                }
            }
            Some(TabAct::CloseOthers(i)) => {
                let keep_id = self.tabs[i].id;
                if self.settings.confirm_close_others {
                    self.dialog = Dialog::ConfirmCloseOthers { keep_id, dont_ask: false };
                } else {
                    self.close_other_tabs(keep_id);
                }
            }
            None => {}
        }
        if let Some(i) = close {
            self.request_close_tab(i);
        }
    }

    /// Returns to the Sessions view if a full-area rail view (Settings/Tools/
    /// Vault) is showing, so a clicked tab or new shell becomes visible.
    fn leave_overlay_view(&mut self) {
        if matches!(
            self.sidebar_view,
            SidebarView::Settings | SidebarView::Tools | SidebarView::Vault
        ) {
            self.sidebar_view = SidebarView::Sessions;
        }
    }

    /// Whether the left pane can be collapsed right now: only for the tab-showing
    /// views (Sessions / Files / Macros) and only when a tab is actually open. In
    /// Tools / Vault / Settings the pane *is* the content, so collapsing it makes
    /// no sense.
    fn can_collapse_sidebar(&self) -> bool {
        !self.tabs.is_empty()
            && !matches!(
                self.sidebar_view,
                SidebarView::Tools | SidebarView::Vault | SidebarView::Settings
            )
    }

    fn central(&mut self, ui: &mut egui::Ui) {
        // Left-rail views (Settings / Tools / Vault) replace the terminal area.
        // A small left margin keeps their content off the pane edge.
        let pad = egui::Frame::new().inner_margin(egui::Margin { left: 10, right: 0, top: 0, bottom: 0 });
        if self.sidebar_view == SidebarView::Settings {
            pad.show(ui, |ui| self.render_settings(ui));
            return;
        }
        if self.sidebar_view == SidebarView::Tools {
            pad.show(ui, |ui| self.render_tools(ui));
            return;
        }
        if self.sidebar_view == SidebarView::Vault {
            pad.show(ui, |ui| self.render_vault_view(ui));
            return;
        }
        match self.tabs.get(self.active).map(|t| &t.content) {
            Some(TabContent::Terminal(panes)) if panes.all_exited() => {
                self.render_ended_tab(ui);
                return;
            }
            Some(TabContent::Detached { host_tab }) => {
                let host = *host_tab;
                self.render_detached_tab(ui, host);
                return;
            }
            _ => {}
        }

        // The find-in-terminals bar sits above the terminal area.
        if self.find.is_some() {
            self.render_find_bar(ui);
        }

        // A terminal shouldn't take keystrokes while a modal dialog is open.
        let interactive = matches!(self.dialog, Dialog::None);
        // Collect retry/copy actions to apply after the borrow ends.
        let mut retry = None;
        let active = self.active;
        let broadcast = self.broadcast;
        let search = self
            .find
            .as_ref()
            .filter(|f| !f.query.is_empty())
            .map(|f| SearchQuery { needle: f.query.clone(), case_sensitive: f.case_sensitive });
        let mut broadcast_src: Option<(u64, Vec<u8>)> = None;
        let mut connect_recent: Option<(StoreId, String)> = None;
        // Only the empty (no-tab) screen lists recents; skip the lookups otherwise.
        let recents =
            if self.tabs.get(active).is_none() { self.recent_sessions() } else { Vec::new() };
        // Sessions that can be moved into a split pane: other single-terminal tabs.
        let targets: Vec<SwapTarget> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(i, t)| {
                *i != active
                    && matches!(&t.content, TabContent::Terminal(p) if p.count() == 1 && !p.all_exited())
            })
            .map(|(_, t)| SwapTarget { tab_id: t.id, label: t.label.clone() })
            .collect();
        let mut pane_action: Option<PaneAction> = None;
        let font_size =
            self.tabs.get(active).map(|t| t.font_size).unwrap_or(self.settings.terminal_font_size);
        let highlights = self.highlights.compiled();
        // Read the focus request before borrowing self.tabs; record whether a
        // terminal actually rendered (so the request survives a "Connecting" tab)
        // and whether one was clicked. Applied after the match (avoids a double
        // borrow of self).
        let focus_request = self.focus_active_pane;
        let mut focus_used = false;
        let mut clicked_terminal = false;
        match self.tabs.get_mut(active) {
            Some(tab) => match &mut tab.content {
                TabContent::Terminal(panes) => {
                    let origin = tab.origin_term;
                    let transparent = paint_terminal_backdrop(
                        ui,
                        &self.theme,
                        &mut self.bg_images,
                        &mut self.error,
                    );
                    let result = panes.show(
                        ui,
                        interactive,
                        broadcast,
                        search.as_ref(),
                        &targets,
                        origin,
                        font_size,
                        highlights,
                        &mut pane_action,
                        focus_request,
                        Some(self.keymap.get(Action::Paste)),
                        TermLook { palette: &self.term_palette, transparent },
                    );
                    broadcast_src = result.broadcast;
                    clicked_terminal = result.clicked;
                    focus_used = true;
                }
                TabContent::Connecting(c) => {
                    if let Some(action) = connecting_view(ui, c, tab.id) {
                        retry = Some(action);
                    }
                }
                TabContent::Remote(remote) => remote.ui(ui),
                TabContent::Detached { .. } => {}
            },
            None => {
                // The welcome backdrop: the terminal image (if enabled), with
                // the digital rain falling over it.
                if self.theme.welcome_image
                    && let Some(img) = &self.theme.terminal_image
                    && let Some(e) = self.bg_images.paint(ui, ui.max_rect(), img)
                {
                    self.error = Some(e);
                }
                if self.theme.digital_rain {
                    crate::theme::paint_digital_rain(ui, ui.max_rect(), self.theme.accent.color());
                }
                ui.vertical_centered(|ui| {
                    ui.add_space(ui.available_height() / 4.0);
                    ui.heading("Wazowski");
                    ui.add_space(8.0);
                    ui.label(RichText::new("Double-click a session, or open a local shell.").weak());
                    ui.add_space(8.0);
                    if ui.button("New local shell").clicked() {
                        self.open_local_shell(ui.ctx());
                    }
                    if !recents.is_empty() {
                        ui.add_space(16.0);
                        ui.label(RichText::new("Resume a recent session").strong());
                        ui.add_space(4.0);
                        for (store, id, name) in &recents {
                            if ui.button(format!("🖥 {name}")).clicked() {
                                connect_recent = Some((store.clone(), id.clone()));
                            }
                        }
                    }
                });
            }
        }
        // The focus request is consumed once a terminal has actually rendered (so a
        // session that opens via a "Connecting" tab still grabs focus when ready).
        if focus_used {
            self.focus_active_pane = false;
        }
        // Clicking into a terminal hands keyboard focus to it (tree nav pauses).
        if clicked_terminal {
            self.tree_focus = false;
        }
        if let Some((store, id)) = connect_recent
            && let Some(session) = self.session_in(&store, &id)
        {
            let ctx = ui.ctx().clone();
            self.remember_recent(&id);
            self.connect_session(&session, &ctx);
        }
        if let Some(action) = retry {
            let ctx = ui.ctx().clone();
            match action {
                ConnectingAction::Retry(tab_id) => self.retry_tab(tab_id, &ctx),
                ConnectingAction::TrustHost(tab_id) => self.trust_host_for_tab(tab_id, &ctx),
                ConnectingAction::RejectHost(tab_id) => self.reject_host_for_tab(tab_id),
            }
        }
        if let Some(action) = pane_action {
            let ctx = ui.ctx().clone();
            self.handle_pane_action(action, &ctx);
        }
        // Ctrl+scroll on the active terminal adjusts the global font size.
        let zoom = match self.tabs.get_mut(active).map(|t| &mut t.content) {
            Some(TabContent::Terminal(panes)) => {
                let focused = panes.focused_id();
                panes.get_mut(focused).map(|t| t.take_zoom()).unwrap_or(0.0)
            }
            _ => 0.0,
        };
        if zoom != 0.0 {
            self.nudge_active_font_size(zoom.signum());
        }
        // Multi-exec: mirror the focused pane's input to the OTHER panes in the
        // *active tab only*. Broadcast must never reach a tab the user can't see,
        // so this deliberately touches `self.tabs[active]` and nothing else. The
        // source only ever comes from the active tab (only it renders), and with a
        // single pane there are no other panes, so broadcast can't expand input.
        if broadcast
            && let Some((src_id, bytes)) = broadcast_src
            && !bytes.is_empty()
            && let Some(tab) = self.tabs.get_mut(active)
            && let TabContent::Terminal(panes) = &mut tab.content
        {
            let mut meta = Vec::new();
            panes.for_each(|t| meta.push((t.id(), t.broadcast_excluded())));
            let recipients = broadcast_typed_recipients(&meta, src_id);
            panes.for_each(|t| {
                if recipients.contains(&t.id()) {
                    t.write(&bytes);
                }
            });
        }
    }

    /// The find bar: a query field, case toggle, live match count, and close.
    fn render_find_bar(&mut self, ui: &mut egui::Ui) {
        let Some(mut find) = self.find.take() else { return };
        let count = self.count_matches(&find);
        let mut close = false;
        egui::Panel::top("find-bar").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.label("🔍 Find:");
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut find.query)
                        .desired_width(240.0)
                        .hint_text("text in the visible terminals"),
                );
                if find.just_opened {
                    resp.request_focus();
                    find.just_opened = false;
                }
                ui.checkbox(&mut find.case_sensitive, "Case sensitive");
                let label = if find.query.is_empty() {
                    String::new()
                } else {
                    format!("{count} match(es)")
                };
                ui.label(RichText::new(label).weak());
                if ui.button(icons::X).on_hover_text("Close (Esc)").clicked() {
                    close = true;
                }
            });
            ui.add_space(3.0);
        });
        if close || ui.input(|i| i.key_pressed(Key::Escape)) {
            self.find = None;
        } else {
            self.find = Some(find);
        }
    }

    /// Total occurrences of the find query across the active tab's visible panes.
    fn count_matches(&self, find: &FindState) -> usize {
        if find.query.is_empty() {
            return 0;
        }
        let Some(TabContent::Terminal(panes)) = self.tabs.get(self.active).map(|t| &t.content)
        else {
            return 0;
        };
        let needle =
            if find.case_sensitive { find.query.clone() } else { find.query.to_lowercase() };
        panes
            .ids()
            .iter()
            .filter_map(|id| panes.get(*id))
            .map(|t| {
                let hay = if find.case_sensitive {
                    t.screen_text()
                } else {
                    t.screen_text().to_lowercase()
                };
                count_occurrences(&hay, &needle)
            })
            .sum()
    }

    /// Shows the placeholder for a tab whose session is displayed in a split pane
    /// on another tab, with a button to bring it back here.
    fn render_detached_tab(&mut self, ui: &mut egui::Ui, host_tab: u64) {
        let host_label = self
            .tabs
            .iter()
            .find(|t| t.id == host_tab)
            .map(|t| t.label.clone())
            .unwrap_or_else(|| "another tab".to_owned());
        let active = self.active;
        let mut bring_back = false;
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() / 3.0);
            ui.label(RichText::new("⇄ This session is shown in a split pane").heading());
            ui.add_space(6.0);
            ui.label(RichText::new(format!("on tab “{host_label}”.")).weak());
            ui.add_space(12.0);
            if ui.button("Bring back here").clicked() {
                bring_back = true;
            }
        });
        if bring_back {
            self.bring_back(active);
        }
    }

    /// Returns a detached tab's session from its host split pane back to this tab.
    fn bring_back(&mut self, detached_index: usize) {
        let my_id = self.tabs[detached_index].id;
        let TabContent::Detached { host_tab } = self.tabs[detached_index].content else { return };
        let Some(host_idx) = self.tabs.iter().position(|t| t.id == host_tab) else { return };
        let term = if let TabContent::Terminal(panes) = &mut self.tabs[host_idx].content {
            panes.moved_from(my_id).and_then(|tid| panes.remove_leaf(tid)).map(|(t, _)| t)
        } else {
            None
        };
        if let Some(term) = term {
            self.tabs[detached_index].origin_term = Some(term.id());
            self.tabs[detached_index].content = TabContent::Terminal(Box::new(Panes::new(term)));
            self.tabs[detached_index].connected_at.get_or_insert_with(std::time::Instant::now);
            self.active = detached_index;
        }
    }

    /// Shows the "session ended" banner for a terminal tab whose session closed,
    /// with its frozen output below and Restart / Save / Close actions.
    fn render_ended_tab(&mut self, ui: &mut egui::Ui) {
        enum EndAct {
            Restart,
            Save,
            Print,
            Close,
        }
        let active = self.active;
        let label = self.tabs.get(active).map(|t| t.label.clone()).unwrap_or_default();
        let can_restart = self.tabs.get(active).and_then(|t| t.restart.as_ref()).is_some();
        let mut act = None;
        egui::Panel::top("ended-banner").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("● {label} — session ended"))
                        .color(ui.visuals().warn_fg_color),
                );
                if ui
                    .add_enabled(can_restart, egui::Button::new("Restart"))
                    .on_hover_text("Reconnect / reopen this session")
                    .clicked()
                {
                    act = Some(EndAct::Restart);
                }
                if ui.button("Save output…").clicked() {
                    act = Some(EndAct::Save);
                }
                if ui.button("Print output").on_hover_text("Send the output to a printer").clicked()
                {
                    act = Some(EndAct::Print);
                }
                if ui.button("Close").clicked() {
                    act = Some(EndAct::Close);
                }
            });
            ui.add_space(4.0);
        });
        // The frozen terminal, read-only.
        if let Some(tab) = self.tabs.get_mut(active)
            && let TabContent::Terminal(panes) = &mut tab.content
        {
            let fs = tab.font_size;
            let transparent = paint_terminal_backdrop(ui, &self.theme, &mut self.bg_images, &mut self.error);
            let look = TermLook { palette: &self.term_palette, transparent };
            let _ = panes.show(ui, false, false, None, &[], None, fs, &[], &mut None, false, None, look);
        }
        match act {
            Some(EndAct::Restart) => {
                let ctx = ui.ctx().clone();
                self.restart_tab(active, &ctx);
            }
            Some(EndAct::Save) => self.save_tab_output(active),
            Some(EndAct::Print) => self.print_tab_output(active),
            Some(EndAct::Close) => self.close_tab(active),
            None => {}
        }
    }

    /// Restarts an ended tab's session in place, from its recorded origin.
    fn restart_tab(&mut self, index: usize, ctx: &egui::Context) {
        enum What {
            Shell,
            Ssh(Box<ConnectParams>),
            Serial(Box<SerialConfig>),
        }
        let what = match self.tabs.get(index).and_then(|t| t.restart.as_ref()) {
            Some(RestartKind::Shell) => What::Shell,
            Some(RestartKind::Ssh(p)) => What::Ssh(p.clone()),
            Some(RestartKind::Serial(c)) => What::Serial(c.clone()),
            None => return,
        };
        let size = TermSize::default();
        match what {
            What::Shell => {
                let repaint = ctx.clone();
                match LocalPty::spawn(size, move || repaint.request_repaint()) {
                    Ok((pty, output)) => {
                        let term = Terminal::new(Box::new(pty), output, size);
                        self.tabs[index].origin_term = Some(term.id());
                        self.tabs[index].content =
                            TabContent::Terminal(Box::new(Panes::new(Box::new(term))));
                        self.tabs[index].connected_at = Some(std::time::Instant::now());
                    }
                    Err(e) => self.error = Some(format!("Could not start a shell: {e:#}")),
                }
            }
            What::Serial(config) => {
                let repaint = ctx.clone();
                match SerialBackend::open(&config, move || repaint.request_repaint()) {
                    Ok((backend, output)) => {
                        let term = Terminal::new(Box::new(backend), output, size);
                        self.tabs[index].origin_term = Some(term.id());
                        self.tabs[index].content =
                            TabContent::Terminal(Box::new(Panes::new(Box::new(term))));
                        self.tabs[index].connected_at = Some(std::time::Instant::now());
                    }
                    Err(e) => self.error = Some(format!("Could not reopen the serial port: {e:#}")),
                }
            }
            What::Ssh(params) => {
                // Turn the tab back into a connecting tab; poll_connections will
                // re-establish the terminal (and re-arm restart) on success.
                let title = self.tabs[index].label.clone();
                let pending = PendingConnect::spawn((*params).clone(), ctx);
                let tab = &mut self.tabs[index];
                tab.content = TabContent::Connecting(Box::new(Connecting {
                    params: *params,
                    title,
                    pending: Some(pending),
                    log: Vec::new(),
                    status: "Reconnecting…".into(),
                    error: None,
                    host_key: None,
                }));
                tab.files = None;
            }
        }
    }

    /// Saves the tab's original session's scrollback + screen to a chosen file.
    fn save_tab_output(&mut self, index: usize) {
        let text = match self.tabs.get(index) {
            Some(tab) => match &tab.content {
                TabContent::Terminal(panes) => {
                    let id = tab.origin_term.unwrap_or_else(|| panes.focused_id());
                    panes.get(id).or_else(|| panes.get(panes.focused_id())).map(|t| t.full_text())
                }
                _ => None,
            },
            None => None,
        };
        let Some(text) = text else { return };
        if let Some(path) =
            rfd::FileDialog::new().set_file_name("terminal-output.txt").save_file()
            && let Err(e) = std::fs::write(&path, text)
        {
            self.error = Some(format!("Could not save output: {e}"));
        }
    }

    /// The tab's original session's full text (scrollback + screen), if available.
    fn tab_output_text(&self, index: usize) -> Option<String> {
        let tab = self.tabs.get(index)?;
        match &tab.content {
            TabContent::Terminal(panes) => {
                let id = tab.origin_term.unwrap_or_else(|| panes.focused_id());
                panes.get(id).or_else(|| panes.get(panes.focused_id())).map(|t| t.full_text())
            }
            _ => None,
        }
    }

    /// Sends the tab's output to a printer via the platform print command.
    fn print_tab_output(&mut self, index: usize) {
        let Some(text) = self.tab_output_text(index) else { return };
        if let Err(e) = print_text(&text) {
            self.error = Some(format!("Could not print output: {e}"));
        }
    }

    fn start_port_scan(&mut self) {
        let n = &mut self.network;
        n.port_open.clear();
        n.port_error = None;
        let Some(ip) = network::resolve(n.port_target.trim()) else {
            n.port_error = Some("Enter a valid IP address or hostname.".into());
            return;
        };
        let ports: Vec<u16> = match n.port_mode {
            PortMode::Common => network::COMMON_PORTS.iter().map(|(p, _)| *p).collect(),
            PortMode::Custom => network::parse_ports(&n.port_spec),
        };
        if ports.is_empty() {
            n.port_error = Some("No ports to scan — check the list/range.".into());
            return;
        }
        n.port_scan = Some(network::scan_ports(ip, ports, std::time::Duration::from_millis(400)));
    }

    fn start_subnet_scan(&mut self) {
        let n = &mut self.network;
        n.subnet_hosts.clear();
        n.subnet_error = None;
        let Some(hosts) = network::parse_cidr(n.subnet_cidr.trim()) else {
            n.subnet_error = Some("Enter a CIDR like 10.0.0.0/24 (≤ /16).".into());
            return;
        };
        n.subnet_scan = Some(network::scan_subnet(hosts, std::time::Duration::from_millis(300)));
    }

    fn start_ping(&mut self) {
        let host = self.network.port_target.trim().to_owned();
        if host.is_empty() {
            self.network.ping_status = Some("Enter a host to ping.".into());
            return;
        }
        self.network.ping_status = Some(format!("Pinging {host}…"));
        self.network.ping = Some(network::ping_host(host));
    }

    /// Opens the Tools pane and runs `tool` against a session's `host`.
    fn session_network_tool(&mut self, host: &str, tool: NetTool) {
        let host = host.trim().to_owned();
        match tool {
            NetTool::Ping => {
                self.show_tool(ToolsItem::PortScan);
                self.network.port_target = host;
                self.start_ping();
            }
            NetTool::PortScanCommon => {
                self.show_tool(ToolsItem::PortScan);
                self.network.port_target = host;
                self.network.port_mode = PortMode::Common;
                self.start_port_scan();
            }
            NetTool::PortScanWellKnown => {
                self.show_tool(ToolsItem::PortScan);
                self.network.port_target = host;
                self.network.port_mode = PortMode::Custom;
                self.network.port_spec = "1-1024".into();
                self.start_port_scan();
            }
            NetTool::SubnetScan => match network::resolve(&host) {
                Some(std::net::IpAddr::V4(ip)) => {
                    self.show_tool(ToolsItem::IpScanner);
                    let o = ip.octets();
                    self.network.subnet_cidr = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
                    self.start_subnet_scan();
                }
                _ => {
                    self.network.subnet_error =
                        Some(format!("Could not resolve {host} to an IPv4 address."));
                }
            },
        }
    }

    /// Resolves a vault entry id to a bearer-token string: a Token entry's token
    /// or a Password entry's password. `None` when the id is empty, the vault is
    /// locked, or the entry is missing or not a token/password.
    fn bearer_from_vault(&self, entry_id: &str) -> Option<String> {
        if entry_id.is_empty() {
            return None;
        }
        match self.vault.unlocked()?.resolve(entry_id)? {
            Secret::Token { token, .. } => Some(token.clone()),
            Secret::Password { password, .. } => Some(password.clone()),
            Secret::PrivateKey { .. } => None,
        }
    }

    /// Renders an optional "Authorization" vault-token picker for the web tools.
    /// Returns the UI so the caller places it; mutates the selected id in place.
    fn token_picker_section(
        ui: &mut egui::Ui,
        entries: &[EntryInfo],
        vault_unlocked: bool,
        selected: &mut String,
        state: &mut VaultPickerState,
    ) {
        egui::CollapsingHeader::new("Authorization (optional)").show(ui, |ui| {
            if !vault_unlocked {
                ui.label(RichText::new("Unlock the vault to use a saved token.").weak());
                return;
            }
            ui.label(
                RichText::new("Pick a token to send as 'Authorization: Bearer <token>'.").weak(),
            );
            vault_picker_ui(
                ui,
                entries,
                &[SecretCategory::Token, SecretCategory::Password],
                selected,
                state,
            );
            if !selected.is_empty() && ui.small_button("Clear token").clicked() {
                selected.clear();
            }
        });
    }

    /// Resolves a session's launch credentials from the vault: the username to
    /// use (the credential's own username overrides the session's when the
    /// session has none) and the password, when the vault is unlocked and the
    /// session references a stored Password. Missing/locked → no password (the
    /// external client prompts).
    fn resolve_launch_creds(&self, session: &Session) -> (String, Option<String>) {
        let mut user = session.username.clone();
        let mut password = None;
        if let Auth::Vault { entry } = &session.auth
            && !entry.is_empty()
            && let Some(vault) = self.vault.unlocked()
            && let Some(Secret::Password { username, password: pw }) = vault.resolve(entry)
        {
            // The entry's username overrides the session's (as for SSH), so a
            // named credential carries its own login everywhere.
            if let Some(u) = username.as_ref().filter(|u| !u.is_empty()) {
                user = u.clone();
            }
            password = Some(pw.clone());
        }
        (user, password)
    }

    /// The Tools view (left-rail): servers, network tools, host tools.
    fn render_tools(&mut self, ui: &mut egui::Ui) {
        self.drain_network_scans(ui);
        match self.tools_item {
            ToolsItem::ServerHttp => self.render_server_panel(ui, ServerKind::Http),
            ToolsItem::ServerTftp => self.render_server_panel(ui, ServerKind::Tftp),
            ToolsItem::ServerSftp => self.render_server_panel(ui, ServerKind::Sftp),
            ToolsItem::ServerIperf => self.render_server_panel(ui, ServerKind::Iperf),
            ToolsItem::IpScanner => self.tools_ip_scanner(ui),
            ToolsItem::PortScan => self.tools_port_scan(ui),
            ToolsItem::WakeOnLan => self.tools_wol(ui),
            ToolsItem::JsonPull => self.tools_json_pull(ui),
            ToolsItem::ApiTool => self.tools_api(ui),
            ToolsItem::OpenPorts => self.tools_open_ports(ui),
            ToolsItem::IpInfo => self.tools_ip_info(ui),
        }
    }

    /// Drains any running network scan/ping handles into their result buffers.
    fn drain_network_scans(&mut self, ui: &mut egui::Ui) {
        if let Some(h) = self.network.port_scan.take() {
            for hit in h.drain() {
                self.network.port_open.push((hit.port, hit.service));
            }
            if h.running() {
                self.network.port_scan = Some(h);
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
            } else {
                self.network.port_open.sort_unstable();
                self.network.port_open.dedup();
            }
        }
        if let Some(h) = self.network.ping.take() {
            for msg in h.drain() {
                self.network.ping_status = Some(msg);
            }
            if h.running() {
                self.network.ping = Some(h);
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
            }
        }
        if let Some(h) = self.network.subnet_scan.take() {
            for hit in h.drain() {
                self.network.subnet_hosts.push(hit);
            }
            if h.running() {
                self.network.subnet_scan = Some(h);
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
            } else {
                self.network.subnet_hosts.sort_by_key(|h| u32::from(h.ip));
            }
        }
    }

    /// Port Scan tool: scan a host's ports and/or ping it.
    fn tools_port_scan(&mut self, ui: &mut egui::Ui) {
        let mut start_port = false;
        let mut start_ping = false;
        ui.add_space(6.0);
        ui.heading("Port Scan");
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Host:");
            ui.add(
                egui::TextEdit::singleline(&mut self.network.port_target)
                    .hint_text("IP or hostname")
                    .desired_width(180.0),
            );
            ui.radio_value(&mut self.network.port_mode, PortMode::Common, "Common");
            ui.radio_value(&mut self.network.port_mode, PortMode::Custom, "Ports:");
            ui.add_enabled(
                self.network.port_mode == PortMode::Custom,
                egui::TextEdit::singleline(&mut self.network.port_spec)
                    .hint_text("22,80,443 or 1-1024")
                    .desired_width(140.0),
            );
        });
        ui.horizontal(|ui| {
            let scanning = self.network.port_scan.is_some();
            if ui.add_enabled(!scanning, egui::Button::new("Scan")).clicked() {
                start_port = true;
            }
            if scanning {
                ui.spinner();
                if ui.button("Stop").clicked()
                    && let Some(h) = &self.network.port_scan
                {
                    h.cancel();
                }
            }
            let pinging = self.network.ping.is_some();
            if ui.add_enabled(!pinging, egui::Button::new("Ping")).clicked() {
                start_ping = true;
            }
            if pinging {
                ui.spinner();
            }
            if let Some(e) = &self.network.port_error {
                dialogs::error_label(ui, e);
            }
        });
        if let Some(s) = &self.network.ping_status {
            ui.label(RichText::new(s).weak());
        }
        if !self.network.port_open.is_empty() {
            let list = self
                .network
                .port_open
                .iter()
                .map(|(p, s)| if s.is_empty() { p.to_string() } else { format!("{p} ({s})") })
                .collect::<Vec<_>>()
                .join(", ");
            ui.label(format!("Open: {list}"));
        } else if self.network.port_scan.is_none() && !self.network.port_target.is_empty() {
            ui.label(RichText::new("No open ports found (or not scanned yet).").weak());
        }
        if start_port {
            self.start_port_scan();
        }
        if start_ping {
            self.start_ping();
        }
    }

    /// IP Scanner tool: ping-sweep a subnet and probe common services.
    fn tools_ip_scanner(&mut self, ui: &mut egui::Ui) {
        let mut start_subnet = false;
        let mut scan_host: Option<String> = None;
        ui.add_space(6.0);
        ui.heading("IP Scanner");
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Subnet:");
            ui.add(
                egui::TextEdit::singleline(&mut self.network.subnet_cidr)
                    .hint_text("10.0.0.0/24")
                    .desired_width(180.0),
            );
            let scanning = self.network.subnet_scan.is_some();
            if ui.add_enabled(!scanning, egui::Button::new("Ping sweep")).clicked() {
                start_subnet = true;
            }
            if scanning {
                ui.spinner();
                if ui.button("Stop").clicked()
                    && let Some(h) = &self.network.subnet_scan
                {
                    h.cancel();
                }
            }
        });
        if let Some(e) = &self.network.subnet_error {
            dialogs::error_label(ui, e);
        }
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for host in &self.network.subnet_hosts {
                ui.horizontal(|ui| {
                    let dot_color = if host.pingable {
                        Color32::from_rgb(90, 200, 90)
                    } else {
                        ui.visuals().weak_text_color()
                    };
                    ui.colored_label(dot_color, format!("● {}", host.ip));
                    let svc = host
                        .services
                        .iter()
                        .map(|(_, s)| *s)
                        .collect::<Vec<_>>()
                        .join(", ");
                    if !svc.is_empty() {
                        ui.label(RichText::new(svc).weak());
                    }
                    if ui.small_button("Port scan").clicked() {
                        scan_host = Some(host.ip.to_string());
                    }
                });
            }
        });
        if start_subnet {
            self.start_subnet_scan();
        }
        if let Some(ip) = scan_host {
            self.network.port_target = ip;
            self.network.port_mode = PortMode::Common;
            self.tools_item = ToolsItem::PortScan;
            self.start_port_scan();
        }
    }

    /// Wake-on-LAN tool: send a magic packet to a MAC address.
    fn tools_wol(&mut self, ui: &mut egui::Ui) {
        let mut send_wol = false;
        ui.add_space(6.0);
        ui.heading("Wake-on-LAN");
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("MAC:");
            ui.add(
                egui::TextEdit::singleline(&mut self.network.wol_mac)
                    .hint_text("AA:BB:CC:DD:EE:FF")
                    .desired_width(180.0),
            );
            if ui.button("Send magic packet").clicked() {
                send_wol = true;
            }
        });
        if let Some(s) = &self.network.wol_status {
            ui.label(RichText::new(s).weak());
        }
        if send_wol {
            self.network.wol_status = Some(match network::parse_mac(&self.network.wol_mac) {
                Some(mac) => match network::send_wol(mac) {
                    Ok(()) => "Magic packet sent.".into(),
                    Err(e) => format!("Failed: {e}"),
                },
                None => "Enter a valid MAC address.".into(),
            });
        }
    }

    /// Host Tools ▸ Open Ports: this machine's listening sockets.
    fn tools_open_ports(&mut self, ui: &mut egui::Ui) {
        let mut refresh_local = false;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading("Open Ports");
            if ui.button("Refresh").clicked() {
                refresh_local = true;
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            match &self.network.local_ports {
                None => {
                    ui.label(RichText::new("Click Refresh to list this host's open ports.").weak());
                }
                Some(ports) if ports.is_empty() => {
                    ui.label(RichText::new("No listening ports found.").weak());
                }
                Some(ports) => {
                    egui::Grid::new("local-ports").num_columns(3).striped(true).show(ui, |ui| {
                        ui.label(RichText::new("Proto").strong());
                        ui.label(RichText::new("Address").strong());
                        ui.label(RichText::new("Process").strong());
                        ui.end_row();
                        for p in ports {
                            ui.label(&p.proto);
                            ui.label(&p.address);
                            ui.label(&p.process);
                            ui.end_row();
                        }
                    });
                }
            }
        });
        if refresh_local {
            match network::local_listening_ports() {
                Ok(ports) => self.network.local_ports = Some(ports),
                Err(e) => self.error = Some(e),
            }
        }
    }

    /// Re-runs the current jq filter (or pretty-prints) against the fetched JSON.
    fn apply_json_filter(&mut self) {
        let w = &mut self.webtools;
        if w.json_raw.is_empty() {
            return;
        }
        let filter = w.json_filter.trim();
        if filter.is_empty() {
            w.json_output = network::pretty_json(&w.json_raw);
            w.json_error = None;
        } else {
            match network::jq_filter(&w.json_raw, filter) {
                Ok(out) => {
                    w.json_output = out;
                    w.json_error = None;
                }
                Err(e) => w.json_error = Some(e),
            }
        }
    }

    /// Network Tools ▸ JSON/jq Puller: fetch JSON from a URL and filter with jq.
    fn tools_json_pull(&mut self, ui: &mut egui::Ui) {
        let vault_entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        let vault_unlocked = self.vault.unlocked().is_some();
        let polled = self.webtools.json_job.as_ref().and_then(|j| j.poll());
        if let Some(result) = polled {
            self.webtools.json_job = None;
            match result {
                Ok(body) => {
                    self.webtools.json_raw = body;
                    self.apply_json_filter();
                }
                Err(e) => {
                    self.webtools.json_error = Some(e);
                    self.webtools.json_output.clear();
                }
            }
        } else if self.webtools.json_job.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
        }

        ui.add_space(6.0);
        ui.heading("JSON / jq Puller");
        ui.label(RichText::new("Fetch JSON from a URL, then optionally filter it with jq.").weak());
        ui.separator();
        let fetching = self.webtools.json_job.is_some();
        let mut fetch = false;
        let mut apply = false;
        let mut delete_req: Option<(HistoryList, String)> = None;
        egui::Grid::new("json-pull").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
            ui.label("URL");
            if let Some(v) = history_box(
                ui,
                "json-url",
                &mut self.webtools.json_url,
                &self.settings.json_urls,
                "https://example.com/api.json",
            ) {
                delete_req = Some((HistoryList::JsonUrl, v));
            }
            ui.end_row();
            ui.label("jq filter");
            if let Some(v) = history_box(
                ui,
                "json-filter",
                &mut self.webtools.json_filter,
                &self.settings.jq_filters,
                ".buildNumber   (blank = pretty-print)",
            ) {
                delete_req = Some((HistoryList::JqFilter, v));
            }
            ui.end_row();
        });
        if let Some((list, value)) = delete_req {
            self.dialog = Dialog::ConfirmDeleteHistory { list, value };
        }
        Self::token_picker_section(
            ui,
            &vault_entries,
            vault_unlocked,
            &mut self.webtools.json_token,
            &mut self.webtools.json_token_picker,
        );
        ui.horizontal(|ui| {
            let can_fetch = !fetching && !self.webtools.json_url.trim().is_empty();
            if ui.add_enabled(can_fetch, egui::Button::new("Fetch")).clicked() {
                fetch = true;
            }
            if ui
                .add_enabled(!self.webtools.json_raw.is_empty(), egui::Button::new("Apply filter"))
                .on_hover_text("Re-run the filter on the last response without re-fetching")
                .clicked()
            {
                apply = true;
            }
            if fetching {
                ui.spinner();
                ui.label("Fetching…");
            }
            if !self.webtools.json_output.is_empty() && ui.button("Copy output").clicked() {
                ui.ctx().copy_text(self.webtools.json_output.clone());
            }
        });
        if let Some(e) = &self.webtools.json_error {
            dialogs::error_label(ui, e);
        }
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut self.webtools.json_output.as_str())
                    .code_editor()
                    .desired_width(f32::INFINITY),
            );
        });

        if fetch {
            let url = self.webtools.json_url.trim().to_owned();
            crate::settings::remember_in(&mut self.settings.json_urls, &url);
            let filter = self.webtools.json_filter.trim().to_owned();
            if !filter.is_empty() {
                crate::settings::remember_in(&mut self.settings.jq_filters, &filter);
            }
            self.save_settings_or_report();
            let headers = match self.bearer_from_vault(&self.webtools.json_token) {
                Some(t) => vec![("Authorization".to_owned(), format!("Bearer {t}"))],
                None => Vec::new(),
            };
            self.webtools.json_error = None;
            self.webtools.json_job = Some(jobs::spawn_job(move || {
                network::http_fetch(network::HttpRequest {
                    method: "GET".to_owned(),
                    url,
                    headers,
                    body: None,
                })
                .map(|r| r.body)
            }));
        } else if apply {
            self.apply_json_filter();
        }
    }

    /// Network Tools ▸ API Tool: a minimal HTTP client (push/pull).
    fn tools_api(&mut self, ui: &mut egui::Ui) {
        let vault_entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        let vault_unlocked = self.vault.unlocked().is_some();
        let polled = self.webtools.api_job.as_ref().and_then(|j| j.poll());
        if let Some(result) = polled {
            self.webtools.api_job = None;
            match result {
                Ok(resp) => {
                    self.webtools.api_response = Some(resp);
                    self.webtools.api_error = None;
                }
                Err(e) => self.webtools.api_error = Some(e),
            }
        } else if self.webtools.api_job.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
        }

        ui.add_space(6.0);
        ui.heading("API Tool");
        ui.label(RichText::new("Send an HTTP request and view the response.").weak());
        ui.separator();
        let sending = self.webtools.api_job.is_some();
        let mut send = false;
        let mut api_delete: Option<(HistoryList, String)> = None;
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("api-method")
                .selected_text(self.webtools.api_method.as_str())
                .width(90.0)
                .show_ui(ui, |ui| {
                    for m in [
                        ApiMethod::Get,
                        ApiMethod::Post,
                        ApiMethod::Put,
                        ApiMethod::Patch,
                        ApiMethod::Delete,
                    ] {
                        ui.selectable_value(&mut self.webtools.api_method, m, m.as_str());
                    }
                });
            if let Some(v) = history_box(
                ui,
                "api-url",
                &mut self.webtools.api_url,
                &self.settings.api_urls,
                "https://api.example.com/v1/thing",
            ) {
                api_delete = Some((HistoryList::ApiUrl, v));
            }
        });
        if let Some((list, value)) = api_delete {
            self.dialog = Dialog::ConfirmDeleteHistory { list, value };
        }
        ui.add_space(4.0);
        ui.label("Headers (one per line, `Key: Value`)");
        ui.add(
            egui::TextEdit::multiline(&mut self.webtools.api_headers)
                .desired_rows(2)
                .desired_width(f32::INFINITY)
                .hint_text("Authorization: Bearer …"),
        );
        Self::token_picker_section(
            ui,
            &vault_entries,
            vault_unlocked,
            &mut self.webtools.api_token,
            &mut self.webtools.api_token_picker,
        );
        if self.webtools.api_method.has_body() {
            ui.add_space(4.0);
            ui.label("Body");
            ui.add(
                egui::TextEdit::multiline(&mut self.webtools.api_body)
                    .code_editor()
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            );
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let can_send = !sending && !self.webtools.api_url.trim().is_empty();
            if ui.add_enabled(can_send, egui::Button::new("Send")).clicked() {
                send = true;
            }
            if sending {
                ui.spinner();
                ui.label("Sending…");
            }
        });
        if let Some(e) = &self.webtools.api_error {
            dialogs::error_label(ui, e);
        }
        ui.separator();
        if let Some(resp) = &self.webtools.api_response {
            let body = resp.body.clone();
            ui.horizontal(|ui| {
                let color = if resp.status < 400 {
                    Color32::from_rgb(90, 200, 90)
                } else {
                    dialogs::error_color(ui)
                };
                ui.label(RichText::new(format!("{} {}", resp.status, resp.status_text)).color(color).strong());
                if ui.button("Copy body").clicked() {
                    ui.ctx().copy_text(body.clone());
                }
            });
            egui::CollapsingHeader::new("Response headers").id_salt("api-resp-headers").show(ui, |ui| {
                for (k, v) in &resp.headers {
                    ui.label(format!("{k}: {v}"));
                }
            });
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let pretty = network::pretty_json(&body);
                ui.add(
                    egui::TextEdit::multiline(&mut pretty.as_str())
                        .code_editor()
                        .desired_width(f32::INFINITY),
                );
            });
        }

        if send {
            let mut headers: Vec<(String, String)> = self
                .webtools
                .api_headers
                .lines()
                .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())))
                .filter(|(k, _)| !k.is_empty())
                .collect();
            // Inject the vault token as a bearer header unless one was typed in.
            if let Some(token) = self.bearer_from_vault(&self.webtools.api_token)
                && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            {
                headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
            }
            let body = self
                .webtools
                .api_method
                .has_body()
                .then(|| self.webtools.api_body.clone())
                .filter(|b| !b.is_empty());
            let url = self.webtools.api_url.trim().to_owned();
            crate::settings::remember_in(&mut self.settings.api_urls, &url);
            self.save_settings_or_report();
            let req = network::HttpRequest {
                method: self.webtools.api_method.as_str().to_owned(),
                url,
                headers,
                body,
            };
            self.webtools.api_error = None;
            self.webtools.api_job = Some(jobs::spawn_job(move || network::http_fetch(req)));
        }
    }

    /// Host Tools ▸ IP Address Viewer: public + private addressing.
    fn tools_ip_info(&mut self, ui: &mut egui::Ui) {
        let polled = self.webtools.public_ip_job.as_ref().and_then(|j| j.poll());
        if let Some(result) = polled {
            self.webtools.public_ip_job = None;
            self.webtools.public_ip =
                Some(result.unwrap_or_else(|e| format!("(lookup failed: {e})")));
        } else if self.webtools.public_ip_job.is_some() {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(150));
        }
        if self.webtools.ip_info.is_none() {
            self.webtools.ip_info = Some(network::ip_info());
        }

        ui.add_space(6.0);
        ui.heading("IP Address Viewer");
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                self.webtools.ip_info = Some(network::ip_info());
            }
            let looking = self.webtools.public_ip_job.is_some();
            if ui
                .add_enabled(!looking, egui::Button::new("Look up public IP"))
                .on_hover_text("Makes an external request to api.ipify.org")
                .clicked()
            {
                self.webtools.public_ip = None;
                self.webtools.public_ip_job = Some(jobs::spawn_job(network::public_ip));
            }
            if looking {
                ui.spinner();
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Public IP:").strong());
                match &self.webtools.public_ip {
                    Some(ip) => {
                        ui.monospace(ip);
                        if ui.small_button("Copy").clicked() {
                            ui.ctx().copy_text(ip.clone());
                        }
                    }
                    None => {
                        ui.label(RichText::new("— click “Look up public IP”").weak());
                    }
                }
            });
            if let Some(info) = &self.webtools.ip_info {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Gateway:").strong());
                    ui.monospace(info.gateway.as_deref().unwrap_or("—"));
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("DNS:").strong());
                    ui.monospace(if info.dns.is_empty() { "—".to_owned() } else { info.dns.join(", ") });
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Domain:").strong());
                    ui.monospace(info.domain.as_deref().unwrap_or("—"));
                });
                ui.add_space(8.0);
                ui.label(RichText::new("Private addresses").strong());
                if info.interfaces.is_empty() {
                    ui.label(RichText::new("No non-loopback interfaces found.").weak());
                } else {
                    egui::Grid::new("ip-ifaces").num_columns(2).striped(true).show(ui, |ui| {
                        ui.label(RichText::new("Interface").strong());
                        ui.label(RichText::new("Address").strong());
                        ui.end_row();
                        for iface in &info.interfaces {
                            ui.label(&iface.name);
                            ui.monospace(format!("{}/{}", iface.ip, iface.prefix));
                            ui.end_row();
                        }
                    });
                }
            }
        });
    }

    /// A single protocol server: config row at top, live console below.
    fn render_server_panel(&mut self, ui: &mut egui::Ui, kind: ServerKind) {
        let Some(idx) = self.servers.iter().position(|e| e.config.kind == kind) else { return };
        let mut changed = false;
        let mut start = false;
        let mut stop = false;
        let binds = wazowski_servers::bind_options();

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading(format!("{} server", kind.label()));
            match &self.servers[idx].running {
                Some(r) => {
                    ui.colored_label(Color32::GREEN, format!("● {}", r.addr()));
                }
                None => {
                    ui.label(RichText::new("○ stopped").weak());
                }
            }
        });
        ui.separator();

        {
            let entry = &mut self.servers[idx];
            egui::Grid::new(("server-cfg", kind.label()))
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    if kind.uses_root() {
                        ui.label("Folder:");
                        ui.horizontal(|ui| {
                            let mut s = entry.config.root.display().to_string();
                            if ui
                                .add(egui::TextEdit::singleline(&mut s).desired_width(280.0))
                                .changed()
                            {
                                entry.config.root = s.into();
                                changed = true;
                            }
                            if ui.button("Browse…").clicked()
                                && let Some(dir) = rfd::FileDialog::new().pick_folder()
                            {
                                entry.config.root = dir;
                                changed = true;
                            }
                        });
                        ui.end_row();
                    }
                    ui.label("Interface:");
                    let current = binds
                        .iter()
                        .find(|(_, ip)| *ip == entry.config.bind)
                        .map(|(l, _)| l.clone())
                        .unwrap_or_else(|| entry.config.bind.to_string());
                    egui::ComboBox::from_id_salt(("bind", kind.label()))
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (label, ip) in &binds {
                                if ui.selectable_label(entry.config.bind == *ip, label).clicked() {
                                    entry.config.bind = *ip;
                                    changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label("Port:");
                    let mut port = entry.config.port.to_string();
                    if ui
                        .add(egui::TextEdit::singleline(&mut port).desired_width(80.0))
                        .changed()
                        && let Ok(p) = port.trim().parse::<u16>()
                    {
                        entry.config.port = p;
                        changed = true;
                    }
                    ui.end_row();

                    if matches!(kind, ServerKind::Sftp) {
                        ui.label("Username:");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut entry.config.username)
                                    .desired_width(160.0),
                            )
                            .changed()
                        {
                            changed = true;
                        }
                        ui.end_row();
                        ui.label("Password:");
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut entry.config.password)
                                    .password(true)
                                    .desired_width(160.0),
                            )
                            .changed()
                        {
                            changed = true;
                        }
                        ui.end_row();
                    }
                    if matches!(kind, ServerKind::Tftp | ServerKind::Sftp) {
                        ui.label("Writable:");
                        if ui.checkbox(&mut entry.config.writable, "allow uploads").changed() {
                            changed = true;
                        }
                        ui.end_row();
                    }
                });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let running = entry.is_running();
                if running {
                    if ui.button("⏹ Stop").clicked() {
                        stop = true;
                    }
                } else if ui.button("▶ Start").clicked() {
                    start = true;
                }
                ui.add_enabled_ui(!running, |ui| {
                    ui.checkbox(&mut entry.auto_stop, "Stop after");
                    ui.add_enabled(
                        entry.auto_stop,
                        egui::TextEdit::singleline(&mut entry.stop_minutes).desired_width(44.0),
                    );
                    ui.label("minutes");
                });
                if let Some(t) = entry.stop_at {
                    let secs = t.saturating_duration_since(std::time::Instant::now()).as_secs();
                    ui.label(RichText::new(format!("⏱ stops in {}m", secs / 60 + 1)).weak());
                }
            });
        }
        if let Some(task) = &self.admin_task {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Running: {}…", task.label));
            });
        }
        ui.separator();

        egui::ScrollArea::vertical()
            .id_salt(("server-console", kind.label()))
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                let log = &self.servers[idx].log;
                if log.is_empty() {
                    ui.label(
                        RichText::new("Console output appears here once the server starts.").weak(),
                    );
                }
                for line in log.iter().rev().take(1000).rev() {
                    ui.label(RichText::new(line).monospace().size(11.0));
                }
            });

        if changed {
            let cfg = self.servers[idx].config.clone();
            if let Err(e) = self.servers_store.upsert(cfg) {
                self.error = Some(format!("{e:#}"));
            }
        }
        if start {
            let (auto, mins) = {
                let e = &self.servers[idx];
                (e.auto_stop, e.stop_minutes.trim().parse::<u64>().ok())
            };
            let auto_stop = if auto { mins.filter(|m| *m > 0) } else { None };
            if auto && auto_stop.is_none() {
                self.error = Some("Enter a positive number of minutes for the stop timer.".into());
            } else {
                let id = self.servers[idx].config.id.clone();
                let ctx = ui.ctx().clone();
                self.start_server(&id, auto_stop, &ctx);
            }
        }
        if stop {
            let id = self.servers[idx].config.id.clone();
            self.stop_server(&id);
        }
    }

    /// The Vault view's central area: edit the selected credential, with a
    /// master-password-gated reveal.
    fn render_vault_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        if !matches!(self.vault, VaultState::Unlocked(_)) {
            ui.heading("Vault");
            ui.separator();
            ui.label(
                RichText::new("Unlock or create the vault in the left pane to manage credentials.")
                    .weak(),
            );
            return;
        }
        let Some(mut form) = self.vault_form.take() else {
            ui.heading("Vault");
            ui.separator();
            ui.label(
                RichText::new("Select a credential on the left, or click + to add one.").weak(),
            );
            return;
        };
        let editing = form.original.is_some();
        let show = self.vault_show_value;
        let show_pass = self.vault_show_passphrase;
        let (mut save, mut delete, mut reveal, mut cancel) = (false, false, false, false);
        let mut eye_clicked = false;
        let mut eye_clicked_pass = false;
        let mut derive_public = false;
        let mut gen_request: Option<wazowski_ssh::KeyAlgo> = None;

        // For the id hint next to the name (the vault borrow ends with the closure).
        let id_vault = self.vault.unlocked();
        ui.heading(if editing { "Edit credential" } else { "New credential" });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("vault-edit").num_columns(2).spacing([8.0, 8.0]).show(ui, |ui| {
                ui.label("Name:");
                // The name is freely editable, including when editing (a rename
                // keeps the entry's id, so sessions stay linked).
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut form.name).desired_width(240.0));
                    let id = match &form.original {
                        Some(id) => id.clone(),
                        None => id_vault.map(|v| v.preview_id(&form.name)).unwrap_or_default(),
                    };
                    vault_id_label(ui, &id);
                });
                ui.end_row();
                ui.label("Type:");
                egui::ComboBox::from_id_salt("vault-type")
                    .selected_text(secret_kind_label(form.kind))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut form.kind, SecretKind::Password, "Password");
                        ui.selectable_value(&mut form.kind, SecretKind::Key, "SSH keypair");
                        ui.selectable_value(&mut form.kind, SecretKind::Token, "Token");
                    });
                ui.end_row();
                ui.label("Username:");
                ui.add(egui::TextEdit::singleline(&mut form.username).desired_width(240.0));
                ui.end_row();
            });

            // The secret value(s) render outside the grid so a revealed multiline
            // key grows downward without overlapping the fields below it.
            ui.add_space(8.0);
            // A hidden secret (editing, or a duplicate's prefilled source) shows as
            // dots until revealed with the master password.
            let hidden = form.has_hidden_secret();
            let dots = if hidden { "••••••••" } else { "" };
            match form.kind {
                SecretKind::Password | SecretKind::Token => {
                    ui.label(if form.kind == SecretKind::Token { "Token:" } else { "Password:" });
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.value)
                                .password(!show)
                                .hint_text(dots)
                                .desired_width(300.0),
                        );
                        eye_clicked |= eye_button(ui, show);
                    });
                }
                SecretKind::Key => {
                    // Offer to generate a fresh keypair when creating a new entry.
                    if !editing {
                        ui.horizontal(|ui| {
                            ui.menu_button(format!("{} Generate keypair…", icons::KEY), |ui| {
                                for algo in wazowski_ssh::KeyAlgo::ALL {
                                    if ui.button(algo.label()).clicked() {
                                        gen_request = Some(algo);
                                        ui.close();
                                    }
                                }
                            });
                            ui.label(
                                RichText::new("fills the keys below (set a passphrase first to encrypt)")
                                    .weak(),
                            );
                        });
                        ui.add_space(6.0);
                    }
                    ui.label("Private key:");
                    ui.horizontal(|ui| {
                        if show {
                            let resp = ui.add(
                                egui::TextEdit::multiline(&mut form.value)
                                    .hint_text(if hidden { "" } else { "-----BEGIN ..." })
                                    .desired_width(360.0)
                                    .desired_rows(6),
                            );
                            // Paste or type a private key and the public half is
                            // filled in automatically (when the public box is empty).
                            if resp.changed() && form.public.trim().is_empty() {
                                derive_public = true;
                            }
                        } else {
                            // Masked placeholder (multiline can't show asterisks).
                            let mut masked = if form.value.is_empty() && !hidden {
                                "(nothing yet)".to_owned()
                            } else {
                                "•".repeat(16)
                            };
                            ui.add_enabled(
                                false,
                                egui::TextEdit::singleline(&mut masked).desired_width(360.0),
                            );
                        }
                        eye_clicked |= eye_button(ui, show);
                    });
                    ui.add_space(6.0);
                    ui.label("Comment:");
                    // The comment put on an auto-derived public key (defaults to
                    // <os-username>-wazowski, the same as the generate flow).
                    let comment_resp = ui.add(
                        egui::TextEdit::singleline(&mut form.comment)
                            .hint_text("<user>-wazowski")
                            .desired_width(300.0),
                    );
                    // Editing the comment refreshes a public key we derived.
                    if comment_resp.changed() && form.public_derived {
                        derive_public = true;
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Public key:");
                        if ui.small_button("Derive from private key").clicked() {
                            derive_public = true;
                        }
                    });
                    let public_resp = ui.add(
                        egui::TextEdit::multiline(&mut form.public)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("auto-filled from the private key, or paste ssh-ed25519 AAAA…")
                            .desired_width(360.0)
                            .desired_rows(2),
                    );
                    // A public key the user edits by hand is theirs; stop refreshing it.
                    if public_resp.changed() {
                        form.public_derived = false;
                    }
                    ui.add_space(6.0);
                    ui.label("Passphrase:");
                    // Before reveal we can't show the value, but we know whether
                    // one is set: dots = set (hidden), "(none)" = no passphrase.
                    let pp_hint = if form.has_passphrase { "••••••••" } else { "(none)" };
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut form.passphrase)
                                .password(!show_pass)
                                .hint_text(pp_hint)
                                .desired_width(300.0),
                        );
                        // An encrypted key can only be opened once its passphrase is
                        // typed, so retry the derivation when the passphrase changes.
                        if resp.changed() && (form.public.trim().is_empty() || form.public_derived) {
                            derive_public = true;
                        }
                        eye_clicked_pass |= eye_button(ui, show_pass);
                    });
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if editing && ui.button("Delete").clicked() {
                    delete = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });

        if eye_clicked {
            if show {
                // Currently shown → hide.
                self.vault_show_value = false;
            } else if form.has_hidden_secret() && form.value.trim().is_empty() {
                // Value not loaded yet → re-authenticate, then reveal.
                reveal = true;
            } else {
                // Value already in hand (typed or previously revealed) → just show.
                self.vault_show_value = true;
            }
        }
        if eye_clicked_pass {
            if show_pass {
                self.vault_show_passphrase = false;
            } else if form.has_hidden_secret() && form.value.trim().is_empty() {
                // Nothing loaded yet → reveal (loads the key and its passphrase).
                reveal = true;
            } else {
                self.vault_show_passphrase = true;
            }
        }

        // Auto-fill the public key from the pasted private key (live, and as a
        // safety net on save in case the field wasn't touched this frame).
        if derive_public || (save && form.kind == SecretKind::Key && form.public.trim().is_empty()) {
            form.derive_public_key();
        }

        if cancel {
            self.vault_form = None;
            self.vault_selected = None;
            return;
        }
        if delete {
            if let Some(name) = &form.original {
                let name = name.clone();
                if let Some(vault) = self.vault.unlocked_mut()
                    && let Err(e) = vault.remove(&name)
                {
                    self.error = Some(format!("{e:#}"));
                    self.vault_form = Some(form);
                    return;
                }
            }
            self.vault_form = None;
            self.vault_selected = None;
            return;
        }
        if reveal {
            if let Some(name) = form.secret_source_id().map(str::to_owned) {
                self.dialog = Dialog::RevealSecret { name, password: String::new(), error: None };
            }
            self.vault_form = Some(form);
            return;
        }
        if save {
            match self.save_vault_credential(&form) {
                Ok(saved_name) => {
                    self.vault_selected = Some(saved_name.clone());
                    // Reload the form so it reflects the saved (now-existing) entry.
                    self.select_credential(&saved_name);
                }
                Err(e) => {
                    self.error = Some(e);
                    self.vault_form = Some(form);
                }
            }
            return;
        }
        if let Some(algo) = gen_request {
            let passphrase = (!form.passphrase.is_empty()).then(|| form.passphrase.clone());
            match wazowski_ssh::generate(algo, &default_key_comment(), passphrase.as_deref()) {
                Ok(k) => {
                    form.value = k.private_pem;
                    form.public = k.public_openssh;
                    // Reveal the generated private key so the user can see it.
                    self.vault_show_value = true;
                }
                Err(e) => self.error = Some(format!("Key generation failed: {e:#}")),
            }
        }
        self.vault_form = Some(form);
    }

    /// Saves a credential form into the unlocked vault. Returns the entry's id.
    /// `form.original` holds the id when editing (the name may be changed freely
    /// — that's a rename, keeping the id).
    fn save_vault_credential(&mut self, form: &SecretForm) -> Result<String, String> {
        let name = form.name.trim().to_owned();
        if name.is_empty() {
            return Err("Give the credential a name.".into());
        }
        let username = {
            let u = form.username.trim();
            (!u.is_empty()).then(|| u.to_owned())
        };
        match form.original.clone() {
            // Editing an existing entry (by id): rename if the name changed, then
            // replace the secret (or keep it when no new value was entered).
            Some(id) => {
                let current = self.vault.unlocked().and_then(|v| v.name_of(&id)).map(str::to_owned);
                if current.as_deref() != Some(name.as_str()) {
                    let vault = self.vault.unlocked_mut().ok_or("The vault is locked.")?;
                    vault.rename(&id, &name).map_err(|e| format!("{e:#}"))?;
                }
                let existing = self.vault.unlocked().and_then(|v| v.get(&id).cloned());
                let secret = if form.value.trim().is_empty() {
                    match (form.kind, existing.as_ref()) {
                        (SecretKind::Password, Some(Secret::Password { password, .. })) => {
                            Secret::Password { username, password: password.clone() }
                        }
                        (
                            SecretKind::Key,
                            Some(Secret::PrivateKey { pem, public, passphrase, .. }),
                        ) => Secret::PrivateKey {
                            pem: pem.clone(),
                            public: form.public_opt().or_else(|| public.clone()),
                            passphrase: passphrase.clone(),
                            username,
                        },
                        (SecretKind::Token, Some(Secret::Token { token, .. })) => {
                            Secret::Token { token: token.clone(), username }
                        }
                        _ => return Err("Enter the new secret value to change its type.".into()),
                    }
                } else {
                    form.to_secret()
                };
                let vault = self.vault.unlocked_mut().ok_or("The vault is locked.")?;
                vault.update_secret(&id, secret).map_err(|e| format!("{e:#}"))?;
                Ok(id)
            }
            // New entry (including a duplicate, which has no `original`).
            None => {
                // A duplicate with no new value typed: copy the source entry's
                // secret (applying any edited username / public key), without ever
                // exposing the plaintext. A typed value overrides it, below.
                if form.value.trim().is_empty()
                    && let Some(src_id) = form.dup_from.clone()
                {
                    let existing = self.vault.unlocked().and_then(|v| v.get(&src_id).cloned());
                    let secret = match (form.kind, existing.as_ref()) {
                        (SecretKind::Password, Some(Secret::Password { password, .. })) => {
                            Secret::Password { username, password: password.clone() }
                        }
                        (
                            SecretKind::Key,
                            Some(Secret::PrivateKey { pem, public, passphrase, .. }),
                        ) => Secret::PrivateKey {
                            pem: pem.clone(),
                            public: form.public_opt().or_else(|| public.clone()),
                            passphrase: passphrase.clone(),
                            username,
                        },
                        (SecretKind::Token, Some(Secret::Token { token, .. })) => {
                            Secret::Token { token: token.clone(), username }
                        }
                        _ => return Err("Enter the new secret value to change its type.".into()),
                    };
                    let vault = self.vault.unlocked_mut().ok_or("The vault is locked.")?;
                    return vault.add(&name, secret).map_err(|e| format!("{e:#}"));
                }
                if form.value.trim().is_empty() {
                    return Err("Enter the secret value.".into());
                }
                let secret = form.to_secret();
                let vault = self.vault.unlocked_mut().ok_or("The vault is locked.")?;
                vault.add(&name, secret).map_err(|e| format!("{e:#}"))
            }
        }
    }

    fn show_tmux_rename(&mut self, ctx: &egui::Context) {
        let Dialog::TmuxRename { scope, old, name, error } = &mut self.dialog else { return };
        let (scope, old) = (*scope, old.clone());
        let label = format!("Rename “{old}” to:");
        let choice = dialogs::name_prompt(
            ctx, "tmux-rename", "Rename tmux session", &label, name, error.as_deref(), |_| {}, "Rename",
        );
        let new = name.trim().to_owned();
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok if new.is_empty() => {
                *error = Some("Name cannot be empty".into());
                return;
            }
            // No change — just close.
            Choice::Ok if new == old => {}
            Choice::Ok => {
                let failure = match scope {
                    TmuxScope::Local => match wazowski_core::tmux::local_rename(&old, &new) {
                        Ok(()) => {
                            self.refresh_tmux_local();
                            None
                        }
                        Err(e) => Some(e.to_string()),
                    },
                    TmuxScope::Remote => {
                        let cmd = wazowski_core::tmux::remote_rename_command(&old, &new);
                        (!self.start_remote_tmux_cmd(cmd)).then(|| "No active SSH session.".to_owned())
                    }
                };
                if let Some(e) = failure {
                    if let Dialog::TmuxRename { error, .. } = &mut self.dialog {
                        *error = Some(e);
                    }
                    return;
                }
            }
        }
        self.dialog = Dialog::None;
    }

    fn show_tmux_new(&mut self, ctx: &egui::Context) {
        let Dialog::TmuxNew { scope, name, switch, error } = &mut self.dialog else { return };
        let scope = *scope;
        let choice = dialogs::name_prompt(
            ctx,
            "tmux-new",
            "New tmux session",
            "Session name:",
            name,
            error.as_deref(),
            |ui| {
                ui.add_space(6.0);
                ui.checkbox(switch, "Switch to it after creating");
            },
            "Create",
        );
        let (new, switch) = (name.trim().to_owned(), *switch);
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok if new.is_empty() => {
                *error = Some("Name cannot be empty".into());
                return;
            }
            Choice::Ok => {
                let failure = match scope {
                    TmuxScope::Local => match wazowski_core::tmux::local_new_detached(&new) {
                        Ok(()) => {
                            self.refresh_tmux_local();
                            self.dialog = Dialog::None;
                            // Open a tab attached to the new session.
                            if switch {
                                self.open_tmux_attach(&new, ctx);
                            }
                            return;
                        }
                        Err(e) => e.to_string(),
                    },
                    TmuxScope::Remote => {
                        let cmd = wazowski_core::tmux::remote_new_command(&new);
                        if self.start_remote_tmux_cmd(cmd) {
                            // Attach once the (async) create completes — see
                            // poll_tmux_remote.
                            self.tmux_attach_after_create = switch.then(|| new.clone());
                            self.dialog = Dialog::None;
                            return;
                        }
                        "No active SSH session.".to_owned()
                    }
                };
                if let Dialog::TmuxNew { error, .. } = &mut self.dialog {
                    *error = Some(failure);
                }
                return;
            }
        }
        self.dialog = Dialog::None;
    }

    fn show_confirm_tmux_kill(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmTmuxKill { scope, name } = &self.dialog else { return };
        let (scope, name) = (*scope, name.clone());
        let choice = dialogs::confirm(
            ctx,
            "tmux-kill",
            360.0,
            "Terminate tmux session?",
            |ui| {
                ui.label(format!(
                    "Terminate “{name}”? Everything running in it is killed and any attached \
                     clients are detached. This can't be undone."
                ));
            },
            "Terminate",
        );
        if choice == Choice::Ok {
            match scope {
                TmuxScope::Local => {
                    if let Err(e) = wazowski_core::tmux::local_kill(&name) {
                        self.error = Some(format!("Could not terminate “{name}”: {e}"));
                    }
                    self.refresh_tmux_local();
                }
                TmuxScope::Remote => {
                    let cmd = wazowski_core::tmux::remote_kill_command(&name);
                    if !self.start_remote_tmux_cmd(cmd) {
                        self.error = Some("No active SSH session.".into());
                    }
                }
            }
        }
        if choice != Choice::Open {
            self.dialog = Dialog::None;
        }
    }

    // --- Dialogs ------------------------------------------------------------

    fn show_dialog(&mut self, ctx: &egui::Context) {
        match &mut self.dialog {
            Dialog::None => {}
            Dialog::UnlockVault { .. } => self.show_unlock_vault(ctx),
            Dialog::CreateVault { .. } => self.show_create_vault(ctx),
            Dialog::RevealSecret { .. } => self.show_reveal_secret(ctx),
            Dialog::PastePassword(_) => self.show_paste_password(ctx),
            Dialog::TmuxRename { .. } => self.show_tmux_rename(ctx),
            Dialog::TmuxNew { .. } => self.show_tmux_new(ctx),
            Dialog::ConfirmTmuxKill { .. } => self.show_confirm_tmux_kill(ctx),
            Dialog::EditSession(_) => self.show_edit_session(ctx),
            Dialog::QuickConnect(_) => self.show_quick_connect(ctx),
            Dialog::VaultManager(_) => self.show_vault_manager(ctx),
            Dialog::CreateCredential(_) => self.show_create_credential(ctx),
            Dialog::NewFolder { .. } => self.show_new_folder(ctx),
            Dialog::EditFolder { .. } => self.show_edit_folder(ctx),
            Dialog::ConfirmDeleteVault => self.show_confirm_delete_vault(ctx),
            Dialog::ConfirmQuit => self.show_confirm_quit(ctx),
            Dialog::ConfirmCloseTab { .. } => self.show_confirm_close_tab(ctx),
            Dialog::ConfirmCloseOthers { .. } => self.show_confirm_close_others(ctx),
            Dialog::ConfirmTypeText(_) => self.show_confirm_type_text(ctx),
            Dialog::ConfirmDeleteHistory { .. } => self.show_confirm_delete_history(ctx),
            Dialog::ConfirmImportVault { .. } => self.show_confirm_import_vault(ctx),
            Dialog::AskUsername(_) => self.show_ask_username(ctx),
            Dialog::AddSource(_) => self.show_add_source(ctx),
            Dialog::SerialConnect(_) => self.show_serial_connect(ctx),
            Dialog::StartServer { .. } => self.show_start_server(ctx),
            Dialog::ServerFix { .. } => self.show_server_fix(ctx),
            Dialog::MissingShare { .. } => self.show_missing_share(ctx),
            Dialog::ConfirmSyncPush { .. } => self.show_confirm_sync_push(ctx),
            Dialog::ImportSettings { .. } => self.show_import_settings(ctx),
            Dialog::Notice { .. } => self.show_notice(ctx),
            Dialog::Update(_) => self.show_update(ctx),
            Dialog::DropMenu { .. } => self.show_drop_menu(ctx),
            Dialog::MacroEdit(_) => self.show_macro_edit(ctx),
            Dialog::ConfirmMacro { .. } => self.show_confirm_macro(ctx),
            Dialog::ConfirmExportMacros(_) => self.show_confirm_export_macros(ctx),
            Dialog::MacroFolder { .. } => self.show_macro_folder(ctx),
            Dialog::EditMacroFolder { .. } => self.show_edit_macro_folder(ctx),
            Dialog::About => self.show_about(ctx),
            Dialog::ConnectCreds(_) => self.show_connect_creds(ctx),
            Dialog::BulkStyle { .. } => self.show_bulk_style(ctx),
            Dialog::BulkCredentials(_) => self.show_bulk_credentials(ctx),
        }
    }

    /// The bulk "Set color / icon" dialog: apply either/both to all selected.
    fn show_bulk_style(&mut self, ctx: &egui::Context) {
        let mut apply = false;
        let mut cancel = false;
        if let Dialog::BulkStyle { target, icon, color, set_icon, set_color } = &mut self.dialog {
            let (count, kind) = target.describe();
            egui::Modal::new(egui::Id::unique("bulk-style")).show(ctx, |ui| {
                ui.set_width(320.0);
                ui.heading("Set color / icon");
                ui.label(RichText::new(format!("Applies to {count} selected {kind}.")).weak());
                ui.add_space(6.0);
                ui.checkbox(set_icon, "Set icon");
                if *set_icon {
                    ui.horizontal(|ui| {
                        ui.add_space(20.0);
                        ui.add(egui::TextEdit::singleline(icon).desired_width(70.0).hint_text("emoji"));
                        ui.label(RichText::new("leave blank to clear").weak());
                    });
                }
                ui.add_space(4.0);
                ui.checkbox(set_color, "Set color");
                if *set_color {
                    ui.horizontal(|ui| {
                        ui.add_space(20.0);
                        let mut rgb = color.unwrap_or([200, 200, 200]);
                        if ui.color_edit_button_srgb(&mut rgb).changed() {
                            *color = Some(rgb);
                        }
                        if ui.button("Clear color").clicked() {
                            *color = None;
                        }
                        ui.label(RichText::new(if color.is_some() { "" } else { "(default)" }).weak());
                    });
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    apply = ui.button("Apply").clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        }
        if cancel {
            self.dialog = Dialog::None;
            return;
        }
        if apply
            && let Dialog::BulkStyle { target, icon, color, set_icon, set_color } =
                std::mem::replace(&mut self.dialog, Dialog::None)
        {
            let mut last = Ok(());
            let icon = icon.trim();
            match target {
                StyleTarget::Macros(indices) => {
                    for i in indices {
                        if let Some(m) = self.macros.macros.get_mut(i) {
                            if set_icon {
                                m.icon = icon.to_owned();
                            }
                            if set_color {
                                m.color = color;
                            }
                        }
                    }
                    self.save_macros();
                }
                StyleTarget::MacroFolders(paths) => {
                    for path in paths {
                        // Merge into the existing look so an unchecked field is kept.
                        let mut look = self.macros.folder_look(&path).cloned().unwrap_or_default();
                        if set_icon {
                            look.icon = icon.to_owned();
                        }
                        if set_color {
                            look.color = color;
                        }
                        self.macros.set_folder_look(&path, look);
                    }
                    self.save_macros();
                }
                StyleTarget::SessionFolders(store, ids) => {
                    for path in &ids {
                        // Merge into the existing style so an unchecked field is kept.
                        let mut style = self.store_folder_style(&store, path).unwrap_or_default();
                        if set_icon {
                            style.icon = icon.to_owned();
                        }
                        if set_color {
                            style.color = color;
                        }
                        if let Err(e) = self.store_set_folder_style(&store, path, style) {
                            last = Err(e);
                        }
                    }
                }
                StyleTarget::Sessions(store, ids) => {
                    for id in &ids {
                        if let Some(mut s) = self.session_in(&store, id) {
                            if set_icon {
                                s.icon = icon.to_owned();
                            }
                            if set_color {
                                s.color = color;
                            }
                            if let Err(e) = self.store_upsert(&store, s) {
                                last = Err(e);
                            }
                        }
                    }
                }
            }
            if let Err(e) = last {
                self.error = Some(format!("{e:#}"));
            }
        }
    }

    /// The bulk "Set credentials" dialog: apply one auth choice (Prompt or a vault
    /// entry) and optionally a username to all selected sessions.
    fn show_bulk_credentials(&mut self, ctx: &egui::Context) {
        let mut apply = false;
        let mut cancel = false;
        let entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        if let Dialog::BulkCredentials(form) = &mut self.dialog {
            let count = form.ids.len();
            egui::Modal::new(egui::Id::unique("bulk-credentials")).show(ctx, |ui| {
                ui.set_width(380.0);
                ui.heading("Set credentials");
                ui.label(RichText::new(format!("Applies to {count} selected sessions.")).weak());
                ui.add_space(6.0);
                egui::ComboBox::from_id_salt("bulk-auth")
                    .selected_text(form.auth.label())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut form.auth, AuthChoice::Vault, AuthChoice::Vault.label());
                        ui.selectable_value(
                            &mut form.auth,
                            AuthChoice::Prompt,
                            AuthChoice::Prompt.label(),
                        );
                    });
                if form.auth == AuthChoice::Vault {
                    ui.add_space(4.0);
                    if entries.is_empty() {
                        ui.label(RichText::new("The vault has no entries (or is locked).").weak());
                    } else {
                        let all = [
                            SecretCategory::Password,
                            SecretCategory::Key,
                            SecretCategory::Token,
                        ];
                        vault_picker_ui(ui, &entries, &all, &mut form.entry, &mut form.picker);
                    }
                }
                ui.add_space(6.0);
                ui.checkbox(&mut form.set_username, "Also set username");
                if form.set_username {
                    ui.horizontal(|ui| {
                        ui.add_space(20.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut form.username)
                                .desired_width(200.0)
                                .hint_text("username"),
                        );
                    });
                }
                if let Some(err) = &form.error {
                    ui.add_space(4.0);
                    dialogs::error_label(ui, err);
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    apply = ui.button("Apply").clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        }
        if cancel {
            self.dialog = Dialog::None;
            return;
        }
        if apply {
            // Validate before consuming the dialog.
            if let Dialog::BulkCredentials(form) = &mut self.dialog
                && form.auth == AuthChoice::Vault
                && form.entry.is_empty()
            {
                form.error = Some("Pick a vault entry, or choose Prompt Everytime.".into());
                return;
            }
            if let Dialog::BulkCredentials(form) =
                std::mem::replace(&mut self.dialog, Dialog::None)
            {
                let auth = match form.auth {
                    AuthChoice::Prompt => Auth::Prompt,
                    AuthChoice::Vault => Auth::Vault { entry: form.entry.clone() },
                };
                let mut last = Ok(());
                for id in &form.ids {
                    if let Some(mut s) = self.session_in(&form.store, id) {
                        s.auth = auth.clone();
                        if form.set_username {
                            s.username = form.username.trim().to_owned();
                        }
                        if let Err(e) = self.store_upsert(&form.store, s) {
                            last = Err(e);
                        }
                    }
                }
                if let Err(e) = last {
                    self.error = Some(format!("{e:#}"));
                }
            }
        }
    }

    /// The connect-time username/password prompt (blank-password sessions and
    /// "Connect as…"), with an optional save-to-vault.
    fn show_connect_creds(&mut self, ctx: &egui::Context) {
        let mut connect = false;
        let mut cancel = false;
        if let Dialog::ConnectCreds(form) = &mut self.dialog {
            let title = form.title.clone();
            egui::Modal::new(egui::Id::unique("connect-creds")).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.heading("Connect");
                ui.label(RichText::new(title).weak());
                ui.add_space(6.0);
                egui::Grid::new("connect-creds-fields").num_columns(2).show(ui, |ui| {
                    ui.label("Username");
                    ui.text_edit_singleline(&mut form.username);
                    ui.end_row();
                    ui.label("Password");
                    let pw = ui.add(egui::TextEdit::singleline(&mut form.password).password(true));
                    if pw.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        connect = true;
                    }
                    ui.end_row();
                });
                ui.checkbox(&mut form.save, "Save to vault");
                if form.save {
                    ui.horizontal(|ui| {
                        ui.label("Save as:");
                        ui.text_edit_singleline(&mut form.save_name);
                    });
                }
                if let Some(err) = &form.error {
                    dialogs::error_label(ui, err);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    connect |= ui.button("Connect").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if connect
            && let Dialog::ConnectCreds(form) = &mut self.dialog
        {
            // A save requires a name.
            if form.save && form.save_name.trim().is_empty() {
                form.error = Some("Enter a name for the vault entry, or uncheck \"Save to vault\".".into());
            } else {
                let form = form.clone();
                self.dialog = Dialog::None;
                self.connect_with_creds(*form, ctx);
            }
        } else if cancel {
            self.dialog = Dialog::None;
        }
    }

    /// Connects using credentials from the prompt, optionally saving them.
    fn connect_with_creds(&mut self, form: ConnectCredsForm, ctx: &egui::Context) {
        let username = form.username.trim().to_owned();
        let mut session = form.session;
        if !username.is_empty() {
            session.username = username.clone();
        }
        // Optionally store the credential in the vault (and rebind the session).
        if form.save && !form.save_name.trim().is_empty() {
            let name = form.save_name.trim().to_owned();
            let secret = Secret::Password {
                username: (!username.is_empty()).then(|| username.clone()),
                password: form.password.clone(),
            };
            let id = match self.store_secret(&name, secret) {
                Ok(id) => id,
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            };
            if form.rebind {
                session.auth = Auth::Vault { entry: id };
                let store = self
                    .find_session_anywhere(&session.id)
                    .map(|(s, _)| s)
                    .unwrap_or(StoreId::Local);
                let _ = self.store_upsert(&store, session.clone());
            }
        }
        // RDP/VNC open an in-window remote tab with the one-off credentials; SSH
        // opens a terminal tab.
        if session.protocol == Protocol::Vnc {
            let pw = (!form.password.is_empty()).then(|| form.password.clone());
            let options = RemoteOptions {
                view_only: session.vnc_view_only,
                shared: true,
                quality: match session.vnc_quality {
                    VncQuality::Auto => RemoteQuality::Auto,
                    VncQuality::High => RemoteQuality::High,
                    VncQuality::Low => RemoteQuality::Low,
                },
            };
            let handle = connect_vnc(&session.host, session.port, pw, options);
            let tab = RemoteTab::new(handle, session.vnc_view_only, RemoteKind::Vnc, false, 0);
            let sid = self.saved_session_id(&session);
            self.push_tab(session.name.clone(), TabContent::Remote(Box::new(tab)), None);
            self.tabs[self.active].session_id = sid;
            return;
        }
        if session.protocol == Protocol::Rdp {
            let pw = (!form.password.is_empty()).then(|| form.password.clone());
            let smb = crate::smb_ui::SmbBrowser::new(
                &session.host,
                &username,
                &form.password,
                &session.domain,
                session.sftp_auto_refresh,
            );
            let handle = connect_rdp(
                &session.host,
                session.port,
                &username,
                pw,
                &session.domain,
                session.rdp_width,
                session.rdp_height,
                false,
                to_remote_rdp_quality(session.rdp_quality),
                session.rdp_smart_sizing,
            );
            let tab = RemoteTab::new(handle, false, RemoteKind::Rdp, session.rdp_smart_sizing, session.rdp_scale);
            let sid = self.saved_session_id(&session);
            self.push_tab(session.name.clone(), TabContent::Remote(Box::new(tab)), None);
            self.tabs[self.active].session_id = sid;
            self.tabs[self.active].smb = Some(smb);
            return;
        }
        let resolved = ResolvedAuth {
            material: AuthMaterial::Password(form.password),
            username: (!username.is_empty()).then_some(username),
        };
        self.connect_with(&session.name.clone(), &session, resolved, ctx);
    }

    /// Program info: version and links.
    fn show_about(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let mut close = false;
        egui::Window::new("About Wazowski")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.heading("Wazowski");
                ui.label(format!("Version {}", env!("CARGO_PKG_VERSION")));
                ui.label("A MobaXterm-style terminal & remote-session toolbox, in Rust.");
                ui.add_space(6.0);
                ui.hyperlink_to("GitHub repository", "https://github.com/HoleInTheSeat/Wazowski");
                ui.hyperlink_to(
                    "Releases & changelog",
                    "https://github.com/HoleInTheSeat/Wazowski/releases",
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Licensed under GPL-3.0.").weak());
                ui.add_space(8.0);
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        if close || !open {
            self.dialog = Dialog::None;
        }
    }

    /// The keybindings editor: lists every action, lets the user click one and
    /// press keys to rebind it, with reset-to-default and a save.
    /// Settings ▸ Keybindings: click a shortcut, press keys to rebind; saves
    /// immediately. Lives in the Settings page (no longer a modal).
    fn settings_keybindings(&mut self, ui: &mut egui::Ui) {
        let mut capturing = self.keybind_capturing;

        // If an action is awaiting a key, grab the first non-modifier key press.
        if let Some(action) = capturing {
            let captured = captured_shortcut(ui.ctx());
            if let Some(shortcut) = captured {
                self.keymap.set(action, shortcut);
                capturing = None;
                if let Err(e) = self.keymap.save() {
                    self.error = Some(format!("Could not save keybindings: {e:#}"));
                }
            }
            if ui.input(|i| i.key_pressed(Key::Escape)) {
                capturing = None;
            }
        }

        let mut save = false;
        ui.label("Click a shortcut, then press the keys to rebind it.");
        ui.add_space(6.0);
        filter_box(ui, &mut self.filter_keybinds, false);
        ui.add_space(6.0);
        let needle = self.filter_keybinds.to_lowercase();
        egui::Grid::new("keybinds-grid").num_columns(3).spacing([12.0, 6.0]).show(ui, |ui| {
            for action in Action::ALL {
                if !needle.is_empty() && !action.label().to_lowercase().contains(&needle) {
                    continue;
                }
                ui.label(action.label());
                let label = if capturing == Some(action) {
                    "press keys…".to_owned()
                } else {
                    self.keymap.text(action)
                };
                let selected = capturing == Some(action);
                if ui.selectable_label(selected, label).clicked() {
                    capturing = if selected { None } else { Some(action) };
                }
                if ui.small_button("Reset").clicked() {
                    self.keymap.reset(action);
                    capturing = None;
                    save = true;
                }
                ui.end_row();
            }
        });
        if capturing.is_some() {
            ui.add_space(4.0);
            ui.label(RichText::new("Esc to cancel capture").weak());
        }

        // A read-only reference for tmux's own default shortcuts, shown because
        // Wazowski can attach to tmux sessions (see the tmux pane). These are
        // tmux defaults, configured in ~/.tmux.conf — not rebindable here.
        ui.add_space(10.0);
        egui::CollapsingHeader::new("tmux shortcuts (reference)").default_open(false).show(ui, |ui| {
            ui.label(
                RichText::new(
                    "tmux's own default keys. Press the prefix (Ctrl+b), release it, \
                     then the key. Configured in ~/.tmux.conf, not here.",
                )
                .weak(),
            );
            ui.add_space(6.0);
            let refs: &[(&str, &str)] = &[
                ("Ctrl+b", "Prefix (precedes every tmux key below)"),
                ("Prefix d", "Detach (leaves the session running)"),
                ("Prefix c", "New window"),
                ("Prefix ,", "Rename current window"),
                ("Prefix n / p", "Next / previous window"),
                ("Prefix 0–9", "Select window by number"),
                ("Prefix w", "List windows"),
                ("Prefix &", "Kill window"),
                ("Prefix %", "Split pane left/right"),
                ("Prefix \"", "Split pane top/bottom"),
                ("Prefix arrows", "Move between panes"),
                ("Prefix z", "Zoom / unzoom the current pane"),
                ("Prefix x", "Kill the current pane"),
                ("Prefix [", "Copy mode / scroll back (q to exit)"),
                ("Prefix ]", "Paste"),
                ("Prefix :", "Command prompt"),
                ("Prefix ?", "List all tmux key bindings"),
            ];
            egui::Grid::new("tmux-ref-grid").num_columns(2).spacing([16.0, 5.0]).show(ui, |ui| {
                for (keys, desc) in refs {
                    ui.label(RichText::new(*keys).monospace());
                    ui.label(*desc);
                    ui.end_row();
                }
            });
        });

        if save && let Err(e) = self.keymap.save() {
            self.error = Some(format!("Could not save keybindings: {e:#}"));
        }
        self.keybind_capturing = capturing;
    }

    // --- Macros -------------------------------------------------------------

    /// The macro editor: name plus an ordered, editable list of steps.
    fn show_macro_edit(&mut self, ctx: &egui::Context) {
        let Dialog::MacroEdit(form) = &mut self.dialog else { return };
        let mut save = false;
        let mut cancel = false;
        let mut open = true;
        egui::Window::new(if form.index.is_some() { "Edit macro" } else { "New macro" })
            .collapsible(false)
            .resizable(true)
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Name:");
                    ui.text_edit_singleline(&mut form.name);
                });
                ui.label("Description:");
                ui.add(
                    egui::TextEdit::multiline(&mut form.description)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text("Optional — shown as a hover tooltip in the list"),
                );
                ui.separator();
                ui.label("Steps:");
                let mut remove = None;
                let mut move_up = None;
                let len = form.steps.len();
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    for (i, step) in form.steps.iter_mut().enumerate() {
                        ui.push_id(i, |ui| {
                            ui.horizontal(|ui| {
                                step_editor(ui, step);
                                if ui.add_enabled(i > 0, egui::Button::new("↑").small()).clicked() {
                                    move_up = Some(i);
                                }
                                if ui.small_button(icons::X).clicked() {
                                    remove = Some(i);
                                }
                            });
                        });
                    }
                });
                let _ = len;
                if let Some(i) = move_up {
                    form.steps.swap(i - 1, i);
                }
                if let Some(i) = remove {
                    form.steps.remove(i);
                }
                ui.horizontal(|ui| {
                    if ui.button("+ Type text").clicked() {
                        form.steps.push(Step::Text { text: String::new(), enter: true });
                    }
                    if ui.button("+ Press key").clicked() {
                        form.steps.push(Step::Key { chord: "Enter".to_owned() });
                    }
                    if ui.button("+ Wait for…").clicked() {
                        form.steps.push(Step::Expect { text: String::new(), timeout_ms: 10_000 });
                    }
                    if ui.button("+ Delay").clicked() {
                        form.steps.push(Step::Delay { ms: 500 });
                    }
                });
                if let Some(err) = &form.error {
                    dialogs::error_label(ui, err);
                }
                ui.separator();
                appearance_picker(ui, "macro-appearance", &mut form.icon, &mut form.color, "⚙");
                ui.add_space(4.0);
                // Optional keyboard shortcut: click to capture, Clear to unbind.
                ui.horizontal(|ui| {
                    ui.label("Keyboard shortcut:");
                    let label = if form.capturing_shortcut {
                        "press keys…".to_owned()
                    } else {
                        form.shortcut.clone().unwrap_or_else(|| "None".to_owned())
                    };
                    if ui.selectable_label(form.capturing_shortcut, label).clicked() {
                        form.capturing_shortcut = !form.capturing_shortcut;
                    }
                    if ui.small_button("Clear").clicked() {
                        form.shortcut = None;
                        form.capturing_shortcut = false;
                    }
                });
                if form.capturing_shortcut {
                    let captured = captured_shortcut(ui.ctx());
                    if let Some(sc) = captured {
                        form.shortcut = Some(format_shortcut(&sc));
                        form.capturing_shortcut = false;
                    } else if ui.input(|i| i.key_pressed(Key::Escape)) {
                        form.capturing_shortcut = false;
                    }
                    ui.label(
                        RichText::new(
                            "Runs on the active terminal while a tab is focused. Esc to cancel.",
                        )
                        .weak(),
                    );
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if save {
            let Dialog::MacroEdit(form) = &mut self.dialog else { return };
            if form.name.trim().is_empty() {
                form.error = Some("Give the macro a name.".to_owned());
                return;
            }
            let shortcut = form
                .shortcut
                .as_ref()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            // Editing keeps the macro's existing folder; a new macro uses the
            // folder the form was opened for (root unless created inside a folder).
            let folder = match form.index {
                Some(i) => self.macros.macros.get(i).map(|m| m.folder.clone()).unwrap_or_default(),
                None => form.folder.clone(),
            };
            let m = Macro {
                name: form.name.trim().to_owned(),
                steps: form.steps.clone(),
                icon: form.icon.clone(),
                color: form.color,
                description: form.description.trim().to_owned(),
                folder,
                shortcut,
            };
            match form.index {
                Some(i) if i < self.macros.macros.len() => self.macros.macros[i] = m,
                _ => self.macros.macros.push(m),
            }
            self.save_macros();
            self.dialog = Dialog::None;
        } else if cancel || !open {
            self.dialog = Dialog::None;
        }
    }

    /// Confirms a macro run, listing its steps and the target, before playing it.
    /// Warns that a macro export is plain, unencrypted text (and may contain
    /// secrets the user typed into steps) before opening the save dialog.
    fn show_confirm_export_macros(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmExportMacros(selected) = &self.dialog else { return };
        let selected = selected.clone();
        let choice = dialogs::confirm(
            ctx,
            "export-macros",
            390.0,
            RichText::new(format!("{} Export macros", icons::WARNING)).color(Color32::from_rgb(220, 180, 80)),
            |ui| {
                ui.label(
                    "Macros are exported as plain, unencrypted TOML — every step's typed text is \
                     saved as-is.",
                );
                ui.label(
                    RichText::new(
                        "Make sure no macro contains passwords, tokens, or other sensitive \
                         information before sharing the file.",
                    )
                    .strong(),
                );
            },
            format!("{}  Export…", icons::EXPORT),
        );
        if choice == Choice::Open {
            return;
        }
        self.dialog = Dialog::None;
        if choice == Choice::Ok
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Export macros")
                .set_file_name("wazowski-macros.toml")
                .add_filter("TOML", &["toml"])
                .save_file()
        {
            let result = match &selected {
                Some(indices) => self.macros.export_selected(&path, indices),
                None => self.macros.export_to(&path),
            };
            match result {
                Ok(()) => {
                    self.dialog = Dialog::Notice {
                        title: "Macros exported".into(),
                        body: format!("Saved your macros to:\n{}", path.display()),
                    };
                }
                Err(e) => self.error = Some(format!("Export failed: {e:#}")),
            }
        }
    }

    /// New macro folder (or subfolder) dialog.
    fn show_macro_folder(&mut self, ctx: &egui::Context) {
        let Dialog::MacroFolder { parent, name, look, error } = &mut self.dialog else { return };
        let title = if parent.is_empty() {
            "New folder".to_owned()
        } else {
            format!("New subfolder in “{parent}”")
        };
        let choice = dialogs::name_prompt(
            ctx,
            "macro-new-folder",
            title,
            "Folder name:",
            name,
            error.as_deref(),
            |ui| folder_extras(ui, "macro-new-folder-look", &mut look.icon, &mut look.color, &mut look.description),
            "Create",
        );
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok => match dialogs::folder_name(name) {
                Err(e) => {
                    *error = Some(e);
                    return;
                }
                Ok(n) => {
                    let full = dialogs::join_folder(parent, n);
                    let mut look = look.clone();
                    look.description = look.description.trim().to_owned();
                    self.macros.add_folder(&full);
                    self.macros.set_folder_look(&full, look);
                    self.save_macros();
                }
            },
        }
        self.dialog = Dialog::None;
    }

    /// Edit a macro folder: rename in place, icon, color, description.
    fn show_edit_macro_folder(&mut self, ctx: &egui::Context) {
        let Dialog::EditMacroFolder { path, name, look, error } = &mut self.dialog else { return };
        let choice = dialogs::name_prompt(
            ctx,
            "macro-edit-folder",
            "Edit folder",
            "Name:",
            name,
            error.as_deref(),
            |ui| folder_extras(ui, "macro-edit-folder-look", &mut look.icon, &mut look.color, &mut look.description),
            "Save",
        );
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok => match dialogs::folder_name(name) {
                Err(e) => {
                    *error = Some(e);
                    return;
                }
                Ok(n) => {
                    // Renaming keeps the folder in place; moving is drag/Move to.
                    let new = dialogs::join_folder(dialogs::split_folder(path).0, n);
                    let (path, mut look) = (path.clone(), look.clone());
                    look.description = look.description.trim().to_owned();
                    self.macros.rename_folder(&path, &new);
                    self.macros.set_folder_look(&new, look);
                    self.save_macros();
                }
            },
        }
        self.dialog = Dialog::None;
    }

    fn show_confirm_macro(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmMacro { index, target } = &self.dialog else { return };
        let (index, target) = (*index, *target);
        let Some(m) = self.macros.macros.get(index) else {
            self.dialog = Dialog::None;
            return;
        };
        let (target_ids, _) = self.macro_targets(target);
        let where_to = target.describe(target_ids.len());
        let name = m.name.clone();
        let summaries: Vec<String> = m.steps.iter().map(Step::summary).collect();

        let mut run = false;
        let mut cancel = false;
        let mut open = true;
        egui::Window::new("Run macro?")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!("Run \"{name}\" on {where_to}:"));
                ui.add_space(4.0);
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    if summaries.is_empty() {
                        ui.label(RichText::new("(this macro has no steps)").weak());
                    }
                    for (i, s) in summaries.iter().enumerate() {
                        ui.label(format!("{}. {s}", i + 1));
                    }
                });
                ui.add_space(6.0);
                if target_ids.is_empty() {
                    ui.colored_label(ui.visuals().warn_fg_color, "No matching terminal to send to.");
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !target_ids.is_empty() && !summaries.is_empty(),
                            egui::Button::new("Run"),
                        )
                        .clicked()
                    {
                        run = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });

        if run {
            self.start_macro(index, target);
            self.dialog = Dialog::None;
        } else if cancel || !open {
            self.dialog = Dialog::None;
        }
    }

    fn save_macros(&mut self) {
        if let Err(e) = self.macros.save() {
            self.error = Some(format!("Could not save macros: {e:#}"));
        }
    }

    /// Resolves a target to the terminal ids to send to and the primary one to
    /// watch for `Expect` steps.
    fn macro_targets(&self, target: MacroTarget) -> (Vec<u64>, u64) {
        let active_panes = self
            .tabs
            .get(self.active)
            .and_then(|t| match &t.content {
                TabContent::Terminal(p) => Some(p),
                _ => None,
            });
        match target {
            MacroTarget::ActivePane => match active_panes {
                Some(p) => (vec![p.focused_id()], p.focused_id()),
                None => (Vec::new(), 0),
            },
            MacroTarget::TabPanes => match active_panes {
                Some(p) => (p.ids(), p.focused_id()),
                None => (Vec::new(), 0),
            },
            MacroTarget::AllTerminals => {
                let mut ids = Vec::new();
                for tab in &self.tabs {
                    if let TabContent::Terminal(p) = &tab.content {
                        ids.extend(p.ids());
                    }
                }
                let primary = active_panes.map(|p| p.focused_id()).or_else(|| ids.first().copied());
                (ids.clone(), primary.unwrap_or(0))
            }
        }
    }

    fn start_macro(&mut self, index: usize, target: MacroTarget) {
        let Some(m) = self.macros.macros.get(index) else { return };
        let (target_ids, primary) = self.macro_targets(target);
        if target_ids.is_empty() {
            return;
        }
        self.macro_run = Some(MacroRun {
            name: m.name.clone(),
            steps: m.steps.clone(),
            index: 0,
            target_ids,
            primary,
            phase: RunPhase::Send,
        });
    }

    /// Sends `bytes` to the macro's target terminals.
    ///
    /// Broadcast scope is enforced here, not just in the toolbar: a stored
    /// broadcast flag or the keyboard shortcut can be on with the button greyed.
    ///
    /// * **Broadcast off** — send to exactly `ids`. These may legitimately span
    ///   tabs (e.g. the macro's "all open terminals" target); that explicit
    ///   choice is preserved and is distinct from automatic broadcast expansion.
    /// * **Broadcast on** — clamp delivery to the *currently active tab*, re-read
    ///   on every dispatch so a delayed macro can never leak into a tab the user
    ///   switched away to. Within that tab, deliver to any of `ids` present (even
    ///   if excluded — an explicit target still receives), and expand to the other
    ///   non-excluded panes only when the tab has more than one pane and actually
    ///   contains at least one of the macro's original targets. Each recipient is
    ///   written to once (we visit each pane once).
    fn macro_send(&mut self, ids: &[u64], bytes: &[u8]) {
        if self.broadcast {
            let active = self.active;
            let Some(tab) = self.tabs.get_mut(active) else { return };
            let TabContent::Terminal(panes) = &mut tab.content else { return };
            let mut meta = Vec::new();
            panes.for_each(|t| meta.push((t.id(), t.broadcast_excluded())));
            let recipients = broadcast_macro_recipients(&meta, ids);
            panes.for_each(|t| {
                if recipients.contains(&t.id()) {
                    t.write(bytes);
                }
            });
        } else {
            for tab in &mut self.tabs {
                if let TabContent::Terminal(panes) = &mut tab.content {
                    panes.for_each(|t| {
                        if ids.contains(&t.id()) {
                            t.write(bytes);
                        }
                    });
                }
            }
        }
    }

    /// Whether the terminal `id`'s visible screen currently contains `needle`.
    fn terminal_shows(&self, id: u64, needle: &str) -> bool {
        self.tabs.iter().any(|tab| {
            matches!(&tab.content, TabContent::Terminal(p)
                if p.get(id).is_some_and(|t| t.screen_text().contains(needle)))
        })
    }

    /// Advances the running macro, sending ready steps and honouring waits.
    fn advance_macro(&mut self, ctx: &egui::Context) {
        let Some(mut run) = self.macro_run.take() else { return };
        let now = std::time::Instant::now();
        let mut pending = false;
        while run.index < run.steps.len() {
            match run.phase.clone() {
                RunPhase::Send => match run.steps[run.index].clone() {
                    Step::Text { text, enter } => {
                        let mut bytes = text.into_bytes();
                        if enter {
                            bytes.push(b'\r');
                        }
                        self.macro_send(&run.target_ids, &bytes);
                        run.index += 1;
                    }
                    Step::Key { chord } => {
                        if let Some(bytes) = chord_to_bytes(&chord) {
                            self.macro_send(&run.target_ids, &bytes);
                        }
                        run.index += 1;
                    }
                    Step::Delay { ms } => {
                        run.phase =
                            RunPhase::Waiting { until: now + std::time::Duration::from_millis(ms) };
                        pending = true;
                        break;
                    }
                    Step::Expect { text, timeout_ms } => {
                        run.phase = RunPhase::Expecting {
                            text,
                            deadline: now + std::time::Duration::from_millis(timeout_ms),
                        };
                    }
                },
                RunPhase::Waiting { until } => {
                    if now >= until {
                        run.index += 1;
                        run.phase = RunPhase::Send;
                    } else {
                        pending = true;
                        break;
                    }
                }
                RunPhase::Expecting { text, deadline } => {
                    if self.terminal_shows(run.primary, &text) || now >= deadline {
                        run.index += 1;
                        run.phase = RunPhase::Send;
                    } else {
                        pending = true;
                        break;
                    }
                }
            }
        }
        if run.index < run.steps.len() {
            self.macro_run = Some(run);
            if pending {
                ctx.request_repaint_after(std::time::Duration::from_millis(50));
            }
        }
    }

    /// Asks whether a drag-and-drop should move or copy, then performs it.
    fn show_drop_menu(&mut self, ctx: &egui::Context) {
        let Dialog::DropMenu { payload, to, folder } = &self.dialog else { return };
        let (to, folder) = (to.clone(), folder.clone());
        let dest_label = if folder.is_empty() { "root".to_owned() } else { folder.clone() };
        let (what, move_action, copy_action) = match payload {
            DragPayload::Session { store, id } => (
                "session".to_owned(),
                TreeAction::MoveTo { from: store.clone(), id: id.clone(), to: to.clone(), folder: folder.clone() },
                TreeAction::CopyTo { from: store.clone(), id: id.clone(), to: to.clone(), folder: folder.clone() },
            ),
            DragPayload::Folder { store, path } => (
                "folder".to_owned(),
                TreeAction::MoveFolder { from: store.clone(), folder: path.clone(), to: to.clone(), parent: folder.clone() },
                TreeAction::CopyFolder { from: store.clone(), folder: path.clone(), to: to.clone(), parent: folder.clone() },
            ),
        };
        let mut chosen: Option<TreeAction> = None;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("drop-menu")).show(ctx, |ui| {
            ui.set_width(300.0);
            ui.heading(format!("Drop {what}"));
            ui.label(RichText::new(format!("Into: {dest_label}")).weak());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Move here").clicked() {
                    chosen = Some(move_action.clone());
                }
                if ui.button("Copy here").clicked() {
                    chosen = Some(copy_action.clone());
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        if let Some(act) = chosen {
            self.dialog = Dialog::None;
            self.apply_tree_action(Some(act), ctx);
        } else if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_serial_connect(&mut self, ctx: &egui::Context) {
        let mut connect = false;
        let mut cancel = false;
        let mut refresh = false;
        if let Dialog::SerialConnect(f) = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("serial-connect")).show(ctx, |ui| {
                ui.set_width(380.0);
                ui.heading("New serial connection");
                ui.add_space(6.0);
                egui::Grid::new("serial-fields").num_columns(2).show(ui, |ui| {
                    ui.label("Port");
                    if f.locked_port {
                        ui.label(RichText::new(&f.path).monospace());
                    } else {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut f.filter)
                                    .hint_text("filter, e.g. usb")
                                    .desired_width(90.0),
                            )
                            .on_hover_text("Case-insensitive substring filter for the port list");
                            let needle = f.filter.to_lowercase();
                            let matches: Vec<String> = f
                                .ports
                                .iter()
                                .filter(|p| needle.is_empty() || p.to_lowercase().contains(&needle))
                                .cloned()
                                .collect();
                            egui::ComboBox::from_id_salt("serial-port")
                                .selected_text(if f.path.is_empty() { "(none)" } else { &f.path })
                                .show_ui(ui, |ui| {
                                    for port in &matches {
                                        ui.selectable_value(&mut f.path, port.clone(), port);
                                    }
                                });
                            refresh |= ui.button(icons::SYNC).on_hover_text("Rescan ports").clicked();
                        });
                    }
                    ui.end_row();
                    ui.label("Baud");
                    egui::ComboBox::from_id_salt("serial-baud")
                        .selected_text(&f.baud)
                        .show_ui(ui, |ui| {
                            for b in COMMON_BAUDS {
                                ui.selectable_value(&mut f.baud, b.to_string(), b.to_string());
                            }
                        });
                    ui.end_row();
                    ui.label("Data bits");
                    egui::ComboBox::from_id_salt("serial-data")
                        .selected_text(f.data_bits.to_string())
                        .show_ui(ui, |ui| {
                            for b in [8u8, 7, 6, 5] {
                                ui.selectable_value(&mut f.data_bits, b, b.to_string());
                            }
                        });
                    ui.end_row();
                    ui.label("Parity");
                    egui::ComboBox::from_id_salt("serial-parity")
                        .selected_text(format!("{:?}", f.parity))
                        .show_ui(ui, |ui| {
                            for p in [SerialParity::None, SerialParity::Odd, SerialParity::Even] {
                                ui.selectable_value(&mut f.parity, p, format!("{p:?}"));
                            }
                        });
                    ui.end_row();
                    ui.label("Stop bits");
                    egui::ComboBox::from_id_salt("serial-stop")
                        .selected_text(f.stop_bits.to_string())
                        .show_ui(ui, |ui| {
                            for b in [1u8, 2] {
                                ui.selectable_value(&mut f.stop_bits, b, b.to_string());
                            }
                        });
                    ui.end_row();
                    ui.label("Flow control");
                    egui::ComboBox::from_id_salt("serial-flow")
                        .selected_text(format!("{:?}", f.flow))
                        .show_ui(ui, |ui| {
                            for fc in [SerialFlow::None, SerialFlow::Software, SerialFlow::Hardware] {
                                ui.selectable_value(&mut f.flow, fc, format!("{fc:?}"));
                            }
                        });
                    ui.end_row();
                });
                if f.ports.is_empty() {
                    ui.colored_label(crate::dialogs::warn_color(ui), "No serial ports detected.");
                }
                if let Some(error) = &f.error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    connect |= ui.button("Connect").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if refresh
            && let Dialog::SerialConnect(f) = &mut self.dialog
        {
            f.ports = available_ports();
            if !f.ports.contains(&f.path) {
                f.path = f.ports.first().cloned().unwrap_or_default();
            }
        }
        if connect {
            self.open_serial(ctx);
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn open_serial(&mut self, ctx: &egui::Context) {
        let Dialog::SerialConnect(f) = &self.dialog else { return };
        if f.path.is_empty() {
            return self.set_serial_error("Choose a serial port.");
        }
        let baud: u32 = match f.baud.trim().parse() {
            Ok(b) if b > 0 => b,
            _ => return self.set_serial_error("Baud must be a positive number."),
        };
        let config = SerialConfig {
            path: f.path.clone(),
            baud,
            data_bits: f.data_bits,
            parity: f.parity,
            stop_bits: f.stop_bits,
            flow: f.flow,
        };
        self.dialog = Dialog::None;
        if let Err(e) = self.open_serial_config(config, ctx) {
            self.set_serial_error(&format!("{e:#}"));
        }
    }

    /// Opens a serial connection tab from a config (shared by the dialog and
    /// tab duplication).
    fn open_serial_config(
        &mut self,
        config: SerialConfig,
        ctx: &egui::Context,
    ) -> anyhow::Result<()> {
        let label = format!("Serial {}", config.path.rsplit('/').next().unwrap_or(&config.path));
        let size = TermSize::default();
        let repaint = ctx.clone();
        let (backend, output) = SerialBackend::open(&config, move || repaint.request_repaint())?;
        let term = Terminal::new(Box::new(backend), output, size);
        let panes = Panes::new(Box::new(term));
        self.push_tab(label, TabContent::Terminal(Box::new(panes)), None);
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.restart = Some(RestartKind::Serial(Box::new(config)));
        }
        Ok(())
    }

    fn set_serial_error(&mut self, message: &str) {
        if let Dialog::SerialConnect(f) = &mut self.dialog {
            f.error = Some(message.to_owned());
        }
    }

    fn show_start_server(&mut self, ctx: &egui::Context) {
        let mut start = false;
        let mut cancel = false;
        let name = if let Dialog::StartServer { id, .. } = &self.dialog {
            self.servers.iter().find(|e| e.config.id == *id).map(|e| e.config.name.clone())
        } else {
            None
        };
        if let Dialog::StartServer { auto_stop, minutes, .. } = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("start-server")).show(ctx, |ui| {
                ui.set_width(340.0);
                ui.heading(format!("Start {}", name.as_deref().unwrap_or("server")));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.checkbox(auto_stop, "Stop server after");
                    ui.add_enabled(*auto_stop, egui::TextEdit::singleline(minutes).desired_width(50.0));
                    ui.label("minutes");
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    start |= ui.button("Start").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if start
            && let Dialog::StartServer { id, auto_stop, minutes } = &self.dialog
        {
            let auto = if *auto_stop {
                match minutes.trim().parse::<u64>() {
                    Ok(m) if m > 0 => Some(m),
                    _ => {
                        // Keep the dialog open; a cheap nudge via the error bar.
                        self.error = Some("Enter a positive number of minutes.".into());
                        return;
                    }
                }
            } else {
                None
            };
            let id = id.clone();
            self.dialog = Dialog::None;
            let ctx = ctx.clone();
            self.start_server(&id, auto, &ctx);
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_server_fix(&mut self, ctx: &egui::Context) {
        let Dialog::ServerFix { title, message, command, retry_id, restart_required } = &self.dialog
        else {
            return;
        };
        let (title, message, command, retry_id, restart_required) = (
            title.clone(),
            message.clone(),
            command.clone(),
            retry_id.clone(),
            *restart_required,
        );
        let mut run = false;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("server-fix")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(RichText::new(format!("⚠ {title}")).color(crate::dialogs::warn_color(ui)));
            ui.label(message);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if command.is_some() {
                    let label = if wazowski_servers::needs_pkexec() {
                        "Run (asks for your password)"
                    } else {
                        "Run"
                    };
                    run |= ui.button(label).clicked();
                }
                cancel |= ui.button("Close").clicked();
            });
        });
        if run
            && let Some(cmd) = command
        {
            self.dialog = Dialog::None;
            let retry = (!retry_id.is_empty()).then_some(retry_id);
            self.run_admin(title, cmd, retry, restart_required);
        } else if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_missing_share(&mut self, ctx: &egui::Context) {
        let Dialog::MissingShare { id } = &self.dialog else { return };
        let id = id.clone();
        let Some(source) = self.shared.iter().find(|s| s.id() == id) else {
            self.dialog = Dialog::None;
            return;
        };
        let name = source.name().to_owned();
        let can_recreate = source.can_recreate();
        let status = source.status().unwrap_or("the shared source is unavailable").to_owned();
        let mut choice: Option<u8> = None;
        egui::Modal::new(egui::Id::unique("missing-share")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(RichText::new("⚠ Shared source unavailable").color(crate::dialogs::error_color(ui)));
            ui.label(format!("'{name}': {status}"));
            ui.label(
                RichText::new("Your local cache is still available (read-only).").weak(),
            );
            ui.add_space(8.0);
            ui.vertical(|ui| {
                if can_recreate && ui.button("Create it now (from local cache)").clicked() {
                    choice = Some(0);
                }
                if ui.button("Keep using local cache").clicked() {
                    choice = Some(1);
                }
                if ui.button("Remove shared source").clicked() {
                    choice = Some(2);
                }
            });
        });
        match choice {
            Some(0) => {
                if let Some(source) = self.shared.iter_mut().find(|s| s.id() == id) {
                    match source.create() {
                        Ok(()) => source.reload(),
                        Err(e) => self.error = Some(format!("Could not create the file: {e:#}")),
                    }
                }
                self.dialog = Dialog::None;
            }
            Some(1) => self.dialog = Dialog::None,
            Some(2) => {
                if let Err(e) = self.remove_source(&id) {
                    self.error = Some(format!("{e:#}"));
                }
                self.dialog = Dialog::None;
            }
            _ => {}
        }
    }

    /// Confirms pushing a shared source's local changes to its remote, from the
    /// "Sync now" action. Only shown when there are outgoing changes to push.
    fn show_confirm_sync_push(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmSyncPush { id, changes } = &self.dialog else { return };
        let id = id.clone();
        let changes = changes.clone();
        let name = self
            .shared
            .iter()
            .find(|s| s.id() == id)
            .map(|s| s.name().to_owned())
            .unwrap_or_default();
        let mut push = false;
        let mut discard = false;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique("confirm-sync-push")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading("Push changes?");
            if changes.is_empty() {
                ui.label(format!(
                    "\u{201c}{name}\u{201d} has local changes that are not yet on the remote. \
                     Push them now?"
                ));
            } else {
                ui.label(format!(
                    "\u{201c}{name}\u{201d} has {} change{} to push:",
                    changes.len(),
                    if changes.len() == 1 { "" } else { "s" },
                ));
                ui.add_space(2.0);
                // Collapsed by default so the list doesn't take over the dialog.
                changes_preview(ui, "sync-push-preview", "Show changes", &changes);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                push |= ui.button("Push").clicked();
                cancel |= ui.button("Cancel").clicked();
                // Destructive: throw away the local changes and pull the remote.
                discard |= ui
                    .button(RichText::new("Discard & pull fresh").color(crate::dialogs::error_color(ui)))
                    .on_hover_text(
                        "Throw away the local changes listed above and replace them with a \
                         fresh copy from the remote. This cannot be undone.",
                    )
                    .clicked();
            });
        });
        if push {
            if let Some(source) = self.shared.iter_mut().find(|s| s.id() == id)
                && let Err(e) = source.push()
            {
                self.error = Some(format!("Push failed: {e:#}"));
            }
            self.dialog = Dialog::None;
        } else if discard {
            if let Some(source) = self.shared.iter_mut().find(|s| s.id() == id)
                && let Err(e) = source.discard()
            {
                self.error = Some(format!("Discard failed: {e:#}"));
            }
            self.dialog = Dialog::None;
        } else if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_add_source(&mut self, ctx: &egui::Context) {
        let mut add = false;
        let mut cancel = false;
        let mut browse_folder = false;
        // Snapshot the vault entries for the "Vault entry" auth picker (the dialog
        // closure borrows self.dialog, so it can't also read self.vault). The
        // source stores the entry's id; the picker shows the name.
        let vault_entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        let vault_unlocked = self.vault.unlocked().is_some();
        if let Dialog::AddSource(f) = &mut self.dialog {
            let editing = f.edit_id.is_some();
            egui::Modal::new(egui::Id::unique("add-source")).show(ctx, |ui| {
                ui.set_width(460.0);
                ui.heading(if editing { "Edit shared source" } else { "Add shared source" });
                ui.label(
                    RichText::new(
                        "Shared sessions are cached locally (available offline) and never \
                         store secrets — credentials are created locally on first use.",
                    )
                    .weak(),
                );
                ui.add_space(6.0);
                egui::Grid::new("add-source-fields").num_columns(2).show(ui, |ui| {
                    ui.label("Name");
                    ui.text_edit_singleline(&mut f.name);
                    ui.end_row();
                    ui.label("Description");
                    ui.add(
                        egui::TextEdit::multiline(&mut f.description)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .hint_text("Optional; shown in the hover tooltip"),
                    );
                    ui.end_row();
                    ui.label("Type");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut f.kind, SourceKind::Folder, "Folder / file");
                        ui.selectable_value(&mut f.kind, SourceKind::Git, "Git repo");
                    });
                    ui.end_row();

                    match f.kind {
                        SourceKind::Folder => {
                            ui.label("Shared folder");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.path)
                                        .hint_text("/path/to/team-sessions/")
                                        .desired_width(240.0),
                                );
                                browse_folder |= ui.button("Browse…").clicked();
                            });
                            ui.end_row();
                        }
                        SourceKind::Git => {
                            ui.label("Repository URL");
                            ui.add(
                                egui::TextEdit::singleline(&mut f.url)
                                    .hint_text("https://… or git@…:group/repo.git"),
                            );
                            ui.end_row();
                            ui.label("Branch");
                            ui.add(egui::TextEdit::singleline(&mut f.branch).hint_text("(default)"));
                            ui.end_row();
                            ui.label("Auth");
                            // Git sources authenticate either anonymously or from a
                            // vault entry — credentials live only in the encrypted
                            // vault, never in a config file or the keyring.
                            egui::ComboBox::from_id_salt("git-auth")
                                .selected_text(match f.auth {
                                    GitAuthKind::None => "None",
                                    GitAuthKind::Vault => "From Vault",
                                    GitAuthKind::Https => "HTTPS token (legacy keyring)",
                                    GitAuthKind::Ssh => "SSH key file (legacy)",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut f.auth, GitAuthKind::None, "None");
                                    ui.selectable_value(&mut f.auth, GitAuthKind::Vault, "From Vault");
                                });
                            ui.end_row();
                            match f.auth {
                                GitAuthKind::Vault => {
                                    ui.label("Vault entry");
                                    if !vault_unlocked {
                                        ui.label(
                                            RichText::new("unlock the vault to choose an entry")
                                                .weak(),
                                        );
                                    } else {
                                        vault_picker_ui(
                                            ui,
                                            &vault_entries,
                                            &[
                                                SecretCategory::Token,
                                                SecretCategory::Key,
                                                SecretCategory::Password,
                                            ],
                                            &mut f.vault_entry,
                                            &mut f.picker,
                                        );
                                    }
                                    ui.end_row();
                                }
                                // Legacy keyring/key-file sources still sync, but new
                                // credentials can only be set via a vault entry.
                                GitAuthKind::Https | GitAuthKind::Ssh => {
                                    ui.label("");
                                    ui.label(
                                        RichText::new(
                                            "Legacy auth — switch to \"Vault entry\" to manage \
                                             this source's credentials.",
                                        )
                                        .weak(),
                                    );
                                    ui.end_row();
                                }
                                GitAuthKind::None => {}
                            }
                        }
                    }
                });
                ui.add_space(6.0);
                appearance_picker(ui, "web-appearance", &mut f.icon, &mut f.color, "🌐");
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    add |= ui.button(if editing { "Save" } else { "Add" }).clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if browse_folder
            && let Some(picked) = rfd::FileDialog::new().pick_folder()
            && let Dialog::AddSource(f) = &mut self.dialog
        {
            f.path = picked.to_string_lossy().into_owned();
        }
        if add
            && let Dialog::AddSource(f) = &self.dialog
        {
            let editing = f.edit_id.is_some();
            let description = f.description.trim().to_owned();
            match self.build_source_def(f) {
                Ok((def, token)) => {
                    if editing {
                        self.update_source(def, token, &description);
                    } else {
                        self.add_source(def, token, &description);
                    }
                    self.dialog = Dialog::None;
                }
                Err(e) => self.error = Some(e),
            }
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    /// Validates the add-source form into a [`SourceDef`] (and an HTTPS token to stash).
    fn build_source_def(&self, f: &AddSourceForm) -> Result<(SourceDef, Option<String>), String> {
        let name = f.name.trim().to_owned();
        if name.is_empty() {
            return Err("Give the source a name.".into());
        }
        let id = f.edit_id.clone().unwrap_or_else(|| Session::new("", "", "").id);
        let mut def = SourceDef {
            id,
            name,
            kind: f.kind,
            path: PathBuf::new(),
            url: String::new(),
            branch: f.branch.trim().to_owned(),
            file: if f.file.trim().is_empty() {
                "wazowski-sessions.toml".into()
            } else {
                f.file.trim().to_owned()
            },
            auth: f.auth,
            username: f.username.trim().to_owned(),
            key_path: f.key_path.trim().to_owned(),
            vault_entry: f.vault_entry.trim().to_owned(),
            icon: f.icon.clone(),
            color: f.color,
        };
        // New git sources authenticate via a vault entry (or anonymously), so no
        // token is ever captured for the keyring here; legacy keyring sources keep
        // whatever token they already have.
        let token: Option<String> = None;
        match f.kind {
            SourceKind::Folder => {
                if f.path.trim().is_empty() {
                    return Err("Choose a shared file path.".into());
                }
                def.path = PathBuf::from(f.path.trim());
            }
            SourceKind::Git => {
                if f.url.trim().is_empty() {
                    return Err("Enter the repository URL.".into());
                }
                def.url = f.url.trim().to_owned();
                if f.auth == GitAuthKind::Vault && f.vault_entry.trim().is_empty() {
                    return Err("Choose a vault entry, or set Auth to None.".into());
                }
            }
        }
        // Refuse to attach the same source twice (dedupe on the git remote, or the
        // folder path) — one repo is one source. Skipped when editing an existing one.
        if f.edit_id.is_none()
            && let Some(dup) = self.sources_config.defs.iter().find(|d| {
                d.kind == def.kind
                    && match def.kind {
                        SourceKind::Git => sources::same_remote(&d.url, &def.url),
                        SourceKind::Folder => d.path == def.path,
                    }
            })
        {
            return Err(format!("That source is already present as \u{201c}{}\u{201d}.", dup.name));
        }
        Ok((def, token))
    }

    fn add_source(&mut self, def: SourceDef, token: Option<String>, description: &str) {
        if let Some(token) = token
            && let Err(e) = sources::store_git_token(&def.id, &token)
        {
            self.error = Some(format!("Could not store the token: {e:#}"));
            return;
        }
        if let Err(e) = self.sources_config.add(def.clone()) {
            self.error = Some(format!("{e:#}"));
            return;
        }
        let cache = sources::cache_dir().unwrap_or_else(|_| "shared-cache".into());
        let auth = vault_git_auth(&def, self.vault.unlocked());
        // Icon/color travel in the shared file; capture them before `def` moves.
        let icon = def.icon.clone();
        let color = def.color;
        let mut source = SharedSource::open(def, &cache, auth);
        // A new source's file usually doesn't exist yet; create it (with the
        // description and appearance baked in) so the share is immediately usable.
        if !source.available() && source.missing() {
            source.prime_description(description);
            source.prime_appearance(&icon, color);
            if let Err(e) = source.create() {
                self.error = Some(format!("Added, but could not create the shared file: {e:#}"));
            }
        } else if source.available() {
            // The file already exists (e.g. a source a teammate created, or the same
            // one re-added on another machine). Adopt its description/appearance —
            // only fill a field the shared file is actually missing, so adding never
            // clobbers metadata someone already set with our (often blank) add form.
            if source.description().is_empty()
                && !description.is_empty()
                && let Err(e) = source.set_description(description)
            {
                self.error = Some(format!("Added, but could not save the description: {e:#}"));
            }
            if source.stored_icon().is_empty()
                && source.stored_color().is_none()
                && (!icon.is_empty() || color.is_some())
                && let Err(e) = source.set_appearance(&icon, color)
            {
                self.error = Some(format!("Added, but could not save the appearance: {e:#}"));
            }
        }
        self.shared.push(source);
    }

    /// Applies edits to an existing shared source: updates its token, config
    /// entry, live state (re-opening from the new definition), and the shared
    /// description/appearance (which live in the shared file, not the local config).
    fn update_source(&mut self, def: SourceDef, token: Option<String>, description: &str) {
        if def.auth == GitAuthKind::Https {
            if let Some(token) = token
                && let Err(e) = sources::store_git_token(&def.id, &token)
            {
                self.error = Some(format!("Could not store the token: {e:#}"));
                return;
            }
        } else {
            sources::delete_git_token(&def.id);
        }
        if let Err(e) = self.sources_config.update(def.clone()) {
            self.error = Some(format!("{e:#}"));
            return;
        }
        let cache = sources::cache_dir().unwrap_or_else(|_| "shared-cache".into());
        let auth = vault_git_auth(&def, self.vault.unlocked());
        let icon = def.icon.clone();
        let color = def.color;
        let mut source = SharedSource::open(def.clone(), &cache, auth);
        if source.available() {
            if source.store().name() != def.name
                && let Err(e) = source.set_name(&def.name)
            {
                self.error = Some(format!("Saved, but could not update the name: {e:#}"));
            }
            if source.description() != description
                && let Err(e) = source.set_description(description)
            {
                self.error = Some(format!("Saved, but could not update the description: {e:#}"));
            }
            if (source.stored_icon() != icon || source.stored_color() != color)
                && let Err(e) = source.set_appearance(&icon, color)
            {
                self.error = Some(format!("Saved, but could not update the appearance: {e:#}"));
            }
        }
        match self.shared.iter_mut().find(|s| s.id() == def.id) {
            Some(slot) => *slot = source,
            None => self.shared.push(source),
        }
    }

    /// Shared sources with unpushed local changes, as `(id, name, changes)` where
    /// `changes` are the pending commit subjects (for the quit-dialog preview).
    /// Runs git per source, so call it sparingly (e.g. once per close attempt).
    fn collect_pending_shared(&self) -> Vec<(String, String, Vec<String>)> {
        self.shared
            .iter()
            .filter(|s| s.has_pending())
            .map(|s| (s.id().to_owned(), s.name().to_owned(), s.pending_commits()))
            .collect()
    }

    /// Finishes quitting: clears state and lets the window close.
    fn finish_quit(&mut self, ctx: &egui::Context) {
        self.persist_window_geometry(ctx);
        self.quitting = true;
        self.quit_pending.clear();
        self.dialog = Dialog::None;
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    /// While "remember size and position" is on, keeps the current window
    /// geometry in memory (skipping maximized/fullscreen/minimized frames, so the
    /// underlying windowed size is what we remember). Called every frame; the
    /// value is written to disk only when the window closes.
    fn track_window_geometry(&mut self, ctx: &egui::Context) {
        if !self.settings.remember_window {
            return;
        }
        let (special, native_pos, canvas) = ctx.input(|i| {
            let vp = i.viewport();
            let special = vp.maximized.unwrap_or(false)
                || vp.fullscreen.unwrap_or(false)
                || vp.minimized.unwrap_or(false);
            // The native window rect (and thus its position) is None on Wayland,
            // where the compositor hides absolute geometry from clients.
            (special, vp.inner_rect.map(|r| r.min), i.raw.screen_rect)
        });
        if special {
            return;
        }
        // Take the inner size from the egui canvas, which is reliable on both X11
        // and Wayland, and convert its points back to the OS-logical points that
        // `with_inner_size` expects (undoing the UI zoom factor).
        if let Some(canvas) = canvas {
            let size = canvas.size() * ctx.zoom_factor();
            if size.x > 1.0 && size.y > 1.0 {
                self.settings.window_size = Some([size.x, size.y]);
            }
        }
        // Position is only knowable on X11; on Wayland it's None and the
        // compositor owns placement, so we simply don't record it there.
        if let Some(pos) = native_pos {
            self.settings.window_pos = Some([pos.x, pos.y]);
        }
    }

    /// Writes the remembered window geometry to disk, if the option is on. Called
    /// on the way out so the next launch can restore it.
    fn persist_window_geometry(&mut self, ctx: &egui::Context) {
        if !self.settings.remember_window {
            return;
        }
        self.track_window_geometry(ctx);
        if let Err(e) = self.settings.save() {
            eprintln!("Could not save window geometry: {e:#}");
        }
    }

    fn show_confirm_quit(&mut self, ctx: &egui::Context) {
        enum Act {
            Quit,
            Push,
            Discard,
            Cancel,
        }
        let open = self.tabs.len();
        let pending = self.quit_pending.clone();
        let has_pending = !pending.is_empty();
        let mut act: Option<Act> = None;
        egui::Modal::new(egui::Id::unique("confirm-quit")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading("Quit Wazowski?");
            if open > 0 {
                ui.label(format!(
                    "{open} tab{} open. Closing the window will end {} session{}.",
                    if open == 1 { " is" } else { "s are" },
                    if open == 1 { "that" } else { "those" },
                    if open == 1 { "" } else { "s" },
                ));
            }
            if has_pending {
                ui.add_space(4.0);
                ui.label("These shared sources have changes not yet pushed:");
                // One collapsed preview per source: names stay visible, the change
                // list is behind a toggle so the dialog stays compact.
                for (id, name, changes) in &pending {
                    let header = format!(
                        "{name}  ({} change{})",
                        changes.len(),
                        if changes.len() == 1 { "" } else { "s" },
                    );
                    changes_preview(ui, id, &header, changes);
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if has_pending {
                    if ui.button("Push & quit").clicked() {
                        act = Some(Act::Push);
                    }
                    if ui.button("Discard & quit").clicked() {
                        act = Some(Act::Discard);
                    }
                } else if ui.button("Quit").clicked() {
                    act = Some(Act::Quit);
                }
                if ui.button("Cancel").clicked() {
                    act = Some(Act::Cancel);
                }
            });
        });
        match act {
            Some(Act::Push) => {
                // Push each pending source; if any fail, stay open and report it
                // rather than closing silently. Local commits are kept either way.
                let mut failed: Vec<String> = Vec::new();
                for (id, name, _) in &pending {
                    if let Some(source) = self.shared.iter_mut().find(|s| s.id() == *id)
                        && let Err(e) = source.push()
                    {
                        failed.push(format!("• {name}: {e:#}"));
                    }
                }
                if failed.is_empty() {
                    self.finish_quit(ctx);
                } else {
                    // Abort the quit; the sources keep their local commits.
                    self.quit_pending.clear();
                    self.dialog = Dialog::Notice {
                        title: "Push failed — not quitting".into(),
                        body: format!(
                            "Couldn't push {} shared source(s), so Wazowski stayed open. \
                             Your changes are kept locally — fix the problem and try Sync now, \
                             or quit again and choose Discard.\n\n{}",
                            failed.len(),
                            failed.join("\n"),
                        ),
                    };
                }
            }
            Some(Act::Discard) => {
                for (id, _, _) in &pending {
                    if let Some(source) = self.shared.iter_mut().find(|s| s.id() == *id) {
                        let _ = source.discard();
                    }
                }
                self.finish_quit(ctx);
            }
            Some(Act::Quit) => self.finish_quit(ctx),
            Some(Act::Cancel) => {
                self.quit_pending.clear();
                self.dialog = Dialog::None;
            }
            None => {}
        }
    }

    /// Confirms typing multi-line clipboard text into the active remote session.
    fn show_confirm_type_text(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmTypeText(text) = &self.dialog else { return };
        let text = text.clone();
        let enters = text.lines().count().saturating_sub(1).max(1);
        let choice = dialogs::confirm(
            ctx,
            "type-text",
            420.0,
            "Type clipboard text?",
            |ui| {
                ui.label(format!(
                    "The clipboard has {} lines. Typing it will send {enters} Enter press{} to \
                     the session, which may run commands.",
                    text.lines().count(),
                    if enters == 1 { "" } else { "es" },
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                    ui.add(egui::Label::new(egui::RichText::new(&text).monospace()).wrap());
                });
            },
            "Type it",
        );
        if choice == Choice::Ok
            && let Some(r) = self.active_remote_tab()
        {
            r.type_text(&text);
        }
        if choice != Choice::Open {
            self.dialog = Dialog::None;
        }
    }

    /// Confirms removing a saved URL/filter history entry.
    fn show_confirm_delete_history(&mut self, ctx: &egui::Context) {
        let Dialog::ConfirmDeleteHistory { list, value } = &self.dialog else { return };
        let (list, value) = (*list, value.clone());
        let choice = dialogs::confirm(
            ctx,
            "delete-history",
            420.0,
            "Delete saved entry?",
            |ui| {
                ui.add(egui::Label::new(egui::RichText::new(&value).monospace()).wrap());
            },
            "Delete",
        );
        if choice == Choice::Ok {
            let saved = match list {
                HistoryList::JsonUrl => &mut self.settings.json_urls,
                HistoryList::JqFilter => &mut self.settings.jq_filters,
                HistoryList::ApiUrl => &mut self.settings.api_urls,
            };
            saved.retain(|v| v != &value);
            self.save_settings_or_report();
        }
        if choice != Choice::Open {
            self.dialog = Dialog::None;
        }
    }

    /// Picks a vault file to import; confirms if one already exists.
    fn import_vault(&mut self) {
        let Some(src) = rfd::FileDialog::new().pick_file() else { return };
        if Vault::exists(&self.vault_path) {
            self.dialog = Dialog::ConfirmImportVault { src };
        } else {
            self.copy_imported_vault(&src);
        }
    }

    fn show_confirm_import_vault(&mut self, ctx: &egui::Context) {
        let choice = dialogs::confirm(
            ctx,
            "import-vault",
            360.0,
            dialogs::danger_title("Replace existing vault?"),
            |ui| {
                ui.label(
                    "Importing will overwrite your current vault file and its stored \
                     credentials. Back up first if unsure.",
                );
            },
            "Replace and import",
        );
        match choice {
            Choice::Open => {}
            Choice::Cancel => self.dialog = Dialog::None,
            Choice::Ok => {
                if let Dialog::ConfirmImportVault { src } = &self.dialog {
                    let src = src.clone();
                    self.copy_imported_vault(&src);
                }
            }
        }
    }

    /// Copies an external vault file into place and resets vault state.
    fn copy_imported_vault(&mut self, src: &std::path::Path) {
        if let Some(parent) = self.vault_path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            self.error = Some(format!("Could not prepare the vault directory: {e}"));
            return;
        }
        if let Err(e) = std::fs::copy(src, &self.vault_path) {
            self.error = Some(format!("Import failed: {e}"));
            self.dialog = Dialog::None;
            return;
        }
        // The imported vault has its own password; clear any stale saved key.
        let _ = Vault::disable_keyring_unlock();
        self.vault = initial_vault_state(&self.vault_path);
        self.dialog = Dialog::None;
    }

    fn show_confirm_delete_vault(&mut self, ctx: &egui::Context) {
        let choice = dialogs::confirm(
            ctx,
            "delete-vault",
            360.0,
            dialogs::danger_title("Delete vault"),
            |ui| {
                ui.label(
                    "This permanently deletes the encrypted vault file and all stored \
                     passwords and keys. Sessions that reference them will prompt for new \
                     credentials. Back up first if unsure.",
                );
            },
            "Delete vault",
        );
        match choice {
            Choice::Open => {}
            Choice::Cancel => self.dialog = Dialog::None,
            Choice::Ok => self.delete_vault(),
        }
    }

    fn show_ask_username(&mut self, ctx: &egui::Context) {
        let mut submit = false;
        let mut cancel = false;
        if let Dialog::AskUsername(prompt) = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("ask-username")).show(ctx, |ui| {
                ui.set_width(320.0);
                ui.heading("Username");
                ui.label(
                    RichText::new(format!("Enter the username for {}.", prompt.session.host))
                        .weak(),
                );
                ui.add_space(6.0);
                let field = ui.add(
                    egui::TextEdit::singleline(&mut prompt.username).hint_text("Username"),
                );
                autofocus(ui, &field);
                submit |= entered(ui, &field);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    submit |= ui.button("Connect").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if submit
            && let Dialog::AskUsername(prompt) = &self.dialog
        {
            let username = prompt.username.trim().to_owned();
            if !username.is_empty() {
                let (title, mut session, material) =
                    (prompt.title.clone(), prompt.session.clone(), prompt.material.clone());
                session.username = username; // in-memory only; not persisted
                self.dialog = Dialog::None;
                let session_id = self.saved_session_id(&session);
                self.open_connecting_tab(
                    title,
                    self.params_for(&session, material),
                    session_id,
                    ctx,
                );
            }
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_new_folder(&mut self, ctx: &egui::Context) {
        let Dialog::NewFolder { parent, name, icon, color, description, error, .. } = &mut self.dialog
        else {
            return;
        };
        let title = if parent.is_empty() { "New folder".to_owned() } else { format!("New folder in {parent}") };
        let choice = dialogs::name_prompt(
            ctx,
            "new-folder",
            title,
            "Folder name:",
            name,
            error.as_deref(),
            |ui| folder_extras(ui, "new-folder-appearance", icon, color, description),
            "Create",
        );
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok => {
                let full = match dialogs::folder_name(name) {
                    Ok(n) => dialogs::join_folder(parent, n),
                    Err(e) => {
                        *error = Some(e);
                        return;
                    }
                };
                let Dialog::NewFolder { target, icon, color, description, .. } = &self.dialog else {
                    return;
                };
                let target = target.clone();
                let style = FolderStyle { icon: icon.clone(), color: *color };
                let description = description.trim().to_owned();
                if let Err(e) = self.store_add_folder(&target, &full) {
                    self.error = Some(format!("{e:#}"));
                } else {
                    if !style.icon.is_empty() || style.color.is_some() {
                        let _ = self.store_set_folder_style(&target, &full, style);
                    }
                    if !description.is_empty() {
                        let _ = self.store_set_folder_description(&target, &full, &description);
                    }
                }
            }
        }
        self.dialog = Dialog::None;
    }

    /// Dialog to edit a folder: rename it and/or change its icon and color.
    fn show_edit_folder(&mut self, ctx: &egui::Context) {
        let Dialog::EditFolder { name, icon, color, description, error, .. } = &mut self.dialog else {
            return;
        };
        let choice = dialogs::name_prompt(
            ctx,
            "edit-folder",
            "Edit folder",
            "Name:",
            name,
            error.as_deref(),
            |ui| folder_extras(ui, "folder-appearance", icon, color, description),
            "Save",
        );
        match choice {
            Choice::Open => return,
            Choice::Cancel => {}
            Choice::Ok => {
                let Dialog::EditFolder { target, old, name, icon, color, description, error } =
                    &mut self.dialog
                else {
                    return;
                };
                // Renaming keeps the folder where it is; moving is drag/Move.
                let new = match dialogs::folder_name(name) {
                    Ok(n) => dialogs::join_folder(dialogs::split_folder(old).0, n),
                    Err(e) => {
                        *error = Some(e);
                        return;
                    }
                };
                let (target, old) = (target.clone(), old.clone());
                let style = FolderStyle { icon: icon.clone(), color: *color };
                let description = description.trim().to_owned();
                // Rename first (if changed); apply the style/description to the final path.
                if new != old
                    && let Err(e) = self.store_rename_folder(&target, &old, &new)
                {
                    self.error = Some(format!("{e:#}"));
                    self.dialog = Dialog::None;
                    return;
                }
                if let Err(e) = self.store_set_folder_style(&target, &new, style) {
                    self.error = Some(format!("{e:#}"));
                }
                if let Err(e) = self.store_set_folder_description(&target, &new, &description) {
                    self.error = Some(format!("{e:#}"));
                }
            }
        }
        self.dialog = Dialog::None;
    }

    /// First-use prompt to create a session's referenced-but-missing credential.
    fn show_create_credential(&mut self, ctx: &egui::Context) {
        let mut save = false;
        let mut cancel = false;
        let mut derive_public = false;
        if let Dialog::CreateCredential(prompt) = &mut self.dialog {
            let expected_id = prompt.expected_id.clone();
            let form = &mut prompt.form;
            egui::Modal::new(egui::Id::unique("create-credential")).show(ctx, |ui| {
                ui.set_width(400.0);
                ui.heading("Create credential");
                ui.label(
                    RichText::new(format!(
                        "This session references a vault entry (id “{expected_id}”) that isn't \
                         here yet. Create it — the id stays the same (so shared sessions resolve \
                         for everyone), but you can change the name, type, and value.",
                    ))
                    .weak(),
                );
                ui.add_space(6.0);
                egui::Grid::new("cred-fields").num_columns(2).show(ui, |ui| {
                    ui.label("Name");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut form.name)
                                .hint_text(&expected_id)
                                .desired_width(240.0),
                        );
                        // The id is fixed here (the session already references it),
                        // so it doesn't follow the name.
                        vault_id_label(ui, &expected_id);
                    });
                    ui.end_row();
                    ui.label("Type");
                    egui::ComboBox::from_id_salt("cred-kind")
                        .selected_text(secret_kind_label(form.kind))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut form.kind, SecretKind::Password, "Password");
                            ui.selectable_value(&mut form.kind, SecretKind::Key, "SSH keypair");
                        });
                    ui.end_row();
                    ui.label("Username");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.username)
                            .hint_text("(optional)"),
                    );
                    ui.end_row();
                    match form.kind {
                        SecretKind::Password | SecretKind::Token => {
                            ui.label("Password");
                            let resp = ui.add(egui::TextEdit::singleline(&mut form.value).password(true));
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                save = true;
                            }
                            ui.end_row();
                        }
                        SecretKind::Key => {
                            ui.label("Private key");
                            let resp = ui.add(
                                egui::TextEdit::multiline(&mut form.value)
                                    .hint_text("Paste the PEM private key")
                                    .desired_rows(3),
                            );
                            // Paste a private key and the public half fills itself in.
                            if resp.changed() && form.public.trim().is_empty() {
                                derive_public = true;
                            }
                            ui.end_row();
                            ui.label("Comment");
                            let comment_resp = ui.add(
                                egui::TextEdit::singleline(&mut form.comment)
                                    .hint_text("<user>-wazowski"),
                            );
                            if comment_resp.changed() && form.public_derived {
                                derive_public = true;
                            }
                            ui.end_row();
                            ui.horizontal(|ui| {
                                ui.label("Public key");
                                if ui.small_button("Derive").clicked() {
                                    derive_public = true;
                                }
                            });
                            let public_resp = ui.add(
                                egui::TextEdit::multiline(&mut form.public)
                                    .desired_rows(2)
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text("auto-filled from the private key"),
                            );
                            if public_resp.changed() {
                                form.public_derived = false;
                            }
                            ui.end_row();
                            ui.label("Passphrase");
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut form.passphrase).password(true),
                            );
                            // An encrypted key opens only once its passphrase is typed.
                            if resp.changed() && (form.public.trim().is_empty() || form.public_derived)
                            {
                                derive_public = true;
                            }
                            ui.end_row();
                        }
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save and connect").clicked() {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
            // Auto-fill the public key from the pasted private key (live, and as a
            // safety net on save) before the credential is stored.
            if derive_public
                || (save && form.kind == SecretKind::Key && form.public.trim().is_empty())
            {
                form.derive_public_key();
            }
        }
        if save {
            self.save_credential_and_connect(ctx);
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    /// Stores the prompted credential under the session's exact expected id, then
    /// resumes connecting. The entry id is preserved (not derived from the name),
    /// so the session — and any shared session referencing the same id — resolves
    /// without rebinding anything.
    fn save_credential_and_connect(&mut self, ctx: &egui::Context) {
        let Dialog::CreateCredential(prompt) = &self.dialog else { return };
        if prompt.form.value.trim().is_empty() {
            return self.set_credential_error("Enter the credential value.");
        }
        let expected_id = prompt.expected_id.clone();
        // A blank name falls back to the id.
        let name = {
            let n = prompt.form.name.trim();
            if n.is_empty() { expected_id.clone() } else { n.to_owned() }
        };
        let secret = prompt.form.to_secret();
        let session = prompt.then_connect.clone();
        let result = match self.vault.unlocked_mut() {
            Some(vault) => vault.add_with_id(&expected_id, &name, secret).map_err(|e| format!("{e:#}")),
            None => Err("Unlock or create the vault first.".into()),
        };
        if let Err(e) = result {
            return self.set_credential_error(&e);
        }
        self.dialog = Dialog::None;
        // The session already references `expected_id`, which now exists. Re-enter
        // by protocol so RDP/VNC open a native tab (not an SSH terminal).
        self.connect_session(&session, ctx);
    }

    fn set_credential_error(&mut self, message: &str) {
        // Surfaced via the global error bar (the modal has no error line of its own).
        self.error = Some(message.to_owned());
    }

    fn show_unlock_vault(&mut self, ctx: &egui::Context) {
        let mut submit = false;
        let mut cancel = false;
        if let Dialog::UnlockVault { password, remember, error } = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("unlock-vault")).show(ctx, |ui| {
                ui.set_width(320.0);
                ui.heading("Unlock vault");
                ui.add_space(6.0);
                let field = ui.add(
                    egui::TextEdit::singleline(password)
                        .password(true)
                        .hint_text("Master password"),
                );
                autofocus(ui, &field);
                submit |= entered(ui, &field);
                ui.checkbox(remember, "Remember on this device")
                    .on_hover_text("Stores the key in your OS keyring so it unlocks automatically.");
                if let Some(error) = error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    submit |= ui.button("Unlock").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if submit {
            self.try_unlock_vault();
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_reveal_secret(&mut self, ctx: &egui::Context) {
        let mut submit = false;
        let mut cancel = false;
        if let Dialog::RevealSecret { name, password, error } = &mut self.dialog {
            let name = name.clone();
            egui::Modal::new(egui::Id::unique("reveal-secret")).show(ctx, |ui| {
                ui.set_width(340.0);
                ui.heading("Show secret");
                ui.label(RichText::new(format!("Confirm the master password to reveal \"{name}\".")).weak());
                ui.add_space(6.0);
                let field = ui.add(
                    egui::TextEdit::singleline(password).password(true).hint_text("Master password"),
                );
                autofocus(ui, &field);
                submit |= entered(ui, &field);
                if let Some(error) = error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    submit |= ui.button("Show").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if submit {
            self.try_reveal_secret();
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn try_reveal_secret(&mut self) {
        let Dialog::RevealSecret { name, password, error } = &mut self.dialog else { return };
        // Re-verify the master password by re-opening the vault from disk.
        match Vault::open(self.vault_path.clone(), password) {
            Ok(_) => {
                let name = name.clone();
                // Populate the revealed value straight into the edit form fields.
                // Matches both an entry being edited and a duplicate's source.
                if let Some(secret) = self.vault.unlocked().and_then(|v| v.get(&name)).cloned()
                    && let Some(form) = &mut self.vault_form
                    && form.secret_source_id() == Some(name.as_str())
                {
                    match &secret {
                        Secret::Password { password, .. } => form.value = password.clone(),
                        Secret::PrivateKey { pem, passphrase, .. } => {
                            form.value = pem.clone();
                            form.passphrase = passphrase.clone().unwrap_or_default();
                        }
                        Secret::Token { token, .. } => form.value = token.clone(),
                    }
                    self.vault_show_value = true;
                    self.vault_show_passphrase = true;
                }
                self.dialog = Dialog::None;
            }
            Err(VaultError::BadPassword) => *error = Some("Incorrect master password.".into()),
            Err(e) => *error = Some(format!("{e}")),
        }
    }

    /// Opens the "Paste password" dialog for `tab_id`. If the master password is
    /// remembered for this session (and still valid), it skips straight to the
    /// entry picker; otherwise it asks for the master password first.
    fn open_paste_password(&mut self, tab_id: u64) {
        if let Some(master) = self.paste_pw_master.clone() {
            match Vault::open(self.vault_path.clone(), &master) {
                Ok(vault) => {
                    self.dialog = Dialog::PastePassword(Box::new(PastePasswordState {
                        tab_id,
                        phase: PastePhase::Pick { vault: Box::new(vault), error: None },
                        filter: String::new(),
                        remember: true,
                    }));
                    return;
                }
                // The remembered password no longer works (e.g. it was changed);
                // forget it and fall back to asking.
                Err(_) => self.paste_pw_master = None,
            }
        }
        self.dialog = Dialog::PastePassword(Box::new(PastePasswordState {
            tab_id,
            phase: PastePhase::Unlock { password: String::new(), error: None },
            filter: String::new(),
            remember: false,
        }));
    }

    /// The "Paste password" dialog: confirm the master password, then pick a
    /// vault password to type into the terminal tab.
    fn show_paste_password(&mut self, ctx: &egui::Context) {
        let mut unlock = false;
        let mut cancel = false;
        let mut pick: Option<String> = None;
        if let Dialog::PastePassword(state) = &mut self.dialog {
            let PastePasswordState { tab_id: _, phase, filter, remember } = &mut **state;
            egui::Modal::new(egui::Id::unique("paste-password")).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.heading("Paste password");
                match phase {
                    PastePhase::Unlock { password, error } => {
                        ui.label(
                            RichText::new("Confirm the master password to choose a credential.")
                                .weak(),
                        );
                        ui.add_space(6.0);
                        let field = ui.add(
                            egui::TextEdit::singleline(password)
                                .password(true)
                                .hint_text("Master password"),
                        );
                        autofocus(ui, &field);
                        unlock |= entered(ui, &field);
                        ui.add_space(4.0);
                        ui.checkbox(remember, "Remember for this session")
                            .on_hover_text("Don't ask for the master password again until Wazowski is closed");
                        if let Some(error) = error {
                            dialogs::error_label(ui, error.as_str());
                        }
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            unlock |= ui.button("Continue").clicked();
                            cancel |= ui.button("Cancel").clicked();
                        });
                    }
                    PastePhase::Pick { vault, error } => {
                        ui.label(
                            RichText::new("Select a password to type into the session.").weak(),
                        );
                        ui.add_space(4.0);
                        filter_box(ui, filter, false);
                        ui.separator();
                        let needle = filter.to_lowercase();
                        egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, false]).show(
                            ui,
                            |ui| {
                                let mut any = false;
                                for info in vault.entries() {
                                    if info.category != SecretCategory::Password {
                                        continue;
                                    }
                                    if !needle.is_empty() && !info.name.to_lowercase().contains(&needle)
                                    {
                                        continue;
                                    }
                                    any = true;
                                    if ui.selectable_label(false, format!("{} {}", icons::LOCK_KEY, info.name)).clicked()
                                    {
                                        pick = Some(info.id.clone());
                                    }
                                }
                                if !any {
                                    ui.label(RichText::new("No matching password entries.").weak());
                                }
                            },
                        );
                        if let Some(error) = error {
                            dialogs::error_label(ui, error.as_str());
                        }
                        ui.add_space(6.0);
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    }
                }
            });
        }
        if unlock {
            self.try_paste_password_unlock();
        }
        if let Some(id) = pick {
            self.paste_password_pick(&id);
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    /// Verifies the master password and advances the paste-password dialog to the
    /// entry picker. Re-opens the vault from disk so it works even when the
    /// in-session vault is locked.
    fn try_paste_password_unlock(&mut self) {
        let mut remembered: Option<String> = None;
        {
            let Dialog::PastePassword(state) = &mut self.dialog else { return };
            let remember = state.remember;
            let PastePhase::Unlock { password, error } = &mut state.phase else { return };
            match Vault::open(self.vault_path.clone(), password) {
                Ok(vault) => {
                    if remember {
                        remembered = Some(password.clone());
                    }
                    state.phase = PastePhase::Pick { vault: Box::new(vault), error: None };
                }
                Err(VaultError::BadPassword) => *error = Some("Incorrect master password.".into()),
                Err(e) => *error = Some(format!("{e}")),
            }
        }
        if let Some(master) = remembered {
            self.paste_pw_master = Some(master);
        }
    }

    /// Types the chosen entry's password into the target tab (no trailing Enter,
    /// so the user can review before submitting), then closes the dialog.
    fn paste_password_pick(&mut self, id: &str) {
        let Some((tab_id, password)) = ({
            let Dialog::PastePassword(state) = &self.dialog else { return };
            let PastePhase::Pick { vault, .. } = &state.phase else { return };
            match vault.get(id) {
                Some(Secret::Password { password, .. }) => Some((state.tab_id, password.clone())),
                _ => None,
            }
        }) else {
            return;
        };
        if !self.paste_into_tab(tab_id, password.as_bytes()) {
            self.error = Some("That tab is no longer an open terminal.".into());
        }
        self.dialog = Dialog::None;
    }

    /// Types `bytes` into the focused pane of the terminal tab with `id`. Returns
    /// false if no such terminal tab exists.
    fn paste_into_tab(&mut self, id: u64, bytes: &[u8]) -> bool {
        for tab in &mut self.tabs {
            if tab.id == id {
                if let TabContent::Terminal(panes) = &mut tab.content {
                    let focused = panes.focused_id();
                    if let Some(term) = panes.get_mut(focused) {
                        term.write(bytes);
                        return true;
                    }
                }
                return false;
            }
        }
        false
    }

    fn try_unlock_vault(&mut self) {
        let Dialog::UnlockVault { password, remember, error } = &mut self.dialog else { return };
        match Vault::open(self.vault_path.clone(), password) {
            Ok(vault) => {
                let remember = *remember;
                self.vault = VaultState::Unlocked(Box::new(vault));
                self.dialog = Dialog::None;
                self.apply_remember(remember);
                // Migrate any legacy name references to ids and re-open sources so
                // vault-backed auth resolves with the now-unlocked vault.
                self.on_vault_unlocked();
                self.vault_migrated = true;
            }
            Err(VaultError::BadPassword) => {
                *error = Some("Incorrect master password.".into());
            }
            Err(e) => *error = Some(format!("{e}")),
        }
    }

    /// Re-opens shared sources that authenticate from the vault, so they pick up
    /// their credential once the vault is unlocked (they stay on the offline
    /// cache while it is locked). Only touches `GitAuthKind::Vault` sources.
    /// Runs once the vault becomes available: migrate legacy name references to
    /// stable ids, then rebuild shared sources so vault-backed auth resolves with
    /// the now-unlocked vault (and picks up any migrated ids).
    fn on_vault_unlocked(&mut self) {
        if self.vault.unlocked().is_none() {
            return;
        }
        self.migrate_vault_refs();
        let cache = sources::cache_dir().unwrap_or_else(|_| "shared-cache".into());
        let vault = self.vault.unlocked();
        self.shared = self
            .sources_config
            .defs
            .iter()
            .map(|def| SharedSource::open_deferred(def.clone(), &cache, vault_git_auth(def, vault)))
            .collect();
    }

    /// Rewrites local session and source references from legacy vault-entry
    /// *names* to stable *ids*, so an entry can later be renamed without breaking
    /// them. Idempotent: a reference that's already an id is left alone; shared
    /// sessions (in shared sources) are left name-based for portability.
    fn migrate_vault_refs(&mut self) {
        // Snapshot the vault's id set and name→id map (owned, so the borrow ends).
        let (ids, name_to_id): (
            std::collections::HashSet<String>,
            std::collections::HashMap<String, String>,
        ) = {
            let Some(vault) = self.vault.unlocked() else { return };
            let entries = vault.entries();
            (
                entries.iter().map(|e| e.id.clone()).collect(),
                entries.into_iter().map(|e| (e.name, e.id)).collect(),
            )
        };
        let remap = |r: &str| -> Option<String> {
            if r.is_empty() || ids.contains(r) {
                None // empty or already an id
            } else {
                name_to_id.get(r).cloned() // legacy name → id
            }
        };
        // Local sessions (shared sessions stay name-based for portability).
        let updated: Vec<Session> = self
            .sessions
            .all()
            .iter()
            .filter_map(|s| {
                let auth = match &s.auth {
                    Auth::Vault { entry } => Auth::Vault { entry: remap(entry)? },
                    _ => return None,
                };
                let mut s2 = s.clone();
                s2.auth = auth;
                Some(s2)
            })
            .collect();
        for s in updated {
            let _ = self.sessions.upsert(s);
        }
        // Local git sources that authenticate from a vault entry.
        let mut changed = false;
        for def in &mut self.sources_config.defs {
            if def.auth == GitAuthKind::Vault
                && let Some(id) = remap(&def.vault_entry)
            {
                def.vault_entry = id;
                changed = true;
            }
        }
        if changed {
            let _ = self.sources_config.save();
        }
    }

    /// Enables or disables keyring auto-unlock to match the "remember" choice.
    fn apply_remember(&mut self, remember: bool) {
        let result = if remember {
            self.vault.unlocked().map(|v| v.enable_keyring_unlock()).unwrap_or(Ok(()))
        } else {
            Vault::disable_keyring_unlock()
        };
        if let Err(e) = result {
            self.error = Some(format!("Could not update the saved password: {e:#}"));
        }
    }

    fn show_create_vault(&mut self, ctx: &egui::Context) {
        let mut submit = false;
        let mut cancel = false;
        if let Dialog::CreateVault { password, confirm, remember, error } = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("create-vault")).show(ctx, |ui| {
                ui.set_width(340.0);
                ui.heading("Create vault");
                ui.label(
                    RichText::new(
                        "Your passwords and keys are encrypted with this master password.",
                    )
                    .weak(),
                );
                ui.add_space(6.0);
                let pw_field = ui.add(
                    egui::TextEdit::singleline(password)
                        .password(true)
                        .hint_text("Master password"),
                );
                autofocus(ui, &pw_field);
                let confirm_field = ui.add(
                    egui::TextEdit::singleline(confirm)
                        .password(true)
                        .hint_text("Confirm password"),
                );
                submit |= entered(ui, &confirm_field);
                ui.checkbox(remember, "Remember on this device")
                    .on_hover_text("Stores the key in your OS keyring so it unlocks automatically.");
                if let Some(error) = error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    submit |= ui.button("Create").clicked();
                    cancel |= ui.button("Cancel").clicked();
                });
            });
        }
        if submit {
            self.try_create_vault();
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn try_create_vault(&mut self) {
        let Dialog::CreateVault { password, confirm, remember, error } = &mut self.dialog else {
            return;
        };
        if password.len() < 8 {
            *error = Some("Use at least 8 characters.".into());
            return;
        }
        if password != confirm {
            *error = Some("The passwords do not match.".into());
            return;
        }
        match Vault::create(self.vault_path.clone(), password) {
            Ok(vault) => {
                let remember = *remember;
                self.vault = VaultState::Unlocked(Box::new(vault));
                self.dialog = Dialog::None;
                self.apply_remember(remember);
            }
            Err(e) => *error = Some(format!("{e:#}")),
        }
    }

    fn show_edit_session(&mut self, ctx: &egui::Context) {
        let mut save = false;
        let mut cancel = false;
        let mut open_in_vault: Option<String> = None;
        // Entries for the "from vault" picker: show the name, store the id.
        let secret_entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        // Map of entry id -> its stored username (if any), to show which username
        // an existing-entry selection will send.
        let entry_users: std::collections::HashMap<String, Option<String>> = self
            .vault
            .unlocked()
            .map(|v| {
                v.entries()
                    .into_iter()
                    .map(|e| {
                        let user = v.get(&e.id).and_then(|s| s.username()).map(str::to_owned);
                        (e.id, user)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let vault_unlocked = self.vault.unlocked().is_some();
        if let Dialog::EditSession(form) = &mut self.dialog {
            let title = if form.id.is_some() { "Edit session" } else { "New session" };
            egui::Modal::new(egui::Id::unique("edit-session")).show(ctx, |ui| {
                // Cap the dialog to the window so a tall form scrolls instead of
                // spilling past the top/bottom edges. Width is kept fixed, so a
                // horizontal bar appears only on a very narrow window.
                let screen = ctx
                    .input(|i| i.raw.screen_rect)
                    .unwrap_or_else(|| egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1024.0, 768.0)));
                let max_h = (screen.height() - 80.0).max(200.0);
                let max_w = (screen.width() - 60.0).clamp(320.0, 620.0);
                ui.set_max_width(max_w);
                egui::ScrollArea::both()
                    .max_height(max_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                ui.set_width(400.0_f32.min(max_w));
                ui.heading(title);
                ui.add_space(6.0);
                // Session-type picker: a row of icon buttons with tooltips.
                ui.horizontal(|ui| {
                    for (proto, icon, tip) in [
                        (Protocol::Ssh, icons::TERMINAL, "SSH terminal"),
                        (Protocol::Rdp, icons::APP_WINDOW, "Remote Desktop (in-window)"),
                        (Protocol::Vnc, icons::SCREENCAST, "VNC (in-window)"),
                    ] {
                        let selected = form.protocol == proto;
                        if ui
                            .selectable_label(selected, RichText::new(icon).size(22.0))
                            .on_hover_text(tip)
                            .clicked()
                            && !selected
                        {
                            // Switch type; snap the port to the new default if it
                            // was empty or a known protocol default.
                            let known = ["22", "3389", "5900"];
                            if form.port.trim().is_empty() || known.contains(&form.port.trim()) {
                                form.port = proto.default_port().to_string();
                            }
                            form.protocol = proto;
                        }
                    }
                    ui.label(RichText::new(form.protocol.label()).weak());
                });
                ui.add_space(6.0);
                // Enter in any single-line field submits the form.
                let mut enter = false;
                let mut line = |ui: &mut egui::Ui, value: &mut String, password: bool| {
                    let edit = egui::TextEdit::singleline(value).password(password);
                    let resp = ui.add(edit);
                    enter |= resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                };
                egui::Grid::new("session-fields").num_columns(2).show(ui, |ui| {
                    ui.label("Name");
                    line(ui, &mut form.name, false);
                    ui.end_row();
                    ui.label("Folder");
                    line(ui, &mut form.folder, false);
                    ui.end_row();
                    ui.label("Host");
                    line(ui, &mut form.host, false);
                    ui.end_row();
                    ui.label("Port");
                    line(ui, &mut form.port, false);
                    ui.end_row();
                    if form.protocol == Protocol::Rdp {
                        ui.label("Domain");
                        line(ui, &mut form.domain, false);
                        ui.end_row();
                        ui.label("Resolution");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut form.rdp_width)
                                    .desired_width(56.0)
                                    .hint_text("width"),
                            );
                            ui.label("×");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.rdp_height)
                                    .desired_width(56.0)
                                    .hint_text("height"),
                            );
                            ui.label(RichText::new("(blank = fit)").weak());
                            ui.separator();
                            ui.checkbox(&mut form.rdp_smart_sizing, "Smart sizing").on_hover_text(
                                "Match the remote resolution to the window as you resize it. \
                                 The resolution above is the initial size and the fallback if \
                                 the server doesn't support dynamic resize.",
                            );
                        });
                        ui.end_row();
                        ui.label("Scale");
                        ui.add_enabled_ui(form.rdp_smart_sizing, |ui| {
                            let label = if form.rdp_scale == 0 {
                                "Auto".to_owned()
                            } else {
                                format!("{}%", form.rdp_scale)
                            };
                            egui::ComboBox::from_id_salt("rdp-scale")
                                .selected_text(label)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut form.rdp_scale, 0, "Auto");
                                    for p in [100u16, 125, 150, 175, 200] {
                                        ui.selectable_value(&mut form.rdp_scale, p, format!("{p}%"));
                                    }
                                });
                        })
                        .response
                        .on_hover_text(
                            "DPI scale the remote renders at while smart sizing. Auto follows your \
                             display (e.g. 200% on a Retina screen) so text stays a readable size. \
                             Applies only with Smart sizing, and only if the server supports it.",
                        );
                        ui.end_row();
                        ui.label("Quality");
                        egui::ComboBox::from_id_salt("rdp-quality")
                            .selected_text(rdp_quality_label(form.rdp_quality))
                            .show_ui(ui, |ui| {
                                for q in
                                    [RdpQuality::Performance, RdpQuality::Balanced, RdpQuality::Quality]
                                {
                                    ui.selectable_value(&mut form.rdp_quality, q, rdp_quality_label(q));
                                }
                            });
                        ui.end_row();
                    }
                    if form.protocol == Protocol::Vnc {
                        ui.label("View only");
                        ui.checkbox(&mut form.vnc_view_only, "Observe without sending input");
                        ui.end_row();
                        ui.label("Quality");
                        egui::ComboBox::from_id_salt("vnc-quality")
                            .selected_text(vnc_quality_label(form.vnc_quality))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut form.vnc_quality,
                                    VncQuality::Auto,
                                    "Auto (balanced)",
                                );
                                ui.selectable_value(
                                    &mut form.vnc_quality,
                                    VncQuality::High,
                                    "High (more bandwidth)",
                                );
                                ui.selectable_value(
                                    &mut form.vnc_quality,
                                    VncQuality::Low,
                                    "Low (less bandwidth)",
                                );
                            });
                        ui.end_row();
                    }
                    // Authentication (all protocols): prompt every time, or use
                    // a vault entry. The username lives in this section too.
                    ui.label("Auth");
                    egui::ComboBox::from_id_salt("auth-choice")
                        .selected_text(form.auth.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut form.auth,
                                AuthChoice::Prompt,
                                AuthChoice::Prompt.label(),
                            );
                            ui.selectable_value(
                                &mut form.auth,
                                AuthChoice::Vault,
                                AuthChoice::Vault.label(),
                            );
                        });
                    ui.end_row();

                    match form.auth {
                        AuthChoice::Prompt => {
                            // Nothing to configure: the username and password are
                            // both asked for at connect time (never stored in a
                            // session — prompt or vault only).
                            ui.label("");
                            ui.label(RichText::new("Username and password are asked for when you connect.").weak());
                            ui.end_row();
                        }
                        AuthChoice::Vault => {
                            ui.label("Credential");
                            ui.horizontal(|ui| {
                                ui.selectable_value(
                                    &mut form.source,
                                    SecretSource::Existing,
                                    "From vault",
                                );
                                ui.selectable_value(&mut form.source, SecretSource::New, "New");
                            });
                            ui.end_row();

                            // SSH can use a password or an SSH key; RDP/VNC a password.
                            let allowed: &[SecretCategory] = if form.protocol == Protocol::Ssh {
                                &[SecretCategory::Password, SecretCategory::Key]
                            } else {
                                &[SecretCategory::Password]
                            };
                            match form.source {
                                SecretSource::Existing => {
                                    ui.label("Vault entry");
                                    ui.vertical(|ui| {
                                        vault_picker_ui(
                                            ui,
                                            &secret_entries,
                                            allowed,
                                            &mut form.entry,
                                            &mut form.picker,
                                        );
                                        if !form.entry.is_empty()
                                            && ui.button("↪ Open in Vault").clicked()
                                        {
                                            open_in_vault = Some(form.entry.clone());
                                        }
                                    });
                                    ui.end_row();
                                    // The username comes from the chosen entry; show
                                    // which one will be sent (so it's clear when an
                                    // entry carries none). VNC doesn't use a username.
                                    if !form.entry.is_empty() && form.protocol != Protocol::Vnc {
                                        ui.label("");
                                        let msg = match entry_users.get(&form.entry) {
                                            Some(Some(u)) => format!("Sends username: {u}"),
                                            _ => "This entry has no username — connecting will \
                                                  prompt for one (or set one on the entry)."
                                                .to_owned(),
                                        };
                                        ui.label(RichText::new(msg).weak());
                                        ui.end_row();
                                    }
                                }
                                SecretSource::New => {
                                    ui.label("Save as");
                                    line(ui, &mut form.new_name, false);
                                    ui.end_row();
                                    // Username is stored with the new credential and
                                    // used to connect.
                                    ui.label("Username");
                                    line(ui, &mut form.username, false);
                                    ui.end_row();
                                    if form.protocol == Protocol::Ssh {
                                        ui.label("Type");
                                        ui.horizontal(|ui| {
                                            ui.selectable_value(
                                                &mut form.new_kind,
                                                SecretKind::Password,
                                                "Password",
                                            );
                                            ui.selectable_value(
                                                &mut form.new_kind,
                                                SecretKind::Key,
                                                "SSH key",
                                            );
                                        });
                                        ui.end_row();
                                    } else {
                                        form.new_kind = SecretKind::Password;
                                    }
                                    match form.new_kind {
                                        SecretKind::Key => {
                                            ui.label("Private key");
                                            ui.add(
                                                egui::TextEdit::multiline(&mut form.secret_input)
                                                    .hint_text("Paste the PEM private key")
                                                    .desired_rows(3),
                                            );
                                            ui.end_row();
                                            ui.label("Key passphrase");
                                            line(ui, &mut form.key_passphrase, true);
                                            ui.end_row();
                                        }
                                        SecretKind::Password | SecretKind::Token => {
                                            ui.label("Password");
                                            line(ui, &mut form.secret_input, true);
                                            ui.end_row();
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
                if form.protocol == Protocol::Ssh {
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut form.legacy,
                        "Legacy mode (old switches: SHA-1 KEX, CBC ciphers)",
                    )
                    .on_hover_text(
                        "Enables weak but widely compatible algorithms. Use only for old \
                         equipment such as HPE/ProCurve switches.",
                    );
                }
                ui.add_space(4.0);
                let default_icon = match form.protocol {
                    Protocol::Ssh => icons::TERMINAL,
                    Protocol::Rdp => icons::APP_WINDOW,
                    Protocol::Vnc => icons::SCREENCAST,
                };
                appearance_picker(ui, "session-appearance", &mut form.icon, &mut form.color, default_icon);
                let uses_vault = form.auth == AuthChoice::Vault;
                if uses_vault && !vault_unlocked {
                    ui.colored_label(
                        crate::dialogs::warn_color(ui),
                        "Unlock or create the vault to use saved credentials.",
                    );
                }
                if let Some(error) = &form.error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() || enter {
                        save = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
                }); // end ScrollArea
            });
        }
        if save {
            self.try_save_session();
        }
        if cancel {
            self.dialog = Dialog::None;
        }
        if let Some(name) = open_in_vault {
            self.dialog = Dialog::None;
            self.sidebar_view = SidebarView::Vault;
            self.select_credential(&name);
        }
    }

    fn try_save_session(&mut self) {
        // Copy the fields out first so the `self.dialog` borrow ends before we
        // touch the vault and session store.
        let Dialog::EditSession(form) = &self.dialog else { return };
        let (id, name, folder, host, port_str, username, auth_choice, legacy) = (
            form.id.clone(),
            form.name.trim().to_owned(),
            form.folder.trim().to_owned(),
            form.host.trim().to_owned(),
            form.port.trim().to_owned(),
            form.username.trim().to_owned(),
            form.auth,
            form.legacy,
        );
        let (protocol, domain) = (form.protocol, form.domain.trim().to_owned());
        let (icon, color) = (form.icon.clone(), form.color);
        let (vnc_view_only, vnc_quality) = (form.vnc_view_only, form.vnc_quality);
        // Blank or unparsable resolution means "fit the window" (0).
        let rdp_width = form.rdp_width.trim().parse().unwrap_or(0);
        let rdp_height = form.rdp_height.trim().parse().unwrap_or(0);
        let rdp_quality = form.rdp_quality;
        let rdp_smart_sizing = form.rdp_smart_sizing;
        let rdp_scale = form.rdp_scale;
        let (source, entry, new_kind, new_name, secret_input, key_passphrase) = (
            form.source,
            form.entry.clone(),
            form.new_kind,
            form.new_name.trim().to_owned(),
            form.secret_input.clone(),
            form.key_passphrase.clone(),
        );
        let target = form.target.clone();

        let port: u16 = match port_str.parse() {
            Ok(p) => p,
            Err(_) => return self.set_form_error("Port must be a number."),
        };
        if host.is_empty() {
            return self.set_form_error("A host is required.");
        }

        // Build the session, reusing the id when editing so a default vault name is stable.
        let mut session = Session::new(&name, &host, &username);
        if let Some(id) = id {
            session.id = id;
        }
        session.folder = folder;
        session.protocol = protocol;
        session.port = port;
        session.domain = domain;
        session.legacy = legacy;
        session.icon = icon;
        session.color = color;
        session.vnc_view_only = vnc_view_only;
        session.vnc_quality = vnc_quality;
        session.rdp_width = rdp_width;
        session.rdp_height = rdp_height;
        session.rdp_quality = rdp_quality;
        session.rdp_smart_sizing = rdp_smart_sizing;
        session.rdp_scale = rdp_scale;

        // Prompt-everytime stores nothing; Vault references an entry by its
        // stable id (so the entry can be renamed later without breaking the link).
        session.auth = match auth_choice {
            AuthChoice::Prompt => Auth::Prompt,
            AuthChoice::Vault => {
                let entry_id = match source {
                    SecretSource::Existing => {
                        // Bug fix: require an actual selection — don't save a
                        // vault session that points at nothing.
                        if entry.trim().is_empty() {
                            return self.set_form_error(
                                "Choose a vault entry, or switch to New to create one.",
                            );
                        }
                        entry
                    }
                    SecretSource::New => {
                        // Bug fix: both a name and a value are required when
                        // creating a credential inline.
                        if new_name.is_empty() {
                            return self
                                .set_form_error("Enter a name to save the new credential under.");
                        }
                        if secret_input.trim().is_empty() {
                            let what = match new_kind {
                                SecretKind::Key => "Enter the private key, or pick an existing entry.",
                                _ => "Enter the password, or pick an existing entry.",
                            };
                            return self.set_form_error(what);
                        }
                        // Store the session's username with the credential.
                        let cred_user = (!username.is_empty()).then(|| username.clone());
                        let secret = match new_kind {
                            SecretKind::Key => Secret::PrivateKey {
                                pem: secret_input,
                                public: None,
                                passphrase: (!key_passphrase.is_empty()).then_some(key_passphrase),
                                username: cred_user,
                            },
                            // RDP/VNC and SSH-password both store a Password here.
                            SecretKind::Password | SecretKind::Token => {
                                Secret::Password { username: cred_user, password: secret_input }
                            }
                        };
                        match self.store_secret(&new_name, secret) {
                            Ok(id) => id,
                            Err(e) => return self.set_form_error(&e),
                        }
                    }
                };
                Auth::Vault { entry: entry_id }
            }
        };

        if let Err(e) = self.store_upsert(&target, session) {
            return self.set_form_error(&format!("{e:#}"));
        }
        self.dialog = Dialog::None;
    }

    /// Sets the error line on the open session dialog, if any.
    fn set_form_error(&mut self, message: &str) {
        if let Dialog::EditSession(form) = &mut self.dialog {
            form.error = Some(message.to_owned());
        }
    }

    /// A readable, unique vault-entry name derived from the session name (or
    /// host), de-duplicated against existing entries (`prod`, `prod-2`, …).
    fn default_secret_name(&self, session_name: &str, host: &str) -> String {
        let mut base = slugify(session_name);
        if base.is_empty() {
            base = slugify(host);
        }
        if base.is_empty() {
            base = "credential".into();
        }
        let taken: std::collections::HashSet<String> = self
            .vault
            .unlocked()
            .map(|v| v.entries().into_iter().map(|e| e.name.to_lowercase()).collect())
            .unwrap_or_default();
        if !taken.contains(&base) {
            return base;
        }
        (2..).map(|n| format!("{base}-{n}")).find(|c| !taken.contains(c)).unwrap_or(base)
    }

    /// Stores a secret in the vault, requiring it to be unlocked.
    /// Adds a new vault entry and returns its generated id (which sessions store
    /// as their reference, so the entry can later be renamed freely).
    fn store_secret(&mut self, name: &str, secret: Secret) -> Result<String, String> {
        match self.vault.unlocked_mut() {
            Some(vault) => vault.add(name, secret).map_err(|e| format!("{e:#}")),
            None => Err("Unlock or create the vault first.".into()),
        }
    }

    /// Records the awaited host key (from the tab's inline prompt) as trusted and
    /// retries that tab's attempt.
    fn trust_host_for_tab(&mut self, tab_id: u64, ctx: &egui::Context) {
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) else { return };
        let TabContent::Connecting(c) = &mut tab.content else { return };
        let Some(prompt) = c.host_key.take() else { return };
        let info = prompt.info;
        if let Err(e) = trust_host(&info.host, info.port, &info.key_openssh) {
            c.host_key = Some(HostKeyPrompt { info, changed: prompt.changed });
            self.error = Some(format!("Could not record the host key: {e:#}"));
            return;
        }
        self.retry_tab(tab_id, ctx);
    }

    /// Dismisses a tab's inline host-key prompt, marking the tab as cancelled.
    fn reject_host_for_tab(&mut self, tab_id: u64) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
            && let TabContent::Connecting(c) = &mut tab.content
        {
            c.host_key = None;
            c.status = "Cancelled".into();
            c.error = Some("Host key was not trusted.".into());
        }
    }

    fn show_quick_connect(&mut self, ctx: &egui::Context) {
        let mut connect = false;
        let mut cancel = false;
        let secret_entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        let vault_unlocked = self.vault.unlocked().is_some();

        if let Dialog::QuickConnect(form) = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("quick-connect")).show(ctx, |ui| {
                ui.set_width(360.0);
                ui.heading(format!("Connect to {}", form.session.address()));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Auth");
                    egui::ComboBox::from_id_salt("quick-auth")
                        .selected_text(match form.method {
                            ConnectAuth::Password => "Prompt (password)",
                            ConnectAuth::Vault => "From Vault",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut form.method,
                                ConnectAuth::Password,
                                "Prompt (password)",
                            );
                            ui.selectable_value(&mut form.method, ConnectAuth::Vault, "From Vault");
                        });
                });
                match form.method {
                    ConnectAuth::Password => {
                        let field = ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text("Password"),
                        );
                        autofocus(ui, &field);
                        connect |= entered(ui, &field);
                    }
                    ConnectAuth::Vault => {
                        if !vault_unlocked {
                            ui.colored_label(crate::dialogs::warn_color(ui), "Unlock the vault first.");
                        } else {
                            vault_picker_ui(
                                ui,
                                &secret_entries,
                                &[SecretCategory::Password, SecretCategory::Key],
                                &mut form.entry,
                                &mut form.picker,
                            );
                        }
                    }
                }
                if let Some(error) = &form.error {
                    dialogs::error_label(ui, error.as_str());
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Connect").clicked() {
                        connect = true;
                    }
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        }

        if connect {
            // Resolve auth, then start the connection outside the dialog borrow.
            let Dialog::QuickConnect(form) = &self.dialog else { return };
            match self.resolve_form_auth(form) {
                Ok(auth) => {
                    let session = form.session.clone();
                    self.dialog = Dialog::None;
                    self.connect_with(&session.address(), &session, auth, ctx);
                }
                Err(e) => {
                    if let Dialog::QuickConnect(form) = &mut self.dialog {
                        form.error = Some(e);
                    }
                }
            }
        }
        if cancel {
            self.dialog = Dialog::None;
        }
    }

    fn show_vault_manager(&mut self, ctx: &egui::Context) {
        // Actions collected inside the closure, applied after, to avoid
        // borrowing `self` while the vault/dialog are borrowed.
        enum Action {
            None,
            NewSecret,
            Edit(String),
            Delete(String),
            SaveForm,
            CancelForm,
            GenerateOpen,
            GenerateRun,
            GenerateCancel,
            DismissPublic,
            Close,
        }
        let mut action = Action::None;
        let entries = self.vault.unlocked().map(|v| v.entries()).unwrap_or_default();
        // Existing ids, to preview the slug a new entry's name would get.
        let existing_ids: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();

        if let Dialog::VaultManager(state) = &mut self.dialog {
            egui::Modal::new(egui::Id::unique("vault-manager")).show(ctx, |ui| {
                ui.set_width(440.0);
                ui.heading("Vault secrets");
                ui.label(
                    RichText::new("Named passwords and SSH keypairs, shareable across sessions.")
                        .weak(),
                );
                ui.add_space(6.0);

                if let Some(gf) = &mut state.gen_form {
                    ui.heading("Generate SSH keypair");
                    ui.label(RichText::new("Creates a keypair and stores the private and public keys here.").weak());
                    egui::Grid::new("gen-fields").num_columns(2).show(ui, |ui| {
                        ui.label("Name");
                        ui.horizontal(|ui| {
                            ui.text_edit_singleline(&mut gf.name);
                            // A generated key is always a new entry: preview its id.
                            vault_id_label(ui, &wazowski_core::preview_slug(&gf.name, &existing_ids));
                        });
                        ui.end_row();
                        ui.label("Algorithm");
                        egui::ComboBox::from_id_salt("gen-algo")
                            .selected_text(gf.algo.label())
                            .show_ui(ui, |ui| {
                                for algo in wazowski_ssh::KeyAlgo::ALL {
                                    ui.selectable_value(&mut gf.algo, algo, algo.label());
                                }
                            });
                        ui.end_row();
                        ui.label("Comment");
                        ui.add(egui::TextEdit::singleline(&mut gf.comment).hint_text("user@host (optional)"));
                        ui.end_row();
                        ui.label("Passphrase");
                        ui.add(
                            egui::TextEdit::singleline(&mut gf.passphrase)
                                .password(true)
                                .hint_text("(optional, encrypts the key)"),
                        );
                        ui.end_row();
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Generate").clicked() {
                            action = Action::GenerateRun;
                        }
                        if ui.button("Cancel").clicked() {
                            action = Action::GenerateCancel;
                        }
                    });
                } else if let Some((name, public)) = state.last_public.clone() {
                    ui.heading("Key pair created");
                    ui.label(format!("Stored keypair as '{name}'. Public key:"));
                    ui.add_space(4.0);
                    let mut public_text = public.clone();
                    ui.add(egui::TextEdit::multiline(&mut public_text).desired_rows(3).font(egui::TextStyle::Monospace));
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.button("Copy public key").clicked() {
                            ui.ctx().copy_text(public);
                        }
                        if ui.button("Done").clicked() {
                            action = Action::DismissPublic;
                        }
                    });
                } else {
                    match &mut state.form {
                    None => {
                        egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                            if entries.is_empty() {
                                ui.label(RichText::new("No secrets yet.").weak());
                            }
                            for e in &entries {
                                ui.horizontal(|ui| {
                                    ui.monospace(&e.name);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Delete").clicked() {
                                                action = Action::Delete(e.id.clone());
                                            }
                                            if ui.small_button("Edit").clicked() {
                                                action = Action::Edit(e.id.clone());
                                            }
                                        },
                                    );
                                });
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("New secret").clicked() {
                                action = Action::NewSecret;
                            }
                            if ui.button("Generate key pair").clicked() {
                                action = Action::GenerateOpen;
                            }
                            if ui.button("Close").clicked() {
                                action = Action::Close;
                            }
                        });
                    }
                    Some(form) => {
                        let editing = form.original.is_some();
                        ui.heading(if editing { "Edit secret" } else { "New secret" });
                        egui::Grid::new("secret-fields").num_columns(2).show(ui, |ui| {
                            ui.label("Name");
                            // Freely editable (a rename keeps the entry's id).
                            ui.horizontal(|ui| {
                                ui.add(egui::TextEdit::singleline(&mut form.name));
                                let id = form_entry_id(
                                    form.original.as_deref(),
                                    &form.name,
                                    &existing_ids,
                                );
                                vault_id_label(ui, &id);
                            });
                            ui.end_row();
                            ui.label("Type");
                            egui::ComboBox::from_id_salt("secret-kind")
                                .selected_text(secret_kind_label(form.kind))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut form.kind,
                                        SecretKind::Password,
                                        "Password",
                                    );
                                    ui.selectable_value(
                                        &mut form.kind,
                                        SecretKind::Key,
                                        "SSH keypair",
                                    );
                                    ui.selectable_value(&mut form.kind, SecretKind::Token, "Token");
                                });
                            ui.end_row();
                            ui.label("Username");
                            ui.add(
                                egui::TextEdit::singleline(&mut form.username)
                                    .hint_text("(optional)"),
                            );
                            ui.end_row();
                            match form.kind {
                                SecretKind::Password | SecretKind::Token => {
                                    ui.label(if form.kind == SecretKind::Token {
                                        "Token"
                                    } else {
                                        "Password"
                                    });
                                    ui.add(
                                        egui::TextEdit::singleline(&mut form.value)
                                            .password(true)
                                            .hint_text(if editing { "(unchanged)" } else { "" }),
                                    );
                                    ui.end_row();
                                }
                                SecretKind::Key => {
                                    ui.label("Private key");
                                    ui.add(
                                        egui::TextEdit::multiline(&mut form.value)
                                            .desired_rows(3)
                                            .hint_text(if editing {
                                                "(unchanged)"
                                            } else {
                                                "Paste PEM private key"
                                            }),
                                    );
                                    ui.end_row();
                                    ui.label("Public key");
                                    ui.add(
                                        egui::TextEdit::multiline(&mut form.public)
                                            .desired_rows(2)
                                            .font(egui::TextStyle::Monospace)
                                            .hint_text("(optional) ssh-ed25519 AAAA… user@host"),
                                    );
                                    ui.end_row();
                                    ui.label("Passphrase");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut form.passphrase)
                                            .password(true)
                                            .hint_text(if form.has_passphrase {
                                                "(set; leave blank to keep)"
                                            } else {
                                                ""
                                            }),
                                    );
                                    ui.end_row();
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save").clicked() {
                                action = Action::SaveForm;
                            }
                            if ui.button("Cancel").clicked() {
                                action = Action::CancelForm;
                            }
                        });
                    }
                    }
                }

                if let Some(error) = &state.error {
                    dialogs::error_label(ui, error.as_str());
                }
            });
        }

        match action {
            Action::None => {}
            Action::Close => self.dialog = Dialog::None,
            Action::NewSecret => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    state.form = Some(SecretForm::new());
                    state.error = None;
                }
            }
            Action::CancelForm => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    state.form = None;
                    state.error = None;
                }
            }
            Action::Edit(name) => self.begin_edit_secret(&name),
            Action::Delete(name) => self.delete_secret(&name),
            Action::SaveForm => self.save_secret_form(),
            Action::GenerateOpen => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    // Prefill the comment with the default `<os-user>-wazowski`.
                    state.gen_form = Some(GenForm { comment: default_key_comment(), ..Default::default() });
                    state.error = None;
                }
            }
            Action::GenerateCancel => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    state.gen_form = None;
                    state.error = None;
                }
            }
            Action::GenerateRun => self.generate_keypair(),
            Action::DismissPublic => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    state.last_public = None;
                }
            }
        }
    }

    /// Generates an SSH keypair of the chosen algorithm, stores the private and
    /// public keys, and shows the public key for copying.
    fn generate_keypair(&mut self) {
        let Dialog::VaultManager(state) = &self.dialog else { return };
        let Some(gf) = &state.gen_form else { return };
        let name = gf.name.trim().to_owned();
        let comment = gf.comment.trim().to_owned();
        let algo = gf.algo;
        let passphrase = gf.passphrase.clone();
        if name.is_empty() {
            return self.set_vault_error("Name is required.");
        }
        if self.vault.unlocked().is_some_and(|v| v.name_taken(&name, None)) {
            return self.set_vault_error("A secret with that name already exists.");
        }
        let passphrase = (!passphrase.is_empty()).then_some(passphrase);
        let generated = match wazowski_ssh::generate(algo, &comment, passphrase.as_deref()) {
            Ok(k) => k,
            Err(e) => return self.set_vault_error(&format!("{e:#}")),
        };
        let secret = Secret::PrivateKey {
            pem: generated.private_pem,
            public: Some(generated.public_openssh.clone()),
            passphrase,
            username: None,
        };
        if let Err(e) = self.store_secret(&name, secret) {
            return self.set_vault_error(&e);
        }
        if let Dialog::VaultManager(state) = &mut self.dialog {
            state.gen_form = None;
            state.error = None;
            state.last_public = Some((name, generated.public_openssh));
        }
    }

    /// Loads an existing secret (by id) into the manager's edit form (values left
    /// blank so they are only overwritten when the user types a new value).
    fn begin_edit_secret(&mut self, id: &str) {
        let Some(vault) = self.vault.unlocked() else { return };
        let display_name = vault.name_of(id).unwrap_or(id).to_owned();
        let (kind, username, public, has_passphrase) = match vault.get(id) {
            Some(secret @ Secret::Password { .. }) => {
                (SecretKind::Password, secret.username().unwrap_or_default().to_owned(), String::new(), false)
            }
            Some(Secret::PrivateKey { username, public, passphrase, .. }) => (
                SecretKind::Key,
                username.clone().unwrap_or_default(),
                public.clone().unwrap_or_default(),
                passphrase.is_some(),
            ),
            Some(secret @ Secret::Token { .. }) => {
                (SecretKind::Token, secret.username().unwrap_or_default().to_owned(), String::new(), false)
            }
            None => return,
        };
        if let Dialog::VaultManager(state) = &mut self.dialog {
            state.form = Some(SecretForm {
                original: Some(id.to_owned()),
                dup_from: None,
                name: display_name,
                kind,
                username,
                value: String::new(),
                public,
                comment: default_key_comment(),
                public_derived: false,
                passphrase: String::new(),
                has_passphrase,
            });
            state.error = None;
        }
    }

    fn delete_secret(&mut self, id: &str) {
        let result = match self.vault.unlocked_mut() {
            Some(vault) => vault.remove(id).map(|_| ()),
            None => return,
        };
        if let Dialog::VaultManager(state) = &mut self.dialog
            && let Err(e) = result
        {
            state.error = Some(format!("{e:#}"));
        }
    }

    fn save_secret_form(&mut self) {
        // Reuse the id-aware save (rename + update-by-id) used by the vault pane.
        let Some(form) = (match &self.dialog {
            Dialog::VaultManager(state) => state.form.clone(),
            _ => None,
        }) else {
            return;
        };
        match self.save_vault_credential(&form) {
            Ok(_) => {
                if let Dialog::VaultManager(state) = &mut self.dialog {
                    state.form = None;
                    state.error = None;
                }
            }
            Err(e) => self.set_vault_error(&e),
        }
    }

    fn set_vault_error(&mut self, message: &str) {
        if let Dialog::VaultManager(state) = &mut self.dialog {
            state.error = Some(message.to_owned());
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Switching tabs disarms broadcast so it can't fire into a tab the user
        // just moved away from. Detected frame-to-frame so every path that changes
        // the active tab (clicks, Ctrl+Tab, closing a tab) is covered at once.
        if self.active != self.last_active {
            self.broadcast = false;
            self.last_active = self.active;
        }

        // Once the vault is first available (incl. keyring auto-unlock at
        // startup), migrate any legacy name references to stable ids.
        if !self.vault_migrated && self.vault.unlocked().is_some() {
            self.on_vault_unlocked();
            self.vault_migrated = true;
        }

        // A connection URI passed at launch is handled once the vault has had a
        // chance to auto-unlock, so a matched session's credentials are available.
        if (self.vault_migrated || self.vault.unlocked().is_none())
            && let Some(uri) = self.pending_uri.take()
        {
            self.handle_connect_uri(&uri, &ctx);
        }
        // URIs handed off by a second instance (while this one was running).
        while let Ok(uri) = self.uri_rx.try_recv() {
            self.handle_connect_uri(&uri, &ctx);
        }

        // Deliver a requested clipboard paste to the active remote session.
        self.drain_remote_paste(&ctx);

        // Remember the live window geometry (when the option is on) so it can be
        // written out on close.
        self.track_window_geometry(&ctx);

        // Finish a pending tmux detach as soon as its prefix query returns, then
        // send any switch's deferred attach once its settle delay elapses, and
        // keep repainting at a short interval until both are done (they're
        // polled, not pushed).
        if self.tmux_detach_job.is_some() {
            self.poll_tmux_detach();
        }
        if self.tmux_attach_pending.is_some() {
            self.poll_tmux_attach_pending();
        }
        if self.tmux_chord_job.is_some() {
            self.poll_tmux_chord();
        }
        // Discover a `.bashrc` auto-attach so the tmux controls light up on their
        // own, then collect the result.
        self.reconcile_tmux_state();
        if self.tmux_discover_job.is_some() {
            self.poll_tmux_discover();
        }
        if self.tmux_detach_job.is_some()
            || self.tmux_attach_pending.is_some()
            || self.tmux_chord_job.is_some()
            || self.tmux_discover_job.is_some()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }

        // Confirm before closing the window while sessions/shells are open, or
        // while shared sources have unpushed changes. Pending changes are computed
        // once per close attempt (git calls), not every frame.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting {
            if !matches!(self.dialog, Dialog::ConfirmQuit) {
                self.quit_pending = self.collect_pending_shared();
            }
            if self.tabs.is_empty() && self.quit_pending.is_empty() {
                self.persist_window_geometry(&ctx);
                self.quitting = true;
            } else {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.dialog = Dialog::ConfirmQuit;
            }
        }

        // Shared sources are never auto-synced: they refresh only on an explicit
        // "Sync now" (and once when first opened), so incoming changes and pushes
        // stay under the user's control.

        // A borrowed session (shown in another tab's split) that has exited
        // returns to its own tab, which then shows the "ended" banner with the
        // restart / save / close options — just like ending in its own tab.
        for i in 0..self.tabs.len() {
            let exited = match &self.tabs[i].content {
                TabContent::Terminal(panes) => panes.exited_moved(),
                _ => Vec::new(),
            };
            for id in exited {
                let taken = match &mut self.tabs[i].content {
                    TabContent::Terminal(panes) => panes.remove_leaf(id),
                    _ => None,
                };
                if let Some((term, Some(home))) = taken {
                    self.return_home(home, term);
                }
            }
        }

        // If a split tab's own (origin) session has exited, collapse the split
        // down to just that session (returning borrowed panes home), so the tab
        // shows the "ended" banner and can still save the original's output.
        for i in 0..self.tabs.len() {
            let collapse = match (self.tabs[i].origin_term, &self.tabs[i].content) {
                (Some(origin), TabContent::Terminal(panes)) => {
                    panes.count() > 1 && panes.get(origin).is_some_and(|t| t.has_exited())
                }
                _ => false,
            };
            if collapse
                && let Some(origin) = self.tabs[i].origin_term
            {
                let others = match &mut self.tabs[i].content {
                    TabContent::Terminal(panes) => panes.keep_only(origin),
                    _ => Vec::new(),
                };
                for (term, home) in others {
                    if let Some(home) = home {
                        self.return_home(home, term);
                    }
                }
            }
        }

        // Drop individual panes whose shell exited. Leave a fully-exited tab's
        // panes in place so an SSH/serial tab can show its "ended" banner and
        // still save its buffer; local shells are auto-closed below.
        for tab in &mut self.tabs {
            if let TabContent::Terminal(panes) = &mut tab.content
                && !panes.all_exited()
            {
                panes.prune();
            }
        }
        // If a tab's own (origin) session has been closed/removed, send any
        // sessions it borrowed into split panes back to their home tabs.
        for i in 0..self.tabs.len() {
            let origin_gone = match (self.tabs[i].origin_term, &self.tabs[i].content) {
                (Some(origin), TabContent::Terminal(panes)) => !panes.ids().contains(&origin),
                _ => false,
            };
            if origin_gone {
                let moved = match &mut self.tabs[i].content {
                    TabContent::Terminal(panes) => panes.drain_moved(),
                    _ => Vec::new(),
                };
                for (term, home) in moved {
                    self.return_home(home, term);
                }
            }
        }

        // Close dead tabs via close_tab so any moved-in sessions return home. An
        // emptied terminal tab (no panes left) is always closed; a tab whose
        // terminal is present but exited stays for its "ended" banner.
        let mut i = 0;
        while i < self.tabs.len() {
            let dead = match &self.tabs[i].content {
                TabContent::Terminal(panes) => {
                    panes.count() == 0
                        || (panes.all_exited()
                            && !self.tabs[i].restart.as_ref().is_some_and(RestartKind::keep_open))
                }
                _ => false,
            };
            if dead {
                self.close_tab(i);
            } else {
                i += 1;
            }
        }

        self.poll_connections(&ctx);
        self.poll_admin(&ctx);
        // Apply any finished background shared-source refreshes; keep polling (and
        // repaint) while any are still in flight so results land promptly.
        let mut refreshing = false;
        for source in &mut self.shared {
            source.poll_reload();
            refreshing |= source.is_refreshing();
        }
        if refreshing {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        // Pause the backend of any remote (RDP/VNC) tab that isn't the visible one,
        // so hidden sessions don't keep decoding/copying/refreshing frames.
        let active_tab = self.active;
        for (i, tab) in self.tabs.iter().enumerate() {
            if let TabContent::Remote(r) = &tab.content {
                r.set_active(i == active_tab);
            }
        }
        if self.settings.auto_backup_due() && Vault::exists(&self.vault_path) {
            self.run_vault_backup(false);
        }
        // Refresh the serial device list for the sidebar every few seconds, on a
        // worker thread.
        match &self.serial_ports_job {
            Some(job) => {
                if let Some(devices) = job.poll() {
                    self.serial_ports = devices;
                    self.serial_ports_job = None;
                    self.serial_ports_at = std::time::Instant::now();
                } else {
                    ctx.request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
            None if self.serial_ports_at.elapsed() >= std::time::Duration::from_secs(3) => {
                self.serial_ports_job = Some(jobs::spawn_job(sorted_serial_devices));
            }
            None => {}
        }
        // Keep server logs flowing and repaint while any server runs.
        if self.poll_servers() {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }
        // Suppress tab shortcuts while a modal is open so typing a password
        // doesn't also switch tabs.
        if matches!(self.dialog, Dialog::None) {
            self.shortcuts(&ctx);
        }
        // Drive any running macro, and let Esc cancel it.
        if self.macro_run.is_some() {
            if matches!(self.dialog, Dialog::None) && ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.macro_run = None;
            } else {
                self.advance_macro(&ctx);
            }
        }

        self.titlebar_rect = egui::Panel::top("titlebar")
            .show(ui, |ui| self.title_bar(ui, &ctx))
            .response
            .rect;
        // Collapse the pane to just the icon rail when the user hid it; otherwise
        // auto-size it to the current pane's content, clamped to a sane range.
        // Widths are in points, so they already scale with the interface-scale
        // setting (which zooms the whole UI).
        let left = egui::Panel::left("sessions");
        let left = if self.sidebar_collapsed && self.can_collapse_sidebar() {
            // Rail width + the panel frame's 8pt horizontal margin on each side, so
            // the collapsed icon has equal padding left and right.
            left.resizable(false).exact_size(self.rail_w + 16.0)
        } else {
            // Size to the content plus the *measured* chrome (rail + separator +
            // frame margins), which the pane records each frame — so the content
            // area ends up exactly as wide as its content and nothing clips.
            const MIN_W: f32 = 200.0;
            const MAX_W: f32 = 480.0;
            let w = (self.pane_content_w + self.pane_chrome).clamp(MIN_W, MAX_W);
            self.panel_w = w;
            left.resizable(false).exact_size(w)
        };
        left.show(ui, |ui| {
            if let Some(img) = &self.theme.sidebar_image
                && let Some(e) = self.bg_images.paint(ui, ui.clip_rect(), img)
            {
                self.error = Some(e);
            }
            self.sidebar(ui, &ctx)
        });
        egui::Panel::top("tabs").show(ui, |ui| self.tab_strip(ui));
        if let Some(error) = self.error.clone() {
            egui::Panel::bottom("error").show(ui, |ui| {
                ui.horizontal(|ui| {
                    dialogs::error_label(ui, &error);
                    if ui.small_button("Dismiss").clicked() {
                        self.error = None;
                    }
                });
            });
        }
        if let Some(run) = &self.macro_run {
            let status = format!(
                "▶ Running macro \"{}\" — step {}/{}",
                run.name,
                (run.index + 1).min(run.steps.len()),
                run.steps.len()
            );
            let mut cancel = false;
            egui::Panel::bottom("macro-status").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(status);
                    if ui.small_button("Cancel").clicked() {
                        cancel = true;
                    }
                    ui.label(RichText::new("(Esc to cancel)").weak());
                });
            });
            if cancel {
                self.macro_run = None;
            }
        }
        // Persist a changed file-browser auto-refresh toggle (SFTP or SMB) back to
        // the saved session.
        let pref = self.tabs.get(self.active).and_then(|t| {
            Some((t.session_id.clone()?, t.remote_files()?.view().auto_refresh))
        });
        // Compare by reference first; only clone the session when it changed.
        if let Some((sid, current)) = pref
            && self.find_session_ref(&sid).is_some_and(|s| s.sftp_auto_refresh != current)
            && let Some((store, mut session)) = self.find_session_anywhere(&sid)
        {
            session.sftp_auto_refresh = current;
            let _ = self.store_upsert(&store, session);
        }

        // Filled with the theme's background: the welcome and connecting screens
        // draw no background of their own (terminals and remote views do).
        let fill = ui.visuals().panel_fill;
        egui::CentralPanel::default().frame(egui::Frame::NONE.fill(fill)).show(ui, |ui| self.central(ui));

        self.process_all_terminals(&ctx);
        self.poll_updates(&ctx);
        self.show_dialog(&ctx);

        // Window chrome overlays are drawn last so they sit above any open modal:
        // the border resize grips stay usable with a dialog up, and a drag strip
        // over the title bar lets the window still be moved while a box is open.
        Self::window_resize_handles(&ctx);
        if !matches!(self.dialog, Dialog::None) {
            self.titlebar_drag_overlay(&ctx);
        }
    }

    fn save(&mut self, _storage: &mut dyn eframe::Storage) {
        // eframe calls this on its auto-save timer and once on shutdown — including
        // macOS Cmd+Q, which quits the app without going through the window's close
        // button (so our close_requested handler never runs). `track_window_geometry`
        // keeps the live size/position in `self.settings` every frame, so flushing
        // here makes "remember window size and position" persist however the app
        // exits, on every platform.
        if self.settings.remember_window
            && let Err(e) = self.settings.save()
        {
            eprintln!("Could not save window geometry: {e:#}");
        }
    }
}

impl SessionForm {
    fn new() -> Self {
        Self {
            id: None,
            name: String::new(),
            folder: String::new(),
            protocol: Protocol::Ssh,
            host: String::new(),
            port: "22".into(),
            username: String::new(),
            domain: String::new(),
            auth: AuthChoice::Vault,
            source: SecretSource::Existing,
            entry: String::new(),
            picker: VaultPickerState::default(),
            new_kind: SecretKind::Password,
            new_name: String::new(),
            secret_input: String::new(),
            key_passphrase: String::new(),
            legacy: false,
            icon: String::new(),
            color: None,
            vnc_view_only: false,
            vnc_quality: VncQuality::Auto,
            rdp_width: String::new(),
            rdp_height: String::new(),
            rdp_quality: RdpQuality::default(),
            rdp_smart_sizing: false,
            rdp_scale: 0,
            error: None,
            target: StoreId::Local,
        }
    }

    fn from_session(session: &Session) -> Self {
        // An existing session already references a named vault entry, so default
        // to reusing it (and preselect the name).
        // Post-migration, a saved session either references a vault entry or
        // prompts at connect time.
        let (auth, entry) = match &session.auth {
            Auth::Vault { entry } => (AuthChoice::Vault, entry.clone()),
            _ => (AuthChoice::Prompt, String::new()),
        };
        Self {
            id: Some(session.id.clone()),
            name: session.name.clone(),
            folder: session.folder.clone(),
            protocol: session.protocol,
            host: session.host.clone(),
            port: session.port.to_string(),
            username: session.username.clone(),
            domain: session.domain.clone(),
            auth,
            source: SecretSource::Existing,
            entry,
            picker: VaultPickerState::default(),
            new_kind: SecretKind::Password,
            new_name: String::new(),
            secret_input: String::new(),
            key_passphrase: String::new(),
            legacy: session.legacy,
            icon: session.icon.clone(),
            color: session.color,
            vnc_view_only: session.vnc_view_only,
            vnc_quality: session.vnc_quality,
            rdp_width: if session.rdp_width == 0 { String::new() } else { session.rdp_width.to_string() },
            rdp_height: if session.rdp_height == 0 { String::new() } else { session.rdp_height.to_string() },
            rdp_quality: session.rdp_quality,
            rdp_smart_sizing: session.rdp_smart_sizing,
            rdp_scale: session.rdp_scale,
            error: None,
            target: StoreId::Local,
        }
    }
}

/// Decides the vault state at startup, trying a keyring-cached key first.
fn initial_vault_state(path: &std::path::Path) -> VaultState {
    if !Vault::exists(path) {
        return VaultState::Absent;
    }
    match Vault::open_with_keyring(path.to_path_buf()) {
        Ok(Some(vault)) => VaultState::Unlocked(Box::new(vault)),
        _ => VaultState::Locked,
    }
}

/// An action chosen from the session tree, applied after rendering.
/// An item the sessions-tree keyboard cursor can land on.
#[derive(Clone)]
enum NavItem {
    Session(String),
    Folder(String),
}

#[derive(Clone)]
enum TreeAction {
    Connect(StoreId, String),
    ConnectAs(StoreId, String),
    OpenWebGui(StoreId, String),
    NetworkTool(StoreId, String, NetTool),
    Edit(StoreId, String),
    Delete(StoreId, String),
    Duplicate(StoreId, String),
    MoveTo { from: StoreId, id: String, to: StoreId, folder: String },
    CopyTo { from: StoreId, id: String, to: StoreId, folder: String },
    MoveFolder { from: StoreId, folder: String, to: StoreId, parent: String },
    CopyFolder { from: StoreId, folder: String, to: StoreId, parent: String },
    NewSessionIn(StoreId, String),
    NewFolderIn(StoreId, String),
    EditFolder(StoreId, String),
    DeleteFolder(StoreId, String),
    SyncSource(String),
    OpenSource(String),
    EditSource(String),
    RemoveSource(String),
    /// A drag-and-drop release onto a folder (or root) of a destination store.
    Dropped { payload: DragPayload, to: StoreId, folder: String },
    /// A click on a session row that changes the multi-selection. `ctrl` toggles,
    /// `shift` extends a range from the anchor, neither selects just this one.
    Select { store: StoreId, id: String, ctrl: bool, shift: bool },
    /// Bulk actions over several selected sessions in one store.
    BulkConnect(StoreId, Vec<String>),
    BulkDelete(StoreId, Vec<String>),
    BulkDuplicate(StoreId, Vec<String>),
    BulkMoveTo { from: StoreId, ids: Vec<String>, to: StoreId, folder: String },
    BulkCopyTo { from: StoreId, ids: Vec<String>, to: StoreId, folder: String },
    /// Open the dialog to apply a color/icon to all selected sessions.
    BulkStyle(StoreId, Vec<String>),
    /// Open the dialog to apply one auth choice to all selected sessions.
    BulkCredentials(StoreId, Vec<String>),
    /// Export the selected sessions to a JSON file.
    BulkExport(StoreId, Vec<String>),
    /// A click on a folder row that changes the folder multi-selection.
    SelectFolder { store: StoreId, path: String, ctrl: bool, shift: bool },
    /// Bulk move/copy several selected folders (subtrees) into a destination.
    BulkMoveFolders { from: StoreId, folders: Vec<String>, to: StoreId, parent: String },
    BulkCopyFolders { from: StoreId, folders: Vec<String>, to: StoreId, parent: String },
    /// Open the dialog to apply a color/icon to all selected folders.
    BulkStyleFolders(StoreId, Vec<String>),
}

/// A node in a folder tree (sessions, macros) built from `/`-separated folder
/// paths: its subfolders by name, and the items directly inside it.
struct TreeNode<T> {
    children: BTreeMap<String, TreeNode<T>>,
    items: Vec<T>,
}

impl<T> Default for TreeNode<T> {
    fn default() -> Self {
        Self { children: BTreeMap::new(), items: Vec::new() }
    }
}

impl<T> TreeNode<T> {
    /// Descends to (creating as needed) the node for a `/`-separated path.
    fn at(&mut self, path: &str) -> &mut TreeNode<T> {
        let mut node = self;
        if !path.is_empty() {
            for segment in path.split('/') {
                node = node.children.entry(segment.to_owned()).or_default();
            }
        }
        node
    }

    /// Nothing inside: no items and no subfolders (drawn without a triangle).
    fn is_empty(&self) -> bool {
        self.items.is_empty() && self.children.is_empty()
    }

    /// Whether this node or any descendant holds at least one item.
    fn has_items(&self) -> bool {
        !self.items.is_empty() || self.children.values().any(TreeNode::has_items)
    }

    /// Sorts the items here and in every descendant by `key`.
    fn sort_items_by_key<K: Ord>(&mut self, key: &impl Fn(&T) -> K) {
        self.items.sort_by_cached_key(key);
        for child in self.children.values_mut() {
            child.sort_items_by_key(key);
        }
    }

    /// Child folders in case-insensitive alphanumeric order of their name.
    fn sorted_children(&self) -> Vec<(&String, &TreeNode<T>)> {
        let mut children: Vec<_> = self.children.iter().collect();
        children.sort_by_cached_key(|(name, _)| (name.to_lowercase(), (*name).clone()));
        children
    }
}

/// A folder's header row in a tree (sessions, macros), with its contents below.
///
/// A folder with nothing inside is drawn as a plain row with no collapse
/// triangle (a visual cue that it's empty), indented to line up with its
/// collapsible siblings. Otherwise it's a collapsible header — closed by default,
/// forced open while `force_open` (filtering), and toggled by double-clicking the
/// label as well as the triangle. Returns `(header row, label)` responses: the row
/// is the drop target, the label hosts clicks and the context menu.
fn folder_header(
    ui: &mut egui::Ui,
    id: egui::Id,
    empty: bool,
    force_open: bool,
    label: impl FnOnce(&mut egui::Ui) -> egui::Response,
    body: impl FnOnce(&mut egui::Ui),
) -> (egui::Response, egui::Response) {
    use egui::containers::collapsing_header::CollapsingState;
    if empty {
        let resp = ui
            .horizontal(|ui| {
                // Reserve the triangle's slot so the label aligns with siblings.
                let indent = ui.spacing().indent;
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_space(indent);
                label(ui)
            })
            .inner;
        return (resp.clone(), resp);
    }
    let mut state = CollapsingState::load_with_default_open(ui.ctx(), id, false);
    if force_open {
        state.set_open(true);
    }
    let (_toggle, header, _body) = state.show_header(ui, label).body(body);
    // Double-clicking the name expands/collapses it (not just the triangle).
    if header.inner.double_clicked() {
        let mut st = CollapsingState::load_with_default_open(ui.ctx(), id, false);
        let open = st.is_open();
        st.set_open(!open);
        st.store(ui.ctx());
        ui.ctx().request_repaint();
    }
    (header.response, header.inner)
}

/// The session tree: each node borrows its sessions from the store, so the
/// per-frame rebuild does no per-session clones.
type FolderNode<'a> = TreeNode<&'a Session>;

/// Sorts sessions by display name, case-insensitively (stable on ties).
fn sort_sessions(root: &mut FolderNode<'_>) {
    root.sort_items_by_key(&|s: &&Session| (s.name.to_lowercase(), s.name.clone()));
}

/// A move/copy destination: a store and its folders.
struct Destination {
    store: StoreId,
    label: String,
    folders: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn render_store(
    ui: &mut egui::Ui,
    store: &StoreId,
    sessions: &SessionStore,
    editable: bool,
    destinations: &[Destination],
    action: &mut Option<TreeAction>,
    filter: &str,
    sel: Option<&HashSet<String>>,
    folder_sel: Option<&HashSet<String>>,
    scroll_to: bool,
    open: &HashMap<String, (usize, usize)>,
) {
    // Build a nested tree; folder paths synthesize their ancestor nodes. When a
    // filter is active, only sessions whose name matches are included (and empty
    // folders are hidden below).
    // The move/copy destinations already list this store's folders; reuse that
    // rather than rebuilding the set a second time every frame.
    let owned;
    let folders: &[String] = match destinations.iter().find(|d| &d.store == store) {
        Some(d) => &d.folders,
        None => {
            owned = sessions.folders();
            &owned
        }
    };
    let mut root = FolderNode::default();
    for folder in folders {
        root.at(folder);
    }
    for session in sessions.all() {
        if !filter.is_empty() && !session.name.to_lowercase().contains(filter) {
            continue;
        }
        root.at(&session.folder).items.push(session);
    }
    // Sessions first, then subfolders — each in alphanumeric (display-name) order.
    sort_sessions(&mut root);

    // Root-level sessions, then each top-level folder recursively.
    for &session in &root.items {
        session_row(ui, store, session, destinations, editable, action, sel, scroll_to, open);
    }
    for (segment, node) in root.sorted_children() {
        if !filter.is_empty() && !node.has_items() {
            continue;
        }
        render_folder(
            ui, store, sessions, segment, segment, node, destinations, editable, action, filter,
            sel, folder_sel, scroll_to, open,
        );
    }
}

/// Recursively renders one folder node (a collapsible header with its sessions
/// and subfolders). `full` is the folder's full `/`-separated path.
#[allow(clippy::too_many_arguments)]
fn render_folder<'a>(
    ui: &mut egui::Ui,
    store: &StoreId,
    data: &SessionStore,
    segment: &str,
    full: &str,
    node: &FolderNode<'a>,
    destinations: &[Destination],
    editable: bool,
    action: &mut Option<TreeAction>,
    filter: &str,
    sel: Option<&HashSet<String>>,
    folder_sel: Option<&HashSet<String>>,
    scroll_to: bool,
    open: &HashMap<String, (usize, usize)>,
) {

    let selected = folder_sel.is_some_and(|s| s.contains(full));
    let selected_folders = || -> Vec<String> {
        let mut v: Vec<String> = folder_sel.map(|s| s.iter().cloned().collect()).unwrap_or_default();
        v.sort();
        v
    };
    let style = data.folder_style(full);
    let icon = style.map(|s| s.icon.as_str()).filter(|i| !i.is_empty()).unwrap_or("📁");
    let text = {
        let t = RichText::new(format!("{icon} {segment}"));
        match style.and_then(|s| s.color) {
            Some([r, g, b]) => t.color(Color32::from_rgb(r, g, b)),
            None => t,
        }
    };

    // An empty folder (no sessions and no subfolders) has nothing to expand, so
    // it's drawn as a plain row with no collapse triangle — a visual cue that it
    // is empty. It stays a drop target and context-menu host.
    let id = egui::Id::unique((store_salt(store), "folder", full));
    let payload = DragPayload::Folder { store: store.clone(), path: full.to_owned() };
    let (header_row, header_label) = folder_header(
        ui,
        id,
        node.is_empty(),
        // While filtering, force folders open so matches are visible.
        !filter.is_empty(),
        |ui| {
drag_label(ui, selected, text, payload)
        },
        |ui| {
            for &session in &node.items {
                session_row(ui, store, session, destinations, editable, action, sel, scroll_to, open);
            }
            for (child_segment, child) in node.sorted_children() {
                if !filter.is_empty() && !child.has_items() {
                    continue;
                }
                let child_full = format!("{full}/{child_segment}");
                render_folder(
                    ui, store, data, child_segment, &child_full, child, destinations,
                    editable, action, filter, sel, folder_sel, scroll_to, open,
                );
            }
        },
    );
    // Scroll the keyboard-selected folder into view after arrow navigation.
    if selected && scroll_to {
        header_row.scroll_to_me(Some(egui::Align::Center));
    }
    // Hover tooltip: the folder's description (travels in its `.folder`).
    let desc = data.folder_description(full);
    if !desc.is_empty() {
        delayed_tooltip_lazy(ui, &header_label, || desc.to_owned());
    }
    // Single-click (with modifiers) changes the folder selection; double-click
    // still toggles expand (handled above).
    if header_label.clicked() {
        let (ctrl, shift) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        *action = Some(TreeAction::SelectFolder {
            store: store.clone(),
            path: full.to_owned(),
            ctrl,
            shift,
        });
    }
    if editable
        && let Some(payload) = header_row.dnd_release_payload::<DragPayload>()
    {
        *action = Some(TreeAction::Dropped {
            payload: (*payload).clone(),
            to: store.clone(),
            folder: full.to_owned(),
        });
    }
    // Right-clicking a folder that's part of a multi-selection acts on the whole
    // selection (move/copy/restyle — bulk delete is intentionally not offered);
    // otherwise it's the usual single-folder menu (which includes Delete).
    let bulk = editable && selected && folder_sel.is_some_and(|s| s.len() > 1);
    if bulk {
        header_label.context_menu(|ui| {
            let folders = selected_folders();
            ui.label(RichText::new(format!("{} folders selected", folders.len())).weak());
            ui.separator();
            destination_menu(ui, "Copy folders to", destinations, |to, parent| {
                *action = Some(TreeAction::BulkCopyFolders {
                    from: store.clone(),
                    folders: folders.clone(),
                    to,
                    parent,
                });
            });
            destination_menu(ui, "Move folders to", destinations, |to, parent| {
                *action = Some(TreeAction::BulkMoveFolders {
                    from: store.clone(),
                    folders: folders.clone(),
                    to,
                    parent,
                });
            });
            if ui.button("Set color / icon…").clicked() {
                *action = Some(TreeAction::BulkStyleFolders(store.clone(), folders.clone()));
                ui.close();
            }
        });
    } else if editable {
        header_label.context_menu(|ui| {
            if ui.button("New session here").clicked() {
                *action = Some(TreeAction::NewSessionIn(store.clone(), full.to_owned()));
                ui.close();
            }
            if ui.button("New subfolder").clicked() {
                *action = Some(TreeAction::NewFolderIn(store.clone(), full.to_owned()));
                ui.close();
            }
            ui.separator();
            // Generic actions, in alphanumeric order. (Move/copy act on the whole
            // folder, subfolders and sessions included.)
            destination_menu(ui, "Copy folder to", destinations, |to, parent| {
                *action = Some(TreeAction::CopyFolder {
                    from: store.clone(),
                    folder: full.to_owned(),
                    to,
                    parent,
                });
            });
            if ui.button("Delete folder").clicked() {
                *action = Some(TreeAction::DeleteFolder(store.clone(), full.to_owned()));
                ui.close();
            }
            if ui.button("Edit…").clicked() {
                *action = Some(TreeAction::EditFolder(store.clone(), full.to_owned()));
                ui.close();
            }
            destination_menu(ui, "Move folder to", destinations, |to, parent| {
                *action = Some(TreeAction::MoveFolder {
                    from: store.clone(),
                    folder: full.to_owned(),
                    to,
                    parent,
                });
            });
        });
    }
}

/// A label that can be dragged (setting `payload`) while still reporting clicks
/// and right-clicks. Uses egui's `dnd_set_drag_payload`, which only begins a drag
/// after the pointer moves — so a stationary right-click still opens the context
/// menu. Returns the response for click/menu handling.
fn drag_label(
    ui: &mut egui::Ui,
    selected: bool,
    text: impl Into<egui::WidgetText>,
    payload: DragPayload,
) -> egui::Response {
    let resp = tree_item(ui, selected, text, egui::Sense::click_and_drag());
    resp.dnd_set_drag_payload(payload);
    resp
}

/// A row label in a tree (sessions, macros, and their folders): a selectable
/// button, so a selected item gets the theme's rounded selection highlight.
/// Every tree draws its items through this, so selection looks the same in all.
fn tree_item(
    ui: &mut egui::Ui,
    selected: bool,
    text: impl Into<egui::WidgetText>,
    sense: egui::Sense,
) -> egui::Response {
    ui.add(egui::Button::selectable(selected, text).sense(sense))
}

// ---- Macro tree -------------------------------------------------------------

/// Drag payload for a macro row: its index in the store.
#[derive(Clone)]
struct MacroDrag(usize);

/// An action from the macro tree, applied after the UI pass.
enum MacroAct {
    Run(usize, MacroTarget),
    Edit(usize),
    Duplicate(usize),
    Delete(usize),
    /// Create a new macro in a folder path (empty = root).
    New(String),
    Import,
    Export,
    /// Move macro `index` into a folder path (empty = root).
    MoveTo(usize, String),
    /// Open the new-folder dialog under this parent ("" = root).
    NewFolder(String),
    /// Open the edit dialog (rename, icon, color, description) for this folder.
    EditFolder(String),
    /// Delete this folder (its macros move to root).
    DeleteFolder(String),
    /// A click on a macro / folder row that changes the multi-selection.
    Select { idx: usize, ctrl: bool, shift: bool },
    SelectFolder { path: String, ctrl: bool, shift: bool },
    /// Bulk actions on selected macros (indices).
    BulkDelete(Vec<usize>),
    BulkDuplicate(Vec<usize>),
    BulkExport(Vec<usize>),
    BulkMove(Vec<usize>, String),
    BulkStyle(Vec<usize>),
    /// Bulk actions on selected folders: move under a parent ("" = root), restyle.
    BulkMoveFolders(Vec<String>, String),
    BulkStyleFolders(Vec<String>),
}

/// A cheap per-frame snapshot of one macro's display fields.
struct MacroRow {
    idx: usize,
    name: String,
    icon: String,
    color: Option<[u8; 3]>,
    desc: String,
    folder: String,
}

/// The macro tree, holding indices into the row snapshot.
type MacroNode = TreeNode<usize>;

/// What the macro tree renderers share for one frame.
struct MacroTreeCx<'a> {
    store: &'a MacroStore,
    rows: &'a [MacroRow],
    /// Lowercased name filter ("" = none).
    filter: &'a str,
    sel: &'a HashSet<usize>,
    folder_sel: &'a HashSet<String>,
    /// Every folder path, for "Move to" menus.
    folders: &'a [String],
}

/// A "Move to" submenu listing the root and every macro folder.
fn macro_folder_menu(ui: &mut egui::Ui, label: &str, folders: &[String], mut chosen: impl FnMut(String)) {
    ui.menu_button(label, |ui| {
        if ui.button("(root)").clicked() {
            chosen(String::new());
            ui.close();
        }
        for folder in folders {
            if ui.button(folder).clicked() {
                chosen(folder.clone());
                ui.close();
            }
        }
    });
}

/// Renders one macro row: a draggable, selectable label with run/edit/… menu.
fn macro_row_ui(ui: &mut egui::Ui, cx: &MacroTreeCx, row: &MacroRow, act: &mut Option<MacroAct>) {
    let glyph = if row.icon.is_empty() { icons::GEAR } else { row.icon.as_str() };
    let mut text = RichText::new(format!("{glyph} {}", row.name));
    if let Some([r, g, b]) = row.color {
        text = text.color(Color32::from_rgb(r, g, b));
    }
    let selected = cx.sel.contains(&row.idx);
    let resp = tree_item(ui, selected, text, egui::Sense::click_and_drag());
    resp.dnd_set_drag_payload(MacroDrag(row.idx));
    if resp.double_clicked() {
        *act = Some(MacroAct::Run(row.idx, MacroTarget::ActivePane));
    } else if resp.clicked() {
        let (ctrl, shift) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        *act = Some(MacroAct::Select { idx: row.idx, ctrl, shift });
    }
    let resp = if row.desc.is_empty() { resp } else { resp.on_hover_text(row.desc.as_str()) };
    // Right-clicking a row that's part of a multi-selection acts on all of them.
    if selected && cx.sel.len() > 1 {
        resp.context_menu(|ui| {
            let mut ids: Vec<usize> = cx.sel.iter().copied().collect();
            ids.sort_unstable();
            ui.label(RichText::new(format!("{} macros selected", ids.len())).weak());
            ui.separator();
            if ui.button("Delete").clicked() {
                *act = Some(MacroAct::BulkDelete(ids.clone()));
                ui.close();
            }
            if ui.button("Duplicate").clicked() {
                *act = Some(MacroAct::BulkDuplicate(ids.clone()));
                ui.close();
            }
            if ui.button("Export selected…").clicked() {
                *act = Some(MacroAct::BulkExport(ids.clone()));
                ui.close();
            }
            macro_folder_menu(ui, "Move to", cx.folders, |folder| {
                *act = Some(MacroAct::BulkMove(ids.clone(), folder));
            });
            if ui.button("Set color / icon…").clicked() {
                *act = Some(MacroAct::BulkStyle(ids.clone()));
                ui.close();
            }
        });
        return;
    }
    resp.context_menu(|ui| {
        if ui.button("Run on active terminal").clicked() {
            *act = Some(MacroAct::Run(row.idx, MacroTarget::ActivePane));
            ui.close();
        }
        if ui.button("Run on this tab's panes").clicked() {
            *act = Some(MacroAct::Run(row.idx, MacroTarget::TabPanes));
            ui.close();
        }
        if ui.button("Run on all terminals").clicked() {
            *act = Some(MacroAct::Run(row.idx, MacroTarget::AllTerminals));
            ui.close();
        }
        ui.separator();
        if !row.folder.is_empty() && ui.button("Move to root").clicked() {
            *act = Some(MacroAct::MoveTo(row.idx, String::new()));
            ui.close();
        }
        if ui.button("Delete").clicked() {
            *act = Some(MacroAct::Delete(row.idx));
            ui.close();
        }
        if ui.button("Duplicate").clicked() {
            *act = Some(MacroAct::Duplicate(row.idx));
            ui.close();
        }
        if ui.button("Edit…").clicked() {
            *act = Some(MacroAct::Edit(row.idx));
            ui.close();
        }
    });
}

/// Renders a macro folder (collapsible; double-click the name to toggle), its
/// macros and subfolders, and its drop target / right-click menu.
fn render_macro_folder(
    ui: &mut egui::Ui,
    cx: &MacroTreeCx,
    segment: &str,
    full: &str,
    node: &MacroNode,
    act: &mut Option<MacroAct>,
) {
    let look = cx.store.folder_look(full);
    let icon = look.map(|l| l.icon.as_str()).filter(|i| !i.is_empty()).unwrap_or(icons::FOLDER);
    let mut text = RichText::new(format!("{icon} {segment}"));
    if let Some([r, g, b]) = look.and_then(|l| l.color) {
        text = text.color(Color32::from_rgb(r, g, b));
    }
    let id = egui::Id::unique(("macro-folder", full));
    let selected = cx.folder_sel.contains(full);
    let (_, header) = folder_header(
        ui,
        id,
        node.is_empty(),
        !cx.filter.is_empty(),
        |ui| tree_item(ui, selected, text, egui::Sense::click()),
        |ui| {
            for &ri in &node.items {
                macro_row_ui(ui, cx, &cx.rows[ri], act);
            }
            for (seg, child) in node.sorted_children() {
                let child_full = format!("{full}/{seg}");
                render_macro_folder(ui, cx, seg, &child_full, child, act);
            }
        },
    );
    // A single click selects (Ctrl/Shift extend); double-click toggles open.
    if header.clicked() {
        let (ctrl, shift) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        *act = Some(MacroAct::SelectFolder { path: full.to_owned(), ctrl, shift });
    }
    // Hover tooltip: the folder's description.
    if let Some(desc) = look.map(|l| l.description.as_str()).filter(|d| !d.is_empty()) {
        delayed_tooltip_lazy(ui, &header, || desc.to_owned());
    }
    // Dropping a macro onto the folder moves it here.
    if let Some(payload) = header.dnd_release_payload::<MacroDrag>() {
        *act = Some(MacroAct::MoveTo(payload.0, full.to_owned()));
    }
    // Right-clicking a folder that's part of a multi-selection acts on them all
    // (move/restyle — bulk delete isn't offered, matching session folders).
    if selected && cx.folder_sel.len() > 1 {
        header.context_menu(|ui| {
            let mut paths: Vec<String> = cx.folder_sel.iter().cloned().collect();
            paths.sort();
            ui.label(RichText::new(format!("{} folders selected", paths.len())).weak());
            ui.separator();
            macro_folder_menu(ui, "Move folders to", cx.folders, |parent| {
                *act = Some(MacroAct::BulkMoveFolders(paths.clone(), parent));
            });
            if ui.button("Set color / icon…").clicked() {
                *act = Some(MacroAct::BulkStyleFolders(paths.clone()));
                ui.close();
            }
        });
        return;
    }
    header.context_menu(|ui| {
        if ui.button("New macro…").clicked() {
            *act = Some(MacroAct::New(full.to_owned()));
            ui.close();
        }
        if ui.button("New subfolder…").clicked() {
            *act = Some(MacroAct::NewFolder(full.to_owned()));
            ui.close();
        }
        if ui.button("Edit…").clicked() {
            *act = Some(MacroAct::EditFolder(full.to_owned()));
            ui.close();
        }
        if ui.button("Delete folder").clicked() {
            *act = Some(MacroAct::DeleteFolder(full.to_owned()));
            ui.close();
        }
    });
}

/// What a bulk "Set color / icon" applies to.
enum StyleTarget {
    Sessions(StoreId, Vec<String>),
    SessionFolders(StoreId, Vec<String>),
    /// Macro indices.
    Macros(Vec<usize>),
    MacroFolders(Vec<String>),
}

impl StyleTarget {
    /// `(count, noun)` for "Applies to N selected …".
    fn describe(&self) -> (usize, &'static str) {
        match self {
            StyleTarget::Sessions(_, ids) => (ids.len(), "sessions"),
            StyleTarget::SessionFolders(_, paths) | StyleTarget::MacroFolders(paths) => (paths.len(), "folders"),
            StyleTarget::Macros(indices) => (indices.len(), "macros"),
        }
    }
}

/// Applies a click to a multi-selection, file-manager style: a plain click
/// selects just `item`; Ctrl toggles it; Shift selects everything between the
/// anchor and `item` in `order` (the visible order). The anchor moves on plain
/// and Ctrl clicks, not Shift ones; a Shift click whose anchor is no longer
/// visible falls back to a single selection.
fn click_select<T: Clone + Eq + std::hash::Hash>(
    sel: &mut HashSet<T>,
    anchor: &mut Option<T>,
    item: T,
    ctrl: bool,
    shift: bool,
    order: &[T],
) {
    if shift && let Some(a) = anchor.as_ref() {
        let range = (order.iter().position(|x| x == a), order.iter().position(|x| *x == item));
        if let (Some(a), Some(b)) = range {
            *sel = order[a.min(b)..=a.max(b)].iter().cloned().collect();
            return;
        }
    } else if ctrl {
        if !sel.remove(&item) {
            sel.insert(item.clone());
        }
        *anchor = Some(item);
        return;
    }
    sel.clear();
    sel.insert(item.clone());
    *anchor = Some(item);
}

/// The folders in `folders` that aren't nested under another folder in the set, so
/// a bulk move/copy acts on each subtree once (a selected ancestor carries its
/// selected descendants).
fn top_level_folders(folders: &[String]) -> Vec<String> {
    folders
        .iter()
        .filter(|f| !folders.iter().any(|o| *f != o && wazowski_core::folders::is_within(f, o)))
        .cloned()
        .collect()
}

/// Writes exploded-tree `files` (relative path, bytes) into a deflate `.zip` at
/// `dest`. Zip entries always use forward slashes.
fn write_session_zip(
    files: &[(std::path::PathBuf, Vec<u8>)],
    dest: &std::path::Path,
) -> anyhow::Result<()> {
    use std::io::Write;
    let file = std::fs::File::create(dest)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (rel, bytes) in files {
        zip.start_file(rel.to_string_lossy().replace('\\', "/"), opts)?;
        zip.write_all(bytes)?;
    }
    zip.finish()?;
    Ok(())
}

/// Whether a drop is a no-op or invalid (dropping a folder into itself/subtree).
fn is_noop_drop(payload: &DragPayload, to: &StoreId, folder: &str) -> bool {
    match payload {
        // A session drop always offers a choice (copy is useful even in place).
        DragPayload::Session { .. } => false,
        DragPayload::Folder { store, path } => {
            if store != to {
                return false;
            }
            let new = dialogs::join_folder(folder, dialogs::split_folder(path).1);
            // Same spot, into itself, or into its own subtree.
            new == *path || wazowski_core::folders::is_within(folder, path)
        }
    }
}

/// A brief description of a shared source, for its left-pane hover tooltip.
fn source_hint(def: &SourceDef) -> String {
    match def.kind {
        SourceKind::Folder => format!("Shared folder\npath: {}", def.path.display()),
        SourceKind::Git => {
            let branch = if def.branch.is_empty() { "(default)" } else { &def.branch };
            let repo = def.url.rsplit('/').next().unwrap_or(&def.url).trim_end_matches(".git");
            format!("Git repo: {repo}\nurl: {}\nbranch: {branch}", def.url)
        }
    }
}

/// A brief description of a session, for its left-pane hover tooltip.
fn session_hint(s: &Session) -> String {
    let where_to = if s.port == s.protocol.default_port() {
        s.host.clone()
    } else {
        format!("{}:{}", s.host, s.port)
    };
    match s.protocol {
        Protocol::Ssh => {
            let auth = match &s.auth {
                Auth::Prompt | Auth::Agent => "prompt",
                Auth::Vault { .. } | Auth::Password { .. } | Auth::Key { .. } => "vault",
            };
            let mut hint = format!("SSH · {}\nauth: {auth}", s.address());
            if s.legacy {
                hint.push_str("\nlegacy algorithms");
            }
            hint
        }
        Protocol::Rdp => {
            let mut hint = format!("RDP · {where_to}");
            if !s.username.is_empty() {
                hint.push_str(&format!("\nuser: {}", s.username));
            }
            if !s.domain.is_empty() {
                hint.push_str(&format!("\ndomain: {}", s.domain));
            }
            hint
        }
        Protocol::Vnc => {
            let mut hint = format!("VNC · {where_to}");
            if s.vnc_view_only {
                hint.push_str("\nview only");
            }
            hint
        }
    }
}

/// Shows a tooltip on `response`, but only once the pointer has rested on the
/// widget for a few seconds, so hovering the left pane isn't noisy.
/// Like [`delayed_tooltip`], but the text is produced by a closure that runs only
/// when the tooltip is actually about to render (hovered, past the delay) — so a
/// list of rows doesn't build a tooltip string for every row every frame.
fn delayed_tooltip_lazy(
    ui: &egui::Ui,
    response: &egui::Response,
    text: impl FnOnce() -> String,
) {
    const DELAY: f64 = 1.0;
    let id = response.id.with("wz-hover-since");
    if response.hovered() {
        let now = ui.input(|i| i.time);
        let since: f64 = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || now));
        if now - since >= DELAY {
            let text = text();
            if !text.is_empty() {
                response.clone().on_hover_text(text);
            }
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        }
    } else {
        ui.data_mut(|d| d.remove::<f64>(id));
    }
}

fn delayed_tooltip(ui: &egui::Ui, response: &egui::Response, text: &str) {
    const DELAY: f64 = 1.0;
    if text.is_empty() {
        return;
    }
    let id = response.id.with("wz-hover-since");
    if response.hovered() {
        let now = ui.input(|i| i.time);
        let since: f64 = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || now));
        if now - since >= DELAY {
            response.clone().on_hover_text(text);
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        }
    } else {
        ui.data_mut(|d| d.remove::<f64>(id));
    }
}

/// Like [`delayed_tooltip`], but renders arbitrary tooltip contents after the
/// same hover delay. Used for session rows, whose tooltip shows an optional
/// description above the connection details, separated by a line.
fn delayed_tooltip_ui(
    ui: &egui::Ui,
    response: &egui::Response,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    const DELAY: f64 = 1.0;
    let id = response.id.with("wz-hover-since");
    if response.hovered() {
        let now = ui.input(|i| i.time);
        let since: f64 = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(id, || now));
        if now - since >= DELAY {
            response.clone().on_hover_ui(add_contents);
        } else {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
        }
    } else {
        ui.data_mut(|d| d.remove::<f64>(id));
    }
}

/// A stable salt per store so folder headers in different stores don't collide.
fn store_salt(store: &StoreId) -> String {
    match store {
        StoreId::Local => "local".into(),
        StoreId::Shared(id) => format!("shared:{id}"),
    }
}

/// Renders one session row: double-click connects, right-click opens its menu.
/// `sel` is the set of selected ids when this row's store owns the selection.
#[allow(clippy::too_many_arguments)]
/// The text color a session is drawn with in the Sessions tree — and on its
/// open tabs: its explicit color, else a per-protocol default (SSH keeps the
/// theme's text color, which reads white on the dark theme).
fn session_text_color(session: &Session) -> Option<Color32> {
    match session.color {
        Some([r, g, b]) => Some(Color32::from_rgb(r, g, b)),
        None => match session.protocol {
            Protocol::Ssh => None,
            Protocol::Rdp => Some(Color32::from_rgb(90, 170, 255)),
            Protocol::Vnc => Some(Color32::from_rgb(240, 160, 60)),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn session_row(
    ui: &mut egui::Ui,
    store: &StoreId,
    session: &Session,
    destinations: &[Destination],
    editable: bool,
    action: &mut Option<TreeAction>,
    sel: Option<&HashSet<String>>,
    scroll_to: bool,
    open: &HashMap<String, (usize, usize)>,
) {
    let (id, name) = (session.id.as_str(), session.name.as_str());
    let selected = sel.is_some_and(|s| s.contains(id));
    // The full selection, used when this row drives a bulk action (right-clicked
    // while part of a multi-selection).
    let selected_ids = || -> Vec<String> {
        let mut v: Vec<String> = sel.map(|s| s.iter().cloned().collect()).unwrap_or_default();
        v.sort();
        v
    };
    let default_icon = match session.protocol {
        Protocol::Ssh => icons::TERMINAL,
        Protocol::Rdp => icons::APP_WINDOW,
        Protocol::Vnc => icons::SCREENCAST,
    };
    let icon = if session.icon.is_empty() { default_icon } else { session.icon.as_str() };
    let text = {
        let t = RichText::new(format!("{icon} {name}"));
        match session_text_color(session) {
            Some(c) => t.color(c),
            None => t,
        }
    };
    // Indent so the session name lines up with folder names, which sit after the
    // collapse triangle. The row drags with the primary button; right-click still
    // opens the menu. A selected row's label gets the selection highlight.
    let resp = ui
        .horizontal(|ui| {
            let indent = ui.spacing().indent;
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.add_space(indent);
            let label = drag_label(
                ui,
                selected,
                text,
                DragPayload::Session { store: store.clone(), id: id.to_owned() },
            );
            // A dot marks a session that's open in a tab: green while any of
            // its tabs is live, red once the session has ended in all of them
            // (the tab is still open, e.g. after a disconnect).
            if let Some(&(n, live)) = open.get(id) {
                ui.add_space(6.0);
                let ended = n - live;
                let (color, tip) = if live == 0 {
                    let tip = if n == 1 {
                        "Session ended — its tab is still open".to_owned()
                    } else {
                        format!("Session ended in all {n} tabs")
                    };
                    (Color32::from_rgb(220, 80, 80), tip)
                } else {
                    let mut tip = if n == 1 {
                        "Open in a tab".to_owned()
                    } else {
                        format!("Open in {n} tabs")
                    };
                    if ended > 0 {
                        tip.push_str(&format!(" ({ended} ended)"));
                    }
                    (Color32::from_rgb(90, 200, 90), tip)
                };
                ui.label(RichText::new("●").small().color(color)).on_hover_text(tip);
            }
            label
        })
        .inner;
    // Scroll the keyboard-selected row into view after arrow navigation.
    if selected && scroll_to {
        resp.scroll_to_me(Some(egui::Align::Center));
    }
    // Compute the tooltip text only when it's actually about to show (hovered,
    // past the delay) — not for every row every frame.
    delayed_tooltip_lazy(ui, &resp, || session_hint(session));
    if resp.double_clicked() {
        *action = Some(TreeAction::Connect(store.clone(), id.to_owned()));
    } else if resp.clicked() {
        let (ctrl, shift) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
        *action = Some(TreeAction::Select { store: store.clone(), id: id.to_owned(), ctrl, shift });
    }
    // Right-clicking a row that's part of a multi-selection acts on the whole
    // selection; otherwise it's the usual single-session menu.
    let bulk = editable && selected && sel.is_some_and(|s| s.len() > 1);
    if bulk {
        resp.context_menu(|ui| {
            let ids = selected_ids();
            ui.label(RichText::new(format!("{} sessions selected", ids.len())).weak());
            ui.separator();
            if ui.button("Connect all").clicked() {
                *action = Some(TreeAction::BulkConnect(store.clone(), ids.clone()));
                ui.close();
            }
            ui.separator();
            destination_menu(ui, "Copy to", destinations, |to, folder| {
                *action = Some(TreeAction::BulkCopyTo {
                    from: store.clone(),
                    ids: ids.clone(),
                    to,
                    folder,
                });
            });
            if ui.button("Delete").clicked() {
                *action = Some(TreeAction::BulkDelete(store.clone(), ids.clone()));
                ui.close();
            }
            if ui.button("Duplicate").clicked() {
                *action = Some(TreeAction::BulkDuplicate(store.clone(), ids.clone()));
                ui.close();
            }
            if ui.button("Export selected…").clicked() {
                *action = Some(TreeAction::BulkExport(store.clone(), ids.clone()));
                ui.close();
            }
            destination_menu(ui, "Move to", destinations, |to, folder| {
                *action = Some(TreeAction::BulkMoveTo {
                    from: store.clone(),
                    ids: ids.clone(),
                    to,
                    folder,
                });
            });
            if ui.button("Set color / icon…").clicked() {
                *action = Some(TreeAction::BulkStyle(store.clone(), ids.clone()));
                ui.close();
            }
            if ui.button("Set credentials…").clicked() {
                *action = Some(TreeAction::BulkCredentials(store.clone(), ids.clone()));
                ui.close();
            }
        });
        return;
    }
    resp.context_menu(|ui| {
        if ui.button("Connect").clicked() {
            *action = Some(TreeAction::Connect(store.clone(), id.to_owned()));
            ui.close();
        }
        if session.protocol != Protocol::Vnc && ui.button("Connect as…").clicked() {
            *action = Some(TreeAction::ConnectAs(store.clone(), id.to_owned()));
            ui.close();
        }
        if ui.button("Open web GUI").clicked() {
            *action = Some(TreeAction::OpenWebGui(store.clone(), id.to_owned()));
            ui.close();
        }
        ui.menu_button("Network tools", |ui| {
            for (label, tool) in [
                ("Ping", NetTool::Ping),
                ("Port scan (common)", NetTool::PortScanCommon),
                ("Port scan (1-1024)", NetTool::PortScanWellKnown),
                ("Scan subnet (/24)", NetTool::SubnetScan),
            ] {
                if ui.button(label).clicked() {
                    *action = Some(TreeAction::NetworkTool(store.clone(), id.to_owned(), tool));
                    ui.close();
                }
            }
        });
        if editable {
            ui.separator();
            // Generic actions, in alphanumeric order. Move/Copy target a store +
            // folder: a single destination collapses the store level; multiple
            // destinations nest store → folder.
            destination_menu(ui, "Copy to", destinations, |to, folder| {
                *action = Some(TreeAction::CopyTo {
                    from: store.clone(),
                    id: id.to_owned(),
                    to,
                    folder,
                });
            });
            if ui.button("Delete").clicked() {
                *action = Some(TreeAction::Delete(store.clone(), id.to_owned()));
                ui.close();
            }
            if ui.button("Duplicate").clicked() {
                *action = Some(TreeAction::Duplicate(store.clone(), id.to_owned()));
                ui.close();
            }
            if ui.button("Edit…").clicked() {
                *action = Some(TreeAction::Edit(store.clone(), id.to_owned()));
                ui.close();
            }
            destination_menu(ui, "Move to", destinations, |to, folder| {
                *action = Some(TreeAction::MoveTo {
                    from: store.clone(),
                    id: id.to_owned(),
                    to,
                    folder,
                });
            });
        }
    });
}

/// Maps the stored RDP quality to the remote crate's enum.
fn to_remote_rdp_quality(q: RdpQuality) -> RemoteRdpQuality {
    match q {
        RdpQuality::Performance => RemoteRdpQuality::Performance,
        RdpQuality::Balanced => RemoteRdpQuality::Balanced,
        RdpQuality::Quality => RemoteRdpQuality::Quality,
    }
}

/// Human-readable label for an RDP quality preference.
fn rdp_quality_label(q: RdpQuality) -> &'static str {
    match q {
        RdpQuality::Performance => "Performance (fastest)",
        RdpQuality::Balanced => "Balanced",
        RdpQuality::Quality => "Quality (best looking)",
    }
}

/// Human-readable label for a VNC quality preference.
fn vnc_quality_label(q: VncQuality) -> &'static str {
    match q {
        VncQuality::Auto => "Auto (balanced)",
        VncQuality::High => "High (more bandwidth)",
        VncQuality::Low => "Low (less bandwidth)",
    }
}

/// Builds the URL for a session's web management page. If the host already
/// carries a scheme it is used as-is; otherwise the configured scheme is
/// prepended. Any trailing slash in the host is trimmed.
fn web_gui_url(host: &str, scheme: WebScheme) -> String {
    let host = host.trim().trim_end_matches('/');
    if host.starts_with("http://") || host.starts_with("https://") {
        host.to_owned()
    } else {
        format!("{}{host}", scheme.prefix())
    }
}


/// A nested "Move to / Copy to" menu over destinations (store → folder).
fn destination_menu(
    ui: &mut egui::Ui,
    label: &str,
    destinations: &[Destination],
    mut chosen: impl FnMut(StoreId, String),
) {
    ui.menu_button(label, |ui| {
        for dest in destinations {
            ui.menu_button(&dest.label, |ui| {
                if ui.button("(root)").clicked() {
                    chosen(dest.store.clone(), String::new());
                    ui.close();
                }
                for folder in &dest.folders {
                    if ui.button(folder).clicked() {
                        chosen(dest.store.clone(), folder.clone());
                        ui.close();
                    }
                }
            });
        }
    });
}

/// Turns a display string into a lowercase `a-z0-9-` slug.
fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in s.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_owned()
}

/// Converts a stored secret into connect-ready auth material.
fn material_from(secret: &Secret) -> AuthMaterial {
    match secret {
        Secret::Password { password, .. } => AuthMaterial::Password(password.clone()),
        Secret::PrivateKey { pem, passphrase, .. } => {
            AuthMaterial::Key { pem: pem.clone(), passphrase: passphrase.clone() }
        }
        // Tokens aren't SSH credentials, but fall back to using the token as a
        // password so a misconfigured session fails clearly rather than panics.
        Secret::Token { token, .. } => AuthMaterial::Password(token.clone()),
    }
}

/// The default comment for a generated SSH key: `<os-username>-wazowski`. The
/// user can edit it (the Comment field, or the public-key box) before saving.
fn default_key_comment() -> String {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "user".to_owned());
    format!("{user}-wazowski")
}

/// The display label for a credential kind.
fn secret_kind_label(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::Password => "Password",
        SecretKind::Key => "SSH keypair",
        SecretKind::Token => "Token",
    }
}

/// Renders the shared "From Vault" credential picker: a bordered pane with the
/// entries grouped by category into collapsible sections (collapsed by default,
/// so they reset each time a form opens), alphabetical within each. `allowed`
/// limits which categories are shown; `selected` holds the chosen entry id
/// (empty = none).
fn vault_picker_ui(
    ui: &mut egui::Ui,
    entries: &[EntryInfo],
    allowed: &[SecretCategory],
    selected: &mut String,
    state: &mut VaultPickerState,
) {
    // Force a vertical layout: the caller may place this inside a Grid cell or
    // other horizontal layout, and the group headers must stack — plus the
    // per-group `ui.indent` below panics outside a vertical layout.
    ui.vertical(|ui| {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_width(240.0);
            let groups: [(SecretCategory, String, &mut bool); 3] = [
                (SecretCategory::Password, format!("{} Passwords", icons::LOCK_KEY), &mut state.open_password),
                (SecretCategory::Key, format!("{} SSH Keypairs", icons::KEY), &mut state.open_key),
                (SecretCategory::Token, format!("{} Tokens", icons::TAG), &mut state.open_token),
            ];
            // Show the current pick even while every group is collapsed.
            if !selected.is_empty() {
                let name = entries
                    .iter()
                    .find(|e| &e.id == selected)
                    .map(|e| e.name.as_str())
                    .unwrap_or(selected.as_str());
                ui.label(RichText::new(format!("✔ {name}")).strong());
            }
            let mut any_shown = false;
            for (cat, title, open) in groups {
                if !allowed.contains(&cat) {
                    continue;
                }
                let items: Vec<&EntryInfo> =
                    entries.iter().filter(|e| e.category == cat).collect();
                any_shown |= !items.is_empty();
                let arrow = if *open { "▾" } else { "▸" };
                if ui
                    .selectable_label(false, format!("{arrow} {title} ({})", items.len()))
                    .clicked()
                {
                    *open = !*open;
                }
                if *open {
                    ui.indent(title, |ui| {
                        if items.is_empty() {
                            ui.label(RichText::new("none").weak());
                        }
                        for e in items {
                            if ui.selectable_label(*selected == e.id, &e.name).clicked() {
                                *selected = e.id.clone();
                            }
                        }
                    });
                }
            }
            if !any_shown {
                ui.label(
                    RichText::new("No matching vault entries — add one in the Vault.").weak(),
                );
            }
        });
    });
}

/// The git auth for a `GitAuthKind::Vault` source, resolved from its named vault
/// entry. Returns `None` for non-vault sources, or when the vault is locked or
/// the entry is missing (the source then stays on its offline cache until the
/// vault is unlocked and the source re-opened).
fn vault_git_auth(def: &SourceDef, vault: Option<&Vault>) -> Option<GitAuth> {
    if def.auth != GitAuthKind::Vault {
        return None;
    }
    let secret = vault?.resolve(&def.vault_entry)?;
    Some(git_auth_from_secret(secret, &def.username))
}

/// Converts a vault secret into git auth: a password entry becomes an HTTPS
/// token (its username falls back to the source's), a keypair entry becomes an
/// inline SSH key (decrypted for `ssh -i` if it has a passphrase).
fn git_auth_from_secret(secret: &Secret, fallback_user: &str) -> GitAuth {
    match secret {
        Secret::Password { username, password } => GitAuth::Https {
            username: username
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| fallback_user.to_owned()),
            token: password.clone(),
        },
        Secret::PrivateKey { pem, passphrase, .. } => {
            let key = wazowski_ssh::to_unencrypted_openssh(pem, passphrase.as_deref())
                .unwrap_or_else(|_| pem.clone());
            GitAuth::Ssh { key_path: None, inline_key: Some(key) }
        }
        // A token authenticates git over HTTPS (GitHub ignores the username for
        // a PAT, so any non-empty value works; fall back to the source's).
        Secret::Token { token, username } => GitAuth::Https {
            username: username
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| {
                    if fallback_user.is_empty() { "token".to_owned() } else { fallback_user.to_owned() }
                }),
            token: token.clone(),
        },
    }
}

/// Parses `user@host[:port]` into an agent-auth session for quick connect.
fn parse_target(input: &str) -> Result<Session, String> {
    let (user, rest) = input
        .split_once('@')
        .ok_or_else(|| "Use the form user@host or user@host:port.".to_string())?;
    // Shared with ssh:// URI parsing, so IPv6 works: user@::1, user@[::1]:2222.
    let (host, port) = crate::uri::split_host_port(rest)
        .ok_or_else(|| "Close the IPv6 address with ']', e.g. user@[::1]:22.".to_string())?;
    // With a single colon, a host that kept it means the port wasn't a number.
    if host.contains(':') && rest.matches(':').count() == 1 {
        return Err("The port must be a number.".into());
    }
    if user.is_empty() || host.is_empty() {
        return Err("Both a username and a host are required.".into());
    }
    let mut session = Session::new(rest, &host, user);
    session.port = port.unwrap_or(22);
    Ok(session)
}

/// Renders a connecting tab (status, live log, and Retry/Copy on failure).
/// Returns the tab id if the user asked to retry.
fn connecting_view(ui: &mut egui::Ui, c: &Connecting, tab_id: u64) -> Option<ConnectingAction> {
    let mut action = None;
    ui.add_space(8.0);
    ui.horizontal(|ui| {
        if c.error.is_none() && c.host_key.is_none() {
            ui.spinner();
        }
        ui.heading(&c.title);
    });
    ui.label(RichText::new(&c.status).weak());
    if let Some(error) = &c.error {
        ui.add_space(4.0);
        dialogs::error_label(ui, error);
    }
    // An unknown/changed host key prompts inline, right in this tab, so other
    // tabs stay usable and several prompts can be open at once.
    if let Some(prompt) = &c.host_key {
        ui.add_space(6.0);
        host_key_prompt_ui(ui, prompt, tab_id, &mut action);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if c.error.is_some() && ui.button("Retry").clicked() {
            action = Some(ConnectingAction::Retry(tab_id));
        }
        if ui.button("Copy log").on_hover_text("Copy the handshake log").clicked() {
            ui.ctx().copy_text(c.log.join("\n"));
        }
    });
    ui.separator();

    // The handshake log, newest at the bottom.
    egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
        for line in &c.log {
            ui.label(RichText::new(line).monospace().size(11.0));
        }
    });
    action
}

/// The inline unknown/changed host-key confirmation, shown within a connecting tab.
fn host_key_prompt_ui(
    ui: &mut egui::Ui,
    prompt: &HostKeyPrompt,
    tab_id: u64,
    action: &mut Option<ConnectingAction>,
) {
    let info = &prompt.info;
    egui::Frame::group(ui.style()).show(ui, |ui| {
        if prompt.changed {
            ui.label(RichText::new("⚠ Host key changed").color(crate::dialogs::error_color(ui)).strong());
            ui.label(
                "The server's key is different from the one previously recorded. This can mean a \
                 man-in-the-middle attack — or that the server was reinstalled. Only continue if \
                 you expected this.",
            );
        } else {
            ui.label(RichText::new("Unknown host").strong());
            ui.label("This host's key is not yet trusted. Verify the fingerprint before continuing.");
        }
        ui.add_space(6.0);
        egui::Grid::new(("host-key-info", tab_id)).num_columns(2).show(ui, |ui| {
            ui.label("Host");
            ui.monospace(format!("{}:{}", info.host, info.port));
            ui.end_row();
            ui.label("Algorithm");
            ui.monospace(&info.algorithm);
            ui.end_row();
            ui.label("Fingerprint");
            ui.monospace(&info.fingerprint);
            ui.end_row();
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let accept_label = if prompt.changed { "Trust the new key" } else { "Trust and connect" };
            if ui.button(accept_label).clicked() {
                *action = Some(ConnectingAction::TrustHost(tab_id));
            }
            if ui.button("Cancel").clicked() {
                *action = Some(ConnectingAction::RejectHost(tab_id));
            }
        });
    });
}


/// A menu button that shows its keyboard shortcut; returns whether it was clicked.
/// Keys not allowed as a shortcut's main key. egui reports Ctrl/Alt/Shift via
/// `Modifiers` rather than as `Key`s, so only Escape needs excluding here (it
/// cancels capture instead of becoming a binding).
/// Renders a left-pane list inside a two-axis scroll area with no word wrap, and
/// returns the natural width (points) of its content so the pane can auto-size to
/// it. A plain wheel scrolls vertically; Shift+wheel scrolls horizontally (egui's
/// default for a two-axis scroll area). When the content is wider than the pane's
/// max width, the horizontal scrollbar appears at the bottom of the pane.
/// A deferred tmux pane action, recorded while rendering the (self-free) scroll
/// body and acted on afterwards. Each carries the [`TmuxScope`] it targets.
enum TmuxAction {
    Attach(TmuxScope, String),
    Rename(TmuxScope, String),
    Kill(TmuxScope, String),
    New(TmuxScope),
    Refresh,
    /// Detach the active SSH tab's shell from tmux entirely (the Remote host).
    DetachRemote,
}

/// Renders the session rows for one folder (Local or Remote), wiring click →
/// attach and the right-click context menu into `action`.
fn tmux_rows(
    ui: &mut egui::Ui,
    sessions: &[TmuxSession],
    scope: TmuxScope,
    action: &mut Option<TmuxAction>,
) {
    for s in sessions {
        let resp = tmux_session_row(ui, s);
        if resp.clicked() {
            *action = Some(TmuxAction::Attach(scope, s.name.clone()));
        }
        resp.context_menu(|ui| {
            // Specific actions first…
            if ui.button("Attach").clicked() {
                *action = Some(TmuxAction::Attach(scope, s.name.clone()));
                ui.close();
            }
            if ui.button("New session…").clicked() {
                *action = Some(TmuxAction::New(scope));
                ui.close();
            }
            if ui.button("Refresh").clicked() {
                *action = Some(TmuxAction::Refresh);
                ui.close();
            }
            ui.separator();
            // …then the generic ones.
            if ui.button("Rename…").clicked() {
                *action = Some(TmuxAction::Rename(scope, s.name.clone()));
                ui.close();
            }
            if ui.button("Terminate").clicked() {
                *action = Some(TmuxAction::Kill(scope, s.name.clone()));
                ui.close();
            }
        });
    }
}

/// Renders one tmux session as a clickable row — name, window count, and a dot
/// when a client is attached — returning its [`egui::Response`] so the caller
/// can act on a click (attach) or attach a context menu.
fn tmux_session_row(ui: &mut egui::Ui, s: &TmuxSession) -> egui::Response {
    let windows = if s.windows == 1 { "1 window".to_string() } else { format!("{} windows", s.windows) };
    let mut text = s.name.clone();
    if s.attached {
        // A filled dot marks a session with a client already attached.
        text.push_str("  ●");
    }
    let hover = if s.attached {
        format!("{} — {windows}, attached\nClick to attach", s.name)
    } else {
        format!("{} — {windows}\nClick to attach", s.name)
    };
    ui.selectable_label(false, format!("    {text}")).on_hover_text(hover)
}

fn pane_scroll(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) -> f32 {
    let out = egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
        // Never wrap: long session/folder names extend and the pane scrolls.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
        add(ui);
    });
    out.content_size.x
}

fn is_modifier_key(key: Key) -> bool {
    matches!(
        key,
        Key::Escape
            | Key::ShiftLeft
            | Key::ShiftRight
            | Key::ControlLeft
            | Key::ControlRight
            | Key::AltLeft
            | Key::AltRight
            | Key::SuperLeft
            | Key::SuperRight
    )
}

/// Like `InputState::consume_shortcut`, but also matches by *physical* key so a
/// binding to a number key still fires when Shift turns it into a symbol: egui
/// reports Ctrl+Shift+1 with the logical key `!` (`Exclamationmark`), not `Num1`.
/// Tries the normal logical match first, then the physical fallback.
fn consume_shortcut_physical(ctx: &egui::Context, sc: &KeyboardShortcut) -> bool {
    ctx.input_mut(|i| {
        if i.consume_shortcut(sc) {
            return true;
        }
        let mut found = false;
        i.events.retain(|e| {
            let is_match = matches!(
                e,
                egui::Event::Key { physical_key: Some(pk), modifiers, pressed: true, .. }
                    if *pk == sc.logical_key && modifiers.matches_logically(sc.modifiers)
            );
            found |= is_match;
            !is_match
        });
        found
    })
}

/// Reads a rebind key press from the current input: the first non-modifier key,
/// captured by its *physical* position (so Shift+1 binds `Num1`, not `!`), with
/// `command` folded into `ctrl` so a plain Ctrl shortcut isn't stored as
/// "Ctrl+Cmd". Returns `None` if no bindable key was pressed this frame.
fn captured_shortcut(ctx: &egui::Context) -> Option<KeyboardShortcut> {
    ctx.input(|i| {
        i.events.iter().find_map(|e| match e {
            egui::Event::Key { key, physical_key, pressed: true, modifiers, .. }
                if !is_modifier_key(*key) =>
            {
                let k = (*physical_key).filter(|pk| !is_modifier_key(*pk)).unwrap_or(*key);
                let mut m = *modifiers;
                if m.ctrl {
                    m.command = false;
                }
                Some(KeyboardShortcut::new(m, k))
            }
            _ => None,
        })
    })
}

/// Counts non-overlapping occurrences of `needle` in `hay`.
fn count_occurrences(hay: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut rest = hay;
    while let Some(pos) = rest.find(needle) {
        count += 1;
        rest = &rest[pos + needle.len()..];
    }
    count
}

/// A compact appearance control shared by sessions, folders, shared sources and
/// macros: a single button showing the current icon tinted with the current
/// color. Clicking it opens a picker with an inline color selector above a grid
/// of icons that recolors live as the color changes, plus a field for a custom
/// glyph. `default_icon` is shown (and selectable) as the "no custom icon" choice;
/// an empty `icon` means "use the default". `id_salt` keeps multiple pickers on
/// one screen distinct.
fn appearance_picker(
    ui: &mut egui::Ui,
    id_salt: &str,
    icon: &mut String,
    color: &mut Option<[u8; 3]>,
    default_icon: &str,
) {
    let tint = color
        .map(|[r, g, b]| Color32::from_rgb(r, g, b))
        .unwrap_or_else(|| ui.visuals().text_color());
    let shown = if icon.is_empty() { default_icon } else { icon.as_str() };
    let button = egui::RichText::new(format!("{shown} ▾")).size(18.0).color(tint);
    ui.push_id(id_salt, |ui| {
        let btn = ui.button(button);
        // A plain popup (not a menu button): a menu closes on *any* click inside,
        // which would dismiss it the moment you touch the color sliders or the
        // custom-emoji field. CloseOnClickOutside keeps it open until you click away.
        egui::Popup::menu(&btn)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
            ui.set_min_width(230.0);

            // Color — inline, so the icon grid below recolors as it changes.
            ui.label(RichText::new("Color").strong());
            let mut c = color
                .map(|[r, g, b]| Color32::from_rgb(r, g, b))
                .unwrap_or_else(|| ui.visuals().text_color());
            if egui::color_picker::color_picker_color32(
                ui,
                &mut c,
                egui::color_picker::Alpha::Opaque,
            ) {
                *color = Some([c.r(), c.g(), c.b()]);
            }
            if color.is_some() && ui.button("Use default color").clicked() {
                *color = None;
            }

            ui.separator();

            // Icon grid, tinted with the current color in real time.
            ui.label(RichText::new("Icon").strong());
            let grid_tint = color
                .map(|[r, g, b]| Color32::from_rgb(r, g, b))
                .unwrap_or_else(|| ui.visuals().text_color());
            egui::Grid::new("icon-grid").spacing([2.0, 2.0]).show(ui, |ui| {
                let default_cell =
                    RichText::new(default_icon).size(22.0).color(grid_tint);
                if ui
                    .selectable_label(icon.is_empty(), default_cell)
                    .on_hover_text("Default")
                    .clicked()
                {
                    icon.clear();
                }
                let mut in_row = 1;
                for (glyph, label) in icons::PICKER {
                    let cell = RichText::new(*glyph).size(22.0).color(grid_tint);
                    if ui
                        .selectable_label(icon.as_str() == *glyph, cell)
                        .on_hover_text(*label)
                        .clicked()
                    {
                        *icon = (*glyph).to_owned();
                    }
                    in_row += 1;
                    if in_row % 7 == 0 {
                        ui.end_row();
                    }
                }
            });

            ui.separator();

            // Custom glyph: any emoji/character the user wants to paste in.
            ui.horizontal(|ui| {
                ui.label("Custom:");
                ui.add(
                    egui::TextEdit::singleline(icon)
                        .desired_width(70.0)
                        .hint_text("icon/emoji"),
                );
            });
        });
    });
}

/// Encodes `rgba` (tightly packed, `w`×`h`) as a PNG at `path`.
fn save_png(path: &std::path::Path, w: u32, h: u32, rgba: &[u8]) -> anyhow::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), w, h);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(rgba)?;
    Ok(())
}

/// Writes `text` to a temp file and prints it via the platform's print command
/// (CUPS `lp`/`lpr` on Unix, Notepad `/p` on Windows).
fn print_text(text: &str) -> std::io::Result<()> {
    let path = std::env::temp_dir().join(format!("wazowski-print-{}.txt", std::process::id()));
    std::fs::write(&path, text)?;
    #[cfg(windows)]
    {
        wazowski_core::process::hidden_command("notepad.exe").arg("/p").arg(&path).spawn()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let status = std::process::Command::new("lp")
            .arg(&path)
            .status()
            .or_else(|_| std::process::Command::new("lpr").arg(&path).status())?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("the print command failed (is CUPS/lp installed?)"))
        }
    }
}

/// Formats an elapsed duration compactly (e.g. `3m 12s`, `1h 4m`).
fn fmt_duration(d: std::time::Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else if s < 3_600 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{}h {}m", s / 3_600, (s % 3_600) / 60)
    }
}

/// A coarse "N units ago" description of a past time, dependency-free.
fn time_ago(when: std::time::SystemTime) -> String {
    let Ok(elapsed) = when.elapsed() else { return "just now".to_owned() };
    let secs = elapsed.as_secs();
    if secs < 60 {
        "moments ago".to_owned()
    } else if secs < 3_600 {
        format!("{} minute(s) ago", secs / 60)
    } else if secs < 86_400 {
        format!("{} hour(s) ago", secs / 3_600)
    } else {
        format!("{} day(s) ago", secs / 86_400)
    }
}

/// One row of the macro editor: a kind picker plus that kind's fields.
fn step_editor(ui: &mut egui::Ui, step: &mut Step) {
    let labels = ["Type text", "Press key", "Wait for", "Delay"];
    let mut kind = match step {
        Step::Text { .. } => 0,
        Step::Key { .. } => 1,
        Step::Expect { .. } => 2,
        Step::Delay { .. } => 3,
    };
    let before = kind;
    egui::ComboBox::from_id_salt("step-kind").width(96.0).selected_text(labels[kind]).show_ui(
        ui,
        |ui| {
            for (i, label) in labels.iter().enumerate() {
                ui.selectable_value(&mut kind, i, *label);
            }
        },
    );
    if kind != before {
        *step = match kind {
            0 => Step::Text { text: String::new(), enter: true },
            1 => Step::Key { chord: "Enter".to_owned() },
            2 => Step::Expect { text: String::new(), timeout_ms: 10_000 },
            _ => Step::Delay { ms: 500 },
        };
    }
    match step {
        Step::Text { text, enter } => {
            ui.text_edit_singleline(text);
            ui.checkbox(enter, "⏎").on_hover_text("Append Enter");
        }
        Step::Key { chord } => {
            ui.text_edit_singleline(chord)
                .on_hover_text("e.g. Enter, Tab, Ctrl+C, Up, Esc");
        }
        Step::Expect { text, timeout_ms } => {
            ui.text_edit_singleline(text);
            let mut secs = (*timeout_ms / 1000).max(1);
            ui.add(egui::DragValue::new(&mut secs).range(1..=600).suffix(" s"));
            *timeout_ms = secs * 1000;
        }
        Step::Delay { ms } => {
            ui.add(egui::DragValue::new(ms).range(0..=600_000).suffix(" ms"));
        }
    }
}


/// The ✕ inside a tab: a small square hover box centered on the tab's
/// midline within the slot the tab reserved for it, with the cross drawn as two
/// lines (an icon glyph sits off-center because of font metrics). Returns
/// true when clicked.
fn tab_close_button(ui: &mut egui::Ui, slot: egui::Rect, tab: egui::Rect, tab_id: u64) -> bool {
    let size = slot.width().min(tab.height() - 6.0).max(10.0);
    let rect = egui::Rect::from_center_size(egui::pos2(slot.center().x, tab.center().y), egui::Vec2::splat(size));
    let resp = ui
        .interact(rect, egui::Id::unique(("tab-close", tab_id)), egui::Sense::click())
        .on_hover_text("Close tab");
    let visuals = ui.style().interact(&resp);
    if resp.hovered() {
        ui.painter().rect_filled(rect, 3.0, visuals.weak_bg_fill);
    }
    let color = if resp.hovered() { visuals.fg_stroke.color } else { ui.visuals().weak_text_color() };
    let arm = size * 0.22;
    let c = rect.center();
    let stroke = egui::Stroke::new(1.4, color);
    ui.painter().line_segment([c + egui::vec2(-arm, -arm), c + egui::vec2(arm, arm)], stroke);
    ui.painter().line_segment([c + egui::vec2(-arm, arm), c + egui::vec2(arm, -arm)], stroke);
    resp.clicked()
}

/// Paints the theme's terminal background image (over the terminal background
/// color) across the remaining area. Returns whether it did, in which case the
/// terminals should draw with a transparent background.
fn paint_terminal_backdrop(
    ui: &egui::Ui,
    theme: &crate::theme::Theme,
    images: &mut crate::bg_image::BgImages,
    error: &mut Option<String>,
) -> bool {
    let Some(img) = &theme.terminal_image else { return false };
    let rect = ui.available_rect_before_wrap();
    ui.painter().rect_filled(rect, 0.0, theme.terminal.background.color());
    if let Some(e) = images.paint(ui, rect, img) {
        *error = Some(e);
    }
    true
}

mod appearance;
use appearance::AppearanceState;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_select_plain_ctrl_and_shift() {
        let order = [1, 2, 3, 4, 5];
        let (mut sel, mut anchor) = (HashSet::new(), None);
        let sorted = |s: &HashSet<i32>| {
            let mut v: Vec<_> = s.iter().copied().collect();
            v.sort();
            v
        };
        // Plain click: just that one; it becomes the anchor.
        click_select(&mut sel, &mut anchor, 2, false, false, &order);
        assert_eq!((sorted(&sel), anchor), (vec![2], Some(2)));
        // Shift: the range from the anchor, either direction; anchor stays.
        click_select(&mut sel, &mut anchor, 4, false, true, &order);
        assert_eq!((sorted(&sel), anchor), (vec![2, 3, 4], Some(2)));
        click_select(&mut sel, &mut anchor, 1, false, true, &order);
        assert_eq!(sorted(&sel), vec![1, 2]);
        // Ctrl toggles and moves the anchor.
        click_select(&mut sel, &mut anchor, 5, true, false, &order);
        assert_eq!((sorted(&sel), anchor), (vec![1, 2, 5], Some(5)));
        click_select(&mut sel, &mut anchor, 1, true, false, &order);
        assert_eq!(sorted(&sel), vec![2, 5]);
        // Shift with an anchor that's no longer visible: single selection.
        click_select(&mut sel, &mut anchor, 3, false, true, &[3, 4]);
        assert_eq!((sorted(&sel), anchor), (vec![3], Some(3)));
    }

    #[test]
    fn quick_connect_parses_hosts_ports_and_ipv6() {
        let t = |s: &str| parse_target(s).map(|x| (x.host, x.port));
        assert_eq!(t("me@box"), Ok(("box".into(), 22)));
        assert_eq!(t("me@box:2222"), Ok(("box".into(), 2222)));
        assert_eq!(t("me@::1"), Ok(("::1".into(), 22)));
        assert_eq!(t("me@fe80::1:2"), Ok(("fe80::1:2".into(), 22)));
        assert_eq!(t("me@[::1]:2222"), Ok(("::1".into(), 2222)));
        assert_eq!(t("me@[::1]"), Ok(("::1".into(), 22)));
        assert!(t("me@box:abc").is_err());
        assert!(t("me@[::1").is_err());
        assert!(t("box").is_err());
        assert!(t("@box").is_err());
    }

    #[test]
    fn physical_key_fallback_matches_shifted_number() {
        // Reproduces the real event egui delivers for Ctrl+Shift+1: the logical
        // key is `!` (Exclamationmark), but the physical key is Num1, and on Linux
        // `command` mirrors `ctrl`. A binding to Num1 must still fire.
        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: Key::Exclamationmark,
            physical_key: Some(Key::Num1),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers {
                ctrl: true,
                shift: true,
                command: true,
                ..Default::default()
            },
        });
        let sc = KeyboardShortcut::new(egui::Modifiers::CTRL.plus(egui::Modifiers::SHIFT), Key::Num1);
        ctx.begin_pass(input);
        let matched = consume_shortcut_physical(&ctx, &sc);
        assert!(matched, "Ctrl+Shift+1 should match a Num1 binding via physical key");
    }

    #[test]
    fn capture_prefers_physical_and_drops_command() {
        // Capturing Ctrl+Shift+1 should store Num1 (not `!`) and not include the
        // mirrored `command` modifier, so it reads back as a clean "Ctrl+Shift+1".
        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: Key::Exclamationmark,
            physical_key: Some(Key::Num1),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers {
                ctrl: true,
                shift: true,
                command: true,
                ..Default::default()
            },
        });
        ctx.begin_pass(input);
        let captured = captured_shortcut(&ctx);
        let sc = captured.expect("a key was pressed");
        assert_eq!(sc.logical_key, Key::Num1);
        assert_eq!(crate::keybinds::format_shortcut(&sc), "Ctrl+Shift+1");
    }

    #[test]
    fn session_zip_roundtrips() {
        // Writes a tree into a .zip and reads it back, exercising the zip API.
        let dir = tempfile::tempdir().unwrap();
        let files = vec![
            (std::path::PathBuf::from(".folder"), b"id = \"root\"\n".to_vec()),
            (
                std::path::PathBuf::from("switches/zone-1.wzsession"),
                b"id = \"a\"\nname = \"Zone 1\"\n".to_vec(),
            ),
        ];
        let dest = dir.path().join("out.zip");
        write_session_zip(&files, &dest).unwrap();

        let f = std::fs::File::open(&dest).unwrap();
        let mut archive = zip::ZipArchive::new(f).unwrap();
        let mut names = Vec::new();
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).unwrap();
            let name = entry.name().unwrap().to_string();
            let mut contents = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut contents).unwrap();
            names.push((name, contents));
        }
        names.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(names[0].0, ".folder");
        assert_eq!(names[0].1, b"id = \"root\"\n");
        assert_eq!(names[1].0, "switches/zone-1.wzsession");
        assert!(names[1].1.starts_with(b"id = \"a\""));
    }

    #[test]
    fn vault_picker_in_horizontal_layout_does_not_panic() {
        // The picker is used inside Grid cells (a horizontal layout). Expanding a
        // group uses `ui.indent`, which panics outside a vertical layout — the
        // picker must force its own vertical layout. This reproduces the crash
        // from the shared-source editor (all groups expanded, horizontal parent).
        let ctx = egui::Context::default();
        let entries = vec![
            EntryInfo { id: "a".into(), name: "A".into(), category: SecretCategory::Password },
            EntryInfo { id: "t".into(), name: "tok".into(), category: SecretCategory::Token },
        ];
        let mut selected = String::new();
        let mut state =
            VaultPickerState { open_password: true, open_key: true, open_token: true };
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.horizontal(|ui| {
                vault_picker_ui(
                    ui,
                    &entries,
                    &[SecretCategory::Password, SecretCategory::Key, SecretCategory::Token],
                    &mut selected,
                    &mut state,
                );
            });
            egui::Grid::new("t").show(ui, |ui| {
                ui.label("Vault entry");
                vault_picker_ui(ui, &entries, &[SecretCategory::Token], &mut selected, &mut state);
                ui.end_row();
            });
        });
        // The test harness isn't a real painter, so drop the texture deltas
        // explicitly (epaint asserts they were handled otherwise).
        output.textures_delta.clear();
    }

    #[test]
    fn web_gui_url_prepends_configured_scheme() {
        assert_eq!(web_gui_url("10.0.0.1", WebScheme::Https), "https://10.0.0.1");
        assert_eq!(web_gui_url("switch.lan", WebScheme::Http), "http://switch.lan");
    }

    #[test]
    fn web_gui_url_respects_existing_scheme_and_trims() {
        assert_eq!(web_gui_url("http://10.0.0.1", WebScheme::Https), "http://10.0.0.1");
        assert_eq!(web_gui_url("https://nas:8443", WebScheme::Http), "https://nas:8443");
        assert_eq!(web_gui_url("  10.0.0.1/  ", WebScheme::Https), "https://10.0.0.1");
    }

    // --- Broadcast recipient selection (scope must never leave the active tab) ---
    //
    // These helpers are fed only the *active tab's* panes by their callers, so the
    // tab-scoping guarantee is structural; the tests pin the within-tab rules.

    #[test]
    fn typed_broadcast_mirrors_to_other_non_excluded_panes() {
        // Three panes, source = 1, pane 3 excluded.
        let panes = [(1u64, false), (2, false), (3, true)];
        assert_eq!(broadcast_typed_recipients(&panes, 1), vec![2]);
    }

    #[test]
    fn typed_broadcast_single_pane_has_no_recipients() {
        // One pane that is also the source → nothing to mirror to, so broadcast
        // cannot expand input even if the flag/shortcut left it on.
        let panes = [(1u64, false)];
        assert!(broadcast_typed_recipients(&panes, 1).is_empty());
    }

    #[test]
    fn macro_broadcast_expands_only_within_a_targeted_multi_pane_tab() {
        // Active tab has panes 1,2,3; the macro originally targeted pane 1.
        // Expansion reaches the other non-excluded panes (2), not excluded (3),
        // and the explicit target (1) always receives.
        let panes = [(1u64, false), (2, false), (3, true)];
        let mut got = broadcast_macro_recipients(&panes, &[1]);
        got.sort_unstable();
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn macro_broadcast_honours_excluded_explicit_target() {
        // An excluded pane that is an explicit target still receives it.
        let panes = [(1u64, true), (2, false)];
        let mut got = broadcast_macro_recipients(&panes, &[1]);
        got.sort_unstable();
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn macro_broadcast_does_not_spread_into_untargeted_tab() {
        // Simulates the user switching to a different multi-pane tab (panes 9,10)
        // mid-run, where none of the macro's targets (1) live. No pane here is a
        // target, so there is no expansion and nothing is delivered — the macro
        // never leaks into an unrelated tab.
        let panes = [(9u64, false), (10, false)];
        assert!(broadcast_macro_recipients(&panes, &[1]).is_empty());
    }

    #[test]
    fn macro_broadcast_single_pane_target_does_not_expand() {
        // A single-pane active tab that *is* the target: delivers only to that
        // pane, never expands (needs more than one pane).
        let panes = [(1u64, false)];
        assert_eq!(broadcast_macro_recipients(&panes, &[1]), vec![1]);
    }

    #[test]
    fn macro_broadcast_delivers_each_recipient_once() {
        let panes = [(1u64, false), (2, false), (3, false)];
        let got = broadcast_macro_recipients(&panes, &[1, 2]);
        let mut unique = got.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(got.len(), unique.len(), "no recipient should appear twice");
    }
}
