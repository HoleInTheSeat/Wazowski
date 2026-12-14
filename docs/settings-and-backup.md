# Settings & backup

Open the **Settings** view (⚙). The left pane lists categories; the search box
filters them by name or by the settings they contain. All config is stored as
plain TOML files in your config dir (`~/.config/wazowski/` on Linux).

## Categories

### General
- **Allow multiple instances** — run a second Wazowski alongside the first.
- **Startup tab** — start with the welcome screen, a local shell, or by connecting
  to a chosen saved session.
- **Remember window size and position** — off by default, so Wazowski opens
  centered on the main monitor at a standard size each launch. Turn it on to
  reopen at the size and position you last left it. *On Wayland (e.g. KDE
  Plasma), window **placement** is controlled by the compositor, not the app —
  so the position is whatever your compositor restores regardless of this
  setting, and only the **size** is governed here. Use a KWin window rule if you
  need a fixed position.*
- **Open web GUI scheme** — whether the session "Open web GUI" action uses
  `https://` or `http://`.

### Appearance
- **Theme** — pick a built-in theme (**Dark**, **Light**, **Midnight**: dark with a
  neon purple accent, **Matrix**: green-on-black with a monospace interface and
  falling code on the welcome screen) or one of your own. The **palette** button in
  the title bar switches themes quickly. Your choice is remembered between launches.
- **Custom themes** — change anything on this page and a built-in theme is saved
  as a custom copy (e.g. "Dark custom"). Custom themes can be duplicated, renamed,
  deleted, and exported/imported as `.wztheme` files to share — the export
  includes the theme's images, so it's one self-contained file. A plain theme
  `.toml` also imports (images it points to are copied in if those files exist).
  - *Interface:* dark/light base, accent, background, surface (dialogs and menus),
    input fields and text colors; monospace interface font; digital rain.
  - *Side panel image* and terminal *Background image* — static (PNG, JPEG, BMP,
    WebP) or animated (GIF, WebP, APNG). Set the strength (how strongly it shows)
    and how it fills the area: fill/crop, fit, stretch, tile, or **position &
    size** (one of nine spots, sized as a share of the background that scales with
    the window). The terminal image can also show on the welcome screen, under the
    digital rain if that's on. A chosen image is **copied** into the
    `theme-images/` folder in the config dir, so moving or deleting the original
    doesn't break the theme; copies no theme uses are removed automatically.
    The side panel has a fixed width (content wider than it scrolls
    sideways); the Appearance page shows its current size in pixels so you can
    make images that fit. Images up to 50 MB each. Animations loop for up to 5 minutes before
    starting over; long or high-resolution ones are decoded as they play, so they
    don't use much memory.
  - *Terminal:* font (any installed monospace font, or a font file), text,
    background, cursor and selection colors, and the 16 terminal colors, with a
    live preview.

### Tabs
- **New-tab placement** — far right, next to the current tab, or only duplicates
  next to the current tab.
- **Switch to an open tab instead of reconnecting** — when a saved session is
  already open, opening it again from the Sessions pane switches to its tab
  rather than starting a second connection. Off by default.
- **Confirm "Close others"** — ask "Close N tabs?" before the tab menu's Close
  others. On by default.
- **Confirm closing a connected tab** — ask before closing a tab whose session is
  still running (ended or disconnected tabs always close right away). On by
  default.

### Vault
- **Automatic vault backup** — enable, set frequency (days) and destination
  folder. See [Vault](vault.md).

### Terminal
- **Font size** (default for new terminals).
- **Highlights** — regex rules that recolor matching terminal text; edit, add, or
  reset to defaults.

### Keybindings
- View and rebind every shortcut. See [Keyboard shortcuts](keybindings.md).

### Extras
- **Environment checks** for optional tools/permissions: low-port permission
  (with a one-click `setcap` grant on Linux), `iperf3`, `jq`, `git`, `smbclient`
  (each with a one-click **Install** where a package manager is available),
  printing (CUPS), and your default browser — each with status and, where
  possible, a fix button. (RDP and VNC are built in and need no external client.)
  Installs run non-interactively and report any error in-app. On **macOS** the
  Install buttons use **Homebrew**; if it isn't installed, the panel links you to
  it (macOS has no built-in package manager).
- **Diagnostics** — open the rolling log file or its folder (see
  [Troubleshooting](troubleshooting.md)).

### Backup
- Export/import your whole configuration — below.

## Backup & restore

![Settings: Backup and restore](images/settings-backup.png)

**Settings → Backup** bundles all of your configuration into **one portable
file** you can back up or carry to another machine:

- general settings, **shared-source setup**, local sessions, macros, quick
  servers, keybindings, and highlight rules.

Buttons:

- **💾 Export settings…** — write the bundle wherever you choose (default
  `wazowski-settings.toml`).
- **📥 Import settings…** — pick a backup, confirm (it replaces current config),
  and it's applied immediately. Running quick servers keep running across an
  import; restart Wazowski if anything looks out of date.

### What's excluded (on purpose)

- The **encrypted vault** (passwords/keys) — it has its own backup in the Vault
  section, so secrets don't travel in a plain settings file.
- **Git tokens** — these live in your OS keyring, not in files, so you re-enter
  them after importing on a new machine.

The backup is a self-contained file with each config file embedded; import only
writes back known config filenames, so a stray or crafted file can't write
elsewhere.
