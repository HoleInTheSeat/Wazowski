# Updating Wazowski

Wazowski can update itself from its GitHub Releases.

## Checking for updates

- Open the **app menu** (the Wazowski icon at the top-left) → **Check for
  updates…** at any time.
- Wazowski also checks **automatically** at startup and then **every 3 hours**
  while it's open. When a newer version is out:
  - a **dot** appears on the app-menu icon, and the menu shows
    **⬆ Update to vX.Y.Z…**;
  - if the startup check finds it, the **update dialog pops up** (once the
    vault-unlock or any other dialog is closed). Besides installing, it offers
    **Maybe later** (ask again next launch), **Ignore this version** (no pop-up
    or dot until a newer version comes out) and **Do not alert for future
    versions** (no more pop-ups; the menu dot still shows).
- **Security updates stand out**: the dot and menu item turn **red**, and the
  dialog is headed **⚠ Security update**. This shows whenever *any* release
  between your version and the latest is a security fix.
- The update dialog shows the new version and its release notes.
- If your copy is managed by a package manager Wazowski can't drive (e.g. a
  system `apt` install), the dialog explains how to update there and links to
  the release instead of offering **Download & install**.

### Update settings

**Settings → General → Updates**:

- **Check for updates automatically** — on by default. Turn it off and Wazowski
  never contacts GitHub on its own; use **Check for updates…** instead.
- **Do not alert for future versions** — the same as the dialog button; the menu
  dot still appears.
- **Ignoring version X — Stop ignoring** appears after you chose **Ignore this
  version**.

## Installing an update

How the update is applied depends on how you installed Wazowski:

| Install | Auto-update |
|---|---|
| **Windows installer** (per-user) | **Yes** — downloads and replaces the app, no admin prompt. Click **Relaunch now** when it's done. |
| **Linux AppImage** | **Yes** — replaces the `.AppImage` in place. |
| **Raw binary** (downloaded exe/binary) | **Yes**, if the file is writable. |
| **Linux RPM (`dnf`)** | **Yes** — downloads the new `.rpm` and installs it with an **admin prompt** (`pkexec`), using `dnf` (or `rpm`). Needs PolicyKit (`pkexec`); without it, update with `dnf upgrade` instead. |
| **macOS** | **Yes** — replaces the app in place. Builds are **unsigned/un-notarized**, so macOS Gatekeeper may re-show its "can't be opened" warning after an update; see [Troubleshooting](troubleshooting.md#macos-malware--cant-be-opened-on-first-launch-only-option-is-trash). |

After **Download & install**, choose **Relaunch now** to relaunch into the new
version (or **Later** to restart yourself).

## Windows installer

The Windows release includes **`wazowski-<version>-windows-x86_64-setup.exe`** — a
per-user installer that adds a Start Menu (and optional desktop) shortcut and an
uninstaller, and installs to `%LOCALAPPDATA%\Programs\Wazowski` so updates need no
admin rights. The plain `…-windows-x86_64.exe` is still provided as a portable
build.

> Builds are **unsigned**, so Windows SmartScreen may warn ("Windows protected
> your PC") on first run of the installer and of each update — choose **More
> info → Run anyway**. Defender may also occasionally flag an unsigned update.
