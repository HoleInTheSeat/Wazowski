//! SMB file browser for RDP sessions: browses `\\host\C$` via the system
//! `smbclient`, using the session's saved credentials. The password is fed to
//! `smbclient` on stdin (never on the command line), matching how the RDP/VNC
//! clients receive it. Operations run on worker threads and are polled per frame.

use std::process::Command;
use std::sync::{Arc, LazyLock};

use egui::{Context, RichText};
use regex::Regex;

use crate::dialogs::Choice;
use crate::file_list::{self, Abilities, Entry, RowAct, Tool};
use crate::jobs::{Job, JobState};

/// Connection parameters (cloned into worker threads).
#[derive(Clone)]
struct SmbConn {
    host: String,
    share: String,
    user: String,
    password: Arc<String>,
    domain: String,
}

/// Result of a background smbclient job.
enum Outcome {
    Listed { path: String, entries: Vec<Entry> },
    /// A mutating action finished; re-list the current directory.
    Acted,
    /// A read-only action finished; nothing to refresh.
    Noop,
}

/// SMB browser state for one RDP session.
pub struct SmbBrowser {
    conn: SmbConn,
    /// Current directory within the share, backslash-separated; empty = root.
    cwd: String,
    entries: Vec<Entry>,
    selected: Option<usize>,
    error: Option<String>,
    job: Option<Job<Result<Outcome, String>>>,
    started: bool,
    new_folder: Option<String>,
    highlight: String,
}

impl SmbBrowser {
    /// `user`/`password`/`domain` come from the RDP session; `host` is its host.
    pub fn new(host: &str, user: &str, password: &str, domain: &str) -> Self {
        Self {
            conn: SmbConn {
                host: host.trim().to_owned(),
                share: "C$".to_owned(),
                user: user.trim().to_owned(),
                password: Arc::new(password.to_owned()),
                domain: domain.trim().to_owned(),
            },
            cwd: String::new(),
            entries: Vec::new(),
            selected: None,
            error: None,
            job: None,
            started: false,
            new_folder: None,
            highlight: String::new(),
        }
    }

    /// The `\\host\share` path, for the panel heading.
    pub fn location(&self) -> String {
        format!("\\\\{}\\{}", self.conn.host, self.conn.share)
    }

    pub fn set_highlight(&mut self, highlight: &str) {
        self.highlight = highlight.to_lowercase();
    }

    fn busy(&self) -> bool {
        self.job.is_some()
    }

    /// Spawns a background smbclient job.
    fn spawn(
        &mut self,
        ctx: &Context,
        f: impl FnOnce(&SmbConn) -> Result<Outcome, String> + Send + 'static,
    ) {
        let conn = self.conn.clone();
        // Wakes the UI when done, so nothing repaints while smbclient runs.
        self.job = Some(Job::spawn_waking(ctx, move || f(&conn)));
        self.error = None;
    }

    /// Lists `path` (backslash-separated, relative to the share root).
    fn list(&mut self, path: String, ctx: &Context) {
        self.spawn(ctx, move |conn| {
            let mut entries = smb_list(conn, &path)?;
            file_list::sort_entries(&mut entries);
            Ok(Outcome::Listed { path, entries })
        });
    }

    fn poll(&mut self, ctx: &Context) {
        let Some(job) = &self.job else { return };
        match job.check() {
            JobState::Pending => {}
            JobState::Done(result) => {
                self.job = None;
                match result {
                    Ok(Outcome::Listed { path, entries }) => {
                        self.cwd = path;
                        self.entries = entries;
                        self.selected = None;
                    }
                    Ok(Outcome::Acted) => {
                        let cwd = self.cwd.clone();
                        self.list(cwd, ctx);
                    }
                    Ok(Outcome::Noop) => {}
                    Err(e) => self.error = Some(e),
                }
            }
            JobState::Lost => {
                self.job = None;
                self.error = Some("the operation did not complete".into());
            }
        }
    }

    /// Renders the browser and returns the natural width (points) of its file
    /// list, so the containing pane can auto-size to it.
    pub fn ui(&mut self, ui: &mut egui::Ui, ctx: &Context) -> f32 {
        self.poll(ctx);
        if !self.started {
            self.started = true;
            self.list(String::new(), ctx);
        }

        let selected_file = self.selected.and_then(|i| self.entries.get(i)).filter(|e| !e.is_dir);
        let can_download = selected_file.is_some();
        let selected_name = selected_file.map(|e| e.name.clone());
        match file_list::toolbar(ui, self.busy(), !self.cwd.is_empty(), can_download) {
            Some(Tool::Up) => {
                let parent = parent_path(&self.cwd);
                self.list(parent, ctx);
            }
            Some(Tool::Refresh) => {
                let cwd = self.cwd.clone();
                self.list(cwd, ctx);
            }
            Some(Tool::Upload) => self.upload(ctx),
            Some(Tool::Download) => {
                if let Some(name) = selected_name {
                    self.download(&name, ctx);
                }
            }
            Some(Tool::NewFolder) => self.new_folder = Some(String::new()),
            None => {}
        }
        ui.label(RichText::new(format!("\\{}", self.cwd)).monospace().weak());

        if let Some(name) = &mut self.new_folder {
            match file_list::inline_prompt(ui, "New folder:", name, "Create") {
                Choice::Open => {}
                Choice::Cancel => self.new_folder = None,
                Choice::Ok => {
                    let name = self.new_folder.take().unwrap_or_default();
                    if !name.trim().is_empty() {
                        let cwd = self.cwd.clone();
                        self.spawn(ctx, move |conn| {
                            smb_run(conn, &format!("{}mkdir \"{}\"", cd_cmd(&cwd), name.trim()))?;
                            Ok(Outcome::Acted)
                        });
                    }
                }
            }
        }
        file_list::error_line(ui, self.error.as_deref());
        ui.separator();

        let abilities = Abilities { open_files: false, duplicate: false };
        let (act, width) =
            file_list::entry_list(ui, &self.entries, &mut self.selected, &self.highlight, abilities);
        match act {
            Some(RowAct::Open(name)) => {
                let path = join_path(&self.cwd, &name);
                self.list(path, ctx);
            }
            Some(RowAct::Download(name)) => self.download(&name, ctx),
            Some(RowAct::Delete(name, is_dir)) => {
                let cwd = self.cwd.clone();
                self.spawn(ctx, move |conn| {
                    let verb = if is_dir { "rmdir" } else { "del" };
                    smb_run(conn, &format!("{}{verb} \"{}\"", cd_cmd(&cwd), name))?;
                    Ok(Outcome::Acted)
                });
            }
            // Not offered for SMB (no `abilities.duplicate`).
            Some(RowAct::Duplicate(_)) | None => {}
        }
        width
    }

    /// Downloads `name` from the current directory to a user-chosen path.
    fn download(&mut self, name: &str, ctx: &Context) {
        let Some(local) = rfd::FileDialog::new().set_file_name(name).save_file() else {
            return;
        };
        let cwd = self.cwd.clone();
        let name = name.to_owned();
        self.spawn(ctx, move |conn| {
            let local = local.to_string_lossy().replace('"', "");
            smb_run(conn, &format!("{}get \"{}\" \"{}\"", cd_cmd(&cwd), name, local))?;
            Ok(Outcome::Noop)
        });
    }

    /// Uploads a user-chosen local file into the current directory.
    fn upload(&mut self, ctx: &Context) {
        let Some(local) = rfd::FileDialog::new().pick_file() else {
            return;
        };
        let name =
            local.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "upload".into());
        let cwd = self.cwd.clone();
        self.spawn(ctx, move |conn| {
            let path = local.to_string_lossy().replace('"', "");
            smb_run(conn, &format!("{}put \"{}\" \"{}\"", cd_cmd(&cwd), path, name))?;
            Ok(Outcome::Acted)
        });
    }
}

/// `cd "\path"; ` prefix for a smbclient command sequence (empty cwd → root).
fn cd_cmd(cwd: &str) -> String {
    if cwd.is_empty() { "cd \"\\\"; ".to_owned() } else { format!("cd \"\\{cwd}\"; ") }
}

/// Joins a backslash cwd with a child name.
fn join_path(cwd: &str, name: &str) -> String {
    if cwd.is_empty() { name.to_owned() } else { format!("{cwd}\\{name}") }
}

/// The parent of a backslash path (empty for a top-level entry).
fn parent_path(cwd: &str) -> String {
    match cwd.rfind('\\') {
        Some(i) => cwd[..i].to_owned(),
        None => String::new(),
    }
}

/// Runs `smbclient //host/share -c <commands>`, feeding the password on stdin.
fn smb_run(conn: &SmbConn, commands: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;
    let unc = format!("//{}/{}", conn.host, conn.share);
    let mut cmd = Command::new("smbclient");
    cmd.arg(&unc).arg("-U").arg(&conn.user);
    if !conn.domain.is_empty() {
        cmd.arg("-W").arg(&conn.domain);
    }
    cmd.arg("-c").arg(commands);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    wazowski_core::process::hide_console(&mut cmd);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Could not run smbclient (is Samba's client installed?): {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{}", conn.password);
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = if !stderr.trim().is_empty() { stderr.trim() } else { stdout.trim() };
        Err(if msg.is_empty() { "smbclient failed".to_owned() } else { msg.to_owned() })
    }
}

/// Lists a directory and parses smbclient's `ls` output.
fn smb_list(conn: &SmbConn, cwd: &str) -> Result<Vec<Entry>, String> {
    let out = smb_run(conn, &format!("{}ls", cd_cmd(cwd)))?;
    Ok(parse_ls(&out))
}

/// Parses `smbclient` `ls` output lines into entries (skips `.`/`..` and the
/// trailing "blocks available" summary).
fn parse_ls(output: &str) -> Vec<Entry> {
    // `  NAME   FLAGS   SIZE   Www Mmm dd hh:mm:ss yyyy`
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s+(.+?)\s+([DAHSRN]+)\s+(\d+)\s+\w{3}\s+\w{3}\s+.+$").expect("valid regex")
    });
    let mut entries = Vec::new();
    for line in output.lines() {
        let Some(caps) = RE.captures(line) else { continue };
        let name = caps[1].to_owned();
        if name == "." || name == ".." {
            continue;
        }
        let flags = &caps[2];
        let size = caps[3].parse().unwrap_or(0);
        entries.push(Entry { name, is_dir: flags.contains('D'), size });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ls_entries() {
        let out = "\
  .                                   D        0  Mon Jan  1 00:00:00 2024
  ..                                  D        0  Mon Jan  1 00:00:00 2024
  Program Files                      DR        0  Wed Nov 20 10:00:00 2024
  pagefile.sys                      AHS 2147483648  Wed Nov 20 10:00:00 2024
  setup.log                           A     1234  Wed Nov 20 10:00:00 2024

		123456 blocks of size 4096. 7890 blocks available
";
        let entries = parse_ls(out);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Program Files", "pagefile.sys", "setup.log"]);
        assert!(entries[0].is_dir);
        assert!(!entries[2].is_dir);
        assert_eq!(entries[2].size, 1234);
    }

    #[test]
    fn paths_join_and_pop() {
        assert_eq!(join_path("", "Windows"), "Windows");
        assert_eq!(join_path("Windows", "System32"), "Windows\\System32");
        assert_eq!(parent_path("Windows\\System32"), "Windows");
        assert_eq!(parent_path("Windows"), "");
        assert_eq!(cd_cmd(""), "cd \"\\\"; ");
        assert_eq!(cd_cmd("Windows"), "cd \"\\Windows\"; ");
    }
}
