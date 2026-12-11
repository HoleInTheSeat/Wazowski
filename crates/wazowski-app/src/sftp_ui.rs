//! The SFTP file browser panel shown beside an active SSH tab.
//!
//! Operations run on worker threads (SFTP calls block) and are polled each
//! frame, so the UI never stalls on the network.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use egui::{Context, RichText};
use wazowski_ssh::Sftp;

use crate::dialogs::Choice;
use crate::file_list::{self, Abilities, Entry, RowAct, Tool};
use crate::jobs::{Job, JobState};

/// Result of a background SFTP job.
enum JobOutcome {
    /// A directory listing for `cwd`.
    Listed { cwd: String, entries: Vec<Entry> },
    /// A file was downloaded to a temp path to be opened locally.
    Opened { remote: String, local: PathBuf },
    /// A mutating action finished; the browser should refresh.
    Acted,
    /// A read-only action finished; nothing to refresh.
    Noop,
}

/// A remote file downloaded to a temp path and opened locally, watched for edits.
struct OpenFile {
    remote: String,
    local: PathBuf,
    /// The temp file's modified time + size as of the last download/upload, to
    /// detect edits (either changing flags the file).
    seen: (Option<SystemTime>, u64),
    /// Set once a local edit is detected, until the user uploads or dismisses.
    changed: bool,
}

/// An action chosen from an opened-file's menu.
#[derive(Clone, Copy)]
enum RowItem {
    Upload,
    DeleteLocal,
    Close,
}

/// Renders the opened-file action menu (shared by left- and right-click),
/// returning the chosen item.
fn open_file_menu(ui: &mut egui::Ui, changed: bool) -> Option<RowItem> {
    let mut chosen = None;
    if ui.add_enabled(changed, egui::Button::new("Upload changes")).clicked() {
        chosen = Some(RowItem::Upload);
        ui.close();
    }
    if ui.button("Delete local copy").clicked() {
        chosen = Some(RowItem::DeleteLocal);
        ui.close();
    }
    if ui.button("Stop watching").clicked() {
        chosen = Some(RowItem::Close);
        ui.close();
    }
    chosen
}

/// A local file's (modified time, size), for change detection.
fn mtime(path: &std::path::Path) -> (Option<SystemTime>, u64) {
    match std::fs::metadata(path) {
        Ok(m) => (m.modified().ok(), m.len()),
        Err(_) => (None, 0),
    }
}

/// Browser state for one SSH session.
pub struct FileBrowser {
    sftp: Sftp,
    cwd: String,
    entries: Vec<Entry>,
    selected: Option<usize>,
    /// The last failure, shown under the toolbar until the next operation.
    error: Option<String>,
    job: Option<Job<Result<JobOutcome, String>>>,
    /// Set once the initial home-directory listing has been kicked off.
    started: bool,
    /// Inline "new folder" name input, shown when `Some`.
    new_folder: Option<String>,
    /// Temp directory holding files opened from this session (cleared on drop).
    temp_dir: PathBuf,
    /// Remote files opened locally, watched for edits.
    open_files: Vec<OpenFile>,
    /// When opened files were last checked for local edits (throttles the stat
    /// calls; the panel used to stat every file every frame).
    open_files_checked: Option<std::time::Instant>,
    /// Whether to periodically re-list the current directory.
    auto_refresh: bool,
    /// When the directory was last (auto-)refreshed.
    last_refresh: std::time::Instant,
    /// Inline "duplicate" prompt: (source name, new name) when active.
    duplicate: Option<(String, String)>,
    /// Quick-filter text; matching file names are highlighted (not hidden).
    highlight: String,
}

impl FileBrowser {
    pub fn new(sftp: Sftp) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let temp_dir = std::env::temp_dir().join(format!(
            "wazowski-sftp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        Self {
            sftp,
            cwd: ".".into(),
            entries: Vec::new(),
            selected: None,
            error: None,
            job: None,
            started: false,
            new_folder: None,
            temp_dir,
            open_files: Vec::new(),
            open_files_checked: None,
            auto_refresh: false,
            last_refresh: std::time::Instant::now(),
            duplicate: None,
            highlight: String::new(),
        }
    }

    /// Sets the quick-filter text used to highlight matching file names.
    pub fn set_highlight(&mut self, highlight: &str) {
        self.highlight = highlight.to_lowercase();
    }

    /// The current auto-refresh state (persisted per session by the app).
    pub fn auto_refresh(&self) -> bool {
        self.auto_refresh
    }

    pub fn set_auto_refresh(&mut self, on: bool) {
        self.auto_refresh = on;
    }

    /// Spawns a job that lists `path`, resolving it to an absolute path first.
    fn list(&mut self, path: String, ctx: &Context) {
        self.spawn(ctx, move |sftp| {
            let cwd = sftp.canonicalize(&path)?;
            let mut entries: Vec<Entry> = sftp.list_dir(&cwd)?.into_iter().map(Entry::from).collect();
            file_list::sort_entries(&mut entries);
            Ok(JobOutcome::Listed { cwd, entries })
        });
    }

    /// Spawns a background job running `f` against the SFTP session.
    fn spawn(
        &mut self,
        ctx: &Context,
        f: impl FnOnce(&Sftp) -> Result<JobOutcome, String> + Send + 'static,
    ) {
        let sftp = self.sftp.clone();
        // Wakes the UI when done, so nothing repaints while the transfer runs.
        self.job = Some(Job::spawn_waking(ctx, move || f(&sftp)));
        self.error = None;
    }

    fn busy(&self) -> bool {
        self.job.is_some()
    }

    /// Checks a running job for completion.
    fn poll(&mut self, ctx: &Context) {
        let Some(job) = &self.job else { return };
        match job.check() {
            JobState::Pending => {}
            JobState::Done(Ok(JobOutcome::Listed { cwd, entries })) => {
                self.cwd = cwd;
                self.entries = entries;
                self.selected = None;
                self.job = None;
                self.last_refresh = std::time::Instant::now();
            }
            JobState::Done(Ok(JobOutcome::Opened { remote, local })) => {
                self.job = None;
                match open::that(&local) {
                    Ok(()) => self.track_open(remote, local),
                    Err(e) => self.error = Some(format!("could not open the file: {e}")),
                }
            }
            JobState::Done(Ok(JobOutcome::Acted)) => {
                self.job = None;
                self.refresh(ctx);
            }
            JobState::Done(Ok(JobOutcome::Noop)) => {
                self.job = None;
            }
            JobState::Done(Err(e)) => {
                self.error = Some(e);
                self.job = None;
            }
            JobState::Lost => {
                self.error = Some("the operation did not complete".into());
                self.job = None;
            }
        }
    }

    fn refresh(&mut self, ctx: &Context) {
        let cwd = self.cwd.clone();
        self.list(cwd, ctx);
    }

    /// Renders the panel.
    /// Renders the browser and returns the natural width (points) of its file
    /// list, so the containing pane can auto-size to it.
    pub fn ui(&mut self, ui: &mut egui::Ui, ctx: &Context) -> f32 {
        if !self.started {
            self.started = true;
            self.list(".".into(), ctx);
        }
        self.poll(ctx);

        // Auto-refresh the listing periodically. This runs only while the panel
        // is drawn, so it naturally pauses on tabs the user isn't viewing.
        const AUTO_REFRESH_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
        if self.auto_refresh && !self.busy() && self.last_refresh.elapsed() >= AUTO_REFRESH_EVERY {
            self.refresh(ctx);
        }
        if self.auto_refresh {
            ctx.request_repaint_after(AUTO_REFRESH_EVERY);
        }

        ui.add_space(4.0);
        ui.heading("Files");
        let selected_file = self.selected.and_then(|i| self.entries.get(i)).filter(|e| !e.is_dir);
        let can_download = selected_file.is_some();
        let selected_name = selected_file.map(|e| e.name.clone());
        match file_list::toolbar(ui, self.busy(), self.cwd != "/", can_download) {
            Some(Tool::Up) => self.go_up(ctx),
            Some(Tool::Refresh) => self.refresh(ctx),
            Some(Tool::Upload) => self.upload(ctx),
            Some(Tool::Download) => {
                if let Some(name) = selected_name {
                    self.download(&name, ctx);
                }
            }
            Some(Tool::NewFolder) => self.new_folder = Some(String::new()),
            None => {}
        }
        ui.checkbox(&mut self.auto_refresh, "Auto-refresh")
            .on_hover_text("Periodically re-list this directory (only while this tab is visible)");

        ui.add_space(2.0);
        ui.label(RichText::new(&self.cwd).monospace().weak());

        if let Some(name) = &mut self.new_folder {
            match file_list::inline_prompt(ui, "New folder:", name, "Create") {
                Choice::Open => {}
                Choice::Cancel => self.new_folder = None,
                Choice::Ok => self.create_folder(ctx),
            }
        }
        if let Some((_, new_name)) = &mut self.duplicate {
            match file_list::inline_prompt(ui, "Duplicate as:", new_name, "Copy") {
                Choice::Open => {}
                Choice::Cancel => self.duplicate = None,
                Choice::Ok => self.do_duplicate(ctx),
            }
        }
        file_list::error_line(ui, self.error.as_deref());
        ui.separator();

        // Watch opened files for local edits, and keep polling while any are open.
        self.watch_open_files();
        if !self.open_files.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
            // The opened-files list lives in a bottom strip so it stays visible
            // regardless of how long the file list is.
            egui::Panel::bottom("sftp-bottom").show(ui, |ui| self.open_files_panel(ui, ctx));
        }

        let abilities = Abilities { open_files: true, duplicate: true };
        let (act, width) =
            file_list::entry_list(ui, &self.entries, &mut self.selected, &self.highlight, abilities);
        match act {
            Some(RowAct::Open(name)) => {
                let is_dir = self.entries.iter().any(|e| e.name == name && e.is_dir);
                if is_dir {
                    self.list(join(&self.cwd, &name), ctx);
                } else {
                    self.open_file(&name, ctx);
                }
            }
            Some(RowAct::Download(name)) => self.download(&name, ctx),
            Some(RowAct::Duplicate(name)) => self.duplicate = Some((name.clone(), name)),
            Some(RowAct::Delete(name, is_dir)) => self.delete(&name, is_dir, ctx),
            None => {}
        }
        width
    }

    fn go_up(&mut self, ctx: &Context) {
        let parent = parent_dir(&self.cwd);
        self.list(parent, ctx);
    }

    fn upload(&mut self, ctx: &Context) {
        let Some(local) = rfd::FileDialog::new().pick_file() else { return };
        let name = local
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "upload".into());
        let remote = join(&self.cwd, &name);
        self.spawn(ctx, move |sftp| {
            sftp.upload(local, &remote)?;
            Ok(JobOutcome::Acted)
        });
    }

    fn download(&mut self, name: &str, ctx: &Context) {
        let Some(local) = rfd::FileDialog::new().set_file_name(name).save_file() else { return };
        let remote = join(&self.cwd, name);
        self.spawn(ctx, move |sftp| {
            sftp.download(&remote, local)?;
            Ok(JobOutcome::Noop)
        });
    }

    /// Downloads a file into the temp dir and opens it with the host's default app.
    fn open_file(&mut self, name: &str, ctx: &Context) {
        if std::fs::create_dir_all(&self.temp_dir).is_err() {
            self.error = Some("could not create a temp directory".into());
            return;
        }
        let remote = join(&self.cwd, name);
        let local = self.temp_dir.join(name);
        let (remote_job, local_job) = (remote.clone(), local.clone());
        self.spawn(ctx, move |sftp| {
            sftp.download(&remote_job, local_job.clone())?;
            Ok(JobOutcome::Opened { remote: remote_job, local: local_job })
        });
    }

    /// Records a freshly opened file so later local edits can be detected.
    fn track_open(&mut self, remote: String, local: PathBuf) {
        let seen = mtime(&local);
        if let Some(f) = self.open_files.iter_mut().find(|f| f.remote == remote) {
            f.local = local;
            f.seen = seen;
            f.changed = false;
        } else {
            self.open_files.push(OpenFile { remote, local, seen, changed: false });
        }
    }

    /// Flags any opened file whose temp copy has changed (mtime or size) since
    /// last seen.
    fn watch_open_files(&mut self) {
        if self.open_files_checked.is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(500)) {
            return;
        }
        self.open_files_checked = Some(std::time::Instant::now());
        for f in &mut self.open_files {
            if f.changed {
                continue;
            }
            let now = mtime(&f.local);
            // Only flag once the file still exists (an atomic save may briefly
            // remove it) and something differs.
            if now.0.is_some() && now != f.seen {
                f.changed = true;
            }
        }
    }

    /// Lists files opened locally from this session. Right-click a file to
    /// upload edits back, delete its temp copy, or stop watching it. The header
    /// button deletes the whole temp directory.
    fn open_files_panel(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        if self.open_files.is_empty() {
            return;
        }
        enum Act {
            Upload(usize),
            DeleteLocal(usize),
            Close(usize),
            DeleteAll,
        }
        let mut act = None;
        let map = |item: RowItem, i: usize| match item {
            RowItem::Upload => Act::Upload(i),
            RowItem::DeleteLocal => Act::DeleteLocal(i),
            RowItem::Close => Act::Close(i),
        };
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Opened files").strong());
            if ui
                .button("🗑")
                .on_hover_text("Delete all downloaded temp files for this session")
                .clicked()
            {
                act = Some(Act::DeleteAll);
            }
        });
        for (i, f) in self.open_files.iter().enumerate() {
            let name = f.remote.rsplit('/').next().unwrap_or(&f.remote);
            let label = if f.changed {
                RichText::new(format!("✎ {name}")).color(ui.visuals().warn_fg_color)
            } else {
                RichText::new(format!("📄 {name}"))
            };
            let changed = f.changed;
            // Left-click opens the actions menu. Scope the id per row so files with
            // the same name don't collide ("second use of widget id").
            ui.push_id(i, |ui| {
                let mb = ui.menu_button(label, |ui| open_file_menu(ui, changed));
                mb.response.on_hover_text("Click for actions (upload, delete, stop watching)");
                if let Some(item) = mb.inner.flatten() {
                    act = Some(map(item, i));
                }
            });
        }
        match act {
            Some(Act::Upload(i)) => {
                let (remote, local) =
                    (self.open_files[i].remote.clone(), self.open_files[i].local.clone());
                self.open_files[i].seen = mtime(&local);
                self.open_files[i].changed = false;
                self.spawn(ctx, move |sftp| {
                    sftp.upload(local, &remote)?;
                    Ok(JobOutcome::Noop)
                });
            }
            Some(Act::DeleteLocal(i)) => {
                let _ = std::fs::remove_file(&self.open_files[i].local);
                self.open_files.remove(i);
            }
            Some(Act::Close(i)) => {
                self.open_files.remove(i);
            }
            Some(Act::DeleteAll) => {
                let _ = std::fs::remove_dir_all(&self.temp_dir);
                self.open_files.clear();
            }
            None => {}
        }
    }

    fn delete(&mut self, name: &str, is_dir: bool, ctx: &Context) {
        let remote = join(&self.cwd, name);
        self.spawn(ctx, move |sftp| {
            sftp.remove(&remote, is_dir)?;
            Ok(JobOutcome::Acted)
        });
    }

    /// Copies the selected remote file to a new name in the current directory.
    fn do_duplicate(&mut self, ctx: &Context) {
        let Some((src, new_name)) = self.duplicate.take() else { return };
        let new_name = new_name.trim().to_owned();
        if new_name.is_empty() || new_name == src {
            return;
        }
        let from = join(&self.cwd, &src);
        let to = join(&self.cwd, &new_name);
        self.spawn(ctx, move |sftp| {
            sftp.copy(&from, &to)?;
            Ok(JobOutcome::Acted)
        });
    }

    fn create_folder(&mut self, ctx: &Context) {
        let Some(name) = self.new_folder.take() else { return };
        let name = name.trim().to_owned();
        if name.is_empty() {
            return;
        }
        let remote = join(&self.cwd, &name);
        self.spawn(ctx, move |sftp| {
            sftp.mkdir(&remote)?;
            Ok(JobOutcome::Acted)
        });
    }
}

impl Drop for FileBrowser {
    fn drop(&mut self) {
        // Clear temp files opened from this session when the tab/program closes.
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

/// Joins a POSIX directory and a name (SFTP paths are always `/`-separated).
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir == "/" {
        format!("/{name}")
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// The parent of a POSIX path, or `/` at the root.
fn parent_dir(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => "/".into(),
        Some((parent, _)) => parent.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_helpers() {
        assert_eq!(join("/home/u", "f"), "/home/u/f");
        assert_eq!(join("/", "f"), "/f");
        assert_eq!(join("", "f"), "/f");
        assert_eq!(parent_dir("/home/u/x"), "/home/u");
        assert_eq!(parent_dir("/home"), "/");
        assert_eq!(parent_dir("/"), "/");
    }
}
