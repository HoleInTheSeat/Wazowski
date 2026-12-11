//! One-shot background jobs whose single result is polled from the UI thread.
//!
//! Every "run this off the UI thread, then pick up the answer" in the app goes
//! through [`Job`]: network tools, SFTP/SMB browsing, update checks, shared-source
//! fetches, admin installs, tmux and serial scans.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

/// A running one-shot job. Dropping it detaches the worker (its result is
/// discarded when it finishes).
pub struct Job<T> {
    rx: Receiver<T>,
}

/// What [`Job::check`] found.
pub enum JobState<T> {
    /// Still running.
    Pending,
    /// Finished with this result.
    Done(T),
    /// The worker stopped without a result (it panicked).
    Lost,
}

impl<T: Send + 'static> Job<T> {
    /// Runs `f` on a worker thread.
    pub fn spawn(f: impl FnOnce() -> T + Send + 'static) -> Self {
        Self::spawn_inner(f, None)
    }

    /// Runs `f` on a worker thread and repaints the UI as soon as it finishes,
    /// so the caller needn't keep repainting while it waits.
    pub fn spawn_waking(ctx: &egui::Context, f: impl FnOnce() -> T + Send + 'static) -> Self {
        Self::spawn_inner(f, Some(ctx.clone()))
    }

    fn spawn_inner(f: impl FnOnce() -> T + Send + 'static, ctx: Option<egui::Context>) -> Self {
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name("wz-job".into())
            .spawn(move || {
                // Send first so the repaint finds the result waiting.
                let _ = tx.send(f());
                if let Some(ctx) = ctx {
                    ctx.request_repaint();
                }
            })
            .expect("spawning a thread should not fail");
        Self { rx }
    }
}

impl<T> Job<T> {
    /// The result once the job finishes, else `None` (also `None` forever if the
    /// worker panicked — use [`check`](Self::check) to tell those apart).
    pub fn poll(&self) -> Option<T> {
        self.rx.try_recv().ok()
    }

    /// Like [`poll`](Self::poll), but reports a worker that died without a result.
    pub fn check(&self) -> JobState<T> {
        match self.rx.try_recv() {
            Ok(value) => JobState::Done(value),
            Err(TryRecvError::Empty) => JobState::Pending,
            Err(TryRecvError::Disconnected) => JobState::Lost,
        }
    }
}

/// Shorthand for [`Job::spawn`].
pub fn spawn_job<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Job<T> {
    Job::spawn(f)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn wait<T>(job: &Job<T>) -> JobState<T> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match job.check() {
                JobState::Pending if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                other => return other,
            }
        }
    }

    #[test]
    fn delivers_the_result_once() {
        let job = spawn_job(|| 42);
        assert!(matches!(wait(&job), JobState::Done(42)));
        // Taken; a second check sees the worker gone.
        assert!(matches!(job.check(), JobState::Lost));
    }

    #[test]
    fn reports_a_panicked_worker() {
        let job: Job<()> = spawn_job(|| panic!("boom"));
        assert!(matches!(wait(&job), JobState::Lost));
    }

    #[test]
    fn waking_job_requests_a_repaint() {
        let ctx = egui::Context::default();
        let job = Job::spawn_waking(&ctx, || "done");
        assert!(matches!(wait(&job), JobState::Done("done")));
    }
}
