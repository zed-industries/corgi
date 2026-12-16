//! Arbitration and process cleanup for actions racing a verified remote result.
//!
//! The executing worker owns installation of a remote winner, so publication
//! cannot overlap local ingestion. Pipelined producers commit local before
//! publishing metadata, so a remote winner can supersede them only before any
//! consumer observes their `.rmeta`.

use super::remote_cache::Record;
use crate::report::RemoteDownload;
use anyhow::{Context, Result};
use std::{fs, path::Path, process::Command, sync::Mutex, time::Duration};

#[derive(Default)]
pub(super) struct Race {
    state: Mutex<State>,
}

#[derive(Default)]
enum State {
    #[default]
    Open,
    Local,
    Remote(Box<(Record, RemoteDownload)>),
}

impl Race {
    pub(super) fn offer(
        &self,
        record: Record,
        download: RemoteDownload,
    ) -> Result<(), Box<(Record, RemoteDownload)>> {
        let remote = Box::new((record, download));
        let mut state = self.state.lock().unwrap();
        if !matches!(*state, State::Open) {
            return Err(remote);
        }
        *state = State::Remote(remote);
        Ok(())
    }

    pub(super) fn check(&self) -> Result<()> {
        if matches!(*self.state.lock().unwrap(), State::Remote(_)) {
            return Err(Superseded.into());
        }
        Ok(())
    }

    /// Seal local publication before writing any shared action or artifact state.
    pub(super) fn commit_local(&self) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if matches!(*state, State::Remote(_)) {
            return Err(Superseded.into());
        }
        *state = State::Local;
        Ok(())
    }

    pub(super) fn is_local(&self) -> bool {
        matches!(*self.state.lock().unwrap(), State::Local)
    }

    pub(super) fn finish(&self) -> Option<(Record, RemoteDownload)> {
        match std::mem::replace(&mut *self.state.lock().unwrap(), State::Local) {
            State::Remote(remote) => Some(*remote),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct Superseded;

impl std::fmt::Display for Superseded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("compiler superseded by verified remote result")
    }
}

impl std::error::Error for Superseded {}

#[derive(Debug)]
pub(super) struct NotNeeded;

impl std::fmt::Display for NotNeeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("action no longer needed")
    }
}

impl std::error::Error for NotNeeded {}

#[derive(Debug)]
pub(super) struct TeardownFailed;

impl std::fmt::Display for TeardownFailed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("could not stop and reap losing compiler")
    }
}

pub(super) struct Staging(pub Vec<std::path::PathBuf>);

impl Drop for Staging {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

/// A helper owns any blocking read: `available` is only a hint, and another
/// compiler (or the child itself) can take the token before we do.
struct TokenRequest {
    helper: jobserver::HelperThread,
    receiver: std::sync::mpsc::Receiver<std::io::Result<jobserver::Acquired>>,
    pending: bool,
}

impl TokenRequest {
    fn new(server: &jobserver::Client) -> Result<Self> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let helper = server.clone().into_helper_thread(move |permit| {
            let _ = sender.send(permit);
        })?;
        Ok(Self {
            helper,
            receiver,
            pending: false,
        })
    }

    fn request(&mut self) {
        if !self.pending {
            self.helper.request_token();
            self.pending = true;
        }
    }

    fn take(&mut self, timeout: Duration) -> Result<Option<jobserver::Acquired>> {
        if !self.pending {
            return Ok(None);
        }
        match self.receiver.recv_timeout(timeout) {
            Ok(permit) => {
                self.pending = false;
                Ok(Some(permit?))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(error) => Err(error).context("acquiring compiler capacity"),
        }
    }
}

/// A killed compiler can't return jobserver tokens. Back every extra token
/// in its private pipe with a global permit owned here until the child is
/// reaped or we successfully take the token back out of the pipe.
struct CodegenLoans {
    private: jobserver::Client,
    permits: Vec<jobserver::Acquired>,
    reclaim: TokenRequest,
}

impl CodegenLoans {
    fn new() -> Result<Self> {
        let private = jobserver::Client::new(0)?;
        Ok(Self {
            reclaim: TokenRequest::new(&private)?,
            private,
            permits: Vec::new(),
        })
    }

    fn rebalance(&mut self, global: &jobserver::Client, borrow: &mut TokenRequest) -> Result<()> {
        if let Some(token) = self.reclaim.take(Duration::ZERO)? {
            token.drop_without_releasing();
            self.permits
                .pop()
                .context("unbacked private jobserver token")?;
        }
        // Offer one spare at a time. A busy compiler can consume it and ask
        // for more, but a single-threaded compile cannot drain the jobserver.
        let idle = self.private.available()?;
        let spare = global.available()?;
        if let Some(permit) = borrow.take(Duration::ZERO)? {
            if idle == 0 {
                self.private.release_raw()?;
                self.permits.push(permit);
                return Ok(());
            }
        }
        if idle == 0 && spare > 0 {
            borrow.request();
        } else if !self.permits.is_empty() && (idle > 1 || (idle == 1 && spare == 0)) {
            self.reclaim.request();
        }
        Ok(())
    }
}

pub(super) fn run(
    command: &mut Command,
    jobserver: &jobserver::Client,
    mut check_cancelled: impl FnMut() -> Result<()>,
    stderr_path: &Path,
) -> Result<(bool, String)> {
    let mut borrow = TokenRequest::new(jobserver)?;
    borrow.request();
    let _implicit = loop {
        check_cancelled()?;
        if let Some(permit) = borrow.take(Duration::from_millis(10))? {
            break permit;
        }
    };
    let mut loans = CodegenLoans::new()?;
    loans.private.configure(command);
    check_cancelled()?;
    // File-backed stderr avoids a pipe reader keeping cancellation blocked.
    command.stderr(fs::File::create(stderr_path)?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().context("spawning cancellable compiler")?;
    let result: Result<bool> = (|| loop {
        check_cancelled()?;
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        loans.rebalance(jobserver, &mut borrow)?;
        std::thread::sleep(Duration::from_millis(10));
    })();
    if result.is_err() {
        // Kill the group as well as rustc: a linker must not keep writing into
        // staging after the worker begins cleanup or installs the winner.
        #[cfg(unix)]
        {
            let pgid = -(child.id() as i32);
            let result = unsafe { libc::kill(pgid, libc::SIGKILL) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EPERM) {
                    // macOS returns EPERM when every process in the group is exiting
                    // or already a zombie (even before wait4(WNOHANG) sees the exit).
                    // Kill and reap the leader, then verify no group member remains.
                    let _ = child.kill();
                    child.wait().context(TeardownFailed)?;
                    let retry = unsafe { libc::kill(pgid, libc::SIGKILL) };
                    if retry != 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
                    {
                        return Err(error).context(TeardownFailed);
                    }
                } else if error.raw_os_error() != Some(libc::ESRCH) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error).context(TeardownFailed);
                }
            }
        }
        #[cfg(not(unix))]
        child.kill().context(TeardownFailed)?;
        child.wait().context(TeardownFailed)?;
    }
    let success = result?;
    Ok((
        success,
        String::from_utf8_lossy(&fs::read(stderr_path)?).into_owned(),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn running_compiler_can_borrow_and_return_later_capacity() {
        let directory = std::env::temp_dir().join(format!("corgi-loans-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let _cleanup = Staging(vec![directory.clone()]);
        let global = jobserver::Client::new(2).unwrap();
        let mut other_job = Some(global.acquire().unwrap());
        let mut waiting_job = TokenRequest::new(&global).unwrap();
        let mut next_job = None;
        let mut command = Command::new("python3");
        command
            .arg("-c")
            .arg(
                r#"
import os, re, sys, time
from pathlib import Path
root = Path(sys.argv[1])
r, w = map(int, re.search(r"--jobserver-auth=(\d+),(\d+)", os.environ["CARGO_MAKEFLAGS"]).groups())
(root / "started").touch()
token = os.read(r, 1)
assert token
os.write(w, token)
(root / "returned").touch()
while not (root / "finish").exists():
    time.sleep(0.01)
"#,
            )
            .arg(&directory);
        let start = Instant::now();
        let (success, stderr) = run(
            &mut command,
            &global,
            || {
                anyhow::ensure!(start.elapsed() < Duration::from_secs(5), "token stalled");
                if directory.join("started").exists() {
                    other_job.take();
                }
                if next_job.is_none() && directory.join("returned").exists() {
                    waiting_job.request();
                    next_job = waiting_job.take(Duration::ZERO)?;
                    if next_job.is_some() {
                        fs::write(directory.join("finish"), "")?;
                    }
                }
                Ok(())
            },
            &directory.join("stderr"),
        )
        .unwrap();
        assert!(success, "{stderr}");
        assert_eq!(global.available().unwrap(), 1);
        drop(next_job);
        assert_eq!(global.available().unwrap(), 2);
    }

    #[test]
    fn cancellation_reaps_process_group_and_restores_borrowed_tokens() {
        let directory = std::env::temp_dir().join(format!("corgi-race-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let _cleanup = Staging(vec![directory.clone()]);
        let marker = directory.join("child");
        let jobserver = jobserver::Client::new(3).unwrap();
        let mut command = Command::new("python3");
        command
            .arg("-c")
            .arg(
                r#"
import os, re, subprocess, sys, time
read_fd = int(re.search(r"--jobserver-auth=(\d+),", os.environ["CARGO_MAKEFLAGS"])[1])
# Deliberately strand rustc's extra codegen tokens when killed.
for _ in range(2):
    assert len(os.read(read_fd, 1)) == 1
child = subprocess.Popen(["sleep", "60"])
open(sys.argv[1], "w").write(str(child.pid))
time.sleep(60)
"#,
            )
            .arg(&marker);
        let start = Instant::now();
        let error = run(
            &mut command,
            &jobserver,
            || {
                anyhow::ensure!(
                    start.elapsed() < Duration::from_secs(5),
                    "child did not start"
                );
                if marker.exists() {
                    Err(Superseded.into())
                } else {
                    Ok(())
                }
            },
            &directory.join("stderr"),
        )
        .unwrap_err();
        assert!(error.is::<Superseded>(), "{error:#}");
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(jobserver.available().unwrap(), 3);
        let pid = fs::read_to_string(marker).unwrap();
        // Orphans may briefly remain as zombies until the OS reaps them.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let output = Command::new("ps")
                .args(["-p", &pid, "-o", "stat="])
                .output()
                .unwrap();
            let state = String::from_utf8_lossy(&output.stdout);
            if state.trim().is_empty() || state.trim().starts_with('Z') {
                break;
            }
            assert!(Instant::now() < deadline, "descendant survived: {state}");
            std::thread::sleep(Duration::from_millis(10));
        }

        // Cancellation can arrive after exit but before the compiler is reaped.
        let marker = directory.join("exited-pid");
        let stderr = directory.join("exited-stderr");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "echo $$ > \"$1\"", "exited-compiler"])
            .arg(&marker);
        let error = run(
            &mut command,
            &jobserver,
            || {
                if !stderr.exists() {
                    return Ok(());
                }
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    if let Ok(pid) = fs::read_to_string(&marker) {
                        if !pid.trim().is_empty() {
                            let output = Command::new("ps")
                                .args(["-p", pid.trim(), "-o", "stat="])
                                .output()?;
                            if String::from_utf8_lossy(&output.stdout)
                                .trim()
                                .starts_with('Z')
                            {
                                return Err(Superseded.into());
                            }
                        }
                    }
                    anyhow::ensure!(Instant::now() < deadline, "compiler did not exit");
                    std::thread::sleep(Duration::from_millis(10));
                }
            },
            &stderr,
        )
        .unwrap_err();
        assert!(error.is::<Superseded>(), "{error:#}");
        assert_eq!(jobserver.available().unwrap(), 3);
    }
}
