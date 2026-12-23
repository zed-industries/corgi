//! The libtest executor shared by local builds and standalone shard runners.
use anyhow::{bail, Context, Result};
use regex::RegexSet;
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

mod archive;
pub use archive::*;

pub struct TestHarness {
    pub name: String,
    pub path: PathBuf,
    pub cwd: PathBuf,
    pub binary_environment: Vec<(String, String)>,
}

impl TestHarness {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.path);
        command
            .current_dir(&self.cwd)
            .envs(self.binary_environment.iter().cloned());
        command
    }

    fn list(&self, ignored: bool) -> Result<BTreeSet<String>> {
        let mut command = self.command();
        command.args(["--list", "--format", "terse"]);
        if ignored {
            command.arg("--ignored");
        }
        let output = retry_busy(|| command.output())
            .with_context(|| format!("listing tests in {}", self.name))?;
        if !output.status.success() {
            io::stderr().write_all(&output.stdout)?;
            io::stderr().write_all(&output.stderr)?;
            bail!("test harness {} failed while listing tests", self.name);
        }
        let text = std::str::from_utf8(&output.stdout).with_context(|| {
            format!("test harness {} produced a non-UTF-8 test list", self.name)
        })?;
        Ok(text
            .lines()
            .filter_map(|line| {
                line.strip_suffix(": test")
                    .or_else(|| line.strip_suffix(": benchmark"))
                    .map(str::to_owned)
            })
            .collect())
    }
}

pub fn matches_test_filters(filters: &RegexSet, test_name: &str) -> bool {
    filters.patterns().is_empty() || filters.is_match(test_name)
}

// On Linux another worker's fork can briefly inherit a writable descriptor
// for a freshly staged executable until exec closes it.
fn retry_busy<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut delay = Duration::from_millis(5);
    for _ in 0..9 {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(100));
            }
            result => return result,
        }
    }
    operation()
}

pub fn spawn_retrying_busy(command: &mut Command) -> io::Result<Child> {
    retry_busy(|| command.spawn())
}

pub fn wait_for_test(child: &mut Child, timeout: Option<Duration>) -> Result<(ExitStatus, bool)> {
    let Some(timeout) = timeout else {
        return child
            .wait()
            .context("waiting for test process")
            .map(|status| (status, false));
    };
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().context("waiting for test process")? {
            return Ok((status, false));
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            child.kill().context("terminating timed-out test process")?;
            let status = child.wait().context("waiting for timed-out test process")?;
            return Ok((status, true));
        }
        std::thread::sleep((timeout - elapsed).min(Duration::from_millis(10)));
    }
}

pub struct TestOutcome {
    pub name: String,
    pub success: bool,
    pub killed: bool,
    pub elapsed: Duration,
}

/// Run one test in the process that `spawn` starts for its command.
pub fn run_test_case(
    harness: &TestHarness,
    name: &str,
    exec_args: &[String],
    timeout: Option<Duration>,
    capture_directory: &Path,
    spawn: impl FnOnce(&mut Command) -> io::Result<Child>,
) -> Result<TestOutcome> {
    let started = Instant::now();
    let mut command = harness.command();
    command
        .args(["--exact", name, "--nocapture"])
        .args(exec_args);
    // Descendants can outlive their harness. Never wait for them to close pipes.
    let stdout = tempfile::NamedTempFile::new_in(capture_directory)?;
    let stderr = tempfile::NamedTempFile::new_in(capture_directory)?;
    command
        .stdout(Stdio::from(stdout.reopen()?))
        .stderr(Stdio::from(stderr.reopen()?));
    let mut child =
        spawn(&mut command).with_context(|| format!("running {} {name}", harness.name))?;
    let (status, killed) = wait_for_test(&mut child, timeout)?;
    let elapsed = started.elapsed();
    let success = status.success() && !killed;
    if !success {
        let mut log = io::stderr().lock();
        let label = if killed { "Killed" } else { "Failed" };
        writeln!(
            log,
            "{label:>12} {} {name} after {:.3}s",
            harness.name,
            elapsed.as_secs_f64()
        )?;
        io::copy(&mut stdout.as_file(), &mut log)?;
        io::copy(&mut stderr.as_file(), &mut log)?;
    }
    Ok(TestOutcome {
        name: name.to_owned(),
        success,
        killed,
        elapsed,
    })
}

pub struct Execution<'a> {
    pub filters: &'a RegexSet,
    pub arguments: &'a [String],
    pub timeout: Option<Duration>,
    pub jobs: usize,
    pub verbose: bool,
    pub captures: &'a Path,
}

impl Execution<'_> {
    /// Run the harness's selected tests. Each holds what `acquire` returns,
    /// which `spawn` starts its process with, until it ends.
    pub fn run<T>(
        &self,
        harness: &TestHarness,
        acquire: impl Fn() -> Result<T> + Sync,
        spawn: impl Fn(&mut T, &mut Command) -> io::Result<Child> + Sync,
        discovery_ns: &mut u64,
    ) -> Result<Vec<TestOutcome>> {
        let start = Instant::now();
        let mut tests = harness.list(false)?;
        let ignored = harness.list(true)?;
        if self.arguments.iter().any(|arg| arg == "--ignored") {
            tests = ignored;
        } else if !self.arguments.iter().any(|arg| arg == "--include-ignored") {
            tests.retain(|name| !ignored.contains(name));
        }
        tests.retain(|name| matches_test_filters(self.filters, name));
        *discovery_ns = start.elapsed().as_nanos() as u64;
        let count = tests.len();
        if count > 0 {
            eprintln!("{:>12} {count} tests in {}", "Running", harness.name);
        }
        let queue = Mutex::new(tests.into_iter());
        let outcomes = Mutex::new(Vec::with_capacity(count));
        std::thread::scope(|scope| {
            for _ in 0..self.jobs.min(count) {
                scope.spawn(|| loop {
                    let Some(name) = queue.lock().unwrap().next() else {
                        break;
                    };
                    let result = acquire().and_then(|mut token| {
                        run_test_case(
                            harness,
                            &name,
                            self.arguments,
                            self.timeout,
                            self.captures,
                            |command| spawn(&mut token, command),
                        )
                    });
                    if self.verbose {
                        if let Ok(outcome) = &result {
                            if outcome.success {
                                eprintln!(
                                    "{:>12} {} {name} in {:.3}s",
                                    "Passed",
                                    harness.name,
                                    outcome.elapsed.as_secs_f64()
                                );
                            }
                        }
                    }
                    outcomes.lock().unwrap().push(result);
                });
            }
        });
        outcomes.into_inner().unwrap().into_iter().collect()
    }
}
