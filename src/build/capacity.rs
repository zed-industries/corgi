//! CPU capacity for compilers, build scripts, and tests.
//!
//! By default each corgi process owns a GNU-make jobserver sized to its job
//! count. With `CORGI_SHARED_JOBS=1`, every corgi a user runs on the machine
//! draws capacity from one broker process instead, over a unix socket. The
//! broker splits the machine's CPUs fairly between processes and reclaims a
//! process's capacity as soon as its connection closes. A process that dies
//! cannot stop its own children, so the broker then kills them.
//!
//! A job is one child process holding one unit of capacity for its own thread.
//! A compiler or build script job also gets a private jobserver for its extra
//! units: lent from the process's jobserver while the compiler uses them all,
//! or granted by the broker while other processes leave CPUs idle.
//!
//! Memory limits independent starts, not CPU loans. A running compiler can
//! still use spare cores to finish and release its memory.

mod pressure;

use crate::test_runner::spawn_retrying_busy;
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsString,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        io::AsRawFd,
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    time::{Duration, Instant},
};

/// First argument of a corgi process that runs the broker.
pub(crate) const BROKER_FLAG: &str = "--corgi-broker";
/// Part of the socket name, so corgis that speak different protocols use
/// different brokers.
const PROTOCOL: u32 = 1;
/// How long the broker outlives its last client, so consecutive runs reuse it.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A compiler or build script: it can use extra units through a jobserver.
    Compile,
    /// A test process: it holds one unit.
    Test,
}

pub(super) enum Capacity {
    /// Jobserver private to this process; caps only this process's work.
    Process(jobserver::Client),
    /// Capacity granted by the user's broker.
    Shared(Arc<Client>),
}

/// Capacity held for one child process, released on drop.
pub(super) enum Job<'a> {
    Process {
        global: &'a jobserver::Client,
        _implicit: jobserver::Acquired,
        /// A compile job's private jobserver and its request for spare tokens.
        codegen: Option<(CodegenLoans, TokenRequest)>,
    },
    /// Runs on the unit a parent corgi holds for this whole process.
    Nested {
        client: &'a Client,
        jobserver: Option<jobserver::Client>,
        /// Leader of the running child's process group.
        group: Option<u32>,
    },
    Shared {
        client: &'a Client,
        id: u64,
        /// Takes idle tokens back from a compile job's private jobserver.
        reclaim: Option<TokenRequest>,
        /// Leader of the running child's process group.
        group: Option<u32>,
    },
}

/// Connection to the user's broker.
pub(super) struct Client {
    writer: Mutex<UnixStream>,
    state: Mutex<ClientState>,
    /// Caps this process's jobs once the broker is gone.
    fallback: jobserver::Client,
    next_id: AtomicU64,
    /// The unit a parent corgi holds for this process is free.
    nested: AtomicBool,
}

struct ClientState {
    jobs: HashMap<u64, ClientJob>,
    /// The broker is gone; new jobs use the fallback jobserver.
    lost: bool,
}

struct ClientJob {
    /// Units the broker has granted and this process has not released.
    held: usize,
    target: usize,
    /// Holds `held - 1` tokens while the child runs.
    jobserver: Option<jobserver::Client>,
    /// Wakes the thread waiting for this job's first unit.
    wake: Arc<Condvar>,
}

/// A helper owns any blocking read: `available` is only a hint, and another
/// compiler (or the child itself) can take the token before we do.
pub(super) struct TokenRequest {
    helper: jobserver::HelperThread,
    receiver: std::sync::mpsc::Receiver<std::io::Result<jobserver::Acquired>>,
    pending: bool,
}

impl TokenRequest {
    pub(super) fn new(server: &jobserver::Client) -> Result<Self> {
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

    pub(super) fn request(&mut self) {
        if !self.pending {
            self.helper.request_token();
            self.pending = true;
        }
    }

    pub(super) fn take(&mut self, timeout: Duration) -> Result<Option<jobserver::Acquired>> {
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
pub(super) struct CodegenLoans {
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

impl Capacity {
    /// Capacity selected by `CORGI_SHARED_JOBS`. `1` uses the user's broker,
    /// and `nested`, which corgi sets for its children, also runs one job at
    /// a time on the unit the parent corgi holds for the child. Otherwise, or
    /// when no broker can be reached, this process gets a jobserver of `jobs`.
    pub(super) fn new(jobs: usize) -> Result<Capacity> {
        let nested = match std::env::var("CORGI_SHARED_JOBS").as_deref() {
            Ok("1") => Some(false),
            Ok("nested") => Some(true),
            _ => None,
        };
        if let Some(nested) = nested {
            // One broker per user, wherever the store or temporary directory
            // is, so a nested corgi in a test with its own store still shares.
            let uid = unsafe { libc::getuid() };
            #[cfg(target_os = "macos")]
            let directory = {
                let mut buffer = [0u8; libc::PATH_MAX as usize];
                let length = unsafe {
                    libc::confstr(
                        libc::_CS_DARWIN_USER_TEMP_DIR,
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                    )
                };
                std::str::from_utf8(&buffer[..length.saturating_sub(1)])
                    .ok()
                    .filter(|directory| !directory.is_empty())
                    .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
            };
            #[cfg(not(target_os = "macos"))]
            let directory = Some(PathBuf::from(format!("/run/user/{uid}")))
                .filter(|runtime| runtime.is_dir())
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let name = format!("corgi-broker-{uid}-{PROTOCOL}");
            match Client::connect(
                &directory.join(format!("{name}.sock")),
                &directory.join(format!("{name}.lock")),
                jobs,
                nested,
            ) {
                Ok(client) => return Ok(Capacity::Shared(client)),
                Err(error) => warn_unshared(&error),
            }
        }
        Ok(Capacity::Process(
            jobserver::Client::new(jobs).context("creating jobserver")?,
        ))
    }

    /// Wait for capacity to run a job of `kind`.
    pub(super) fn job(
        &self,
        kind: Kind,
        mut check_cancelled: impl FnMut() -> Result<()>,
    ) -> Result<Job<'_>> {
        let client = match self {
            Capacity::Process(global) => return Job::process(global, kind, check_cancelled),
            Capacity::Shared(client) => client.as_ref(),
        };
        let jobserver = match kind {
            Kind::Compile => Some(jobserver::Client::new(0).context("creating job jobserver")?),
            Kind::Test => None,
        };
        if client.nested.swap(false, Ordering::SeqCst) {
            return Ok(Job::Nested {
                client,
                jobserver,
                group: None,
            });
        }
        let reclaim = jobserver.as_ref().map(TokenRequest::new).transpose()?;
        let id = client.next_id.fetch_add(1, Ordering::Relaxed);
        let wake = Arc::new(Condvar::new());
        client.state.lock().unwrap().jobs.insert(
            id,
            ClientJob {
                held: 0,
                // Nothing to give back until the broker sets a target.
                target: usize::MAX,
                jobserver,
                wake: wake.clone(),
            },
        );
        let job = Job::Shared {
            client,
            id,
            reclaim,
            group: None,
        };
        // How late cancellation is noticed. Tests are not cancelled, and every
        // test harness has a thread waiting for each of its next `jobs` tests.
        let (kind_name, poll) = match kind {
            Kind::Compile => ("compile", Duration::from_millis(10)),
            Kind::Test => ("test", Duration::from_secs(1)),
        };
        client.send(format!("job {id} {kind_name}"));
        loop {
            let state = client.state.lock().unwrap();
            let (mut state, _) = wake
                .wait_timeout_while(state, poll, |state| {
                    !state.lost
                        && state.jobs[&id].held == 0
                        && !client.nested.load(Ordering::SeqCst)
                })
                .unwrap();
            if state.jobs[&id].held > 0 {
                return Ok(job);
            }
            if state.lost {
                drop(state);
                drop(job);
                return Job::process(&client.fallback, kind, check_cancelled);
            }
            // The parent's unit came free first. While the parent's tests hold
            // every unit, waiting for the broker instead would never end.
            if client.nested.swap(false, Ordering::SeqCst) {
                let jobserver = state.jobs.get_mut(&id).unwrap().jobserver.take();
                drop(state);
                drop(job);
                return Ok(Job::Nested {
                    client,
                    jobserver,
                    group: None,
                });
            }
            drop(state);
            check_cancelled()?;
        }
    }
}

impl<'a> Job<'a> {
    /// Wait for a token of `global`, this process's own jobserver.
    fn process(
        global: &'a jobserver::Client,
        kind: Kind,
        mut check_cancelled: impl FnMut() -> Result<()>,
    ) -> Result<Job<'a>> {
        if kind == Kind::Test {
            return Ok(Job::Process {
                global,
                _implicit: global.acquire().context("acquiring test job token")?,
                codegen: None,
            });
        }
        let mut borrow = TokenRequest::new(global)?;
        borrow.request();
        let implicit = loop {
            check_cancelled()?;
            if let Some(permit) = borrow.take(Duration::from_millis(10))? {
                break permit;
            }
        };
        Ok(Job::Process {
            global,
            _implicit: implicit,
            codegen: Some((CodegenLoans::new()?, borrow)),
        })
    }

    /// Start `command` as this job's child. Drop the job once it is reaped.
    ///
    /// A compile job's child gets a private jobserver for its extra units.
    /// Killing a child that draws on a shared jobserver directly would strand
    /// its tokens.
    ///
    /// A child on shared capacity leads its own process group, which the
    /// broker kills if this process dies first, however it dies.
    pub(super) fn spawn(&mut self, command: &mut Command) -> io::Result<Child> {
        let (client, group) = match self {
            Job::Process { codegen, .. } => {
                if let Some((loans, _)) = codegen {
                    loans.private.configure(command);
                }
                return spawn_retrying_busy(command);
            }
            Job::Nested {
                client,
                jobserver,
                group,
            } => {
                if let Some(jobserver) = jobserver {
                    jobserver.configure(command);
                }
                (client, group)
            }
            Job::Shared {
                client, id, group, ..
            } => {
                if let Some(jobserver) = &client.state.lock().unwrap().jobs[id].jobserver {
                    jobserver.configure(command);
                }
                (client, group)
            }
        };
        command
            .env("CORGI_SHARED_JOBS", "nested")
            .process_group(0)
            // Outside the terminal's foreground group, reading the terminal would stop it.
            .stdin(Stdio::null());
        let child = spawn_retrying_busy(command)?;
        client.send(format!("start {}", child.id()));
        *group = Some(child.id());
        Ok(child)
    }

    /// Move spare tokens into or out of a running compile job's private
    /// jobserver. Call it periodically while the child runs.
    pub(super) fn rebalance(&mut self) -> Result<()> {
        match self {
            Job::Process {
                global,
                codegen: Some((loans, borrow)),
                ..
            } => loans.rebalance(global, borrow),
            Job::Shared {
                client,
                id,
                reclaim: Some(reclaim),
                ..
            } => {
                let token = reclaim.take(Duration::ZERO)?;
                let mut state = client.state.lock().unwrap();
                let job = state.jobs.get_mut(id).unwrap();
                // A token reclaimed after the target rose goes back to the
                // child when dropped.
                if let Some(token) = token.filter(|_| job.held > job.target) {
                    token.drop_without_releasing();
                    job.held -= 1;
                    client.send(format!("release {id} 1"));
                }
                if job.held > job.target {
                    reclaim.request();
                }
                Ok(())
            }
            Job::Process { codegen: None, .. } | Job::Nested { .. } | Job::Shared { .. } => Ok(()),
        }
    }
}

impl Drop for Job<'_> {
    fn drop(&mut self) {
        // Before the unit is given back, so the broker never kills a group
        // whose ID another process may have reused.
        if let Job::Nested {
            client,
            group: Some(leader),
            ..
        }
        | Job::Shared {
            client,
            group: Some(leader),
            ..
        } = self
        {
            client.send(format!("exit {leader}"));
        }
        match self {
            Job::Process { .. } => {}
            Job::Nested { client, .. } => {
                // Under the lock, a job about to wait sees the unit or the wakeup.
                let state = client.state.lock().unwrap();
                client.nested.store(true, Ordering::SeqCst);
                state.jobs.values().for_each(|job| job.wake.notify_one());
            }
            Job::Shared { client, id, .. } => {
                client.state.lock().unwrap().jobs.remove(id);
                client.send(format!("done {id}"));
            }
        }
    }
}

impl Client {
    /// Connect to the broker on `socket`, starting it under `lock_path` if
    /// none runs.
    fn connect(socket: &Path, lock_path: &Path, cap: usize, nested: bool) -> Result<Arc<Client>> {
        let stream = match hello(socket, cap) {
            Ok(stream) => stream,
            Err(_) => {
                let lock = fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(lock_path)
                    .with_context(|| format!("opening {}", lock_path.display()))?;
                lock.lock().context("locking broker startup")?;
                // Another process may have started the broker while this one waited.
                match hello(socket, cap) {
                    Ok(stream) => stream,
                    Err(_) => {
                        let _ = fs::remove_file(socket);
                        let mut broker = Command::new(
                            std::env::current_exe().context("locating corgi executable")?,
                        )
                        .arg(BROKER_FLAG)
                        .arg(socket)
                        .arg(lock_path)
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        // Out of the terminal's process group, so Ctrl-C leaves it running.
                        .process_group(0)
                        .spawn()
                        .context("starting build broker")?;
                        let mut ready = String::new();
                        BufReader::new(broker.stdout.take().unwrap())
                            .read_line(&mut ready)
                            .context("waiting for build broker")?;
                        if ready != "ready\n" {
                            let mut error = String::new();
                            let _ = broker.stderr.take().unwrap().read_to_string(&mut error);
                            bail!("build broker exited during startup: {}", error.trim());
                        }
                        hello(socket, cap)?
                    }
                }
            }
        };
        let reader = stream.try_clone()?;
        let client = Arc::new(Client {
            writer: Mutex::new(stream),
            state: Mutex::new(ClientState {
                jobs: HashMap::new(),
                lost: false,
            }),
            fallback: jobserver::Client::new(cap).context("creating fallback jobserver")?,
            next_id: AtomicU64::new(0),
            nested: AtomicBool::new(nested),
        });
        let weak = Arc::downgrade(&client);
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                let Some(client) = weak.upgrade() else {
                    return;
                };
                let Ok(line) = line else {
                    break;
                };
                let fields = line.split(' ').collect::<Vec<_>>();
                let (verb, id, count) = match fields.as_slice() {
                    [verb, id, count] => (*verb, id.parse::<u64>(), count.parse::<usize>()),
                    _ => break,
                };
                let (Ok(id), Ok(count)) = (id, count) else {
                    break;
                };
                let mut state = client.state.lock().unwrap();
                // A job dropped meanwhile; the broker frees its units at `done`.
                let Some(job) = state.jobs.get_mut(&id) else {
                    continue;
                };
                match verb {
                    "grant" => {
                        let pooled = job.held.saturating_sub(1);
                        job.held += count;
                        if let Some(jobserver) = &job.jobserver {
                            for _ in pooled..job.held - 1 {
                                // Writing to a pipe this process holds open cannot fail.
                                let _ = jobserver.release_raw();
                            }
                        }
                        job.wake.notify_one();
                    }
                    "target" => job.target = count,
                    _ => break,
                }
            }
            if let Some(client) = weak.upgrade() {
                let mut state = client.state.lock().unwrap();
                state.lost = true;
                state.jobs.values().for_each(|job| job.wake.notify_one());
                drop(state);
                warn_unshared(&anyhow::anyhow!("lost connection to build broker"));
            }
        });
        Ok(client)
    }

    fn send(&self, message: String) {
        // A failed write means the broker is gone; the reader notices.
        let _ = self
            .writer
            .lock()
            .unwrap()
            .write_all(format!("{message}\n").as_bytes());
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // The reader thread holds a clone of the socket; shutting it down
        // closes the connection for the broker and ends that thread.
        let _ = self
            .writer
            .get_mut()
            .unwrap()
            .shutdown(std::net::Shutdown::Both);
    }
}

fn hello(socket: &Path, cap: usize) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)?;
    stream.write_all(format!("hello {cap} {}\n", std::process::id()).as_bytes())?;
    let mut reply = [0; 3];
    stream.read_exact(&mut reply)?;
    ensure!(&reply == b"ok\n", "unexpected build broker reply");
    Ok(stream)
}

fn warn_unshared(error: &anyhow::Error) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!(
            "warning: CORGI_SHARED_JOBS: {error:#}; this corgi no longer shares capacity with others"
        );
    }
}

/// Run the broker for the socket and startup lock in `arguments` until it has
/// been idle for a while.
pub(crate) fn run_broker(arguments: &[OsString]) -> Result<()> {
    let [socket, lock] = arguments else {
        bail!("usage: corgi {BROKER_FLAG} SOCKET LOCK");
    };
    let listener = UnixListener::bind(socket)
        .with_context(|| format!("binding {}", Path::new(socket).display()))?;
    // The starting client reads this line, then connects.
    let _ = io::stdout().write_all(b"ready\n");
    let cpus = std::thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(4);
    serve(&listener, cpus, IDLE, pressure::monitor(cpus))?;
    // Under the startup lock, no client can start a broker until this one is
    // gone. A client that connected after the last poll sees the connection
    // close before its greeting is answered and starts a new broker.
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock)?;
    lock.lock()?;
    fs::remove_file(socket)?;
    Ok(())
}

/// Serve clients on `listener` until none has been connected for `idle`.
fn serve(
    listener: &UnixListener,
    cpus: usize,
    idle: Duration,
    mut job_limit: impl FnMut(bool) -> Option<usize>,
) -> Result<()> {
    let mut broker = Broker::new(cpus);
    let mut connections = BTreeMap::<u64, (UnixStream, Vec<u8>)>::new();
    let mut next_connection = 0;
    let mut idle_since = Instant::now();
    let mut next_sample = idle_since;
    loop {
        let mut descriptors = std::iter::once(listener.as_raw_fd())
            .chain(connections.values().map(|(stream, _)| stream.as_raw_fd()))
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect::<Vec<_>>();
        let timeout = if connections.is_empty() {
            idle.saturating_sub(idle_since.elapsed()).as_millis() as i32
        } else if broker.job_limit < cpus && broker.jobs().any(|job| job.held == 0) {
            // Only a queued start needs a wakeup for memory recovery.
            // Otherwise the next client event is soon enough to sample.
            let remaining = next_sample.saturating_duration_since(Instant::now());
            remaining.as_millis() as i32 + 1
        } else {
            -1
        };
        let ready = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("polling broker connections");
        }
        if connections.is_empty() && idle_since.elapsed() >= idle {
            return Ok(());
        }
        let ids = connections.keys().copied().collect::<Vec<_>>();
        for (descriptor, id) in descriptors[1..].iter().zip(ids) {
            if descriptor.revents == 0 {
                continue;
            }
            let (stream, buffer) = connections.get_mut(&id).unwrap();
            let mut chunk = [0; 4096];
            let read = stream.read(&mut chunk).unwrap_or(0);
            buffer.extend_from_slice(&chunk[..read]);
            let mut result = if read == 0 {
                Err(anyhow::anyhow!("closed"))
            } else {
                Ok(())
            };
            while let (Ok(()), Some(end)) = (&result, buffer.iter().position(|byte| *byte == b'\n'))
            {
                let line = buffer.drain(..=end).collect::<Vec<_>>();
                result = std::str::from_utf8(&line[..end])
                    .context("non-UTF-8 message")
                    .and_then(|line| broker.handle(id, line));
                if result.is_ok() && line.starts_with(b"hello ") {
                    result = stream.write_all(b"ok\n").context("greeting client");
                }
            }
            // The kernel closes a dead client's socket. Its capacity returns
            // now, so the children using it must go too.
            if result.is_err() {
                let (stream, _) = connections.remove(&id).unwrap();
                let Some(client) = broker.clients.remove(&id) else {
                    continue;
                };
                // In another PID namespace, such as a sandbox's, the client's
                // process IDs name unrelated processes here.
                if peer_pid(&stream).is_none_or(|pid| pid == client.pid) {
                    for leader in client.groups {
                        unsafe { libc::kill(-leader, libc::SIGKILL) };
                    }
                }
            }
        }
        if descriptors[0].revents != 0 {
            let (stream, _) = listener.accept().context("accepting broker client")?;
            connections.insert(next_connection, (stream, Vec::new()));
            next_connection += 1;
        }
        let now = Instant::now();
        if !connections.is_empty() {
            idle_since = now;
        }
        if now >= next_sample {
            let idle = !broker.jobs().any(|job| job.held > 0);
            broker.job_limit = job_limit(idle).unwrap_or(cpus);
            next_sample = now + Duration::from_millis(250);
        }
        let messages = broker.plan();
        for (id, message) in messages {
            if let Some((stream, _)) = connections.get_mut(&id) {
                // A failed write shows up as a closed connection on the next poll.
                let _ = stream.write_all(format!("{message}\n").as_bytes());
            }
        }
    }
}

/// The connecting process's ID as this process sees it, where PID namespaces
/// can make that differ from its own view.
#[cfg(target_os = "linux")]
fn peer_pid(stream: &UnixStream) -> Option<i32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    // No process has ID 0, so on failure no client matches.
    Some(if result == 0 { credentials.pid } else { 0 })
}

#[cfg(not(target_os = "linux"))]
fn peer_pid(_stream: &UnixStream) -> Option<i32> {
    None
}

/// The broker's view of every client's jobs, and its allocation policy.
struct Broker {
    cpus: usize,
    job_limit: usize,
    clients: BTreeMap<u64, BrokerClient>,
    /// Shared order of requests and first grants.
    next_order: u64,
}

struct BrokerClient {
    /// Units this client may hold: its `build.jobs`.
    cap: usize,
    last_start: u64,
    pid: i32,
    jobs: Vec<BrokerJob>,
    /// Leaders of its running children's process groups.
    groups: BTreeSet<i32>,
}

impl BrokerClient {
    // A backlog gets one turn, whether clients are competing for admission
    // or waiting for a compiler to return the first CPU they need to start.
    fn turn(&self, job: &BrokerJob) -> u64 {
        job.request.max(self.last_start)
    }
}

struct BrokerJob {
    id: u64,
    kind: Kind,
    request: u64,
    held: usize,
    target: usize,
    /// Target the client last heard.
    sent_target: usize,
}

impl Broker {
    fn new(cpus: usize) -> Broker {
        Broker {
            cpus,
            job_limit: cpus,
            clients: BTreeMap::new(),
            next_order: 0,
        }
    }

    fn handle(&mut self, client: u64, line: &str) -> Result<()> {
        let fields = line.split(' ').collect::<Vec<_>>();
        if let ["hello", cap, pid] = fields.as_slice() {
            let cap = cap.parse::<usize>()?.max(1);
            self.clients.insert(
                client,
                BrokerClient {
                    cap,
                    last_start: 0,
                    pid: pid.parse()?,
                    jobs: Vec::new(),
                    groups: BTreeSet::new(),
                },
            );
            return Ok(());
        }
        let BrokerClient { jobs, groups, .. } =
            self.clients.get_mut(&client).context("no greeting")?;
        match fields.as_slice() {
            ["job", id, kind] => {
                let kind = match *kind {
                    "compile" => Kind::Compile,
                    "test" => Kind::Test,
                    _ => bail!("unknown job kind {kind:?}"),
                };
                jobs.push(BrokerJob {
                    id: id.parse()?,
                    kind,
                    request: self.next_order,
                    held: 0,
                    target: 0,
                    sent_target: 0,
                });
                self.next_order += 1;
            }
            ["release", id, count] => {
                let id = id.parse::<u64>()?;
                if let Some(job) = jobs.iter_mut().find(|job| job.id == id) {
                    job.held = job.held.saturating_sub(count.parse()?);
                }
            }
            ["done", id] => {
                let id = id.parse::<u64>()?;
                jobs.retain(|job| job.id != id);
            }
            ["start", leader] => {
                let leader = leader.parse::<i32>()?;
                // Killing group 1 or 0 would reach every process or the broker.
                ensure!(leader > 1, "invalid process group {leader}");
                groups.insert(leader);
            }
            ["exit", leader] => {
                groups.remove(&leader.parse()?);
            }
            _ => bail!("unknown message {line:?}"),
        }
        Ok(())
    }

    /// Admit waiting jobs, size every job, and grant free units. Returns the
    /// messages for clients.
    ///
    /// Waiting jobs are admitted in turn to the client running the fewest jobs,
    /// at most one per CPU in all. Units then go one at a time to the client
    /// holding the fewest, and within it to its narrowest compile job, so a job
    /// shrinks as others start and regrows as they end.
    fn plan(&mut self) -> Vec<(u64, String)> {
        // A target can precede the first grant while compilers return tokens.
        // Only a grant commits us to a start, even if the limit has fallen.
        let mut admitted = 0;
        for client in self.clients.values_mut() {
            for job in &mut client.jobs {
                job.target = usize::from(job.held > 0);
                admitted += job.target;
            }
        }
        while admitted < self.job_limit {
            let next = self
                .clients
                .iter()
                .filter_map(|(id, client)| {
                    let running = client.jobs.iter().filter(|job| job.target > 0).count();
                    let (index, job) = client
                        .jobs
                        .iter()
                        .enumerate()
                        .filter(|(_, job)| job.target == 0)
                        .min_by_key(|(_, job)| job.request)?;
                    (running < client.cap).then_some(((running, client.turn(job)), *id, index))
                })
                .min();
            let Some((_, client, index)) = next else {
                break;
            };
            self.clients.get_mut(&client).unwrap().jobs[index].target = 1;
            admitted += 1;
        }

        let mut spare = self.cpus - admitted;
        while spare > 0 {
            let Some(client) = self
                .clients
                .values_mut()
                .filter(|client| {
                    client.jobs.iter().map(|job| job.target).sum::<usize>() < client.cap
                        && client
                            .jobs
                            .iter()
                            .any(|job| job.target > 0 && job.kind == Kind::Compile)
                })
                .min_by_key(|client| client.jobs.iter().map(|job| job.target).sum::<usize>())
            else {
                break;
            };
            let job = client
                .jobs
                .iter_mut()
                .filter(|job| job.target > 0 && job.kind == Kind::Compile)
                .min_by_key(|job| job.target)
                .unwrap();
            job.target += 1;
            spare -= 1;
        }

        let mut free = self
            .cpus
            .saturating_sub(self.jobs().map(|job| job.held).sum());
        let mut grants = BTreeMap::<(u64, u64), usize>::new();
        while free > 0 {
            // A job's first unit lets it start, so it comes before any extra one.
            let Some((_, client, index)) = self
                .clients
                .iter()
                .flat_map(|(id, client)| {
                    let held = client.jobs.iter().map(|job| job.held).sum::<usize>();
                    client
                        .jobs
                        .iter()
                        .enumerate()
                        .filter(|(_, job)| job.held < job.target)
                        .map(move |(index, job)| {
                            ((job.held > 0, held, client.turn(job)), *id, index)
                        })
                })
                .min()
            else {
                break;
            };
            let owner = self.clients.get_mut(&client).unwrap();
            let job = &mut owner.jobs[index];
            if job.held == 0 {
                owner.last_start = self.next_order;
                self.next_order += 1;
            }
            job.held += 1;
            free -= 1;
            *grants.entry((client, job.id)).or_default() += 1;
        }

        let mut messages = grants
            .into_iter()
            .map(|((client, id), count)| (client, format!("grant {id} {count}")))
            .collect::<Vec<_>>();
        for (id, client) in &mut self.clients {
            for job in &mut client.jobs {
                if job.target > 0 && job.target != job.sent_target {
                    job.sent_target = job.target;
                    messages.push((*id, format!("target {} {}", job.id, job.target)));
                }
            }
        }
        messages
    }

    fn jobs(&self) -> impl Iterator<Item = &BrokerJob> {
        self.clients.values().flat_map(|client| &client.jobs)
    }
}

#[cfg(test)]
mod tests;
