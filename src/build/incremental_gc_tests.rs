use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn active_incremental_state_survives_collection_without_blocking_other_units() {
    let fixture = Fixture::new();
    let active = fixture.entry("active");
    let stale = fixture.entry("stale");
    let mut compiler = LockProcess::new(&active);
    compiler.command(b'l');
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(active.join("session").exists());
    assert!(active.with_extension("lock").exists());
    assert!(!stale.exists());
    compiler.command(b'u');
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(!active.exists());
}

#[test]
fn stale_state_is_retired_but_fresh_state_and_lockfiles_remain() {
    let fixture = Fixture::new();
    let stale = fixture.entry("stale");
    let fresh = fixture.entry("fresh");
    fs::File::open(&fresh)
        .unwrap()
        .set_modified(SystemTime::now() - INCREMENTAL_TTL / 2)
        .unwrap();
    let orphan = fixture.entry("orphan");
    fs::remove_dir_all(&orphan).unwrap();
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(!stale.exists());
    assert!(fresh.join("session").exists());
    for dir in [&stale, &fresh, &orphan] {
        assert!(dir.with_extension("lock").exists());
    }
    assert_eq!(
        clean_trim(&fixture.store, Some(INCREMENTAL_TTL / 4))
            .unwrap()
            .1,
        1
    );
}

#[test]
fn collection_preserves_lock_identity_for_another_process_with_an_open_handle() {
    let fixture = Fixture::new();
    let dir = fixture.entry("unit");
    // This process has opened the lockfile but has not yet locked it.
    let mut waiter = LockProcess::new(&dir);
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(!dir.exists());
    let compiler = prepare_incremental_dir(&dir).unwrap();
    assert!(dir.is_dir());
    waiter.command(b'b');
    drop(compiler);
    waiter.command(b'l');
    let newcomer = open_incremental_lock(&dir).unwrap();
    assert!(matches!(
        newcomer.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    waiter.command(b'u');
    newcomer.try_lock().unwrap();
}

#[test]
fn incremental_lock_child() {
    let Some(dir) = std::env::var_os("CORGI_INCREMENTAL_LOCK_TEST") else {
        return;
    };
    let lock = open_incremental_lock(Path::new(&dir)).unwrap();
    println!("LOCK_READY");
    std::io::stdout().flush().unwrap();
    for command in std::io::stdin().lock().bytes() {
        match command.unwrap() {
            b'l' => lock.try_lock().unwrap(),
            b'b' => assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock))),
            b'u' => lock.unlock().unwrap(),
            other => panic!("unexpected lock command {other}"),
        }
        println!("LOCK_READY");
        std::io::stdout().flush().unwrap();
    }
}

struct Fixture {
    store: Store,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "corgi-incremental-gc-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        Self {
            store: Store::new(root).unwrap(),
        }
    }

    fn entry(&self, name: &str) -> PathBuf {
        let dir = self.store.root.join("incr").join(name);
        let lock = prepare_incremental_dir(&dir).unwrap();
        fs::write(dir.join("session"), b"incremental state").unwrap();
        fs::File::open(&dir)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();
        lock.set_modified(UNIX_EPOCH).unwrap();
        dir
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.store.root).unwrap();
    }
}

struct LockProcess {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl LockProcess {
    fn new(dir: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "build::incremental_gc_tests::incremental_lock_child",
                "--nocapture",
            ])
            .env("CORGI_INCREMENTAL_LOCK_TEST", dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut process = Self {
            child,
            input,
            output,
        };
        process.ready();
        process
    }

    fn ready(&mut self) {
        loop {
            let mut line = String::new();
            assert_ne!(
                self.output.read_line(&mut line).unwrap(),
                0,
                "lock child exited"
            );
            if line.contains("LOCK_READY") {
                return;
            }
        }
    }

    fn command(&mut self, command: u8) {
        self.input.as_mut().unwrap().write_all(&[command]).unwrap();
        self.ready();
    }
}

impl Drop for LockProcess {
    fn drop(&mut self) {
        self.input.take();
        if std::thread::panicking() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        } else {
            assert!(self.child.wait().unwrap().success());
        }
    }
}
