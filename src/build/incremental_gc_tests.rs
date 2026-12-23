use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn active_incremental_state_survives_collection_without_blocking_other_units() {
    let fixture = Fixture::new();
    let active = fixture.entry("active");
    let stale = fixture.entry("stale");
    let compiler = open_incremental_lock(&active).unwrap();
    compiler.try_lock().unwrap();
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(active.join("session").exists());
    assert!(active.with_extension("lock").exists());
    assert!(!stale.exists());
    compiler.unlock().unwrap();
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(!active.exists());
}

#[test]
fn compiler_refreshes_an_old_lock_for_legacy_collectors() {
    let fixture = Fixture::new();
    let dir = fixture.entry("unit");
    let compiler = lock_execution(&dir.with_extension("lock"), || Ok(())).unwrap();
    assert!(compiler.metadata().unwrap().modified().unwrap() > SystemTime::now() - INCREMENTAL_TTL);
}

#[test]
fn inaccessible_lock_protects_only_its_own_entry() {
    let fixture = Fixture::new();
    let blocked = fixture.entry("blocked");
    let lock = blocked.with_extension("lock");
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    let stale = fixture.entry("stale");

    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(blocked.join("session").exists());
    assert!(!stale.exists());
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
fn collection_preserves_lock_identity_for_preopened_handles() {
    let fixture = Fixture::new();
    let dir = fixture.entry("unit");
    // On Linux and macOS, flock locks belong to open file descriptions.
    // Independent opens (not try_clone/dup) contend even in one process,
    // so these handles reproduce a waiter and compiler without subprocesses.
    let waiter = open_incremental_lock(&dir).unwrap();
    assert_eq!(clean_trim(&fixture.store, None).unwrap().1, 1);
    assert!(!dir.exists());
    let compiler = lock_execution(&dir.with_extension("lock"), || Ok(())).unwrap();
    assert!(matches!(
        waiter.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    compiler.unlock().unwrap();
    waiter.try_lock().unwrap();
    let newcomer = open_incremental_lock(&dir).unwrap();
    assert!(matches!(
        newcomer.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    waiter.unlock().unwrap();
    newcomer.try_lock().unwrap();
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
        let lock = lock_execution(&dir.with_extension("lock"), || Ok(())).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("session"), b"incremental state").unwrap();
        fs::File::open(&dir)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();
        lock.set_modified(UNIX_EPOCH).unwrap();
        // A fork in a parallel test may hold a duplicate until exec. Closing
        // our descriptor alone would leave the fixture transiently locked.
        lock.unlock().unwrap();
        dir
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.store.root).unwrap();
    }
}
