//! Machine-local limits on the disk space the corgi store may occupy.
//!
//! `corgi clean` retention is age-based and runs at most once a day, which a
//! busy CI host can outgrow within hours: every commit relinks large test and
//! binary executables whose content hashes never repeat. Two opt-in environment
//! settings bound the store more tightly. Both are enforced after every build,
//! whatever its outcome, and by `corgi clean`:
//!
//! - `CORGI_OVERSIZED_EXECUTABLE_TTL` (for example `1h`) deletes executables
//!   too large for the remote cache, and `bins/` bundles, once unused for that
//!   long.
//! - `CORGI_STORE_MAX_SIZE` (for example `1200G`) caps the whole store. When
//!   it is exceeded, the least recently used CAS entries are deleted until the
//!   store fits in 90% of the cap.
//!
//! A blob's space is only freed once every hard link to it is gone, and the
//! store links each artifact into a dependency pool (`pool-link/` or
//! `pool-meta/`) as well as `cache/`, so both limits delete a file's CAS path
//! and its pool links together. Deleting them is always safe for correctness:
//! a lookup that finds a blob missing reports a cache miss and rebuilds it.

use crate::store::Store;
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const OVERSIZED_EXECUTABLE_TTL_VARIABLE: &str = "CORGI_OVERSIZED_EXECUTABLE_TTL";
const MAX_SIZE_VARIABLE: &str = "CORGI_STORE_MAX_SIZE";

/// Share of the cap a size trim aims for, so the next build does not trim again
/// right away.
const TRIM_TARGET_PERCENT: u64 = 90;

const SIZE_FORMAT: &str =
    "expected a whole number of bytes, optionally followed by K, M, G, or T (e.g. 1200G)";

/// Disk limits for one store, read from the environment of the machine that
/// owns it. The default imposes no limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreLimits {
    /// How long an executable too large for the remote cache is kept unused.
    pub oversized_executable_ttl: Option<Duration>,
    /// Maximum total size of the store, in bytes.
    pub max_bytes: Option<u64>,
}

impl StoreLimits {
    /// Reads `CORGI_OVERSIZED_EXECUTABLE_TTL` and `CORGI_STORE_MAX_SIZE`.
    ///
    /// An unset or empty variable means no limit.
    ///
    /// # Errors
    ///
    /// Returns an error naming the variable when its value cannot be parsed.
    pub fn from_env() -> Result<StoreLimits> {
        Ok(StoreLimits {
            oversized_executable_ttl: read_variable(OVERSIZED_EXECUTABLE_TTL_VARIABLE, |value| {
                crate::cli::parse_clean_age(value).map_err(anyhow::Error::msg)
            })?,
            max_bytes: read_variable(MAX_SIZE_VARIABLE, parse_size)?,
        })
    }

    pub fn is_unlimited(&self) -> bool {
        *self == StoreLimits::default()
    }
}

fn read_variable<T>(name: &str, parse: impl FnOnce(&str) -> Result<T>) -> Result<Option<T>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .with_context(|| format!("{name} is not valid UTF-8"))?;
    if value.is_empty() {
        return Ok(None);
    }
    parse(value)
        .with_context(|| format!("invalid {name}={value:?}"))
        .map(Some)
}

/// Parses a byte count with an optional binary `K`, `M`, `G`, or `T` suffix.
pub(crate) fn parse_size(value: &str) -> Result<u64> {
    let unit_start = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    let (amount, unit) = value.split_at(unit_start);
    if amount.is_empty() {
        bail!(SIZE_FORMAT);
    }
    let shift = match unit {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => bail!(SIZE_FORMAT),
    };
    let amount: u64 = amount.parse().context("size is too large")?;
    amount
        .checked_mul(1u64 << shift)
        .context("size is too large")
}

/// What one enforcement pass deleted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Trimmed {
    pub expired_executables: u64,
    pub expired_bundles: u64,
    pub evicted_entries: u64,
    /// Bytes whose last link was deleted, so the space was actually freed.
    pub freed_bytes: u64,
}

/// Applies the store's limits and reports what was deleted on stderr.
///
/// # Errors
///
/// Returns an error when a store directory cannot be listed or the TTL is too
/// large to compute a cutoff. Entries that disappear concurrently are skipped.
pub fn enforce(store: &Store) -> Result<()> {
    let trimmed = enforce_at(store, SystemTime::now())?;
    if trimmed.expired_executables > 0 || trimmed.expired_bundles > 0 {
        eprintln!(
            "{:>12} removed {} oversized executables and {} binary bundles past {}",
            "CLEAN",
            trimmed.expired_executables,
            trimmed.expired_bundles,
            OVERSIZED_EXECUTABLE_TTL_VARIABLE
        );
    }
    if trimmed.evicted_entries > 0 {
        eprintln!(
            "{:>12} evicted {} least recently used entries to stay under {}",
            "CLEAN", trimmed.evicted_entries, MAX_SIZE_VARIABLE
        );
    }
    if trimmed.freed_bytes > 0 {
        eprintln!(
            "{:>12} freed {:.1} GB",
            "CLEAN",
            trimmed.freed_bytes as f64 / 1e9
        );
    }
    Ok(())
}

fn enforce_at(store: &Store, now: SystemTime) -> Result<Trimmed> {
    let limits = store.limits();
    let mut trimmed = Trimmed::default();
    if limits.is_unlimited() {
        return Ok(trimmed);
    }
    let experiments = store.experiment_stores()?;
    if let Some(ttl) = limits.oversized_executable_ttl {
        let cutoff = now
            .checked_sub(ttl)
            .context("oversized executable TTL is too large to calculate a cutoff")?;
        expire_oversized_executables(store, cutoff, &mut trimmed)?;
        for experiment in &experiments {
            expire_oversized_executables(experiment, cutoff, &mut trimmed)?;
        }
    }
    if let Some(max_bytes) = limits.max_bytes {
        cap_store_size(store, &experiments, max_bytes, &mut trimmed)?;
    }
    Ok(trimmed)
}

/// Directories whose files are hard links to CAS blobs: the dependency pools
/// rustc scans. A blob's space is only freed once every link to it is gone.
const POOL_DIRECTORIES: [&str; 3] = ["pool-link", "pool-meta", "pool"];

/// One file in `cache/` or the pools, with every link to it found there.
struct LinkedFile {
    paths: Vec<PathBuf>,
    len: u64,
    links: u64,
    modified: SystemTime,
}

impl LinkedFile {
    /// Whether every link is in `cache/` or the pools, so deleting them frees
    /// the space. A link elsewhere, such as a `target/` directory or a `bins/`
    /// bundle, means the file is in use.
    fn is_evictable(&self) -> bool {
        self.links == self.paths.len() as u64
    }

    /// Deletes every link, returning whether the file is now gone.
    fn remove(&self) -> bool {
        let mut removed_all = true;
        for path in &self.paths {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    eprintln!(
                        "corgi warning: could not remove {}: {error}",
                        path.display()
                    );
                    removed_all = false;
                }
            }
        }
        removed_all
    }
}

/// Indexes the files in `cache/` and the pools by inode.
fn index_linked_files(store: &Store) -> Result<HashMap<(u64, u64), LinkedFile>> {
    let mut directories = Vec::new();
    for shard in list_directory(&store.root.join("cache"))? {
        // `cache/` also holds files such as the daily trim marker.
        if shard.is_dir() {
            directories.push(shard);
        }
    }
    directories.extend(POOL_DIRECTORIES.map(|name| store.root.join(name)));
    let mut files: HashMap<(u64, u64), LinkedFile> = HashMap::new();
    for directory in directories {
        for path in list_directory(&directory)? {
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !metadata.is_file() {
                continue;
            }
            files
                .entry((metadata.dev(), metadata.ino()))
                .or_insert_with(|| LinkedFile {
                    paths: Vec::new(),
                    len: metadata.len(),
                    links: metadata.nlink(),
                    modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                })
                .paths
                .push(path);
        }
    }
    Ok(files)
}

/// Deletes bundles and marked executables unused since `cutoff`.
///
/// Bundles go first, so the executables they link are indexed without them.
/// An expired executable loses its CAS path and its pool links together.
fn expire_oversized_executables(
    store: &Store,
    cutoff: SystemTime,
    trimmed: &mut Trimmed,
) -> Result<()> {
    for bundle in list_directory(&store.root.join("bins"))? {
        let Ok(metadata) = fs::symlink_metadata(&bundle) else {
            continue;
        };
        if metadata.is_dir()
            && metadata.modified().is_ok_and(|modified| modified < cutoff)
            && crate::build::retire_dir(store, &bundle)
        {
            trimmed.expired_bundles += 1;
        }
    }
    let mut expired = Vec::new();
    for marker in list_directory(&store.root.join("ephemeral"))? {
        let Ok(marker_metadata) = fs::symlink_metadata(&marker) else {
            continue;
        };
        if marker_metadata
            .modified()
            .is_ok_and(|modified| modified < cutoff)
        {
            expired.push(marker);
        }
    }
    if expired.is_empty() {
        return Ok(());
    }
    let files = index_linked_files(store)?;
    for marker in expired {
        let blob = marker
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| is_cas_hash(name))
            .map(|hash| store.cache_path(hash));
        let file = blob
            .and_then(|blob| fs::symlink_metadata(blob).ok())
            .and_then(|metadata| files.get(&(metadata.dev(), metadata.ino())));
        if let Some(file) = file {
            let evictable = file.is_evictable();
            if file.remove() {
                trimmed.expired_executables += 1;
                if evictable {
                    trimmed.freed_bytes += file.len;
                }
            }
        }
        remove_if_present(&marker)?;
    }
    Ok(())
}

/// Evicts the least recently used files from `cache/` and the pools while the
/// store exceeds `max_bytes`, stopping once it fits in [`TRIM_TARGET_PERCENT`]
/// of the cap.
///
/// Recency is the mtime use-marker that cache hits refresh. A file is evicted
/// with all its links at once, and only when every link is in `cache/` or the
/// pools: one still linked from `bins/` or a `target/` directory is in use, and
/// deleting it would free nothing.
fn cap_store_size(
    store: &Store,
    experiments: &[Store],
    max_bytes: u64,
    trimmed: &mut Trimmed,
) -> Result<()> {
    let mut usage = disk_usage(&store.root);
    if usage <= max_bytes {
        return Ok(());
    }
    let target = max_bytes / 100 * TRIM_TARGET_PERCENT;
    let mut files = Vec::new();
    for owner in std::iter::once(store).chain(experiments) {
        files.extend(
            index_linked_files(owner)?
                .into_values()
                .filter(LinkedFile::is_evictable)
                .map(|file| (owner, file)),
        );
    }
    files.sort_by(|(_, left), (_, right)| {
        left.modified
            .cmp(&right.modified)
            .then_with(|| left.paths.cmp(&right.paths))
    });
    for (owner, file) in files {
        if usage <= target {
            break;
        }
        if !file.remove() {
            continue;
        }
        trimmed.evicted_entries += 1;
        usage = usage.saturating_sub(file.len);
        trimmed.freed_bytes += file.len;
        for path in &file.paths {
            if let Some(name) = path.file_name() {
                remove_if_present(&owner.root.join("ephemeral").join(name))?;
            }
        }
    }
    if usage > max_bytes {
        eprintln!(
            "corgi warning: the store at {} still uses {:.1} GB, above {MAX_SIZE_VARIABLE}={:.1} GB; the rest is in use or outside the evictable cache",
            store.root.display(),
            usage as f64 / 1e9,
            max_bytes as f64 / 1e9
        );
    }
    Ok(())
}

/// Total size of the files under `root`, counting each hard-linked inode once.
/// Entries that vanish or cannot be read during the walk are skipped.
fn disk_usage(root: &Path) -> u64 {
    let mut seen = HashSet::new();
    let mut pending = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.is_dir() {
                pending.push(entry.path());
            } else if metadata.is_file()
                && (metadata.nlink() == 1 || seen.insert((metadata.dev(), metadata.ino())))
            {
                total += metadata.len();
            }
        }
    }
    total
}

fn list_directory(directory: &Path) -> Result<Vec<PathBuf>> {
    match fs::read_dir(directory) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()
            .with_context(|| format!("listing {}", directory.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| format!("listing {}", directory.display())),
    }
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn is_cas_hash(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn sizes_use_binary_suffixes() {
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("4K").unwrap(), 4096);
        assert_eq!(parse_size("1200G").unwrap(), 1200 << 30);
        assert_eq!(parse_size("2T").unwrap(), 2 << 40);
        for invalid in ["", "G", "12GB", "1.5T", "-1", "99999999999T"] {
            assert!(
                parse_size(invalid).is_err(),
                "{invalid:?} should be rejected"
            );
        }
    }

    #[test]
    fn expired_executables_and_bundles_are_removed() {
        let fixture = Fixture::new(StoreLimits {
            oversized_executable_ttl: Some(Duration::from_secs(3600)),
            max_bytes: None,
        });
        let old = fixture.blob('a', 10, Some(2 * 3600));
        let fresh = fixture.blob('b', 10, Some(60));
        let unmarked = fixture.blob('c', 10, None);
        fixture.age(&unmarked, 2 * 3600);
        let old_bundle = fixture.bundle("old", &old, 2 * 3600);
        let fresh_bundle = fixture.bundle("fresh", &fresh, 60);
        let old_pool_link = fixture.pool_link(&old, "old-0123456789abcdef");
        let fresh_pool_link = fixture.pool_link(&fresh, "fresh-0123456789abcdef");

        let trimmed = enforce_at(&fixture.store, SystemTime::now()).unwrap();

        assert!(!old.exists());
        assert!(!old_pool_link.exists(), "pool links go with the executable");
        assert!(fresh_pool_link.exists());
        assert!(!old_bundle.exists());
        assert!(fresh.exists());
        assert!(fresh_bundle.exists());
        assert!(unmarked.exists(), "only marked blobs expire");
        assert!(!fixture.marker('a').exists());
        assert!(fixture.marker('b').exists());
        assert_eq!(
            trimmed,
            Trimmed {
                expired_executables: 1,
                expired_bundles: 1,
                evicted_entries: 0,
                freed_bytes: 10,
            },
            "with the bundle and pool link gone too, the space is freed"
        );
    }

    #[test]
    fn experiments_share_the_store_size_budget() {
        let fixture = Fixture::new(StoreLimits {
            oversized_executable_ttl: None,
            max_bytes: Some(1000),
        });
        let normal = fixture.blob('a', 600, None);
        let experiment = Store::new(fixture.store.root.join("experiments/old")).unwrap();
        let old = experiment.cache_path(&"b".repeat(64));
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::write(&old, [0; 600]).unwrap();
        fixture.age(&old, 300);
        enforce_at(&fixture.store, SystemTime::now()).unwrap();
        assert!(!old.exists());
        assert!(normal.exists());
    }

    #[test]
    fn size_cap_evicts_least_recently_used_entries() {
        let fixture = Fixture::new(StoreLimits {
            oversized_executable_ttl: None,
            max_bytes: Some(1000),
        });
        let newest = fixture.blob('a', 600, None);
        let oldest = fixture.blob('b', 100, None);
        fixture.age(&oldest, 300);
        let older = fixture.blob('c', 400, None);
        fixture.age(&older, 200);

        let trimmed = enforce_at(&fixture.store, SystemTime::now()).unwrap();

        assert!(!oldest.exists());
        assert!(
            !older.exists(),
            "1000 bytes is within the cap but above the 90% target"
        );
        assert!(newest.exists());
        assert_eq!(trimmed.evicted_entries, 2);
        assert_eq!(trimmed.freed_bytes, 500);

        let trimmed = enforce_at(&fixture.store, SystemTime::now()).unwrap();
        assert_eq!(
            trimmed,
            Trimmed::default(),
            "a store under its cap is left alone"
        );
    }

    #[test]
    fn size_cap_evicts_pool_links_and_keeps_files_in_use() {
        let fixture = Fixture::new(StoreLimits {
            oversized_executable_ttl: None,
            max_bytes: Some(1000),
        });
        let in_use = fixture.blob('a', 400, None);
        fixture.age(&in_use, 400);
        let target = fixture.store.root.with_extension("target");
        fs::create_dir_all(&target).unwrap();
        fs::hard_link(&in_use, target.join("app")).unwrap();
        let pooled = fixture.blob('b', 400, None);
        fixture.age(&pooled, 300);
        let pool_link = fixture.pool_link(&pooled, "libpooled-0123456789abcdef.rlib");
        let orphan = fixture.pool_link(&pooled, "liborphan-0123456789abcdef.rlib");
        fs::remove_file(&orphan).unwrap();
        fs::write(&orphan, vec![0u8; 300]).unwrap();
        fixture.age(&orphan, 200);
        let newest = fixture.blob('c', 400, None);

        let trimmed = enforce_at(&fixture.store, SystemTime::now()).unwrap();

        assert!(
            in_use.exists(),
            "a file still linked from a target directory is in use"
        );
        assert!(!pooled.exists());
        assert!(!pool_link.exists(), "a blob is evicted with its pool links");
        assert!(
            !orphan.exists(),
            "a pool file whose CAS path is gone is evicted too"
        );
        assert!(newest.exists());
        assert_eq!(trimmed.evicted_entries, 2);
        assert_eq!(trimmed.freed_bytes, 700);
        fs::remove_dir_all(target).unwrap();
    }

    struct Fixture {
        store: Store,
    }

    impl Fixture {
        fn new(limits: StoreLimits) -> Fixture {
            static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "corgi-store-limits-{}-{}",
                std::process::id(),
                NEXT_TEST.fetch_add(1, Ordering::Relaxed)
            ));
            Fixture {
                store: Store::new(root).unwrap().with_limits(limits),
            }
        }

        /// Adds a CAS blob of `size` bytes, optionally marked ephemeral and
        /// last used `marker_age` seconds ago.
        fn blob(&self, digit: char, size: usize, marker_age: Option<u64>) -> PathBuf {
            let hash = digit.to_string().repeat(64);
            let path = self.store.cache_path(&hash);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, vec![0u8; size]).unwrap();
            if let Some(age) = marker_age {
                self.store.mark_ephemeral(&hash);
                self.age(&self.marker(digit), age);
            }
            path
        }

        fn bundle(&self, name: &str, blob: &Path, age: u64) -> PathBuf {
            let bundle = self.store.root.join("bins").join(name);
            fs::create_dir_all(&bundle).unwrap();
            fs::hard_link(blob, bundle.join("program")).unwrap();
            self.age(&bundle, age);
            bundle
        }

        fn pool_link(&self, blob: &Path, name: &str) -> PathBuf {
            let link = self.store.root.join("pool-link").join(name);
            fs::hard_link(blob, &link).unwrap();
            link
        }

        fn marker(&self, digit: char) -> PathBuf {
            self.store
                .root
                .join("ephemeral")
                .join(digit.to_string().repeat(64))
        }

        fn age(&self, path: &Path, seconds: u64) {
            fs::File::open(path)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(seconds))
                .unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.store.root).ok();
        }
    }
}
