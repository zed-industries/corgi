//! Machine-local retention and free-space policy for the Corgi store.
//!
//! `corgi clean` retention is age-based and runs at most once a day, which a
//! busy CI host can outgrow within hours: every commit relinks large test and
//! binary executables whose content hashes never repeat. Opt-in store
//! settings apply before and after every build, whatever its outcome, and
//! during `corgi clean`:
//!
//! - `CORGI_OVERSIZED_EXECUTABLE_TTL` (for example `1h`) deletes executables
//!   too large for the remote cache, and `bins/` bundles, once unused for that
//!   long.
//! - `CORGI_STORE_MIN_FREE_SPACE` (for example `80G`) triggers eviction when
//!   the store filesystem has less space available to the builder. Eviction
//!   targets 25% more free space (100 GiB in this example) to avoid thrashing.
//!   Projects can default this via `[store] min-free-space = "80G"` in
//!   `corgi.toml`. An explicit environment value wins; an empty one opts out.
//! - `CORGI_STORE_SNAPSHOT_BUDGET` (for example `200G`) also reserves that
//!   free space within a snapshot budget shared by the entire filesystem.
//!   Some runners expand the mount by the amount of data they restore, but
//!   won't restore the next snapshot if its contents exceed the budget.
//!
//! A blob's space is only freed once every hard link to it is gone, and the
//! store links each artifact into a dependency pool (`pool-link/` or
//! `pool-meta/`) as well as `cache/`, so both limits delete a file's CAS path
//! and its pool links together. Deleting them is always safe for correctness:
//! a lookup that finds a blob missing reports a cache miss and rebuilds it.

use crate::store::Store;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const OVERSIZED_EXECUTABLE_TTL_VARIABLE: &str = "CORGI_OVERSIZED_EXECUTABLE_TTL";
const MIN_FREE_SPACE_VARIABLE: &str = "CORGI_STORE_MIN_FREE_SPACE";
const SNAPSHOT_BUDGET_VARIABLE: &str = "CORGI_STORE_SNAPSHOT_BUDGET";

const SIZE_FORMAT: &str =
    "expected a whole number of bytes, optionally followed by K, M, G, or T (e.g. 80G)";

/// Project defaults for the local store, independent of remote caching.
#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Defaults {
    min_free_space: Option<String>,
}

/// Disk limits for one store. The default imposes no limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreLimits {
    /// How long an executable too large for the remote cache is kept unused.
    pub oversized_executable_ttl: Option<Duration>,
    free_space: Option<FreeSpace>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FreeSpace {
    minimum: u64,
    snapshot_budget: Option<u64>,
}

impl FreeSpace {
    fn available(self, stat: &libc::statvfs) -> u64 {
        let block_size = u128::from(stat.f_frsize);
        // Reserved blocks aren't available to the builder, but they aren't
        // snapshot contents either. Use f_bfree, not f_bavail, to measure use.
        let mut available = u128::from(stat.f_bavail) * block_size;
        if let Some(budget) = self.snapshot_budget {
            let used = u128::from(stat.f_blocks.saturating_sub(stat.f_bfree)) * block_size;
            available = available.min(u128::from(budget).saturating_sub(used));
        }
        available.try_into().unwrap_or(u64::MAX)
    }
}

impl Defaults {
    /// Applies machine-local overrides to the project's store defaults.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid sizes or a budget without a usable minimum.
    pub fn limits(&self) -> Result<StoreLimits> {
        let minimum = read_variable(
            MIN_FREE_SPACE_VARIABLE,
            self.min_free_space.as_deref(),
            parse_size,
        )?;
        let snapshot_budget = read_variable(SNAPSHOT_BUDGET_VARIABLE, None, parse_size)?;
        if let Some(budget) = snapshot_budget {
            if !minimum.is_some_and(|bytes| bytes > 0 && bytes <= budget) {
                bail!("{SNAPSHOT_BUDGET_VARIABLE} requires a positive {MIN_FREE_SPACE_VARIABLE} no larger than the budget");
            }
        }
        Ok(StoreLimits {
            oversized_executable_ttl: read_variable(
                OVERSIZED_EXECUTABLE_TTL_VARIABLE,
                None,
                |value| crate::cli::parse_clean_age(value).map_err(anyhow::Error::msg),
            )?,
            free_space: minimum.map(|minimum| FreeSpace {
                minimum,
                snapshot_budget,
            }),
        })
    }
}

impl StoreLimits {
    pub fn is_unlimited(&self) -> bool {
        *self == StoreLimits::default()
    }
}

fn read_variable<T>(
    name: &str,
    default: Option<&str>,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<Option<T>> {
    let Some(value) = std::env::var_os(name) else {
        return default
            .map(|value| {
                parse(value).with_context(|| {
                    format!("invalid corgi.toml [store] default for {name}: {value:?}")
                })
            })
            .transpose();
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
/// Returns an error if the filesystem cannot be queried, a store directory
/// cannot be listed, or the TTL is too large to compute a cutoff.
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
            "{:>12} evicted {} least recently used entries for {}",
            "CLEAN", trimmed.evicted_entries, MIN_FREE_SPACE_VARIABLE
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
    if let Some(ttl) = limits.oversized_executable_ttl {
        let cutoff = now
            .checked_sub(ttl)
            .context("oversized executable TTL is too large to calculate a cutoff")?;
        expire_oversized_executables(store, cutoff, &mut trimmed)?;
    }
    if let Some(space) = limits.free_space {
        let path = CString::new(store.root.as_os_str().as_bytes())?;
        reclaim_space(store, space.minimum, &mut trimmed, || {
            let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("checking free space at {}", store.root.display()));
            }
            Ok(space.available(&stat))
        })?;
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

/// Evicts least recently used files when the store filesystem is under pressure.
///
/// Recency is the mtime use-marker that cache hits refresh. A file is evicted
/// with all its links at once, and only when every link is in `cache/` or the
/// pools: one still linked from `bins/` or a `target/` directory is in use, and
/// deleting it would free nothing.
fn reclaim_space(
    store: &Store,
    minimum: u64,
    trimmed: &mut Trimmed,
    mut available_bytes: impl FnMut() -> Result<u64>,
) -> Result<()> {
    let mut available = available_bytes()?;
    if available >= minimum {
        return Ok(());
    }
    let target = minimum.saturating_add(minimum / 4);
    let mut files: Vec<_> = index_linked_files(store)?
        .into_values()
        .filter(LinkedFile::is_evictable)
        .collect();
    files.sort_by(|left, right| {
        left.modified
            .cmp(&right.modified)
            .then_with(|| left.paths.cmp(&right.paths))
    });
    for file in files {
        if available >= target {
            break;
        }
        if !file.remove() {
            continue;
        }
        trimmed.evicted_entries += 1;
        trimmed.freed_bytes += file.len;
        for path in &file.paths {
            if let Some(name) = path.file_name() {
                remove_if_present(&store.root.join("ephemeral").join(name))?;
            }
        }
        // File lengths don't account for sparse files, open handles, or
        // concurrent writers. Stop on measured space, not estimated savings.
        available = available_bytes()?;
    }
    if available < minimum {
        eprintln!(
            "corgi warning: {} has {available} bytes available under configured limits, below {MIN_FREE_SPACE_VARIABLE}={minimum} after eviction",
            store.root.display(),
        );
    }
    Ok(())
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
    fn snapshot_headroom_is_independent_of_restored_volume_growth() {
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        stat.f_frsize = 4096;
        let gib = 1 << 30;
        let space = FreeSpace {
            minimum: 18 * gib,
            snapshot_budget: Some(50 * gib),
        };
        // Each restored GiB enlarges the mount, keeping 50 GiB physically free.
        stat.f_bfree = 50 << 18;
        stat.f_bavail = 49 << 18;
        for (used, remaining) in [(32, 18), (33, 17), (51, 0)] {
            stat.f_blocks = stat.f_bfree + (used << 18);
            assert_eq!(space.available(&stat), remaining * gib);
        }
        stat.f_blocks = stat.f_bfree;
        assert_eq!(space.available(&stat), 49 * gib);
    }

    #[test]
    fn expired_executables_and_bundles_are_removed() {
        let fixture = Fixture::new(StoreLimits {
            oversized_executable_ttl: Some(Duration::from_secs(3600)),
            free_space: None,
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
    fn free_space_eviction_starts_below_the_minimum_and_stops_at_the_target() {
        let fixture = Fixture::new(StoreLimits::default());
        let newest = fixture.blob('a', 600, None);
        let oldest = fixture.blob('b', 100, None);
        fixture.age(&oldest, 300);
        let older = fixture.blob('c', 400, None);
        fixture.age(&older, 200);

        let mut trimmed = Trimmed::default();
        reclaim_space(&fixture.store, 80, &mut trimmed, || Ok(80)).unwrap();
        assert_eq!(trimmed, Trimmed::default());

        let mut readings = [79, 90, 100].into_iter();
        reclaim_space(&fixture.store, 80, &mut trimmed, || {
            Ok(readings.next().unwrap())
        })
        .unwrap();
        assert!(!oldest.exists());
        assert!(!older.exists(), "keep evicting above the trigger until 100");
        assert!(newest.exists());
        assert_eq!(trimmed.evicted_entries, 2);
        assert_eq!(trimmed.freed_bytes, 500);
    }

    #[test]
    fn free_space_eviction_removes_pool_links_and_keeps_files_in_use() {
        let fixture = Fixture::new(StoreLimits::default());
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

        let mut trimmed = Trimmed::default();
        let mut readings = [0, 0, 100].into_iter();
        reclaim_space(&fixture.store, 80, &mut trimmed, || {
            Ok(readings.next().unwrap())
        })
        .unwrap();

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
