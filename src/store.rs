use crate::store_limits::StoreLimits;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const DEBUG_MARKER: &str = ".corgi-debug.json";
pub(crate) const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 24 * 3600);

/// Advisory GC metadata carried by mtime, never by the content hash.
/// Even whole seconds mean workspace retention, odd seconds mean dependency
/// retention. Pre-existing timestamps intentionally receive an arbitrary class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetentionClass {
    Workspace,
    Dependency,
}

impl RetentionClass {
    pub(crate) fn from_modified(modified: std::time::SystemTime) -> Option<Self> {
        let elapsed = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(if elapsed.as_secs() & 1 == 0 {
            Self::Workspace
        } else {
            Self::Dependency
        })
    }

    fn timestamp(self, now: std::time::SystemTime) -> Option<std::time::SystemTime> {
        let seconds = now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        let parity = u64::from(self == Self::Dependency);
        // Subsecond/one-second rounding is immaterial to day-scale retention.
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::new((seconds & !1) | parity, 0))
    }
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn retention_timestamp_round_trips_with_small_rounding_error() {
        for seconds in 100..104 {
            for nanos in [0, 500_000_000, 999_999_999] {
                let now = UNIX_EPOCH + Duration::new(seconds, nanos);
                for class in [RetentionClass::Workspace, RetentionClass::Dependency] {
                    let encoded = class.timestamp(now).unwrap();
                    assert_eq!(RetentionClass::from_modified(encoded), Some(class));
                    let error = encoded
                        .duration_since(now)
                        .or_else(|_| now.duration_since(encoded))
                        .unwrap();
                    assert!(error < Duration::from_secs(2));
                }
            }
        }
        assert_eq!(
            RetentionClass::from_modified(UNIX_EPOCH),
            Some(RetentionClass::Workspace)
        );
    }

    #[test]
    fn retention_touch_promotes_and_preserves_class() {
        let path = std::env::temp_dir().join(format!(
            "corgi-retention-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, b"immutable content").unwrap();
        fs::File::open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();
        let class =
            || RetentionClass::from_modified(fs::metadata(&path).unwrap().modified().unwrap());
        Store::touch_classified(&path, RetentionClass::Workspace);
        assert_eq!(class(), Some(RetentionClass::Workspace));
        // A class change must bypass hourly throttling.
        Store::touch_classified(&path, RetentionClass::Dependency);
        assert_eq!(class(), Some(RetentionClass::Dependency));
        let old = RetentionClass::Dependency
            .timestamp(SystemTime::now() - Duration::from_secs(7200))
            .unwrap();
        fs::File::open(&path).unwrap().set_modified(old).unwrap();
        Store::touch_used(&path);
        assert_eq!(class(), Some(RetentionClass::Dependency));
        assert!(fs::metadata(&path).unwrap().modified().unwrap() > old);
        Store::touch_classified(&path, RetentionClass::Workspace);
        assert_eq!(class(), Some(RetentionClass::Dependency));
        assert_eq!(fs::read(&path).unwrap(), b"immutable content");
        fs::remove_file(path).unwrap();
    }
}

#[derive(Deserialize, PartialEq, Serialize)]
struct DebugManifest {
    destination: String,
    objects: Vec<(String, String)>,
}

/// Store selection and defaults are needed before build planning, even for `clean`.
#[derive(Default, Deserialize)]
pub struct ProjectConfig {
    pub cache: Option<crate::remote::Config>,
    #[serde(default)]
    pub store: crate::store_limits::Defaults,
}

impl ProjectConfig {
    pub fn read(dir: &Path) -> Result<Self> {
        let Some(path) = crate::build::find_corgi_toml(dir) else {
            return Ok(Self::default());
        };
        let source =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&source).with_context(|| format!("parsing {}", path.display()))
    }
}

pub fn default_root() -> Result<PathBuf> {
    if let Some(root) = std::env::var_os("CORGI_STORE") {
        return Ok(PathBuf::from(root));
    }
    if cfg!(target_os = "macos") {
        Ok(PathBuf::from("/Users/Shared/corgi"))
    } else {
        Ok(dirs::cache_dir()
            .context("could not determine the user cache directory; set CORGI_STORE")?
            .join("corgi"))
    }
}

/// Store location used on Linux before it moved to the XDG cache directory.
/// Its outputs embed their own store path, so it cannot be moved in place;
/// we only point users at it so they can reclaim the space.
// TODO: remove together with the notice in `main.rs` in a future release.
pub fn legacy_linux_root() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") || std::env::var_os("CORGI_STORE").is_some() {
        return None;
    }
    let legacy = dirs::data_local_dir()?.join("corgi");
    (legacy.is_dir() && Some(&legacy) != default_root().ok().as_ref()).then_some(legacy)
}

/// Hash-work counters included in performance reports (relaxed: stats only).
pub static STAT_FILES: AtomicU64 = AtomicU64::new(0);
pub static REHASHED_FILES: AtomicU64 = AtomicU64::new(0);
pub static HINTED_DIRS: AtomicU64 = AtomicU64::new(0);
pub static IMMUTABLE_HITS: AtomicU64 = AtomicU64::new(0);
pub static EXPORT_CHECK_BYTES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ReadSetManifestEntry {
    pub files: Vec<(String, String)>,
}

pub(crate) use crate::hex;

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// Stream-hash a file while checking for a forbidden byte sequence
/// (needle straddling chunk boundaries included). Returns (hash, found).
pub fn sha256_file_scan(path: &Path, needle: &[u8]) -> Result<(String, bool)> {
    let mut f = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let finder = memchr::memmem::Finder::new(needle);
    let overlap = needle.len().saturating_sub(1);
    let mut carry: Vec<u8> = Vec::with_capacity(overlap * 2);
    let mut found = needle.is_empty();
    let mut buf = [0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        if !found {
            // A match can straddle the boundary: search the carried tail
            // plus the head of this chunk, then the chunk itself.
            carry.extend_from_slice(&buf[..n.min(overlap)]);
            found = finder.find(&carry).is_some() || finder.find(&buf[..n]).is_some();
            carry.clear();
            carry.extend_from_slice(&buf[n.saturating_sub(overlap)..n]);
        }
    }
    Ok((hex(&h.finalize()), found))
}

pub(crate) struct StreamedInsert {
    path: Option<PathBuf>,
    file: fs::File,
    digest: Sha256,
    bytes: u64,
}

impl Write for StreamedInsert {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let written = self.file.write(buffer)?;
        self.digest.update(&buffer[..written]);
        self.bytes += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl Drop for StreamedInsert {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            fs::remove_file(path).ok();
        }
    }
}

/// Per-file hint: (size, mtime_ns, inode) -> content hash. Hints only let
/// us skip re-hashing; any metadata mismatch falls back to hashing bytes,
/// so mtimes never decide correctness.
type Hints = std::collections::HashMap<String, (u64, i64, u64, String)>;

fn stat_key(md: &fs::Metadata) -> (u64, i64, u64) {
    use std::os::unix::fs::MetadataExt;
    (
        md.size(),
        md.mtime() * 1_000_000_000 + md.mtime_nsec(),
        md.ino(),
    )
}

/// Hash a directory tree by *content only*: relative paths + file bytes.
/// mtimes, inode numbers, absolute paths never enter the hash.
pub fn hash_dir(root: &Path) -> Result<String> {
    hash_dir_hinted(root, &Hints::new(), &mut Hints::new())
}

fn hash_dir_hinted(root: &Path, hints: &Hints, fresh: &mut Hints) -> Result<String> {
    fn walk(
        h: &mut Sha256,
        root: &Path,
        rel: &Path,
        hints: &Hints,
        fresh: &mut Hints,
    ) -> Result<()> {
        let dir = root.join(rel);
        let mut names: Vec<std::ffi::OsString> = Vec::new();
        for e in fs::read_dir(&dir).with_context(|| format!("read_dir {}", dir.display()))? {
            names.push(e?.file_name());
        }
        names.sort();
        for name in names {
            let l = name.to_string_lossy().into_owned();
            // Never let build outputs or vcs state into the source hash.
            if rel.as_os_str().is_empty() && matches!(l.as_str(), "target" | "Cargo.lock") {
                continue;
            }
            if l == ".git" {
                continue;
            }
            let rel_child = rel.join(&name);
            let p = root.join(&rel_child);
            let md = fs::symlink_metadata(&p)?;
            let rl = rel_child.to_string_lossy().into_owned();
            if md.file_type().is_symlink() {
                h.update(b"L");
                h.update(rl.as_bytes());
                h.update([0]);
                h.update(fs::read_link(&p)?.to_string_lossy().as_bytes());
                h.update([0]);
            } else if md.is_dir() {
                h.update(b"D");
                h.update(rl.as_bytes());
                h.update([0]);
                walk(h, root, &rel_child, hints, fresh)?;
            } else {
                let key = stat_key(&md);
                STAT_FILES.fetch_add(1, Ordering::Relaxed);
                let content = match hints.get(&rl) {
                    Some((sz, mt, ino, hash)) if (*sz, *mt, *ino) == key => hash.clone(),
                    _ => {
                        REHASHED_FILES.fetch_add(1, Ordering::Relaxed);
                        sha256_file(&p)?
                    }
                };
                fresh.insert(rl.clone(), (key.0, key.1, key.2, content.clone()));
                h.update(b"F");
                h.update(rl.as_bytes());
                h.update([0]);
                h.update(content.as_bytes());
                h.update([0]);
            }
        }
        Ok(())
    }
    let mut h = Sha256::new();
    walk(&mut h, root, Path::new(""), hints, fresh)?;
    Ok(hex(&h.finalize()))
}

fn file_hashes_hinted(
    root: &Path,
    relative_paths: &[PathBuf],
    hints: &Hints,
    fresh: &mut Hints,
) -> Result<Vec<(String, String)>> {
    let mut relative_paths = relative_paths.to_vec();
    relative_paths.sort();
    relative_paths.dedup();

    let mut files = Vec::with_capacity(relative_paths.len());
    for relative_path in relative_paths {
        if relative_path.is_absolute()
            || relative_path
                .components()
                .any(|component| component == std::path::Component::ParentDir)
        {
            return Err(anyhow!(
                "source path {} is not relative to {}",
                relative_path.display(),
                root.display()
            ));
        }

        let path = root.join(&relative_path);
        let metadata =
            fs::metadata(&path).with_context(|| format!("stat source {}", path.display()))?;
        if !metadata.is_file() {
            return Err(anyhow!("source {} is not a file", path.display()));
        }

        let relative = relative_path.to_string_lossy().into_owned();
        let key = stat_key(&metadata);
        STAT_FILES.fetch_add(1, Ordering::Relaxed);
        let content = match hints.get(&relative) {
            Some((size, modified, inode, hash)) if (*size, *modified, *inode) == key => {
                hash.clone()
            }
            _ => {
                REHASHED_FILES.fetch_add(1, Ordering::Relaxed);
                sha256_file(&path)?
            }
        };
        fresh.insert(relative.clone(), (key.0, key.1, key.2, content.clone()));
        files.push((relative, content));
    }

    Ok(files)
}

/// Central machine-wide store. All mutations are write-to-temp + atomic
/// rename, so any number of concurrent builds can share it without locks.
pub struct Store {
    /// Canonical store path. Actions see and embed this exact spelling, so
    /// stores at the same path produce identical artifacts on every machine.
    pub root: PathBuf,
    counter: AtomicU64,
    limits: StoreLimits,
}

impl Store {
    pub fn new(root: PathBuf) -> Result<Store> {
        for d in [
            "cache",
            "pool",
            "pool-link",
            "pool-meta",
            "bins",
            "outdirs",
            "tmp",
            "reports",
            "metrics",
            "manifests",
            "ephemeral",
        ] {
            fs::create_dir_all(root.join(d))?;
        }
        // canonicalize so sandbox path rules match kernel-resolved paths
        // (e.g. /tmp/store -> /private/tmp/store), in Windows' ordinary C:\ spelling
        let root = dunce::canonicalize(root)?;
        Ok(Store {
            root,
            counter: AtomicU64::new(0),
            limits: StoreLimits::default(),
        })
    }

    /// Applies machine-local disk limits to this store's cleanup passes.
    pub fn with_limits(mut self, limits: StoreLimits) -> Store {
        self.limits = limits;
        self
    }

    pub fn limits(&self) -> StoreLimits {
        self.limits
    }

    /// Records that a `bins/` bundle was just used.
    ///
    /// With an oversized-executable TTL the refresh is unthrottled, so a
    /// bundle a test is running from never looks older than its last use.
    pub fn touch_bundle(&self, bundle: &Path) {
        if self.limits.oversized_executable_ttl.is_none() {
            Self::touch_used(bundle);
        } else if let Ok(directory) = fs::File::open(bundle) {
            let _ = directory.set_modified(std::time::SystemTime::now());
        }
    }

    /// Marks a CAS blob as short-lived and restarts its time-to-live.
    ///
    /// Marked blobs are deleted once unused for the configured
    /// oversized-executable TTL. The refresh is deliberately unthrottled:
    /// a blob in use must never look older than the time since its last use.
    pub fn mark_ephemeral(&self, hash: &str) {
        let marker = self.root.join("ephemeral").join(hash);
        let refreshed = fs::File::options()
            .create(true)
            .append(true)
            .open(&marker)
            .and_then(|file| file.set_modified(std::time::SystemTime::now()));
        if let Err(error) = refreshed {
            eprintln!(
                "corgi warning: could not mark {} as ephemeral: {error}",
                marker.display()
            );
        }
    }

    /// Throttled use-marker for GC (Go's scheme): refresh a file's mtime on
    /// use, at most ~hourly. Purely advisory — a missed touch costs at
    /// worst a premature eviction, which self-heals as a cache miss.
    pub fn touch_used(path: &Path) {
        Self::touch_retention(path, None);
    }

    pub(crate) fn touch_classified(path: &Path, class: RetentionClass) {
        Self::touch_retention(path, Some(class));
    }

    fn touch_retention(path: &Path, requested: Option<RetentionClass>) {
        let Ok(md) = fs::metadata(path) else { return };
        let existing = md.modified().ok().and_then(RetentionClass::from_modified);
        // Promotion is sticky. Concurrent touches can still lose a promotion:
        // this is advisory cache policy, not a synchronized ownership record.
        let class = match (existing, requested) {
            (Some(RetentionClass::Dependency), _) => Some(RetentionClass::Dependency),
            (_, Some(class)) => Some(class),
            (class, None) => class,
        };
        if let Ok(modified) = md.modified() {
            if let Ok(age) = modified.elapsed() {
                if age < std::time::Duration::from_secs(3600) && class == existing {
                    return;
                }
            }
        }
        // The executable in pool-link can be a hard link to this blob. Even
        // opening it for append makes Linux reject concurrent exec with
        // ETXTBSY. Unix futimens works with a read-only descriptor.
        #[cfg(unix)]
        let opened = fs::File::open(path);
        #[cfg(not(unix))]
        let opened = fs::File::options()
            .append(true)
            .open(path)
            .or_else(|_| fs::File::open(path));
        if let Ok(f) = opened {
            let now = std::time::SystemTime::now();
            let modified = class.and_then(|class| class.timestamp(now)).unwrap_or(now);
            let _ = f.set_modified(modified);
        }
    }

    pub fn tmp_path(&self, tag: &str) -> PathBuf {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        self.root
            .join("tmp")
            .join(format!("{tag}-{}-{t}-{n}", std::process::id()))
    }

    pub fn cache_path(&self, hash: &str) -> PathBuf {
        self.root.join("cache").join(&hash[..2]).join(hash)
    }

    /// Move a file into the CAS, also reporting whether the bytes contain
    /// `needle` — the location-leak tripwire rides the hashing pass for
    /// free. Concurrent inserts of the same content race benignly: rename
    /// over an identical file is fine.
    pub fn insert_file_scan(&self, path: &Path, needle: &[u8]) -> Result<(String, bool)> {
        let (hash, found) = sha256_file_scan(path, needle)?;
        Ok((self.insert_hashed(path, hash)?, found))
    }

    pub(crate) fn begin_streamed_insert(&self, tag: &str) -> Result<StreamedInsert> {
        let path = self.tmp_path(tag);
        let file = fs::File::create(&path)
            .with_context(|| format!("creating streamed CAS input {}", path.display()))?;
        Ok(StreamedInsert {
            path: Some(path),
            file,
            digest: Sha256::new(),
            bytes: 0,
        })
    }

    pub(crate) fn finish_streamed_insert(
        &self,
        mut pending: StreamedInsert,
    ) -> Result<(String, u64)> {
        pending.flush()?;
        let hash = hex(&std::mem::take(&mut pending.digest).finalize());
        let bytes = pending.bytes;
        let hash = {
            let path = pending
                .path
                .as_deref()
                .context("streamed CAS input missing")?;
            self.insert_hashed(path, hash)?
        };
        pending.path = None;
        Ok((hash, bytes))
    }

    fn insert_hashed(&self, path: &Path, hash: String) -> Result<String> {
        let dest = self.cache_path(&hash);
        if dest.exists() {
            fs::remove_file(path).ok();
            return Ok(hash);
        }
        fs::create_dir_all(dest.parent().unwrap())?;
        publish_cas_file(path, &dest).with_context(|| format!("cas insert {}", dest.display()))?;
        fs::remove_file(path).ok();
        Ok(hash)
    }

    /// Insert in-memory bytes into the CAS (used for cached plan JSON and
    /// pipelined `.rmeta` artifacts).
    pub fn insert_bytes(&self, data: &[u8]) -> Result<String> {
        let hash = sha256_hex(data);
        let dest = self.cache_path(&hash);
        if !dest.exists() {
            fs::create_dir_all(dest.parent().unwrap())?;
            let tmp = self.tmp_path("w");
            let result = fs::write(&tmp, data).and_then(|()| publish_cas_file(&tmp, &dest));
            match result {
                Ok(_) => {
                    fs::remove_file(&tmp).ok();
                }
                Err(error) => {
                    let mut error = anyhow::Error::from(error)
                        .context(format!("cas insert {}", dest.display()));
                    if let Err(cleanup_error) = fs::remove_file(&tmp) {
                        if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                            error = error.context(format!(
                                "also failed to remove temporary file {}: {cleanup_error}",
                                tmp.display()
                            ));
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(hash)
    }

    /// Publish a verified remote blob into the CAS without replacing a valid
    /// existing inode. Replaces an existing entry only when it fails validation.
    pub(crate) fn publish_verified_blob(
        &self,
        temporary: &Path,
        hash: &str,
        existing_valid: impl FnOnce(&Path) -> bool,
    ) -> Result<()> {
        let dest = self.cache_path(hash);
        fs::create_dir_all(dest.parent().unwrap())?;
        let published = publish_cas_file(temporary, &dest)
            .context("publishing verified remote blob into CAS")?;
        if !published && !existing_valid(&dest) {
            publish_atomic_file(temporary, &dest)
                .context("replacing invalid CAS blob with verified remote blob")?;
        }
        Ok(())
    }

    pub fn write_atomic(&self, dest: &Path, data: &[u8]) -> Result<()> {
        fs::create_dir_all(dest.parent().unwrap())?;
        let tmp = self.tmp_path("w");
        let result = fs::write(&tmp, data).and_then(|()| publish_atomic_file(&tmp, dest));
        if let Err(error) = result {
            let mut error =
                anyhow::Error::from(error).context(format!("atomic write {}", dest.display()));
            if let Err(cleanup_error) = fs::remove_file(&tmp) {
                if cleanup_error.kind() != std::io::ErrorKind::NotFound {
                    error = error.context(format!(
                        "also failed to remove temporary file {}: {cleanup_error}",
                        tmp.display()
                    ));
                }
            }
            Err(error)
        } else {
            Ok(())
        }
    }

    pub fn action_path(&self, key: &str) -> PathBuf {
        self.root
            .join("cache")
            .join(&key[..2])
            .join(format!("{key}.json"))
    }

    pub fn load_action(&self, key: &str) -> Option<Vec<u8>> {
        let p = self.action_path(key);
        let data = fs::read(&p).ok()?;
        Store::touch_used(&p);
        Some(data)
    }

    pub fn save_action(&self, key: &str, data: &[u8]) -> Result<()> {
        self.write_atomic(&self.action_path(key), data)
    }

    pub fn manifest_path(&self, manifest_key: &str, entry_hash: &str) -> PathBuf {
        self.root
            .join("manifests")
            .join(manifest_key)
            .join(format!("{entry_hash}.json"))
    }

    pub(crate) fn save_manifest_entry(
        &self,
        manifest_key: &str,
        entry_hash: &str,
        entry: &ReadSetManifestEntry,
    ) -> Result<()> {
        let path = self.manifest_path(manifest_key, entry_hash);
        self.write_atomic(&path, &serde_json::to_vec(entry)?)
    }

    pub(crate) fn touch_manifest_entry(&self, manifest_key: &str, entry_hash: &str) {
        Store::touch_used(&self.manifest_path(manifest_key, entry_hash));
    }

    pub(crate) fn list_manifest_entries(
        &self,
        manifest_key: &str,
    ) -> Result<Vec<(String, ReadSetManifestEntry)>> {
        let directory = self.root.join("manifests").join(manifest_key);
        let mut entries = match fs::read_dir(&directory) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_type().is_ok_and(|file_type| file_type.is_file()))
                .filter_map(|entry| {
                    let path = entry.path();
                    let modified = entry
                        .metadata()
                        .and_then(|metadata| metadata.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    let entry_hash = path.file_stem()?.to_str()?.to_string();
                    let data = fs::read(&path).ok()?;
                    let entry = serde_json::from_slice(&data).ok()?;
                    Some((modified, path, entry_hash, entry))
                })
                .collect::<Vec<_>>(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading manifests {}", directory.display()));
            }
        };
        entries.sort_by(
            |(left_modified, left_path, _, _), (right_modified, right_path, _, _)| {
                right_modified
                    .cmp(left_modified)
                    .then_with(|| left_path.cmp(right_path))
            },
        );
        Ok(entries
            .into_iter()
            .map(|(_, _, entry_hash, entry)| (entry_hash, entry))
            .collect())
    }

    pub(crate) fn trim_manifest_entries(
        &self,
        cutoff: std::time::SystemTime,
    ) -> Result<(u64, u64)> {
        let manifests = self.root.join("manifests");
        let mut files = 0;
        let mut bytes = 0;
        for directory in fs::read_dir(&manifests)
            .with_context(|| format!("reading manifests {}", manifests.display()))?
        {
            let directory = directory?.path();
            if !directory.is_dir() {
                continue;
            }
            let (removed_files, removed_bytes) = trim_manifest_directory(&directory, cutoff)?;
            files += removed_files;
            bytes += removed_bytes;
        }
        Ok((files, bytes))
    }

    /// A pool spelling for a produced file: the producing action's key
    /// spliced into the name before the extension, so a pool name only ever
    /// refers to outputs of one action. Rustc uses one source-independent
    /// -Cextra-filename across edits, so produced names alone would re-map to
    /// new content on every edit and concurrent builds would race. The splice
    /// must be the same for an action's rmeta and rlib: rustc's crate locator
    /// groups flavor candidates by the file-name remainder after
    /// lib<name><extra-filename>, and transitive resolution only sees the rlib
    /// when the pair lands in one group.
    pub fn pool_file_name(name: &str, action_key: &str) -> String {
        let key16 = &action_key[..16];
        if name.contains(key16) {
            return name.to_string();
        }
        match name.rsplit_once('.') {
            Some((stem, extension)) => format!("{stem}-{key16}.{extension}"),
            None => format!("{name}-{key16}"),
        }
    }

    /// Hard-link a CAS blob into the linkable pool (`pool-link/`) under its
    /// rustc-visible file name. Only completed libraries, proc-macros, and
    /// executables live here — never `.rmeta` files — so linking compiles
    /// scanning `-L dependency=pool-link` can never be shadowed by an orphan
    /// metadata-only candidate.
    pub fn materialize_pool_link(
        &self,
        hash: &str,
        file_name: &str,
        executable: bool,
    ) -> Result<PathBuf> {
        self.materialize_in_pool_dir("pool-link", hash, file_name, executable)
    }

    /// Hard-link a CAS `.rmeta` blob into the metadata pool (`pool-meta/`).
    /// Non-linking compiles (`Lib`, `check`, `clippy`) scan both `pool-meta/`
    /// and `pool-link/`; linking compiles never scan `pool-meta/`.
    pub fn materialize_pool_meta(&self, hash: &str, file_name: &str) -> Result<PathBuf> {
        self.materialize_in_pool_dir("pool-meta", hash, file_name, false)
    }

    fn materialize_in_pool_dir(
        &self,
        pool_dir: &str,
        hash: &str,
        file_name: &str,
        executable: bool,
    ) -> Result<PathBuf> {
        let dest = self.root.join(pool_dir).join(file_name);
        let src = self.cache_path(hash);
        if executable {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&src)?.permissions();
                if perms.mode() & 0o111 != 0o111 {
                    perms.set_mode(0o755);
                    fs::set_permissions(&src, perms)?;
                }
            }
        }
        #[cfg(unix)]
        if let (Ok(dest_meta), Ok(src_meta)) = (fs::symlink_metadata(&dest), fs::metadata(&src)) {
            use std::os::unix::fs::MetadataExt;
            if dest_meta.dev() == src_meta.dev() && dest_meta.ino() == src_meta.ino() {
                return Ok(dest);
            }
            // Different blob under the same action key: atomically re-point so
            // consumers see the exact blob hash recorded in ActionResult rather
            // than a stale twin whose SVH may not match.
            let tmp = self.tmp_path("pool-replace");
            hard_link_cas(&src, &tmp)?;
            if let Err(e) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                return Err(e).with_context(|| {
                    format!("replacing {} from {}", dest.display(), src.display())
                });
            }
            return Ok(dest);
        }
        #[cfg(not(unix))]
        if fs::symlink_metadata(&dest).is_ok() {
            return Ok(dest);
        }
        match hard_link_cas(&src, &dest) {
            Ok(()) => {}
            Err(_) if dest.exists() => {
                #[cfg(unix)]
                if let (Ok(dest_meta), Ok(src_meta)) =
                    (fs::symlink_metadata(&dest), fs::metadata(&src))
                {
                    use std::os::unix::fs::MetadataExt;
                    if dest_meta.dev() != src_meta.dev() || dest_meta.ino() != src_meta.ino() {
                        let tmp = self.tmp_path("pool-replace");
                        hard_link_cas(&src, &tmp)?;
                        if let Err(e) = fs::rename(&tmp, &dest) {
                            let _ = fs::remove_file(&tmp);
                            return Err(e).with_context(|| {
                                format!("replacing {} from {}", dest.display(), src.display())
                            });
                        }
                    }
                }
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("materialize {} from {}", dest.display(), src.display())
                });
            }
        }
        Ok(dest)
    }

    /// Hard-link a CAS blob into a content-addressed path as an executable.
    /// Used for per-test sibling binary bundles (`CARGO_BIN_EXE_*`) where
    /// binaries keep their canonical Cargo names inside one directory.
    pub fn materialize_executable(&self, hash: &str, dest: &Path) -> Result<()> {
        if fs::symlink_metadata(dest).is_ok() {
            return Ok(());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let src = self.cache_path(hash);
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&src)?.permissions();
            if perms.mode() & 0o111 != 0o111 {
                perms.set_mode(0o755);
                fs::set_permissions(&src, perms)?;
            }
        }
        match hard_link_cas(&src, dest) {
            Ok(()) => {}
            Err(_) if dest.exists() => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("materialize {} from {}", dest.display(), src.display())
                });
            }
        }
        Ok(())
    }

    /// Content hash of a directory with store-persisted caching.
    /// `immutable_key`: registry/git checkouts never change once extracted,
    /// so their hash is computed once ever. Mutable trees use per-file
    /// (size, mtime, inode) hints; changed files are re-hashed by content.
    pub fn hash_dir_cached(&self, root: &Path, immutable_key: Option<&str>) -> Result<String> {
        if let Some(k) = immutable_key {
            let p = self
                .root
                .join("hints")
                .join(format!("{}.txt", sha256_hex(k.as_bytes())));
            if let Ok(h) = fs::read_to_string(&p) {
                let h = h.trim().to_string();
                if h.len() == 64 {
                    IMMUTABLE_HITS.fetch_add(1, Ordering::Relaxed);
                    Store::touch_used(&p);
                    return Ok(h);
                }
            }
            let h = hash_dir(root)?;
            self.write_atomic(&p, h.as_bytes())?;
            return Ok(h);
        }
        let hint_path = self.root.join("hints").join(format!(
            "{}.json",
            sha256_hex(root.display().to_string().as_bytes())
        ));
        let hints: Hints = fs::read(&hint_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Store::touch_used(&hint_path);
        let mut fresh = Hints::new();
        HINTED_DIRS.fetch_add(1, Ordering::Relaxed);
        let h = hash_dir_hinted(root, &hints, &mut fresh)?;
        if fresh != hints {
            self.write_atomic(&hint_path, &serde_json::to_vec(&fresh)?)?;
        }
        Ok(h)
    }

    pub fn hash_file_set_cached(
        &self,
        root: &Path,
        relative_paths: &[PathBuf],
    ) -> Result<Vec<(String, String)>> {
        let hint_path = self.root.join("hints").join(format!(
            "{}.json",
            sha256_hex(format!("files:{}", root.display()).as_bytes())
        ));
        let hints: Hints = fs::read(&hint_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Store::touch_used(&hint_path);
        let mut fresh = hints.clone();
        HINTED_DIRS.fetch_add(1, Ordering::Relaxed);
        let files = file_hashes_hinted(root, relative_paths, &hints, &mut fresh)?;
        if fresh != hints {
            self.write_atomic(&hint_path, &serde_json::to_vec(&fresh)?)?;
        }
        Ok(files)
    }

    /// Copy a CAS blob out to a destination in the worktree.
    /// Skips the write when the destination already has identical content.
    #[cfg(test)]
    pub fn export(&self, hash: &str, dest: &Path, executable: bool) -> Result<()> {
        self.export_file(hash, dest, executable, None)
    }

    fn export_file(
        &self,
        hash: &str,
        dest: &Path,
        executable: bool,
        staged: Option<&Path>,
    ) -> Result<()> {
        // A stat hint (size/mtime/inode -> content hash) makes the unchanged
        // case free: re-reading a ~1 GiB binary to decide "already correct"
        // dominated warm zed builds (1.85s of a 2.0s no-op).
        let hint_path = self.root.join("hints").join(format!(
            "{}.json",
            sha256_hex(format!("export:{}", dest.display()).as_bytes())
        ));
        if let Ok(md) = fs::metadata(dest) {
            let key = stat_key(&md);
            let hinted: Option<(u64, i64, u64, String)> = fs::read(&hint_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok());
            match hinted {
                Some((size, mtime, inode, hinted_hash)) if (size, mtime, inode) == key => {
                    if hinted_hash == hash {
                        return Ok(());
                    }
                    // The destination still matches our last export of a different
                    // blob, so overwrite without re-hashing the old file.
                }
                _ => {
                    EXPORT_CHECK_BYTES.fetch_add(md.len(), Ordering::Relaxed);
                    if let Ok(existing) = sha256_file(dest) {
                        if existing == hash {
                            self.write_export_hint(&hint_path, dest, hash);
                            return Ok(());
                        }
                    }
                }
            }
        }
        fs::create_dir_all(dest.parent().unwrap())?;
        let tmp = dest
            .parent()
            .unwrap()
            .join(format!(".corgi-tmp-{}", std::process::id()));
        let source = staged.map_or_else(|| self.cache_path(hash), Path::to_owned);
        if cfg!(target_os = "linux") && executable {
            // A sibling fork can inherit fs::copy's writer until exec, even
            // after rename, leaving the harness busy (ETXTBSY). Only the
            // copy process may open the staging inode for writing.
            let output = std::process::Command::new("cp")
                .arg("--")
                .arg(&source)
                .arg(&tmp)
                .output()
                .with_context(|| format!("starting cp to stage {}", dest.display()))?;
            if !output.status.success() {
                fs::remove_file(&tmp).ok();
                return Err(anyhow!(
                    "staging {} with cp ({}): {}",
                    dest.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        } else {
            fs::copy(source, &tmp)?;
        }
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&tmp)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&tmp, perms)?;
        }
        fs::rename(&tmp, dest)?;
        self.write_export_hint(&hint_path, dest, hash);
        Ok(())
    }

    pub fn debug_dir(dest: &Path) -> Result<PathBuf> {
        let file_name = dest
            .file_name()
            .context("debug export destination has no file name")?;
        let mut debug_name = file_name.to_os_string();
        debug_name.push("-debug");
        Ok(dest.with_file_name(debug_name))
    }

    #[cfg(test)]
    pub fn export_with_debug(
        &self,
        hash: &str,
        dest: &Path,
        executable: bool,
        objects: &[(&str, &str)],
    ) -> Result<()> {
        self.export_binary(hash, dest, executable, objects, None)
    }

    /// Export a binary and replace its owned split-debug directory. Uncached
    /// builds keep the executable and its objects together in rustc's output
    /// directory until this transaction completes.
    pub fn export_binary(
        &self,
        hash: &str,
        dest: &Path,
        executable: bool,
        objects: &[(&str, &str)],
        staged: Option<&Path>,
    ) -> Result<()> {
        let parent = dest
            .parent()
            .context("export destination has no parent directory")?;
        fs::create_dir_all(parent)?;
        let parent_lock =
            fs::File::open(parent).with_context(|| format!("open {}", parent.display()))?;
        parent_lock
            .lock()
            .with_context(|| format!("lock {}", parent.display()))?;

        let mut names = BTreeSet::new();
        let mut manifest = DebugManifest {
            destination: dest
                .file_name()
                .context("debug export destination has no file name")?
                .to_string_lossy()
                .into_owned(),
            objects: Vec::with_capacity(objects.len()),
        };
        for &(file_name, blob_hash) in objects {
            let path = Path::new(file_name);
            if file_name.is_empty()
                || path.components().count() != 1
                || !matches!(
                    path.components().next(),
                    Some(std::path::Component::Normal(_))
                )
                || file_name == DEBUG_MARKER
                || !names.insert(file_name)
            {
                return Err(anyhow!("unsafe debug object file name {file_name:?}"));
            }
            manifest
                .objects
                .push((file_name.to_string(), blob_hash.to_string()));
        }
        manifest.objects.sort();

        let debug_dir = Store::debug_dir(dest)?;
        let debug_path_is_directory = match fs::symlink_metadata(&debug_dir) {
            Ok(metadata) => {
                if !metadata.is_dir() {
                    if objects.is_empty() {
                        false
                    } else {
                        return Err(anyhow!(
                            "refusing to replace non-owned debug path {}",
                            debug_dir.display()
                        ));
                    }
                } else {
                    true
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", debug_dir.display()))
            }
        };
        let old_manifest = if debug_path_is_directory {
            let marker = debug_dir.join(DEBUG_MARKER);
            match fs::read(&marker)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<DebugManifest>(&bytes).ok())
                .filter(|old_manifest| old_manifest.destination == manifest.destination)
            {
                Some(old_manifest) => Some(old_manifest),
                None if objects.is_empty() => None,
                None => {
                    return Err(anyhow!(
                        "refusing to replace debug directory without a valid ownership marker {}",
                        marker.display()
                    ));
                }
            }
        } else {
            None
        };
        let debug_exists = old_manifest.is_some();

        let unchanged = staged.is_none()
            && !objects.is_empty()
            && old_manifest.as_ref() == Some(&manifest)
            && debug_directory_is_complete(self, &debug_dir, &manifest)?;
        let mut owned_stage = None;
        if !objects.is_empty() && !unchanged {
            let stage = self.create_debug_work_directory(&debug_dir, "stage", &manifest)?;
            owned_stage = Some(stage.clone());
            let stage_result = (|| -> Result<()> {
                for (file_name, blob_hash) in &manifest.objects {
                    let source = match staged {
                        Some(path) => path.with_file_name(file_name),
                        None => self.cache_path(blob_hash),
                    };
                    let destination = stage.join(file_name);
                    // Both names share the CAS inode. Prevent an accidental
                    // in-place write through the exported name from corrupting it.
                    let mut permissions = fs::metadata(&source)?.permissions();
                    permissions.set_readonly(true);
                    fs::set_permissions(&source, permissions)?;
                    match hard_link_cas(&source, &destination) {
                        Ok(()) => {}
                        Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                            fs::copy(&source, &destination)?;
                        }
                        Err(error) => {
                            return Err(error).with_context(|| {
                                format!("materialize debug object {}", destination.display())
                            });
                        }
                    }
                }
                fs::write(stage.join(DEBUG_MARKER), serde_json::to_vec(&manifest)?)?;
                Ok(())
            })();
            if let Err(error) = stage_result {
                return match fs::remove_dir_all(&stage) {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(error.context(format!(
                        "also failed to remove debug stage {}: {cleanup_error}",
                        stage.display()
                    ))),
                };
            }
        }

        if unchanged {
            self.export_file(hash, dest, executable, staged)?;
            self.remove_abandoned_debug_work_directories(parent, &manifest.destination)?;
            return Ok(());
        }

        let backup = if debug_exists {
            let backup = self.create_debug_work_directory(&debug_dir, "backup", &manifest)?;
            if let Err(rename_error) = fs::rename(&debug_dir, backup.join("previous")) {
                let mut error = anyhow!(rename_error)
                    .context(format!("back up debug directory {}", debug_dir.display()));
                if let Err(cleanup_error) = fs::remove_dir_all(&backup) {
                    error = error.context(format!(
                        "also failed to remove debug backup {}: {cleanup_error}",
                        backup.display()
                    ));
                }
                return Err(error);
            }
            Some(backup)
        } else {
            None
        };
        let install_result = if objects.is_empty() {
            Ok(())
        } else {
            let stage = owned_stage.as_ref().context("missing owned debug stage")?;
            fs::rename(stage, &debug_dir)
        };
        if let Err(error) = install_result {
            let mut error = anyhow!(error).context(format!("install {}", debug_dir.display()));
            if let Some(backup) = &backup {
                if let Err(restore_error) = fs::rename(backup.join("previous"), &debug_dir) {
                    error = error.context(format!(
                        "also failed to restore debug directory {}: {restore_error}",
                        debug_dir.display()
                    ));
                } else if let Err(cleanup_error) = fs::remove_dir_all(backup) {
                    error = error.context(format!(
                        "also failed to remove debug backup {}: {cleanup_error}",
                        backup.display()
                    ));
                }
            }
            if let Some(stage) = owned_stage {
                if let Err(cleanup_error) = fs::remove_dir_all(&stage) {
                    error = error.context(format!(
                        "also failed to remove debug stage {}: {cleanup_error}",
                        stage.display()
                    ));
                }
            }
            return Err(error);
        }

        match self.export_file(hash, dest, executable, staged) {
            Ok(()) => {}
            Err(error) => {
                let mut error = error.context("export binary after installing debug directory");
                if !objects.is_empty() {
                    if let Err(remove_error) = fs::remove_dir_all(&debug_dir) {
                        error = error.context(format!(
                            "also failed to remove newly installed debug directory {}: {remove_error}",
                            debug_dir.display()
                        ));
                        return Err(error);
                    }
                }
                if let Some(backup) = &backup {
                    if let Err(restore_error) = fs::rename(backup.join("previous"), &debug_dir) {
                        error = error.context(format!(
                            "also failed to restore debug directory {}: {restore_error}",
                            debug_dir.display()
                        ));
                    } else if let Err(cleanup_error) = fs::remove_dir_all(backup) {
                        error = error.context(format!(
                            "also failed to remove debug backup {}: {cleanup_error}",
                            backup.display()
                        ));
                    }
                }
                return Err(error);
            }
        };
        if let Some(backup) = backup {
            fs::remove_dir_all(&backup)
                .with_context(|| format!("remove old debug directory {}", backup.display()))?;
        }
        self.remove_abandoned_debug_work_directories(parent, &manifest.destination)?;
        Ok(())
    }

    fn create_debug_work_directory(
        &self,
        debug_dir: &Path,
        kind: &str,
        manifest: &DebugManifest,
    ) -> Result<PathBuf> {
        loop {
            let path = self.debug_work_path(debug_dir, kind);
            match fs::create_dir(&path) {
                Ok(()) => {
                    if let Err(error) =
                        fs::write(path.join(DEBUG_MARKER), serde_json::to_vec(manifest)?)
                    {
                        fs::remove_dir_all(&path).ok();
                        return Err(error)
                            .with_context(|| format!("mark debug {kind} {}", path.display()));
                    }
                    return Ok(path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("create debug {kind} {}", path.display()))
                }
            }
        }
    }

    fn remove_abandoned_debug_work_directories(
        &self,
        parent: &Path,
        destination: &str,
    ) -> Result<()> {
        for entry in fs::read_dir(parent).with_context(|| format!("read {}", parent.display()))? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with(".corgi-debug-stage-") && !name.starts_with(".corgi-debug-backup-")
            {
                continue;
            }
            let path = entry.path();
            let owned = fs::read(path.join(DEBUG_MARKER))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<DebugManifest>(&bytes).ok())
                .is_some_and(|manifest| manifest.destination == destination);
            if owned {
                fs::remove_dir_all(&path)
                    .with_context(|| format!("remove abandoned debug work {}", path.display()))?;
            }
        }
        Ok(())
    }

    fn debug_work_path(&self, debug_dir: &Path, kind: &str) -> PathBuf {
        debug_dir.with_file_name(format!(
            ".corgi-debug-{kind}-{}-{}",
            std::process::id(),
            self.counter.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Best-effort: record the just-verified/just-written destination stat.
    fn write_export_hint(&self, hint_path: &Path, dest: &Path, hash: &str) {
        if let Ok(md) = fs::metadata(dest) {
            let key = stat_key(&md);
            if let Ok(bytes) = serde_json::to_vec(&(key.0, key.1, key.2, hash)) {
                self.write_atomic(hint_path, &bytes).ok();
            }
        }
    }
}

/// Publish an immutable content-addressed blob without replacing an existing
/// inode. On Linux, `rename(2)` over a live CAS entry drops the replaced
/// inode's link count to zero; a concurrent `link(2)` that resolved the old
/// dentry before the rename then fails with `ENOENT` in `vfs_link()`.
fn publish_cas_file(temporary: &Path, destination: &Path) -> std::io::Result<bool> {
    match fs::hard_link(temporary, destination) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Cleanup can remove the empty parent between its creation and publication.
            let parent = destination.parent().ok_or(error)?;
            fs::create_dir_all(parent)?;
            match fs::hard_link(temporary, destination) {
                Ok(()) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}

/// Hard-link a CAS blob, tolerating a transient Linux `vfs_link()` `ENOENT`
/// if another process (such as an older Corgi binary or corrupt-blob repair)
/// replaced `src`'s inode while `link(2)` was in flight.
fn hard_link_cas(src: &Path, dest: &Path) -> std::io::Result<()> {
    for attempt in 0..3 {
        match fs::hard_link(src, dest) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound && attempt < 2 && src.exists() =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

fn publish_atomic_file(temporary: &Path, destination: &Path) -> std::io::Result<()> {
    match fs::rename(temporary, destination) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Cleanup can remove the empty parent between its creation and publication.
            let parent = destination.parent().ok_or(error)?;
            fs::create_dir_all(parent)?;
            fs::rename(temporary, destination)
        }
        result => result,
    }
}

fn trim_manifest_directory(directory: &Path, cutoff: std::time::SystemTime) -> Result<(u64, u64)> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("reading manifests {}", directory.display()));
        }
    };
    let mut files = 0;
    let mut bytes = 0;
    for entry in entries {
        let path = entry?.path();
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if metadata.is_file()
            && metadata.modified().is_ok_and(|modified| modified < cutoff)
            && fs::remove_file(&path).is_ok()
        {
            files += 1;
            bytes += metadata.len();
        }
    }
    match fs::remove_dir(directory) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("removing manifest directory {}", directory.display()));
        }
    }
    Ok((files, bytes))
}

fn debug_directory_is_complete(
    store: &Store,
    directory: &Path,
    manifest: &DebugManifest,
) -> Result<bool> {
    if !directory.is_dir() {
        return Ok(false);
    }
    let expected: BTreeSet<&str> = manifest
        .objects
        .iter()
        .map(|(file_name, _)| file_name.as_str())
        .chain(std::iter::once(DEBUG_MARKER))
        .collect();
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(directory).with_context(|| format!("read {}", directory.display()))? {
        let entry = entry?;
        let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
            return Ok(false);
        };
        if !entry.file_type()?.is_file() {
            return Ok(false);
        }
        actual.insert(file_name);
    }
    if actual.iter().map(String::as_str).collect::<BTreeSet<_>>() != expected {
        return Ok(false);
    }
    for (file_name, expected_hash) in &manifest.objects {
        let source = fs::metadata(store.cache_path(expected_hash))?;
        let exported = fs::metadata(directory.join(file_name))?;
        use std::os::unix::fs::MetadataExt;
        if (source.dev(), source.ino()) != (exported.dev(), exported.ino())
            && sha256_file(&directory.join(file_name))? != *expected_hash
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod manifest_publication_tests {
    use super::{
        publish_atomic_file, trim_manifest_directory, ReadSetManifestEntry, Store, StoreLimits,
    };
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime};

    #[test]
    fn publication_recovers_after_cleanup_removes_the_parent() {
        let fixture = TestStore::new();
        let store = &fixture.store;
        let destination = store.manifest_path("key", "entry");
        let parent = destination.parent().unwrap();
        let entry = ReadSetManifestEntry {
            files: vec![("src/lib.rs".into(), "hash".into())],
        };
        fs::create_dir_all(parent).unwrap();
        let temporary = store.tmp_path("manifest");
        fs::write(&temporary, serde_json::to_vec(&entry).unwrap()).unwrap();

        assert_eq!(
            store.trim_manifest_entries(SystemTime::now()).unwrap(),
            (0, 0)
        );
        assert!(!parent.exists());
        publish_atomic_file(&temporary, &destination).unwrap();

        assert!(!temporary.exists());
        let entries = store.list_manifest_entries("key").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "entry");
        assert_eq!(entries[0].1.files, entry.files);
    }

    #[test]
    fn cleanup_preserves_a_newly_published_manifest() {
        let fixture = TestStore::new();
        let store = &fixture.store;
        let entry = ReadSetManifestEntry { files: Vec::new() };
        store.save_manifest_entry("key", "old", &entry).unwrap();
        let old_path = store.manifest_path("key", "old");
        let old_bytes = fs::metadata(&old_path).unwrap().len();
        fs::File::open(&old_path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        store.save_manifest_entry("key", "new", &entry).unwrap();

        let cutoff = SystemTime::now() - Duration::from_secs(24 * 3600);
        assert_eq!(store.trim_manifest_entries(cutoff).unwrap(), (1, old_bytes));

        assert!(!old_path.exists());
        let entries = store.list_manifest_entries("key").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "new");
        assert_eq!(entries[0].1.files, entry.files);
    }

    #[test]
    fn cleanup_tolerates_a_directory_removed_by_another_cleaner() {
        let fixture = TestStore::new();
        let directory = fixture.store.root.join("manifests/key");
        fs::create_dir_all(&directory).unwrap();
        fs::remove_dir(&directory).unwrap();

        assert_eq!(
            trim_manifest_directory(&directory, SystemTime::now()).unwrap(),
            (0, 0)
        );
        assert!(!directory.exists());
    }

    #[test]
    fn publication_returns_an_error_if_the_retry_fails() {
        let fixture = TestStore::new();
        let destination = fixture.store.manifest_path("key", "entry");
        let missing_temporary = fixture.store.tmp_path("missing");

        let error = publish_atomic_file(&missing_temporary, &destination).unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(destination.parent().unwrap().is_dir());
        assert!(!destination.exists());
    }

    #[test]
    fn failed_atomic_write_removes_the_temporary_file() {
        let fixture = TestStore::new();
        let destination = fixture.store.manifest_path("key", "entry");
        fs::create_dir_all(&destination).unwrap();

        let error = fixture
            .store
            .write_atomic(&destination, b"manifest")
            .unwrap_err();

        assert!(error.to_string().contains("atomic write"));
        assert!(destination.is_dir());
        assert!(fs::read_dir(fixture.store.root.join("tmp"))
            .unwrap()
            .next()
            .is_none());
    }

    #[test]
    fn cas_publication_preserves_existing_inode_and_heals_corrupt_blob() {
        use std::os::unix::fs::MetadataExt;

        let fixture = TestStore::new();
        let store = &fixture.store;
        let payload = b"deterministic rmeta payload";

        let hash = store.insert_bytes(payload).unwrap();
        let cas_path = store.cache_path(&hash);
        let original_inode = fs::metadata(&cas_path).unwrap().ino();

        // A concurrent insert_hashed with identical content leaves the live inode intact.
        let staged = store.tmp_path("dup-insert");
        fs::write(&staged, payload).unwrap();
        assert_eq!(store.insert_hashed(&staged, hash.clone()).unwrap(), hash);
        assert!(!staged.exists());
        assert_eq!(fs::metadata(&cas_path).unwrap().ino(), original_inode);

        // A concurrent verified remote publish leaves a valid live inode intact.
        let remote_tmp = store.tmp_path("dup-remote");
        fs::write(&remote_tmp, payload).unwrap();
        store
            .publish_verified_blob(&remote_tmp, &hash, |existing| {
                fs::read(existing).ok().as_deref() == Some(payload.as_slice())
            })
            .unwrap();
        fs::remove_file(&remote_tmp).ok();
        assert_eq!(fs::metadata(&cas_path).unwrap().ino(), original_inode);

        // If an existing entry is corrupt, publish_verified_blob replaces it.
        fs::write(&cas_path, b"corrupted").unwrap();
        let repair_tmp = store.tmp_path("repair-remote");
        fs::write(&repair_tmp, payload).unwrap();
        store
            .publish_verified_blob(&repair_tmp, &hash, |existing| {
                fs::read(existing).ok().as_deref() == Some(payload.as_slice())
            })
            .unwrap();
        assert_eq!(fs::read(&cas_path).unwrap(), payload);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn executable_export_keeps_writers_out_of_the_forking_process() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let fixture = TestStore::new();
        let store = &fixture.store;
        let destination = store.root.join("harness");
        let hash = store.insert_bytes(&vec![42; 256 * 1024]).unwrap();

        // Substitute a small pipe for the staging inode. Once the first byte
        // arrives the copy cannot finish until we drain it, so a concurrent
        // fork would inherit any writer in this process, even with O_CLOEXEC.
        let staging = store
            .root
            .join(format!(".corgi-tmp-{}", std::process::id()));
        let path = std::ffi::CString::new(staging.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let pipe = fs::File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&staging)
            .unwrap();
        let pipe_metadata = pipe.metadata().unwrap();
        let fd = pipe.as_raw_fd();
        assert!(unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, 4096) } > 0);
        std::thread::scope(|scope| {
            let export = scope.spawn(|| store.export(&hash, &destination, true));
            let mut event = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(unsafe { libc::poll(&mut event, 1, 10000) }, 1);
            assert_eq!(event.revents, libc::POLLIN);
            let handles = fs::read_dir("/proc/self/fd")
                .unwrap()
                .flatten()
                .filter_map(|entry| fs::metadata(entry.path()).ok())
                .filter(|metadata| {
                    metadata.dev() == pipe_metadata.dev() && metadata.ino() == pipe_metadata.ino()
                })
                .count();
            drop(pipe); // Break the blocked copy before joining the worker.
            export.join().unwrap().unwrap_err();
            assert_eq!(handles, 1, "only the test reader should be open in Corgi");
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn executable_export_replaces_a_busy_harness_without_waiting_for_its_writer() {
        use std::process::{Command, Stdio};

        let fixture = TestStore::new();
        let store = &fixture.store;
        let harness = store.root.join("harness");
        let original = store.insert_bytes(b"#!/bin/sh\nexit 1\n").unwrap();
        store.export(&original, &harness, true).unwrap();

        // Retain a writable descriptor in a sibling until we close its stdin.
        let writer = fs::File::options().write(true).open(&harness).unwrap();
        let mut sibling = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(writer)
            .spawn()
            .unwrap();
        let list = || Command::new(&harness).arg("--list").status();
        assert_eq!(
            list().unwrap_err().kind(),
            std::io::ErrorKind::ExecutableFileBusy
        );
        let replacement = store.insert_bytes(b"#!/bin/sh\nexit 0\n").unwrap();
        store.export(&replacement, &harness, true).unwrap();
        assert!(list().unwrap().success());
        assert!(sibling.wait().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retention_does_not_open_pooled_executables_for_writing() {
        use std::io::Read;
        use std::os::fd::FromRawFd;

        let fixture = TestStore::new();
        let store = &fixture.store;
        fs::create_dir(store.root.join("pool-link")).unwrap();
        let hash = store.insert_bytes(b"build script").unwrap();
        let pooled = store
            .materialize_pool_link(&hash, "build-script", true)
            .unwrap();
        let blob = store.cache_path(&hash);
        fs::File::open(&blob)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();

        // Watch the inode instead of racing an exec against a short-lived fd.
        let path = std::ffi::CString::new(pooled.as_os_str().as_encoded_bytes()).unwrap();
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        let mut events = unsafe { fs::File::from_raw_fd(fd) };
        let watch = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_CLOSE_WRITE) };
        assert!(watch >= 0, "{}", std::io::Error::last_os_error());

        Store::touch_used(&blob);
        assert!(fs::metadata(&pooled).unwrap().modified().unwrap() > SystemTime::UNIX_EPOCH);
        assert_eq!(
            events.read(&mut [0; 256]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn cleanup_propagates_errors_other_than_a_missing_directory() {
        let fixture = TestStore::new();
        let directory = fixture.store.root.join("manifests/key");
        fs::write(&directory, b"not a directory").unwrap();

        assert!(trim_manifest_directory(&directory, SystemTime::now()).is_err());
        assert_eq!(fs::read(directory).unwrap(), b"not a directory");
    }

    struct TestStore {
        store: Store,
    }

    impl TestStore {
        fn new() -> Self {
            static NEXT_TEST: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "corgi-manifest-publication-{}-{}",
                std::process::id(),
                NEXT_TEST.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(root.join("tmp")).unwrap();
            fs::create_dir_all(root.join("manifests")).unwrap();
            Self {
                store: Store {
                    root,
                    counter: AtomicU64::new(0),
                    limits: StoreLimits::default(),
                },
            }
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.store.root).unwrap();
        }
    }
}

/// rustc hard-links reused objects into its output directory. Debug exports
/// become read-only, but rustc needs its incremental copy to stay writable.
pub(crate) fn detach_incremental_object(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fs::metadata(path)?.nlink() > 1 {
            // A new destination lets APFS clone the object without copying its data.
            let copy = path.with_extension("corgi-detached");
            fs::copy(path, &copy).with_context(|| format!("detaching {}", path.display()))?;
            fs::rename(&copy, path).with_context(|| format!("replacing {}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod debug_export_tests {
    use super::{sha256_hex, DebugManifest, Store, StoreLimits, DEBUG_MARKER};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    #[test]
    fn debug_objects_are_hard_links_to_cas() {
        use std::os::unix::fs::MetadataExt;

        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let incremental = root.join("session.o");
        let output = root.join("object.o");
        fs::write(&incremental, b"object").unwrap();
        fs::hard_link(&incremental, &output).unwrap();
        super::detach_incremental_object(&output).unwrap();
        let (object_hash, _) = store.insert_file_scan(&output, b"needle").unwrap();
        let destination = root.join("bin/program");
        store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)],
            )
            .unwrap();

        let source = fs::metadata(store.cache_path(&object_hash)).unwrap();
        let exported =
            fs::metadata(Store::debug_dir(&destination).unwrap().join("object.o")).unwrap();
        assert_eq!(source.ino(), exported.ino());
        let session = fs::metadata(&incremental).unwrap();
        assert_ne!(session.ino(), exported.ino());
        assert!(!session.permissions().readonly());
        assert!(source.permissions().readonly());
        assert!(exported.permissions().readonly());
        // Root bypasses Unix permission bits, unlike a normal developer process.
        if unsafe { libc::geteuid() } != 0 {
            assert!(fs::write(
                Store::debug_dir(&destination).unwrap().join("object.o"),
                b"corrupt"
            )
            .is_err());
        }
        assert_eq!(fs::read(store.cache_path(&object_hash)).unwrap(), b"object");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn protects_unowned_paths_and_rolls_back_on_binary_failure() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let object_hash = add_blob(&store, b"object");
        let destination = root.join("bin/program");
        let debug_dir = Store::debug_dir(&destination).unwrap();
        fs::create_dir_all(&debug_dir).unwrap();
        fs::write(debug_dir.join("mine"), b"keep").unwrap();
        assert!(store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)]
            )
            .is_err());
        assert_eq!(fs::read(debug_dir.join("mine")).unwrap(), b"keep");

        fs::remove_dir_all(&debug_dir).unwrap();
        store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)],
            )
            .unwrap();
        assert!(store
            .export_with_debug(
                &"0".repeat(64),
                &destination,
                false,
                &[("replacement.o", &object_hash)]
            )
            .is_err());
        assert!(debug_dir.join("object.o").is_file());
        assert!(!debug_dir.join("replacement.o").exists());
        assert!(debug_dir.join(DEBUG_MARKER).is_file());

        assert!(store
            .export_with_debug(&"0".repeat(64), &destination, false, &[])
            .is_err());
        assert!(debug_dir.join("object.o").is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repairs_corrupted_warm_debug_object() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let object_hash = add_blob(&store, b"object");
        let destination = root.join("bin/program");
        store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)],
            )
            .unwrap();

        let debug_dir = Store::debug_dir(&destination).unwrap();
        fs::remove_file(debug_dir.join("object.o")).unwrap();
        fs::write(debug_dir.join("object.o"), b"corrupt").unwrap();
        store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)],
            )
            .unwrap();
        assert_eq!(fs::read(debug_dir.join("object.o")).unwrap(), b"object");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn independent_stores_serialize_exports_to_one_parent() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let first_hash = add_blob(&store, b"first");
        let second_hash = add_blob(&store, b"second");
        let destination = root.join("bin/program");
        let second_store = Store {
            root: store.root.clone(),
            counter: AtomicU64::new(0),
            limits: StoreLimits::default(),
        };

        std::thread::scope(|scope| {
            scope.spawn(|| {
                store
                    .export_with_debug(
                        &binary_hash,
                        &destination,
                        false,
                        &[("first.o", &first_hash)],
                    )
                    .unwrap();
            });
            scope.spawn(|| {
                second_store
                    .export_with_debug(
                        &binary_hash,
                        &destination,
                        false,
                        &[("second.o", &second_hash)],
                    )
                    .unwrap();
            });
        });

        let debug_dir = Store::debug_dir(&destination).unwrap();
        let first_won = debug_dir.join("first.o").is_file();
        let second_won = debug_dir.join("second.o").is_file();
        assert_ne!(first_won, second_won);
        let marker = fs::read(debug_dir.join(DEBUG_MARKER)).unwrap();
        let marker = String::from_utf8(marker).unwrap();
        assert_eq!(marker.contains("first.o"), first_won);
        assert_eq!(marker.contains("second.o"), second_won);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preserves_colliding_unowned_stage_directory() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let object_hash = add_blob(&store, b"object");
        let destination = root.join("bin/program");
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        let colliding_stage = destination
            .parent()
            .unwrap()
            .join(format!(".corgi-debug-stage-{}-0", std::process::id()));
        fs::create_dir(&colliding_stage).unwrap();
        fs::write(colliding_stage.join("unowned"), b"keep").unwrap();

        store
            .export_with_debug(
                &binary_hash,
                &destination,
                false,
                &[("object.o", &object_hash)],
            )
            .unwrap();

        assert_eq!(fs::read(colliding_stage.join("unowned")).unwrap(), b"keep");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn removes_abandoned_work_only_for_export_destination() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let destination = root.join("bin/program");
        let parent = destination.parent().unwrap();
        fs::create_dir_all(parent).unwrap();

        let abandoned_stage = parent.join(".corgi-debug-stage-abandoned");
        let abandoned_backup = parent.join(".corgi-debug-backup-abandoned");
        let unrelated_stage = parent.join(".corgi-debug-stage-unrelated");
        let unowned_backup = parent.join(".corgi-debug-backup-unowned");
        for path in [
            &abandoned_stage,
            &abandoned_backup,
            &unrelated_stage,
            &unowned_backup,
        ] {
            fs::create_dir(path).unwrap();
        }
        write_work_marker(&abandoned_stage, "program");
        write_work_marker(&abandoned_backup, "program");
        write_work_marker(&unrelated_stage, "other-program");
        fs::write(unowned_backup.join("keep"), b"keep").unwrap();

        store
            .export_with_debug(&binary_hash, &destination, false, &[])
            .unwrap();

        assert!(!abandoned_stage.exists());
        assert!(!abandoned_backup.exists());
        assert!(unrelated_stage.exists());
        assert_eq!(fs::read(unowned_backup.join("keep")).unwrap(), b"keep");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_debug_export_preserves_unowned_debug_paths() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");

        for (destination, directory) in [
            (root.join("bin/directory"), true),
            (root.join("bin/file"), false),
        ] {
            let debug_dir = Store::debug_dir(&destination).unwrap();
            if directory {
                fs::create_dir_all(&debug_dir).unwrap();
                fs::write(debug_dir.join("keep"), b"keep").unwrap();
            } else {
                fs::write(&debug_dir, b"keep").unwrap();
            }
            store
                .export_with_debug(&binary_hash, &destination, false, &[])
                .unwrap();
            if directory {
                assert_eq!(fs::read(debug_dir.join("keep")).unwrap(), b"keep");
            } else {
                assert_eq!(fs::read(debug_dir).unwrap(), b"keep");
            }
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unsafe_object_names() {
        let (store, root) = test_store();
        let binary_hash = add_blob(&store, b"binary");
        let destination = root.join("bin/program");
        for name in ["", "../escape.o", "nested/object.o", DEBUG_MARKER] {
            assert!(store
                .export_with_debug(&binary_hash, &destination, false, &[(name, &binary_hash)])
                .is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    fn test_store() -> (Store, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "corgi-store-debug-test-{}-{}",
            std::process::id(),
            NEXT_TEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(root.join("cache")).unwrap();
        fs::create_dir_all(root.join("hints")).unwrap();
        fs::create_dir_all(root.join("tmp")).unwrap();
        (
            Store {
                root: root.clone(),
                counter: AtomicU64::new(0),
                limits: StoreLimits::default(),
            },
            root,
        )
    }

    fn add_blob(store: &Store, bytes: &[u8]) -> String {
        let hash = sha256_hex(bytes);
        let path = store.cache_path(&hash);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
        hash
    }

    fn write_work_marker(path: &std::path::Path, destination: &str) {
        let manifest = DebugManifest {
            destination: destination.to_string(),
            objects: Vec::new(),
        };
        fs::write(
            path.join(DEBUG_MARKER),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }
}

#[cfg(test)]
mod pool_name_tests {
    use super::Store;

    #[test]
    fn action_key_is_spliced_before_the_extension() {
        let key = "1111222233334444ffffffffffffffff";
        assert_eq!(
            Store::pool_file_name("libfoo-aaaabbbbccccdddd.rlib", key),
            "libfoo-aaaabbbbccccdddd-1111222233334444.rlib"
        );
        assert_eq!(
            Store::pool_file_name("build_script_build-aaaabbbbccccdddd", key),
            "build_script_build-aaaabbbbccccdddd-1111222233334444"
        );
    }

    #[test]
    fn names_already_embedding_the_key_pass_through() {
        let key = "aaaabbbbccccddddffffffffffffffff";
        assert_eq!(
            Store::pool_file_name("libfoo-aaaabbbbccccdddd.rlib", key),
            "libfoo-aaaabbbbccccdddd.rlib"
        );
    }

    #[test]
    fn rmeta_and_rlib_of_one_action_share_the_locator_group() {
        // rustc's crate locator groups flavor candidates by the file-name
        // remainder after lib<name><extra-filename>; transitive resolution
        // only sees the rlib when the pair shares that remainder.
        let key = "1111222233334444ffffffffffffffff";
        let rmeta = Store::pool_file_name("libfoo-aaaabbbbccccdddd.rmeta", key);
        let rlib = Store::pool_file_name("libfoo-aaaabbbbccccdddd.rlib", key);
        assert_eq!(
            rmeta.strip_suffix(".rmeta").unwrap(),
            rlib.strip_suffix(".rlib").unwrap()
        );
    }

    #[test]
    fn hash_file_set_cached_preserves_hints_across_subsets() {
        let dir = std::env::temp_dir().join(format!("corgi-hint-subset-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.join("store")).unwrap();
        let pkg = dir.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("a.rs"), b"fn a() {}").unwrap();
        std::fs::write(pkg.join("b.rs"), b"fn b() {}").unwrap();

        let all = vec![
            std::path::PathBuf::from("a.rs"),
            std::path::PathBuf::from("b.rs"),
        ];
        let subset = vec![std::path::PathBuf::from("a.rs")];

        let first = store.hash_file_set_cached(&pkg, &all).unwrap();
        // Querying a subset must not evict b.rs from the package's hint file.
        store.hash_file_set_cached(&pkg, &subset).unwrap();
        let before = super::REHASHED_FILES.load(std::sync::atomic::Ordering::Relaxed);
        let second = store.hash_file_set_cached(&pkg, &all).unwrap();
        let after = super::REHASHED_FILES.load(std::sync::atomic::Ordering::Relaxed);

        assert_eq!(first, second);
        assert_eq!(before, after, "subset query evicted cached file hints");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_skips_rehashing_previous_exported_file_when_blob_changes() {
        let dir = std::env::temp_dir().join(format!("corgi-export-hint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.join("store")).unwrap();
        let dest = dir.join("target/app");

        let hash_one = store.insert_bytes(&vec![b'a'; 4096]).unwrap();
        let hash_two = store.insert_bytes(&vec![b'b'; 8192]).unwrap();

        store.export(&hash_one, &dest, false).unwrap();
        let before = super::EXPORT_CHECK_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        store.export(&hash_two, &dest, false).unwrap();
        let after = super::EXPORT_CHECK_BYTES.load(std::sync::atomic::Ordering::Relaxed);

        assert_eq!(
            before, after,
            "overwriting a hinted export re-hashed old bytes"
        );
        assert_eq!(std::fs::read(&dest).unwrap(), vec![b'b'; 8192]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod scan_tests {
    use super::sha256_file_scan;

    fn scan(content: &[u8], needle: &[u8]) -> bool {
        let path = std::env::temp_dir().join(format!("corgi-scan-test-{}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        let (_, found) = sha256_file_scan(&path, needle).unwrap();
        std::fs::remove_file(&path).ok();
        found
    }

    #[test]
    fn finds_needle_across_chunk_boundary() {
        // The hasher reads 64 KiB chunks; plant the needle straddling the
        // first boundary so half sits in each read.
        let needle = b"/Users/conrad/worktrees/zed-one";
        let mut content = vec![b'x'; (1 << 16) - 10];
        content.extend_from_slice(needle);
        content.extend_from_slice(&vec![b'y'; 1 << 16]);
        assert!(scan(&content, needle));
        // Same content without the needle is clean.
        let clean = vec![b'x'; (1 << 17) + 21];
        assert!(!scan(&clean, needle));
        // Needle at the very start and very end.
        let mut head = needle.to_vec();
        head.extend_from_slice(&[b'z'; 100]);
        assert!(scan(&head, needle));
        let mut tail = vec![b'z'; (1 << 16) * 2];
        tail.extend_from_slice(needle);
        assert!(scan(&tail, needle));
    }
}
