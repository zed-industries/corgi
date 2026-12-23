//! Optional R2 transport. Object expiry (30 days) is a bucket lifecycle policy:
//! this module neither touches objects nor performs remote garbage collection.
use crate::store::{hex, Store};
use anyhow::{bail, ensure, Context, Result};
use curl::easy::{Easy, List, ReadError, SslOpt};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::Duration,
};

pub const NAMESPACE: &str = "corgi/v4";
pub const PUT_CONCURRENCY: usize = 16;

/// Scale remote GET workers for network-bound R2 hydration while staying ahead
/// of local compiler threads.
pub fn get_concurrency() -> usize {
    let parallelism = std::thread::available_parallelism().map_or(8, usize::from);
    get_concurrency_for_parallelism(parallelism)
}

fn get_concurrency_for_parallelism(parallelism: usize) -> usize {
    parallelism.saturating_mul(2).clamp(16, 32)
}
pub const DEFAULT_MAX_EXECUTABLE_BYTES: u64 = 32 * 1024 * 1024;
const BLOB_ZSTD_LEVEL: i32 = 3;
const STREAM_BUFFER_BYTES: usize = 64 * 1024;
const MAX_RECORD: u64 = 4 * 1024 * 1024;
const MAX_BLOB: u64 = 2 * 1024 * 1024 * 1024;

fn default_max_executable_bytes() -> u64 {
    DEFAULT_MAX_EXECUTABLE_BYTES
}

#[derive(Clone, Copy)]
struct RequestTimeouts {
    low_speed_limit: u32,
    low_speed_time: Duration,
    max_time: Option<Duration>,
}

impl RequestTimeouts {
    const METADATA: Self = Self {
        low_speed_limit: 1024,
        low_speed_time: Duration::from_secs(15),
        max_time: Some(Duration::from_secs(30)),
    };

    // An optional hint isn't worth waiting for libcurl's next idle progress
    // callback when the compiler has already finished.
    const READ_SET_INDEX: Self = Self {
        max_time: Some(Duration::from_millis(500)),
        ..Self::METADATA
    };

    const DOWNLOAD_BLOB: Self = Self {
        low_speed_limit: 1024,
        low_speed_time: Duration::from_secs(30),
        max_time: None,
    };

    const UPLOAD_RECORD: Self = Self {
        low_speed_limit: 16 * 1024,
        low_speed_time: Duration::from_secs(15),
        max_time: Some(Duration::from_secs(30)),
    };

    const UPLOAD_BLOB: Self = Self {
        low_speed_limit: 16 * 1024,
        low_speed_time: Duration::from_secs(15),
        max_time: None,
    };
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    /// Public URL, or an HTTPS R2 S3 bucket URL matched in ~/.config/corgi/credentials.
    pub read_url: String,
    #[serde(default)]
    pub macos_cache_path: Option<PathBuf>,
    #[serde(default)]
    pub op_access_key_id: Option<String>,
    #[serde(default)]
    pub op_secret_access_key: Option<String>,
    /// Maximum total uncompressed output size (in bytes) for publishing
    /// executable (`Bin` / `Test`) actions. Set to 0 to skip all executable
    /// uploads while still publishing libraries, build scripts, and test runs.
    #[serde(default = "default_max_executable_bytes")]
    pub max_executable_bytes: u64,
}

pub fn configured_cache(dir: &Path) -> Result<Option<Config>> {
    #[derive(Deserialize)]
    struct CacheOnly {
        cache: Option<Config>,
    }

    let Some(path) = crate::build::find_corgi_toml(dir) else {
        return Ok(None);
    };
    let source =
        fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let parsed: CacheOnly =
        toml::from_str(&source).with_context(|| format!("parsing {}", path.display()))?;
    Ok(parsed.cache)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlobState {
    InFlight,
    Known,
}

/// Deduplicates per-blob HEAD/compress/PUT work across concurrent publisher
/// workers in the same process without holding the lock across I/O.
#[derive(Default)]
struct BlobUploadRegistry {
    states: Mutex<HashMap<String, BlobState>>,
    cv: Condvar,
}

struct InFlightBlobGuard<'a> {
    registry: &'a BlobUploadRegistry,
    hash: String,
    committed: bool,
}

impl BlobUploadRegistry {
    fn acquire<'a>(
        &'a self,
        hash: &str,
        cancel: &AtomicBool,
    ) -> Result<Option<InFlightBlobGuard<'a>>> {
        let mut states = self.states.lock().unwrap();
        loop {
            check_cancelled(cancel)?;
            match states.get(hash).copied() {
                Some(BlobState::Known) => return Ok(None),
                Some(BlobState::InFlight) => {
                    states = self
                        .cv
                        .wait_timeout(states, Duration::from_millis(20))
                        .unwrap()
                        .0;
                }
                None => {
                    states.insert(hash.to_owned(), BlobState::InFlight);
                    return Ok(Some(InFlightBlobGuard {
                        registry: self,
                        hash: hash.to_owned(),
                        committed: false,
                    }));
                }
            }
        }
    }
}

impl InFlightBlobGuard<'_> {
    fn mark_known(mut self) {
        let mut states = self.registry.states.lock().unwrap();
        states.insert(self.hash.clone(), BlobState::Known);
        self.committed = true;
        self.registry.cv.notify_all();
    }
}

impl Drop for InFlightBlobGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut states = self.registry.states.lock().unwrap();
            if states.get(&self.hash).copied() == Some(BlobState::InFlight) {
                states.remove(&self.hash);
            }
            self.registry.cv.notify_all();
        }
    }
}

#[derive(Clone)]
pub struct Cache {
    config: Config,
    read_access: ReadAccess,
    known_remote_blobs: Arc<BlobUploadRegistry>,
}

/// Separate handles prevent public reads from inheriting authenticated state.
struct Connections {
    public: Easy,
    authenticated: Easy,
}

thread_local! {
    static CONNECTIONS: RefCell<Connections> = RefCell::new(Connections {
        public: Easy::new(),
        authenticated: Easy::new(),
    });
}

pub struct BlobRef<'a> {
    pub hash: &'a str,
    pub path: &'a Path,
}

#[derive(Debug)]
pub struct ReadCancelled;

impl std::fmt::Display for ReadCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("remote request cancelled")
    }
}

impl std::error::Error for ReadCancelled {}

#[derive(Debug)]
struct TransientRequestFailure;

impl std::fmt::Display for TransientRequestFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("temporary R2 request failure")
    }
}

impl std::error::Error for TransientRequestFailure {}

impl Config {
    pub fn ready_macos_cache_path(&self) -> Result<Option<PathBuf>> {
        if !cfg!(target_os = "macos") {
            return Ok(None);
        }
        let Some(path) = &self.macos_cache_path else {
            return Ok(None);
        };
        ensure!(path.is_absolute(), "macos-cache-path must be absolute");
        if !path.is_dir() || fs::canonicalize(path)? != *path {
            return Ok(None);
        }
        validate_base_url(&self.read_url)?;
        if matches!(ReadAccess::for_url(&self.read_url)?, ReadAccess::Disabled) {
            return Ok(None);
        }
        Ok(Some(path.clone()))
    }
}

pub fn is_cancelled(error: &anyhow::Error) -> bool {
    error.is::<ReadCancelled>()
}

fn check_cancelled(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ReadCancelled.into());
    }
    Ok(())
}

fn sleep_cancellable(duration: Duration, cancel: &AtomicBool) -> Result<()> {
    let deadline = std::time::Instant::now() + duration;
    while std::time::Instant::now() < deadline {
        check_cancelled(cancel)?;
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(20)));
    }
    check_cancelled(cancel)
}

#[derive(Debug)]
pub enum PublishOutcome {
    Published,
    AlreadyExists(Vec<u8>),
}

impl Cache {
    pub fn new(config: Config) -> Result<Self> {
        validate_base_url(&config.read_url)?;
        let read_access = ReadAccess::for_url(&config.read_url)?;
        if matches!(read_access, ReadAccess::Disabled) {
            eprintln!("Warning no credentials for remote cache configured");
        }
        Ok(Self {
            config,
            read_access,
            known_remote_blobs: Arc::new(BlobUploadRegistry::default()),
        })
    }

    pub fn can_read(&self) -> bool {
        !matches!(self.read_access, ReadAccess::Disabled)
    }

    pub fn max_executable_bytes(&self) -> u64 {
        self.config.max_executable_bytes
    }

    fn read_credentials(&self) -> Option<&Credentials> {
        match &self.read_access {
            ReadAccess::Authenticated(credentials) => Some(credentials),
            ReadAccess::Public | ReadAccess::Disabled => None,
        }
    }

    /// Returns None for HTTP 404; other failures retain their diagnostic cause.
    /// Callers treat errors as cache misses and validate the record's schema.
    pub fn fetch_record(&self, key: &str, cancel: &AtomicBool) -> Result<Option<Vec<u8>>> {
        ensure!(self.can_read(), "remote cache reads disabled");
        validate_hash(key)?;
        let bytes = self.fetch_metadata(
            &self.read_url(&format!("actions/{key}.json")),
            self.read_credentials(),
            cancel,
            RequestTimeouts::METADATA,
        )?;
        if let Some(bytes) = &bytes {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .context("invalid remote record JSON")?;
        }
        Ok(bytes)
    }

    fn fetch_metadata(
        &self,
        url: &str,
        credentials: Option<&Credentials>,
        cancel: &AtomicBool,
        timeouts: RequestTimeouts,
    ) -> Result<Option<Vec<u8>>> {
        let tmp = Temporary::new(&std::env::temp_dir())?;
        let status = Self::request(
            "GET",
            url,
            &tmp.0,
            None,
            credentials,
            MAX_RECORD,
            cancel,
            &[],
            timeouts,
        )?;
        if status == 404 {
            return Ok(None);
        }
        ensure!(status == 200, "R2 record returned HTTP {status}");
        Ok(Some(fs::read(&tmp.0)?))
    }

    pub fn fetch_read_sets(&self, key: &str, cancel: &AtomicBool) -> Result<Option<Vec<u8>>> {
        ensure!(self.can_read(), "remote cache reads disabled");
        validate_hash(key)?;
        self.fetch_metadata(
            &self.read_url(&format!("read-sets/{key}.json.zst")),
            self.read_credentials(),
            cancel,
            RequestTimeouts::READ_SET_INDEX,
        )
    }

    /// Merge only against the write bucket. Public read endpoints can be stale
    /// or belong to a different cache entirely.
    pub fn update_read_sets(
        &self,
        key: &str,
        cancel: &AtomicBool,
        merge: impl FnOnce(Option<&[u8]>) -> Result<Vec<u8>>,
    ) -> Result<()> {
        validate_hash(key)?;
        let config = WriteConfig::from_env()?;
        let url = config.object_url(&format!("read-sets/{key}.json.zst"));
        let previous = self.fetch_metadata(
            &url,
            Some(&config.credentials),
            cancel,
            RequestTimeouts::READ_SET_INDEX,
        )?;
        let bytes = merge(previous.as_deref())?;
        ensure!(bytes.len() as u64 <= MAX_RECORD, "read-set index too large");
        let input = Temporary::new(&std::env::temp_dir())?;
        fs::write(&input.0, bytes)?;
        let output = Temporary::new(&std::env::temp_dir())?;
        let status = Self::request(
            "PUT",
            &url,
            &output.0,
            Some(&input.0),
            Some(&config.credentials),
            MAX_RECORD,
            cancel,
            &[("Content-Type", "application/zstd")],
            RequestTimeouts::READ_SET_INDEX,
        )?;
        ensure!(
            (200..300).contains(&status),
            "R2 index upload returned HTTP {status}"
        );
        Ok(())
    }

    /// Verify a blob, downloading, decompressing, and atomically installing it only if needed.
    pub fn fetch_blob(&self, store: &Store, hash: &str, cancel: &AtomicBool) -> Result<()> {
        ensure!(self.can_read(), "remote cache reads disabled");
        validate_hash(hash)?;
        check_cancelled(cancel)?;
        let destination = store.cache_path(hash);
        if sha256_file_cancellable(&destination, cancel)
            .ok()
            .as_deref()
            == Some(hash)
        {
            return Ok(());
        }
        check_cancelled(cancel)?;
        let tmp_dir = store.root.join("tmp");
        let compressed = Temporary::new(&tmp_dir)?;
        let status = Self::request(
            "GET",
            &self.read_url(&format!("blobs/{hash}")),
            &compressed.0,
            None,
            self.read_credentials(),
            MAX_BLOB,
            cancel,
            &[],
            RequestTimeouts::DOWNLOAD_BLOB,
        )?;
        ensure!(status == 200, "remote blob {hash} returned HTTP {status}");
        check_cancelled(cancel)?;
        let temporary = Temporary::new(&tmp_dir)?;
        let digest = decompress_blob_and_hash(&compressed.0, &temporary.0, MAX_BLOB, cancel)
            .with_context(|| format!("decompressing remote blob {hash}"))?;
        check_cancelled(cancel)?;
        ensure!(
            digest == hash,
            "remote blob {hash} failed SHA-256 verification"
        );
        check_cancelled(cancel)?;
        store.publish_verified_blob(&temporary.0, hash, |existing| {
            sha256_file_cancellable(existing, cancel).ok().as_deref() == Some(hash)
        })?;
        Ok(())
    }

    /// Validate explicit write opt-in before the caller schedules any work.
    pub fn validate_write_config(&self) -> Result<()> {
        WriteConfig::from_env()?;
        Ok(())
    }

    /// Upload immutable content blobs ahead of record publication. Blobs are
    /// content-addressed and invisible until an action record references them,
    /// so overlapping blob upload with compilation cannot poison readers on a
    /// failed or divergent build.
    pub fn upload_blobs(&self, blobs: &[BlobRef<'_>], cancel: &AtomicBool) -> Result<()> {
        check_cancelled(cancel)?;
        let config = WriteConfig::from_env()?;
        let hashes = blobs
            .iter()
            .map(|blob| {
                validate_hash(blob.hash)?;
                Ok(blob.hash.to_string())
            })
            .collect::<Result<Vec<_>>>()?;
        for attempt in 0..3 {
            check_cancelled(cancel)?;
            let output = Temporary::new(&std::env::temp_dir())?;
            match self.repair_blobs(&hashes, blobs, &output.0, &config, cancel) {
                Err(error) if attempt < 2 && error.is::<TransientRequestFailure>() => {
                    eprintln!("corgi warning: retrying cache publication: {error:#}");
                    sleep_cancellable(Duration::from_millis(250 * (attempt + 1)), cancel)?;
                }
                result => return result,
            }
        }
        unreachable!()
    }

    /// Inspect an existing action record in the write bucket without creating
    /// or modifying anything. Returns `Ok(None)` on HTTP 404.
    pub fn inspect_record(&self, key: &str, cancel: &AtomicBool) -> Result<Option<Vec<u8>>> {
        check_cancelled(cancel)?;
        validate_hash(key)?;
        let config = WriteConfig::from_env()?;
        let action = config.object_url(&format!("actions/{key}.json"));
        for attempt in 0..3 {
            check_cancelled(cancel)?;
            let output = Temporary::new(&std::env::temp_dir())?;
            let result = Self::request(
                "GET",
                &action,
                &output.0,
                None,
                Some(&config.credentials),
                MAX_RECORD,
                cancel,
                &[],
                RequestTimeouts::METADATA,
            );
            match result {
                Ok(200) => return Ok(Some(fs::read(&output.0)?)),
                Ok(404) => return Ok(None),
                Ok(status) => bail!("R2 record inspection returned HTTP {status}"),
                Err(error) if attempt < 2 && error.is::<TransientRequestFailure>() => {
                    eprintln!("corgi warning: retrying cache publication: {error:#}");
                    sleep_cancellable(Duration::from_millis(250 * (attempt + 1)), cancel)?;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!()
    }

    /// Existing records are left unchanged and returned so callers can verify
    /// compatibility before publishing dependents. New records are published
    /// only after their referenced blobs have been checked or uploaded.
    pub fn publish(
        &self,
        key: &str,
        record: &[u8],
        blobs: &[BlobRef<'_>],
        cancel: &AtomicBool,
    ) -> Result<PublishOutcome> {
        check_cancelled(cancel)?;
        validate_hash(key)?;
        ensure!(
            record.len() as u64 <= MAX_RECORD,
            "remote record exceeds size limit"
        );
        record_hashes(record)?;
        let config = WriteConfig::from_env()?;
        for attempt in 0..3 {
            check_cancelled(cancel)?;
            match self.publish_with_config(key, record, blobs, &config, cancel) {
                Err(error) if attempt < 2 && error.is::<TransientRequestFailure>() => {
                    eprintln!("corgi warning: retrying cache publication: {error:#}");
                    sleep_cancellable(Duration::from_millis(250 * (attempt + 1)), cancel)?;
                }
                result => return result,
            }
        }
        unreachable!()
    }

    fn publish_with_config(
        &self,
        key: &str,
        record: &[u8],
        blobs: &[BlobRef<'_>],
        config: &WriteConfig,
        cancel: &AtomicBool,
    ) -> Result<PublishOutcome> {
        let credentials = &config.credentials;
        let output = Temporary::new(&std::env::temp_dir())?;
        let action = config.object_url(&format!("actions/{key}.json"));
        for blob in blobs {
            validate_hash(blob.hash)?;
        }
        // A lost conditional write restarts inspection, including repair of
        // the winner's references. Bound contention rather than waiting forever.
        for _ in 0..3 {
            check_cancelled(cancel)?;
            let status = Self::request(
                "GET",
                &action,
                &output.0,
                None,
                Some(credentials),
                MAX_RECORD,
                cancel,
                &[],
                RequestTimeouts::METADATA,
            )?;
            ensure!(
                status == 200 || status == 404,
                "R2 record inspection returned HTTP {status}"
            );
            if status == 200 {
                let existing = fs::read(&output.0)?;
                return Ok(PublishOutcome::AlreadyExists(existing));
            }
            self.repair_blobs(&record_hashes(record)?, blobs, &output.0, config, cancel)?;
            let input = Temporary::new(&std::env::temp_dir())?;
            fs::write(&input.0, record)?;
            let status = Self::request(
                "PUT",
                &action,
                &output.0,
                Some(&input.0),
                Some(credentials),
                MAX_RECORD,
                cancel,
                &[("If-None-Match", "*")],
                RequestTimeouts::UPLOAD_RECORD,
            )?;
            if status == 412 {
                continue;
            }
            ensure!(
                (200..300).contains(&status),
                "R2 record upload returned HTTP {status}"
            );
            return Ok(PublishOutcome::Published);
        }
        bail!("R2 record publication exceeded conditional-write retry limit")
    }

    fn repair_blobs(
        &self,
        hashes: &[String],
        blobs: &[BlobRef<'_>],
        output: &Path,
        config: &WriteConfig,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let credentials = &config.credentials;
        for hash in hashes {
            check_cancelled(cancel)?;
            let Some(guard) = self.known_remote_blobs.acquire(hash, cancel)? else {
                continue;
            };
            let url = config.object_url(&format!("blobs/{hash}"));
            let status = Self::request(
                "HEAD",
                &url,
                output,
                None,
                Some(credentials),
                MAX_BLOB,
                cancel,
                &[],
                RequestTimeouts::METADATA,
            )?;
            match status {
                200 => {
                    guard.mark_known();
                }
                404 => {
                    let blob = blobs
                        .iter()
                        .find(|blob| blob.hash == hash)
                        .context("missing remote blob is not available in supplied refs")?;
                    ensure!(
                        fs::metadata(blob.path)?.len() <= MAX_BLOB,
                        "remote blob exceeds size limit"
                    );
                    self.put(&url, blob.path, blob.hash, output, credentials, cancel)?;
                    guard.mark_known();
                }
                _ => bail!("R2 blob inspection returned HTTP {status}"),
            }
        }
        Ok(())
    }

    fn put(
        &self,
        url: &str,
        input: &Path,
        expected_hash: &str,
        output: &Path,
        credentials: &Credentials,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let compressed = Temporary::new(&std::env::temp_dir())?;
        let digest = compress_blob_zstd_and_hash(input, &compressed.0, MAX_BLOB, cancel)
            .context("compressing remote blob with zstd")?;
        ensure!(digest == expected_hash, "local blob hash mismatch");
        let status = Self::request(
            "PUT",
            url,
            output,
            Some(&compressed.0),
            Some(credentials),
            MAX_RECORD,
            cancel,
            &[("Content-Type", "application/zstd")],
            RequestTimeouts::UPLOAD_BLOB,
        )?;
        ensure!(
            (200..300).contains(&status),
            "R2 upload returned HTTP {status}"
        );
        Ok(())
    }

    fn read_url(&self, object: &str) -> String {
        format!(
            "{}/{NAMESPACE}/{object}",
            self.config.read_url.trim_end_matches('/')
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request(
        method: &str,
        url: &str,
        output: &Path,
        input: Option<&Path>,
        credentials: Option<&Credentials>,
        limit: u64,
        cancel: &AtomicBool,
        headers: &[(&str, &str)],
        timeouts: RequestTimeouts,
    ) -> Result<u16> {
        if std::env::var_os("CORGI_CURL").is_some() {
            return Self::request_via_command(
                method,
                url,
                output,
                input,
                credentials,
                limit,
                cancel,
                headers,
                timeouts,
            );
        }
        Self::request_with_connection(
            method,
            url,
            output,
            input,
            credentials,
            limit,
            cancel,
            headers,
            timeouts,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn request_via_command(
        method: &str,
        url: &str,
        output: &Path,
        input: Option<&Path>,
        credentials: Option<&Credentials>,
        limit: u64,
        cancel: &AtomicBool,
        headers: &[(&str, &str)],
        timeouts: RequestTimeouts,
    ) -> Result<u16> {
        check_cancelled(cancel)?;
        // -q must be first: never inherit ~/.curlrc credentials or redirects.
        // Do not follow redirects; public reads must stay unauthenticated and
        // signed requests must never send credentials to another endpoint.
        let mut command = crate::curl();
        command
            .args([
                "-q",
                "--silent",
                "--globoff",
                "--proto",
                "=http,https",
                "--connect-timeout",
                "5",
                "--speed-limit",
                &timeouts.low_speed_limit.to_string(),
                "--speed-time",
                &timeouts.low_speed_time.as_secs().max(1).to_string(),
                "--max-filesize",
                &limit.to_string(),
                "--output",
            ])
            .arg(output)
            .args(["--write-out", "%{http_code}", "--url", url]);
        if let Some(max_time) = timeouts.max_time {
            command.args(["--max-time", &max_time.as_secs_f64().to_string()]);
        }
        for (name, value) in headers {
            command.args(["--header", &format!("{name}: {value}")]);
        }
        if method == "HEAD" {
            command.arg("--head");
        }
        if let Some(input) = input {
            command.arg("--upload-file").arg(input);
        }
        if credentials.is_some() {
            command.args(["--aws-sigv4", "aws:amz:auto:s3", "--config", "-"]);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().context("starting R2 curl transport")?;
        let result = (|| {
            if let Some(credentials) = credentials {
                // Secrets only enter curl through stdin, never argv or errors.
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(&credentials.config())?;
            }
            drop(child.stdin.take());
            loop {
                check_cancelled(cancel)?;
                if fs::metadata(output).is_ok_and(|m| m.len() > limit) {
                    bail!("remote request exceeded response size limits");
                }
                if child.try_wait()?.is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return result.map(|_| 0);
        }
        let response = child.wait_with_output()?;
        if matches!(
            response.status.code(),
            Some(5 | 6 | 7 | 18 | 28 | 52 | 55 | 56 | 92)
        ) {
            return Err(anyhow::Error::new(TransientRequestFailure)).with_context(|| {
                format!(
                    "{method} {url}: R2 curl transport failed ({})",
                    response.status
                )
            });
        }
        ensure!(
            response.status.success(),
            "{method} {url}: R2 curl transport failed ({})",
            response.status
        );
        // Bound the received response file, including writes between the last
        // polling check and curl's exit.
        ensure!(
            fs::metadata(output)?.len() <= limit,
            "remote request exceeded response size limits"
        );
        let status = std::str::from_utf8(&response.stdout)?.parse()?;
        if status == 429 || (500..600).contains(&status) {
            return Err(anyhow::Error::new(TransientRequestFailure))
                .with_context(|| format!("{method} {url}: HTTP {status}"));
        }
        Ok(status)
    }

    #[allow(clippy::too_many_arguments)]
    fn request_with_connection(
        method: &str,
        url: &str,
        output: &Path,
        input: Option<&Path>,
        credentials: Option<&Credentials>,
        limit: u64,
        cancel: &AtomicBool,
        headers: &[(&str, &str)],
        timeouts: RequestTimeouts,
    ) -> Result<u16> {
        check_cancelled(cancel)?;
        validate_base_url(url)?;
        CONNECTIONS.with(|connections| {
            let mut connections = connections.borrow_mut();
            let easy = if credentials.is_some() {
                &mut connections.authenticated
            } else {
                &mut connections.public
            };
            // reset preserves libcurl's connection and DNS caches, but drops
            // per-request credentials, headers, callbacks, and method options.
            easy.reset();
            easy.url(url)?;
            easy.follow_location(false)?;
            // The statically linked Rustls backend needs an explicit verifier.
            easy.ssl_options(SslOpt::new().native_ca(true))?;
            easy.connect_timeout(Duration::from_secs(5))?;
            easy.low_speed_limit(timeouts.low_speed_limit)?;
            easy.low_speed_time(timeouts.low_speed_time)?;
            if let Some(max_time) = timeouts.max_time {
                easy.timeout(max_time)?;
            }
            easy.max_filesize(limit)?;
            easy.progress(true)?;
            if let Some(credentials) = credentials {
                easy.username(&credentials.access)?;
                easy.password(&credentials.secret)?;
                easy.aws_sigv4("aws:amz:auto:s3")?;
            }
            if !headers.is_empty() {
                let mut list = List::new();
                for (name, value) in headers {
                    list.append(&format!("{name}: {value}"))?;
                }
                easy.http_headers(list)?;
            }
            let mut input_file = input.map(fs::File::open).transpose()?;
            if method == "HEAD" {
                easy.nobody(true)?;
            } else if method == "GET" {
                easy.get(true)?;
            } else if method == "PUT" {
                easy.upload(true)?;
                easy.in_filesize(
                    fs::metadata(input.context("PUT requires an input file")?)?.len(),
                )?;
            } else {
                bail!("unsupported remote request method {method}");
            }
            let mut output_file = fs::File::create(output)?;
            let mut downloaded = 0u64;
            let mut response_too_large = false;
            let mut write_error = None;
            let transfer_result = {
                let mut transfer = easy.transfer();
                transfer.header_function(|_| true)?;
                transfer.progress_function(|_, _, _, _| !cancel.load(Ordering::Relaxed))?;
                transfer.write_function(|data| {
                    downloaded += data.len() as u64;
                    if downloaded > limit {
                        response_too_large = true;
                        return Ok(0);
                    }
                    if let Err(error) = output_file.write_all(data) {
                        write_error = Some(error);
                        return Ok(0);
                    }
                    Ok(data.len())
                })?;
                if input_file.is_some() {
                    transfer.read_function(|buffer| {
                        input_file
                            .as_mut()
                            .unwrap()
                            .read(buffer)
                            .map_err(|_| ReadError::Abort)
                    })?;
                }
                transfer.perform()
            };
            check_cancelled(cancel)?;
            ensure!(
                !response_too_large,
                "remote request exceeded response size limits"
            );
            if let Some(error) = write_error {
                return Err(error).context("writing remote response");
            }
            if let Err(error) = transfer_result {
                let message = format!(
                    "{method} {url}: R2 libcurl transport failed ({})",
                    error.description()
                );
                if matches!(error.code() as i32, 5 | 6 | 7 | 18 | 28 | 52 | 55 | 56 | 92) {
                    return Err(anyhow::Error::new(TransientRequestFailure)).context(message);
                }
                bail!("{message}");
            }
            ensure!(
                fs::metadata(output)?.len() <= limit,
                "remote request exceeded response size limits"
            );
            let status = u16::try_from(easy.response_code()?)?;
            if status == 429 || (500..600).contains(&status) {
                return Err(anyhow::Error::new(TransientRequestFailure))
                    .with_context(|| format!("{method} {url}: HTTP {status}"));
            }
            Ok(status)
        })
    }
}

fn sha256_file_cancellable(path: &Path, cancel: &AtomicBool) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    loop {
        check_cancelled(cancel)?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex(&hasher.finalize()))
}

fn compress_blob_zstd_and_hash(
    input: &Path,
    output: &Path,
    limit: u64,
    cancel: &AtomicBool,
) -> Result<String> {
    let mut reader = BufReader::new(fs::File::open(input)?);
    let writer = BufWriter::new(fs::File::create(output)?);
    let mut encoder = zstd::stream::write::Encoder::new(writer, BLOB_ZSTD_LEVEL)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        check_cancelled(cancel)?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        ensure!(total <= limit, "remote blob exceeds size limit");
        hasher.update(&buffer[..count]);
        encoder.write_all(&buffer[..count])?;
    }
    let mut writer = encoder.finish()?;
    writer.flush()?;
    Ok(hex(&hasher.finalize()))
}

fn decompress_blob_and_hash(
    input: &Path,
    output: &Path,
    limit: u64,
    cancel: &AtomicBool,
) -> Result<String> {
    let reader = BufReader::new(fs::File::open(input)?);
    let mut decoder = zstd::stream::read::Decoder::new(reader)?;
    let mut writer = BufWriter::new(fs::File::create(output)?);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; STREAM_BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        check_cancelled(cancel)?;
        let count = decoder.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        ensure!(
            total <= limit,
            "remote request exceeded response size limits"
        );
        hasher.update(&buffer[..count]);
        writer.write_all(&buffer[..count])?;
    }
    writer.flush()?;
    Ok(hex(&hasher.finalize()))
}

/// Cache only pinned bytes. Keep failed HTTP bodies away from
/// the upstream destination (in particular, `gh release download` won't overwrite it).
pub fn fetch_toolchain_archive(name: &str, hash: &str, archive: &Path) -> Result<bool> {
    let Ok(base) = std::env::var("CORGI_TOOLCHAIN_CACHE") else {
        return Ok(false);
    };
    if hash.is_empty() || base.is_empty() {
        return Ok(false);
    }
    validate_hash(hash)?;
    validate_base_url(&base).context("invalid CORGI_TOOLCHAIN_CACHE")?;
    let fallback = |reason: &str| {
        toolchain_cache_diagnostic(
            "warning",
            &format!("toolchain cache: {name} (sha256/{hash}): {reason}; trying upstream"),
        );
        Ok(false)
    };
    let credentials = match ReadAccess::for_url(&base)? {
        ReadAccess::Disabled => return fallback("missing R2 reader credentials"),
        ReadAccess::Public => None,
        ReadAccess::Authenticated(credentials) => Some(credentials),
    };
    let tmp = Temporary::new(archive.parent().context("missing archive parent")?)?;
    let result = Cache::request(
        "GET",
        &format!("{}/sha256/{hash}", base.trim_end_matches('/')),
        &tmp.0,
        None,
        credentials.as_ref(),
        MAX_BLOB,
        &AtomicBool::new(false),
        &[],
        RequestTimeouts {
            max_time: Some(Duration::from_secs(120)),
            ..RequestTimeouts::DOWNLOAD_BLOB
        },
    );
    match result {
        Ok(200) => {
            let actual = crate::store::sha256_file(&tmp.0)?;
            if actual != hash {
                let message = format!(
                    "toolchain cache sha256 mismatch for {name}: expected {hash}, got {actual}; refusing to install"
                );
                if std::env::var_os("GITHUB_ACTIONS").is_some() {
                    toolchain_cache_diagnostic("error", &message);
                }
                bail!("{message}");
            }
            fs::rename(&tmp.0, archive)?;
            crate::build::status!("Restored", "{name} archive {hash} from toolchain cache");
            Ok(true)
        }
        // The cache need not carry every project-specific tool and library.
        Ok(404) if !matches!(name, "windows-sdk" | "macos-sdk" | "zig") => Ok(false),
        Ok(404) => fallback("cache miss (HTTP 404); repopulate the toolchain cache"),
        Ok(status) => fallback(&format!("HTTP {status}")),
        Err(error) => fallback(&format!("unavailable: {error:#}")),
    }
}

fn toolchain_cache_diagnostic(level: &str, message: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        let escaped = message
            .replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A");
        eprintln!("::{level}::{escaped}");
    } else {
        eprintln!("corgi {level}: {message}");
    }
}

fn validate_hash(hash: &str) -> Result<()> {
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "remote keys and hashes must be lowercase SHA-256 hex"
    );
    Ok(())
}

fn record_hashes(bytes: &[u8]) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct References {
        blobs: Vec<String>,
    }
    let record: References =
        serde_json::from_slice(bytes).context("invalid remote record envelope")?;
    for hash in &record.blobs {
        validate_hash(hash)?;
    }
    Ok(record.blobs)
}

fn validate_base_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    ensure!(
        rest.is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            && !url.contains(['?', '#', '@', '\r', '\n'])
            && !url.chars().any(char::is_whitespace),
        "R2 URLs must be HTTP(S) base URLs without credentials, query or fragment"
    );
    Ok(())
}

fn validate_write_url(url: &str) -> Result<()> {
    validate_base_url(url)?;
    let (_, address) = url.split_once("://").context("missing URL scheme")?;
    let (_, bucket) = address
        .trim_end_matches('/')
        .split_once('/')
        .context("expected an R2 account URL followed by /<bucket>")?;
    ensure!(
        !bucket.is_empty()
            && bucket
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "expected a single R2 bucket name, without an object path"
    );
    Ok(())
}

/// Publisher-only settings; ordinary cache reads never inspect this environment.
struct WriteConfig {
    url: String,
    credentials: Credentials,
}

impl WriteConfig {
    fn from_env() -> Result<Self> {
        let url = std::env::var("CORGI_R2_WRITE_URL").context("missing CORGI_R2_WRITE_URL")?;
        validate_write_url(&url).context("invalid CORGI_R2_WRITE_URL")?;
        Ok(Self {
            url,
            credentials: Credentials::from_env()?,
        })
    }

    fn object_url(&self, object: &str) -> String {
        format!("{}/{NAMESPACE}/{object}", self.url.trim_end_matches('/'))
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    #[serde(rename = "access-key-id")]
    access: String,
    #[serde(rename = "secret-access-key")]
    secret: String,
}

#[derive(Clone)]
enum ReadAccess {
    Public,
    Authenticated(Credentials),
    Disabled,
}

impl ReadAccess {
    /// Read credentials only for R2's S3 endpoints, never arbitrary public URLs.
    fn for_url(url: &str) -> Result<Self> {
        let (_, address) = url.split_once("://").context("missing URL scheme")?;
        let host = address.split('/').next().unwrap_or_default();
        if !host.ends_with(".r2.cloudflarestorage.com") {
            return Ok(Self::Public);
        }
        ensure!(
            url.starts_with("https://"),
            "authenticated R2 reads require HTTPS"
        );
        validate_write_url(url).context("invalid authenticated R2 read URL")?;
        let path = dirs::home_dir()
            .context("cannot locate home directory for R2 credentials")?
            .join(".config/corgi/credentials");
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::Disabled)
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("opening R2 credentials file {}", path.display()))
            }
        };
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() <= 64 * 1024,
            "R2 credentials must be a regular file of at most 64 KiB"
        );
        use std::io::Read;
        let mut contents = String::new();
        file.take(64 * 1024 + 1)
            .read_to_string(&mut contents)
            .with_context(|| format!("reading R2 credentials file {}", path.display()))?;
        ensure!(
            contents.len() <= 64 * 1024,
            "R2 credentials file exceeds 64 KiB"
        );
        // TOML errors can contain the offending source line, including secrets.
        let entries: std::collections::BTreeMap<String, Credentials> = toml::from_str(&contents)
            .map_err(|_| anyhow::anyhow!("invalid R2 credentials file {}; expected bucket URL tables with access-key-id and secret-access-key", path.display()))?;
        let mut matching = entries
            .into_iter()
            .filter(|(endpoint, _)| endpoint.trim_end_matches('/') == url.trim_end_matches('/'));
        let Some((_, credentials)) = matching.next() else {
            return Ok(Self::Disabled);
        };
        ensure!(
            matching.next().is_none(),
            "duplicate R2 credential entries for {url}"
        );
        credentials.validate()?;
        Ok(Self::Authenticated(credentials))
    }
}

impl Credentials {
    fn from_env() -> Result<Self> {
        let access =
            std::env::var("CORGI_R2_ACCESS_KEY_ID").context("missing CORGI_R2_ACCESS_KEY_ID")?;
        let secret = std::env::var("CORGI_R2_SECRET_ACCESS_KEY")
            .context("missing CORGI_R2_SECRET_ACCESS_KEY")?;
        let credentials = Self { access, secret };
        credentials.validate()?;
        Ok(credentials)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            !self.access.is_empty()
                && !self.secret.is_empty()
                && self.access.len() + self.secret.len() < 4096,
            "invalid R2 credentials"
        );
        Ok(())
    }

    fn config(&self) -> Vec<u8> {
        [
            b"user = \"".as_slice(),
            &curl_config_escape(self.access.as_bytes()),
            b":",
            &curl_config_escape(self.secret.as_bytes()),
            b"\"\n",
        ]
        .concat()
    }
}

/// Set up an authenticated remote cache without changing a project file.
pub fn setup_cache(config: &Config) -> Result<()> {
    validate_base_url(&config.read_url)?;
    ensure!(
        config.read_url.starts_with("https://")
            && config.read_url.contains(".r2.cloudflarestorage.com/"),
        "cache setup requires a private HTTPS R2 read-url"
    );
    #[cfg(target_os = "macos")]
    {
        let path = config
            .macos_cache_path
            .as_ref()
            .context("cache setup requires macos-cache-path in corgi.toml")?;
        ensure!(path.is_absolute(), "macos-cache-path must be absolute");
        ensure_macos_cache_path(path)?;
    }
    let access = read_one_password_field(
        config
            .op_access_key_id
            .as_deref()
            .context("cache setup requires op-access-key-id in corgi.toml")?,
    )?;
    let secret = read_one_password_field(
        config
            .op_secret_access_key
            .as_deref()
            .context("cache setup requires op-secret-access-key in corgi.toml")?,
    )?;
    let credentials = Credentials { access, secret };
    credentials.validate()?;
    let home = dirs::home_dir().context("cannot locate home directory for R2 credentials")?;
    save_credentials(
        &home.join(".config/corgi/credentials"),
        &config.read_url,
        &credentials,
    )?;
    eprintln!("Configured remote cache credentials");
    Ok(())
}

fn read_one_password_field(reference: &str) -> Result<String> {
    ensure!(
        reference.starts_with("op://"),
        "1Password fields must use op:// secret references"
    );
    let output = std::process::Command::new("op")
        .args(["read", "--no-newline", reference])
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .context("starting 1Password CLI; install `op` and sign in")?;
    ensure!(
        output.status.success(),
        "1Password could not read a cache credential; sign in to `op` and check access to the configured item"
    );
    String::from_utf8(output.stdout).context("1Password returned a non-UTF-8 cache credential")
}

fn save_credentials(path: &Path, url: &str, credentials: &Credentials) -> Result<()> {
    fs::create_dir_all(path.parent().context("credentials file has no parent")?)?;
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).context("reading existing Corgi credentials"),
    };
    let mut document: toml_edit::DocumentMut = source
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid existing Corgi credentials file"))?;
    let table = document
        .as_table_mut()
        .entry(url)
        .or_insert(toml_edit::Item::Table(toml_edit::Table::new()));
    table["access-key-id"] = toml_edit::value(&credentials.access);
    table["secret-access-key"] = toml_edit::value(&credentials.secret);
    let temporary = Temporary::new(path.parent().unwrap())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary.0, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(&temporary.0, document.to_string())?;
    fs::rename(&temporary.0, path).context("installing private Corgi credentials")
}

#[cfg(target_os = "macos")]
fn ensure_macos_cache_path(path: &Path) -> Result<()> {
    use std::io::IsTerminal;

    if let Err(error) = fs::create_dir_all(path) {
        if error.kind() != std::io::ErrorKind::PermissionDenied || !std::io::stdin().is_terminal() {
            return Err(error).with_context(|| format!("creating {}; run `corgi cache setup` in an interactive terminal to authorize sudo", path.display()));
        }
        eprintln!("Creating {} requires administrator access", path.display());
        let status = std::process::Command::new("sudo")
            .args(["mkdir", "-p", "--"])
            .arg(path)
            .status()
            .context("starting sudo to create the Corgi store")?;
        ensure!(status.success(), "sudo could not create {}", path.display());
        // SAFETY: getuid and getgid have no preconditions.
        let owner = unsafe { format!("{}:{}", libc::getuid(), libc::getgid()) };
        let status = std::process::Command::new("sudo")
            .args(["chown", &owner, "--"])
            .arg(path)
            .status()
            .context("starting sudo to own the Corgi store")?;
        ensure!(
            status.success(),
            "sudo could not set ownership of {}",
            path.display()
        );
    }
    ensure!(
        fs::canonicalize(path)? == path,
        "macos-cache-path must be a real path, not a symlink: {}",
        path.display()
    );
    Temporary::new(path).with_context(|| format!("{} must be writable", path.display()))?;
    let default_cargo_home = Path::new("/Users/Shared/corgi/cargo-home");
    match seed_macos_cargo_home(default_cargo_home, path) {
        Ok(true) => eprintln!(
            "Seeded {} from {} via APFS clone",
            path.join("cargo-home").display(),
            default_cargo_home.display()
        ),
        Ok(false) => {}
        Err(error) => eprintln!(
            "Note: skipped cloning {} into {}: {error}",
            default_cargo_home.display(),
            path.display()
        ),
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn seed_macos_cargo_home(source: &Path, destination_store: &Path) -> Result<bool> {
    let target = destination_store.join("cargo-home");
    if target.exists() || !source.is_dir() {
        return Ok(false);
    }
    let canonical_source = fs::canonicalize(source)?;
    let canonical_destination = fs::canonicalize(destination_store)?;
    if canonical_source == canonical_destination.join("cargo-home") {
        return Ok(false);
    }
    static NEXT_SEED: AtomicU64 = AtomicU64::new(0);
    let staging = destination_store.join(format!(
        ".cargo-home-seed-{}-{}",
        std::process::id(),
        NEXT_SEED.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&staging);
    let output = std::process::Command::new("cp")
        .args(["-Rc", "--"])
        .arg(&canonical_source)
        .arg(&staging)
        .output()
        .context("starting cp -Rc to clone existing cargo-home")?;
    if !output.status.success() {
        let _ = fs::remove_dir_all(&staging);
        bail!(
            "cp -Rc failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    match fs::rename(&staging, &target) {
        Ok(()) => Ok(true),
        Err(_) if target.exists() => {
            let _ = fs::remove_dir_all(&staging);
            Ok(false)
        }
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            Err(error)
                .with_context(|| format!("moving cloned cargo-home into {}", target.display()))
        }
    }
}

fn curl_config_escape(value: &[u8]) -> Vec<u8> {
    let mut escaped = Vec::with_capacity(value.len());
    for &byte in value {
        match byte {
            b'\\' => escaped.extend_from_slice(b"\\\\"),
            b'"' => escaped.extend_from_slice(b"\\\""),
            b'\n' => escaped.extend_from_slice(b"\\n"),
            b'\r' => escaped.extend_from_slice(b"\\r"),
            b'\t' => escaped.extend_from_slice(b"\\t"),
            _ => escaped.push(byte),
        }
    }
    escaped
}

struct Temporary(PathBuf);

impl Temporary {
    fn new(dir: &Path) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = dir.join(format!(
                "corgi-r2-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    drop(file);
                    return Ok(Self(path));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod connection_tests;
