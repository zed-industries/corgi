//! Remote keys are conservative plan-time identities, not local action keys.
//! Records carry the precise identity and read set discovered by their producer.
//! A local copy of that association makes an imported root reusable even when
//! none of its dependency artifacts or read-set manifests were downloaded.
use super::*;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicU64, AtomicUsize};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Record {
    remote_key: String,
    action_key: String,
    spec: ActionSpec,
    result: ActionResult,
    pub(super) blobs: Vec<String>,
}

fn blobs(result: &ActionResult) -> Vec<String> {
    let mut hashes = result
        .outputs
        .iter()
        .map(|o| o.hash.clone())
        .collect::<Vec<_>>();
    hashes.extend(result.out_dir.iter().map(|archive| archive.hash.clone()));
    hashes.sort();
    hashes.dedup();
    hashes
}

fn is_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn make_record(ctx: &Ctx, index: usize, action: &ResolvedAction, result: ActionResult) -> Record {
    Record {
        remote_key: ctx.remote_keys[index].clone(),
        action_key: action.key.clone(),
        spec: action.spec.clone(),
        blobs: blobs(&result),
        result,
    }
}

pub(super) fn compute_keys(ctx: &Ctx) -> Result<Vec<String>> {
    // Local compiles can read the enumerated Rust sources, not arbitrary files
    // in the package directory. Hash that entire set, not a learned read set.
    // Manifests and declared inputs are already hashed in the action template.
    let mut sources = HashMap::new();
    for unit in &ctx.units {
        if let std::collections::hash_map::Entry::Vacant(entry) = sources.entry(unit.pkg) {
            let package = &ctx.meta.packages[unit.pkg];
            let hash = if package.source.is_some() {
                ctx.immutable_source_hash(unit.pkg)?
            } else if let Some(hash) = ctx.sysroot_source_hash(unit.pkg) {
                hash
            } else {
                sha256_hex(&serde_json::to_vec(&ctx.store.hash_file_set_cached(
                    &package.root(),
                    &ctx.source_files_for(unit.pkg)?,
                )?)?)
            };
            entry.insert(hash);
        }
    }
    fn visit(
        ctx: &Ctx,
        index: usize,
        sources: &HashMap<usize, String>,
        keys: &mut [String],
    ) -> Result<()> {
        if !keys[index].is_empty() {
            return Ok(());
        }
        for dependency in &ctx.units[index].deps {
            visit(ctx, dependency.unit, sources, keys)?;
        }
        let spec = action_spec_with_producer_keys(
            ctx,
            index,
            &ctx.action_plans[index].template,
            |producer| {
                Some((
                    keys[producer].clone(),
                    ctx.action_plans[producer].main_output.clone(),
                ))
            },
        )?
        .context("remote dependency key missing")?;
        let mut producer_keys = ctx.units[index]
            .deps
            .iter()
            .map(|dep| {
                (
                    &keys[dep.unit],
                    dep.role.report_name(),
                    dep.role.extern_name(),
                )
            })
            .collect::<Vec<_>>();
        producer_keys.sort();
        // Store paths can be embedded in OUT_DIR and CARGO_BIN_EXE values.
        // Do not pretend artifacts can be relocated to a different store.
        keys[index] = sha256_hex(&serde_json::to_vec(&(
            crate::remote::NAMESPACE,
            &ctx.store.root,
            &sources[&ctx.units[index].pkg],
            spec,
            producer_keys,
        ))?);
        Ok(())
    }
    let mut keys = vec![String::new(); ctx.units.len()];
    for index in 0..keys.len() {
        visit(ctx, index, &sources, &mut keys)?;
    }
    Ok(keys)
}

pub(super) fn alias_path(ctx: &Ctx, index: usize) -> PathBuf {
    ctx.store
        .root
        .join("remote-actions")
        .join(crate::remote::NAMESPACE)
        .join(format!("{}.json", ctx.remote_keys[index]))
}

fn validate(ctx: &Ctx, index: usize, record: &Record) -> Result<()> {
    validate_record_structure(record)?;
    anyhow::ensure!(
        record.remote_key == ctx.remote_keys[index],
        "remote key mismatch"
    );
    // The remote key already covers configuration and dependency identities.
    // Validate read sets before making them available to precise local lookups.
    if let Some(read_set) = record.spec.local_read_set() {
        let root = ctx.meta.packages[ctx.units[index].pkg].root();
        let allowed = ctx
            .package_read_inputs(ctx.units[index].pkg, PackageReadPhase::Compile)?
            .paths
            .into_iter()
            .filter_map(|path| path.strip_prefix(&root).ok().map(Path::to_path_buf))
            .collect::<Vec<_>>();
        let paths = read_set
            .iter()
            .map(|(path, _)| PathBuf::from(path))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            paths.iter().all(|path| allowed.contains(path)),
            "invalid read-set path"
        );
        let current = ctx.store.hash_file_set_cached(&root, &paths)?;
        anyhow::ensure!(&current == read_set, "read-set content mismatch");
    }
    anyhow::ensure!(
        ctx.action_plans[index].accepts_result(&record.result),
        "invalid action result"
    );
    Ok(())
}

fn remember(ctx: &Ctx, index: usize, record: &Record) -> Result<()> {
    ctx.save_action_result(index, &record.action_key, &record.result)?;
    let mut spec = record.spec.clone();
    if let Some(read_set) = spec.local_read_set_mut() {
        let files = std::mem::take(read_set);
        ctx.store.save_manifest_entry(
            &sha256_hex(&serde_json::to_vec(&spec)?),
            &sha256_hex(&serde_json::to_vec(&files)?),
            &crate::store::ReadSetManifestEntry { files },
        )?;
    }
    ctx.store
        .write_atomic(&alias_path(ctx, index), &serde_json::to_vec(record)?)
}

pub(super) fn lookup_local(ctx: &Ctx, index: usize) -> Result<Option<UnitResult>> {
    if ctx.remote_keys.is_empty() || !ctx.action_plans[index].cache_policy.reads() {
        return Ok(None);
    }
    let Some(record) = fs::read(alias_path(ctx, index))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok())
    else {
        return Ok(None);
    };
    if validate(ctx, index, &record).is_err() {
        return Ok(None);
    }
    let action = resolve_action(record.spec, KeyResolution::VerifiedManifest)?;
    lookup_cached_unit(ctx, index, action, "imported")
}

pub(super) fn decode_record(
    ctx: &Ctx,
    index: usize,
    bytes: &[u8],
    download: &mut crate::report::RemoteDownload,
) -> Result<Record> {
    download.record_ns = Some(ctx.report.elapsed_ns());
    let record: Record = serde_json::from_slice(bytes).context("decoding action record")?;
    validate(ctx, index, &record).context("validating action record")?;
    download.blob_count = record.blobs.len();
    download.blobs_start_ns = Some(ctx.report.elapsed_ns());
    Ok(record)
}

pub(super) fn verify_downloaded(ctx: &Ctx, record: &Record) -> Result<()> {
    if let Some(archive) = &record.result.out_dir {
        // Verify archive structure before accepting the action, too: a valid
        // digest alone doesn't make an invalid or unsafe tar installable.
        let stage = ctx.store.tmp_path("remote-out-dir-check");
        fs::create_dir_all(&stage)?;
        let checked = crate::out_dir_archive::extract_out_dir(
            fs::File::open(ctx.store.cache_path(&archive.hash))?,
            &stage,
        );
        fs::remove_dir_all(stage).ok();
        checked.context("validating remote OUT_DIR archive")?;
    }
    Ok(())
}

pub(super) fn install(ctx: &Ctx, index: usize, record: Record) -> Result<UnitResult> {
    remember(ctx, index, &record)?;
    let action = resolve_action(record.spec, KeyResolution::VerifiedManifest)?;
    lookup_cached_unit(ctx, index, action, "remote")?
        .context("complete remote result could not be installed")
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct PublishManifest {
    pub(super) namespace: String,
    pub(super) store_root: PathBuf,
    pub(super) entries: Vec<PublishEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct PublishEntry {
    pub(super) label: String,
    pub(super) record: Record,
}

fn validate_record_structure(record: &Record) -> Result<()> {
    anyhow::ensure!(is_hash(&record.remote_key), "invalid remote key");
    anyhow::ensure!(is_hash(&record.action_key), "invalid action key");
    anyhow::ensure!(
        sha256_hex(&serde_json::to_vec(&record.spec)?) == record.action_key,
        "precise action key mismatch"
    );
    anyhow::ensure!(
        record.blobs == blobs(&record.result),
        "blob manifest mismatch"
    );
    anyhow::ensure!(
        record.blobs.iter().all(|hash| is_hash(hash)),
        "invalid blob hash"
    );
    let mut names = HashSet::new();
    for output in &record.result.outputs {
        let mut components = Path::new(&output.name).components();
        anyhow::ensure!(
            matches!(components.next(), Some(std::path::Component::Normal(_)))
                && components.next().is_none()
                && !output.name.contains('\0')
                && names.insert(&output.name),
            "invalid output name"
        );
    }
    Ok(())
}

fn verify_record_matches_store(store: &Store, record: &Record) -> Result<bool> {
    let action_path = store.action_path(&record.action_key);
    let bytes = match fs::read(&action_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("reading local action {}", action_path.display()));
        }
    };
    let stored: ActionResult = match serde_json::from_slice(&bytes) {
        Ok(result) => result,
        Err(_) => return Ok(false),
    };
    if serde_json::to_vec(&stored)? != serde_json::to_vec(&record.result)? {
        return Ok(false);
    }
    Ok(record
        .blobs
        .iter()
        .all(|hash| store.cache_path(hash).is_file()))
}

pub(super) enum PreparedPublication {
    Publish(Box<PublishEntry>),
    Skipped,
    SkippedExecutable,
}

pub(super) fn prepare_publication(
    ctx: &Ctx,
    results: &[OnceLock<UnitResult>],
    index: usize,
) -> Result<PreparedPublication> {
    let cache = ctx.remote.as_ref().context("remote cache disabled")?;
    let label = describe(ctx, index);
    let prepared = (|| -> Result<PreparedPublication> {
        let plan = &ctx.action_plans[index];
        if !plan.cache_policy.writes() {
            return Ok(PreparedPublication::Skipped);
        }
        let result = results[index]
            .get()
            .context("executed result missing from publication queue")?;
        anyhow::ensure!(!result.cached, "cached result queued for publication");
        let blob_hashes = blobs(&result.res);
        let paths = blob_hashes
            .iter()
            .map(|hash| ctx.store.cache_path(hash))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            paths.iter().all(|path| path.is_file()),
            "local artifact blobs missing"
        );
        // Check the executable size cap before expensive read-set validation.
        if !is_checked(ctx, index) && matches!(ctx.units[index].kind, Kind::Bin | Kind::Test) {
            let mut total_bytes = 0u64;
            for path in &paths {
                total_bytes = total_bytes.saturating_add(fs::metadata(path)?.len());
            }
            if total_bytes > cache.max_executable_bytes() {
                if ctx.verbose {
                    eprintln!(
                        "corgi: skipping remote upload of {label} ({total_bytes} bytes exceeds max-executable-bytes={})",
                        cache.max_executable_bytes()
                    );
                }
                return Ok(PreparedPublication::SkippedExecutable);
            }
        }
        let record = make_record(ctx, index, &result.action, result.res.clone());
        validate(ctx, index, &record)?;
        Ok(PreparedPublication::Publish(Box::new(PublishEntry {
            label: label.clone(),
            record,
        })))
    })();
    prepared.with_context(|| format!("cache publication preparation failed for {label}"))
}

pub(super) fn publish_entry(
    cache: &crate::remote::Cache,
    store: &Store,
    entry: &PublishEntry,
    cancel: &AtomicBool,
) -> Result<()> {
    let publication = (|| -> Result<()> {
        validate_record_structure(&entry.record)?;
        let paths = entry
            .record
            .blobs
            .iter()
            .map(|hash| store.cache_path(hash))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            paths.iter().all(|path| path.is_file()),
            "local artifact blobs missing"
        );
        let refs = entry
            .record
            .blobs
            .iter()
            .zip(&paths)
            .map(|(hash, path)| crate::remote::BlobRef { hash, path })
            .collect::<Vec<_>>();
        let record_bytes = serde_json::to_vec(&entry.record)?;
        cache.publish(&entry.record.remote_key, &record_bytes, &refs, cancel)?;
        Ok(())
    })();
    publication.with_context(|| format!("cache publication failed for {}", entry.label))
}

pub(super) fn write_publish_manifest(
    path: &Path,
    store: &Store,
    entries: Vec<PublishEntry>,
) -> Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let manifest = PublishManifest {
        namespace: crate::remote::NAMESPACE.to_string(),
        store_root: store.root.clone(),
        entries,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating manifest directory {}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("manifest");
    let (tmp, mut file) = loop {
        let candidate = parent.join(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("writing pending uploads {}", path.display()));
            }
        }
    };
    let write_result = file
        .write_all(&bytes)
        .and_then(|()| file.flush())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, path)
        });
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("writing pending uploads {}", path.display()));
    }
    Ok(())
}

enum SlotState {
    Pending,
    Prepared(Box<PublishEntry>),
    Done,
}

struct PublishSlot {
    unit: usize,
    state: SlotState,
}

#[derive(Default)]
struct PublishQueue {
    slots: Vec<PublishSlot>,
    next_index: usize,
    uploaded_count: usize,
    skipped_executables: usize,
    errors: Vec<String>,
    closed: bool,
}

struct PublishShutdownGuard<'a> {
    queue: &'a Mutex<PublishQueue>,
    cv: &'a Condvar,
    cancel: &'a AtomicBool,
}

impl Drop for PublishShutdownGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.cancel.store(true, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.queue.lock() {
            guard.closed = true;
        }
        self.cv.notify_all();
    }
}

/// Run a build/test closure with optional background cache upload workers and
/// deferred `--pending-uploads` manifest flushing.
pub(super) fn run_with_publisher(
    ctx: &Ctx,
    results: &[OnceLock<UnitResult>],
    recorder: &Arc<crate::report::Recorder>,
    upload_cache: bool,
    pending_uploads: Option<&Path>,
    run: impl FnOnce(Option<&(dyn Fn(usize) + Sync)>) -> Result<()>,
) -> Result<()> {
    let track = upload_cache || pending_uploads.is_some();
    let queue = Mutex::new(PublishQueue::default());
    let cv = Condvar::new();
    let cancel = AtomicBool::new(false);
    std::thread::scope(|scope| {
        // Installed before spawning workers so unwinding always wakes waiting
        // publisher threads before `thread::scope` joins them.
        let _shutdown_guard = PublishShutdownGuard {
            queue: &queue,
            cv: &cv,
            cancel: &cancel,
        };
        let mut workers = Vec::new();
        if upload_cache {
            let cache = ctx.remote.as_ref().expect("validated remote cache");
            for _ in 0..crate::remote::PUT_CONCURRENCY {
                let queue = &queue;
                let cv = &cv;
                let cancel = &cancel;
                workers.push(scope.spawn(move || loop {
                    let (slot_idx, unit_index) = {
                        let mut guard = queue.lock().unwrap();
                        while guard.next_index == guard.slots.len()
                            && !guard.closed
                            && !cancel.load(Ordering::Relaxed)
                        {
                            guard = cv.wait(guard).unwrap();
                        }
                        if cancel.load(Ordering::Relaxed)
                            || (guard.closed && guard.next_index == guard.slots.len())
                        {
                            break;
                        }
                        let slot_idx = guard.next_index;
                        guard.next_index += 1;
                        (slot_idx, guard.slots[slot_idx].unit)
                    };
                    let entry = match prepare_publication(ctx, results, unit_index) {
                        Ok(PreparedPublication::Publish(entry)) => entry,
                        Ok(PreparedPublication::Skipped) => {
                            queue.lock().unwrap().slots[slot_idx].state = SlotState::Done;
                            continue;
                        }
                        Ok(PreparedPublication::SkippedExecutable) => {
                            let mut guard = queue.lock().unwrap();
                            guard.slots[slot_idx].state = SlotState::Done;
                            guard.skipped_executables += 1;
                            continue;
                        }
                        Err(error) => {
                            let mut guard = queue.lock().unwrap();
                            guard.slots[slot_idx].state = SlotState::Done;
                            guard.errors.push(format!("{error:#}"));
                            continue;
                        }
                    };
                    match publish_entry(cache, &ctx.store, &entry, cancel) {
                        Ok(()) => {
                            let mut guard = queue.lock().unwrap();
                            guard.slots[slot_idx].state = SlotState::Done;
                            guard.uploaded_count += 1;
                        }
                        Err(error) if crate::remote::is_cancelled(&error) => {
                            queue.lock().unwrap().slots[slot_idx].state =
                                SlotState::Prepared(entry);
                        }
                        Err(error) => {
                            let mut guard = queue.lock().unwrap();
                            guard.slots[slot_idx].state = SlotState::Prepared(entry);
                            guard.errors.push(format!("{error:#}"));
                        }
                    }
                }));
            }
        }
        // Runs under the scheduler's state mutex: keep it strictly O(1) so
        // upload preparation never serializes compiler or download completions.
        let enqueue = |unit: usize| {
            let mut guard = queue.lock().unwrap();
            guard.slots.push(PublishSlot {
                unit,
                state: SlotState::Pending,
            });
            cv.notify_one();
        };
        // Publication overlaps build, export, and test. Record its duration
        // without replacing the run's current outcome stage.
        let publication_start = upload_cache.then(|| {
            let start_ns = recorder.elapsed_ns();
            recorder.update(|report| {
                report.stages.insert(
                    "publish".into(),
                    crate::report::StageTiming {
                        start_ns,
                        end_ns: start_ns,
                    },
                );
            });
            start_ns
        });
        let build_result = run(track.then_some(&enqueue));
        if pending_uploads.is_some() {
            cancel.store(true, Ordering::Relaxed);
        }
        {
            queue.lock().unwrap().closed = true;
            cv.notify_all();
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let mut guard = queue.lock().unwrap();
        let count = guard.uploaded_count;
        let mut skipped_executables = guard.skipped_executables;
        let mut errors = std::mem::take(&mut guard.errors);
        if let Some(pending_path) = pending_uploads {
            let slots = std::mem::take(&mut guard.slots);
            drop(guard);
            let mut deferred = Vec::new();
            for slot in slots {
                match slot.state {
                    SlotState::Done => {}
                    SlotState::Prepared(entry) => deferred.push(*entry),
                    SlotState::Pending => match prepare_publication(ctx, results, slot.unit) {
                        Ok(PreparedPublication::Publish(entry)) => deferred.push(*entry),
                        Ok(PreparedPublication::Skipped) => {}
                        Ok(PreparedPublication::SkippedExecutable) => skipped_executables += 1,
                        Err(error) => errors.push(format!("{error:#}")),
                    },
                }
            }
            let deferred_count = deferred.len();
            let manifest_result = write_publish_manifest(pending_path, &ctx.store, deferred);
            if let Some(start) = publication_start {
                finish_report_stage(recorder, "publish", start);
            }
            for error in &errors {
                eprintln!("corgi warning: {error}");
            }
            if let Err(manifest_error) = manifest_result {
                return Err(match build_result {
                    Ok(()) => manifest_error,
                    Err(build_error) => build_error.context(format!("{manifest_error:#}")),
                });
            }
            let skip_note = format_skip_note(skipped_executables);
            if upload_cache {
                if deferred_count > 0 {
                    status!(
                        "Uploaded",
                        "{count} cache results ({deferred_count} pending in `{}`){skip_note}",
                        pending_path.display()
                    );
                } else {
                    status!("Uploaded", "{count} cache results{skip_note}");
                }
            } else {
                status!(
                    "Deferred",
                    "{deferred_count} cache results to `{}`{skip_note}",
                    pending_path.display()
                );
            }
            return build_result;
        }
        drop(guard);
        if let Some(start) = publication_start {
            finish_report_stage(recorder, "publish", start);
            status!(
                "Uploaded",
                "{count} cache results{}",
                format_skip_note(skipped_executables)
            );
        }
        if !errors.is_empty() {
            let error = anyhow::anyhow!(errors.join("\n"));
            return Err(match build_result {
                Ok(()) => error,
                Err(build_error) => build_error.context(format!("{error:#}")),
            });
        }
        build_result
    })
}

fn format_skip_note(skipped_executables: usize) -> String {
    if skipped_executables > 0 {
        format!(" ({skipped_executables} oversized executables skipped)")
    } else {
        String::new()
    }
}

/// Upload pending entries from one or more trusted manifests generated by
/// `--pending-uploads`. Entries are structurally validated and verified against
/// the active local store before any network request is made.
pub(super) fn publish_manifest_files(
    store: &Store,
    config: crate::remote::Config,
    manifest_paths: &[PathBuf],
) -> Result<usize> {
    let mut seen_keys = HashSet::new();
    let mut entries = Vec::new();
    for manifest_path in manifest_paths {
        let bytes = fs::read(manifest_path)
            .with_context(|| format!("reading pending uploads {}", manifest_path.display()))?;
        let manifest: PublishManifest = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing pending uploads {}", manifest_path.display()))?;
        anyhow::ensure!(
            manifest.namespace == crate::remote::NAMESPACE,
            "pending-uploads namespace `{}` does not match `{}`",
            manifest.namespace,
            crate::remote::NAMESPACE
        );
        anyhow::ensure!(
            manifest.store_root == store.root,
            "pending-uploads store {} does not match active store {}",
            manifest.store_root.display(),
            store.root.display()
        );
        for entry in manifest.entries {
            validate_record_structure(&entry.record).with_context(|| {
                format!(
                    "invalid pending-uploads entry {} in {}",
                    entry.label,
                    manifest_path.display()
                )
            })?;
            if !seen_keys.insert(entry.record.remote_key.clone()) {
                continue;
            }
            if !verify_record_matches_store(store, &entry.record)? {
                eprintln!(
                    "corgi warning: skipping invalidated cache entry {}",
                    entry.label
                );
                continue;
            }
            entries.push(entry);
        }
    }
    if entries.is_empty() {
        return Ok(0);
    }
    let cache = crate::remote::Cache::new(config)?;
    cache.validate_write_config()?;
    let cancel = AtomicBool::new(false);
    let next = AtomicUsize::new(0);
    let workers = crate::remote::PUT_CONCURRENCY.min(entries.len());
    let (count, errors) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let cache = &cache;
            let entries = &entries;
            let next = &next;
            let cancel = &cancel;
            handles.push(scope.spawn(move || {
                let mut published = 0usize;
                let mut errors = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(entry) = entries.get(index) else {
                        break;
                    };
                    match publish_entry(cache, store, entry, cancel) {
                        Ok(()) => published += 1,
                        Err(error) => errors.push(format!("{error:#}")),
                    }
                }
                (published, errors)
            }));
        }
        let mut total = 0usize;
        let mut all_errors = Vec::new();
        for handle in handles {
            let (published, errors) = handle.join().unwrap();
            total += published;
            all_errors.extend(errors);
        }
        (total, all_errors)
    });
    if !errors.is_empty() {
        anyhow::bail!("{}", errors.join("\n"));
    }
    Ok(count)
}
