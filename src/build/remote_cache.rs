//! Remote keys are conservative plan-time identities, not local action keys.
//! Records carry the precise identity and read set discovered by their producer.
//! A local copy of that association makes an imported root reusable even when
//! none of its dependency artifacts or read-set manifests were downloaded.
use super::*;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicU64, AtomicUsize};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) remote_key: String,
    pub(super) action_key: String,
    pub(super) spec: ActionSpec,
    pub(super) result: ActionResult,
    pub(super) blobs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) dep_remote_keys: Vec<(String, String)>,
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

pub(super) fn make_record(
    ctx: &Ctx,
    index: usize,
    results: &[OnceLock<UnitResult>],
    action: &ResolvedAction,
    result: ActionResult,
) -> Record {
    let mut dep_remote_keys = Vec::new();
    if !ctx.remote_keys.is_empty() {
        for digest in &result.dep_digests {
            let mut matched = ctx.units[index].deps.iter().filter(|dep| {
                dep.role.report_name() == digest.role
                    && dep.role.extern_name() == digest.extern_name.as_deref()
            });
            let dep = matched
                .clone()
                .find(|dep| {
                    results[dep.unit]
                        .get()
                        .is_some_and(|r| r.action.key == digest.producer_key)
                })
                .or_else(|| {
                    let first = matched.next();
                    if matched.next().is_none() {
                        first
                    } else {
                        None
                    }
                });
            if let Some(dep) = dep {
                dep_remote_keys.push((
                    ctx.remote_keys[dep.unit].clone(),
                    digest.artifact_hash.clone(),
                ));
            }
        }
        dep_remote_keys.sort();
        dep_remote_keys.dedup();
    }
    Record {
        remote_key: ctx.remote_keys[index].clone(),
        action_key: action.key.clone(),
        spec: action.spec.clone(),
        blobs: blobs(&result),
        dep_remote_keys,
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

pub(super) fn hash_read_set(ctx: &Ctx, index: usize, paths: &[PathBuf]) -> Result<HashedReadSet> {
    let root = ctx.meta.packages[ctx.units[index].pkg].root();
    let allowed = ctx
        .package_read_inputs(ctx.units[index].pkg, PackageReadPhase::Compile)?
        .paths
        .into_iter()
        .filter_map(|path| path.strip_prefix(&root).ok().map(Path::to_path_buf))
        .collect::<HashSet<_>>();
    anyhow::ensure!(
        paths.iter().all(|path| allowed.contains(path)),
        "invalid read-set path"
    );
    ctx.store.hash_file_set_cached(&root, paths)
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
        let paths = read_set
            .iter()
            .map(|(path, _)| PathBuf::from(path))
            .collect::<Vec<_>>();
        let current = hash_read_set(ctx, index, &paths)?;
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

pub(super) fn load_local_candidate(ctx: &Ctx, index: usize) -> Result<Option<(UnitResult, bool)>> {
    let started = Instant::now();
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
    if !record
        .blobs
        .iter()
        .all(|hash| ctx.store.cache_path(hash).is_file())
    {
        return Ok(None);
    }
    let action = resolve_action(record.spec, KeyResolution::VerifiedManifest)?;
    let compile = !matches!(ctx.units[index].kind, Kind::Bsr | Kind::TestRun);
    let phases = Phases {
        cache_ns: started.elapsed().as_nanos() as u64,
        ..Phases::default()
    };
    let unit_result = if !compile {
        UnitResult {
            action,
            cached: true,
            res: record.result,
            main: None,
            phases,
        }
    } else {
        finish_compile(
            &ctx.action_plans[index],
            action,
            true,
            record.result,
            phases,
        )?
    };
    Ok(Some((unit_result, compile)))
}

pub(super) fn decode_record(
    ctx: &Ctx,
    index: usize,
    bytes: &[u8],
    download: &mut crate::report::RemoteDownload,
    expected_action: Option<&str>,
) -> Result<Record> {
    download.record_ns = Some(ctx.report.elapsed_ns());
    let mut record: Record = serde_json::from_slice(bytes).context("decoding action record")?;
    if let Some(expected) = expected_action {
        anyhow::ensure!(
            record.remote_key == download.remote_key,
            "index record key mismatch"
        );
        anyhow::ensure!(record.action_key == expected, "index action key mismatch");
        // The precise identity was rebuilt from this checkout, including all
        // producer keys. Remember the validated result under today's local alias.
        record.remote_key.clone_from(&ctx.remote_keys[index]);
    }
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
    let started = Instant::now();
    remember(ctx, index, &record)?;
    anyhow::ensure!(
        record
            .blobs
            .iter()
            .all(|hash| ctx.store.cache_path(hash).is_file()),
        "complete remote result missing local blobs"
    );
    let action = resolve_action(record.spec, KeyResolution::VerifiedManifest)?;
    let compile = !matches!(ctx.units[index].kind, Kind::Bsr | Kind::TestRun);
    let phases = Phases {
        cache_ns: started.elapsed().as_nanos() as u64,
        ..Phases::default()
    };
    let unit_result = if !compile {
        UnitResult {
            action,
            cached: true,
            res: record.result,
            main: None,
            phases,
        }
    } else {
        finish_compile(
            &ctx.action_plans[index],
            action,
            true,
            record.result,
            phases,
        )?
    };
    materialize_cached_unit(ctx, index, unit_result, compile, "remote")
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct PublishManifest {
    pub(super) namespace: String,
    pub(super) store_root: PathBuf,
    pub(super) entries: Vec<PublishEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    read_sets: Option<read_sets::Snapshot>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct PublishEntry {
    pub(super) label: String,
    pub(super) record: Record,
}

pub(super) fn validate_record_structure(record: &Record) -> Result<()> {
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
    anyhow::ensure!(
        record
            .dep_remote_keys
            .iter()
            .all(|(key, hash)| is_hash(key) && is_hash(hash)),
        "invalid dependency remote key digest"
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
        if is_oversized_executable(ctx, index, &result.res, cache.max_executable_bytes())? {
            if ctx.verbose {
                eprintln!(
                    "corgi: skipping remote upload of {label} (exceeds max-executable-bytes={})",
                    cache.max_executable_bytes()
                );
            }
            return Ok(PreparedPublication::SkippedExecutable);
        }
        let mut record = make_record(ctx, index, results, &result.action, result.res.clone());
        // A metadata-only edge can cross an archive conflict. A subsequent
        // link must still check the archives behind that edge, even when
        // the intermediate library was already cached.
        if is_linking(ctx, index) {
            let mut pending = vec![index];
            let mut seen = HashSet::new();
            while let Some(unit) = pending.pop() {
                for dep in rlib_dependencies(&ctx.units, &ctx.check_mode, unit) {
                    if seen.insert(dep) {
                        let archive = results[dep]
                            .get()
                            .and_then(|r| r.main.as_ref())
                            .context("missing link dependency archive")?;
                        record
                            .dep_remote_keys
                            .push((ctx.remote_keys[dep].clone(), archive.hash.clone()));
                        pending.push(dep);
                    }
                }
            }
            record.dep_remote_keys.sort();
            record.dep_remote_keys.dedup();
        }
        validate(ctx, index, &record)?;
        Ok(PreparedPublication::Publish(Box::new(PublishEntry {
            label: label.clone(),
            record,
        })))
    })();
    prepared.with_context(|| format!("cache publication preparation failed for {label}"))
}

fn record_artifact_matches(existing: &Record, expected_hash: &str) -> bool {
    existing
        .result
        .outputs
        .iter()
        .any(|o| o.hash == expected_hash)
        || existing
            .result
            .out_dir
            .as_ref()
            .is_some_and(|archive| archive.hash == expected_hash)
}

fn matching_metadata(ours: &Record, existing: &Record) -> Option<String> {
    if ours.remote_key != existing.remote_key
        || ours.action_key != existing.action_key
        || validate_record_structure(existing).is_err()
    {
        return None;
    }
    let meta = ours
        .result
        .outputs
        .iter()
        .find(|o| o.name.ends_with(".rmeta"))?;
    existing
        .result
        .outputs
        .iter()
        .any(|o| o.name == meta.name && o.hash == meta.hash)
        .then(|| meta.hash.clone())
}

fn records_compatible(ours: &Record, existing: &Record) -> bool {
    let mut ours_outputs: Vec<(&str, &str)> = ours
        .result
        .outputs
        .iter()
        .map(|o| (o.name.as_str(), o.hash.as_str()))
        .collect();
    let mut existing_outputs: Vec<(&str, &str)> = existing
        .result
        .outputs
        .iter()
        .map(|o| (o.name.as_str(), o.hash.as_str()))
        .collect();
    ours_outputs.sort_unstable();
    existing_outputs.sort_unstable();
    ours_outputs == existing_outputs
        && ours.result.out_dir.as_ref().map(|a| a.hash.as_str())
            == existing.result.out_dir.as_ref().map(|a| a.hash.as_str())
}

fn upload_entry_blobs(
    cache: &crate::remote::Cache,
    store: &Store,
    entry: &PublishEntry,
    cancel: &AtomicBool,
) -> Result<()> {
    let publication = (|| -> Result<()> {
        validate_record_structure(&entry.record)?;
        if cache
            .inspect_record(&entry.record.remote_key, cancel)?
            .is_some()
        {
            return Ok(());
        }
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
        cache.upload_blobs(&refs, cancel)?;
        Ok(())
    })();
    publication.with_context(|| format!("cache blob upload failed for {}", entry.label))
}

pub(super) fn publish_entry(
    cache: &crate::remote::Cache,
    store: &Store,
    entry: &PublishEntry,
    cancel: &AtomicBool,
) -> Result<crate::remote::PublishOutcome> {
    let publication = (|| -> Result<crate::remote::PublishOutcome> {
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
        cache.publish(&entry.record.remote_key, &record_bytes, &refs, cancel)
    })();
    publication.with_context(|| format!("cache publication failed for {}", entry.label))
}

/// Publish action records in dependency order, confirming that every producer
/// (both within this batch and externally cached in R2) agrees with what its
/// consumers were compiled against. A different archive need not disqualify
/// a consumer of identical metadata from the same action.
pub(super) fn publish_entries_in_dependency_order(
    cache: &crate::remote::Cache,
    store: &Store,
    entries: &[PublishEntry],
    initial_conflicts: HashSet<String>,
    snapshots: Vec<read_sets::Snapshot>,
    cancel: &AtomicBool,
) -> (usize, Vec<String>) {
    if entries.is_empty() {
        return (0, Vec::new());
    }
    let key_to_idx: HashMap<&str, usize> = entries
        .iter()
        .enumerate()
        .map(|(idx, entry)| (entry.record.remote_key.as_str(), idx))
        .collect();
    let n = entries.len();
    let mut indeg = vec![0usize; n];
    let mut rdeps: Vec<Vec<usize>> = vec![vec![]; n];
    let mut external_deps: Vec<Vec<(String, String)>> = vec![vec![]; n];
    for (idx, entry) in entries.iter().enumerate() {
        let mut seen_in_batch = HashSet::new();
        for (dep_key, expected_hash) in &entry.record.dep_remote_keys {
            if let Some(&producer_idx) = key_to_idx.get(dep_key.as_str()) {
                if producer_idx != idx && seen_in_batch.insert(producer_idx) {
                    rdeps[producer_idx].push(idx);
                    indeg[idx] += 1;
                }
            } else {
                external_deps[idx].push((dep_key.clone(), expected_hash.clone()));
            }
        }
    }

    // Pre-fetch all unique external dependency records in parallel across GET
    // workers so top-level crates with hundreds of cached transitive
    // dependencies don't stall on serial per-dependency RTTs during upload.
    let mut unique_external_keys: Vec<&str> = external_deps
        .iter()
        .enumerate()
        .filter(|(idx, _)| !initial_conflicts.contains(&entries[*idx].record.remote_key))
        .flat_map(|(_, deps)| deps.iter().map(|(key, _)| key.as_str()))
        .filter(|key| !initial_conflicts.contains(*key))
        .collect();
    unique_external_keys.sort_unstable();
    unique_external_keys.dedup();

    let external_records: HashMap<String, std::result::Result<Option<Record>, String>> =
        if unique_external_keys.is_empty() {
            HashMap::new()
        } else {
            let next_ext = AtomicUsize::new(0);
            let fetched: Mutex<HashMap<String, std::result::Result<Option<Record>, String>>> =
                Mutex::new(HashMap::with_capacity(unique_external_keys.len()));
            let inspect_workers = crate::remote::get_concurrency().min(unique_external_keys.len());
            std::thread::scope(|scope| {
                for _ in 0..inspect_workers {
                    let unique_external_keys = &unique_external_keys;
                    let next_ext = &next_ext;
                    let fetched = &fetched;
                    scope.spawn(move || loop {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        let pos = next_ext.fetch_add(1, Ordering::Relaxed);
                        let Some(&ext_key) = unique_external_keys.get(pos) else {
                            return;
                        };
                        let outcome = match cache.inspect_record(ext_key, cancel) {
                            Ok(Some(bytes)) => Ok(serde_json::from_slice::<Record>(&bytes).ok()),
                            Ok(None) => Ok(None),
                            Err(error) => Err(format!("{error:#}")),
                        };
                        fetched.lock().unwrap().insert(ext_key.to_owned(), outcome);
                    });
                }
            });
            fetched.into_inner().unwrap()
        };

    if cancel.load(Ordering::Relaxed) {
        return (0, Vec::new());
    }

    struct OrderState {
        ready: VecDeque<usize>,
        indeg: Vec<usize>,
        in_flight: usize,
        // Conflicting producers don't contribute read-set hints. Only an
        // exact match on the winner's metadata can cross a conflict.
        conflicted: HashMap<String, Option<String>>,
        uploaded_count: usize,
        errors: Vec<String>,
    }

    let mut ready = VecDeque::new();
    for (idx, &degree) in indeg.iter().enumerate() {
        if degree == 0 {
            ready.push_back(idx);
        }
    }
    let state = Mutex::new(OrderState {
        ready,
        indeg,
        in_flight: 0,
        conflicted: initial_conflicts
            .into_iter()
            .map(|key| (key, None))
            .collect(),
        uploaded_count: 0,
        errors: Vec::new(),
    });
    let cv = Condvar::new();
    let workers = crate::remote::PUT_CONCURRENCY.min(n);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let state = &state;
            let cv = &cv;
            let external_records = &external_records;
            let rdeps = &rdeps;
            let external_deps = &external_deps;
            scope.spawn(move || loop {
                let idx = {
                    let mut guard = state.lock().unwrap();
                    loop {
                        if let Some(i) = guard.ready.pop_front() {
                            guard.in_flight += 1;
                            break i;
                        }
                        if guard.in_flight == 0 {
                            return;
                        }
                        guard = cv.wait(guard).unwrap();
                    }
                };
                let entry = &entries[idx];
                let mut skip_due_to_conflict = {
                    let guard = state.lock().unwrap();
                    guard.conflicted.contains_key(&entry.record.remote_key)
                        || entry
                            .record
                            .dep_remote_keys
                            .iter()
                            .any(|(dep_key, expected)| {
                                guard.conflicted.get(dep_key).is_some_and(|metadata| {
                                    metadata.as_ref() != Some(expected)
                                })
                            })
                };

                if !skip_due_to_conflict && !external_deps[idx].is_empty() {
                    for (ext_key, expected_hash) in &external_deps[idx] {
                        match external_records.get(ext_key.as_str()) {
                            Some(Ok(Some(existing))) => {
                                if !record_artifact_matches(existing, expected_hash) {
                                    eprintln!(
                                        "corgi warning: skipping cache publication of {} (remote dependency {} holds a different artifact variant)",
                                        entry.label,
                                        &ext_key[..12.min(ext_key.len())]
                                    );
                                    skip_due_to_conflict = true;
                                    break;
                                }
                            }
                            Some(Ok(None)) | None => {}
                            Some(Err(error)) => {
                                let mut guard = state.lock().unwrap();
                                guard.errors.push(format!(
                                    "inspecting remote dependency for {}: {error}",
                                    entry.label
                                ));
                                skip_due_to_conflict = true;
                                break;
                            }
                        }
                    }
                }

                let mut mark_conflicted = skip_due_to_conflict;
                let mut shared_metadata = None;
                let mut error_msg = None;
                let mut counted = false;

                if !skip_due_to_conflict {
                    match publish_entry(cache, store, entry, cancel) {
                        Ok(crate::remote::PublishOutcome::Published) => {
                            counted = true;
                        }
                        Ok(crate::remote::PublishOutcome::AlreadyExists(existing_bytes)) => {
                            match serde_json::from_slice::<Record>(&existing_bytes) {
                                Ok(existing) if records_compatible(&entry.record, &existing) => {
                                    counted = true;
                                }
                                other => {
                                    shared_metadata = other.ok().and_then(|existing| {
                                        matching_metadata(&entry.record, &existing)
                                    });
                                    eprintln!(
                                        "corgi warning: skipping incompatible dependents of {} (remote cache holds a different artifact variant)",
                                        entry.label
                                    );
                                    mark_conflicted = true;
                                }
                            }
                        }
                        Err(error) => {
                            error_msg = Some(format!("{error:#}"));
                            mark_conflicted = true;
                        }
                    }
                }

                let mut guard = state.lock().unwrap();
                guard.in_flight -= 1;
                if counted {
                    guard.uploaded_count += 1;
                }
                if let Some(error) = error_msg {
                    guard.errors.push(error);
                }
                if mark_conflicted {
                    guard.conflicted.insert(entry.record.remote_key.clone(), shared_metadata);
                }
                for &dependent in &rdeps[idx] {
                    guard.indeg[dependent] -= 1;
                    if guard.indeg[dependent] == 0 {
                        guard.ready.push_back(dependent);
                    }
                }
                drop(guard);
                cv.notify_all();
            });
        }
    });

    let guard = state.into_inner().unwrap();
    if guard.uploaded_count > 0 && !snapshots.is_empty() {
        let published = entries
            .iter()
            .map(|entry| entry.record.remote_key.as_str())
            .filter(|key| !guard.conflicted.contains_key(*key))
            .collect();
        for snapshot in snapshots {
            if let Err(error) = snapshot.publish(cache, &published, cancel) {
                eprintln!("corgi warning: updating remote read-set index: {error:#}");
            }
        }
    }
    (guard.uploaded_count, guard.errors)
}

pub(super) fn write_publish_manifest(
    path: &Path,
    store: &Store,
    entries: Vec<PublishEntry>,
    read_sets: Option<read_sets::Snapshot>,
) -> Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let manifest = PublishManifest {
        namespace: crate::remote::NAMESPACE.to_string(),
        store_root: store.root.clone(),
        entries,
        read_sets,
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
                    match upload_entry_blobs(cache, &ctx.store, &entry, cancel) {
                        Ok(()) => {
                            queue.lock().unwrap().slots[slot_idx].state =
                                SlotState::Prepared(entry);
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
        if build_result.is_err() || pending_uploads.is_some() {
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
        let mut skipped_executables = guard.skipped_executables;
        let mut errors = std::mem::take(&mut guard.errors);
        let slots = std::mem::take(&mut guard.slots);
        drop(guard);

        // Never publish discoverable action records or deferred upload
        // manifests from a failed build, export, or test run.
        if build_result.is_err() {
            if let Some(start) = publication_start {
                finish_report_stage(recorder, "publish", start);
            }
            for error in &errors {
                eprintln!("corgi warning: {error}");
            }
            return build_result;
        }

        let mut prepared_entries = Vec::new();
        for slot in slots {
            match slot.state {
                SlotState::Done => {}
                SlotState::Prepared(entry) => prepared_entries.push(*entry),
                SlotState::Pending => match prepare_publication(ctx, results, slot.unit) {
                    Ok(PreparedPublication::Publish(entry)) => prepared_entries.push(*entry),
                    Ok(PreparedPublication::Skipped) => {}
                    Ok(PreparedPublication::SkippedExecutable) => skipped_executables += 1,
                    Err(error) => errors.push(format!("{error:#}")),
                },
            }
        }

        let snapshot =
            (!prepared_entries.is_empty()).then(|| read_sets::Snapshot::capture(ctx, results));
        if let Some(pending_path) = pending_uploads {
            let deferred_count = prepared_entries.len();
            let manifest_result =
                write_publish_manifest(pending_path, &ctx.store, prepared_entries, snapshot);
            if let Some(start) = publication_start {
                finish_report_stage(recorder, "publish", start);
            }
            for error in &errors {
                eprintln!("corgi warning: {error}");
            }
            manifest_result?;
            let skip_note = format_skip_note(skipped_executables);
            if upload_cache {
                if deferred_count > 0 {
                    status!(
                        "Uploaded",
                        "0 cache results ({deferred_count} pending in `{}`){skip_note}",
                        pending_path.display()
                    );
                } else {
                    status!("Uploaded", "0 cache results{skip_note}");
                }
            } else {
                status!(
                    "Deferred",
                    "{deferred_count} cache results to `{}`{skip_note}",
                    pending_path.display()
                );
            }
            return Ok(());
        }

        let mut count = 0;
        if upload_cache && !prepared_entries.is_empty() {
            let cache = ctx.remote.as_ref().expect("validated remote cache");
            let publish_cancel = AtomicBool::new(false);
            let (published, publish_errors) = publish_entries_in_dependency_order(
                cache,
                &ctx.store,
                &prepared_entries,
                HashSet::new(),
                snapshot.into_iter().collect(),
                &publish_cancel,
            );
            count = published;
            errors.extend(publish_errors);
        }
        if let Some(start) = publication_start {
            finish_report_stage(recorder, "publish", start);
            status!(
                "Uploaded",
                "{count} cache results{}",
                format_skip_note(skipped_executables)
            );
        }
        if !errors.is_empty() {
            anyhow::bail!("{}", errors.join("\n"));
        }
        Ok(())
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
    let mut seen_by_key: HashMap<String, usize> = HashMap::new();
    let mut initial_conflicts: HashSet<String> = HashSet::new();
    let mut entries: Vec<PublishEntry> = Vec::new();
    let mut snapshots = Vec::new();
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
        snapshots.extend(manifest.read_sets);
        for entry in manifest.entries {
            validate_record_structure(&entry.record).with_context(|| {
                format!(
                    "invalid pending-uploads entry {} in {}",
                    entry.label,
                    manifest_path.display()
                )
            })?;
            if !verify_record_matches_store(store, &entry.record)? {
                eprintln!(
                    "corgi warning: skipping invalidated cache entry {}",
                    entry.label
                );
                continue;
            }
            if let Some(&existing_idx) = seen_by_key.get(&entry.record.remote_key) {
                if !records_compatible(&entries[existing_idx].record, &entry.record) {
                    eprintln!(
                        "corgi warning: skipping conflicting pending-uploads entry {}",
                        entry.label
                    );
                    initial_conflicts.insert(entry.record.remote_key.clone());
                }
                continue;
            }
            seen_by_key.insert(entry.record.remote_key.clone(), entries.len());
            entries.push(entry);
        }
    }
    if entries.is_empty() {
        return Ok(0);
    }
    let cache = crate::remote::Cache::new(config)?;
    cache.validate_write_config()?;
    let cancel = AtomicBool::new(false);
    let (count, errors) = publish_entries_in_dependency_order(
        &cache,
        store,
        &entries,
        initial_conflicts,
        snapshots,
        &cancel,
    );
    if !errors.is_empty() {
        anyhow::bail!("{}", errors.join("\n"));
    }
    Ok(count)
}
