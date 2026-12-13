//! Remote keys are conservative plan-time identities, not local action keys.
//! Records carry the precise identity and read set discovered by their producer.
//! A local copy of that association makes an imported root reusable even when
//! none of its dependency artifacts or read-set manifests were downloaded.
use super::*;
use std::sync::atomic::AtomicUsize;

#[derive(Serialize, Deserialize)]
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
    anyhow::ensure!(
        record.remote_key == ctx.remote_keys[index],
        "remote key mismatch"
    );
    anyhow::ensure!(is_hash(&record.action_key), "invalid action key");
    anyhow::ensure!(
        sha256_hex(&serde_json::to_vec(&record.spec)?) == record.action_key,
        "precise action key mismatch"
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
    pub(super) remote_key: String,
    pub(super) blobs: Vec<String>,
    pub(super) record_json: String,
}

pub(super) fn prepare_publication(
    ctx: &Ctx,
    results: &[OnceLock<UnitResult>],
    index: usize,
) -> Result<Option<PublishEntry>> {
    let cache = ctx.remote.as_ref().context("remote cache disabled")?;
    let label = describe(ctx, index);
    let prepared = (|| -> Result<Option<PublishEntry>> {
        let plan = &ctx.action_plans[index];
        if !plan.cache_policy.writes() {
            return Ok(None);
        }
        let result = results[index]
            .get()
            .context("executed result missing from publication queue")?;
        anyhow::ensure!(!result.cached, "cached result queued for publication");
        let record = make_record(ctx, index, &result.action, result.res.clone());
        validate(ctx, index, &record)?;
        let paths = record
            .blobs
            .iter()
            .map(|hash| ctx.store.cache_path(hash))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            paths.iter().all(|path| path.is_file()),
            "local artifact blobs missing"
        );
        if matches!(ctx.units[index].kind, Kind::Bin | Kind::Test) {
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
                return Ok(None);
            }
        }
        let record_json = serde_json::to_string(&record)?;
        Ok(Some(PublishEntry {
            label: label.clone(),
            remote_key: record.remote_key,
            blobs: record.blobs,
            record_json,
        }))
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
        let paths = entry
            .blobs
            .iter()
            .map(|hash| store.cache_path(hash))
            .collect::<Vec<_>>();
        anyhow::ensure!(
            paths.iter().all(|path| path.is_file()),
            "local artifact blobs missing"
        );
        let refs = entry
            .blobs
            .iter()
            .zip(&paths)
            .map(|(hash, path)| crate::remote::BlobRef { hash, path })
            .collect::<Vec<_>>();
        cache.publish(
            &entry.remote_key,
            entry.record_json.as_bytes(),
            &refs,
            cancel,
        )?;
        Ok(())
    })();
    publication.with_context(|| format!("cache publication failed for {}", entry.label))
}

pub(super) fn write_publish_manifest(
    path: &Path,
    store: &Store,
    entries: Vec<PublishEntry>,
) -> Result<()> {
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
    let tmp = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let write_result = fs::write(&tmp, &bytes).and_then(|()| fs::rename(&tmp, path));
    if let Err(error) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("writing publish manifest {}", path.display()));
    }
    Ok(())
}

pub(super) fn publish_manifest_file(
    store: &Store,
    config: crate::remote::Config,
    manifest_path: &Path,
) -> Result<usize> {
    let bytes = fs::read(manifest_path)
        .with_context(|| format!("reading publish manifest {}", manifest_path.display()))?;
    let manifest: PublishManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing publish manifest {}", manifest_path.display()))?;
    anyhow::ensure!(
        manifest.namespace == crate::remote::NAMESPACE,
        "publish manifest namespace `{}` does not match `{}`",
        manifest.namespace,
        crate::remote::NAMESPACE
    );
    anyhow::ensure!(
        manifest.store_root == store.root,
        "publish manifest store {} does not match active store {}",
        manifest.store_root.display(),
        store.root.display()
    );
    let cache = crate::remote::Cache::new(config)?;
    cache.validate_write_config()?;
    if manifest.entries.is_empty() {
        return Ok(0);
    }
    let cancel = AtomicBool::new(false);
    let next = AtomicUsize::new(0);
    let workers = crate::remote::PUT_CONCURRENCY.min(manifest.entries.len());
    let (count, errors) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let cache = &cache;
            let entries = &manifest.entries;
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
