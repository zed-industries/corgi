//! Only the builder owns action records. A trusted runner returns counts bound
//! to the exact shard it ran, never cache entries or a list of keys to publish.
use super::{remote_cache, ActionSpec, Ctx, DependencyRole, Kind, Store, TestResult, UnitResult};
use crate::test_runner::{test_list_digest, ArchivedHarness, Shard, ShardResults, PROTOCOL};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, Mutex, OnceLock};

mod schedule;

#[derive(Clone)]
pub struct TestExport {
    pub directory: PathBuf,
    pub shards: NonZeroUsize,
    pub environment: Option<String>,
    pub timings: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Plan {
    namespace: String,
    store_root: PathBuf,
    shards: BTreeMap<String, Vec<remote_cache::Record>>,
}

impl TestExport {
    pub(super) fn write(
        &self,
        ctx: &Ctx,
        results: &[OnceLock<UnitResult>],
        defaults: &[(String, String)],
    ) -> Result<()> {
        let mut tests = Vec::new();
        let mut hits = 0;
        // With --no-cache-binaries the digest is still available, but the
        // executable lives only in the compiler's staging directory.
        let mut sources = BTreeMap::new();
        for (index, unit) in ctx.units.iter().enumerate() {
            if unit.kind != Kind::TestRun {
                continue;
            }
            let result = results[index].get().context("missing test execution")?;
            if !result.deferred() {
                if matches!(&result.action.spec, ActionSpec::TestRun(spec) if spec.deferred.is_some())
                {
                    hits += 1;
                }
                continue;
            }
            let mut bytes = 0;
            for dep in &unit.deps {
                let binary = results[dep.unit]
                    .get()
                    .and_then(|compiled| compiled.main.as_ref())
                    .context("missing test archive input")?;
                let source = sources.entry(binary.hash.as_str()).or_insert_with(|| {
                    ctx.action_plans[dep.unit]
                        .cache_policy
                        .export_directory()
                        .map(|dir| dir.join(&binary.name))
                        .unwrap_or_else(|| ctx.store.cache_path(&binary.hash))
                });
                bytes += fs::metadata(source)?.len();
            }
            tests.push((index, bytes));
        }
        ensure!(
            ctx.units.iter().any(|u| u.kind == Kind::TestRun),
            "no tests found"
        );
        let target = ctx
            .test_options
            .deferred
            .as_ref()
            .context("missing execution target")?;
        let history = schedule::read_history(&self.timings, target)?;
        let shards = schedule::plan(tests, &ctx.report_unit_keys, &history, self.shards.get());
        let count = shards.len();
        let mut plan = Plan {
            namespace: crate::remote::NAMESPACE.into(),
            store_root: ctx.store.root.clone(),
            shards: BTreeMap::new(),
        };
        let directory = &self.directory;
        ensure!(
            !directory.try_exists()?,
            "test export destination already exists: {}",
            directory.display()
        );
        let parent = directory
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let staging = tempfile::tempdir_in(parent)?;
        let mut export_id = String::new();
        ctx.report
            .update(|report| export_id.clone_from(&report.run.id));
        let mut archives = Vec::with_capacity(count);
        for (number, indices) in shards.into_iter().enumerate() {
            let filename = format!("{}.tar.zst", number + 1);
            let mut shard = Shard {
                target: target.clone(),
                export_id: export_id.clone(),
                defaults: defaults.to_vec(),
                files: BTreeMap::new(),
                harnesses: Vec::new(),
            };
            let mut records = Vec::new();
            for (index, selection) in indices {
                let unit = &ctx.units[index];
                let package = &ctx.meta.packages[unit.pkg];
                let result = results[index].get().context("missing deferred test")?;
                let mut helpers = BTreeMap::new();
                let harness = unit
                    .deps
                    .iter()
                    .find(|dep| dep.role == DependencyRole::TestExecutable)
                    .and_then(|dep| results[dep.unit].get())
                    .context("missing test executable")?;
                let ActionSpec::Compile(spec) = &harness.action.spec else {
                    anyhow::bail!("expected compiled test executable");
                };
                let executable = format!(
                    "tests/{}",
                    harness.main.as_ref().context("missing test binary")?.name
                );
                for dependency in &unit.deps {
                    let compiled = results[dependency.unit]
                        .get()
                        .context("missing test dependency")?;
                    let binary = compiled
                        .main
                        .as_ref()
                        .context("missing test archive input")?;
                    let path = match dependency.role {
                        DependencyRole::TestExecutable => &executable,
                        DependencyRole::BinaryExecutable => {
                            let name = &ctx.units[dependency.unit].target.name;
                            let key = format!("CARGO_BIN_EXE_{name}");
                            let (_, path) = spec
                                .environment
                                .iter()
                                .find(|(var, _)| var == &key)
                                .with_context(|| format!("missing {key}"))?;
                            helpers.insert(name.clone(), path.clone());
                            path
                        }
                        _ => anyhow::bail!("unexpected test execution dependency"),
                    };
                    if let Some(previous) = shard.files.insert(path.clone(), binary.hash.clone()) {
                        ensure!(previous == binary.hash, "conflicting files at {path}");
                    }
                }
                let unit_key = &ctx.report_unit_keys[index];
                let estimated_us = history
                    .get(unit_key)
                    .into_iter()
                    .flatten()
                    .filter(|(name, _)| selection.includes(name))
                    .map(|(name, &time)| (name.clone(), time))
                    .collect();
                shard.harnesses.push(ArchivedHarness {
                    action: result.action.key.clone(),
                    unit: unit_key.clone(),
                    estimated_us,
                    selection,
                    name: format!("{}::{}", package.name, unit.target.name),
                    cwd: package.root().strip_prefix(&ctx.workspace_root)?.to_owned(),
                    executable,
                    helpers,
                });
                records.push(remote_cache::make_record(
                    ctx,
                    index,
                    results,
                    &result.action,
                    result.res.clone(),
                ));
            }
            let bytes = serde_json::to_vec(&shard)?;
            plan.shards
                .insert(crate::store::sha256_hex(&bytes), records);
            archives.push((filename, bytes, shard.files, shard.harnesses.len()));
        }
        let pending = Mutex::new(archives.into_iter());
        std::thread::scope(|scope| -> Result<()> {
            let mut workers = Vec::new();
            for _ in 0..ctx.jobs.min(count) {
                workers.push(scope.spawn(|| -> Result<()> {
                    loop {
                        let Some((filename, bytes, files, harnesses)) =
                            pending.lock().unwrap().next()
                        else {
                            return Ok(());
                        };
                        let path = staging.path().join(&filename);
                        write_archive(&path, &bytes, files, &sources)
                            .with_context(|| format!("writing {filename}"))?;
                        super::status!("Archived", "{harnesses} harnesses in {filename}");
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap()?;
            }
            Ok(())
        })?;
        fs::write(staging.path().join("plan.json"), serde_json::to_vec(&plan)?)?;
        fs::rename(staging.path(), directory)?;
        super::status!("Exported", "{count} shards, {hits} cached harnesses");
        Ok(())
    }
}

fn write_archive(
    path: &Path,
    manifest: &[u8],
    files: BTreeMap<String, String>,
    sources: &BTreeMap<&str, PathBuf>,
) -> Result<()> {
    let file = File::create(path)?;
    let mut archive = tar::Builder::new(zstd::Encoder::new(file, 1)?);
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o644);
    header.set_size(manifest.len() as u64);
    archive.append_data(&mut header, "manifest.json", manifest)?;
    for (path, hash) in files {
        let source = sources
            .get(hash.as_str())
            .context("missing archive source")?;
        archive.append_path_with_name(source, path)?;
    }
    archive.into_inner()?.finish()?;
    Ok(())
}

pub fn import_test_results(
    store: Store,
    config: Option<crate::remote::Config>,
    plan: &Path,
    files: &[PathBuf],
    upload: bool,
) -> Result<()> {
    let mut plan: Plan = serde_json::from_reader(File::open(plan)?)?;
    ensure!(
        plan.namespace == crate::remote::NAMESPACE && plan.store_root == store.root,
        "test plan belongs to another cache"
    );
    // A split action still owns exactly one cache entry. Validate all parts
    // against the full discovered list before publishing any passes.
    let mut actions = BTreeMap::new();
    for file in files {
        let receipt: ShardResults = serde_json::from_reader(File::open(file)?)?;
        let records = plan
            .shards
            .remove(&receipt.manifest_sha256)
            .context("duplicate or unexpected shard")?;
        ensure!(
            records.len() == receipt.harnesses.len(),
            "incomplete shard results"
        );
        for (record, result) in records.into_iter().zip(receipt.harnesses) {
            remote_cache::validate_record_structure(&record)?;
            ensure!(
                matches!(&record.spec, ActionSpec::TestRun(spec)
                if spec.deferred.as_ref().is_some_and(|target| target.protocol == PROTOCOL)
                    && spec.tool == super::TOOL_VERSION && spec.filters.is_empty() && spec.arguments.is_empty())
                    && record.action_key == result.action
                    && record.blobs.is_empty()
                    && record.result.test_result.is_none()
                    && record.result.bs.is_none(),
                "unexpected test action"
            );
            ensure!(
                result
                    .case_us
                    .len()
                    .checked_sub(result.failed.len() + result.killed.len())
                    .is_some_and(|passed| result.passed == passed as u64),
                "inconsistent test count"
            );
            let (_, digest, names, failed) = actions.entry(result.action).or_insert_with(|| {
                (
                    record,
                    result.discovered_sha256.clone(),
                    BTreeSet::new(),
                    false,
                )
            });
            ensure!(
                *digest == result.discovered_sha256,
                "test lists differ between shards"
            );
            for name in result.case_us.into_keys() {
                ensure!(names.insert(name), "duplicate test across shards");
            }
            *failed |= !result.failed.is_empty() || !result.killed.is_empty();
        }
    }
    ensure!(plan.shards.is_empty(), "missing shard results");
    let mut entries = Vec::new();
    let mut failures = 0;
    for (label, (mut record, digest, names, failed)) in actions {
        ensure!(
            test_list_digest(&names)? == digest,
            "incomplete test coverage"
        );
        if failed {
            failures += 1;
            continue;
        }
        record.result.test_result = Some(TestResult {
            test_count: names.len() as u64,
        });
        entries.push(remote_cache::PublishEntry { label, record });
    }
    // Validate the entire batch before making any success visible.
    for entry in &entries {
        let record = &entry.record;
        store.save_action(&record.action_key, &serde_json::to_vec(&record.result)?)?;
        Store::touch_classified(
            &store.action_path(&record.action_key),
            crate::store::RetentionClass::Workspace,
        );
    }
    super::status!("Imported", "{} successful test harnesses", entries.len());
    if upload {
        let cache =
            crate::remote::Cache::new(config.context("--upload requires [cache] in corgi.toml")?)?;
        cache.validate_write_config()?;
        let (count, errors) = remote_cache::publish_entries_in_dependency_order(
            &cache,
            &store,
            &entries,
            HashSet::new(),
            &AtomicBool::new(false),
        );
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        super::status!("Uploaded", "{count} test results");
    }
    ensure!(failures == 0, "{failures} harnesses failed");
    Ok(())
}
