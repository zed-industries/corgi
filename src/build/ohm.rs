//! Opt-in Ohm toolchain and local relink experiment.

use super::*;

pub(super) const VERSION: &str = "ohm-1.100.0-18";

pub(super) fn checksum(host: &str) -> Result<&'static str> {
    match host {
        "x86_64-unknown-linux-gnu" => {
            Ok("6309c570aa970ced9ab285fd41d84716cee404fc5056f23d0d933699d57acda7")
        }
        "aarch64-apple-darwin" => {
            Ok("acd847ff44667395e0395f2fd26beafe12082366f999e3865e3b69144422be7b")
        }
        _ => bail!("no {VERSION} release for {host}; use x86-64 Linux or Apple Silicon macOS"),
    }
}

pub(super) fn validate(opts: &BuildOpts, host: &str, dir: &Path) -> Result<()> {
    checksum(host)?;
    anyhow::ensure!(
        !opts.release && opts.profile.is_none() && matches!(opts.mode, Mode::Build | Mode::Run | Mode::Check | Mode::Test),
        "experimental Ohm is limited to local build, check, run and test with the default development profiles"
    );
    anyhow::ensure!(
        opts.target.is_none(),
        "experimental Ohm does not support --target"
    );
    anyhow::ensure!(
        !opts.upload_cache && opts.pending_uploads.is_none(),
        "experimental Ohm cannot upload build results"
    );
    anyhow::ensure!(
        ToolchainSource::for_build()? == ToolchainSource::Managed,
        "experimental Ohm cannot be combined with supplied toolchain overrides"
    );
    // Environment defaults can fall back only before selecting the store.
    // The explicit flag is checked during normal project discovery.
    if opts.ohm_from_env {
        anyhow::ensure!(
            !CargoProject::discover(&dunce::canonicalize(dir)?)?.build_std(),
            "experimental Ohm does not support build-std"
        );
    }
    Ok(())
}

pub(super) fn provision(store: &Store, host: &str) -> Result<SelectedToolchain> {
    let digest = checksum(host)?;
    let name = format!("{VERSION}-{host}");
    let dest = store.root.join("tools").join(format!("{name}-{digest}"));
    let ready = |root: &Path| {
        let sysroot = root.join("lib/rustlib").join(host);
        root.join("bin/rustc").is_file()
            && root.join("bin/cargo").is_file()
            && sysroot.join("lib").is_dir()
            && (!host.ends_with("-apple-darwin") || sysroot.join("bin/gcc-ld/ld64.lld").is_file())
    };
    if !ready(&dest) {
        status!("Installing", "{name}");
        let work = store.tmp_path("ohm");
        let _cleanup = compiler_race::Staging(vec![work.clone()]);
        let install = work.join("install");
        fs::create_dir_all(&install)?;
        let archive = work.join("release.tar.gz");
        let url = format!(
            "https://github.com/astral-experiments/ohm/releases/download/{VERSION}/{name}.tar.gz"
        );
        download_pinned("toolchain", &name, &url, "", digest, &archive)?;
        let prefix = format!("rust-1.100.0-dev-{host}");
        let status = Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&install)
            .arg("--strip-components=2")
            .args([
                format!("{prefix}/rustc"),
                format!("{prefix}/rust-std-{host}"),
                format!("{prefix}/cargo"),
            ])
            .status()
            .context("unpacking Ohm")?;
        anyhow::ensure!(status.success(), "unpacking {name} failed: {status}");
        anyhow::ensure!(ready(&install), "incomplete Ohm release: {name}");
        fs::create_dir_all(dest.parent().unwrap())?;
        if let Err(error) = fs::rename(&install, &dest) {
            if !ready(&dest) {
                return Err(error).context("publishing Ohm toolchain");
            }
        }
    }
    ensure_linker_runtime(&dest, host)?;
    touch_tool_marker(&dest);
    Ok(SelectedToolchain {
        source: ToolchainSource::Managed,
        channel: VERSION.into(),
        native_environment: Vec::new(),
        supplied_rust: None,
        rust_toolchain: dest,
        standard_library_manifest: None,
    })
}

pub(super) fn add_flags(
    flags: &mut Vec<String>,
    unit: &Unit,
    package: &Package,
    mode: Mode,
    no_incremental: bool,
) {
    // Native builds mark ordinary libraries and binaries as host units too.
    if package.source.is_some()
        || unit.is_std
        || !(unit_pipelined(unit) || matches!(unit.kind, Kind::Bin | Kind::Test))
    {
        return;
    }
    flags.push("-Zthreads=8".into());
    if !no_incremental && unit.profile.incremental {
        flags.extend(
            [
                "-Zohm-caller-local-cgus",
                "-Zohm-stable-cgu-merging",
                "-Zohm-incremental-mono-partitions",
            ]
            .map(String::from),
        );
        if matches!(mode, Mode::Build | Mode::Run)
            && (unit_pipelined(unit) || matches!(unit.kind, Kind::Bin))
        {
            flags.extend(["-Zpublic-api-hash", "-Zohm-check-relink-inputs"].map(String::from));
        }
    }
}

// A compiler request to recheck native links must survive depfile normalization:
// neither this unit nor its consumers may cut off the dependency change.
pub(super) fn requires_recheck(info: &str) -> bool {
    info.contains("/dev/null/ohm-")
}

// Ohm appends a synthetic prerequisite to the artifact rules, but never to
// the .d file's own rule. Only accept a marker if those inputs otherwise match.
pub(super) fn checked_dep_info(info: String, file: &Path) -> Result<String> {
    const MARKER: &str = "/dev/null/ohm-recheck-dependent-links";
    if !info.contains(MARKER) {
        return Ok(info);
    }
    let target = format!(
        "{}: ",
        file.display()
            .to_string()
            .replace(' ', "\\ ")
            .replace(':', "\\:")
    );
    let inputs = info
        .lines()
        .find_map(|line| line.strip_prefix(&target))
        .context("missing Ohm depfile rule")?;
    anyhow::ensure!(
        !inputs.contains(MARKER),
        "unexpected Ohm marker in tracked inputs"
    );
    let mut clean = String::new();
    for line in info.lines() {
        if let Some(rule) = line.strip_suffix(MARKER).and_then(|s| s.strip_suffix(' ')) {
            anyhow::ensure!(
                rule.split_once(": ").map(|p| p.1) == Some(inputs),
                "unexpected Ohm marker on a different dependency set"
            );
            clean.push_str(rule);
        } else {
            clean.push_str(line);
        }
        clean.push('\n');
    }
    Ok(clean)
}

pub(super) fn enabled(ctx: &Ctx, index: usize) -> bool {
    let unit = &ctx.units[index];
    ctx.experimental_ohm
        && ctx.incremental[index]
        && !is_checked(ctx, index)
        && !unit_runs_clippy(ctx, index)
        && (unit_pipelined(unit) || matches!(unit.kind, Kind::Bin))
        && ["-Zpublic-api-hash", "-Zohm-check-relink-inputs"]
            .iter()
            .all(|arg| ctx.profile_flags[index].iter().any(|flag| flag == arg))
}

fn interface_key(action: &str, metadata: &str) -> String {
    sha256_hex(format!("ohm-interface-v1:{action}:{metadata}").as_bytes())
}

pub(super) fn record_interface(
    ctx: &Ctx,
    action: &str,
    metadata: &str,
    event: &serde_json::Value,
) -> Result<()> {
    let api = &event["public_api_hash"];
    if let Some(hash) = api["value"].as_str() {
        if api["version"].as_u64() == Some(1)
            && hash.len() == 32
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            ctx.store
                .save_action(&interface_key(action, metadata), hash.as_bytes())?;
        }
    }
    Ok(())
}

/// Library metadata can already have reached other workers when a consumer
/// fails. Drain the first schedule and retry once with fresh dependency events.
pub(super) fn schedule_local(
    ctx: &mut Ctx,
    results: &mut [OnceLock<UnitResult>],
) -> Result<ScheduleSummary> {
    let error = match schedule(ctx, results, None) {
        Ok(summary) => return Ok(summary),
        Err(error) => error,
    };
    let reused = |slot: &OnceLock<UnitResult>| slot.get().is_some_and(|r| r.res.ohm_reused);
    if !ctx.ohm_relink_attempted.load(Ordering::Relaxed) && !results.iter().any(reused) {
        return Err(error);
    }
    status!("Retrying", "Ohm build without reuse after: {error:#}");
    ctx.ohm_retry = true;
    for (index, slot) in results.iter_mut().enumerate() {
        if reused(slot) {
            ctx.action_plans[index].cache_policy = CachePolicy::Refresh;
        }
        ctx.cancelled_actions[index].store(false, Ordering::Relaxed);
        slot.take();
    }
    ctx.report.update(|report| report.units.clear());
    register_report_units(ctx);
    schedule(ctx, results, None).context("recompiling after failed Ohm reuse")
}

pub(super) struct Session {
    pub dependencies: PathBuf,
    saved: PathBuf,
    proof: String,
    link: bool,
    reuse: bool,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        ctx: &Ctx,
        index: usize,
        spec: &CompileActionSpec,
        results: &[OnceLock<UnitResult>],
        metas: &[OnceLock<MetaOut>],
        externs: &mut [(String, PathBuf)],
        incremental: &Path,
        staging: &mut compiler_race::Staging,
        dep_file: &Path,
    ) -> Result<Self> {
        let link = matches!(ctx.units[index].kind, Kind::Bin);
        // The global pools can contain several private implementations with
        // the same public hash. Expose exactly this build's transitive inputs
        // at stable paths: the serialized link plan names the paths verbatim.
        // The incremental lock protects this stable name. Keep CAS hard links
        // outside both compiler-writable roots (incremental state and TMPDIR).
        let dependencies = ctx.store.root.join("tmp").join(format!(
            "ohm-deps-{}",
            incremental
                .file_name()
                .context("missing incremental id")?
                .to_string_lossy()
        ));
        if dependencies.exists() {
            fs::remove_dir_all(&dependencies)?;
        }
        fs::create_dir(&dependencies)?;
        staging.0.push(dependencies.clone());
        let mut keys = BTreeMap::new();
        let mut seen = HashSet::new();
        let mut stack = vec![index];
        while let Some(consumer) = stack.pop() {
            for edge in &ctx.units[consumer].deps {
                let producer = edge.unit;
                if !matches!(edge.role, DependencyRole::Extern(_)) || !seen.insert(producer) {
                    continue;
                }
                let library = unit_pipelined(&ctx.units[producer]);
                if library {
                    stack.push(producer);
                }
                let meta = metas[producer].get();
                let full = results[producer].get();
                let (pool, action, hash, name) = if link || !library {
                    let result = full.context("missing Ohm link input")?;
                    let file = result.main.as_ref().context("missing linkable artifact")?;
                    (
                        &ctx.pool_link,
                        &result.action,
                        &file.hash,
                        file.name.clone(),
                    )
                } else {
                    let m = meta.context("missing Ohm metadata input")?;
                    let name = format!(
                        "lib{}-{}.rmeta",
                        ctx.action_plans[producer].compile_spec()?.crate_name,
                        ctx.idents[producer]
                    );
                    (&ctx.pool_meta, &m.action, &m.hash, name)
                };
                let path = dependencies.join(&name);
                fs::hard_link(ctx.store.cache_path(hash), &path)
                    .with_context(|| format!("staging {name} for Ohm"))?;
                let old = pool.join(Store::pool_file_name(&name, &action.key));
                for (_, location) in externs.iter_mut() {
                    if *location == old {
                        *location = path.clone();
                    }
                }
                let api = if link {
                    full.and_then(|result| {
                        result
                            .res
                            .outputs
                            .iter()
                            .find(|out| out.name.ends_with(".rmeta"))
                    })
                    .and_then(|out| {
                        ctx.store
                            .load_action(&interface_key(&action.key, &out.hash))
                    })
                } else {
                    meta.and_then(|m| ctx.store.load_action(&interface_key(&action.key, &m.hash)))
                };
                let digest = api
                    .filter(|v| v.len() == 32 && v.iter().all(u8::is_ascii_hexdigit))
                    .unwrap_or_else(|| action.key.as_bytes().to_vec());
                keys.insert(name, digest);
            }
        }
        let saved = incremental.join("ohm-relink");
        let mut normalized = spec.clone();
        // Only ordinary Rust libraries may change implementation. Retain the
        // full producer identity for macros, generated files and native inputs.
        for dep in &mut normalized.dependencies {
            if seen.contains(&dep.producer_unit) {
                dep.producer.clear();
            }
        }
        normalized
            .dependencies
            .sort_by(|a, b| (&a.extern_name, &a.filename).cmp(&(&b.extern_name, &b.filename)));
        let mut other = Vec::new();
        for dep in dependency_closure(ctx, ctx.units[index].deps.iter().map(|d| d.unit)) {
            if !seen.contains(&dep) {
                other.push(
                    results[dep]
                        .get()
                        .context("missing link prerequisite")?
                        .action
                        .key
                        .clone(),
                );
            }
        }
        other.sort();
        let package = ctx.units[index].pkg;
        let sources = ctx.store.hash_file_set_cached(
            &ctx.meta.packages[package].root(),
            &ctx.source_files_for(package)?,
        )?;
        let proof = sha256_hex(&serde_json::to_vec(&(
            &normalized,
            sources,
            keys,
            other,
            &ctx.workspace_root,
            &ctx.sysroot,
        ))?);
        let mut session = Self {
            dependencies,
            saved,
            proof,
            link,
            reuse: false,
        };
        if ctx.ohm_retry && session.saved.exists() {
            fs::remove_dir_all(&session.saved)?;
        }
        if !link {
            return Ok(session);
        }
        let state = session.saved.join("manifest");
        let contents = session.saved.join("plan");
        if let Ok(previous) = fs::read_to_string(&state) {
            if session.valid(&previous) {
                fs::copy(contents.join("input.d"), dep_file)?;
                ctx.ohm_relink_attempted.store(true, Ordering::Relaxed);
                session.reuse = true;
                status!(
                    "Relinking",
                    "{} (Ohm: verified objects and interfaces)",
                    spec.crate_name
                );
                return Ok(session);
            }
        }
        if session.saved.exists() {
            fs::remove_dir_all(&session.saved)?;
        }
        fs::create_dir_all(contents.join("objects"))?;
        Ok(session)
    }

    fn valid(&self, previous: &str) -> bool {
        let Some((key, hash)) = previous.split_once('\n') else {
            return false;
        };
        let plan = self.saved.join("plan");
        self.proof == key
            && plan.join("input.rlink").is_file()
            && plan.join("input.d").is_file()
            && plan.join("stderr").is_file()
            && crate::store::hash_dir(&plan).is_ok_and(|actual| actual == hash)
    }

    pub fn configure(&self, cmd: &mut Command, src: &str) {
        let plan = self.saved.join("plan");
        if self.reuse {
            cmd.arg(plan.join("input.rlink")).arg("-Zlink-only");
        } else {
            cmd.arg(src);
        }
        if self.link {
            cmd.arg("-Zemit-rlink")
                .arg(format!("-Ztemps-dir={}", plan.join("objects").display()));
        }
    }

    pub fn finish(&self, dep_file: &Path, stderr: &mut String) -> Result<()> {
        if !self.link {
            return Ok(());
        }
        let proof = &self.proof;
        let rlink = dep_file.with_extension("rlink");
        let plan = self.saved.join("plan");
        if self.reuse {
            stderr.insert_str(0, &fs::read_to_string(plan.join("stderr"))?);
            if rlink.exists() {
                fs::remove_file(rlink)?;
            }
            return Ok(());
        }
        fs::rename(rlink, plan.join("input.rlink"))?;
        let info = fs::read_to_string(dep_file)?;
        if requires_recheck(&info) {
            return Ok(());
        }
        fs::write(plan.join("input.d"), info)?;
        fs::write(plan.join("stderr"), stderr.as_bytes())?;
        let hash = crate::store::hash_dir(&plan)?;
        fs::write(self.saved.join("manifest"), format!("{proof}\n{hash}"))?;
        Ok(())
    }

    // A dependency's private implementation changed, so the ordinary Corgi
    // action key must change too. Reuse the library bytes under that new key
    // only when the current compiler-visible interface and inputs agree.
    pub fn reusable_library(
        &self,
        ctx: &Ctx,
        index: usize,
        dep_file: &Path,
    ) -> Result<Option<(String, ActionResult)>> {
        if self.link {
            return Ok(None);
        }
        let Ok(bytes) = fs::read(self.saved.join("library.json")) else {
            return Ok(None);
        };
        let Ok((previous, key, info)) = serde_json::from_slice::<(String, String, String)>(&bytes)
        else {
            return Ok(None);
        };
        if requires_recheck(&info)
            || previous != self.proof
            || key.len() != 64
            || !key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(None);
        }
        let Ok(res) = ctx.lookup_action(index, &key)? else {
            return Ok(None);
        };
        if !ctx.action_plans[index].accepts_result(&res) {
            return Ok(None);
        }
        for out in &res.outputs {
            if crate::store::sha256_file(&ctx.store.cache_path(&out.hash))? != out.hash {
                return Ok(None);
            }
        }
        fs::write(dep_file, info)?;
        Ok(Some((key, res)))
    }

    pub fn remember_library(&self, dep_file: &Path, key: &str) -> Result<()> {
        if !self.link {
            let info = fs::read_to_string(dep_file)?;
            if requires_recheck(&info) {
                if self.saved.exists() {
                    fs::remove_dir_all(&self.saved)?;
                }
                return Ok(());
            }
            fs::create_dir_all(&self.saved)?;
            fs::write(
                self.saved.join("library.json"),
                serde_json::to_vec(&(&self.proof, key, info))?,
            )?;
        }
        Ok(())
    }
}

pub(super) fn forward_interface(ctx: &Ctx, from: &str, to: &str, res: &ActionResult) -> Result<()> {
    if let Some(out) = res.outputs.iter().find(|o| o.name.ends_with(".rmeta")) {
        if let Some(api) = ctx.store.load_action(&interface_key(from, &out.hash)) {
            ctx.store.save_action(&interface_key(to, &out.hash), &api)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_host_libraries_use_interface_hashes_only_for_incremental_builds() {
        let package: Package = serde_json::from_value(serde_json::json!({
            "name": "leaf", "id": "leaf", "version": "0.1.0", "manifest_path": "Cargo.toml",
            "edition": "2024", "targets": [{"name":"leaf", "kind":["lib"], "crate_types":["lib"],
                "src_path":"src/lib.rs", "edition":"2024"}]
        }))
        .unwrap();
        let unit = Unit {
            pkg: 0,
            kind: Kind::Lib,
            test_harness: false,
            host: true,
            is_root: false,
            is_std: false,
            target: package.targets[0].clone(),
            features: vec![],
            deps: vec![],
            profile: meta::UgProfile {
                incremental: true,
                ..Default::default()
            },
        };
        for (mode, no_incremental, relink) in [
            (Mode::Build, false, true),
            (Mode::Run, false, true),
            (Mode::Build, true, false),
            (Mode::Check, false, false),
            (Mode::Test, false, false),
        ] {
            let mut flags = vec![];
            add_flags(&mut flags, &unit, &package, mode, no_incremental);
            assert!(flags.iter().any(|arg| arg == "-Zthreads=8"));
            for arg in ["-Zpublic-api-hash", "-Zohm-check-relink-inputs"] {
                assert_eq!(flags.iter().any(|flag| flag == arg), relink);
            }
        }
    }

    #[test]
    fn only_the_compiler_added_marker_is_removed() {
        let marker = "/dev/null/ohm-recheck-dependent-links";
        let info =
            format!("lib.rmeta: main.rs {marker}\n\nout.d: main.rs\n\nmain.rs:\n{marker}:\n");
        let dep = Path::new("out.d");
        assert_eq!(
            checked_dep_info(info.clone(), dep).unwrap(),
            format!("lib.rmeta: main.rs\n\nout.d: main.rs\n\nmain.rs:\n{marker}:\n")
        );
        assert!(checked_dep_info(info.replace("out.d: main.rs", "out.d: other.rs"), dep).is_err());
        assert!(checked_dep_info(
            info.replace("out.d: main.rs", &format!("out.d: main.rs {marker}")),
            dep
        )
        .is_err());
    }

    #[test]
    fn native_recheck_retires_a_previously_reusable_library() {
        let saved = std::env::temp_dir().join(format!("ohm-library-{}", std::process::id()));
        let _cleanup = compiler_race::Staging(vec![saved.clone()]);
        let session = Session {
            dependencies: saved.join("deps"),
            saved: saved.join("state"),
            proof: "current".into(),
            link: false,
            reuse: false,
        };
        fs::create_dir_all(&saved).unwrap();
        let dep = saved.join("lib.d");
        let record = session.saved.join("library.json");
        fs::write(&dep, "lib.rmeta: lib.rs\n").unwrap();
        session.remember_library(&dep, "key").unwrap();
        assert!(record.exists());
        fs::write(
            &dep,
            "lib.rmeta: lib.rs /dev/null/ohm-recheck-dependent-links\n",
        )
        .unwrap();
        session.remember_library(&dep, "key").unwrap();
        assert!(!record.exists());
    }

    #[test]
    fn relink_requires_exact_objects_and_inputs() {
        let saved = std::env::temp_dir().join(format!("ohm-plan-{}", std::process::id()));
        let _cleanup = compiler_race::Staging(vec![saved.clone()]);
        let plan = saved.join("plan");
        fs::create_dir_all(plan.join("objects")).unwrap();
        fs::write(plan.join("input.d"), b"app: app.rs").unwrap();
        fs::write(plan.join("stderr"), b"").unwrap();
        fs::write(plan.join("input.rlink"), b"plan").unwrap();
        let object = plan.join("objects/app.o");
        fs::write(&object, b"object").unwrap();
        let session = Session {
            dependencies: saved.join("deps"),
            saved,
            proof: "current".into(),
            link: true,
            reuse: false,
        };
        let hash = crate::store::hash_dir(&plan).unwrap();
        let manifest = format!("current\n{hash}");
        assert!(session.valid(&manifest));
        assert!(!session.valid(&format!("old\n{hash}")));
        fs::write(&object, b"edited").unwrap();
        assert!(!session.valid(&manifest));
        fs::remove_file(&object).unwrap();
        assert!(!session.valid(&manifest));
    }
}
