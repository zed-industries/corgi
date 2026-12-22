use super::{Execution, TestHarness};
use anyhow::{ensure, Context, Result};
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

// Also part of the action key: bump when execution semantics change.
pub const PROTOCOL: u32 = 2;

#[derive(Clone, Serialize, Deserialize)]
pub struct ExecutionTarget {
    pub protocol: u32,
    pub triple: String,
    pub environment: Option<String>,
    pub timeout: Option<Duration>,
}

#[derive(Serialize, Deserialize)]
pub struct Shard {
    pub target: ExecutionTarget,
    pub export_id: String,
    pub defaults: Vec<(String, String)>,
    pub files: BTreeMap<String, String>,
    pub harnesses: Vec<ArchivedHarness>,
}

#[derive(Serialize, Deserialize)]
pub struct ArchivedHarness {
    pub action: String,
    pub unit: String,
    pub selection: Selection,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub estimated_us: BTreeMap<String, u64>,
    pub name: String,
    pub cwd: PathBuf,
    pub executable: String,
    pub helpers: BTreeMap<String, String>,
}

// Always take the complement in one part. Even a completely stale timing
// file cannot drop newly discovered tests or resurrect removed ones.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Selection {
    Only(BTreeSet<String>),
    Except(BTreeSet<String>),
}

impl Selection {
    pub fn includes(&self, name: &str) -> bool {
        match self {
            Self::Only(names) => names.contains(name),
            Self::Except(names) => !names.contains(name),
        }
    }

    fn ordered_tests(
        &self,
        discovered: BTreeSet<String>,
        estimated_us: &BTreeMap<String, u64>,
    ) -> Vec<String> {
        let mut tests: Vec<_> = discovered
            .into_iter()
            .filter(|name| self.includes(name))
            .collect();
        // Start long cases while other workers can still pick up short ones.
        // Stable sorting preserves discovery order for ties and new tests.
        if !estimated_us.is_empty() {
            tests.sort_by_cached_key(|name| std::cmp::Reverse(estimated_us.get(name).copied()));
        }
        tests
    }
}

#[test]
fn longest_first_only_reorders_discovered_tests_in_this_shard() {
    let discovered = BTreeSet::from(["a", "b", "c", "other", "slow"].map(String::from));
    let selection = Selection::Except(BTreeSet::from(["other".to_owned()]));
    let history = BTreeMap::from([
        ("removed".into(), 200),
        ("other".into(), 100),
        ("slow".into(), 80),
        ("b".into(), 10),
        ("c".into(), 10),
    ]);
    assert_eq!(
        selection.ordered_tests(discovered.clone(), &history),
        ["slow", "b", "c", "a"]
    );
    assert_eq!(
        selection.ordered_tests(discovered, &BTreeMap::new()),
        ["a", "b", "c", "slow"]
    );
}

pub fn test_list_digest(names: &BTreeSet<String>) -> Result<String> {
    Ok(crate::hex(&Sha256::digest(serde_json::to_vec(names)?)))
}

#[derive(Serialize, Deserialize)]
pub struct ShardResults {
    pub manifest_sha256: String,
    pub target: ExecutionTarget,
    pub harnesses: Vec<HarnessResult>,
}

#[derive(Serialize, Deserialize)]
pub struct HarnessResult {
    pub action: String,
    pub unit: String,
    pub discovered_sha256: String,
    pub case_us: BTreeMap<String, u64>,
    pub passed: u64,
    pub failed: Vec<String>,
    pub killed: Vec<String>,
}

fn relative(path: &Path) -> bool {
    path.components()
        .all(|part| matches!(part, Component::Normal(_)))
}

fn extract(archive: &Path, root: &Path) -> Result<(String, Shard)> {
    // Keep the execution side independent of a native C toolchain.
    let reader = io::BufReader::new(File::open(archive)?);
    let mut tar = tar::Archive::new(ruzstd::decoding::StreamingDecoder::new(reader)?);
    let mut entries = tar.entries()?;
    let mut first = entries.next().context("empty shard")??;
    ensure!(
        first.header().entry_type().is_file()
            && first.path()?.as_ref() == Path::new("manifest.json"),
        "missing shard manifest"
    );
    let mut bytes = Vec::new();
    first.read_to_end(&mut bytes)?;
    let shard: Shard = serde_json::from_slice(&bytes)?;
    ensure!(
        shard.target.protocol == PROTOCOL,
        "incompatible test runner protocol"
    );
    ensure!(
        shard.target.triple == target_lexicon::HOST.to_string(),
        "shard targets {}, runner is {}",
        shard.target.triple,
        target_lexicon::HOST
    );
    ensure!(!shard.harnesses.is_empty(), "empty shard");
    let mut expected = shard.files.clone();
    for entry in entries {
        let mut entry = entry?;
        let name = entry.path()?.into_owned();
        ensure!(
            relative(&name) && entry.header().entry_type().is_file(),
            "invalid shard entry"
        );
        let hash = expected
            .remove(name.to_str().context("invalid executable path")?)
            .context("unexpected or duplicate shard entry")?;
        let path = root.join(name);
        fs::create_dir_all(path.parent().context("invalid executable path")?)?;
        let mut file = File::create_new(&path)?;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let length = entry.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            digest.update(&buffer[..length]);
            io::Write::write_all(&mut file, &buffer[..length])?;
        }
        ensure!(
            crate::hex(&digest.finalize()) == hash,
            "executable checksum mismatch"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
    }
    ensure!(expected.is_empty(), "incomplete test archive");
    Ok((crate::hex(&Sha256::digest(bytes)), shard))
}

pub fn run_archive(workspace: &Path, archive: &Path, results: &Path) -> Result<()> {
    ensure!(
        !results.try_exists()?,
        "results file already exists: {}",
        results.display()
    );
    let workspace = workspace.canonicalize()?;
    let root = tempfile::tempdir()?;
    let (manifest_sha256, shard) = extract(archive, root.path())?;
    let executable = |name: &str| {
        ensure!(shard.files.contains_key(name), "missing executable {name}");
        Ok::<_, anyhow::Error>(root.path().join(name))
    };
    let execution = Execution {
        filters: &RegexSet::empty(),
        arguments: &[],
        timeout: shard.target.timeout,
        jobs: std::thread::available_parallelism().map_or(1, usize::from),
        verbose: false,
        captures: root.path(),
    };
    let mut harnesses = Vec::new();
    let mut failures = 0;
    let mut passed = 0;
    for test in shard.harnesses {
        ensure!(relative(&test.cwd), "invalid package directory");
        let cwd = workspace.join(test.cwd).canonicalize()?;
        ensure!(
            cwd.starts_with(&workspace) && cwd.join("Cargo.toml").is_file(),
            "missing package in matching checkout: {}",
            cwd.display()
        );
        let mut binary_environment: Vec<_> = shard
            .defaults
            .iter()
            .filter(|(name, _)| std::env::var_os(name).is_none())
            .cloned()
            .collect();
        binary_environment.push(("CARGO_MANIFEST_DIR".into(), cwd.display().to_string()));
        // Never reuse or clean up an existing checkout path. The name must
        // match the one embedded by env! in the precompiled test.
        let mut bundle: Option<tempfile::TempDir> = None;
        for (name, path) in test.helpers {
            let source = executable(&path)?;
            let relative_path = Path::new(&path);
            let dir = relative_path.parent().context("missing helper directory")?;
            ensure!(
                dir.components().count() == 1 && path.starts_with(".corgi-bin-"),
                "invalid helper directory"
            );
            if let Some(bundle) = &bundle {
                ensure!(bundle.path() == cwd.join(dir), "mixed helper directories");
            } else {
                bundle = Some(
                    tempfile::Builder::new()
                        .prefix(dir)
                        .rand_bytes(0)
                        .tempdir_in(&cwd)?,
                );
            }
            let destination = cwd.join(relative_path);
            if fs::hard_link(&source, &destination).is_err() {
                fs::copy(source, &destination)?;
            }
            binary_environment.push((
                format!("CARGO_BIN_EXE_{name}"),
                destination.display().to_string(),
            ));
        }
        let harness = TestHarness {
            name: test.name,
            path: executable(&test.executable)?,
            cwd,
            binary_environment,
        };
        let tests = execution.discover(&harness)?;
        let mut result = HarnessResult {
            action: test.action,
            unit: test.unit,
            discovered_sha256: test_list_digest(&tests)?,
            case_us: BTreeMap::new(),
            passed: 0,
            failed: Vec::new(),
            killed: Vec::new(),
        };
        let tests = test.selection.ordered_tests(tests, &test.estimated_us);
        for outcome in execution.run_selected(&harness, || Ok(()), tests.into_iter())? {
            result
                .case_us
                .insert(outcome.name.clone(), outcome.elapsed.as_micros() as u64);
            if outcome.killed {
                result.killed.push(outcome.name);
            } else if outcome.success {
                result.passed += 1;
            } else {
                result.failed.push(outcome.name);
            }
        }
        failures += result.killed.len() + result.failed.len();
        passed += result.passed;
        harnesses.push(result);
    }
    // No receipt on an infrastructure error. A finished shard can report both
    // passing and failing harnesses, but only complete passes are reusable.
    let parent = results
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(
        file.as_file_mut(),
        &ShardResults {
            manifest_sha256,
            target: shard.target,
            harnesses,
        },
    )?;
    file.persist_noclobber(results)?;
    eprintln!("{passed} tests passed, {failures} failed");
    ensure!(failures == 0, "{failures} test(s) failed");
    Ok(())
}
