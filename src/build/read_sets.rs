//! Discover prior remote records across edits to unread Rust sources.
//!
//! The mutable index supplies paths and object locations, never input hashes.
//! Rebuild precise identities bottom-up before retrying a conservative miss.

use super::*;

const MAX_INDEX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
struct Hint {
    remote_key: String,
    action_key: String,
    paths: Vec<PathBuf>,
}

type Index = BTreeMap<String, Hint>;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Snapshot {
    scope: String,
    hints: Index,
}

pub(super) struct Candidate {
    pub remote_key: String,
    pub action_key: String,
}

fn scope(ctx: &Ctx) -> String {
    // Compiler identities include features, profiles and dependency identities
    // but not source contents. Keep unrelated builds out of the same object.
    let mut roots = ctx
        .units
        .iter()
        .enumerate()
        .filter(|(_, unit)| unit.is_root)
        .map(|(i, _)| (&ctx.idents[i], &ctx.report_unit_keys[i], ctx.check_mode[i]))
        .collect::<Vec<_>>();
    roots.sort_unstable();
    sha256_hex(
        &serde_json::to_vec(&(
            "read-sets-v1",
            &ctx.host,
            &ctx.target,
            &ctx.profile_name,
            ctx.clippy,
            ctx.store.root.to_string_lossy(),
            roots,
        ))
        .expect("serializable index scope"),
    )
}

fn decode(bytes: &[u8]) -> Result<Index> {
    let json = zstd::bulk::decompress(bytes, MAX_INDEX_BYTES)?;
    Ok(serde_json::from_slice(&json)?)
}

impl Snapshot {
    pub(super) fn capture(ctx: &Ctx, results: &[OnceLock<UnitResult>]) -> Self {
        // A consumer's precise key requires its producers' read sets even if
        // only the consumer was compiled on this machine.
        let mut hints = Index::new();
        for (i, plan) in ctx.action_plans.iter().enumerate() {
            let Some(action) = results[i]
                .get()
                .map(|r| &r.action)
                .or(plan.candidate.as_ref())
            else {
                continue;
            };
            let Some(files) = action.spec.local_read_set() else {
                continue;
            };
            hints.insert(
                ctx.report_unit_keys[i].clone(),
                Hint {
                    remote_key: ctx.remote_keys[i].clone(),
                    action_key: action.key.clone(),
                    paths: files.iter().map(|(path, _)| PathBuf::from(path)).collect(),
                },
            );
        }
        Self {
            scope: scope(ctx),
            hints,
        }
    }

    pub(super) fn publish(
        self,
        cache: &crate::remote::Cache,
        published: &HashSet<&str>,
        cancel: &AtomicBool,
    ) -> Result<()> {
        if !self
            .hints
            .values()
            .any(|hint| published.contains(hint.remote_key.as_str()))
        {
            return Ok(());
        }
        cache.update_read_sets(&self.scope, cancel, |previous| {
            let mut index = previous
                .and_then(|bytes| decode(bytes).ok())
                .unwrap_or_default();
            for (slot, hint) in self.hints {
                // Local hits after an unread edit have a *new* conservative
                // key with no record. Keep pointing at the published one.
                if !published.contains(hint.remote_key.as_str())
                    && index
                        .get(&slot)
                        .is_some_and(|old| old.action_key == hint.action_key)
                {
                    continue;
                }
                index.insert(slot, hint);
            }
            let bytes = serde_json::to_vec(&index)?;
            ensure!(bytes.len() <= MAX_INDEX_BYTES, "read-set index too large");
            Ok(zstd::bulk::compress(&bytes, 3)?)
        })
    }
}

pub(super) fn candidates(
    ctx: &Ctx,
    requested: &[usize],
    cancel: &AtomicBool,
) -> Result<HashMap<usize, Candidate>> {
    let mut candidates = HashMap::new();
    let cache = ctx.remote.as_ref().context("remote cache disabled")?;
    let Some(bytes) = cache.fetch_read_sets(&scope(ctx), cancel)? else {
        return Ok(candidates);
    };
    let hints = decode(&bytes)?;
    if !requested.iter().any(|&i| {
        hints
            .get(&ctx.report_unit_keys[i])
            .is_some_and(|hint| hint.remote_key != ctx.remote_keys[i])
    }) {
        return Ok(candidates);
    }
    let dependencies = ctx
        .units
        .iter()
        .map(|unit| unit.deps.iter().map(|dep| dep.unit).collect())
        .collect::<Vec<Vec<usize>>>();
    let mut keys = vec![None; ctx.units.len()];
    for i in reverse_dependency_order(&dependencies, &vec![true; ctx.units.len()])?
        .into_iter()
        .rev()
    {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let plan = &ctx.action_plans[i];
        let hint = hints.get(&ctx.report_unit_keys[i]);
        let key = if let Some(action) = &plan.candidate {
            action.key.clone()
        } else {
            let Some(mut spec) = action_spec_with_producer_keys(ctx, i, &plan.template, |dep| {
                Some((
                    keys[dep].clone()?,
                    ctx.action_plans[dep].main_output.clone(),
                ))
            })?
            else {
                continue;
            };
            if let Some(files) = spec.local_read_set_mut() {
                let Some(hint) = hint else { continue };
                let Ok(current) = remote_cache::hash_read_set(ctx, i, &hint.paths) else {
                    continue;
                };
                *files = current;
            }
            resolve_action(spec, KeyResolution::VerifiedManifest)?
                .key
                .clone()
        };
        if let Some(hint) = hint.filter(|_| plan.template.local_read_set().is_some()) {
            if hint.action_key == key && hint.remote_key != ctx.remote_keys[i] {
                candidates.insert(
                    i,
                    Candidate {
                        remote_key: hint.remote_key.clone(),
                        action_key: key.clone(),
                    },
                );
            }
        }
        keys[i] = Some(key);
    }
    Ok(candidates)
}
