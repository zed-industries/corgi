use crate::test_runner::{ExecutionTarget, Selection, ShardResults};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;

type Cases = BTreeMap<String, u64>;
type History = BTreeMap<String, Cases>;

pub(super) fn read_history(paths: &[PathBuf], target: &ExecutionTarget) -> Result<History> {
    let mut history = History::new();
    for path in paths {
        let receipt: ShardResults = serde_json::from_reader(File::open(path)?)
            .with_context(|| format!("reading test timings from {}", path.display()))?;
        if receipt.target.triple != target.triple
            || receipt.target.environment != target.environment
        {
            continue;
        }
        for result in receipt.harnesses {
            if result.failed.is_empty() && result.killed.is_empty() {
                history
                    .entry(result.unit)
                    .or_default()
                    .extend(result.case_us);
            }
        }
    }
    Ok(history)
}

// Weight by total worker time, not the elapsed time of a parallel batch.
// For unmeasured binaries estimate worker time from the measured bytes;
// with no history this reduces to balancing by size.
pub(super) fn plan(
    tests: Vec<(usize, u64)>,
    units: &[String],
    history: &History,
    limit: usize,
) -> Vec<Vec<(usize, Selection)>> {
    let mut measured_bytes = 0u128;
    let mut measured_us = 0u128;
    let mut costs = Vec::new();
    for (index, bytes) in tests {
        let cases = history.get(&units[index]);
        let cost = cases.map(|cases| {
            cases
                .values()
                .map(|&us| u128::from(us.max(1)))
                .sum::<u128>()
        });
        if let Some(time) = cost {
            measured_bytes += u128::from(bytes);
            measured_us += time;
        }
        costs.push((index, bytes, cost, cases));
    }
    let mut work = Vec::new();
    for (index, bytes, cost, cases) in costs {
        let estimate = || u128::from(bytes) * measured_us.max(1) / measured_bytes.max(1);
        work.push((cost.unwrap_or_else(estimate).max(1), index, cases));
    }
    let budget = work
        .iter()
        .map(|w| w.0)
        .sum::<u128>()
        .div_ceil(limit as u128)
        .max(1);
    let mut parts = Vec::new();
    for (cost, index, cases) in work {
        // Replicating a binary costs transfer and extraction time. Only split
        // harnesses that cannot fit within one runner's share on their own.
        let count = (cost.div_ceil(budget) as usize).min(limit);
        if let Some(cases) = cases.filter(|cases| count > 1 && cases.len() > 1) {
            for (time, selection) in split(cases, count.min(cases.len())) {
                parts.push((time, index, selection));
            }
        } else {
            parts.push((cost, index, Selection::Except(BTreeSet::new())));
        }
    }
    parts.sort_by_key(|p| (std::cmp::Reverse(p.0), p.1));
    let count = limit.min(parts.len());
    let mut loads = vec![0u128; count];
    let mut shards = vec![Vec::new(); count];
    for (time, index, selection) in parts {
        // Never send two parts of a single binary to the same runner.
        let slot = (0..count)
            .filter(|&slot| !shards[slot].iter().any(|(i, _)| *i == index))
            .min_by_key(|&slot| loads[slot])
            .expect("no more parts of one harness than shards");
        loads[slot] += time;
        shards[slot].push((index, selection));
    }
    shards
}

fn split(cases: &Cases, count: usize) -> Vec<(u128, Selection)> {
    let mut groups = vec![(0u128, BTreeSet::new()); count];
    let mut ordered: Vec<_> = cases.iter().collect();
    ordered.sort_by_key(|&(_, time)| std::cmp::Reverse(*time));
    for (name, &time) in ordered {
        let group = groups
            .iter_mut()
            .min_by_key(|g| g.0)
            .expect("nonzero parts");
        group.0 += u128::from(time.max(1));
        group.1.insert(name.clone());
    }
    let (time, _) = groups.pop().expect("nonzero parts");
    let assigned = groups
        .iter()
        .flat_map(|(_, names)| names.iter().cloned())
        .collect();
    let mut parts = vec![(time, Selection::Except(assigned))];
    parts.extend(
        groups
            .into_iter()
            .map(|(t, names)| (t, Selection::Only(names))),
    );
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_harness_splits_by_cost_without_losing_new_cases() {
        let units = ["heavy".to_owned(), "light".to_owned()];
        let history = History::from([
            (
                units[0].clone(),
                Cases::from([("slow".into(), 80), ("a".into(), 40), ("b".into(), 40)]),
            ),
            (units[1].clone(), Cases::from([("x".into(), 5)])),
        ]);
        let shards = plan(vec![(0, 1), (1, 1000)], &units, &history, 2);
        let parts: Vec<_> = shards
            .iter()
            .map(|shard| &shard.iter().find(|(i, _)| *i == 0).unwrap().1)
            .collect();
        for name in ["slow", "a", "b", "new"] {
            assert_eq!(parts.iter().filter(|p| p.includes(name)).count(), 1);
        }
        for part in parts {
            assert_eq!(part.includes("a"), part.includes("b"));
            assert_ne!(part.includes("a"), part.includes("slow"));
        }
    }
}
