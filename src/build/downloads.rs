//! One priority queue shares concurrent GET workers between records and their blobs.
//!
//! Only the coordinator owns queue and completion state. Workers perform one
//! transfer at a time; matching records insert their blobs at the same priority.

use super::{remote_cache, Ctx, Kind};
use crate::report::{RemoteDownload, RemoteDownloadKind, RemoteDownloadOutcome};
use anyhow::Result;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc,
    },
};

struct Job {
    priority: usize,
    index: usize,
    kind: JobKind,
}

enum JobKind {
    Record { key: String },
    Blob(String),
}

struct Pending {
    record: remote_cache::Record,
    download: RemoteDownload,
    remaining: usize,
}

pub(super) fn run(
    ctx: &Ctx,
    requests: VecDeque<usize>,
    urgent: mpsc::Receiver<usize>,
    cancel: &AtomicBool,
    cancel_units: &[AtomicBool],
    wanted: impl Fn(usize) -> bool,
    completed: impl Fn(usize, Result<Option<remote_cache::Record>>, RemoteDownload),
) {
    if requests.is_empty() {
        return;
    }
    let cache = ctx
        .remote
        .as_ref()
        .expect("queued remote reads require a cache");
    let mut queue: VecDeque<_> = requests
        .into_iter()
        .enumerate()
        .map(|(priority, index)| {
            let key = ctx.remote_keys[index].clone();
            Job {
                priority: priority + 1,
                index,
                kind: JobKind::Record { key },
            }
        })
        .collect();
    let mut urgent_units = vec![false; ctx.units.len()];
    let mut pending: Vec<Option<Pending>> = (0..ctx.units.len()).map(|_| None).collect();
    std::thread::scope(|scope| {
        let (finished, completions) = mpsc::channel();
        let mut workers = Vec::new();
        let worker_count = crate::remote::get_concurrency().min(queue.len());
        for worker in 0..worker_count {
            let (sender, jobs) = mpsc::channel::<(Job, u64)>();
            workers.push(sender);
            let finished = finished.clone();
            scope.spawn(move || {
                while let Ok((job, started)) = jobs.recv() {
                    let result = match &job.kind {
                        JobKind::Record { key } => {
                            cache.fetch_record(key, &cancel_units[job.index])
                        }
                        JobKind::Blob(hash) => cache
                            .fetch_blob(&ctx.store, hash, &cancel_units[job.index])
                            .map(|()| None),
                    };
                    if finished.send((worker, job, started, result)).is_err() {
                        break;
                    }
                }
            });
        }
        let mut idle: Vec<_> = (0..workers.len()).collect();
        loop {
            for index in urgent.try_iter() {
                if !urgent_units[index] {
                    urgent_units[index] = true;
                    promote_urgent(&mut queue, index);
                }
            }
            while !idle.is_empty() && !queue.is_empty() && !cancel.load(Relaxed) {
                let job = queue.pop_front().unwrap();
                if matches!(job.kind, JobKind::Blob(_)) && pending[job.index].is_none() {
                    continue;
                }
                if !wanted(job.index) {
                    finish_artifact(
                        ctx,
                        job.index,
                        &mut pending,
                        cancel_units,
                        Err(crate::remote::ReadCancelled.into()),
                        &completed,
                    );
                    continue;
                }
                let worker = idle.pop().unwrap();
                workers[worker]
                    .send((job, ctx.report.elapsed_ns()))
                    .expect("GET worker stopped");
            }
            if idle.len() == workers.len() {
                break;
            }
            let (worker, job, started, result) = completions.recv().expect("GET workers stopped");
            idle.push(worker);
            let index = job.index;
            match job.kind {
                JobKind::Record { key } => {
                    let mut download = RemoteDownload {
                        unit: ctx.report_unit_keys[index].clone(),
                        kind: if matches!(ctx.units[index].kind, Kind::TestRun) {
                            RemoteDownloadKind::TestRun
                        } else {
                            RemoteDownloadKind::Artifact
                        },
                        remote_key: key,
                        start_ns: started,
                        record_ns: None,
                        blobs_start_ns: None,
                        downloaded_ns: None,
                        end_ns: 0,
                        blob_count: 0,
                        superseded_local_ns: None,
                        outcome: RemoteDownloadOutcome::Miss,
                        detail: None,
                    };
                    let bytes = match result {
                        Ok(Some(bytes)) if !cancel.load(Relaxed) && wanted(index) => bytes,
                        Ok(Some(_)) => {
                            completed(index, Err(crate::remote::ReadCancelled.into()), download);
                            continue;
                        }
                        other => {
                            completed(index, other.map(|_| None), download);
                            continue;
                        }
                    };
                    let record =
                        match remote_cache::decode_record(ctx, index, &bytes, &mut download) {
                            Ok(record) => record,
                            Err(error) => {
                                completed(index, Err(error), download);
                                continue;
                            }
                        };
                    let blob_priority = if urgent_units[index] { 0 } else { job.priority };
                    let position = queue
                        .iter()
                        .position(|queued| queued.priority > blob_priority)
                        .unwrap_or(queue.len());
                    for hash in record.blobs.iter().rev() {
                        queue.insert(
                            position,
                            Job {
                                priority: blob_priority,
                                index,
                                kind: JobKind::Blob(hash.clone()),
                            },
                        );
                    }
                    let remaining = record.blobs.len();
                    pending[index] = Some(Pending {
                        record,
                        download,
                        remaining,
                    });
                    if remaining == 0 {
                        finish_artifact(ctx, index, &mut pending, cancel_units, Ok(()), &completed);
                    }
                }
                JobKind::Blob(_) => {
                    if let Some(action) = &mut pending[index] {
                        action.remaining -= 1;
                        if result.is_err() || action.remaining == 0 {
                            finish_artifact(
                                ctx,
                                index,
                                &mut pending,
                                cancel_units,
                                result.map(|_| ()),
                                &completed,
                            );
                        }
                    }
                }
            }
        }
        // The build may finish with blob jobs still queued. Every attempted
        // record gets one terminal report even when none of its blobs started.
        for index in 0..pending.len() {
            finish_artifact(
                ctx,
                index,
                &mut pending,
                cancel_units,
                Err(crate::remote::ReadCancelled.into()),
                &completed,
            );
        }
        drop(workers);
    });
}

fn finish_artifact(
    ctx: &Ctx,
    index: usize,
    pending: &mut [Option<Pending>],
    cancel_units: &[AtomicBool],
    result: Result<()>,
    completed: &impl Fn(usize, Result<Option<remote_cache::Record>>, RemoteDownload),
) {
    let Some(mut action) = pending[index].take() else {
        return;
    };
    let result = result.and_then(|()| {
        if cancel_units[index].load(Relaxed) {
            return Err(crate::remote::ReadCancelled.into());
        }
        remote_cache::verify_downloaded(ctx, &action.record)
    });
    if result.is_ok() {
        action.download.downloaded_ns = Some(ctx.report.elapsed_ns());
    } else {
        cancel_units[index].store(true, Relaxed);
    }
    completed(index, result.map(|()| Some(action.record)), action.download);
}

/// Move queued jobs for an actively-executing unit ahead of background top-down
/// fetches so a remote hit can supersede local work promptly.
fn promote_urgent(queue: &mut VecDeque<Job>, index: usize) {
    let mut promoted = Vec::new();
    let mut i = 0;
    while i < queue.len() {
        if queue[i].index == index && queue[i].priority > 0 {
            let mut job = queue.remove(i).unwrap();
            job.priority = 0;
            promoted.push(job);
        } else {
            i += 1;
        }
    }
    if promoted.is_empty() {
        return;
    }
    let position = queue
        .iter()
        .position(|queued| queued.priority > 0)
        .unwrap_or(queue.len());
    for job in promoted.into_iter().rev() {
        queue.insert(position, job);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promote_urgent_moves_unit_ahead_of_background_jobs() {
        let mut queue = VecDeque::from([
            Job {
                priority: 0,
                index: 10,
                kind: JobKind::Blob("existing-urgent".into()),
            },
            Job {
                priority: 1,
                index: 1,
                kind: JobKind::Record { key: "k1".into() },
            },
            Job {
                priority: 2,
                index: 2,
                kind: JobKind::Record { key: "k2".into() },
            },
            Job {
                priority: 3,
                index: 3,
                kind: JobKind::Record { key: "k3".into() },
            },
        ]);

        promote_urgent(&mut queue, 3);

        let order: Vec<(usize, usize)> =
            queue.iter().map(|job| (job.priority, job.index)).collect();
        assert_eq!(order, vec![(0, 10), (0, 3), (1, 1), (2, 2)]);
    }
}
