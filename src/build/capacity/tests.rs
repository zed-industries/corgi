use super::{serve, Broker, Capacity, Client, Kind};
use crate::build::compiler_race::Staging;
use anyhow::{ensure, Result};
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, ErrorKind, Write},
    net::Shutdown,
    os::unix::{
        net::{UnixListener, UnixStream},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
#[test]
fn the_burst_limit_tracks_peak_headroom_until_the_broker_is_idle() {
    let mut peak = 0;
    let limits = [
        (true, 2048),
        (false, 1024),
        (false, 512),
        (false, 0),
        (false, 4096),
        (true, 1024),
    ]
    .map(|(idle, mib)| {
        let info = format!("MemFree:  0 kB\nMemAvailable:   {} kB\n", mib * 1024);
        super::pressure::limit(16, &mut peak, idle, &info).unwrap()
    });
    assert_eq!(limits, [10, 10, 5, 1, 16, 5]);
}

#[test]
fn fewer_starts_leave_spare_cpus_for_compilers() {
    let mut broker = Broker::new(4);
    broker.job_limit = 2;
    broker.handle(0, "hello 4 9").unwrap();
    for id in 0..4 {
        broker.handle(0, &format!("job {id} compile")).unwrap();
    }
    assert_eq!(
        broker.plan(),
        vec![
            (0, "grant 0 2".into()),
            (0, "grant 1 2".into()),
            (0, "target 0 2".into()),
            (0, "target 1 2".into()),
        ]
    );
}

#[test]
fn a_lower_limit_withdraws_ungranted_starts_but_not_running_jobs() {
    let mut broker = Broker::new(4);
    broker.handle(0, "hello 4 9").unwrap();
    broker.handle(0, "job 0 compile").unwrap();
    broker.plan();
    broker.handle(0, "job 1 test").unwrap();
    broker.plan();
    // The test is admitted but still waiting for the compiler's spare units.
    broker.job_limit = 1;
    assert_eq!(broker.plan(), vec![(0, "target 0 4".into())]);
    broker.handle(0, "release 0 1").unwrap();
    assert_eq!(broker.plan(), vec![(0, "grant 0 1".into())]);
    broker.handle(0, "done 0").unwrap();
    assert_eq!(broker.plan(), vec![(0, "grant 1 1".into())]);
}

#[test]
fn a_backlog_gets_one_turn_at_a_time_when_starts_are_scarce() {
    let mut broker = Broker::new(4);
    broker.job_limit = 1;
    broker.handle(0, "hello 4 9").unwrap();
    for id in 0..4 {
        broker.handle(0, &format!("job {id} test")).unwrap();
    }
    broker.plan();
    broker.handle(1, "hello 4 10").unwrap();
    broker.handle(1, "job 0 test").unwrap();
    // Client 0 was already waiting, but after its next start it's client 1's turn.
    broker.handle(0, "done 0").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(0, "grant 1 1".into()), (0, "target 1 1".into())]
    );
    broker.handle(0, "done 1").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(1, "grant 0 1".into()), (1, "target 0 1".into())]
    );
}

#[test]
fn clients_take_turns_even_when_only_one_cpu_loan_returns() {
    let mut broker = Broker::new(4);
    broker.job_limit = 3;
    broker.handle(0, "hello 4 9").unwrap();
    broker.handle(0, "job 0 compile").unwrap();
    broker.plan();
    broker.handle(1, "hello 4 10").unwrap();
    broker.handle(1, "job 0 test").unwrap();
    broker.handle(1, "job 1 test").unwrap();
    broker.handle(2, "hello 4 11").unwrap();
    broker.handle(2, "job 0 test").unwrap();
    // Both clients have a start planned, but the compiler still holds all four units.
    broker.plan();
    broker.handle(0, "release 0 1").unwrap();
    assert_eq!(broker.plan(), vec![(1, "grant 0 1".into())]);
    broker.handle(1, "done 0").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(2, "grant 0 1".into()), (1, "target 1 1".into())]
    );
}

#[test]
fn recovery_wakes_waiters_without_a_job_finishing() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut client = BufReader::new(UnixStream::connect(&socket).unwrap());
    client
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .get_mut()
        .write_all(b"hello 2 9\njob 0 test\njob 1 test\n")
        .unwrap();
    let broker = std::thread::spawn(move || {
        serve(&listener, 2, Duration::from_millis(500), |idle| {
            Some(if idle { 1 } else { 2 })
        })
    });
    assert_eq!(
        read_lines(&mut client, 5),
        ["ok", "grant 0 1", "target 0 1", "grant 1 1", "target 1 1"]
    );
    drop(client);
    broker.join().unwrap().unwrap();
}

#[test]
fn clients_get_jobs_and_units_in_turn_not_in_request_order() {
    let mut broker = Broker::new(4);
    for client in [0, 1] {
        broker.handle(client, "hello 4 9").unwrap();
    }
    for client in [0, 1] {
        for id in 0..3 {
            broker.handle(client, &format!("job {id} compile")).unwrap();
        }
    }
    // The clients take turns, so each runs two jobs of one unit.
    assert_eq!(
        broker.plan(),
        vec![
            (0, "grant 0 1".into()),
            (0, "grant 1 1".into()),
            (1, "grant 0 1".into()),
            (1, "grant 1 1".into()),
            (0, "target 0 1".into()),
            (0, "target 1 1".into()),
            (1, "target 0 1".into()),
            (1, "target 1 1".into()),
        ]
    );
    broker.handle(1, "done 0").unwrap();
    // Client 1 now runs fewer jobs, so its next job starts before client 0's.
    assert_eq!(
        broker.plan(),
        vec![(1, "grant 2 1".into()), (1, "target 2 1".into())]
    );
}

#[test]
fn a_compile_returns_units_while_another_waits_and_regains_them_after() {
    let mut broker = Broker::new(4);
    broker.handle(0, "hello 4 9").unwrap();
    broker.handle(0, "job 0 compile").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(0, "grant 0 4".into()), (0, "target 0 4".into())]
    );
    broker.handle(1, "hello 4 9").unwrap();
    broker.handle(1, "job 0 compile").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(0, "target 0 2".into()), (1, "target 0 2".into())]
    );
    broker.handle(0, "release 0 2").unwrap();
    assert_eq!(broker.plan(), vec![(1, "grant 0 2".into())]);
    broker.handle(1, "done 0").unwrap();
    assert_eq!(
        broker.plan(),
        vec![(0, "grant 0 2".into()), (0, "target 0 4".into())]
    );
}

#[test]
fn a_dead_clients_capacity_returns_at_once() {
    let (_staging, socket, broker) = start_broker(1);
    let mut holder = BufReader::new(UnixStream::connect(&socket).unwrap());
    holder
        .get_mut()
        .write_all(b"hello 1 9\njob 0 compile\n")
        .unwrap();
    assert_eq!(
        read_lines(&mut holder, 3),
        ["ok", "grant 0 1", "target 0 1"]
    );
    let mut waiter = BufReader::new(UnixStream::connect(&socket).unwrap());
    waiter
        .get_mut()
        .write_all(b"hello 1 9\njob 0 test\n")
        .unwrap();
    assert_eq!(read_lines(&mut waiter, 1), ["ok"]);
    waiter
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    assert_eq!(
        waiter.read_line(&mut String::new()).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    drop(holder);
    waiter
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(read_lines(&mut waiter, 2), ["grant 0 1", "target 0 1"]);
    drop(waiter);
    // With no clients left, the broker exits.
    broker.join().unwrap().unwrap();
}

#[test]
fn a_dead_clients_children_are_killed() {
    let (_staging, socket, _broker) = start_broker(2);
    let client = connect(&socket, 2, false);
    let capacity = Capacity::Shared(client.clone());
    let mut running = capacity.job(Kind::Test, || Ok(())).unwrap();
    let mut child = running.spawn(Command::new("sleep").arg("60")).unwrap();

    // What the kernel does to the connection of a process that dies.
    client
        .writer
        .lock()
        .unwrap()
        .shutdown(Shutdown::Both)
        .unwrap();
    wait_for(|| child.try_wait().unwrap().is_some());
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
}

#[test]
fn jobs_stay_capped_after_the_broker_dies() {
    let (_staging, socket, broker) = start_broker(1);
    let client = connect(&socket, 1, false);
    client
        .writer
        .lock()
        .unwrap()
        .shutdown(Shutdown::Both)
        .unwrap();
    broker.join().unwrap().unwrap();
    let capacity = Capacity::Shared(client);
    let first = capacity.job(Kind::Compile, || Ok(())).unwrap();
    assert!(capacity
        .job(Kind::Compile, within(Duration::from_millis(200)))
        .is_err());
    drop(first);
    capacity
        .job(Kind::Compile, within(Duration::from_secs(5)))
        .unwrap();
}

#[test]
fn a_running_compile_gives_idle_tokens_to_another_client_and_takes_them_back() {
    let (_staging, socket, _broker) = start_broker(4);
    let first = Capacity::Shared(connect(&socket, 4, false));
    let mut first_job = first.job(Kind::Compile, || Ok(())).unwrap();
    assert_eq!(units(&first), (4, 3));
    let second = Capacity::Shared(connect(&socket, 4, false));
    // The first job's child leaves its tokens idle, so half of them move.
    let mut timed_out = within(Duration::from_secs(5));
    let second_job = second
        .job(Kind::Compile, || {
            first_job.rebalance()?;
            timed_out()
        })
        .unwrap();
    wait_for(|| {
        first_job.rebalance().unwrap();
        units(&first) == (2, 1) && units(&second) == (2, 1)
    });
    drop(second_job);
    wait_for(|| units(&first) == (4, 3));
    drop(first_job);
}

#[test]
fn a_nested_corgi_runs_on_the_unit_its_parent_holds() {
    let (_staging, socket, _broker) = start_broker(1);
    let parent = Capacity::Shared(connect(&socket, 1, false));
    let mut test = Command::new("true");
    let mut test_job = parent.job(Kind::Test, || Ok(())).unwrap();
    test_job.spawn(&mut test).unwrap().wait().unwrap();
    assert_eq!(
        test.get_envs().collect::<Vec<_>>(),
        [(OsStr::new("CORGI_SHARED_JOBS"), Some(OsStr::new("nested")))]
    );

    let nested = Capacity::Shared(connect(&socket, 1, true));
    let first = nested
        .job(Kind::Compile, within(Duration::from_secs(5)))
        .unwrap();
    std::thread::scope(|scope| {
        // The broker's only unit is the parent's, so this job waits for the
        // first to finish.
        let second = scope.spawn(|| {
            nested
                .job(Kind::Compile, within(Duration::from_secs(5)))
                .map(drop)
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(!second.is_finished());
        drop(first);
        second.join().unwrap().unwrap();
    });
}

/// Serve a broker on a thread, on a socket in a fresh directory.
fn start_broker(cpus: usize) -> (Staging, PathBuf, JoinHandle<Result<()>>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = std::env::temp_dir().join(format!(
        "corgi-capacity-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let broker =
        std::thread::spawn(move || serve(&listener, cpus, Duration::from_millis(500), |_| None));
    (Staging(vec![directory]), socket, broker)
}

fn connect(socket: &Path, cap: usize, nested: bool) -> Arc<Client> {
    Client::connect(socket, &socket.with_extension("lock"), cap, nested).unwrap()
}

fn read_lines(reader: &mut BufReader<UnixStream>, count: usize) -> Vec<String> {
    (0..count)
        .map(|_| {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            line.trim_end().to_string()
        })
        .collect()
}

/// Units held by the capacity's only job, and the tokens in its jobserver.
fn units(capacity: &Capacity) -> (usize, usize) {
    let Capacity::Shared(client) = capacity else {
        unreachable!()
    };
    let state = client.state.lock().unwrap();
    let job = state.jobs.values().next().unwrap();
    (
        job.held,
        job.jobserver.as_ref().unwrap().available().unwrap(),
    )
}

fn within(limit: Duration) -> impl FnMut() -> Result<()> {
    let start = Instant::now();
    move || {
        ensure!(start.elapsed() < limit, "timed out");
        Ok(())
    }
}

fn wait_for(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}
