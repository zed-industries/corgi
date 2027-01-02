//! Remote build and test-result workflows against a loopback object store.
use super::*;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    process::Stdio,
    sync::{atomic::AtomicBool, Arc, Mutex},
    thread::{self, JoinHandle},
    time::Instant,
};

#[test]
fn remote_cache_uses_libcurl_without_a_transport_override() {
    let fixture = Fixture::new("remote-libcurl");
    fixture.run(&["build"]);
    fixture.remote.objects.lock().unwrap().requests.clear();
    let cached = fixture
        .command(&["build", "--upload"])
        .env_remove("CORGI_CURL")
        .output()
        .unwrap();
    assert_success(&cached, "cached results do not publish");
    assert!(fixture.remote.objects.lock().unwrap().requests.is_empty());
    fixture.clear_results();
    let output = fixture
        .command(&["build", "--upload"])
        .env_remove("CORGI_CURL")
        .output()
        .unwrap();
    assert_success(&output, "publish through libcurl");
    fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "app");

    fixture.remote.objects.lock().unwrap().requests.clear();
    let repeated = fixture
        .command(&["build", "--upload"])
        .env_remove("CORGI_CURL")
        .output()
        .unwrap();
    assert_success(&repeated, "skip publication for cached results");
    assert!(
        fixture.remote.objects.lock().unwrap().requests.is_empty(),
        "cached results should not make R2 requests"
    );

    fixture.clear_results();
    let output = fixture
        .command(&["build"])
        .env_remove("CORGI_CURL")
        .output()
        .unwrap();
    assert_success(&output, "read through libcurl");
    fixture.assert_binary_output("42\n");
}

#[cfg(target_os = "macos")]
#[test]
fn cache_setup_uses_one_password_and_selects_the_project_store() {
    let fixture = Fixture::new("remote-cache-setup");
    let store = fixture.directory.path.join("configured-store");
    let store = store
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap()
        .join("configured-store");
    let original = format!(
        "[\"{PRIVATE_URL}\"]\naccess-key-id = \"old\"\nsecret-access-key = \"old\"\n\
         [\"https://other.example.com/bucket\"]\naccess-key-id = \"keep\"\nsecret-access-key = \"keep\"\n"
    );
    let credentials = fixture
        .directory
        .path
        .join("home/.config/corgi/credentials");
    fs::write(&credentials, original).unwrap();
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{PRIVATE_URL}\"\nmacos-cache-path = {:?}\n\
             op-access-key-id = \"op://vault/item/access\"\n\
             op-secret-access-key = \"op://vault/item/secret\"\n",
            store.to_str().unwrap(),
        ),
    );
    fixture.write(
        "op",
        "#!/bin/sh\ncase \"$3\" in\n  op://vault/item/access) printf 'fixture-read-access' ;;\n  op://vault/item/secret) printf 'fixture-read-secret' ;;\n  *) exit 1 ;;\nesac\n",
    );
    fs::set_permissions(
        fixture.workspace.join("op"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let path = std::env::join_paths(std::iter::once(fixture.workspace.clone()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();

    let before = fixture
        .command(&["pin"])
        .env_remove("CORGI_STORE")
        .output()
        .unwrap();
    assert_success(&before, "pin without remote cache setup");
    assert!(String::from_utf8_lossy(&before.stderr)
        .contains("Remote caching available: run `corgi cache setup`"));

    let setup = fixture
        .command(&["cache", "setup"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_success(&setup, "configure remote cache");
    assert!(store.is_dir());
    let saved = fs::read_to_string(&credentials).unwrap();
    assert!(saved.contains("fixture-read-access"));
    assert!(saved.contains("fixture-read-secret"));
    assert!(saved.contains("https://other.example.com/bucket"));
    assert_eq!(
        fs::metadata(&credentials).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!String::from_utf8_lossy(&setup.stderr).contains("fixture-read-secret"));

    let output = fixture
        .command(&["build"])
        .env_remove("CORGI_STORE")
        .output()
        .unwrap();
    assert_success(&output, "build with configured store");
    assert!(store.join("cache").is_dir());
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Remote caching available"),
        "setup must suppress the hint"
    );

    fixture.write(
        "op",
        "#!/bin/sh\nprintf 'sensitive diagnostic' >&2\nexit 1\n",
    );
    let failed = fixture
        .command(&["cache", "setup"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_failure(&failed, "1Password failure must stop setup");
    assert!(
        !String::from_utf8_lossy(&failed.stderr).contains("sensitive diagnostic"),
        "do not forward 1Password output into the build log"
    );
    assert_eq!(fs::read_to_string(credentials).unwrap(), saved);
}

#[test]
fn cache_publishes_dependencies_while_build_or_test_is_running() {
    for command in ["build", "test"] {
        let fixture = Fixture::new(&format!("remote-stream-{command}"));
        if command == "test" {
            fixture.write(
                "tests/smoke.rs",
                "#[test]\nfn smoke() { assert!(std::path::Path::new(env!(\"CARGO_BIN_EXE_app\")).is_file()); }\n",
            );
        }
        // Provision toolchains before starting the gate. Under a busy full
        // suite their installation can exceed the compiler's gate timeout.
        fixture.run(&["build"]);
        fixture.clear_results();
        fs::remove_file(fixture.release_path()).unwrap();
        let mut child = fixture
            .command(&[command, "--upload"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Toolchain setup can take longer than the compiler's own gate.
        // Start the publication deadline only once the gated compiler runs.
        let startup_deadline = Instant::now() + Duration::from_secs(300);
        while !compiler_running(&fixture.store) && Instant::now() < startup_deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut published_blobs_early = false;
        let mut published_action_early = false;
        while Instant::now() < deadline {
            let objects = fixture.remote.objects.lock().unwrap();
            let running = compiler_running(&fixture.store);
            published_blobs_early =
                running && objects.bytes.keys().any(|path| path.contains("/blobs/"));
            published_action_early |=
                running && objects.bytes.keys().any(|path| path.contains("/actions/"));
            drop(objects);
            if published_blobs_early || child.try_wait().unwrap().is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        fixture.release_compiler();
        let output = child.wait_with_output().unwrap();
        assert_success(&output, &format!("cache {command}"));
        assert!(
            published_blobs_early,
            "cache {command}: dependency blobs must upload before root finishes; requests: {:?}",
            fixture.remote.objects.lock().unwrap().requests
        );
        assert!(
            !published_action_early,
            "cache {command}: action records must not be published before build succeeds"
        );
    }
}

#[test]
fn cache_publication_bounds_parallel_uploads() {
    let fixture = Fixture::new("remote-parallel");
    let manifest = fs::read_to_string(fixture.workspace.join("Cargo.toml")).unwrap();
    let mut manifest = manifest;
    for index in 0..5 {
        let name = format!("extra_{index}");
        manifest.push_str(&format!("{name} = {{ path = \"{name}\" }}\n"));
        fixture.write(
            &format!("{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
        fixture.write(
            &format!("{name}/src/lib.rs"),
            "pub fn value() -> u32 { 1 }\n",
        );
    }
    fixture.write("Cargo.toml", &manifest);
    fixture.run(&["build"]);
    fixture.clear_results();
    fixture.remote.objects.lock().unwrap().slow_put = true;
    fixture.run(&["build", "--upload"]);
    let peak = fixture.remote.objects.lock().unwrap().peak_puts;
    assert!(
        (2..=16).contains(&peak),
        "expected 2–16 concurrent PUTs, got {peak}"
    );
}

#[test]
fn best_effort_upload_defers_remaining_uploads_to_cache_upload() {
    let fixture = Fixture::new("remote-defer");
    let pending_path = fixture.directory.path.join("pending-uploads.json");
    fixture.write(
        "tests/flaky.rs",
        "#[test]\nfn flaky() { assert!(std::env::var_os(\"CORGI_TEST_FAIL\").is_none()); }\n",
    );
    fixture.run(&["build"]);
    fixture.clear_results();

    // Simulate stalled R2 writes during `corgi build --upload --pending-uploads`:
    // the build must still finish promptly without retrying and defer remaining entries.
    fixture.remote.objects.lock().unwrap().requests.clear();
    fixture.remote.objects.lock().unwrap().hang_puts = true;
    let output = fixture.run(&[
        "build",
        "--upload",
        "--pending-uploads",
        pending_path.to_str().unwrap(),
    ]);
    fixture.remote.objects.lock().unwrap().hang_puts = false;
    assert!(
        fixture
            .remote
            .objects
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|(method, _)| method == "PUT"),
        "expected at least one stalled PUT to be interrupted"
    );
    assert!(
        !output.contains("retrying cache publication"),
        "prompt cancellation must not wait for a timeout retry: {output}"
    );
    assert!(output.contains("pending in"), "{output}");
    let pending: Value = serde_json::from_slice(&fs::read(&pending_path).unwrap()).unwrap();
    assert!(
        !pending["entries"].as_array().unwrap().is_empty(),
        "stalled uploads should be recorded in the pending-uploads file"
    );

    // Finish uploading deferred entries in a separate step.
    let upload_output = fixture.run(&["cache", "upload", pending_path.to_str().unwrap()]);
    assert!(upload_output.contains("Uploaded"), "{upload_output}");
    fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "app");

    // Verify a cold build now downloads the uploaded result from R2.
    fixture.clear_results();
    let download_output = fixture.run(&["build"]);
    assert!(download_output.contains("Downloaded"), "{download_output}");
    fixture.assert_binary_output("42\n");

    // Verify `corgi build --pending-uploads` + `corgi test --pending-uploads`
    // work without write credentials and combine cleanly via multi-file `corgi cache upload`.
    let build_pending = fixture.directory.path.join("build-pending.json");
    let test_pending = fixture.directory.path.join("test-pending.json");
    fixture.clear_results();
    fixture.remote.objects.lock().unwrap().bytes.clear();
    fixture.remote.objects.lock().unwrap().requests.clear();
    let build_only = fixture
        .command(&[
            "build",
            "--pending-uploads",
            build_pending.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_success(&build_only, "build --pending-uploads without write creds");
    assert!(
        String::from_utf8_lossy(&build_only.stderr).contains("Deferred"),
        "{}",
        String::from_utf8_lossy(&build_only.stderr)
    );
    let test_only = fixture
        .command(&[
            "test",
            "--test",
            "flaky",
            "--pending-uploads",
            test_pending.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_success(&test_only, "test --pending-uploads without write creds");
    fixture.run(&[
        "cache",
        "upload",
        build_pending.to_str().unwrap(),
        test_pending.to_str().unwrap(),
    ]);
    fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "app");
    fixture
        .remote
        .record(|record| record["spec"]["action"] == "test_run");

    // Regression: if a subsequent `corgi test --force` fails and invalidates the
    // cached TestRun, replaying the earlier pending-uploads file must NOT upload
    // that invalidated success.
    fixture.remote.objects.lock().unwrap().bytes.clear();
    let failed_forced = fixture
        .command(&["test", "--test", "flaky", "--force"])
        .env("CORGI_TEST_FAIL", "1")
        .output()
        .unwrap();
    assert_failure(
        &failed_forced,
        "forced failing test invalidates cached success",
    );
    let replay_output = fixture.run(&["cache", "upload", test_pending.to_str().unwrap()]);
    assert!(
        replay_output.contains("skipping invalidated cache entry"),
        "{replay_output}"
    );
    assert!(
        !fixture
            .remote
            .objects
            .lock()
            .unwrap()
            .bytes
            .iter()
            .filter(|(path, _)| path.contains("/actions/"))
            .any(|(_, bytes)| {
                serde_json::from_slice::<Value>(bytes).unwrap()["spec"]["action"] == "test_run"
            }),
        "invalidated TestRun must not be uploaded from a stale pending-uploads manifest"
    );

    // Running `corgi build --pending-uploads` when everything is cached produces
    // an empty file that `corgi cache upload` handles cleanly even WITHOUT write creds.
    let empty_pending = fixture.directory.path.join("empty.json");
    fixture.run(&[
        "build",
        "--pending-uploads",
        empty_pending.to_str().unwrap(),
    ]);
    fixture.remote.objects.lock().unwrap().requests.clear();
    let empty_upload = fixture
        .command(&["cache", "upload", empty_pending.to_str().unwrap()])
        .env_remove("CORGI_R2_WRITE_URL")
        .env_remove("CORGI_R2_ACCESS_KEY_ID")
        .env_remove("CORGI_R2_SECRET_ACCESS_KEY")
        .output()
        .unwrap();
    assert_success(&empty_upload, "empty cache upload without write creds");
    assert!(
        String::from_utf8_lossy(&empty_upload.stderr).contains("Uploaded 0 cache results"),
        "{}",
        String::from_utf8_lossy(&empty_upload.stderr)
    );
    assert!(fixture.remote.objects.lock().unwrap().requests.is_empty());

    // Preflight validation rejects malformed manifests without panicking or making requests.
    let bad_ns = fixture.directory.path.join("bad-ns.json");
    fs::write(
        &bad_ns,
        serde_json::json!({
            "namespace": "corgi/v2",
            "store_root": fixture.store,
            "entries": []
        })
        .to_string(),
    )
    .unwrap();
    assert_failure(
        &fixture
            .command(&["cache", "upload", bad_ns.to_str().unwrap()])
            .output()
            .unwrap(),
        "wrong namespace must fail",
    );

    let bad_store = fixture.directory.path.join("bad-store.json");
    fs::write(
        &bad_store,
        serde_json::json!({
            "namespace": "corgi/v4",
            "store_root": "/nonexistent/store",
            "entries": []
        })
        .to_string(),
    )
    .unwrap();
    assert_failure(
        &fixture
            .command(&["cache", "upload", bad_store.to_str().unwrap()])
            .output()
            .unwrap(),
        "wrong store_root must fail",
    );

    let mut malformed: Value = serde_json::from_slice(&fs::read(&build_pending).unwrap()).unwrap();
    malformed["entries"][0]["record"]["blobs"] = serde_json::json!(["x"]);
    let bad_entry = fixture.directory.path.join("bad-entry.json");
    fs::write(&bad_entry, serde_json::to_vec(&malformed).unwrap()).unwrap();
    let bad_entry_out = fixture
        .command(&["cache", "upload", bad_entry.to_str().unwrap()])
        .output()
        .unwrap();
    assert_failure(&bad_entry_out, "malformed hash must fail without panicking");
    assert!(
        !String::from_utf8_lossy(&bad_entry_out.stderr).contains("panicked"),
        "{}",
        String::from_utf8_lossy(&bad_entry_out.stderr)
    );
}

#[test]
fn oversized_executable_ttl_removes_executables_unused_past_the_ttl() {
    let fixture = Fixture::new("remote-exe-ttl");
    fixture.write(
        "tests/smoke.rs",
        "#[test]\nfn passes() { assert_eq!(dependency::value(), 42); }\n",
    );
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{}/read\"\nmax-executable-bytes = 0\n",
            fixture.remote.url
        ),
    );
    let run_with_ttl = |arguments: &[&str]| {
        let output = fixture
            .command(arguments)
            .env("CORGI_OVERSIZED_EXECUTABLE_TTL", "1h")
            .output()
            .unwrap();
        assert_success(&output, &format!("corgi {}", arguments.join(" ")));
        String::from_utf8(output.stderr).unwrap()
    };

    run_with_ttl(&["test"]);
    let markers: Vec<_> = fs::read_dir(fixture.store.join("ephemeral"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(!markers.is_empty(), "executables over the limit are marked");
    let blobs: Vec<_> = markers
        .iter()
        .map(|marker| {
            let hash = marker.file_name().unwrap().to_str().unwrap();
            fixture.store.join("cache").join(&hash[..2]).join(hash)
        })
        .collect();
    assert!(blobs.iter().all(|blob| blob.exists()), "{blobs:?}");
    let inodes: Vec<_> = blobs
        .iter()
        .map(|blob| {
            let metadata = fs::metadata(blob).unwrap();
            (metadata.dev(), metadata.ino())
        })
        .collect();
    let pool_links_to_blobs = || {
        fs::read_dir(fixture.store.join("pool-link"))
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap())
            .filter(|metadata| inodes.contains(&(metadata.dev(), metadata.ino())))
            .count()
    };
    assert!(
        pool_links_to_blobs() > 0,
        "builds link executables into pool-link/"
    );

    let expired = std::time::SystemTime::now() - Duration::from_secs(2 * 3600);
    for marker in &markers {
        fs::File::open(marker)
            .unwrap()
            .set_modified(expired)
            .unwrap();
    }
    let output = run_with_ttl(&["clean"]);
    assert!(output.contains("oversized executables"), "{output}");
    assert!(
        blobs.iter().all(|blob| !blob.exists()),
        "expired executables are deleted: {blobs:?}"
    );
    assert_eq!(
        pool_links_to_blobs(),
        0,
        "pool links go too, so the space is actually freed"
    );
}

#[test]
fn free_space_is_checked_before_and_after_a_failed_build() {
    let fixture = Fixture::new("store-free-space");
    let blob = fixture.store.join("cache/ab").join("ab".repeat(32));
    fs::create_dir_all(blob.parent().unwrap()).unwrap();
    fs::write(&blob, "before").unwrap();
    fixture.write(
        "tests/flaky.rs",
        r#"#[test]
fn flaky() {
    let blob = std::path::PathBuf::from(std::env::var_os("CORGI_TEST_BLOB").unwrap());
    assert!(!blob.exists());
    std::fs::write(blob, "after").unwrap();
    std::fs::write("ran", "yes").unwrap();
    panic!("expected failure");
}
"#,
    );
    // The mounted disk has plenty of space, but its contents exceed this
    // isolated store's snapshot budget before and after the build.
    let output = fixture
        .command(&["test", "--test", "flaky"])
        .env("CORGI_TEST_BLOB", &blob)
        .env("CORGI_STORE_MIN_FREE_SPACE", "1")
        .env("CORGI_STORE_SNAPSHOT_BUDGET", "2")
        .output()
        .unwrap();
    assert_failure(&output, "failing test under disk pressure");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(fixture.workspace.join("ran").exists(), "{stderr}");
    assert!(!blob.exists(), "{stderr}");
    assert!(
        stderr.contains("below CORGI_STORE_MIN_FREE_SPACE"),
        "{stderr}"
    );
}

#[test]
fn uncached_test_executables_keep_test_results_without_relinking() {
    let fixture = Fixture::new("uncached-harness");
    fixture.write(
        "tests/smoke.rs",
        r#"#[test]
fn smoke() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_app")).output().unwrap();
    assert_eq!(output.stdout, b"42\n");
    std::fs::write("ran", "yes").unwrap();
}
"#,
    );
    let args = [
        "test",
        "--test",
        "smoke",
        "--no-cache-binaries",
        "--no-incremental",
    ];
    let scratch = tempfile::tempdir().unwrap();
    let cold = fixture
        .command(&args)
        .env("CORGI_SCRATCH_DIR", scratch.path())
        .output()
        .unwrap();
    assert_success(&cold, "run a harness staged outside the store");
    assert!(fs::read_dir(scratch.path()).unwrap().next().is_none());
    let report = fixture.report();
    let package = &fixture.directory.package_name;
    let harness = report_unit(&report, package, "compile_test");
    let outputs = harness["outputs"].as_array().unwrap();
    assert!(!outputs.is_empty());
    for output in outputs {
        let hash = output["hash"].as_str().unwrap();
        assert!(!fixture
            .store
            .join("cache")
            .join(&hash[..2])
            .join(hash)
            .exists());
    }
    let marker = fixture.workspace.join("ran");
    fs::remove_file(&marker).unwrap();
    fixture.run(&args);
    let report = fixture.report();
    assert_unit_cache(&report, package, "test_run", "smoke", "hit");
    assert_unit_cache(&report, package, "compile_test", "smoke", "not_checked");
    assert!(!marker.exists());

    fixture.run(&[args.as_slice(), &["--force"]].concat());
    assert!(marker.exists());
}

#[test]
fn deferred_tests_publish_only_completed_actions_without_executables() {
    let fixture = Fixture::new("deferred-remote");
    fixture.write(
        "tests/smoke.rs",
        "#[test] fn passes() { assert_eq!(dependency::value(), 42); }\n",
    );
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{}/read\"\nmax-executable-bytes = 0\n",
            fixture.remote.url
        ),
    );
    fixture.run(&[
        "test",
        "--test",
        "smoke",
        "--export-tests",
        "cold",
        "--upload",
    ]);
    {
        let objects = fixture.remote.objects.lock().unwrap();
        for (_, bytes) in objects
            .bytes
            .iter()
            .filter(|(path, _)| path.contains("/actions/"))
        {
            let record: Value = serde_json::from_slice(bytes).unwrap();
            assert_ne!(record["spec"]["action"], "test_run");
            assert_ne!(record["spec"]["kind"], "compile-test");
        }
    }
    fixture.run(&[
        "test",
        "--import-tests",
        "cold/1.tar.zst",
        "--results",
        "receipt.json",
    ]);
    fixture.run(&[
        "cache",
        "import-test-results",
        "--plan",
        "cold/plan.json",
        "receipt.json",
        "--upload",
    ]);
    let (_, record) = fixture.remote.record(|r| r["spec"]["action"] == "test_run");
    assert_eq!(record["result"]["test_result"]["test_count"], 1);
    assert!(record["blobs"].as_array().unwrap().is_empty());
    fixture.clear_results();
    // Hold the compiler until the remote test hit cuts off its prerequisites.
    let key = record["action_key"].as_str().unwrap();
    fs::remove_file(fixture.release_path()).unwrap();
    symlink(
        fixture
            .store
            .join("cache")
            .join(&key[..2])
            .join(format!("{key}.json")),
        fixture.release_path(),
    )
    .unwrap();
    let output = fixture.run(&["test", "--test", "smoke", "--export-tests", "warm"]);
    assert!(output.contains("0 shards, 1 cached harnesses"), "{output}");
    assert!(!fixture.workspace.join("warm/1.tar.zst").exists());
}

#[test]
fn max_executable_bytes_skips_oversized_executables_but_publishes_libs_and_test_runs() {
    let fixture = Fixture::new("remote-exe-cap");
    fixture.write(
        "tests/smoke.rs",
        "#[test]\nfn passes() { assert_eq!(dependency::value(), 42); std::fs::write(\"smoke-ran\", \"1\").unwrap(); }\n",
    );
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{}/read\"\nmax-executable-bytes = 0\n",
            fixture.remote.url
        ),
    );
    let upload_output = fixture.run(&["test", "--upload"]);
    assert!(
        upload_output.contains("oversized executables skipped"),
        "{upload_output}"
    );
    let published_targets: Vec<(String, String)> = fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .iter()
        .filter(|(path, _)| path.contains("/actions/"))
        .map(|(_, bytes)| {
            let record: Value = serde_json::from_slice(bytes).unwrap();
            let action = record["spec"]["action"].as_str().unwrap();
            if action == "test_run" {
                ("test_run".to_owned(), "smoke".to_owned())
            } else if action == "compile" {
                (
                    record["spec"]["kind"].as_str().unwrap().to_owned(),
                    record["spec"]["target"]["name"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                )
            } else {
                (action.to_owned(), String::new())
            }
        })
        .collect();
    assert!(
        published_targets
            .iter()
            .any(|(kind, name)| kind == "compile" && name == "dependency"),
        "library targets must still publish: {published_targets:?}"
    );
    assert!(
        published_targets.iter().any(|(kind, _)| kind == "test_run"),
        "test-run results must still publish: {published_targets:?}"
    );
    assert!(
        !published_targets.iter().any(|(kind, name)| {
            matches!(kind.as_str(), "compile" | "compile-test")
                && (name == "app" || name == "smoke")
        }),
        "executables exceeding max-executable-bytes must be skipped: {published_targets:?}"
    );

    // Clearing local results and re-running `corgi test` deterministically downloads
    // the cached TestRun from R2 and skips compiling/running the skipped test binary.
    let (_, test_run_record) = fixture
        .remote
        .record(|record| record["spec"]["action"] == "test_run");
    fs::remove_file(fixture.workspace.join("smoke-ran")).unwrap();
    fixture.clear_results();
    let key = test_run_record["action_key"].as_str().unwrap();
    let result_path = fixture
        .store
        .join("cache")
        .join(&key[..2])
        .join(format!("{key}.json"));
    fs::remove_file(fixture.release_path()).unwrap();
    symlink(&result_path, fixture.release_path()).unwrap();
    let output = fixture.run(&["test", "--test", "smoke"]);
    assert!(output.contains("Downloaded"), "{output}");
    assert!(!fixture.workspace.join("smoke-ran").exists());
    let report = fixture.report();
    assert_eq!(
        report_unit(&report, &fixture.directory.package_name, "test_run")["cache"]["probe"],
        "remote"
    );

    // Raising max-executable-bytes above the binary size allows the executable to upload.
    fixture.release_compiler();
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{}/read\"\nmax-executable-bytes = 16777216\n",
            fixture.remote.url
        ),
    );
    fixture.clear_results();
    fixture.remote.objects.lock().unwrap().bytes.clear();
    fixture.run(&["build", "--upload"]);
    fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "app");
}

#[test]
fn clippy_publishes_and_reuses_remote_cache_results() {
    let fixture = Fixture::new("remote-clippy");
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = \"{}/read\"\nmax-executable-bytes = 0\n",
            fixture.remote.url
        ),
    );
    let upload_output = fixture.run(&[
        "clippy",
        "--all-targets",
        "--upload",
        "--",
        "-D",
        "warnings",
    ]);
    assert!(upload_output.contains("Uploaded"), "{upload_output}");
    // Metadata-only clippy targets are not linked executables, so max-executable-bytes = 0
    // must not skip them.
    let (_, app_record) = fixture.remote.record(|record| {
        record["spec"]["target"]["name"] == "app" && record["spec"]["clippy"].is_string()
    });

    // Clear local store and verify a fresh clippy run downloads the cached check result.
    fixture.clear_results();
    let key = app_record["action_key"].as_str().unwrap();
    let result_path = fixture
        .store
        .join("cache")
        .join(&key[..2])
        .join(format!("{key}.json"));
    fs::remove_file(fixture.release_path()).unwrap();
    symlink(&result_path, fixture.release_path()).unwrap();
    let reuse_output = fixture.run(&["clippy", "--all-targets", "--", "-D", "warnings"]);
    assert!(reuse_output.contains("Downloaded"), "{reuse_output}");
    let report = fixture.report();
    assert_eq!(
        report_unit(&report, &fixture.directory.package_name, "clippy")["cache"]["probe"],
        "remote"
    );
}

#[test]
fn build_std_publishes_and_reuses_core_remote_cache_results() {
    let fixture = Fixture::new("remote-build-std");
    fixture.write(
        "Cargo.toml",
        &format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            fixture.directory.package_name
        ),
    );
    fixture.write(
        ".cargo/config.toml",
        "[env]\nRUSTC_BOOTSTRAP = \"1\"\n[unstable]\nbuild-std = [\"core\"]\n",
    );
    fixture.write("src/lib.rs", "#![no_std]\npub fn answer() -> u32 { 42 }\n");
    fs::remove_file(fixture.workspace.join("src/main.rs")).unwrap();
    let upload_output = fixture.run(&["check", "--target", "wasm32-unknown-unknown", "--upload"]);
    assert!(
        !upload_output.contains("invalid read-set path"),
        "core must publish without read-set validation errors:\n{upload_output}"
    );
    fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "core");

    fixture.clear_results();
    // Edit the root crate so it must recompile against core, forcing core to
    // come from the remote cache rather than being skipped behind a root hit.
    fixture.write("src/lib.rs", "#![no_std]\npub fn answer() -> u32 { 43 }\n");
    let reuse_output = fixture.run(&["check", "--target", "wasm32-unknown-unknown"]);
    assert!(
        reuse_output.contains("Downloaded core "),
        "expected fresh check to download core from remote cache:\n{reuse_output}"
    );
}

#[test]
fn remote_read_sets_reuse_only_unchanged_transitive_inputs() {
    let fixture = Fixture::new("remote-read-sets");
    fixture.write("dependency/src/tests.rs", "// before\n");
    let pending = fixture.directory.path.join("pending.json");
    fixture.run(&["build", "--pending-uploads", pending.to_str().unwrap()]);
    fixture.run(&["cache", "upload", pending.to_str().unwrap()]);
    fixture.write("dependency/src/tests.rs", "// after\n");
    fixture.clear_results();
    fixture.remote.objects.lock().unwrap().requests.clear();

    // A valid prior root can still cut off the entire dependency closure.
    fs::remove_file(fixture.release_path()).unwrap();
    fixture.run(&["build"]);
    fixture.release_compiler();
    let report = fixture.report();
    let root = report_unit(&report, &fixture.directory.package_name, "compile");
    assert_eq!(root["cache"]["probe"], "remote");
    fixture.assert_binary_output("42\n");
    {
        let objects = fixture.remote.objects.lock().unwrap();
        assert_eq!(
            objects
                .requests
                .iter()
                .filter(|(method, path)| method == "GET" && path.contains("/read-sets/"))
                .count(),
            1
        );
    }

    fixture.clear_results();
    fixture.write("dependency/src/lib.rs", "pub fn value() -> u32 { 43 }\n");
    fixture.run(&["build"]);
    fixture.assert_binary_output("43\n");
}

#[test]
fn partial_upload_keeps_the_published_location_of_a_cached_dependency() {
    let fixture = Fixture::new("remote-partial-read-sets");
    fixture.write(
        "dependency/Cargo.toml",
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ncompiler_gate = { path = \"../compiler-gate\" }\n",
    );
    fixture.write(
        "dependency/src/lib.rs",
        &format!(
            "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\n",
            fixture.release_path()
        ),
    );
    fixture.write("dependency/src/tests.rs", "// before\n");
    fixture.run(&["build", "--upload"]);
    fixture.write("dependency/src/tests.rs", "// after\n");
    fixture.write(
        "src/main.rs",
        "fn main() { println!(\"{}\", dependency::value() + 1); }\n",
    );
    fixture.run(&["build", "--upload"]);

    // Require the library itself, not a hit on its consumer. Its new
    // conservative key was never published by the warm second build.
    fixture.clear_results();
    fs::remove_file(fixture.release_path()).unwrap();
    fixture.run(&["build", "--no-cache-binaries"]);
    let report = fixture.report();
    assert_eq!(
        report_unit(&report, "dependency", "compile")["cache"]["probe"],
        "remote"
    );
    fixture.assert_binary_output("43\n");
}

#[test]
fn remote_build_cache_lifecycle() {
    let mixed = Fixture::new("remote-incremental");
    let manifest = fs::read_to_string(mixed.workspace.join("Cargo.toml")).unwrap();
    mixed.write(
        "Cargo.toml",
        &format!("{manifest}middle = {{ path = \"middle\" }}\n"),
    );
    mixed.write(
        "middle/Cargo.toml",
        "[package]\nname = \"middle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ndependency = { path = \"../dependency\" }\n",
    );
    mixed.write(
        "middle/src/lib.rs",
        "pub fn value() -> u32 { dependency::value() }\n",
    );
    mixed.write(
        "dependency/Cargo.toml",
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ncompiler_gate = { path = \"../compiler-gate\" }\n",
    );
    mixed.write(
        "dependency/src/lib.rs",
        &format!(
            "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\n",
            mixed.release_path()
        ),
    );
    mixed.write(
        "src/main.rs",
        "fn main() { println!(\"{}\", middle::value()); }\n",
    );
    mixed.run(&["build", "--upload", "--no-incremental"]);
    let (path, non_incremental) = mixed
        .remote
        .record(|record| record["spec"]["target"]["name"] == "middle");
    mixed.remote.retain_record(&path, &non_incremental);
    mixed.clear_results();
    mixed.run(&["build", "--upload"]);
    assert_unit_cache(&mixed.report(), "middle", "compile", "middle", "miss");
    mixed.assert_binary_output("42\n");
    let (path, incremental) = mixed.remote.record(|record| {
        record["spec"]["target"]["name"] == "middle" && record["spec"]["incremental"] == true
    });
    assert_ne!(incremental["remote_key"], non_incremental["remote_key"]);
    assert_ne!(incremental["action_key"], non_incremental["action_key"]);
    mixed.remote.retain_record(&path, &incremental);
    mixed.clear_results();
    let first_blob = incremental["blobs"]
        .as_array()
        .unwrap()
        .first()
        .unwrap()
        .as_str()
        .unwrap();
    fs::remove_file(mixed.release_path()).unwrap();
    symlink(
        mixed
            .store
            .join("cache")
            .join(&first_blob[..2])
            .join(first_blob),
        mixed.release_path(),
    )
    .unwrap();
    mixed.run(&["build"]);
    let report = mixed.report();
    assert_eq!(
        report_unit(&report, "middle", "compile")["cache"]["probe"],
        "remote"
    );
    assert_unit_cache(&report, "dependency", "compile", "dependency", "miss");
    assert_unit_cache(
        &report,
        &mixed.directory.package_name,
        "compile",
        "app",
        "miss",
    );
    mixed.assert_binary_output("42\n");

    let fixture = Fixture::new("remote-build");
    fixture.remote.objects.lock().unwrap().transient_failures = 1;
    let output = fixture.run(&["build", "--upload"]);
    assert!(output.contains("retrying cache publication"), "{output}");
    let (record_path, record) = fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "app");
    let binary_hash = record["result"]["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|output| output["exe"] == true)
        .unwrap()["hash"]
        .as_str()
        .unwrap();
    let blob_path = format!("corgi/v4/blobs/{binary_hash}");
    fixture.remote.retain_record(&record_path, &record);
    fixture.clear_results();
    // An unrelated nested build output must not change the remote source key.
    fixture.write("fixtures/target/app", "not an input");
    fs::remove_file(fixture.release_path()).unwrap();
    fixture.remote.objects.lock().unwrap().compiler_gate =
        Some((record_path.clone(), fixture.store.clone()));
    fixture.remote.objects.lock().unwrap().slow_blob = Some(blob_path.clone());

    let output = fixture.run(&["build"]);
    fixture.remote.objects.lock().unwrap().slow_blob = None;
    assert!(output.contains("Downloaded"), "{output}");
    assert!(output.contains("— replaced local compilation"), "{output}");
    let report = fixture.report();
    let root = report_unit(&report, &fixture.directory.package_name, "compile");
    let download = report["remote_downloads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|download| download["remote_key"] == record["remote_key"])
        .unwrap();
    assert_eq!(root["cache"]["probe"], "remote");
    assert_eq!(root["key"]["hash"], record["action_key"]);
    assert!(download["superseded_local_ns"].as_u64().unwrap() > 0);
    assert!(!compiler_running(&fixture.store));
    fixture.assert_binary_output("42\n");

    fixture.remote.objects.lock().unwrap().requests.clear();
    fixture.run(&["build"]);
    assert!(
        fixture.remote.objects.lock().unwrap().requests.is_empty(),
        "an imported result must be reusable without network discovery"
    );

    let original = fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .remove(&blob_path)
        .unwrap();
    assert!(
        original.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]),
        "blob must be zstd-compressed"
    );
    fixture.run(&["build", "--upload"]);
    {
        let objects = fixture.remote.objects.lock().unwrap();
        assert!(!objects.bytes.contains_key(&blob_path));
        assert!(
            !objects
                .requests
                .contains(&("HEAD".into(), blob_path.clone())),
            "cached actions do not recheck missing remote blobs"
        );
    }
    fixture.release_compiler();
    fixture.remote.objects.lock().unwrap().compiler_gate = None;
    fixture.clear_results();
    fixture.remote.objects.lock().unwrap().requests.clear();
    fixture.run(&["build", "--upload"]);
    {
        let mut objects = fixture.remote.objects.lock().unwrap();
        assert!(!objects.bytes.contains_key(&blob_path));
        assert!(
            !objects
                .requests
                .contains(&("HEAD".into(), blob_path.clone())),
            "an existing record does not recheck its blobs"
        );
        objects.bytes.insert(blob_path.clone(), original.clone());
    }

    let credentials_path = fixture
        .directory
        .path
        .join("home/.config/corgi/credentials");
    let credentials = format!(
        "[\"{PRIVATE_URL}\"]\naccess-key-id = \"fixture-read-access\"\nsecret-access-key = \"fixture-read-secret\"\n"
    );
    fs::write(&credentials_path, &credentials).unwrap();
    fixture.write(
        "corgi.toml",
        &format!("[cache]\nread-url = \"{PRIVATE_URL}\"\n"),
    );
    fixture.clear_results();
    fixture.run(&["build"]);
    assert_eq!(
        report_unit(
            &fixture.report(),
            &fixture.directory.package_name,
            "compile"
        )["cache"]["probe"],
        "remote"
    );
    fixture.assert_binary_output("42\n");
    fixture.remote.objects.lock().unwrap().requests.clear();
    fixture.run(&["build"]);
    assert!(fixture.remote.objects.lock().unwrap().requests.is_empty());

    fixture.release_compiler();
    fixture.remote.objects.lock().unwrap().compiler_gate = None;
    for contents in [None, Some(credentials.replace("/bucket", "/other-bucket"))] {
        match contents {
            Some(contents) => fs::write(&credentials_path, contents).unwrap(),
            None => fs::remove_file(&credentials_path).unwrap(),
        }
        fixture.clear_results();
        let output = fixture.run(&["build"]);
        assert_eq!(
            output
                .matches("Warning no credentials for remote cache configured")
                .count(),
            1,
            "{output}"
        );
        assert!(fixture.remote.objects.lock().unwrap().requests.is_empty());
        let report = fixture.report();
        assert!(report["remote_downloads"].as_array().unwrap().is_empty());
        assert_unit_cache(
            &report,
            &fixture.directory.package_name,
            "compile",
            "app",
            "miss",
        );
        fixture.assert_binary_output("42\n");
    }

    for (url, contents, expected) in [
        (
            PRIVATE_URL.to_owned(),
            format!("{credentials}invalid = ["),
            "invalid R2 credentials file",
        ),
        (
            PRIVATE_URL.replace("https:", "http:"),
            credentials,
            "require HTTPS",
        ),
    ] {
        fixture.write("corgi.toml", &format!("[cache]\nread-url = \"{url}\"\n"));
        fs::write(&credentials_path, contents).unwrap();
        let output = fixture.command(&["build"]).output().unwrap();
        assert_failure(&output, "invalid private read configuration");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("fixture-read-secret"), "{error}");
        assert!(!error.contains("fixture-read-access"), "{error}");
        assert!(fixture.remote.objects.lock().unwrap().requests.is_empty());
    }
    fixture.write(
        "corgi.toml",
        &format!("[cache]\nread-url = \"{}/read\"\n", fixture.remote.url),
    );

    let compressed = zstd::stream::encode_all(&b"corrupt"[..], 1).unwrap();
    fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .insert(blob_path.clone(), compressed);
    fixture.clear_results();
    fixture.run(&["build"]);
    let report = fixture.report();
    assert_unit_cache(
        &report,
        &fixture.directory.package_name,
        "compile",
        "app",
        "miss",
    );
    assert!(report["remote_downloads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|download| download["remote_key"] == record["remote_key"]
            && download["outcome"] == "failed"
            && download["detail"].as_str().unwrap().contains("SHA-256")));
    fixture.assert_binary_output("42\n");

    fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .insert(blob_path, original);
    fixture.write("dependency/src/lib.rs", "pub fn value() -> u32 { 43 }\n");
    fixture.clear_results();
    fixture.run(&["build"]);
    let report = fixture.report();
    assert_ne!(
        report_unit(&report, &fixture.directory.package_name, "compile")["key"]["hash"],
        record["action_key"],
        "dependency changes must invalidate the root"
    );
    fixture.assert_binary_output("43\n");

    for build_script in [false, true] {
        let fixture = Fixture::new("remote-prune");
        if build_script {
            fixture.write("build.rs", &format!(r#"
fn main() {{
    let scratch = std::path::PathBuf::from(std::env::var_os("TMPDIR").unwrap());
    std::fs::write(scratch.join("remote-compiler-running"), "running").unwrap();
    let start = std::time::Instant::now();
    while !std::path::Path::new({:?}).exists() {{
        assert!(start.elapsed() < std::time::Duration::from_secs(30), "build script was not cancelled");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }}
}}
"#, fixture.release_path()));
        } else {
            fixture.write(
                "dependency/Cargo.toml",
                "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
                 [dependencies]\ncompiler_gate = { path = \"../compiler-gate\" }\n",
            );
            fixture.write(
                "dependency/src/lib.rs",
                &format!(
                    "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\n",
                    fixture.release_path()
                ),
            );
        }
        fixture.run(&["build", "--upload"]);
        let (path, record) = fixture
            .remote
            .record(|record| record["spec"]["target"]["name"] == "app");
        fixture.remote.retain_record(&path, &record);
        fixture.clear_results();
        fs::remove_file(fixture.release_path()).unwrap();
        fixture.remote.objects.lock().unwrap().compiler_gate = Some((path, fixture.store.clone()));
        let output = fixture.run(&["build", "--timings"]);
        let report = fixture.report();
        let unit = report_unit(
            &report,
            if build_script {
                &fixture.directory.package_name
            } else {
                "dependency"
            },
            if build_script {
                "run_build_script"
            } else {
                "compile"
            },
        );
        assert_eq!(unit["outcome"]["status"], "cancelled", "{report}");
        assert!(!compiler_running(&fixture.store));
        let units = report["units"].as_array().unwrap();
        let cancelled = units
            .iter()
            .filter(|unit| unit["outcome"]["status"] == "cancelled")
            .count();
        let skipped = units
            .iter()
            .filter(|unit| unit["outcome"]["status"] == "skipped")
            .count();
        let executed = units
            .iter()
            .filter(|unit| {
                unit["outcome"]["status"] == "success" && unit["cache"]["result"] == "miss"
            })
            .count();
        assert!(output.contains(&format!("{executed} executed, 1 downloaded, 0 cached, {cancelled} cancelled, {skipped} skipped")), "{output}");
        assert_eq!(executed + 1 + cancelled + skipped, units.len());
        fixture.assert_binary_output("42\n");
    }
}

#[test]
fn remote_test_results_require_matching_runtime_inputs() {
    let fixture = Fixture::new("remote-runtime");
    let package = &fixture.directory.package_name;
    fixture.write(
        "corgi.toml",
        &format!(
            "[cache]\nread-url = '{}/read'\n[test-inputs]\n{package} = ['golden']\n[test-environment]\n'*' = ['CORGI_RUNTIME_VALUE']\n",
            fixture.remote.url
        ),
    );
    fixture.write("golden", "before");
    fixture.write(
        "tests/runtime.rs",
        r#"#[test]
fn runtime() {
    assert_eq!(std::fs::read_to_string("golden").unwrap(), "before");
    assert_eq!(std::env::var("CORGI_RUNTIME_VALUE").unwrap(), "expected-value");
}
"#,
    );
    let run = |value: &str, upload: bool| {
        let mut args = vec!["test", "--test", "runtime", "--no-cache-binaries"];
        if upload {
            args.push("--upload");
        }
        fixture
            .command(&args)
            .env("CORGI_RUNTIME_VALUE", value)
            .output()
            .unwrap()
    };
    assert_success(&run("expected-value", true), "seed test result");
    let (_, record) = fixture.remote.record(|r| r["spec"]["action"] == "test_run");
    assert!(!record.to_string().contains("expected-value"));
    fixture.clear_results();
    assert_success(&run("expected-value", false), "restore test result");
    assert_eq!(
        report_unit(&fixture.report(), package, "test_run")["cache"]["probe"],
        "remote"
    );
    assert_failure(&run("different", false), "environment changed");
    fixture.write("golden", "after");
    assert_failure(&run("expected-value", false), "fixture changed");
}

#[test]
fn remote_test_action_lifecycle() {
    let fixture = Fixture::new("remote-tests");
    fixture.write(
        "tests/cached.rs",
        r#"
#[test]
fn cached() {
    assert!(std::path::Path::new(env!("CARGO_BIN_EXE_app")).is_file());
    std::fs::write("cached-ran", "ran").unwrap();
    assert!(std::env::var_os("CORGI_TEST_FAIL").is_none());
}
"#,
    );
    fixture.write(
        "tests/uncached.rs",
        r#"
#[test]
fn uncached() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_app")).output().unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"42\n");
    std::fs::write("uncached-ran", "ran").unwrap();
}
"#,
    );
    fixture.run(&["test", "--upload", "--test", "cached"]);
    let (record_path, record) = fixture
        .remote
        .record(|record| record["spec"]["action"] == "test_run");
    assert_eq!(record["blobs"], serde_json::json!([]));
    assert_eq!(record["result"]["test_result"]["test_count"], 1);
    fixture.remote.retain_record(&record_path, &record);
    fs::remove_file(fixture.workspace.join("cached-ran")).unwrap();
    fixture.clear_results();
    // Prevent the binary prerequisite from finishing before the cached test
    // action is installed. This controls the race without a timing assumption.
    let key = record["action_key"].as_str().unwrap();
    let result_path = fixture
        .store
        .join("cache")
        .join(&key[..2])
        .join(format!("{key}.json"));
    fs::remove_file(fixture.release_path()).unwrap();
    symlink(&result_path, fixture.release_path()).unwrap();

    let output = fixture.run(&["test", "--test", "cached"]);
    assert!(output.contains("Downloaded"), "{output}");
    assert!(output.contains("(run tests \"cached\")"), "{output}");
    assert!(!output.contains("— replaced local compilation"), "{output}");
    assert!(!fixture.workspace.join("cached-ran").exists());
    assert!(!fixture.workspace.join("target/debug/app").exists());
    let report = fixture.report();
    assert_eq!(
        report_unit(&report, &fixture.directory.package_name, "test_run")["cache"]["probe"],
        "remote"
    );
    assert_eq!(
        report["test_harnesses"][0]["cache"]["action_key"],
        record["action_key"]
    );

    fixture.clear_results();
    fixture.run(&["test"]);
    assert!(!fixture.workspace.join("cached-ran").exists());
    assert!(fixture.workspace.join("uncached-ran").exists());
    fixture.assert_binary_output("42\n");
    let report = fixture.report();
    assert_unit_cache(
        &report,
        &fixture.directory.package_name,
        "test_run",
        "cached",
        "hit",
    );
    assert_unit_cache(
        &report,
        &fixture.directory.package_name,
        "test_run",
        "uncached",
        "miss",
    );
    assert_unit_cache(
        &report,
        &fixture.directory.package_name,
        "compile",
        "app",
        "miss",
    );

    fixture.release_compiler();
    fixture.remote.objects.lock().unwrap().bytes.clear();
    let failed = fixture
        .command(&["test", "--upload", "--test", "cached", "--force"])
        .env("CORGI_TEST_FAIL", "1")
        .output()
        .unwrap();
    assert_failure(
        &failed,
        "forced failure must not reuse or republish the old success",
    );
    assert!(fixture.workspace.join("cached-ran").exists());
    assert!(!result_path.exists());
    assert!(!fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .contains_key(&record_path));
    fs::remove_file(fixture.workspace.join("cached-ran")).unwrap();
    let failed_again = fixture
        .command(&["test", "--test", "cached"])
        .env("CORGI_TEST_FAIL", "1")
        .output()
        .unwrap();
    assert_failure(
        &failed_again,
        "the next invocation must not reuse the invalidated result",
    );
    assert!(fixture.workspace.join("cached-ran").exists());
}

#[test]
fn rejects_incompatible_remote_intermediate_and_rebuilds_locally() {
    let fixture = Fixture::new("remote-poisoned-intermediate");
    let manifest = fs::read_to_string(fixture.workspace.join("Cargo.toml")).unwrap();
    fixture.write(
        "Cargo.toml",
        &format!("{manifest}middle = {{ path = \"middle\" }}\n"),
    );
    fixture.write(
        "middle/Cargo.toml",
        "[package]\nname = \"middle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ndependency = { path = \"../dependency\" }\n",
    );
    fixture.write(
        "middle/src/lib.rs",
        "pub fn value() -> u32 { dependency::value() }\n",
    );
    fixture.write(
        "dependency/Cargo.toml",
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ncompiler_gate = { path = \"../compiler-gate\" }\n",
    );
    let dep_source_a = format!(
        "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\n",
        fixture.release_path()
    );
    let dep_source_b = format!(
        "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\nfn _different_svh() {{}}\n",
        fixture.release_path()
    );
    fixture.write("dependency/src/lib.rs", &dep_source_a);
    fixture.write(
        "src/main.rs",
        "fn main() { println!(\"{}\", middle::value()); }\n",
    );

    // Variant A: clean baseline uploaded to R2.
    fixture.run(&["build", "--upload"]);
    let (dep_path_a, dep_record_a) = fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "dependency");
    let (middle_path_a, middle_record_a) = fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "middle");
    let variant_a_objects = fixture.remote.objects.lock().unwrap().bytes.clone();

    // Variant B: change dependency's SVH, compile middle against Variant B.
    fixture.write("dependency/src/lib.rs", &dep_source_b);
    fixture.run(&["build", "--upload"]);
    let (_, middle_record_b) = fixture.remote.record(|record| {
        record["spec"]["target"]["name"] == "middle"
            && record["remote_key"] != middle_record_a["remote_key"]
    });
    let variant_b_objects = fixture.remote.objects.lock().unwrap().bytes.clone();

    // Revert source to Variant A, then poison R2: keep dependency(Variant A)
    // alongside middle(Variant A's key, but Variant B's .rmeta/.rlib & dep_digests)
    // and drop app so app must link locally against middle + dependency.
    fixture.write("dependency/src/lib.rs", &dep_source_a);
    let mut poisoned_middle = middle_record_a.clone();
    poisoned_middle["result"]["outputs"] = middle_record_b["result"]["outputs"].clone();
    poisoned_middle["result"]["dep_digests"] = middle_record_b["result"]["dep_digests"].clone();
    poisoned_middle["blobs"] = middle_record_b["blobs"].clone();

    {
        let mut objects = fixture.remote.objects.lock().unwrap();
        objects.bytes.clear();
        for (path, bytes) in variant_b_objects {
            if path.contains("/blobs/") {
                objects.bytes.insert(path, bytes);
            }
        }
        objects
            .bytes
            .insert(middle_path_a, serde_json::to_vec(&poisoned_middle).unwrap());
    }

    // Gate dependency's local compile on middle's poisoned R2 blobs arriving so
    // middle is deterministically downloaded and staged before dependency
    // finishes (eliminating any local-vs-remote race in the test).
    fixture.clear_results();
    let _ = (dep_path_a, dep_record_a, variant_a_objects);
    let poisoned_blob = poisoned_middle["blobs"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_str()
        .unwrap();
    fs::remove_file(fixture.release_path()).unwrap();
    symlink(
        fixture
            .store
            .join("cache")
            .join(&poisoned_blob[..2])
            .join(poisoned_blob),
        fixture.release_path(),
    )
    .unwrap();
    fixture.run(&["build"]);
    let report = fixture.report();
    assert_unit_cache(&report, "middle", "compile", "middle", "miss");
    assert!(
        report["remote_downloads"]
            .as_array()
            .unwrap()
            .iter()
            .any(|download| {
                download["remote_key"] == middle_record_a["remote_key"]
                    && download["outcome"] == "failed"
                    && download["detail"].as_str().is_some_and(|detail| {
                        detail.contains("dependency artifact digest mismatch")
                    })
            }),
        "expected poisoned middle download to be rejected: {report:#}"
    );
    fixture.assert_binary_output("42\n");
}

#[test]
fn archive_conflict_preserves_metadata_consumers_but_blocks_transitive_links() {
    use sha2::{Digest, Sha256};

    let fixture = Fixture::new("remote-archive-conflict");
    let manifest = fs::read_to_string(fixture.workspace.join("Cargo.toml")).unwrap();
    fixture.write(
        "Cargo.toml",
        &manifest.replace(
            "dependency = { path = \"dependency\" }",
            "middle = { path = \"middle\" }",
        ),
    );
    fixture.write(
        "middle/Cargo.toml",
        "[package]\nname = \"middle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ndependency = { path = \"../dependency\" }\n",
    );
    fixture.write(
        "dependency/Cargo.toml",
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ncompiler_gate = { path = \"../compiler-gate\" }\n",
    );
    fixture.write(
        "dependency/src/lib.rs",
        &format!(
            "compiler_gate::wait!({:?});\npub fn value() -> u32 {{ 42 }}\n",
            fixture.release_path()
        ),
    );
    fixture.write(
        "middle/src/lib.rs",
        "pub fn value() -> u32 { dependency::value() }\n",
    );
    fixture.write(
        "src/main.rs",
        "fn main() { println!(\"{}\", middle::value()); }\n",
    );
    let pending = fixture.directory.path.join("pending.json");
    let path = pending.to_str().unwrap();
    fixture.run(&["build", "--pending-uploads", path]);
    fixture.run(&["cache", "upload", path]);
    let (key, mut winner) = fixture
        .remote
        .record(|r| r["spec"]["target"]["name"] == "dependency");
    assert_eq!(winner["spec"]["incremental"], true);
    fixture
        .remote
        .record(|r| r["spec"]["target"]["name"] == "app");
    // Change only the first ar member's timestamp so the winning archive
    // has a different digest but remains linkable on a fresh builder.
    let archive = winner["result"]["outputs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|o| o["name"].as_str().unwrap().ends_with(".rlib"))
        .unwrap();
    let old = archive["hash"].clone();
    let blob_path = format!("corgi/v4/blobs/{}", old.as_str().unwrap());
    let compressed = fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .remove(&blob_path)
        .unwrap();
    let mut bytes = zstd::decode_all(compressed.as_slice()).unwrap();
    assert!(bytes.starts_with(b"!<arch>\n"));
    bytes[24..36].copy_from_slice(b"1234567890  ");
    let hash: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    archive["hash"] = Value::String(hash.clone());
    fixture.remote.objects.lock().unwrap().bytes.insert(
        format!("corgi/v4/blobs/{hash}"),
        zstd::encode_all(bytes.as_slice(), 1).unwrap(),
    );
    let blobs = winner["blobs"].as_array_mut().unwrap();
    *blobs.iter_mut().find(|b| **b == old).unwrap() = Value::String(hash);
    blobs.sort_by_key(|b| b.as_str().unwrap().to_owned());
    fixture.remote.retain_record(&key, &winner);
    fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .insert(key, serde_json::to_vec(&winner).unwrap());

    fixture.run(&["cache", "upload", path]);
    fixture
        .remote
        .record(|r| r["spec"]["target"]["name"] == "middle");
    assert!(!fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .iter()
        .any(|(path, bytes)| {
            path.contains("/actions/")
                && serde_json::from_slice::<Value>(bytes).unwrap()["spec"]["target"]["name"]
                    == "app"
        }));

    fixture.clear_results();
    fs::remove_file(fixture.release_path()).unwrap();
    fixture.run(&["build"]);
    let report = fixture.report();
    for name in ["dependency", "middle"] {
        assert_eq!(
            report_unit(&report, name, "compile")["cache"]["probe"],
            "remote"
        );
    }
    fixture.assert_binary_output("42\n");
}

#[test]
fn conflicting_remote_producer_suppresses_dependent_publication() {
    let fixture = Fixture::new("remote-conflict-upload");
    let manifest = fs::read_to_string(fixture.workspace.join("Cargo.toml")).unwrap();
    fixture.write(
        "Cargo.toml",
        &format!("{manifest}middle = {{ path = \"middle\" }}\n"),
    );
    fixture.write(
        "middle/Cargo.toml",
        "[package]\nname = \"middle\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
         [dependencies]\ndependency = { path = \"../dependency\" }\n",
    );
    fixture.write(
        "middle/src/lib.rs",
        "pub fn value() -> u32 { dependency::value() }\n",
    );
    fixture.write(
        "src/main.rs",
        "fn main() { println!(\"{}\", middle::value()); }\n",
    );

    // Produce Variant A and Variant B records for dependency.
    fixture.run(&["build", "--upload"]);
    let (dep_path_a, dep_record_a) = fixture
        .remote
        .record(|record| record["spec"]["target"]["name"] == "dependency");
    fixture.write(
        "dependency/src/lib.rs",
        "pub fn value() -> u32 { 42 }\nfn _variant_b() {}\n",
    );
    fixture.run(&["build", "--upload"]);
    let (_, dep_record_b) = fixture.remote.record(|record| {
        record["spec"]["target"]["name"] == "dependency"
            && record["remote_key"] != dep_record_a["remote_key"]
    });
    let variant_b_objects = fixture.remote.objects.lock().unwrap().bytes.clone();

    // Seed R2 with a conflicting twin under dependency's Variant A remote_key.
    fixture.write("dependency/src/lib.rs", "pub fn value() -> u32 { 42 }\n");
    let mut conflicting_dep = dep_record_a.clone();
    conflicting_dep["result"]["outputs"] = dep_record_b["result"]["outputs"].clone();
    conflicting_dep["blobs"] = dep_record_b["blobs"].clone();
    // Build Variant A locally into a fresh store with R2 empty (simulating
    // Builder 2 compiling concurrently while Builder 1 races to publish Variant B).
    fixture.remote.objects.lock().unwrap().bytes.clear();
    fixture.clear_results();
    let pending_path = fixture.directory.path.join("conflict-pending.json");
    fixture.run(&["build", "--pending-uploads", pending_path.to_str().unwrap()]);

    // Before Builder 2 publishes, Builder 1 wins R2 with a conflicting twin
    // under dependency's Variant A remote_key.
    {
        let mut objects = fixture.remote.objects.lock().unwrap();
        for (path, bytes) in variant_b_objects {
            if path.contains("/blobs/") {
                objects.bytes.insert(path, bytes);
            }
        }
        objects.bytes.insert(
            dep_path_a.clone(),
            serde_json::to_vec(&conflicting_dep).unwrap(),
        );
    }

    let upload_output = fixture.run(&["cache", "upload", pending_path.to_str().unwrap()]);
    assert!(
        upload_output.contains("skipping dependents of dependency")
            || upload_output.contains("holds a different artifact variant"),
        "expected conflict warning during upload: {upload_output}"
    );
    let action_targets: Vec<String> = fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .iter()
        .filter(|(path, _)| path.contains("/actions/"))
        .map(|(_, bytes)| {
            serde_json::from_slice::<Value>(bytes).unwrap()["spec"]["target"]["name"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        !action_targets
            .iter()
            .any(|name| name == "middle" || name == "app"),
        "dependents of a conflicting producer must not be published: {action_targets:?}"
    );
}

#[test]
fn failed_build_publishes_no_records_or_pending_manifest() {
    let fixture = Fixture::new("remote-failed-build");
    fixture.write("src/main.rs", "fn main() { let _: u32 = \"not a u32\"; }\n");
    let pending_path = fixture.directory.path.join("failed-pending.json");
    let output = fixture
        .command(&[
            "build",
            "--upload",
            "--pending-uploads",
            pending_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_failure(&output, "broken build must fail");
    let pending: Value = serde_json::from_slice(&fs::read(&pending_path).unwrap()).unwrap();
    assert!(
        pending["entries"].as_array().unwrap().is_empty(),
        "failed build must leave the pending-uploads manifest empty: {pending:#}"
    );
    let action_keys: Vec<String> = fixture
        .remote
        .objects
        .lock()
        .unwrap()
        .bytes
        .keys()
        .filter(|path| path.contains("/actions/"))
        .cloned()
        .collect();
    assert!(
        action_keys.is_empty(),
        "failed build must publish zero action records, found: {action_keys:?}"
    );
}

const PRIVATE_URL: &str =
    "https://00000000000000000000000000000000.r2.cloudflarestorage.com/bucket";

struct Fixture {
    remote: HttpCache,
    directory: TestDirectory,
    workspace: PathBuf,
    store: PathBuf,
}

// Remote-cache tests need independent stores, not repeated SDK extraction.
// Clone installed tools only: wrappers embed store paths and build results
// must start cold. Unlike hard links, APFS clones isolate subsequent writes.
#[cfg(target_os = "macos")]
fn seed_fixture_tools(shared: &Path, store: &Path) {
    use std::ffi::CString;

    let shared_tools = shared.join("tools");
    if !shared_tools.is_dir() {
        return;
    }
    let tools = store.join("tools");
    fs::create_dir(&tools).unwrap();
    for entry in fs::read_dir(shared_tools).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let tool = name.to_string_lossy();
        let Some((package, _)) = tool.rsplit_once('-') else {
            continue;
        };
        if !tool.starts_with("rust-")
            && !matches!(package, "llvm-tools" | "macos-sdk" | "metal" | "zig")
        {
            continue;
        }
        let source = CString::new(entry.path().as_os_str().as_encoded_bytes()).unwrap();
        let destination = CString::new(tools.join(&name).as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: both paths are NUL-terminated and live through the call.
        if unsafe { libc::clonefile(source.as_ptr(), destination.as_ptr(), 0) } != 0 {
            // Other volumes or filesystems can still provision tools normally.
            let error = std::io::Error::last_os_error();
            eprintln!("Could not clone {tool}: {error}");
        }
    }
}

impl Fixture {
    fn new(name: &str) -> Self {
        let directory = TestDirectory::new(name);
        let fixture = Self {
            remote: HttpCache::new(),
            workspace: directory.path.join("workspace"),
            store: directory.path.join("store"),
            directory,
        };
        fs::create_dir_all(&fixture.store).unwrap();
        #[cfg(target_os = "macos")]
        if let Some(shared) = std::env::var_os("CORGI_TEST_SHARED_STORE") {
            seed_fixture_tools(Path::new(&shared), &fixture.store);
        }
        fs::create_dir_all(fixture.directory.path.join("home/.config/corgi")).unwrap();
        fixture.write(
            "Cargo.toml",
            &format!(
                "[package]\nname = {:?}\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [[bin]]\nname = \"app\"\npath = \"src/main.rs\"\ntest = false\n\
             [dependencies]\ndependency = {{ path = \"dependency\" }}\n\
             compiler_gate = {{ path = \"compiler-gate\" }}\n",
                fixture.directory.package_name
            ),
        );
        fixture.write(
            "dependency/Cargo.toml",
            "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        fixture.write("dependency/src/lib.rs", "pub fn value() -> u32 { 42 }\n");
        fixture.write(
            "compiler-gate/Cargo.toml",
            "[package]\nname = \"compiler_gate\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [lib]\nproc-macro = true\n",
        );
        fixture.write(
            "compiler-gate/src/lib.rs",
            r#"
extern crate proc_macro;
#[proc_macro]
pub fn wait(input: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let release = input.to_string();
    let scratch = std::path::PathBuf::from(std::env::var_os("TMPDIR").unwrap());
    std::fs::write(scratch.join("remote-compiler-running"), "running").unwrap();
    let start = std::time::Instant::now();
    while !std::path::Path::new(release.trim_matches('"')).exists() {
        assert!(start.elapsed() < std::time::Duration::from_secs(30), "compiler was not released");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    proc_macro::TokenStream::new()
}
"#,
        );
        fixture.write("src/main.rs", &format!(
            "compiler_gate::wait!({:?});\nfn main() {{ println!(\"{{}}\", dependency::value()); }}\n",
            fixture.release_path().to_str().unwrap()));
        fixture.write(
            "corgi.toml",
            &format!("[cache]\nread-url = \"{}/read\"\n", fixture.remote.url),
        );
        fixture.write(
            "remote-curl.py",
            &r#"#!/usr/bin/env python3
import os, sys
sys.argv = [arg.replace("PRIVATE_CACHE_URL/", "LOCAL_CACHE_URL/", 1)
            if arg.startswith("PRIVATE_CACHE_URL/") else arg for arg in sys.argv]
if any(arg.startswith("http://127.0.0.1:") for arg in sys.argv[1:]):
    os.execvp("curl", ["curl", "-q", *sys.argv[1:]])
tool = os.environ["CORGI_TEST_DOWNLOAD_CURL"]
os.execvp(tool, [tool, *sys.argv[1:]])
"#
            .replace("PRIVATE_CACHE_URL", PRIVATE_URL)
            .replace(
                "LOCAL_CACHE_URL",
                &format!("{}/private", fixture.remote.url),
            ),
        );
        fs::set_permissions(
            fixture.workspace.join("remote-curl.py"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fixture.release_compiler();
        fixture
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.workspace.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn release_path(&self) -> PathBuf {
        self.store.join("compiler-release")
    }

    fn release_compiler(&self) {
        if fs::symlink_metadata(self.release_path()).is_ok() {
            fs::remove_file(self.release_path()).unwrap();
        }
        fs::write(self.release_path(), "ready").unwrap();
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = corgi_command();
        let download_curl = command
            .get_envs()
            .find(|(key, _)| *key == "CORGI_CURL")
            .and_then(|(_, value)| value)
            .unwrap()
            .to_owned();
        command
            .current_dir(&self.workspace)
            .args(arguments)
            .env("HOME", self.directory.path.join("home"))
            .env(
                "RUSTUP_HOME",
                std::env::var_os("RUSTUP_HOME")
                    .unwrap_or_else(|| dirs::home_dir().unwrap().join(".rustup").into_os_string()),
            )
            .env("CORGI_STORE", &self.store)
            .env("CORGI_CURL", self.workspace.join("remote-curl.py"))
            .env("CORGI_TEST_DOWNLOAD_CURL", download_curl)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        for variable in [
            "CORGI_R2_WRITE_URL",
            "CORGI_R2_ACCESS_KEY_ID",
            "CORGI_R2_SECRET_ACCESS_KEY",
        ] {
            command.env_remove(variable);
        }
        if arguments.first() == Some(&"cache") || arguments.contains(&"--upload") {
            command
                .env("CORGI_R2_WRITE_URL", format!("{}/bucket", self.remote.url))
                .env("CORGI_R2_ACCESS_KEY_ID", "fixture-access")
                .env("CORGI_R2_SECRET_ACCESS_KEY", "fixture-secret");
        }
        command
    }

    fn run(&self, arguments: &[&str]) -> String {
        let output = self.command(arguments).output().unwrap();
        assert_success(&output, &format!("corgi {}", arguments.join(" ")));
        String::from_utf8(output.stderr).unwrap()
    }

    fn clear_results(&self) {
        // Keep toolchains and source downloads, but no compilation or test results.
        for name in [
            "cache",
            "manifests",
            "pool",
            "pool-link",
            "pool-meta",
            "remote-actions",
            "outdirs",
            "incr",
        ] {
            let path = self.store.join(name);
            if path.exists() {
                fs::remove_dir_all(path).unwrap();
            }
        }
        let target = self.workspace.join("target");
        if target.exists() {
            fs::remove_dir_all(target).unwrap();
        }
    }

    fn report(&self) -> Value {
        report_for_workspace(&self.store, &self.workspace)
    }

    fn assert_binary_output(&self, expected: &str) {
        let output = Command::new(
            self.workspace
                .join("target/debug")
                .join(executable_name("app")),
        )
        .output()
        .unwrap();
        assert_success(&output, "run cached binary");
        assert_eq!(output.stdout, expected.as_bytes());
    }
}

#[derive(Default)]
struct Objects {
    bytes: BTreeMap<String, Vec<u8>>,
    requests: Vec<(String, String)>,
    compiler_gate: Option<(String, PathBuf)>,
    slow_blob: Option<String>,
    transient_failures: usize,
    slow_put: bool,
    hang_puts: bool,
    active_puts: usize,
    peak_puts: usize,
}

struct HttpCache {
    url: String,
    objects: Arc<Mutex<Objects>>,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl HttpCache {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let objects = Arc::new(Mutex::new(Objects::default()));
        let stopped = Arc::new(AtomicBool::new(false));
        let worker = {
            let objects = objects.clone();
            let stopped = stopped.clone();
            thread::spawn(move || {
                let mut clients = Vec::new();
                while !stopped.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let objects = objects.clone();
                            let stopped = stopped.clone();
                            clients.push(thread::spawn(move || {
                                // Cancellation can close a socket before its reply.
                                let _ = serve(stream, objects, stopped);
                            }));
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("{error}"),
                    }
                }
                for client in clients {
                    client.join().unwrap();
                }
            })
        };
        Self {
            url,
            objects,
            stopped,
            worker: Some(worker),
        }
    }

    fn record(&self, matches: impl Fn(&Value) -> bool) -> (String, Value) {
        self.objects
            .lock()
            .unwrap()
            .bytes
            .iter()
            .filter(|(path, _)| path.contains("/actions/"))
            .map(|(path, bytes)| (path.clone(), serde_json::from_slice(bytes).unwrap()))
            .find(|(_, record)| matches(record))
            .expect("published action")
    }

    fn retain_record(&self, path: &str, record: &Value) {
        let mut keys = vec![path.to_owned()];
        keys.extend(
            record["blobs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hash| format!("corgi/v4/blobs/{}", hash.as_str().unwrap())),
        );
        self.objects
            .lock()
            .unwrap()
            .bytes
            .retain(|key, _| keys.contains(key));
    }
}

impl Drop for HttpCache {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn serve(
    mut stream: TcpStream,
    objects: Arc<Mutex<Objects>>,
    stopped: Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(());
    }
    let mut words = line.split_whitespace();
    let method = words.next().unwrap().to_owned();
    let url = words.next().unwrap().to_owned();
    let public = url.starts_with("/read/");
    let private = url.starts_with("/private/");
    let path = url
        .strip_prefix(if public {
            "/read/"
        } else if private {
            "/private/"
        } else {
            "/bucket/"
        })
        .unwrap()
        .to_owned();
    let mut length = 0;
    let mut authenticated = false;
    let mut authorization = String::new();
    let mut create_only = false;
    let mut encoding = String::new();
    let mut content_type = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().unwrap(),
                "content-encoding" => encoding = value.trim().to_owned(),
                "content-type" => content_type = value.trim().to_owned(),
                "authorization" => {
                    authenticated = true;
                    authorization = value.trim().to_owned();
                }
                "if-none-match" => create_only = value.trim() == "*",
                "expect" => stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?,
                _ => {}
            }
        }
    }
    assert_eq!(
        authenticated, !public,
        "reads are public; uploads use a separate authenticated URL"
    );
    if public {
        assert_eq!(method, "GET");
    }
    if private {
        assert_eq!(method, "GET");
        assert!(authorization.starts_with("AWS4-HMAC-SHA256 "));
        assert!(authorization.contains("Credential=fixture-read-access/"));
        assert!(!authorization.contains("fixture-read-secret"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let (gate, slow_blob, slow_put, hang_put) = {
        let mut state = objects.lock().unwrap();
        state.requests.push((method.clone(), path.clone()));
        let gate = state
            .compiler_gate
            .clone()
            .filter(|(key, _)| public && key == &path);
        let slow_put = method == "PUT" && state.slow_put;
        let hang_put = method == "PUT" && state.hang_puts;
        if slow_put {
            state.active_puts += 1;
            state.peak_puts = state.peak_puts.max(state.active_puts);
        }
        (
            gate,
            method == "GET" && state.slow_blob.as_ref() == Some(&path),
            slow_put,
            hang_put,
        )
    };
    if hang_put {
        while !stopped.load(Ordering::Relaxed) && objects.lock().unwrap().hang_puts {
            thread::sleep(Duration::from_millis(10));
        }
        return Ok(());
    }
    if slow_put {
        // Hold the first upload until another publisher reaches the server.
        // A fixed sleep would mistake a heavily loaded compiler for serial I/O.
        let deadline = Instant::now() + Duration::from_secs(20);
        while objects.lock().unwrap().peak_puts < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(100));
        objects.lock().unwrap().active_puts -= 1;
    }
    if let Some((_, store)) = gate {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !compiler_running(&store) {
            if stopped.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    let blob = path.contains("/blobs/");
    let (status, response) = {
        let mut state = objects.lock().unwrap();
        match method.as_str() {
            _ if !public && !private && state.transient_failures > 0 => {
                state.transient_failures -= 1;
                (503, Vec::new())
            }
            "GET" | "HEAD" => state
                .bytes
                .get(&path)
                .map(|bytes| (200, bytes.clone()))
                .unwrap_or((404, Vec::new())),
            "PUT" => {
                assert!(
                    encoding.is_empty(),
                    "zstd blobs must not use Content-Encoding"
                );
                if blob {
                    assert_eq!(content_type, "application/zstd");
                    assert!(body.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]));
                }
                if path.contains("/actions/") {
                    assert!(create_only);
                    let record: Value = serde_json::from_slice(&body).unwrap();
                    for hash in record["blobs"].as_array().unwrap() {
                        assert!(
                            state.bytes.contains_key(&format!(
                                "corgi/v4/blobs/{}",
                                hash.as_str().unwrap()
                            )),
                            "blobs must be published before records"
                        );
                    }
                }
                if create_only && state.bytes.contains_key(&path) {
                    (412, Vec::new())
                } else {
                    state.bytes.insert(path, body);
                    (200, Vec::new())
                }
            }
            _ => panic!("unexpected method {method}"),
        }
    };
    write!(
        stream,
        "HTTP/1.1 {status} Response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.len(),
    )?;
    if method != "HEAD" {
        if slow_blob && status == 200 {
            // A progressing blob must survive the former ten-second overall deadline.
            for chunk in response.chunks(response.len().div_ceil(12)) {
                thread::sleep(Duration::from_secs(1));
                stream.write_all(chunk)?;
            }
        } else {
            stream.write_all(&response)?;
        }
    }
    Ok(())
}

fn compiler_running(store: &Path) -> bool {
    fn visit(path: &Path, depth: usize) -> bool {
        path.join("remote-compiler-running").is_file()
            || (depth > 0
                && fs::read_dir(path)
                    .into_iter()
                    .flatten()
                    .filter_map(Result::ok)
                    .any(|entry| {
                        entry.file_type().is_ok_and(|kind| kind.is_dir())
                            && visit(&entry.path(), depth - 1)
                    }))
    }
    visit(&store.join("tmp"), 2) || visit(&store.join("incr"), 2)
}
