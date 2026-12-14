use super::{
    is_cancelled, Cache, Config, Credentials, RequestTimeouts, Temporary,
    DEFAULT_MAX_EXECUTABLE_BYTES, MAX_RECORD,
};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[test]
fn consecutive_requests_reuse_the_same_connection() {
    let (url, server) = serve_two_requests(false);
    let cache = Cache::new(Config {
        read_url: url,
        macos_cache_path: None,
        op_access_key_id: None,
        op_secret_access_key: None,
        max_executable_bytes: DEFAULT_MAX_EXECUTABLE_BYTES,
    })
    .unwrap();
    let key = "a".repeat(64);
    for _ in 0..2 {
        let record = cache
            .fetch_record(&key, &AtomicBool::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(record, br#"{"blobs":[]}"#);
    }
    assert_eq!(server.join().unwrap(), 1, "GETs should share a connection");
}

#[test]
fn signed_requests_reuse_the_same_connection() {
    let (url, server) = serve_two_requests(true);
    let cache = Cache::new(Config {
        read_url: url.clone(),
        macos_cache_path: None,
        op_access_key_id: None,
        op_secret_access_key: None,
        max_executable_bytes: DEFAULT_MAX_EXECUTABLE_BYTES,
    })
    .unwrap();
    let credentials = Credentials {
        access: "fixture-access".into(),
        secret: "fixture-secret".into(),
    };
    let output = Temporary::new(&std::env::temp_dir()).unwrap();
    let url = format!("{url}/corgi/v4/actions/{}.json", "a".repeat(64));
    for _ in 0..2 {
        assert_eq!(
            cache
                .request_with_connection(
                    "GET",
                    &url,
                    &output.0,
                    None,
                    Some(&credentials),
                    MAX_RECORD,
                    &AtomicBool::new(false),
                    &[],
                    RequestTimeouts::METADATA,
                )
                .unwrap(),
            200
        );
    }
    assert_eq!(
        server.join().unwrap(),
        1,
        "signed GETs should share a connection"
    );
}

#[test]
fn cancellation_interrupts_an_unresponsive_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/bucket", listener.local_addr().unwrap());
    let cancel = Arc::new(AtomicBool::new(false));
    let (started, waiting) = mpsc::channel();
    let server_cancel = Arc::clone(&cancel);
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        started.send(()).unwrap();
        while !server_cancel.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(10));
        }
        drop(stream);
    });
    let request_cancel = Arc::clone(&cancel);
    let request = thread::spawn(move || {
        Cache::new(Config {
            read_url: url,
            macos_cache_path: None,
            op_access_key_id: None,
            op_secret_access_key: None,
            max_executable_bytes: DEFAULT_MAX_EXECUTABLE_BYTES,
        })
        .unwrap()
        .fetch_record(&"a".repeat(64), &request_cancel)
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let start = Instant::now();
    cancel.store(true, Ordering::Relaxed);
    assert!(
        request
            .join()
            .unwrap()
            .unwrap_err()
            .is::<super::ReadCancelled>(),
        "the cancelled request must not become a cache miss"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "cancellation should not wait for a transport timeout"
    );
    server.join().unwrap();
}

#[test]
fn cancellation_interrupts_an_unresponsive_publish_put() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/bucket", listener.local_addr().unwrap());
    let cancel = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::new(AtomicBool::new(false));
    let (started, waiting) = mpsc::channel();
    let stop = Arc::clone(&server_stop);
    let server = thread::spawn(move || {
        // First request is `GET /bucket/corgi/v4/actions/...`: answer 404 so
        // the publisher advances to the `PUT` upload, then hold the PUT socket
        // open independently of `cancel`.
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("GET /bucket/corgi/v4/actions/"), "{line}");
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
        }
        write!(
            stream,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        drop(stream);

        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut put_line = String::new();
        reader.read_line(&mut put_line).unwrap();
        assert!(
            put_line.starts_with("PUT /bucket/corgi/v4/actions/"),
            "{put_line}"
        );
        started.send(()).unwrap();
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(10));
        }
        drop(stream);
    });
    let write_config = super::WriteConfig {
        url: url.clone(),
        credentials: Credentials {
            access: "fixture-access".into(),
            secret: "fixture-secret".into(),
        },
    };
    let request_cancel = Arc::clone(&cancel);
    let request = thread::spawn(move || {
        Cache::new(Config {
            read_url: url,
            macos_cache_path: None,
            op_access_key_id: None,
            op_secret_access_key: None,
            max_executable_bytes: DEFAULT_MAX_EXECUTABLE_BYTES,
        })
        .unwrap()
        .publish_with_config(
            &"b".repeat(64),
            br#"{"blobs":[]}"#,
            &[],
            &write_config,
            &request_cancel,
        )
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let start = Instant::now();
    cancel.store(true, Ordering::Relaxed);
    let error = request.join().unwrap().unwrap_err();
    assert!(
        is_cancelled(&error),
        "cancelled PUT should report cancellation while server stays open, got: {error:#}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "publish cancellation should not wait for a transport timeout"
    );
    server_stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
}

#[test]
fn decompress_blob_rejects_truncated_garbage_and_oversized_streams() {
    let dir = std::env::temp_dir();
    let raw = Temporary::new(&dir).unwrap();
    let compressed = Temporary::new(&dir).unwrap();
    let output = Temporary::new(&dir).unwrap();
    let cancel = AtomicBool::new(false);
    let payload = b"corgi zstd payload ".repeat(256);
    std::fs::write(&raw.0, &payload).unwrap();

    let digest =
        super::compress_blob_zstd_and_hash(&raw.0, &compressed.0, 1024 * 1024, &cancel).unwrap();
    let decoded_digest =
        super::decompress_blob_and_hash(&compressed.0, &output.0, 1024 * 1024, &cancel).unwrap();
    assert_eq!(decoded_digest, digest);
    assert_eq!(std::fs::read(&output.0).unwrap(), payload);

    // Decoded size exceeding limit must fail (zstd bomb protection).
    let oversized = super::decompress_blob_and_hash(&compressed.0, &output.0, 64, &cancel);
    assert!(oversized
        .unwrap_err()
        .to_string()
        .contains("exceeded response size limits"));

    // Truncated zstd frame must fail.
    let valid_bytes = std::fs::read(&compressed.0).unwrap();
    let truncated = Temporary::new(&dir).unwrap();
    std::fs::write(&truncated.0, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
    assert!(
        super::decompress_blob_and_hash(&truncated.0, &output.0, 1024 * 1024, &cancel).is_err()
    );

    // Trailing non-zstd garbage after a valid frame must fail.
    let with_garbage = Temporary::new(&dir).unwrap();
    let mut bytes = valid_bytes;
    bytes.extend_from_slice(b"not-a-zstd-frame");
    std::fs::write(&with_garbage.0, &bytes).unwrap();
    assert!(
        super::decompress_blob_and_hash(&with_garbage.0, &output.0, 1024 * 1024, &cancel).is_err()
    );
}

#[test]
fn concurrent_publish_deduplicates_shared_blob_head_and_put() {
    use std::sync::atomic::AtomicUsize;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/bucket", listener.local_addr().unwrap());
    let stopped = Arc::new(AtomicBool::new(false));
    let head_count = Arc::new(AtomicUsize::new(0));
    let put_blob_count = Arc::new(AtomicUsize::new(0));
    let server_stopped = Arc::clone(&stopped);
    let server_heads = Arc::clone(&head_count);
    let server_puts = Arc::clone(&put_blob_count);
    let server = thread::spawn(move || {
        let mut workers = Vec::new();
        while !server_stopped.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let heads = Arc::clone(&server_heads);
                    let puts = Arc::clone(&server_puts);
                    workers.push(thread::spawn(move || {
                        stream.set_nonblocking(false).unwrap();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let mut parts = line.split_whitespace();
                        let method = parts.next().unwrap().to_owned();
                        let path = parts.next().unwrap().to_owned();
                        let mut content_length = 0usize;
                        loop {
                            line.clear();
                            reader.read_line(&mut line).unwrap();
                            if line == "\r\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                match k.to_ascii_lowercase().as_str() {
                                    "content-length" => content_length = v.trim().parse().unwrap(),
                                    "expect" => {
                                        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                                    }
                                    _ => {}
                                }
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        std::io::Read::read_exact(&mut reader, &mut body).unwrap();
                        let status = match method.as_str() {
                            "GET" => 404,
                            "HEAD" => {
                                heads.fetch_add(1, Ordering::Relaxed);
                                // Hold HEAD briefly so the second publisher overlaps.
                                thread::sleep(Duration::from_millis(80));
                                404
                            }
                            "PUT" => {
                                if path.contains("/blobs/") {
                                    puts.fetch_add(1, Ordering::Relaxed);
                                }
                                200
                            }
                            _ => 405,
                        };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        }
        for worker in workers {
            let _ = worker.join();
        }
    });

    let blob_file = Temporary::new(&std::env::temp_dir()).unwrap();
    std::fs::write(&blob_file.0, b"shared blob bytes").unwrap();
    let blob_hash = super::sha256_file_cancellable(&blob_file.0, &AtomicBool::new(false)).unwrap();
    let record = format!(r#"{{"blobs":["{blob_hash}"]}}"#).into_bytes();
    let cache = Cache::new(Config {
        read_url: url.clone(),
        macos_cache_path: None,
        op_access_key_id: None,
        op_secret_access_key: None,
        max_executable_bytes: DEFAULT_MAX_EXECUTABLE_BYTES,
    })
    .unwrap();
    let write_config = super::WriteConfig {
        url,
        credentials: Credentials {
            access: "fixture-access".into(),
            secret: "fixture-secret".into(),
        },
    };
    let cancel = AtomicBool::new(false);
    thread::scope(|scope| {
        let c1 = &cache;
        let c2 = &cache;
        let wc1 = &write_config;
        let wc2 = &write_config;
        let r1 = &record;
        let r2 = &record;
        let bh = &blob_hash;
        let bp = &blob_file.0;
        let cancel = &cancel;
        let t1 = scope.spawn(move || {
            c1.publish_with_config(
                &"1".repeat(64),
                r1,
                &[super::BlobRef { hash: bh, path: bp }],
                wc1,
                cancel,
            )
        });
        let t2 = scope.spawn(move || {
            c2.publish_with_config(
                &"2".repeat(64),
                r2,
                &[super::BlobRef { hash: bh, path: bp }],
                wc2,
                cancel,
            )
        });
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
    });
    stopped.store(true, Ordering::Relaxed);
    server.join().unwrap();
    assert_eq!(
        head_count.load(Ordering::Relaxed),
        1,
        "concurrent publishers should issue only one HEAD for a shared blob"
    );
    assert_eq!(
        put_blob_count.load(Ordering::Relaxed),
        1,
        "concurrent publishers should issue only one PUT for a shared blob"
    );
}

#[test]
fn get_concurrency_scales_with_parallelism_and_clamps() {
    assert_eq!(super::get_concurrency_for_parallelism(2), 16);
    assert_eq!(super::get_concurrency_for_parallelism(4), 16);
    assert_eq!(super::get_concurrency_for_parallelism(12), 24);
    assert_eq!(super::get_concurrency_for_parallelism(16), 32);
    assert_eq!(super::get_concurrency_for_parallelism(64), 32);
}

#[cfg(target_os = "macos")]
#[test]
fn seed_macos_cargo_home_clones_into_empty_store_and_preserves_existing() {
    use std::fs;
    let root = std::env::temp_dir().join(format!("corgi-seed-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let source = root.join("old/cargo-home");
    let destination = root.join("new");
    fs::create_dir_all(source.join("git")).unwrap();
    fs::write(source.join("git/marker"), b"seeded").unwrap();
    fs::create_dir_all(&destination).unwrap();

    assert!(super::seed_macos_cargo_home(&source, &destination).unwrap());
    assert_eq!(
        fs::read(destination.join("cargo-home/git/marker")).unwrap(),
        b"seeded"
    );

    // Existing cargo-home is left untouched on subsequent setup runs.
    fs::write(destination.join("cargo-home/git/marker"), b"keep").unwrap();
    assert!(!super::seed_macos_cargo_home(&source, &destination).unwrap());
    assert_eq!(
        fs::read(destination.join("cargo-home/git/marker")).unwrap(),
        b"keep"
    );

    // Missing source is a clean no-op.
    let empty_destination = root.join("empty");
    fs::create_dir_all(&empty_destination).unwrap();
    assert!(!super::seed_macos_cargo_home(&root.join("missing"), &empty_destination).unwrap());
    assert!(!empty_destination.join("cargo-home").exists());

    let _ = fs::remove_dir_all(&root);
}

fn serve_two_requests(signed: bool) -> (String, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/bucket", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        respond(&mut reader, &mut stream, signed).unwrap();
        if respond(&mut reader, &mut stream, signed).is_ok() {
            return 1;
        }
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        respond(&mut reader, &mut stream, signed).unwrap();
        2
    });
    (url, server)
}

fn respond(
    reader: &mut BufReader<TcpStream>,
    stream: &mut TcpStream,
    signed: bool,
) -> std::io::Result<()> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if !line.starts_with("GET /bucket/corgi/v4/actions/") {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut authorized = false;
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        authorized |= line
            .to_ascii_lowercase()
            .starts_with("authorization: aws4-hmac-sha256 ");
    }
    assert_eq!(authorized, signed, "only signed requests send credentials");
    let body = br#"{"blobs":[]}"#;
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}
