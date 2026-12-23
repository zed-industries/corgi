//! Pinned Windows MSVC SDK provisioning and compiler-driver dispatch for
//! cross-compiling `*-pc-windows-msvc` targets from Linux hosts.
//!
//! Provisioning writes JSON beside copies of Corgi. These drivers dispatch
//! before normal CLI initialization, using Zig's Clang (GNU or CL driver),
//! `zig lib`, `zig rc`, and Rust's bundled `lld-link` against a pinned `xwin`
//! MSVC CRT + Windows SDK sysroot.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const XWIN_VERSION: &str = "0.10.0";
pub const MANIFEST_VERSION: &str = "17";
pub const SDK_VERSION: &str = "10.0.26100";
pub const CRT_VERSION: &str = "14.44.17.14";
pub const SDK_ARCHES: &str = "x86_64,aarch64";
// Linux smoke rebuilds this archive from xwin with ci/package-windows-sdk.sh.
pub const SDK_ARCHIVE_SHA256: &str =
    "f8e496c8169c4a374cc9dc3b0b43d7964c08f2df048ac1eda9c852d86f5eca80";
pub const CONFIG_FILE: &str = "windows-driver.json";
pub const DRIVER_VERSION: &str = "corgi-windows-3";

pub const WRAPPERS: &[&str] = &[
    "clang-cl",
    "cc",
    "c++",
    "clang",
    "clang++",
    "lld-link",
    "rust-linker",
    "llvm-lib",
    "lib",
    "ar",
    "llvm-rc",
    "rc",
];

pub struct XwinAsset {
    pub url: &'static str,
    pub sha256: &'static str,
    pub archive_root: &'static str,
}

pub fn xwin_asset(host: &str) -> Result<XwinAsset> {
    match host {
        "x86_64-unknown-linux-gnu" => Ok(XwinAsset {
            url: "https://github.com/Jake-Shadle/xwin/releases/download/0.10.0/xwin-0.10.0-x86_64-unknown-linux-musl.tar.gz",
            sha256: "d870eb4b2f390878af6da1ccd3cf321d22fcb72720984853b4be732ae597fc88",
            archive_root: "xwin-0.10.0-x86_64-unknown-linux-musl",
        }),
        "aarch64-unknown-linux-gnu" => Ok(XwinAsset {
            url: "https://github.com/Jake-Shadle/xwin/releases/download/0.10.0/xwin-0.10.0-aarch64-unknown-linux-musl.tar.gz",
            sha256: "6d56d28537a86f37aa3d041318898f25ee3100c6b6ec332ad873c28faf37be23",
            archive_root: "xwin-0.10.0-aarch64-unknown-linux-musl",
        }),
        _ => bail!("xwin {XWIN_VERSION} has no pinned Corgi asset for host `{host}`"),
    }
}

pub struct WindowsTarget {
    pub rust: &'static str,
    pub arch: &'static str,
    pub cmake_processor: &'static str,
}

pub fn target(triple: &str) -> Option<WindowsTarget> {
    match triple {
        "x86_64-pc-windows-msvc" => Some(WindowsTarget {
            rust: "x86_64-pc-windows-msvc",
            arch: "x86_64",
            cmake_processor: "AMD64",
        }),
        "aarch64-pc-windows-msvc" => Some(WindowsTarget {
            rust: "aarch64-pc-windows-msvc",
            arch: "aarch64",
            cmake_processor: "ARM64",
        }),
        _ => None,
    }
}

pub fn is_supported_target(triple: &str) -> bool {
    target(triple).is_some()
}

pub fn sdk_dir_name() -> String {
    format!("windows-sdk-{SDK_VERSION}-crt-{CRT_VERSION}")
}

/// Run xwin in a private directory on the store filesystem so splat can move files.
pub fn splat_sdk(xwin: &Path, work: &Path) -> Result<PathBuf> {
    let output = work.join("sdk");
    let mut command = Command::new(xwin);
    command
        .env("TMPDIR", work)
        .args([
            "--accept-license",
            "--manifest-version",
            MANIFEST_VERSION,
            "--sdk-version",
            SDK_VERSION,
            "--crt-version",
            CRT_VERSION,
            "--arch",
            SDK_ARCHES,
            "--cache-dir",
        ])
        .arg(work)
        .args(["splat", "--output"])
        .arg(&output)
        // `corgi toolchain` reserves stdout for the installed directory.
        .stdout(Stdio::from(std::io::stderr()));

    let mut delays = [1, 2].into_iter();
    loop {
        fs::create_dir(&output)?;
        let result = command
            .output()
            .with_context(|| format!("running {}", xwin.display()))?;
        let stderr = String::from_utf8_lossy(&result.stderr);
        eprint!("{stderr}");
        if result.status.success() {
            return Ok(output);
        }
        let Some(seconds) = delays.next().filter(|_| retryable_download(&stderr)) else {
            bail!("xwin splat failed with {}", result.status);
        };
        // xwin rechecks cached payloads in dl/, but splat can have moved
        // files out of unpack/ before another concurrent download failed.
        fs::remove_dir_all(&output)?;
        let unpack = work.join("unpack");
        if unpack.exists() {
            fs::remove_dir_all(unpack)?;
        }
        eprintln!("Retrying Windows SDK download in {seconds}s");
        std::thread::sleep(Duration::from_secs(seconds));
    }
}

// xwin 0.10.0's --http-retry handles truncated bodies, not DNS or connect failures.
fn retryable_download(stderr: &str) -> bool {
    let message = stderr.to_ascii_lowercase();
    (message.contains("http get request for") || message.contains("failed to retrieve body for"))
        && [
            "failed to lookup address information",
            "temporary failure in name resolution",
            "connection reset",
            "connection aborted",
            "timed out",
            "timeout",
            "unexpected eof",
        ]
        .iter()
        .any(|cause| message.contains(cause))
}

pub fn validate_sdk(path: &Path) -> Result<()> {
    for relative in [
        "crt/include/vcruntime.h",
        "sdk/include/um/windows.h",
        "sdk/include/ucrt/stdio.h",
        "sdk/include/shared/winapifamily.h",
        "crt/lib/x86_64/libcmt.lib",
        "crt/lib/aarch64/libcmt.lib",
        "sdk/lib/um/x86_64/kernel32.lib",
        "sdk/lib/um/aarch64/kernel32.lib",
        "sdk/lib/ucrt/x86_64/ucrt.lib",
        "sdk/lib/ucrt/aarch64/ucrt.lib",
    ] {
        if !path.join(relative).is_file() {
            bail!(
                "incomplete Windows SDK at {}: missing {relative}",
                path.display()
            );
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriverConfig {
    pub zig: PathBuf,
    pub sdk: PathBuf,
    /// Rust's bundled `gcc-ld/lld-link`.
    pub linker: PathBuf,
    pub target: String,
    pub arch: String,
}

impl DriverConfig {
    pub fn include_directories(&self) -> [PathBuf; 4] {
        [
            self.sdk.join("crt/include"),
            self.sdk.join("sdk/include/ucrt"),
            self.sdk.join("sdk/include/um"),
            self.sdk.join("sdk/include/shared"),
        ]
    }

    pub fn lib_directories(&self) -> [PathBuf; 3] {
        [
            self.sdk.join("crt/lib").join(&self.arch),
            self.sdk.join("sdk/lib/ucrt").join(&self.arch),
            self.sdk.join("sdk/lib/um").join(&self.arch),
        ]
    }

    pub fn include_env(&self) -> String {
        self.include_directories()
            .iter()
            .map(|dir| dir.display().to_string())
            .collect::<Vec<_>>()
            .join(";")
    }

    pub fn lib_env(&self) -> String {
        self.lib_directories()
            .iter()
            .map(|dir| dir.display().to_string())
            .collect::<Vec<_>>()
            .join(";")
    }

    /// Returns Clang target + system include flags for bindgen/libclang.
    pub fn bindgen_args(&self) -> Result<Vec<OsString>> {
        let mut args: Vec<OsString> = vec![
            "-target".into(),
            self.target.clone().into(),
            "-fms-compatibility".into(),
            "-fms-extensions".into(),
        ];
        for dir in self.include_directories() {
            args.push("-idirafter".into());
            args.push(dir.into_os_string());
        }
        Ok(args)
    }
}

/// Recognizes only copies installed beside a Windows driver configuration.
pub fn is_driver_invocation(arguments: &[OsString]) -> bool {
    arguments.first().is_some_and(|argument| {
        let path = Path::new(argument);
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| WRAPPERS.contains(&name))
            && driver_directory(path).is_ok_and(|parent| parent.join(CONFIG_FILE).is_file())
    })
}

fn driver_directory(executable: &Path) -> Result<PathBuf> {
    if let Some(parent) = executable
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        return Ok(parent.to_owned());
    }
    std::env::current_exe()?
        .parent()
        .map(Path::to_owned)
        .context("missing driver directory")
}

/// Dispatches a wrapper, preserving the subprocess's exit status through `exec`.
pub fn run_driver_invocation(arguments: &[OsString]) -> Result<()> {
    let executable = Path::new(arguments.first().context("missing driver executable")?);
    let directory = driver_directory(executable)?;
    let config: DriverConfig = serde_json::from_slice(&std::fs::read(directory.join(CONFIG_FILE))?)
        .context("reading pinned Windows driver configuration")?;
    let tool = executable
        .file_name()
        .and_then(|name| name.to_str())
        .context("invalid driver name")?;
    match plan(&config, tool, &arguments[1..])? {
        Invocation::Print(value) => print!("{value}"),
        Invocation::Command(mut command) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                return Err(command.exec()).context("executing pinned Windows tool");
            }
            #[cfg(not(unix))]
            std::process::exit(command.status()?.code().unwrap_or(1));
        }
    }
    Ok(())
}

enum Invocation {
    Print(String),
    Command(Command),
}

fn plan(config: &DriverConfig, tool: &str, args: &[OsString]) -> Result<Invocation> {
    match tool {
        "llvm-rc" | "rc" => {
            if args
                .iter()
                .any(|arg| matches!(arg.to_str(), Some("/?" | "-?" | "-h" | "--help" | "-V")))
            {
                // Match embed-resource's llvm-rc probe so it preprocesses with
                // CC and passes `/no-preprocess` to us.
                return Ok(Invocation::Print(
                    "OVERVIEW: LLVM Resource Converter\n  /no-preprocess\n".to_string(),
                ));
            }
            let mut command = Command::new(&config.zig);
            command.arg("rc");
            command.env("INCLUDE", config.include_env());
            let mut after_separator = false;
            for arg in args {
                if !after_separator {
                    if arg == OsStr::new("--") {
                        after_separator = true;
                        command.arg(arg);
                        continue;
                    }
                    if matches!(
                        arg.to_str(),
                        Some("/no-preprocess" | "-no-preprocess" | "--no-preprocess")
                    ) {
                        continue;
                    }
                }
                command.arg(arg);
            }
            Ok(Invocation::Command(command))
        }
        "lld-link" | "rust-linker" => {
            let mut command = Command::new(&config.linker);
            for dir in config.lib_directories() {
                command.arg(format!("/LIBPATH:{}", dir.display()));
            }
            // Silence missing Microsoft CRT PDBs (LNK4099), keep PE timestamps
            // deterministic, store only the bare PDB filename in the PE, and
            // avoid recording the build directory as the PDB's base source path.
            command.args([
                "/ignore:4099",
                "/Brepro",
                "/PDBALTPATH:%_PDB%",
                "/PDBSOURCEPATH:.",
            ]);
            let forwarded = if args.len() >= 2
                && args[0] == OsStr::new("-flavor")
                && args[1] == OsStr::new("link")
            {
                &args[2..]
            } else {
                args
            };
            command.args(forwarded);
            Ok(Invocation::Command(command))
        }
        "llvm-lib" | "lib" => {
            let mut command = Command::new(&config.zig);
            command.arg("lib");
            command.args(args);
            Ok(Invocation::Command(command))
        }
        "ar" => {
            let mut command = Command::new(&config.zig);
            command.arg("ar");
            command.args(args);
            Ok(Invocation::Command(command))
        }
        "clang-cl" => {
            let resource_dir = config
                .zig
                .parent()
                .context("Zig executable has no parent")?
                .join("lib");
            let mut command = Command::new(&config.zig);
            command.args([
                "clang",
                "--no-default-config",
                "--driver-mode=cl",
                "-Wno-unused-command-line-argument",
            ]);
            command.arg(format!("--target={}", config.target));
            command.arg("-resource-dir").arg(&resource_dir);
            for dir in config.include_directories() {
                command.arg("-imsvc").arg(dir);
            }
            command.arg("-fdebug-compilation-dir=.");
            if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
                command.arg(format!("-fdebug-prefix-map={manifest_dir}=."));
            }
            command.arg("/Brepro");
            // When clang-cl links directly (e.g. CMake compiler probes), use
            // Rust's bundled lld-link and the pinned SDK lib paths via LIB.
            let is_compile_only = args.iter().any(|arg| {
                matches!(
                    arg.to_str(),
                    Some("/c" | "-c" | "/E" | "-E" | "/P" | "/EP" | "/Zs" | "-fsyntax-only")
                )
            });
            if !is_compile_only {
                command.arg(format!("-fuse-ld={}", config.linker.display()));
                command.env("LIB", config.lib_env());
            }
            command.args(args);
            Ok(Invocation::Command(command))
        }
        "cc" | "clang" | "c++" | "clang++" => {
            let resource_dir = config
                .zig
                .parent()
                .context("Zig executable has no parent")?
                .join("lib");
            let mut command = Command::new(&config.zig);
            command.args(["clang", "--no-default-config"]);
            if matches!(tool, "c++" | "clang++") {
                command.arg("--driver-mode=g++");
            }
            command.arg("-target").arg(&config.target);
            command.arg("-resource-dir").arg(&resource_dir);
            command.args(["-fms-compatibility", "-fms-extensions"]);
            // Like clang-cl's -imsvc, search the SDK after Clang's intrinsic
            // headers. MSVC's arm_neon.h defines unions, not Clang vectors.
            for dir in config.include_directories() {
                command.arg("-idirafter").arg(dir);
            }
            command.arg("-fdebug-compilation-dir=.");
            if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
                command.arg(format!("-fdebug-prefix-map={manifest_dir}=."));
            }
            let is_compile_only = args
                .iter()
                .any(|arg| matches!(arg.to_str(), Some("-c" | "-S" | "-E" | "-fsyntax-only")));
            if !is_compile_only {
                command.arg(format!("-fuse-ld={}", config.linker.display()));
                command.env("LIB", config.lib_env());
            }
            command.args(args);
            Ok(Invocation::Command(command))
        }
        other => bail!("unsupported Windows driver wrapper `{other}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn sdk_retry_reuses_downloads_but_not_partial_output() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let work = std::env::temp_dir().join(format!("corgi-xwin-{}", std::process::id()));
        std::fs::create_dir(&work)?;
        let xwin = work.join("xwin");
        std::fs::write(
            &xwin,
            r#"#!/bin/sh
set -eu
while [ "$1" != --cache-dir ]; do shift; done
cache=$2
output=$5
if [ ! -f "$cache/dl/complete.cab" ]; then
    mkdir -p "$cache/dl" "$cache/unpack"
    touch "$cache/dl/complete.cab" "$cache/unpack/partial" "$output/partial"
    echo 'Error: HTTP GET request for https://example.org/sdk.cab failed' >&2
    echo '    io: failed to lookup address information: Try again' >&2
    exit 1
fi
test ! -e "$cache/unpack/partial"
test ! -e "$output/partial"
touch "$output/complete"
"#,
        )?;
        std::fs::set_permissions(&xwin, std::fs::Permissions::from_mode(0o755))?;
        let sdk = splat_sdk(&xwin, &work)?;
        assert!(sdk.join("complete").is_file());
        std::fs::remove_dir_all(work)?;
        Ok(())
    }

    #[test]
    fn sdk_retry_requires_a_transient_download_error() {
        assert!(retryable_download(
            "HTTP GET request for sdk.cab failed\nio: connection reset by peer"
        ));
        assert!(!retryable_download(
            "HTTP GET request for sdk.cab failed\nHTTP status 404"
        ));
        assert!(!retryable_download("checksum mismatch"));
        assert!(!retryable_download("failed to unpack: operation timed out"));
    }

    fn test_config() -> DriverConfig {
        DriverConfig {
            zig: PathBuf::from("/store/tools/zig/zig"),
            sdk: PathBuf::from("/store/tools/windows-sdk"),
            linker: PathBuf::from("/store/tools/rust/gcc-ld/lld-link"),
            target: "x86_64-pc-windows-msvc".into(),
            arch: "x86_64".into(),
        }
    }

    #[test]
    fn supported_targets_cover_x86_64_and_aarch64_msvc() {
        assert!(is_supported_target("x86_64-pc-windows-msvc"));
        assert!(is_supported_target("aarch64-pc-windows-msvc"));
        assert!(!is_supported_target("x86_64-pc-windows-gnu"));
        assert!(!is_supported_target("x86_64-unknown-linux-gnu"));
    }

    #[test]
    fn llvm_rc_probe_reports_no_preprocess_support() {
        let invocation = plan(&test_config(), "llvm-rc", &[OsString::from("/?")]).unwrap();
        match invocation {
            Invocation::Print(text) => {
                assert!(text.starts_with("OVERVIEW: LLVM Resource Converter"));
                assert!(text.contains("no-preprocess"));
            }
            Invocation::Command(_) => panic!("expected help probe print"),
        }
    }

    #[test]
    fn llvm_rc_strips_no_preprocess_before_invoking_zig_rc() {
        let args = [
            OsString::from("/fo"),
            OsString::from("out.lib"),
            OsString::from("/C"),
            OsString::from("65001"),
            OsString::from("/no-preprocess"),
            OsString::from("--"),
            OsString::from("res.rc"),
        ];
        let invocation = plan(&test_config(), "llvm-rc", &args).unwrap();
        let Invocation::Command(command) = invocation else {
            panic!("expected zig rc command");
        };
        let passed: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            passed,
            vec!["rc", "/fo", "out.lib", "/C", "65001", "--", "res.rc"]
        );
    }

    #[test]
    fn lld_link_injects_sdk_libpaths_and_deterministic_flags() {
        let invocation = plan(
            &test_config(),
            "rust-linker",
            &[OsString::from("/OUT:app.exe"), OsString::from("main.obj")],
        )
        .unwrap();
        let Invocation::Command(command) = invocation else {
            panic!("expected lld-link command");
        };
        assert_eq!(
            command.get_program(),
            OsStr::new("/store/tools/rust/gcc-ld/lld-link")
        );
        let passed: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(passed.contains(&"/LIBPATH:/store/tools/windows-sdk/crt/lib/x86_64".to_string()));
        assert!(
            passed.contains(&"/LIBPATH:/store/tools/windows-sdk/sdk/lib/ucrt/x86_64".to_string())
        );
        assert!(passed.contains(&"/LIBPATH:/store/tools/windows-sdk/sdk/lib/um/x86_64".to_string()));
        assert!(passed.contains(&"/ignore:4099".to_string()));
        assert!(passed.contains(&"/Brepro".to_string()));
        assert!(passed.contains(&"/PDBALTPATH:%_PDB%".to_string()));
        assert!(passed.contains(&"/PDBSOURCEPATH:.".to_string()));
    }
}
