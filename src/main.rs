mod audit;
mod build;
mod cli;
mod config;
mod libclang;
mod libraries;
mod macos;
mod meta;
mod native_toolchain;
mod out_dir_archive;
mod pkg_config;
mod platform;
mod remote;
mod report;
mod sandbox;
mod self_update;
mod store;
mod store_limits;
mod windows;
mod zig;

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches};

/// Exact Xcode build from which CI packages the Metal compiler.
pub const METAL_XCODE_BUILD: &str = "16A242d";

/// Select an alternate curl executable without changing its arguments.
fn curl() -> std::process::Command {
    std::process::Command::new(std::env::var_os("CORGI_CURL").unwrap_or_else(|| "curl".into()))
}

impl From<cli::TargetSelectionArgs> for build::TargetSelection {
    fn from(args: cli::TargetSelectionArgs) -> Self {
        Self {
            named_bins: args.named_bins,
            named_tests: args.named_tests,
            named_benches: args.named_benches,
            named_examples: args.named_examples,
            lib: args.lib,
            bins: args.bins,
            tests: args.tests,
            benches: args.all_benches,
            examples: args.examples,
            all_targets: args.all_targets,
        }
    }
}

fn main() {
    if let Err(e) = real_main() {
        if let Some(exit) = e.downcast_ref::<build::RunExit>() {
            std::process::exit(exit.code);
        }
        eprintln!("corgi error: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let argv: Vec<_> = std::env::args_os().collect();
    if sandbox::linux::is_sandbox_invocation(&argv) {
        return sandbox::linux::run_sandbox_invocation(&argv);
    }
    if macos::is_driver_invocation(&argv) {
        return macos::run_driver_invocation(&argv);
    }
    if windows::is_driver_invocation(&argv) {
        return windows::run_driver_invocation(&argv);
    }
    if pkg_config::is_invocation(&argv) {
        return pkg_config::run_invocation(&argv);
    }
    if zig::is_linker_invocation(&argv) {
        return zig::run_linker_invocation(&argv);
    }
    curl::init();
    let had_argument_delimiter = argv.iter().any(|arg| arg == "--");
    let invocation_dir = match cli::invocation_directory(&argv) {
        Some(dir) if dir.is_absolute() => dir,
        Some(dir) => std::env::current_dir()?.join(dir),
        None => std::env::current_dir()?,
    };
    self_update::update_if_required(&invocation_dir, &argv)?;
    let mut matches = cli::Cli::command()
        .try_get_matches_from(argv)
        .map_err(cli::explain_parse_error)
        .unwrap_or_else(|error| error.exit());
    let ohm_source = matches.subcommand().and_then(|(_, args)| {
        args.try_get_one::<bool>("experimental_ohm")
            .ok()
            .flatten()
            .filter(|enabled| **enabled)
            .and_then(|_| args.value_source("experimental_ohm"))
    });
    let cli::Cli {
        dir,
        manifest_path,
        verbose,
        command,
    } = cli::Cli::from_arg_matches_mut(&mut matches)
        .map_err(cli::explain_parse_error)
        .unwrap_or_else(|error| error.exit());
    let dir = if let Some(manifest) = manifest_path {
        anyhow::ensure!(
            manifest
                .file_name()
                .is_some_and(|name| name == "Cargo.toml")
                && manifest.is_file(),
            "--manifest-path must name an existing Cargo.toml: {}",
            manifest.display()
        );
        Some(
            manifest
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."))
                .to_path_buf(),
        )
    } else {
        dir
    };
    let dir = match dir {
        Some(d) => std::fs::canonicalize(&d).unwrap_or(d),
        None => std::env::current_dir()?,
    };
    let Some(command) = command else {
        cli::Cli::command().print_help()?;
        return Ok(());
    };
    let configured_cache = remote::configured_cache(&dir)?;
    if let cli::Command::Cache {
        command: cli::CacheCommand::Setup,
    } = command
    {
        return remote::setup_cache(configured_cache.as_ref().ok_or_else(|| {
            anyhow::anyhow!("`corgi cache setup` requires [cache] in corgi.toml")
        })?);
    }
    // Default: the store lives at the machine-wide path, so embedded
    // OUT_DIR paths match on every machine. CORGI_STORE relocates it; a
    // relocated store embeds its own path instead.
    let store_root = if std::env::var_os("CORGI_STORE").is_some() {
        store::default_root()?
    } else if let Some(cache) = configured_cache.as_ref() {
        match cache.ready_macos_cache_path()? {
            Some(path) => path,
            None => {
                if cfg!(target_os = "macos")
                    && cache.macos_cache_path.is_some()
                    && ohm_source.is_none()
                {
                    eprintln!("Remote caching available: run `corgi cache setup`");
                }
                store::default_root()?
            }
        }
    } else {
        store::default_root()?
    };
    // TODO: remove this notice (and `store::legacy_linux_root`) in a future
    // release, once Linux users have moved off ~/.local/share/corgi (added
    // after 0.1.104).
    if let Some(legacy) = store::legacy_linux_root() {
        eprintln!(
            "note: corgi now keeps its store in {}; the old store at {} is no longer used and can be deleted",
            store_root.display(),
            legacy.display()
        );
    }

    match command {
        cli::Command::Audit(args) => audit::audit(
            &dir,
            args.release,
            verbose,
            args.target.as_deref(),
            args.root.as_deref(),
        ),
        cli::Command::Pin => {
            let path = build::pin_corgi_version(&dir, env!("CARGO_PKG_VERSION"))?;
            eprintln!(
                "{:>12} corgi {} in {}",
                "Pinned",
                env!("CARGO_PKG_VERSION"),
                path.display()
            );
            Ok(())
        }
        command => {
            let store =
                store::Store::new(store_root)?.with_limits(store_limits::StoreLimits::from_env()?);
            let run_build = |store: store::Store,
                             args: cli::BuildArgs,
                             workspace: bool,
                             exclude: Vec<String>,
                             mode: build::Mode,
                             targets: cli::TargetSelectionArgs,
                             clippy_args: Vec<String>,
                             no_run: bool,
                             force_tests: bool,
                             test_timeout: Option<std::time::Duration>,
                             test_filters: Vec<String>,
                             exec_args: Vec<String>| {
                anyhow::ensure!(
                    args.message_format == cli::MessageFormat::Human
                        || matches!(mode, build::Mode::Build),
                    "--message-format=json is supported by `corgi build` only"
                );
                anyhow::ensure!(
                    !args.no_export || matches!(mode, build::Mode::Build),
                    "--no-export is supported by `corgi build` only"
                );
                anyhow::ensure!(
                    !args.no_cache_binaries || matches!(mode, build::Mode::Build),
                    "--no-cache-binaries is supported by `corgi build` only"
                );
                anyhow::ensure!(
                    !args.no_export || args.message_format == cli::MessageFormat::Human,
                    "--no-export cannot be combined with --message-format=json"
                );
                anyhow::ensure!(
                    !args.upload
                        || matches!(
                            mode,
                            build::Mode::Build
                                | build::Mode::Check
                                | build::Mode::Clippy
                                | build::Mode::Test
                        ),
                    "--upload is supported by `corgi build`, `corgi check`, `corgi clippy`, and `corgi test` only"
                );
                anyhow::ensure!(
                    args.pending_uploads.is_none()
                        || matches!(
                            mode,
                            build::Mode::Build
                                | build::Mode::Check
                                | build::Mode::Clippy
                                | build::Mode::Test
                        ),
                    "--pending-uploads is supported by `corgi build`, `corgi check`, `corgi clippy`, and `corgi test` only"
                );
                build::build(
                    store,
                    &dir,
                    build::BuildOpts {
                        verbose,
                        experimental_ohm: args.experimental_ohm,
                        ohm_from_env: ohm_source == Some(clap::parser::ValueSource::EnvVariable),
                        upload_cache: args.upload,
                        pending_uploads: args.pending_uploads,
                        release: args.release,
                        profile: args.profile,
                        workspace,
                        packages: args.packages,
                        exclude,
                        features: args.features,
                        all_features: args.all_features,
                        no_default_features: args.no_default_features,
                        target: args.target,
                        target_dir: args.target_dir,
                        root: args.root,
                        mode,
                        targets: targets.into(),
                        clippy_args,
                        timings: args.timings,
                        no_incremental: args.no_incremental,
                        no_export: args.no_export,
                        no_cache_binaries: args.no_cache_binaries,
                        locked: args.locked,
                        json: args.message_format == cli::MessageFormat::Json,
                        no_run,
                        force_tests,
                        test_timeout,
                        test_filters,
                        exec_args,
                    },
                )
            };
            match command {
                cli::Command::Build(args) => run_build(
                    store,
                    args.build,
                    args.workspace,
                    args.exclude,
                    build::Mode::Build,
                    args.targets,
                    Vec::new(),
                    false,
                    false,
                    None,
                    Vec::new(),
                    Vec::new(),
                ),
                cli::Command::Bench(mut args) => {
                    if args.build.build.release {
                        anyhow::bail!("`corgi bench` does not accept `--release`");
                    }
                    if let Some(filter) = args.filter {
                        args.exec_args.insert(0, filter);
                    }
                    run_build(
                        store,
                        args.build.build,
                        args.build.workspace,
                        args.build.exclude,
                        build::Mode::Bench,
                        args.build.targets,
                        Vec::new(),
                        args.no_run,
                        false,
                        None,
                        Vec::new(),
                        args.exec_args,
                    )
                }
                cli::Command::Check(args) => run_build(
                    store,
                    args.build,
                    args.workspace,
                    args.exclude,
                    build::Mode::Check,
                    args.targets,
                    Vec::new(),
                    false,
                    false,
                    None,
                    Vec::new(),
                    Vec::new(),
                ),
                cli::Command::Clippy(args) => run_build(
                    store,
                    args.build.build,
                    args.build.workspace,
                    args.build.exclude,
                    build::Mode::Clippy,
                    args.build.targets,
                    args.clippy_args,
                    false,
                    false,
                    None,
                    Vec::new(),
                    Vec::new(),
                ),
                cli::Command::Run(args) => run_build(
                    store,
                    args.build,
                    false,
                    Vec::new(),
                    build::Mode::Run,
                    cli::TargetSelectionArgs {
                        named_bins: args.bin.into_iter().collect(),
                        named_examples: args.example.into_iter().collect(),
                        ..Default::default()
                    },
                    Vec::new(),
                    false,
                    false,
                    None,
                    Vec::new(),
                    args.exec_args,
                ),
                cli::Command::Test(args) => run_build(
                    store,
                    args.build,
                    args.workspace,
                    args.exclude,
                    build::Mode::Test,
                    args.targets,
                    Vec::new(),
                    args.no_run,
                    args.force,
                    args.timeout.map(std::time::Duration::from_secs),
                    args.filters,
                    args.exec_args,
                ),
                cli::Command::Fmt(mut args) => {
                    if had_argument_delimiter {
                        args.args.insert(0, "--".to_string());
                    }
                    build::fmt(
                        store,
                        &dir,
                        args.workspace,
                        &args.packages,
                        verbose,
                        &args.args,
                    )
                }
                cli::Command::Fetch => build::fetch(store, &dir),
                cli::Command::Clean(args) => build::clean(&store, args.cache, args.older_than),
                cli::Command::Cache {
                    command: cli::CacheCommand::Upload(args),
                } => build::upload_pending(store, configured_cache, &args.files),
                cli::Command::Audit(_) | cli::Command::Pin | cli::Command::Cache { .. } => {
                    unreachable!()
                }
            }
        }
    }
}
