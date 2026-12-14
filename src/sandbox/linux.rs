//! Deny-by-default Linux build sandboxes using user/mount namespaces, `chroot`, and seccomp.
//!
//! Only declared inputs, runtime dependencies, and action outputs enter the
//! filesystem. Directory inputs exclude unhashed source metadata. Network
//! namespaces and a syscall filter also exclude host Unix sockets, VM sockets,
//! and namespace/chroot escapes.

use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::store::{sha256_file, sha256_hex, Store};

const SANDBOX_FLAG: &str = "--corgi-linux-sandbox";

pub struct LinuxSandbox {
    pub executable: PathBuf,
    pub runtime_paths: Vec<PathBuf>,
}

pub fn is_sandbox_invocation(argv: &[OsString]) -> bool {
    argv.get(1).is_some_and(|arg| arg == SANDBOX_FLAG)
}

pub fn setup_linux_sandbox(store: &Store, mut runtime_paths: Vec<PathBuf>) -> Result<LinuxSandbox> {
    ensure!(cfg!(target_os = "linux"), "Linux sandboxing requires Linux");
    let executable =
        std::env::current_exe().context("locating current corgi executable for Linux sandbox")?;
    runtime_paths.push(store.root.clone());
    Ok(LinuxSandbox {
        executable,
        runtime_paths,
    })
}

/// Grant host libraries needed to run managed build tools inside the sandbox.
///
/// Only inspect Corgi, the verified compiler, and the shell. Never run `ldd`
/// on source-controlled or generated executables.
pub fn host_runtime_paths(store: &Store, rustc: &Path) -> Result<(Vec<PathBuf>, String)> {
    let shell = crate::native_toolchain::find_executable("sh")?;
    let mut paths = BTreeSet::from([shell.clone()]);
    // `ldd` can report the loader under its canonical /usr/lib name while the
    // ELF interpreter still names /lib64 (notably on Arch's merged /usr).
    let interpreter = match std::env::consts::ARCH {
        "x86_64" => "/lib64/ld-linux-x86-64.so.2",
        "aarch64" => "/lib/ld-linux-aarch64.so.1",
        architecture => bail!("managed Linux runtime does not support {architecture}"),
    };
    paths.insert(PathBuf::from(interpreter));
    // find_executable canonicalizes the selected path, but bare "sh" spawns
    // still need the name that PATH resolves inside the sandbox.
    for directory in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let alias = directory.join("sh");
        if alias.is_absolute()
            && fs::canonicalize(&alias)
                .as_ref()
                .is_ok_and(|resolved| resolved == &shell)
        {
            paths.insert(alias);
        }
    }
    for executable in [std::env::current_exe()?, rustc.to_path_buf(), shell] {
        let output = Command::new("ldd")
            .arg(&executable)
            .output()
            .with_context(|| format!("inspecting runtime libraries of {}", executable.display()))?;
        ensure!(
            output.status.success(),
            "ldd {} failed: {}",
            executable.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in String::from_utf8(output.stdout)?.lines() {
            let library = line
                .split_once(" => ")
                .map_or(line.trim(), |(_, path)| path)
                .split_whitespace()
                .next()
                .unwrap_or("");
            ensure!(
                !line.contains(" => not found"),
                "missing runtime dependency of {}: {line}",
                executable.display()
            );
            if library.starts_with('/') {
                let path = PathBuf::from(library);
                paths.insert(
                    if path.components().any(|part| part == Component::ParentDir) {
                        fs::canonicalize(path)?
                    } else {
                        path
                    },
                );
            }
        }
    }
    // The host supplies glibc and the compiler's ubiquitous zlib and GCC
    // unwind runtimes. Key other host dependencies, including the shell.
    let mut dependencies = BTreeMap::new();
    for path in &paths {
        let requested_name = path
            .file_name()
            .context("host runtime library has no filename")?
            .to_string_lossy();
        // Match the SONAME that ldd resolved, not the canonical file name:
        // libz.so.1 commonly points at a patch-versioned libz.so.1.2.x.
        if matches!(requested_name.as_ref(), "libz.so.1" | "libgcc_s.so.1") {
            continue;
        }
        let resolved = fs::canonicalize(path)?;
        if resolved.starts_with(&store.root) || dependencies.contains_key(&resolved) {
            continue;
        }
        let name = resolved
            .file_name()
            .context("host runtime library has no filename")?
            .to_string_lossy();
        if matches!(
            name.as_ref(),
            "libc.so.6"
                | "libm.so.6"
                | "libdl.so.2"
                | "librt.so.1"
                | "libpthread.so.0"
                | "libutil.so.1"
                | "ld-linux-x86-64.so.2"
                | "ld-linux-aarch64.so.1"
        ) {
            continue;
        }
        dependencies.insert(
            resolved.clone(),
            (name.into_owned(), sha256_file(&resolved)?),
        );
    }
    let identity = sha256_hex(&serde_json::to_vec(
        &dependencies.into_values().collect::<Vec<_>>(),
    )?);
    Ok((paths.into_iter().collect(), identity))
}

impl LinuxSandbox {
    /// Construct a sandbox command; the caller supplies arguments and environment.
    ///
    /// Grants must be existing absolute paths. Symlinked grant roots retain both
    /// their requested and canonical names. Interior source symlinks are preserved,
    /// but do not implicitly grant their targets. Runtime directories are not
    /// source inputs and do not receive source exclusions.
    ///
    /// The caller must keep grants stable until spawn, pass only keyed runtime
    /// dependencies, and avoid inheriting host directory or socket descriptors.
    /// This does not defend against concurrent changes by another host process
    /// running as the same user. Construction and sandbox setup fail closed.
    pub fn command(
        &self,
        program: &str,
        workspace_root: &Path,
        reads: &[&Path],
        writes: &[&Path],
    ) -> Result<Command> {
        ensure!(
            self.executable.is_absolute(),
            "sandbox helper executable must be an absolute path"
        );
        let workspace = Grant::new(workspace_root)?;
        ensure!(
            workspace.source.is_dir(),
            "workspace root must be a directory"
        );
        let runtime = self
            .runtime_paths
            .iter()
            .map(|path| Grant::new(path))
            .collect::<Result<Vec<_>>>()?;
        let reads = reads
            .iter()
            .map(|path| Grant::new(path))
            .collect::<Result<Vec<_>>>()?;
        let writes = writes
            .iter()
            .map(|path| Grant::new(path))
            .collect::<Result<Vec<_>>>()?;
        for grant in &writes {
            ensure!(
                grant.source.is_dir(),
                "writable grant must be a directory: {}",
                grant.source.display()
            );
        }

        let mut mounts = BTreeMap::new();
        for grant in &runtime {
            for destination in grant.destinations() {
                // A runtime parent already exposes this symlink and its target is
                // mounted separately. Binding through it again can fail.
                if destination != grant.source
                    && runtime
                        .iter()
                        .any(|parent| destination.starts_with(&parent.source))
                {
                    continue;
                }
                mounts.insert(destination, Mount::ReadOnly(grant.source.clone()));
            }
        }
        let mut source_roots = BTreeMap::new();
        for grant in &reads {
            for destination in grant.destinations() {
                source_roots.insert(destination, &grant.source);
            }
        }
        for (destination, source) in source_roots {
            if source.is_dir() {
                // A nested source root has its own top-level exclusions. Remove
                // the broader projection's children before replacing that view.
                mounts.retain(|path, _| !path.starts_with(&destination));
                source_mounts(source, &destination, true, &mut mounts)?;
            } else {
                mounts.insert(destination, Mount::ReadOnly(source.clone()));
            }
        }
        for grant in &writes {
            for destination in grant.destinations() {
                mounts.insert(destination, Mount::Writable(grant.source.clone()));
            }
        }

        // A separately granted descendant must not reintroduce an excluded input.
        // Writes are deliberate action outputs, and may live under workspace target.
        for root in std::iter::once(&workspace).chain(reads.iter().filter(|r| r.source.is_dir())) {
            for root in root.destinations() {
                for grant in runtime.iter().chain(&reads) {
                    for destination in grant.destinations() {
                        ensure!(
                            !excluded_descendant(&root, &destination),
                            "read grant is an unhashed source exclusion: {}",
                            destination.display()
                        );
                    }
                }
            }
        }

        let mut command = Command::new(&self.executable);
        command.arg(SANDBOX_FLAG);
        // Empty ancestors allow getcwd without granting the workspace's contents.
        for destination in workspace.destinations() {
            command.arg("--dir").arg(destination);
        }
        // Path ordering puts parents before children, including writable children
        // of read-only runtime/store mounts. No shell parsing or UTF-8 conversion.
        let mut projections = Vec::new();
        for (destination, mount) in mounts {
            match mount {
                Mount::ReadOnly(source) => {
                    command.arg("--ro-bind").arg(source).arg(destination);
                }
                Mount::Writable(source) => {
                    command.arg("--bind").arg(source).arg(destination);
                }
                Mount::Projection => {
                    command.arg("--tmpfs").arg(&destination);
                    projections.push(destination);
                }
                Mount::Symlink(target) => {
                    command.arg("--symlink").arg(target).arg(destination);
                }
            }
        }
        for projection in projections {
            command.arg("--remount-ro").arg(projection);
        }
        command.arg("--").arg(program);
        Ok(command)
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_sandbox_invocation(_argv: &[OsString]) -> Result<()> {
    bail!("Linux sandboxing requires Linux")
}

#[cfg(target_os = "linux")]
pub fn run_sandbox_invocation(argv: &[OsString]) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    let plan = parse_sandbox_args(argv)?;
    let initial_ppid = unsafe { libc::getppid() };
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let saved_cwd = std::env::current_dir().context("reading working directory before sandbox")?;

    // Detach from any controlling terminal unless the caller already placed us
    // in an isolated process group (e.g. cancellable compiler races).
    if unsafe { libc::getpgrp() } != unsafe { libc::getpid() } {
        let rc = unsafe { libc::setsid() };
        ensure!(
            rc != -1,
            "setsid failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS;
    if unsafe { libc::unshare(flags) } != 0 {
        let error = std::io::Error::last_os_error();
        bail!(
            "unshare(user|mount|net|ipc|uts) failed: {error} \
             (on Ubuntu 24.04+, unprivileged user namespaces must be allowed)"
        );
    }
    // Best-effort cgroup namespace isolation, matching bwrap --unshare-cgroup-try.
    let _ = unsafe { libc::unshare(libc::CLONE_NEWCGROUP) };

    write_id_maps(uid, gid)?;

    let hostname = c"corgi";
    if unsafe { libc::sethostname(hostname.as_ptr(), hostname.to_bytes().len()) } != 0 {
        bail!("sethostname failed: {}", std::io::Error::last_os_error());
    }

    // Isolate mount propagation before creating the staging root.
    mount_raw(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )
    .context("making root mount tree private")?;

    // Mount our empty root tmpfs on /sys inside the private mount namespace.
    // Grant::new rejects /sys so mounting over it never shadows any bind source
    // and leaves zero directories on the host filesystem even on SIGKILL.
    let stage_root = Path::new("/sys");
    mount_raw(
        Some(c"tmpfs"),
        stage_root,
        Some(c"tmpfs"),
        0,
        Some(c"mode=0755"),
    )
    .context("mounting sandbox root tmpfs")?;

    // Fresh /tmp
    let tmp_dir = in_root(stage_root, Path::new("/tmp"))?;
    fs::create_dir_all(&tmp_dir)?;
    mount_raw(
        Some(c"tmpfs"),
        &tmp_dir,
        Some(c"tmpfs"),
        0,
        Some(c"mode=1777"),
    )
    .context("mounting sandbox /tmp")?;

    // Minimal /dev
    let dev_dir = in_root(stage_root, Path::new("/dev"))?;
    fs::create_dir_all(&dev_dir)?;
    mount_raw(
        Some(c"tmpfs"),
        &dev_dir,
        Some(c"tmpfs"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some(c"mode=0755"),
    )
    .context("mounting sandbox /dev")?;
    for device in ["null", "zero", "full", "random", "urandom"] {
        let source = Path::new("/dev").join(device);
        let destination = dev_dir.join(device);
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&destination)
            .with_context(|| format!("creating device mountpoint {}", destination.display()))?;
        mount_raw(
            Some(path_to_cstring(&source)?.as_c_str()),
            &destination,
            None,
            libc::MS_BIND,
            None,
        )
        .with_context(|| format!("binding /dev/{device}"))?;
    }
    let shm_dir = dev_dir.join("shm");
    fs::create_dir_all(&shm_dir)?;
    fs::set_permissions(&shm_dir, fs::Permissions::from_mode(0o1777))?;
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        std::os::unix::fs::symlink(target, dev_dir.join(link))
            .with_context(|| format!("creating /dev/{link} symlink"))?;
    }

    // Bind host /proc recursively so /proc/self/{exe,fd} work both on bare
    // Linux and inside container runtimes with masked /proc paths.
    let proc_dir = in_root(stage_root, Path::new("/proc"))?;
    fs::create_dir_all(&proc_dir)?;
    mount_raw(
        Some(c"/proc"),
        &proc_dir,
        None,
        libc::MS_BIND | libc::MS_REC,
        None,
    )
    .context("binding /proc")?;

    // Apply all planned filesystem operations in parent-before-child order.
    for operation in &plan.operations {
        match operation {
            MountOp::Dir(destination) => {
                let target = in_root(stage_root, destination)?;
                if !target.is_dir() {
                    fs::create_dir_all(&target).with_context(|| {
                        format!("creating sandbox directory {}", destination.display())
                    })?;
                }
            }
            MountOp::Tmpfs(destination) => {
                let target = in_root(stage_root, destination)?;
                if !target.is_dir() {
                    fs::create_dir_all(&target).with_context(|| {
                        format!("creating projection directory {}", destination.display())
                    })?;
                }
                mount_raw(
                    Some(c"tmpfs"),
                    &target,
                    Some(c"tmpfs"),
                    0,
                    Some(c"mode=0755"),
                )
                .with_context(|| {
                    format!("mounting projection tmpfs at {}", destination.display())
                })?;
            }
            MountOp::Symlink {
                target: link_target,
                destination,
            } => {
                let dest_in_root = in_root(stage_root, destination)?;
                if let Some(parent) = dest_in_root.parent() {
                    if !parent.is_dir() {
                        fs::create_dir_all(parent)?;
                    }
                }
                std::os::unix::fs::symlink(link_target, &dest_in_root).with_context(|| {
                    format!(
                        "creating symlink {} -> {}",
                        destination.display(),
                        link_target.display()
                    )
                })?;
            }
            MountOp::Bind {
                source,
                destination,
                readonly,
            } => {
                let target = in_root(stage_root, destination)?;
                let is_dir = fs::metadata(source)
                    .with_context(|| format!("stat sandbox mount source {}", source.display()))?
                    .is_dir();
                let source_c = CString::new(source.as_os_str().as_bytes())
                    .context("mount source contains interior NUL")?;
                if is_dir {
                    if !target.is_dir() {
                        fs::create_dir_all(&target).with_context(|| {
                            format!("creating mountpoint directory {}", destination.display())
                        })?;
                    }
                    mount_raw(
                        Some(source_c.as_c_str()),
                        &target,
                        None,
                        libc::MS_BIND | libc::MS_REC,
                        None,
                    )
                    .with_context(|| {
                        format!(
                            "bind-mounting directory {} -> {}",
                            source.display(),
                            destination.display()
                        )
                    })?;
                } else {
                    if target.symlink_metadata().is_err() {
                        if let Some(parent) = target.parent() {
                            if !parent.is_dir() {
                                fs::create_dir_all(parent)?;
                            }
                        }
                        fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .open(&target)
                            .with_context(|| {
                                format!("creating file mountpoint {}", destination.display())
                            })?;
                    }
                    mount_raw(
                        Some(source_c.as_c_str()),
                        &target,
                        None,
                        libc::MS_BIND,
                        None,
                    )
                    .with_context(|| {
                        format!(
                            "bind-mounting file {} -> {}",
                            source.display(),
                            destination.display()
                        )
                    })?;
                }
                if *readonly {
                    remount_readonly(&target, true).with_context(|| {
                        format!("remounting {} read-only", destination.display())
                    })?;
                }
            }
            MountOp::RemountRo(destination) => {
                let target = in_root(stage_root, destination)?;
                remount_readonly(&target, false).with_context(|| {
                    format!("remounting projection {} read-only", destination.display())
                })?;
            }
        }
    }

    // Seal the sandbox root tmpfs itself read-only before chrooting into it.
    remount_readonly(stage_root, false).context("remounting sandbox root read-only")?;

    let root_c = CString::new(stage_root.as_os_str().as_bytes())?;
    if unsafe { libc::chroot(root_c.as_ptr()) } != 0 {
        bail!("chroot failed: {}", std::io::Error::last_os_error());
    }
    if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
        bail!(
            "chdir(\"/\") after chroot failed: {}",
            std::io::Error::last_os_error()
        );
    }
    std::env::set_current_dir(&saved_cwd).with_context(|| {
        format!(
            "entering working directory {} inside sandbox",
            saved_cwd.display()
        )
    })?;

    close_leaked_directory_and_socket_fds()?;
    drop_all_capabilities()?;

    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        bail!(
            "prctl(PR_SET_PDEATHSIG) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe { libc::getppid() } != initial_ppid {
        std::process::exit(1);
    }

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        bail!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    install_seccomp_filter()?;

    // Retry `ETXTBSY` briefly: on Linux, a concurrent thread in the parent
    // Corgi process can `fork()` while a freshly built/staged executable's
    // write fd is still open before that sibling child's `exec()` closes
    // `O_CLOEXEC` descriptors.
    let mut delay = std::time::Duration::from_millis(5);
    for attempt in 0..10 {
        let error = Command::new(&plan.program).args(&plan.program_args).exec();
        if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 {
            std::thread::sleep(delay);
            delay = (delay * 2).min(std::time::Duration::from_millis(100));
            continue;
        }
        return Err(error).with_context(|| {
            format!(
                "executing sandboxed program {}",
                Path::new(&plan.program).display()
            )
        });
    }
    unreachable!()
}

#[cfg(target_os = "linux")]
fn path_to_cstring(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes()).context("path contains interior NUL")
}

#[cfg(target_os = "linux")]
enum MountOp {
    Dir(PathBuf),
    Tmpfs(PathBuf),
    Symlink {
        target: PathBuf,
        destination: PathBuf,
    },
    Bind {
        source: PathBuf,
        destination: PathBuf,
        readonly: bool,
    },
    RemountRo(PathBuf),
}

#[cfg(target_os = "linux")]
struct SandboxPlan {
    operations: Vec<MountOp>,
    program: OsString,
    program_args: Vec<OsString>,
}

#[cfg(target_os = "linux")]
fn parse_sandbox_args(argv: &[OsString]) -> Result<SandboxPlan> {
    let mut index = 2;
    let mut operations = Vec::new();
    while index < argv.len() {
        let flag = argv[index].as_os_str();
        if flag == "--" {
            index += 1;
            break;
        }
        let next = |idx: &mut usize, name: &str| -> Result<PathBuf> {
            *idx += 1;
            argv.get(*idx)
                .map(PathBuf::from)
                .with_context(|| format!("missing argument for {name}"))
        };
        match flag.to_str() {
            Some("--dir") => {
                let dst = next(&mut index, "--dir")?;
                operations.push(MountOp::Dir(dst));
            }
            Some("--tmpfs") => {
                let dst = next(&mut index, "--tmpfs")?;
                operations.push(MountOp::Tmpfs(dst));
            }
            Some("--remount-ro") => {
                let dst = next(&mut index, "--remount-ro")?;
                operations.push(MountOp::RemountRo(dst));
            }
            Some("--symlink") => {
                let target = next(&mut index, "--symlink")?;
                let destination = next(&mut index, "--symlink")?;
                operations.push(MountOp::Symlink {
                    target,
                    destination,
                });
            }
            Some("--ro-bind") => {
                let source = next(&mut index, "--ro-bind")?;
                let destination = next(&mut index, "--ro-bind")?;
                operations.push(MountOp::Bind {
                    source,
                    destination,
                    readonly: true,
                });
            }
            Some("--bind") => {
                let source = next(&mut index, "--bind")?;
                let destination = next(&mut index, "--bind")?;
                operations.push(MountOp::Bind {
                    source,
                    destination,
                    readonly: false,
                });
            }
            _ => bail!("unknown Linux sandbox flag: {}", Path::new(flag).display()),
        }
        index += 1;
    }
    let program = argv
        .get(index)
        .cloned()
        .context("missing program after `--` in Linux sandbox invocation")?;
    let program_args = argv[index + 1..].to_vec();
    Ok(SandboxPlan {
        operations,
        program,
        program_args,
    })
}

#[cfg(target_os = "linux")]
fn in_root(stage_root: &Path, destination: &Path) -> Result<PathBuf> {
    let relative = destination.strip_prefix("/").with_context(|| {
        format!(
            "sandbox destination must be absolute: {}",
            destination.display()
        )
    })?;
    Ok(stage_root.join(relative))
}

#[cfg(target_os = "linux")]
fn write_id_maps(uid: libc::uid_t, gid: libc::gid_t) -> Result<()> {
    match fs::write("/proc/self/setgroups", "deny") {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("writing /proc/self/setgroups"),
    }
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))
        .context("writing /proc/self/uid_map")?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))
        .context("writing /proc/self/gid_map")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_raw(
    source: Option<&std::ffi::CStr>,
    target: &Path,
    fstype: Option<&std::ffi::CStr>,
    flags: libc::c_ulong,
    data: Option<&std::ffi::CStr>,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let target_c = CString::new(target.as_os_str().as_bytes())
        .context("mount target contains interior NUL")?;
    let rc = unsafe {
        libc::mount(
            source.map_or(std::ptr::null(), |s| s.as_ptr()),
            target_c.as_ptr(),
            fstype.map_or(std::ptr::null(), |f| f.as_ptr()),
            flags,
            data.map_or(std::ptr::null(), |d| d.as_ptr().cast()),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn preserved_mount_flags(path: &Path) -> Result<libc::c_ulong> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // ST_RELATIME is not exported on all libc targets (e.g. musl), but its ABI
    // value on Linux statvfs is always 4096.
    const ST_RELATIME: libc::c_ulong = 4096;

    let path_c =
        CString::new(path.as_os_str().as_bytes()).context("statvfs path contains interior NUL")?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path_c.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs({})", path.display()));
    }
    let mut flags: libc::c_ulong = 0;
    for (st_bit, ms_bit) in [
        (libc::ST_RDONLY, libc::MS_RDONLY),
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (ST_RELATIME, libc::MS_RELATIME),
    ] {
        if stat.f_flag & st_bit != 0 {
            flags |= ms_bit;
        }
    }
    Ok(flags)
}

#[cfg(target_os = "linux")]
fn remount_readonly(path: &Path, is_bind: bool) -> Result<()> {
    let mut flags = preserved_mount_flags(path)? | libc::MS_REMOUNT | libc::MS_RDONLY;
    if is_bind {
        flags |= libc::MS_BIND;
    }
    mount_raw(None, path, None, flags, None)
}

/// Close any open directory or socket descriptors inherited above stderr.
///
/// Leaving an outside directory descriptor open would allow escaping `chroot`
/// via `fchdir`, while jobserver pipes and redirected output files stay intact.
#[cfg(target_os = "linux")]
fn close_leaked_directory_and_socket_fds() -> Result<()> {
    let mut open_fds = Vec::new();
    for entry in fs::read_dir("/proc/self/fd").context("listing /proc/self/fd")? {
        let entry = entry?;
        if let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        {
            if fd > 2 {
                open_fds.push(fd);
            }
        }
    }
    for fd in open_fds {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut stat) } != 0 {
            // The /proc/self/fd directory descriptor itself is already closed.
            continue;
        }
        let kind = stat.st_mode & libc::S_IFMT;
        if kind == libc::S_IFDIR || kind == libc::S_IFSOCK {
            unsafe {
                libc::close(fd);
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drop_all_capabilities() -> Result<()> {
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    for cap in 0..=63 {
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(error).with_context(|| format!("dropping bounding capability {cap}"));
        }
    }
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(error).context("clearing ambient capabilities");
        }
    }

    let mut header = CapUserHeader {
        version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
        pid: 0,
    };
    let data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("clearing process capabilities");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_seccomp_filter() -> Result<()> {
    let mut filter = seccomp_program()?;
    let program = libc::sock_fprog {
        len: u16::try_from(filter.len()).context("seccomp filter too long")?,
        filter: filter.as_mut_ptr(),
    };
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program,
            0,
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("installing seccomp filter");
    }
    Ok(())
}

struct Grant {
    source: PathBuf,
    requested: PathBuf,
}

impl Grant {
    fn new(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir)),
            "sandbox grants must be absolute without '..': {}",
            path.display()
        );
        let source = fs::canonicalize(path)
            .with_context(|| format!("resolving sandbox grant {}", path.display()))?;
        for name in [path, source.as_path()] {
            ensure!(
                !matches!(
                    name.to_str(),
                    Some("/" | "/nix" | "/nix/store" | "/run" | "/etc" | "/tmp")
                ) && !name.starts_with("/dev")
                    && !name.starts_with("/proc")
                    && !name.starts_with("/sys"),
                "sandbox grant is too broad or overlaps a private filesystem: {}",
                name.display()
            );
        }
        let metadata = fs::metadata(&source)?;
        ensure!(
            metadata.is_dir() || metadata.is_file(),
            "sandbox grants must be regular files or directories: {}",
            path.display()
        );
        Ok(Self {
            source,
            requested: path.components().collect(),
        })
    }

    fn destinations(&self) -> Vec<PathBuf> {
        if self.source == self.requested {
            vec![self.source.clone()]
        } else {
            vec![self.source.clone(), self.requested.clone()]
        }
    }
}

enum Mount {
    ReadOnly(PathBuf),
    Writable(PathBuf),
    Projection,
    Symlink(PathBuf),
}

/// Project only directories containing exclusions; unaffected subtrees stay single mounts.
fn source_mounts(
    source: &Path,
    destination: &Path,
    top_level: bool,
    mounts: &mut BTreeMap<PathBuf, Mount>,
) -> Result<bool> {
    let mut children = BTreeMap::new();
    let mut projected = false;
    for entry in fs::read_dir(source)
        .with_context(|| format!("reading sandbox source directory {}", source.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" || (top_level && (name == "target" || name == "Cargo.lock")) {
            projected = true;
            continue;
        }
        let child_destination = destination.join(name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            projected |= source_mounts(&entry.path(), &child_destination, false, &mut children)?;
        } else if file_type.is_symlink() {
            children.insert(
                child_destination,
                Mount::Symlink(fs::read_link(entry.path())?),
            );
        } else if file_type.is_file() {
            children.insert(child_destination, Mount::ReadOnly(entry.path()));
        } else {
            bail!(
                "special file in sandbox source input: {}",
                entry.path().display()
            );
        }
    }
    if projected {
        mounts.insert(destination.to_path_buf(), Mount::Projection);
        mounts.extend(children);
    } else {
        mounts.insert(
            destination.to_path_buf(),
            Mount::ReadOnly(source.to_path_buf()),
        );
    }
    Ok(projected)
}

fn excluded_descendant(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut components = relative.components();
    let Some(first) = components.next() else {
        return false;
    };
    first.as_os_str() == "target"
        || first.as_os_str() == "Cargo.lock"
        || first.as_os_str() == ".git"
        || components.any(|component| component.as_os_str() == ".git")
}

/// Block host/VM sockets, alternate I/O escape routes, and chroot/mount/namespace escapes.
#[cfg(target_os = "linux")]
fn seccomp_program() -> Result<Vec<libc::sock_filter>> {
    ensure!(
        cfg!(target_endian = "little"),
        "Linux sandbox seccomp requires a little-endian architecture"
    );
    let architecture = match std::env::consts::ARCH {
        "x86_64" => 0xc000_003e,
        "aarch64" => 0xc000_00b7,
        architecture => bail!("Linux sandbox seccomp does not support {architecture}"),
    };
    let statement = |code: u16, k| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let equal = |k, jt, jf| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let load = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
    let ret = (libc::BPF_RET | libc::BPF_K) as u16;
    let deny = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut filter = vec![
        statement(load, 4), // seccomp_data.arch
        equal(architecture, 1, 0),
        statement(ret, libc::SECCOMP_RET_KILL_PROCESS),
        statement(load, 0), // seccomp_data.nr
    ];
    // x32 shares the x86_64 audit architecture but has a separate syscall ABI.
    if std::env::consts::ARCH == "x86_64" {
        filter.push(libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        filter.push(statement(ret, libc::SECCOMP_RET_KILL_PROCESS));
    }
    for syscall in [
        libc::SYS_socket,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_chroot,
        libc::SYS_pivot_root,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_open_by_handle_at,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
    ] {
        filter.push(equal(syscall as u32, 0, 1));
        filter.push(statement(ret, deny));
    }
    filter.extend([
        // Deny clone(CLONE_NEWUSER) while allowing normal fork/pthread_create.
        equal(libc::SYS_clone as u32, 0, 4),
        statement(load, 16), // low word of seccomp_data.args[0] (clone flags)
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: libc::CLONE_NEWUSER as u32,
        },
        statement(ret, deny),
        statement(ret, libc::SECCOMP_RET_ALLOW),
        equal(libc::SYS_socketpair as u32, 0, 3),
        statement(load, 16), // low word of seccomp_data.args[0] on supported little-endian hosts
        equal(libc::AF_UNIX as u32, 1, 0),
        statement(ret, deny),
        statement(ret, libc::SECCOMP_RET_ALLOW),
    ]);
    Ok(filter)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn fresh_filesystem_and_required_isolation() -> Result<()> {
        let fixture = Fixture::new()?;
        let workspace = fixture.directory("workspace")?;
        let command = fixture
            .sandbox()
            .command("compiler with spaces", &workspace, &[], &[])?;
        let arguments = arguments(&command);
        assert_eq!(arguments.first(), Some(&OsString::from(SANDBOX_FLAG)));
        assert!(contains(
            &arguments,
            &["--dir".as_ref(), workspace.as_os_str()]
        ));
        assert!(!arguments.contains(&OsString::from("--ro-bind")));
        assert_eq!(
            arguments.last(),
            Some(&OsString::from("compiler with spaces"))
        );
        Ok(())
    }

    #[test]
    fn source_exclusions_are_absent_including_nested_git_and_symlinks() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.directory("source with spaces")?;
        fs::write(source.join("Cargo.toml"), "manifest")?;
        fs::write(source.join("Cargo.lock"), "unhashed")?;
        fixture.directory("source with spaces/target")?;
        fixture.directory("source with spaces/.git")?;
        fixture.directory("source with spaces/nested/.git")?;
        fs::write(source.join("nested/target"), "hashed nested file")?;
        fs::write(source.join("nested/Cargo.lock"), "hashed nested lock")?;
        symlink("Cargo.toml", source.join("manifest link"))?;
        let command = fixture
            .sandbox()
            .command("rustc", &source, &[&source], &[])?;
        let arguments = arguments(&command);
        for excluded in [".git", "target", "Cargo.lock", "nested/.git"] {
            assert!(!arguments.contains(&source.join(excluded).into_os_string()));
        }
        for included in ["Cargo.toml", "nested/target", "nested/Cargo.lock"] {
            assert!(arguments.contains(&source.join(included).into_os_string()));
        }
        assert!(contains(
            &arguments,
            &[
                "--symlink".as_ref(),
                "Cargo.toml".as_ref(),
                source.join("manifest link").as_os_str(),
            ]
        ));
        assert!(contains(
            &arguments,
            &["--remount-ro".as_ref(), source.as_os_str()]
        ));
        Ok(())
    }

    #[test]
    fn excluded_symlink_is_not_followed_or_granted() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.directory("source")?;
        let outside = fixture.directory("outside")?;
        symlink(&outside, source.join(".git"))?;
        let command = fixture
            .sandbox()
            .command("rustc", &source, &[&source], &[])?;
        let arguments = arguments(&command);
        assert!(!arguments.contains(&outside.into_os_string()));
        assert!(!arguments.contains(&source.join(".git").into_os_string()));
        Ok(())
    }

    #[test]
    fn nested_source_roots_keep_exclusions_independent_of_grant_order() -> Result<()> {
        let fixture = Fixture::new()?;
        let workspace = fixture.directory("workspace")?;
        let nested = fixture.directory("workspace/nested")?;
        fixture.directory("workspace/nested/.git")?;
        fs::write(nested.join("Cargo.lock"), "unhashed for nested root")?;
        fs::write(nested.join("source.rs"), "hashed")?;
        for reads in [
            [workspace.as_path(), nested.as_path()],
            [&nested, &workspace],
        ] {
            let command = fixture
                .sandbox()
                .command("rustc", &workspace, &reads, &[])?;
            let arguments = arguments(&command);
            assert!(contains(
                &arguments,
                &["--tmpfs".as_ref(), nested.as_os_str()]
            ));
            assert!(!arguments.contains(&nested.join("Cargo.lock").into_os_string()));
        }
        Ok(())
    }

    #[test]
    fn unaffected_subtrees_use_one_bind_and_interior_symlinks_do_not_grant_targets() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.directory("source")?;
        let subtree = fixture.directory("source/subtree")?;
        let outside = fixture.directory("outside")?;
        fs::write(source.join("Cargo.lock"), "excluded")?;
        fs::write(subtree.join("source.rs"), "hashed")?;
        symlink(&outside, subtree.join("outside"))?;
        let command = fixture
            .sandbox()
            .command("rustc", &source, &[&source], &[])?;
        let arguments = arguments(&command);
        assert!(contains(
            &arguments,
            &[
                "--ro-bind".as_ref(),
                subtree.as_os_str(),
                subtree.as_os_str()
            ]
        ));
        assert!(!arguments.contains(&subtree.join("source.rs").into_os_string()));
        assert!(!arguments.contains(&outside.into_os_string()));
        Ok(())
    }

    #[test]
    fn runtime_is_not_projected_and_nested_writes_follow_parent_reads() -> Result<()> {
        let fixture = Fixture::new()?;
        let runtime = fixture.directory("runtime")?;
        fs::write(runtime.join("Cargo.lock"), "runtime lock")?;
        fixture.directory("runtime/.git")?;
        let writable = fixture.directory("runtime/action")?;
        let workspace = fixture.directory("workspace")?;
        let sandbox = LinuxSandbox {
            runtime_paths: vec![runtime.clone()],
            ..fixture.sandbox()
        };
        let command = sandbox.command("rustc", &workspace, &[], &[&writable])?;
        let arguments = arguments(&command);
        assert!(contains(
            &arguments,
            &[
                "--ro-bind".as_ref(),
                runtime.as_os_str(),
                runtime.as_os_str(),
            ]
        ));
        assert!(contains(
            &arguments,
            &[
                "--bind".as_ref(),
                writable.as_os_str(),
                writable.as_os_str(),
            ]
        ));
        assert!(
            arguments.iter().position(|arg| arg == "--ro-bind")
                < arguments.iter().position(|arg| arg == "--bind")
        );
        Ok(())
    }

    #[test]
    fn grant_aliases_keep_original_and_canonical_names() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.directory("real source")?;
        let alias = fixture.0.join("alias");
        symlink(&source, &alias)?;
        let command = fixture.sandbox().command("rustc", &alias, &[&alias], &[])?;
        let arguments = arguments(&command);
        for destination in [&source, &alias] {
            assert!(contains(
                &arguments,
                &[
                    "--ro-bind".as_ref(),
                    source.as_os_str(),
                    destination.as_os_str(),
                ]
            ));
        }
        Ok(())
    }

    #[test]
    fn malformed_missing_and_overbroad_grants_fail_closed() -> Result<()> {
        let fixture = Fixture::new()?;
        let workspace = fixture.directory("workspace")?;
        for path in [
            PathBuf::from("relative"),
            workspace.join("missing"),
            PathBuf::from("/"),
            PathBuf::from("/etc"),
            PathBuf::from("/tmp"),
            workspace.join("../workspace"),
        ] {
            assert!(fixture
                .sandbox()
                .command("rustc", &workspace, &[&path], &[])
                .is_err());
        }
        let file = workspace.join("file");
        fs::write(&file, "")?;
        assert!(fixture
            .sandbox()
            .command("rustc", &workspace, &[], &[&file])
            .is_err());
        Ok(())
    }

    #[test]
    fn explicit_reads_cannot_restore_source_exclusions() -> Result<()> {
        let fixture = Fixture::new()?;
        let workspace = fixture.directory("workspace")?;
        let target = fixture.directory("workspace/target")?;
        fs::write(target.join("unhashed"), "")?;
        assert!(fixture
            .sandbox()
            .command("rustc", &workspace, &[&target], &[])
            .is_err());
        Ok(())
    }

    #[test]
    fn filter_denies_host_socket_and_alternate_syscall_routes() -> Result<()> {
        let filter = seccomp_program()?;
        let architecture = if std::env::consts::ARCH == "x86_64" {
            0xc000_003e
        } else {
            0xc000_00b7
        };
        for syscall in [
            libc::SYS_socket,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_open_by_handle_at,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_mount_setattr,
        ] {
            assert_eq!(
                evaluate(&filter, architecture, syscall as u32, 0),
                libc::SECCOMP_RET_ERRNO | libc::EPERM as u32,
                "syscall {syscall} should be denied"
            );
        }
        assert_eq!(
            evaluate(
                &filter,
                architecture,
                libc::SYS_clone as u32,
                libc::CLONE_NEWUSER as u32
            ),
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
        );
        assert_eq!(
            evaluate(
                &filter,
                architecture,
                libc::SYS_clone as u32,
                libc::SIGCHLD as u32
            ),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(
                &filter,
                architecture,
                libc::SYS_socketpair as u32,
                libc::AF_UNIX as u32
            ),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(
                &filter,
                architecture,
                libc::SYS_socketpair as u32,
                libc::AF_INET as u32
            ),
            libc::SECCOMP_RET_ERRNO | libc::EPERM as u32
        );
        assert_eq!(
            evaluate(&filter, architecture, libc::SYS_execve as u32, 0),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&filter, 0x4000_0003, libc::SYS_execve as u32, 0),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        if std::env::consts::ARCH == "x86_64" {
            assert_eq!(
                evaluate(
                    &filter,
                    architecture,
                    0x4000_0000 | libc::SYS_socket as u32,
                    0
                ),
                libc::SECCOMP_RET_KILL_PROCESS
            );
        }
        Ok(())
    }

    fn evaluate(
        filter: &[libc::sock_filter],
        architecture: u32,
        syscall: u32,
        argument: u32,
    ) -> u32 {
        let mut accumulator = 0;
        let mut position = 0;
        loop {
            let instruction = &filter[position];
            match instruction.code as u32 {
                code if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS => {
                    accumulator = match instruction.k {
                        0 => syscall,
                        4 => architecture,
                        16 => argument,
                        _ => panic!("unknown load"),
                    };
                }
                code if code == libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K => {
                    position += if accumulator == instruction.k {
                        instruction.jt
                    } else {
                        instruction.jf
                    } as usize;
                }
                code if code == libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K => {
                    position += if accumulator & instruction.k != 0 {
                        instruction.jt
                    } else {
                        instruction.jf
                    } as usize;
                }
                code if code == libc::BPF_RET | libc::BPF_K => return instruction.k,
                _ => panic!("unknown instruction"),
            }
            position += 1;
        }
    }

    fn arguments(command: &Command) -> Vec<OsString> {
        command.get_args().map(OsString::from).collect()
    }

    fn contains(arguments: &[OsString], sequence: &[&std::ffi::OsStr]) -> bool {
        arguments
            .windows(sequence.len())
            .any(|window| window.iter().zip(sequence).all(|(a, b)| a == b))
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Result<Self> {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let directory = std::env::temp_dir().join(format!(
                "corgi-linux-sandbox-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&directory)?;
            Ok(Self(fs::canonicalize(directory)?))
        }

        fn directory(&self, name: &str) -> Result<PathBuf> {
            let directory = self.0.join(name);
            fs::create_dir_all(&directory)?;
            Ok(directory)
        }

        fn sandbox(&self) -> LinuxSandbox {
            LinuxSandbox {
                executable: PathBuf::from("/corgi"),
                runtime_paths: Vec::new(),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove sandbox fixture");
        }
    }
}
