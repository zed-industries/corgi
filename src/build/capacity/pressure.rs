//! Limit new jobs using the operating system's view of memory.

#[cfg(target_os = "linux")]
pub(super) fn monitor(cpus: usize) -> impl FnMut(bool) -> Option<usize> {
    let mut peak = 0;
    move |idle| {
        let info = std::fs::read_to_string("/proc/meminfo").ok()?;
        limit(cpus, &mut peak, idle, &info)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn limit(cpus: usize, peak: &mut usize, idle: bool, info: &str) -> Option<usize> {
    let available = info.lines().find_map(|line| {
        line.strip_prefix("MemAvailable:")?
            .trim()
            .strip_suffix(" kB")?
            .parse::<usize>()
            .ok()
    })?;
    if idle || available > *peak {
        *peak = available;
    }

    // A burst can exhaust memory before the kernel reports stalls. In
    // concurrent rustc builds, 128 MiB per start still allowed thrashing
    // and 256 MiB delayed small jobs. This isn't a reservation or RSS cap.
    const START_KIB: usize = 192 * 1024;
    // Hold the burst ceiling even when cheap jobs finish: a wave of links
    // can follow. Running jobs already count against available memory, so
    // only tighten the ceiling once half the headroom has gone.
    let burst = *peak / START_KIB;
    let live = available / (START_KIB / 2);
    Some(burst.min(live).clamp(1, cpus))
}

#[cfg(target_os = "macos")]
pub(super) fn monitor(cpus: usize) -> impl FnMut(bool) -> Option<usize> {
    move |_| {
        // XNU reports the current Dispatch pressure flag, including the
        // effects of compression. Free pages alone don't capture that.
        let mut level = 0u32;
        let mut size = std::mem::size_of_val(&level);
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.memorystatus_vm_pressure_level".as_ptr(),
                (&mut level as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 {
            return None;
        }
        match level {
            1 => Some(cpus),
            2 => Some(cpus.div_ceil(2)),
            4 => Some(1),
            _ => None,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn monitor(_cpus: usize) -> impl FnMut(bool) -> Option<usize> {
    |_| None
}
