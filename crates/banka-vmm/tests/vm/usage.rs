use std::time::Duration;

#[cfg(unix)]
mod imp {
    use super::Duration;

    pub fn cpu() -> Duration {
        // SAFETY: integers, for which zeroes are fine.
        let mut u: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: valid out pointer.
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
        let of = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
        of(u.ru_utime) + of(u.ru_stime)
    }

    pub fn memory() -> u64 {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        statm.split(' ').nth(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 4096
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    use super::Duration;

    pub fn cpu() -> Duration {
        let mut t = [FILETIME::default(); 4];
        let [created, ended, kernel, user] = &mut t;
        // SAFETY: valid out pointers.
        unsafe { GetProcessTimes(GetCurrentProcess(), created, ended, kernel, user) };
        let of = |t: FILETIME| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
        Duration::from_nanos((of(t[2]) + of(t[3])) * 100)
    }

    pub fn limit_memory(bytes: u64) -> std::io::Result<()> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = bytes as usize;
        let len = size_of_val(&limits) as u32;
        // SAFETY: valid structure of that size; the job stays open.
        let ok = unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            let info = (&raw const limits).cast();
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, info, len) != 0
                && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
        };
        if ok { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    pub fn memory() -> u64 {
        let mut m = PROCESS_MEMORY_COUNTERS::default();
        // SAFETY: valid out pointer of that size.
        unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, size_of_val(&m) as u32) };
        m.PagefileUsage as u64
    }
}

#[cfg(windows)]
pub use imp::limit_memory;
pub use imp::{cpu, memory};
