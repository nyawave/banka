use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use anyhow::{Context, Result};
use windows_sys::Win32::Foundation::{HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_CHANGE_NOTIFY_NAME, SE_CREATE_SYMBOLIC_LINK_NAME, SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation, TokenPrivileges,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_LIMIT_INFORMATION, JobObjectBasicLimitInformation,
    JobObjectBasicUIRestrictions, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy,
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessFontDisablePolicy,
    ProcessImageLoadPolicy, SetProcessMitigationPolicy,
};

use super::Allowed;

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn enter_job(ui: bool) -> io::Result<()> {
    // SAFETY: valid structures of the sizes given; the job is new and ours. It lives on after its
    // handle is closed, as long as there is a process in it.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = OwnedHandle::from_raw_handle(job);
        let limits = JOBOBJECT_BASIC_LIMIT_INFORMATION {
            LimitFlags: JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            ActiveProcessLimit: 1,
            ..Default::default()
        };
        let set = |class, data: *const core::ffi::c_void, len: usize| {
            check(SetInformationJobObject(job.as_raw_handle(), class, data, len as u32))
        };
        set(JobObjectBasicLimitInformation, (&raw const limits).cast(), size_of_val(&limits))?;
        let ui_limits = JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
        if ui {
            set(JobObjectBasicUIRestrictions, (&raw const ui_limits).cast(), size_of_val(&ui_limits))?;
        }
        check(AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()))
    }
}

fn set_policy(policy: PROCESS_MITIGATION_POLICY, flags: u32) -> io::Result<()> {
    // SAFETY: valid pointer and size.
    check(unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of_val(&flags)) })
}

struct Token(OwnedHandle);

impl Token {
    fn open(access: u32) -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: valid out pointer; the handle is new and ours.
        unsafe {
            check(OpenProcessToken(GetCurrentProcess(), access, &mut token))?;
            Ok(Self(OwnedHandle::from_raw_handle(token)))
        }
    }

    fn is_elevated(&self) -> io::Result<bool> {
        let (mut e, mut len) = (TOKEN_ELEVATION::default(), 0);
        let size = size_of_val(&e) as u32;
        // SAFETY: valid structure of the size given.
        check(unsafe {
            let h = self.0.as_raw_handle();
            GetTokenInformation(h, TokenElevation, (&raw mut e).cast(), size, &mut len)
        })?;
        Ok(e.TokenIsElevated != 0)
    }
}

fn drop_privileges() -> io::Result<()> {
    let token = Token::open(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
    let h = token.0.as_raw_handle();
    let mut keep = [LUID::default(); 2];
    for (id, name) in keep.iter_mut().zip([SE_CHANGE_NOTIFY_NAME, SE_CREATE_SYMBOLIC_LINK_NAME]) {
        // SAFETY: a string that ends with a zero, and a valid out pointer.
        check(unsafe { LookupPrivilegeValueW(null(), name, id) })?;
    }
    let mut buf = [0u32; 1024];
    let mut len = 0;
    // SAFETY: the buffer is as long as we say. On success, it holds the structure with as many
    // entries as its first number says.
    unsafe {
        let size = size_of_val(&buf) as u32;
        check(GetTokenInformation(h, TokenPrivileges, buf.as_mut_ptr().cast(), size, &mut len))?;
        let all = buf.as_mut_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = (*all).PrivilegeCount as usize;
        let list: *mut LUID_AND_ATTRIBUTES = (&raw mut (*all).Privileges).cast();
        for p in std::slice::from_raw_parts_mut(list, count) {
            if !keep.iter().any(|k| (k.LowPart, k.HighPart) == (p.Luid.LowPart, p.Luid.HighPart)) {
                p.Attributes = SE_PRIVILEGE_REMOVED;
            }
        }
        check(AdjustTokenPrivileges(h, 0, all, 0, null_mut(), null_mut()))
    }
}

pub fn apply(_: &Allowed) -> Result<()> {
    // SAFETY: plain call.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    drop_privileges().context("cannot give up privileges")?;
    // Some programs do not let those they start leave their own job. One inside of that cannot
    // restrict access to the desktop.
    if let Err(e) = enter_job(true) {
        tracing::warn!("cannot restrict access to the desktop: {e}");
        enter_job(false).context("cannot enter a job")?;
    }
    for (policy, flags, name) in [
        (ProcessChildProcessPolicy, 1, "child processes"),
        (ProcessExtensionPointDisablePolicy, 1, "extension points"),
        (ProcessFontDisablePolicy, 1, "fonts"),
        (ProcessImageLoadPolicy, 7, "libraries"),
    ] {
        if let Err(e) = set_policy(policy, flags) {
            tracing::warn!("cannot restrict {name}: {e}");
        }
    }
    Ok(())
}

pub fn seal() {
    // No memory that is writable and executable, now or later. Server 2022 needs that itself while it
    // sets up a virtual machine.
    if let Err(e) = set_policy(ProcessDynamicCodePolicy, 1) {
        tracing::warn!("cannot restrict dynamic code: {e}");
    }
}

pub fn report() -> (Option<bool>, &'static str, String) {
    match Token::open(TOKEN_QUERY).and_then(|t| t.is_elevated()) {
        Ok(true) => (
            None,
            "Privileges",
            "this terminal runs as administrator, which banka does not need; use an ordinary one".into(),
        ),
        _ => (Some(true), "Privileges", "those of an ordinary user".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    #[ignore]
    fn confined() {
        let start = || Command::new(std::env::current_exe().unwrap()).arg("--list").output();
        start().unwrap();
        apply(&Allowed::default()).unwrap();
        seal();
        start().unwrap_err();
        std::thread::spawn(|| std::fs::write("NUL", "x").unwrap()).join().unwrap();
        std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert_ne!(banka_os::random::<16>(), banka_os::random::<16>());
    }

    #[test]
    fn confinement_works() {
        let mut c = Command::new(std::env::current_exe().unwrap());
        let o = c.args(["--exact", "confine::imp::tests::confined", "--ignored"]).output().unwrap();
        let text = String::from_utf8_lossy(&o.stdout);
        assert!(o.status.success() && text.contains("1 passed"), "{text}");
    }
}
