use std::fs;

use anyhow::Result;

use crate::creds::Provider;
use crate::creds::secrets::Secrets;
use crate::creds::store::Store;
use crate::paths::Paths;
use crate::util::{format_size, now};
use crate::{config, confine, kernel, ui};

pub fn run(paths: &Paths) -> Result<i32> {
    let mut failed = false;
    let mut line = |ok: Option<bool>, name: &str, text: String| {
        let mark = match ok {
            Some(true) => "ok  ",
            Some(false) => "FAIL",
            None => "note",
        };
        failed |= ok == Some(false);
        ui::print(&format!("{mark}  {name:<12}  {text}\n"));
    };
    let hypervisor = if cfg!(windows) { "Hypervisor" } else { "KVM" };
    match banka_vmm::check_hypervisor() {
        Ok(()) => line(Some(true), hypervisor, "available".into()),
        Err(e) => line(Some(false), hypervisor, format!("{e:#}")),
    }
    match kernel::find(paths) {
        Ok(p) => line(Some(true), "Kernel", format!("{} ({})", kernel::VERSION, p.display())),
        Err(e) => line(Some(false), "Kernel", format!("{e:#}")),
    }
    let (ok, name, text) = confine::report();
    line(ok, name, text);
    match config::Config::load(paths) {
        Ok(c) => {
            let text =
                format!("up to {} CPUs and {} of memory per sandbox", c.cpus(), format_size(c.memory()));
            line(Some(true), "Defaults", text);
        }
        Err(e) => line(Some(false), "Defaults", format!("{e:#}")),
    }
    for p in Provider::ALL {
        let text = match Store::find(p, paths) {
            Some((s, l)) => {
                let state = if l.expires_at() > now() { "valid" } else { "will be refreshed when needed" };
                format!("{}, {state} ({})", l.describe(), s.path.display())
            }
            None => format!("not logged in; run `banka login {p}`, which all sandboxes will use"),
        };
        line(None, &p.to_string(), text);
    }
    let secrets: Vec<String> = Secrets::load(paths)?.0.into_keys().collect();
    if !secrets.is_empty() {
        line(None, "Secrets", secrets.join(", "));
    }
    let proxy = banka_os::system_proxy();
    if let Some(problem) = proxy.problem {
        line(
            None,
            "Proxy",
            format!("the settings of the system name a script that does not work: {problem}"),
        );
    } else if let Some(url) = proxy.https.or(proxy.http) {
        line(None, "Proxy", format!("{url}, from the settings of the system"));
    }
    if fs::read_to_string("/proc/version").is_ok_and(|v| v.to_ascii_lowercase().contains("microsoft")) {
        line(None, "WSL", "keep projects in the Linux filesystem; /mnt/c is slow".into());
    }
    Ok(i32::from(failed))
}
