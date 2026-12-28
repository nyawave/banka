use std::io;
use std::ptr::null;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR, ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
    ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR, ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
    ERROR_WINHTTP_UNHANDLED_SCRIPT_TYPE, ERROR_WINHTTP_UNRECOGNIZED_SCHEME, WINHTTP_ACCESS_TYPE_NAMED_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP, WINHTTP_AUTO_DETECT_TYPE_DNS_A,
    WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO, WinHttpCloseHandle,
    WinHttpGetIEProxyConfigForCurrentUser, WinHttpGetProxyForUrl, WinHttpOpen, WinHttpSetTimeouts,
};
use windows_sys::core::PWSTR;

use crate::SystemProxy;

const TIMEOUT: i32 = 3000;

fn take(s: PWSTR) -> Option<String> {
    if s.is_null() {
        return None;
    }
    // SAFETY: a string that ends with a zero, which is ours and not used after this.
    let text = unsafe {
        let text = crate::from_wide(s);
        GlobalFree(s.cast());
        text
    };
    Some(text.trim().to_owned()).filter(|t| !t.is_empty())
}

fn failure() -> io::Error {
    let e = io::Error::last_os_error();
    let text = match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT | ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR) => {
            "it cannot be downloaded"
        }
        Some(ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT | ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR) => {
            "it does not work"
        }
        Some(ERROR_WINHTTP_UNRECOGNIZED_SCHEME | ERROR_WINHTTP_UNHANDLED_SCRIPT_TYPE) => {
            "only scripts on web servers are supported"
        }
        Some(code) if (12000..13000).contains(&code) => return io::Error::other(format!("error {code}")),
        _ => return e,
    };
    io::Error::other(text)
}

struct Session(*mut core::ffi::c_void);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: opened by `ask`, and closed once.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn ask(script: Option<&str>) -> io::Result<SystemProxy> {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let agent = wide("banka");
    // SAFETY: a string that ends with a zero.
    let session = unsafe { WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_NO_PROXY, null(), null(), 0) };
    if session.is_null() {
        return Err(failure());
    }
    let session = Session(session);
    // SAFETY: a valid session.
    unsafe { WinHttpSetTimeouts(session.0, TIMEOUT, TIMEOUT, TIMEOUT, TIMEOUT) };
    let address = script.map(wide);
    let mut options = match &address {
        Some(a) => WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: WINHTTP_AUTOPROXY_CONFIG_URL,
            lpszAutoConfigUrl: a.as_ptr(),
            ..Default::default()
        },
        None => WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: WINHTTP_AUTOPROXY_AUTO_DETECT,
            dwAutoDetectFlags: WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A,
            ..Default::default()
        },
    };
    let mut proxy_for = |url: &str| {
        let mut info = WINHTTP_PROXY_INFO::default();
        // SAFETY: strings that end with a zero, and structures that outlive the call.
        if unsafe { WinHttpGetProxyForUrl(session.0, wide(url).as_ptr(), &mut options, &mut info) } == 0 {
            return Err(failure());
        }
        let (proxy, _) = (take(info.lpszProxy), take(info.lpszProxyBypass));
        let proxy = proxy.filter(|_| info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY);
        Ok(SystemProxy::parse(&proxy.unwrap_or_default(), ""))
    };
    let private = (16..32).map(|n| format!("172.{n}.*"));
    let private = private.chain(["<local>", "10.*", "192.168.*"].map(Into::into));
    Ok(SystemProxy {
        https: proxy_for("https://example.com/")?.https,
        http: proxy_for("http://example.com/")?.http,
        exceptions: private.collect(),
        ..Default::default()
    })
}

pub fn system_proxy() -> SystemProxy {
    let mut c = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    // SAFETY: valid out pointer.
    if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut c) } == 0 {
        return SystemProxy::default();
    }
    let (script, proxy, exceptions) = (take(c.lpszAutoConfigUrl), take(c.lpszProxy), take(c.lpszProxyBypass));
    let mut problem = None;
    if let Some(script) = script {
        match ask(Some(&script)) {
            Ok(p) => return SystemProxy { script: Some(script), ..p },
            Err(e) => problem = Some(format!("cannot use the proxy script {script}: {e}")),
        }
    }
    match proxy {
        Some(p) => SystemProxy { problem, ..SystemProxy::parse(&p, &exceptions.unwrap_or_default()) },
        None if c.fAutoDetect != 0 && problem.is_none() => match ask(None) {
            Ok(p) => SystemProxy { script: Some("announced by the network".into()), ..p },
            Err(_) => SystemProxy::default(),
        },
        None => SystemProxy { problem, ..Default::default() },
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::process::Command;
    use std::time::Instant;

    use super::*;

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn set(name: &str, kind: &str, value: &str) {
        let r = Command::new("reg").args(["add", KEY, "/v", name, "/t", kind, "/d", value, "/f"]).output();
        assert!(r.unwrap().status.success());
    }

    fn detect() -> SystemProxy {
        let start = Instant::now();
        let p = system_proxy();
        println!("{p:?} after {:?}", start.elapsed());
        p
    }

    fn serve_script(script: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/proxy.pac", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let _ = s.read(&mut [0; 4096]);
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig";
                let len = script.len();
                let _ = write!(s, "{head}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{script}");
            }
        });
        url
    }

    #[test]
    #[ignore = "changes the proxy settings of this user"]
    fn settings_of_the_user() {
        let first = detect();
        assert_eq!((first.http, first.https), (None, None));
        set("ProxyServer", "REG_SZ", "proxy.corp:8080");
        set("ProxyOverride", "REG_SZ", "*.corp;<local>");
        assert_eq!(detect().http, None);
        set("ProxyEnable", "REG_DWORD", "1");
        let p = detect();
        assert_eq!(p.https.as_deref(), Some("http://proxy.corp:8080"));
        assert_eq!(p.exceptions, ["*.corp", "<local>"]);

        let script = "function FindProxyForURL(url, host) { \
            if (dnsDomainIs(host, 'example.com')) return url.substring(0, 6) == 'https:' ? \
            'PROXY secure.corp:81; DIRECT' : 'PROXY plain.corp:80'; return 'DIRECT'; }";
        set("AutoConfigURL", "REG_SZ", &serve_script(script));
        let p = detect();
        assert_eq!(p.http.as_deref(), Some("http://plain.corp:80"));
        assert_eq!(p.https.as_deref(), Some("http://secure.corp:81"));
        assert!(p.script.is_some() && p.problem.is_none());
        assert!(crate::is_proxy_exception(&p.exceptions, "172.20.1.1", 443));

        set("AutoConfigURL", "REG_SZ", &serve_script("this is nonsense("));
        assert!(detect().problem.is_some());
        set("AutoConfigURL", "REG_SZ", "http://127.0.0.1:9/proxy.pac");
        let p = detect();
        assert!(p.problem.is_some());
        assert_eq!(p.https.as_deref(), Some("http://proxy.corp:8080"));

        set("ProxyEnable", "REG_DWORD", "0");
        for name in ["AutoConfigURL", "ProxyServer", "ProxyOverride"] {
            Command::new("reg").args(["delete", KEY, "/v", name, "/f"]).output().unwrap();
        }
    }
}
