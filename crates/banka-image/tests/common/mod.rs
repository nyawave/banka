#![allow(dead_code, reason = "not every test uses every helper")]

use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub fn tool(name: &str, args: &[&dyn AsRef<std::ffi::OsStr>]) -> Option<(bool, String)> {
    let mut command = Command::new(name);
    for a in args {
        command.arg(a);
    }
    match command.env("LC_ALL", "C").output() {
        Ok(o) => {
            let text = [o.stdout, o.stderr].concat();
            Some((o.status.success(), String::from_utf8_lossy(&text).into_owned()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: {name} is not installed");
            None
        }
        Err(e) => panic!("cannot run {name}: {e}"),
    }
}

pub struct Mount(PathBuf);

impl Mount {
    pub fn new(image: &Path, at: &Path, options: &str) -> Option<Self> {
        std::fs::create_dir_all(at).unwrap();
        let (ok, text) = tool("mount", &[&"-o", &format!("loop,{options}"), &image, &at])?;
        if !ok {
            eprintln!("skipped: cannot mount: {text}");
            return None;
        }
        Some(Self(at.to_owned()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let status = Command::new("umount").arg(&self.0).status();
        if !std::thread::panicking() {
            assert!(status.unwrap().success());
        }
    }
}
