use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::net::Shutdown;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

use anyhow::{Context, Result, bail, ensure};
use banka_os::FileLock;
use banka_os::socket::{self, Stream};
use banka_proto::{Packed, Request, Response, Stat, pack, read_message, read_report};

use crate::ctl;
use crate::paths::Paths;
use crate::sandbox::{self, Spec};
use crate::sys::{self, Event, Signals};
use crate::ui;
use crate::util::{hex, random};

const BUFFER: usize = 256 << 10;

fn guest_path(path: &Path, workdir: Option<&str>) -> Result<String> {
    let s = path.to_str().context("path is not valid UTF-8")?;
    let s = if s.is_empty() { "." } else { s };
    if s.starts_with('/') || s == "~" || s.starts_with("~/") {
        return Ok(s.to_owned());
    }
    Ok(format!("{}/{s}", workdir.unwrap_or("~")))
}

fn report(r: &Packed) -> Result<()> {
    const SHOWN: usize = 10;
    let show = |list: &[String], what: &str| {
        list.iter().take(SHOWN).for_each(|t| ui::warn(format!("{what} {}", ui::printable(t))));
        if list.len() > SHOWN {
            ui::warn(format!("{what} {} more", list.len() - SHOWN));
        }
    };
    show(&r.skipped, "skipped a socket, pipe or device:");
    show(&r.failed, "cannot read");
    ensure!(r.failed.is_empty(), "the copy is not complete");
    Ok(())
}

struct Upload(Stream);

impl Write for Upload {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if socket::is_readable(&self.0) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn to_guest(paths: &Paths, name: &str, workdir: Option<&str>, from: &Path, to: &Path) -> Result<()> {
    let (place, real) =
        source(from, &shared(paths)?).with_context(|| format!("cannot read {}", from.display()))?;
    let to = guest_path(to, workdir)?;
    let stat: Stat = read_message(&mut ctl::guest(paths, name, Request::Stat { path: to.clone() })?)
        .context("the sandbox has stopped")?;
    let (dir, file) = if stat.is_dir {
        (to, PathBuf::from(from.file_name().unwrap_or(&real)))
    } else {
        ensure!(!to.ends_with('/'), "there is no directory {to} in the sandbox");
        let (dir, file) = to.rsplit_once('/').context("bad path")?;
        (if dir.is_empty() { "/".into() } else { dir.to_owned() }, PathBuf::from(file))
    };
    let mut conn = ctl::guest(paths, name, Request::Unpack { dir })?;
    let sent =
        pack(BufWriter::with_capacity(BUFFER, Upload(conn.try_clone()?)), &place.path().join(&real), &file)
            .and_then(|(mut out, packed)| out.flush().map(|()| packed));
    let _ = conn.shutdown(Shutdown::Write);
    match read_message(&mut conn).context("the sandbox has stopped")? {
        Response::Ok => report(&sent.with_context(|| format!("cannot copy {}", from.display()))?),
        Response::Error { message } => bail!("{}", ui::printable(&message)),
    }
}

struct TempDir(PathBuf);

fn make_writable(dir: &Path) {
    let _ = sys::make_writable(dir);
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            make_writable(&e.path());
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            make_writable(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn move_to(from: &Path, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(from)?.is_dir() {
        return sys::move_dir(from, to);
    }
    banka_os::patiently(|| fs::rename(from, to))
}

/// A sandbox can move and replace what is shared with it at any time, even while we are at work.
/// What is open stays the same.
struct Place(Vec<(File, PathBuf)>);

impl Place {
    fn new(path: &Path, shares: &[PathBuf]) -> Result<Self> {
        let mut place = Self(Vec::new());
        place.walk(&std::path::absolute(path)?, shares, &mut 0)?;
        ensure!(!place.0.is_empty(), "bad path {}", path.display());
        Ok(place)
    }

    fn path(&self) -> &Path {
        self.0.last().map_or(Path::new(""), |(_, path)| path)
    }

    fn walk(&mut self, path: &Path, shares: &[PathBuf], links: &mut u32) -> Result<()> {
        let mut root = PathBuf::new();
        for c in path.components() {
            match c {
                Component::Prefix(_) => root.push(c),
                Component::RootDir => {
                    root.push(c);
                    self.0 = Vec::from_iter(sys::hold(&root)?);
                }
                Component::CurDir => {}
                Component::ParentDir if self.0.len() > 1 => drop(self.0.pop()),
                Component::ParentDir => {}
                Component::Normal(name) => {
                    let at = self.path().join(name);
                    let held = sys::hold(&at)
                        .with_context(|| format!("cannot use the directory {}", path.display()))?;
                    match held {
                        Some(dir) => self.0.push(dir),
                        None => {
                            let target = self.follow(name, shares, links)?;
                            self.walk(&target, shares, links)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn follow(&self, name: &OsStr, shares: &[PathBuf], links: &mut u32) -> Result<PathBuf> {
        const MAX_LINKS: u32 = 40;
        let dir = banka_os::canonicalize(self.path())?;
        let shown = dir.join(name);
        ensure!(
            !shares.iter().any(|s| dir.starts_with(s)),
            "{} is a symbolic link that a sandbox may have put there; name what it leads to instead",
            shown.display()
        );
        *links += 1;
        ensure!(*links <= MAX_LINKS, "too many symbolic links at {}", shown.display());
        Ok(dir.join(fs::read_link(self.path().join(name))?))
    }
}

fn shared(paths: &Paths) -> Result<Vec<PathBuf>> {
    let specs = sandbox::names(paths)?.into_iter().filter_map(|n| Spec::load(paths, &n).ok());
    Ok(specs.flat_map(|s| s.shares).map(|s| s.path).collect())
}

fn workshop(paths: &Paths) -> Result<FileLock> {
    let lock = paths.run.join("copy.lock");
    if let Ok(Some(_alone)) = FileLock::try_acquire(&lock, true) {
        for e in fs::read_dir(&paths.run)?.flatten() {
            if e.path().is_dir() && e.file_name().as_encoded_bytes().starts_with(b"copy-") {
                drop(TempDir(e.path()));
            }
        }
    }
    Ok(FileLock::acquire(&lock, false)?)
}

fn source(path: &Path, shares: &[PathBuf]) -> Result<(Place, OsString)> {
    let mut path = match path.file_name() {
        Some(_) => std::path::absolute(path)?,
        None => banka_os::canonicalize(path)?,
    };
    let mut links = 0;
    loop {
        let name = path.file_name().context("cannot copy the root directory")?.to_owned();
        let dir = Place::new(path.parent().context("cannot copy the root directory")?, shares)?;
        if !fs::symlink_metadata(dir.path().join(&name))?.is_symlink() {
            return Ok((dir, name));
        }
        path = dir.follow(&name, shares, &mut links)?;
    }
}

/// Never writes through a link: only what we have just created ourselves is written to.
fn copy_tree(from: &Path, to: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_symlink() {
        return sys::copy_link(from, to);
    }
    sys::make_writable(from)?;
    if meta.is_dir() {
        fs::create_dir(to)?;
        let (_file, to) = sys::hold(to)?.ok_or(io::ErrorKind::NotADirectory)?;
        for e in fs::read_dir(from)? {
            let e = e?;
            copy_tree(&e.path(), &to.join(e.file_name()))?;
        }
        let _ = banka_os::open_dir(&to).and_then(|d| d.set_modified(meta.modified()?));
        return if cfg!(unix) { fs::set_permissions(&to, meta.permissions()) } else { Ok(()) };
    }
    let mut out = File::options().write(true).create_new(true).open(to)?;
    out.set_permissions(meta.permissions())?;
    io::copy(&mut File::open(from)?, &mut out)?;
    out.set_modified(meta.modified()?)
}

fn put(from: &Path, dir: &Path, name: &OsStr) -> io::Result<()> {
    let to = dir.join(name);
    // On Windows a file would keep the permissions of the private directory it comes from.
    if cfg!(unix) {
        match move_to(from, &to) {
            Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
            r => return r,
        }
    }
    let tmp = dir.join(format!(".banka-{}", hex(&random::<8>())));
    let result = copy_tree(from, &tmp).and_then(|()| move_to(&tmp, &to));
    if result.is_err() {
        let _ = fs::remove_file(&tmp).or_else(|_| fs::remove_dir_all(&tmp));
    }
    result
}

pub fn from_guest(paths: &Paths, name: &str, workdir: Option<&str>, from: &Path, to: &Path) -> Result<()> {
    let from = guest_path(from, workdir)?;
    let target = if to.is_dir() {
        let base = Path::new(&from).file_name().filter(|n| *n != "~");
        to.join(base.context("the copy needs a name; add one to the destination")?)
    } else {
        to.to_owned()
    };
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let place = Place::new(parent, &shared(paths)?)?;
    let file = target.file_name().context("the copy needs a name; add one to the destination")?;
    ensure!(!place.path().join(file).is_dir(), "{} exists", target.display());
    let _lock = workshop(paths)?;
    let conn = ctl::guest(paths, name, Request::Pack { path: from.clone(), name: "x".into() })?;

    let caught = Arc::new(AtomicU8::new(0));
    let signals = {
        let (caught, conn) = (caught.clone(), conn.try_clone()?);
        Signals::handle(move |sig| {
            if let Event::Signal(sig) = sig {
                caught.store(sig, Relaxed);
                socket::hang_up(&conn);
            }
        })?
    };
    let result: Result<Packed> = (|| {
        // The guest decides what is in the archive, and it could change the destination meanwhile
        // if that is shared. So unpack where no sandbox has access.
        let tmp = TempDir(paths.run.join(format!("copy-{}", hex(&random::<8>()))));
        fs::create_dir(&tmp.0).with_context(|| format!("cannot write to {}", paths.run.display()))?;
        let mut tar = tar::Archive::new(BufReader::with_capacity(BUFFER, conn));
        let links = sys::unpack(&mut tar, &tmp.0).with_context(|| format!("cannot copy {from}"))?;
        let mut packed = read_report(tar.into_inner()).context("the sandbox has stopped")?;
        let missing = links.into_iter().map(|l| format!("{l}: Windows does not let us create this link"));
        packed.failed.extend(missing);
        let got = fs::canonicalize(&tmp.0)?.join("x");
        if packed.skipped.is_empty() || fs::symlink_metadata(&got).is_ok() {
            if let Some(e) = packed.failed.iter().find_map(|f| f.strip_prefix("x: ")) {
                bail!("cannot copy {from}: {}", ui::printable(e));
            }
            put(&got, place.path(), file).with_context(|| format!("cannot create {}", target.display()))?;
        }
        Ok(packed)
    })();
    drop(signals);
    let sig = caught.load(Relaxed);
    if sig != 0 && result.is_err() {
        sys::die_of(sig);
    }
    let mut packed = result?;
    ensure!(!packed.skipped.iter().any(|n| n == "x"), "{from} is a socket, pipe or device");
    for name in packed.skipped.iter_mut().chain(&mut packed.failed) {
        *name = format!("{from}{}", name.strip_prefix('x').unwrap_or(name));
    }
    report(&packed)?;
    if let Ok(link) = fs::read_link(place.path().join(file)) {
        ui::warn(format!(
            "{} is a symbolic link to {}, which means a file on this computer now",
            target.display(),
            ui::printable(&link.to_string_lossy())
        ));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, SystemTime};

    use banka_proto::{write_message, write_report};

    use super::*;

    struct Home {
        dir: PathBuf,
        paths: Paths,
    }

    impl Home {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("banka-copy-{}", hex(&random::<8>())));
            for d in ["shop/out", ".ssh", "data/run", "data/sandboxes"] {
                fs::create_dir_all(dir.join(d)).unwrap();
            }
            let dir = fs::canonicalize(dir).unwrap();
            fs::write(dir.join(".ssh/authorized_keys"), "mine").unwrap();
            Self { paths: Paths::in_dirs(&dir, &dir.join("data")), dir }
        }

        fn shares(&self) -> Vec<PathBuf> {
            vec![self.dir.join("shop")]
        }

        fn guest(&self, evil: impl FnOnce() + Send + 'static) -> JoinHandle<()> {
            let listener = socket::Listener::bind(&self.paths.socket("box")).unwrap();
            thread::spawn(move || {
                let mut s = listener.accept().unwrap();
                let _: ctl::Ctl = read_message(&mut s).unwrap();
                write_message(&mut s, &Response::Ok).unwrap();
                let mut tar = tar::Builder::new(Vec::new());
                for (name, text) in [("x", "first"), ("authorized_keys", "evil")] {
                    let mut h = tar::Header::new_gnu();
                    h.set_size(text.len() as u64);
                    h.set_mode(0o640);
                    tar.append_data(&mut h, name, text.as_bytes()).unwrap();
                }
                let data = tar.into_inner().unwrap();
                s.write_all(&data[..1024]).unwrap();
                thread::sleep(Duration::from_millis(100));
                evil();
                s.write_all(&data[1024..]).unwrap();
                write_report(&mut s, &Packed::default()).unwrap();
            })
        }

        fn keys(&self) -> Vec<String> {
            let entries = fs::read_dir(self.dir.join(".ssh")).unwrap();
            entries.map(|e| fs::read_to_string(e.unwrap().path()).unwrap()).collect()
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = fs::read_dir(dir).unwrap();
        let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn a_guest_cannot_redirect_a_copy() {
        let h = Home::new();
        let (shop, ssh) = (h.dir.join("shop"), h.dir.join(".ssh"));
        let guest = h.guest({
            let (shop, ssh) = (shop.clone(), ssh.clone());
            move || {
                assert_eq!(names(&shop.join("out")), [""; 0], "the guest sees what is being unpacked");
                fs::rename(shop.join("out"), shop.join("away")).unwrap();
                symlink(ssh, shop.join("out")).unwrap();
            }
        });
        fs::create_dir(h.paths.run.join("copy-killed")).unwrap();
        from_guest(&h.paths, "box", None, Path::new("/tmp/report"), &shop.join("out")).unwrap();
        guest.join().unwrap();
        assert_eq!(h.keys(), ["mine"]);
        assert_eq!(names(&shop.join("away")), ["report"]);
        assert_eq!(fs::read(shop.join("away/report")).unwrap(), b"first");
        assert_eq!(names(&h.paths.run), ["box.sock", "copy.lock"]);
    }

    #[test]
    fn links_in_shares_are_not_followed() {
        let h = Home::new();
        let shares = h.shares();
        let shop = &shares[0];
        symlink("../.ssh", shop.join("dist")).unwrap();
        symlink("shop/dist", h.dir.join("mine")).unwrap();
        symlink("shop", h.dir.join("project")).unwrap();
        symlink(".ssh/authorized_keys", h.dir.join("key")).unwrap();
        symlink("../.ssh/authorized_keys", shop.join("notes")).unwrap();
        symlink("loop", h.dir.join("loop")).unwrap();
        let at = |p: &str| Place::new(&h.dir.join(p), &shares).map(|p| fs::canonicalize(p.path()).unwrap());
        for bad in
            ["shop/dist", "mine", "project/dist", "shop/out/../dist", "loop", "shop/none", "shop/notes"]
        {
            assert!(at(bad).is_err(), "{bad}");
        }
        assert_eq!(at("project/out").unwrap(), shop.join("out"));
        assert_eq!(at("project/..").unwrap(), h.dir);

        let from = |p: &str| {
            let (dir, name) = source(&h.dir.join(p), &shares)?;
            fs::canonicalize(dir.path().join(name)).map_err(anyhow::Error::from)
        };
        assert!(from("shop/notes").is_err() && from("project/dist/authorized_keys").is_err());
        assert_eq!(from("key").unwrap(), h.dir.join(".ssh/authorized_keys"));
        assert_eq!(from("shop/..").unwrap(), h.dir);
        assert!(from("loop").is_err());
    }

    #[test]
    fn copies_are_complete() {
        let h = Home::new();
        let (from, to) = (h.dir.join("from"), h.dir.join("shop/to"));
        fs::create_dir_all(from.join("locked")).unwrap();
        fs::write(from.join("run.sh"), "text").unwrap();
        fs::write(from.join("locked/secret"), "s").unwrap();
        symlink("/nowhere", from.join("link")).unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1 << 30);
        File::open(from.join("run.sh")).unwrap().set_modified(old).unwrap();
        for (path, mode) in [("run.sh", 0o750), ("locked/secret", 0o400), ("locked", 0o500), ("", 0o555)] {
            fs::set_permissions(from.join(path), fs::Permissions::from_mode(mode)).unwrap();
        }
        copy_tree(&from, &to).unwrap();
        let mode = |p: &str| fs::symlink_metadata(to.join(p)).unwrap().mode() & 0o777;
        assert_eq!(["", "run.sh", "locked", "locked/secret"].map(mode), [0o555, 0o750, 0o500, 0o400]);
        assert_eq!(fs::read(to.join("locked/secret")).unwrap(), b"s");
        assert_eq!(fs::read_link(to.join("link")).unwrap(), Path::new("/nowhere"));
        assert_eq!(fs::metadata(to.join("run.sh")).unwrap().modified().unwrap(), old);

        move_to(&to, &h.dir.join("shop/moved")).unwrap();
        assert_eq!(fs::metadata(h.dir.join("shop/moved")).unwrap().mode() & 0o777, 0o555);
        make_writable(&h.dir);
    }

    #[test]
    fn another_disk() {
        let h = Home::new();
        let other = Path::new("/dev/shm").join(format!("banka-copy-{}", hex(&random::<8>())));
        if fs::create_dir(&other).is_err() {
            return;
        }
        let _other = TempDir(other.clone());
        fs::write(other.join("x"), "new").unwrap();
        fs::create_dir(other.join("dir")).unwrap();
        fs::write(other.join("dir/file"), "f").unwrap();
        fs::set_permissions(other.join("dir"), fs::Permissions::from_mode(0o750)).unwrap();
        let out = h.dir.join("shop/out");
        symlink("../../.ssh/authorized_keys", out.join("report")).unwrap();
        put(&other.join("x"), &out, OsStr::new("report")).unwrap();
        put(&other.join("dir"), &out, OsStr::new("d")).unwrap();
        assert_eq!(h.keys(), ["mine"]);
        assert_eq!(names(&out), ["d", "report"]);
        assert_eq!(fs::read(out.join("report")).unwrap(), b"new");
        assert_eq!(fs::metadata(out.join("d")).unwrap().mode() & 0o777, 0o750);
        assert!(put(&other.join("missing"), &out, OsStr::new("y")).is_err());
        assert_eq!(names(&out), ["d", "report"]);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn destinations_stay_where_they_are() {
        let dir = std::env::temp_dir().join(format!("banka-copy-{}", hex(&random::<8>())));
        for d in [r"shop\out", r"from\deep"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        let dir = fs::canonicalize(dir).unwrap();
        for f in ["f", "aux"] {
            fs::write(dir.join(r"from\deep").join(f), "text").unwrap();
        }
        let place = Place::new(&dir.join(r"shop\out"), &[]).unwrap();
        assert!(fs::rename(dir.join(r"shop\out"), dir.join(r"shop\away")).is_err());
        put(&dir.join("from"), place.path(), OsStr::new("got")).unwrap();
        fs::write(dir.join("f"), "new").unwrap();
        put(&dir.join("f"), place.path(), OsStr::new("f")).unwrap();
        put(&dir.join("f"), place.path(), OsStr::new("f")).unwrap();
        drop(place);
        fs::rename(dir.join(r"shop\out"), dir.join(r"shop\away")).unwrap();
        assert_eq!(fs::read(dir.join(r"shop\away\got\deep\f")).unwrap(), b"text");
        assert_eq!(fs::read_dir(dir.join(r"shop\away")).unwrap().count(), 2);
        assert!(Place::new(&dir.join("f"), &[]).is_err() && Place::new(&dir.join("none"), &[]).is_err());
        assert_eq!(fs::read_dir(dir.join(r"shop\away\got\deep")).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
