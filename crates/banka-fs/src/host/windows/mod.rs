mod dir;
mod file;
mod janitor;
mod link;
mod name;
mod nt;

use std::cell::Cell;
use std::ffi::{CStr, OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use windows_sys::Wdk::Storage::FileSystem::*;
use windows_sys::Wdk::System::SystemServices::{
    FILE_FS_DEVICE_INFORMATION, FILE_FS_FULL_SIZE_INFORMATION, FILE_REMOTE_DEVICE,
};
use windows_sys::Win32::Foundation::{FILETIME, STATUS_ACCESS_DENIED};
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::SystemServices::{
    FILE_SUPPORTS_BLOCK_REFCOUNTING, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};

use super::{Location, Res, SetTime, Stat, StatFs, Time};
use crate::linux::*;
use dir::{Dir, Volume, is_missing};
pub use dir::{Entries, Entry};
pub use file::File;
use file::{Key, Open};
use link::file_type;
use name::same_but_case;
pub use name::{Name, fold, fold_pattern};
use nt::{Failed, Handle, How, Info, What};

/// Files that the guest opened for reading need a [`File`], or their content would go with their
/// name.
pub const KEEPS_READERS: bool = true;

const UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const TICKS: i64 = 10_000_000;
/// What a file without a mode of its own has. Without the right to execute, no script from the
/// host would run, and none can be marked there.
const DEFAULT_MODE: u32 = 0o755;
/// Makes the inode number of a file that was found by a name with different case. The guest would
/// not rename `readme` to `README` if it knew that both are the same file. File ids of NTFS have
/// 48 bits for an index that never gets this large, and 16 for a counter.
const ALIAS: u64 = 1 << 47;

fn lock<T>(l: &Mutex<T>) -> MutexGuard<'_, T> {
    l.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct FileId {
    ino: u64,
    alias: bool,
}

/// Not a handle, which would be in the way of other programs, but a name in a directory and an id.
/// If the name leads to another id, the file has moved and is opened by its id.
pub struct Node {
    core: Arc<Core>,
    listed: OsString,
}

struct Core {
    volume: Arc<Volume>,
    id: FileId,
    body: Body,
}

enum Body {
    Dir(Arc<Dir>),
    Other(Mutex<Place>),
}

#[derive(Clone)]
struct Place {
    dir: Arc<Dir>,
    name: Arc<[u16]>,
}

pub struct Thread {
    bounce: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Recent {
    key: Key,
    info: Info,
    in_place: bool,
}

thread_local! {
    static RECENT: Cell<Option<Recent>> = const { Cell::new(None) };
}

fn forget_info() {
    RECENT.set(None);
}

impl Thread {
    pub fn new() -> Self {
        Self { bounce: Vec::new() }
    }

    pub fn begin(&mut self) {
        forget_info();
    }
}

/// Whether a request that failed deserves another attempt. Virus scanners and indexers open files
/// for a moment after they have changed, and until then these cannot be replaced or even opened.
/// Linux programs do not expect that, so we wait.
pub fn try_again(error: i32, attempt: u32, changes: bool) -> bool {
    let most = if changes { 9 } else { 7 };
    if error != EBUSY || attempt >= most {
        return false;
    }
    std::thread::sleep(Duration::from_millis(1 << attempt));
    forget_info();
    true
}

pub fn owner() -> (u32, Vec<u32>) {
    (0, vec![0])
}

pub fn max_files() -> usize {
    usize::MAX
}

fn to_time(ticks: i64) -> Time {
    let t = if ticks <= 0 { 0 } else { ticks - UNIX_EPOCH };
    Time { sec: t.div_euclid(TICKS), nsec: t.rem_euclid(TICKS) as u32 * 100 }
}

fn to_ticks(t: SetTime) -> i64 {
    match t {
        SetTime::Keep => 0,
        SetTime::Now => {
            let mut now = FILETIME::default();
            // SAFETY: valid pointer.
            unsafe { GetSystemTimePreciseAsFileTime(&mut now) };
            (u64::from(now.dwHighDateTime) << 32 | u64::from(now.dwLowDateTime)) as i64
        }
        SetTime::To(t) => {
            let ticks = t.sec.saturating_mul(TICKS).saturating_add(i64::from(t.nsec / 100));
            ticks.saturating_add(UNIX_EPOCH).max(1)
        }
    }
}

fn is_sparse(info: &Info) -> bool {
    info.0.FileAttributes & FILE_ATTRIBUTE_SPARSE_FILE != 0
}

impl Info {
    fn file_type(&self) -> u32 {
        file_type(self.0.FileAttributes, self.tag())
    }

    fn to_stat(self, volume: &Volume, alias: bool) -> Stat {
        let i = &self.0;
        let kind = self.file_type();
        let mut mode =
            if i.LxFlags & LX_FILE_METADATA_HAS_MODE != 0 { i.LxMode & 0o7777 } else { DEFAULT_MODE };
        let (mut size, mut nlink) = (i.EndOfFile as u64, i.NumberOfLinks);
        match kind {
            S_IFLNK => mode = 0o777,
            S_IFDIR => (size, nlink) = (4096, nlink.min(1)),
            _ if i.FileAttributes & FILE_ATTRIBUTE_READONLY != 0 => mode &= !0o222,
            _ => {}
        }
        // Small files are stored elsewhere, compressed ones take less space, those in the cloud
        // none. Programs that copy only what is allocated must not find any of them empty.
        let mut allocated = i.AllocationSize as u64;
        if !is_sparse(&self) || self.tag() != 0 {
            allocated = allocated.max(size);
        }
        Stat {
            id: FileId { ino: self.id(), alias },
            dev: volume.serial,
            ino: if alias { self.id() ^ ALIAS } else { self.id() },
            mode: kind | mode,
            nlink,
            uid: 0,
            gid: 0,
            rdev: 0,
            size,
            blocks: allocated.div_ceil(512),
            blksize: 4096,
            atime: to_time(i.LastAccessTime),
            mtime: to_time(i.LastWriteTime),
            ctime: to_time(i.ChangeTime),
        }
    }
}

fn mode_ea(mode: u32) -> Vec<u8> {
    const NAME: &[u8] = b"$LXMOD";
    let mut ea = vec![0u8; 5];
    ea.push(NAME.len() as u8);
    ea.extend_from_slice(&4u16.to_le_bytes());
    ea.extend_from_slice(NAME);
    ea.push(0);
    ea.extend_from_slice(&mode.to_le_bytes());
    ea
}

fn new_mode(mode: u32) -> Vec<u8> {
    if mode & 0o7777 == DEFAULT_MODE { Vec::new() } else { mode_ea(mode) }
}

fn is_read_only(mode: u32) -> bool {
    mode & 0o222 == 0
}

fn io(errno: i32) -> std::io::Error {
    std::io::Error::other(match errno {
        ESTALE => "the file system cannot open files by their id".into(),
        e => format!("error {e}"),
    })
}

#[repr(C)]
#[derive(Default)]
struct FsAttributes {
    flags: u32,
    _max_name: i32,
    name_len: u32,
    name: [u16; 32],
}

impl Node {
    pub fn root(path: &Path) -> anyhow::Result<(Self, Stat)> {
        let shown = path.display();
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let [letter, colon, ..] = wide[..] else { bail!("{shown} is not a full path") };
        let letter = u8::try_from(letter).unwrap_or(0).to_ascii_lowercase();
        ensure!(
            letter.is_ascii_lowercase() && colon == u16::from(b':'),
            "cannot share {shown}: only folders on local drives with a letter can be shared"
        );
        let look = How::existing(0);
        let open = |wide: &[u16]| {
            let nt: Vec<u16> = r"\??\".encode_utf16().chain(wide.iter().copied()).collect();
            nt::open_path(&nt, &look).map_err(std::io::Error::from)
        };
        let itself = open(&wide).with_context(|| format!("cannot share {shown}"))?;
        let about = || format!("cannot ask about the drive of {shown}");
        let nt = std::io::Error::from;
        let device: FILE_FS_DEVICE_INFORMATION =
            itself.volume(FileFsDeviceInformation).map_err(nt).with_context(about)?;
        let fs: FsAttributes = itself.volume(FileFsAttributeInformation).map_err(nt).with_context(about)?;
        let name = String::from_utf16_lossy(&fs.name[..(fs.name_len as usize / 2).min(fs.name.len())]);
        if device.Characteristics & FILE_REMOTE_DEVICE != 0 || !matches!(&name[..], "NTFS" | "ReFS") {
            let what =
                if device.Characteristics & FILE_REMOTE_DEVICE != 0 { "a network drive" } else { &name };
            bail!("cannot share {shown}: it is on {what}, and only local NTFS and ReFS drives work");
        }
        let actual = itself.full_path().with_context(|| format!("cannot share {shown}"))?;
        ensure!(actual == path, "{shown} is not a canonical path");
        let old = || format!("cannot share {shown}: the drive has an old version of {name}");
        let info = itself.info().map_err(nt).with_context(old)?;
        let units: FILE_FS_FULL_SIZE_INFORMATION =
            itself.volume(FileFsFullSizeInformation).map_err(nt).with_context(about)?;
        let serial = itself.volume_serial().map_err(nt).with_context(old)?;
        let base = itself.path().map_err(nt).with_context(old)?;
        let is_dir = info.file_type() == S_IFDIR;
        // Handles that were opened by path would lock the directories above.
        let parent = if is_dir {
            itself
        } else {
            let dir = path.parent().context("a file has a directory")?;
            open(&dir.as_os_str().encode_wide().collect::<Vec<_>>())?
        };
        let parent_id = parent.info().map_err(nt)?.id();
        let anchor = parent.open(What::Id(parent_id), &look).map_err(nt).with_context(old)?;
        link::enable_privilege();
        let volume = Arc::new(Volume::new(
            anchor,
            serial,
            base,
            letter,
            u64::from(units.SectorsPerAllocationUnit) * u64::from(units.BytesPerSector),
            fs.flags & FILE_SUPPORTS_BLOCK_REFCOUNTING != 0,
        ));
        let node = if is_dir {
            Self::new(&volume.dir(info.id()), info, Vec::new(), false)
        } else {
            let name = path.file_name().context("a file has a name")?.encode_wide().collect();
            Self::new(&volume.dir(parent_id), info, name, false)
        };
        let st = node.stat().map_err(io)?;
        Ok((node, st))
    }

    fn new(dir: &Arc<Dir>, info: Info, listed: Vec<u16>, alias: bool) -> Self {
        let volume = dir.volume.clone();
        let core = Core {
            id: FileId { ino: info.id(), alias },
            body: if info.file_type() == S_IFDIR {
                Body::Dir(volume.dir(info.id()))
            } else {
                Body::Other(Mutex::new(Place { dir: dir.clone(), name: listed[..].into() }))
            },
            volume,
        };
        core.remember(info, true);
        Self { core: Arc::new(core), listed: OsString::from_wide(&listed) }
    }

    fn dir(&self) -> Res<&Arc<Dir>> {
        match &self.core.body {
            Body::Dir(d) => Ok(d),
            Body::Other(_) => Err(ENOTDIR),
        }
    }

    pub fn stat(&self) -> Res<Stat> {
        self.core.stat(self.core.info()?.info)
    }

    pub fn location(&self, _share: &Path, _id: FileId, visible: &dyn Fn(&Path) -> bool) -> Res<Location> {
        let core = &*self.core;
        let place = match &core.body {
            Body::Dir(d) => {
                let (path, unlinked) = d.path()?;
                return Ok(Location { path: core.volume.relative(&path, &[]), unlinked });
            }
            Body::Other(place) => place,
        };
        let at = lock(place).clone();
        let now = match core.info() {
            Err(ESTALE) => None,
            r => Some(r?),
        };
        if now.is_some_and(|r| r.in_place) {
            let (path, unlinked) = at.dir.path()?;
            return Ok(Location { path: core.volume.relative(&path, &at.name), unlinked });
        }
        // While a deleted file is open, it may have a name in a place where nobody looks.
        if now.is_none_or(|r| r.info.0.NumberOfLinks == 0) {
            let (path, _) = at.dir.path()?;
            return Ok(Location { path: core.volume.relative(&path, &at.name), unlinked: true });
        }
        let mut found = None;
        for (dir, name) in core.names()? {
            let dir = core.volume.dir(dir);
            let Ok((above, false)) = dir.path() else { continue };
            let Some(path) = core.volume.relative(&above, &name) else { continue };
            let good = visible(&path);
            if good || found.is_none() {
                found = Some((Place { dir, name: name.into() }, path));
            }
            if good {
                break;
            }
        }
        let path = found.map(|(at, path)| {
            *lock(place) = at;
            forget_info();
            path
        });
        Ok(Location { path, unlinked: false })
    }

    pub fn other_paths(&self, _share: &Path) -> Res<Vec<PathBuf>> {
        let core = &*self.core;
        if core.info()?.info.0.NumberOfLinks < 2 || matches!(core.body, Body::Dir(_)) {
            return Ok(Vec::new());
        }
        core.volume.paths(core.names()?)
    }

    pub fn child(&self, name: &Name<'_>) -> Res<Option<(Self, Stat)>> {
        let dir = self.dir()?;
        let Some(f) = dir.find(name)? else { return Ok(None) };
        let node = Self::new(dir, f.info, f.listed, f.alias);
        let st = node.core.stat(f.info)?;
        Ok(Some((node, st)))
    }

    /// For a name that is in the listing. That has metadata too, but it can be old for files that are
    /// open or have several names.
    pub fn entry(&self, e: &Entry<'_>) -> Res<Option<(Self, Stat)>> {
        let dir = self.dir()?;
        let info = match dir.handle()?.info_of(e.wide) {
            Err(e) if is_missing(e) => return Ok(None),
            i => i?,
        };
        if !dir.lists(e.wide, info.id(), info.id() == e.ino)? {
            return Ok(None);
        }
        let node = Self::new(dir, info, e.wide.to_vec(), false);
        let st = node.core.stat(info)?;
        Ok(Some((node, st)))
    }

    pub fn listed<'a>(&'a self, _asked: &'a Name<'_>) -> &'a OsStr {
        &self.listed
    }

    pub fn is_alias(&self, name: &Name<'_>, allowed: &dyn Fn(&OsStr) -> bool) -> Res<bool> {
        let dir = self.dir()?;
        match dir.find(name)? {
            Some(f) => Ok(f.alias && !allowed(&OsString::from_wide(&f.listed))),
            None => Ok(dir.handle()?.info_of(name.wide()).is_ok()),
        }
    }

    pub fn walk(&self, name: &Name<'_>, visit: &mut dyn FnMut(&Path, bool) -> Res<bool>) -> Res<()> {
        let volume = &self.core.volume;
        let top = self.dir()?.find(name)?.ok_or(ENOENT)?;
        let mut stack = vec![(PathBuf::new(), top.info.id())];
        while let Some((path, id)) = stack.pop() {
            let list = volume.dir(id).read_list()?;
            for e in (Entries { list: &list, at: 0 }).filter(|e| !e.is_dots()) {
                let path = path.join(e.as_os());
                let is_dir = e.kind == DT_DIR;
                if visit(&path, is_dir)? && is_dir {
                    stack.push((path, e.ino));
                }
            }
        }
        Ok(())
    }

    pub fn chmod(&self, mode: u32) -> Res<()> {
        let access = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
        let (file, info) = self.core.open(&How::existing(access))?;
        let kind = info.file_type();
        if kind == S_IFLNK {
            return Err(EOPNOTSUPP);
        }
        forget_info();
        if info.0.LxFlags & LX_FILE_METADATA_HAS_MODE != 0 || mode != DEFAULT_MODE {
            file.set_ea(&mode_ea(kind | mode))?;
        }
        let old = info.0.FileAttributes;
        let flag = if is_read_only(mode) { FILE_ATTRIBUTE_READONLY } else { 0 };
        if kind == S_IFREG && old & FILE_ATTRIBUTE_READONLY != flag {
            let new = (old & !FILE_ATTRIBUTE_READONLY | flag).max(FILE_ATTRIBUTE_NORMAL);
            file.set_basic(&FILE_BASIC_INFORMATION { FileAttributes: new, ..Default::default() })?;
        }
        Ok(())
    }

    /// Never through a handle that is used for writing: writes after that would not count.
    pub fn set_times(&self, atime: SetTime, mtime: SetTime) -> Res<()> {
        let access = FILE_WRITE_ATTRIBUTES;
        let (file, _) = self.core.open(&How::existing(access))?;
        forget_info();
        Ok(file.set_basic(&FILE_BASIC_INFORMATION {
            LastAccessTime: to_ticks(atime),
            LastWriteTime: to_ticks(mtime),
            ..Default::default()
        })?)
    }

    pub fn read_link(&self) -> Res<Vec<u8>> {
        let (file, _) = self.core.open(&How::existing(0))?;
        link::read_target(&file, self.core.volume.letter)
    }

    fn make(&self, name: &Name<'_>, how: &How<'_>) -> Res<(Handle, bool)> {
        name.may_create()?;
        let dir = self.dir()?.handle()?;
        if name.with_plain_end().is_some_and(|plain| dir.info_of(&plain).is_ok()) {
            return Err(EEXIST);
        }
        forget_info();
        Ok(dir.create(name.wide(), how)?)
    }

    fn created(&self, name: &Name<'_>, info: Info) -> Res<(Self, Stat)> {
        let dir = self.dir()?;
        dir.learn(name.wide(), info.id());
        let node = Self::new(dir, info, name.wide().to_vec(), false);
        let st = node.core.stat(info)?;
        Ok((node, st))
    }

    fn make_special(&self, name: &Name<'_>, options: u32, ea: &[u8], tag: u32, data: &[u8]) -> Res<()> {
        let access = FILE_WRITE_ATTRIBUTES | DELETE;
        let how = How { disposition: FILE_CREATE, options, ea, ..How::existing(access) };
        let (file, _) = self.make(name, &how)?;
        if let Err(e) = link::set_tag(&file, tag, data) {
            file.unlink()?;
            return Err(e.into());
        }
        self.dir()?.learn(name.wide(), file.info()?.id());
        Ok(())
    }

    pub fn symlink(&self, name: &Name<'_>, target: &CStr, visible: &dyn Fn(&Path, bool) -> bool) -> Res<()> {
        let volume = &self.core.volume;
        if volume.makes_links.load(Ordering::Relaxed)
            && let Some((text, is_dir)) = self.native_target(target, visible)
        {
            let options = if is_dir { FILE_DIRECTORY_FILE } else { 0 };
            match self.make_special(name, options, &[], IO_REPARSE_TAG_SYMLINK, &link::native_data(&text)) {
                Err(EPERM) => volume.makes_links.store(false, Ordering::Relaxed),
                r => return r,
            }
        }
        self.make_special(name, 0, &[], link::LX_SYMLINK, &link::lx_data(target.to_bytes()))
    }

    /// The target as Windows writes it, and whether it is a directory, which Windows wants to
    /// know. `None` unless it is something in the share that is there already, or else the link
    /// would tell that there is something hidden.
    fn native_target(
        &self,
        target: &CStr,
        visible: &dyn Fn(&Path, bool) -> bool,
    ) -> Option<(Vec<u16>, bool)> {
        const BACKSLASH: u16 = b'\\' as u16;
        let volume = &self.core.volume;
        let parts = link::plain_target(target)?;
        let dir = volume.relative(&self.dir().ok()?.path().ok()?.0, &[])?;
        let mut path: Vec<Vec<u16>> = dir.iter().map(|c| c.encode_wide().collect()).collect();
        for p in &parts {
            match p {
                None => drop(path.pop()?),
                Some(name) => path.push(name.clone()),
            }
        }
        // One by one, because links on the way may lead out of the share.
        let mut at = volume.dir(volume.share_id()?);
        let mut is_dir = true;
        let mut listed = PathBuf::new();
        for (i, name) in path.iter().enumerate() {
            let found = at.find_wide(name).ok()??;
            listed.push(OsString::from_wide(&found.listed));
            let info = found.info;
            is_dir = info.0.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            let is_link = matches!(info.tag(), IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT);
            let is_last = i + 1 == path.len();
            match info.file_type() {
                S_IFDIR => at = volume.dir(info.id()),
                S_IFREG if is_last => {}
                S_IFLNK if is_last && is_link => {}
                _ => return None,
            }
        }
        if !visible(&listed, is_dir) {
            return None;
        }
        let up = || r"..".encode_utf16().collect::<Vec<_>>();
        let text = parts.into_iter().map(|p| p.unwrap_or_else(up)).collect::<Vec<_>>();
        Some((text.join(&BACKSLASH), is_dir))
    }

    pub fn mknod(&self, name: &Name<'_>, mode: u32) -> Res<()> {
        let kind = mode & S_IFMT;
        if kind == S_IFREG {
            return self.create(name, O_WRONLY | O_EXCL, mode & 0o7777, &|_| Ok(())).map(drop);
        }
        self.make_special(name, 0, &mode_ea(mode), link::tag_for(kind), &[])
    }

    pub fn mkdir(&self, name: &Name<'_>, mode: u32) -> Res<()> {
        let how = How {
            disposition: FILE_CREATE,
            options: FILE_DIRECTORY_FILE,
            ea: &new_mode(S_IFDIR | mode),
            ..How::existing(0)
        };
        let (dir, _) = self.make(name, &how)?;
        self.dir()?.learn(name.wide(), dir.info()?.id());
        Ok(())
    }

    fn take(&self, name: &Name<'_>) -> Res<(Handle, Info)> {
        let dir = self.dir()?.handle()?;
        let how = How::existing(DELETE);
        let file = match dir.open(What::Name(name.wide()), &how) {
            Err(e) if is_missing(e) => dir.open(What::Name(&name.with_plain_end().ok_or(ENOENT)?), &how)?,
            f => f?,
        };
        let info = file.info()?;
        Ok((file, info))
    }

    fn pin(&self, name: &[u16], info: &Info) -> Res<()> {
        let dir = self.dir()?.handle()?;
        Open::pin((self.core.volume.serial, info.id()), || {
            let open = |access| {
                let file = dir.open(What::Name(name), &How::existing(access))?;
                if file.info()?.id() == info.id() { Ok(file) } else { Err(EBUSY) }
            };
            open(FILE_READ_DATA).or_else(|_| open(0))
        });
        Ok(())
    }

    pub fn remove(&self, name: &Name<'_>, dir: bool, st: &Stat) -> Res<()> {
        let (file, info) = self.take(name)?;
        if info.id() != st.id.ino {
            return Err(EBUSY);
        }
        match (info.file_type() == S_IFDIR, dir) {
            (true, false) => return Err(EISDIR),
            (false, true) => return Err(ENOTDIR),
            _ => {}
        }
        forget_info();
        self.pin(name.wide(), &info)?;
        Ok(file.unlink()?)
    }

    pub fn rename(&self, old: &Name<'_>, to: &Self, new: &Name<'_>, flags: u32) -> Res<()> {
        if flags & RENAME_EXCHANGE != 0 {
            return Err(EINVAL);
        }
        new.may_create()?;
        let (from_dir, to_dir) = (self.dir()?, to.dir()?);
        let (file, info) = self.take(old)?;
        let is_dir = info.file_type() == S_IFDIR;
        let dir = to_dir.handle()?;
        let target = match dir.info_of(new.wide()) {
            Ok(t) => Some(t),
            Err(e) if is_missing(e) => None,
            Err(e) => return Err(e.into()),
        };
        forget_info();
        let mut how = FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
        if let Some(t) = &target {
            how |= FILE_RENAME_REPLACE_IF_EXISTS;
            if t.id() == info.id() {
                if from_dir.id != to_dir.id || !same_but_case(old.wide(), new.wide()) {
                    return Ok(());
                }
                from_dir.unlearn();
            } else if flags & RENAME_NOREPLACE != 0 {
                return Err(EEXIST);
            }
            match (is_dir, t.file_type() == S_IFDIR) {
                _ if t.id() == info.id() => {}
                (true, false) => return Err(ENOTDIR),
                (false, true) => return Err(EISDIR),
                _ => to.pin(new.wide(), t)?,
            }
        }
        let is_dir_link =
            |t: &Info| t.file_type() == S_IFLNK && t.0.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let renamed = match &target {
            Some(t) if is_dir_link(t) && t.id() != info.id() => {
                let (link, _) = to.take(new)?;
                let aside: Vec<u16> = format!(".banka-{:x}", t.id()).encode_utf16().collect();
                link.rename(&dir, &aside, FILE_RENAME_POSIX_SEMANTICS)?;
                let renamed = file.rename(&dir, new.wide(), how);
                match renamed {
                    Ok(()) => link.unlink()?,
                    Err(_) => link.rename(&dir, new.wide(), FILE_RENAME_POSIX_SEMANTICS)?,
                }
                renamed
            }
            _ => file.rename(&dir, new.wide(), how),
        };
        if is_dir {
            self.core.volume.moved();
        }
        // We may delete it, as it is open for that. So somebody uses it or something in it.
        renamed.map_err(|e| if e == Failed(STATUS_ACCESS_DENIED) { EBUSY } else { e.into() })
    }

    pub fn link(&self, dir: &Self, name: &Name<'_>) -> Res<()> {
        name.may_create()?;
        let (file, info) = self.core.open(&How::existing(FILE_WRITE_ATTRIBUTES))?;
        forget_info();
        file.link(&*dir.dir()?.handle()?, name.wide())?;
        dir.dir()?.learn(name.wide(), info.id());
        Ok(())
    }

    pub fn create(
        &self,
        name: &Name<'_>,
        flags: i32,
        mode: u32,
        allowed: &dyn Fn(&[PathBuf]) -> Res<()>,
    ) -> Res<File> {
        let only_new = flags & O_EXCL != 0;
        let how = How {
            disposition: if only_new { FILE_CREATE } else { FILE_OPEN_IF },
            options: FILE_NON_DIRECTORY_FILE,
            attributes: if is_read_only(mode) { FILE_ATTRIBUTE_READONLY } else { FILE_ATTRIBUTE_NORMAL },
            ea: &new_mode(S_IFREG | mode),
            ..How::existing(access_for(flags))
        };
        let (mut file, is_new) = self.make(name, &how)?;
        let mut info = file.info()?;
        if !is_new && info.file_type() == S_IFREG {
            if info.0.NumberOfLinks > 1 {
                allowed(&self.core.volume.paths(file.names()?)?)?;
            }
            if info.tag() != 0 {
                let (node, _) = self.child(name)?.ok_or(EBUSY)?;
                (file, info) = node.core.open_content(access_for(flags))?;
            }
            if flags & O_TRUNC != 0 {
                file.set_size(0)?;
                info = file.info()?;
            }
        }
        Ok(File::own((self.core.volume.serial, info.id()), file, info, is_new))
    }

    pub fn open(&self, flags: i32) -> Res<File> {
        if flags & O_ACCMODE == O_RDONLY {
            return Ok(File::reader(self.core.clone()));
        }
        let (file, info) = self.core.open_content(access_for(flags))?;
        Ok(File::own(self.core.key(), file, info, false))
    }

    /// Nothing to do: what the system knows about names is safe in its journal, in order.
    pub fn sync_dir(&self, _data_only: bool) -> Res<()> {
        Ok(())
    }

    /// Only administrators may flush a whole volume.
    pub fn sync_fs(&self) -> Res<()> {
        Ok(())
    }

    pub fn stat_fs(&self) -> Res<StatFs> {
        let s: FILE_FS_FULL_SIZE_INFORMATION = self.core.volume.info(FileFsFullSizeInformation)?;
        let unit = self.core.volume.cluster as u32;
        Ok(StatFs {
            blocks: s.TotalAllocationUnits as u64,
            free: s.ActualAvailableAllocationUnits as u64,
            available: s.CallerAvailableAllocationUnits as u64,
            files: 0,
            files_free: 0,
            block_size: unit,
            fragment_size: unit,
            name_max: 255,
        })
    }

    pub fn list(&self, off: u64) -> Res<Listing> {
        let dir = self.dir()?;
        let last = if off == 0 { None } else { dir.last_list() };
        let list = last.map_or_else(|| dir.read_list(), Ok)?;
        let at = list.up_to(off);
        Ok(Listing { list, at: Some(at) })
    }
}

fn access_for(flags: i32) -> u32 {
    match flags & O_ACCMODE {
        O_RDONLY => FILE_READ_DATA,
        O_WRONLY => FILE_WRITE_DATA,
        _ => FILE_READ_DATA | FILE_WRITE_DATA,
    }
}

impl Core {
    fn key(&self) -> Key {
        (self.volume.serial, self.id.ino)
    }

    fn remember(&self, info: Info, in_place: bool) -> Recent {
        let r = Recent { key: self.key(), info, in_place };
        RECENT.set(Some(r));
        r
    }

    fn info(&self) -> Res<Recent> {
        if let Some(r) = RECENT.get().filter(|r| r.key == self.key()) {
            return Ok(r);
        }
        let place = match &self.body {
            Body::Dir(d) => return Ok(self.remember(d.handle()?.info()?, true)),
            Body::Other(place) => lock(place).clone(),
        };
        if let Some(dir) = place.dir.if_exists()?
            && let Ok(info) = dir.info_of(&place.name)
            && info.id() == self.id.ino
            && place.dir.lists(&place.name, self.id.ino, true)?
        {
            return Ok(self.remember(info, true));
        }
        let info = match Open::pinned(self.key()) {
            Some(file) => file.info()?,
            None => self.volume.open_id(self.id.ino, &How::existing(0))?.info()?,
        };
        Ok(self.remember(info, false))
    }

    fn stat(&self, info: Info) -> Res<Stat> {
        let mut st = info.to_stat(&self.volume, self.id.alias);
        if info.file_type() == S_IFLNK {
            let (file, _) = self.open(&How::existing(0))?;
            st.size = link::read_target(&file, self.volume.letter).map_or(0, |t| t.len() as u64);
        }
        Ok(st)
    }

    fn open(&self, how: &How<'_>) -> Res<(Handle, Info)> {
        if let Body::Other(place) = &self.body {
            let place = lock(place).clone();
            match place.dir.if_exists()?.map(|d| d.open(What::Name(&place.name), how)) {
                None => {}
                Some(Ok(file)) => {
                    let info = file.info()?;
                    if info.id() == self.id.ino {
                        return Ok((file, info));
                    }
                }
                Some(Err(e)) if !is_missing(e) => return Err(e.into()),
                Some(Err(_)) => {}
            }
            if let Some(pinned) = Open::pinned(self.key())
                && let Ok(file) = pinned.open(What::Name(&[]), how)
            {
                let info = file.info()?;
                return Ok((file, info));
            }
        }
        let file = self.volume.open_id(self.id.ino, how)?;
        let info = file.info()?;
        Ok((file, info))
    }

    fn open_content(&self, access: u32) -> Res<(Handle, Info)> {
        let mut how = How::existing(access);
        let (file, info) = self.open(&how)?;
        if info.tag() == 0 {
            return Ok((file, info));
        }
        // Links are out: the server asks for regular files only, and an id does not change what
        // it stands for from one to the other.
        how.processed = true;
        self.open(&how)
    }

    fn names(&self) -> Res<Vec<(u64, Vec<u16>)>> {
        let (file, _) = self.open(&How::existing(0))?;
        Ok(file.names()?)
    }
}

pub struct Listing {
    list: Arc<dir::Snapshot>,
    at: Option<usize>,
}

impl Listing {
    pub fn next(&mut self, _: &mut Thread, _want: usize) -> Res<Option<Entries<'_>>> {
        Ok(self.at.take().map(|at| Entries { list: &self.list, at }))
    }
}

impl<'a> Entry<'a> {
    pub fn is_dots(&self) -> bool {
        matches!(self.name.to_bytes(), b"." | b"..")
    }

    pub fn as_os(&self) -> &'a OsStr {
        self.os
    }

    pub fn is_dir(&self, _dir: &Node) -> bool {
        self.kind == DT_DIR
    }
}
