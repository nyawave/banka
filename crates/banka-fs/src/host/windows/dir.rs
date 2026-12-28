use std::collections::HashMap;
use std::ffi::{CStr, OsStr, OsString};
use std::hash::{BuildHasher, RandomState};
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FS_INFORMATION_CLASS};
use windows_sys::Win32::Foundation::{
    STATUS_DELETE_PENDING, STATUS_FILE_DELETED, STATUS_INVALID_PARAMETER, STATUS_NO_SUCH_FILE,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY, FILE_TRAVERSE};

use super::link::file_type;
use super::name::{Name, guest_differs, same_but_case};
use super::nt::{Failed, Handle, How, Info, Nt, What, dir_entries};
use super::{janitor, lock};
use crate::host::Res;
use crate::linux::{EBUSY, ESTALE};

const KEEP_OPEN: Duration = Duration::from_secs(2);
const KEEP_PATH: Duration = Duration::from_millis(5);
const KEEP_NAMES: Duration = Duration::from_secs(10);
const FEW: usize = 8;
const LIST_BUF: usize = 32 << 10;

pub struct Volume {
    /// Some directory. Files can only be opened by id relative to something on the same volume.
    anchor: Handle,
    pub serial: u64,
    base: Vec<u16>,
    pub letter: u8,
    pub cluster: u64,
    pub clones: bool,
    pub makes_links: AtomicBool,
    dirs: Mutex<HashMap<u64, Weak<Dir>>>,
    moves: AtomicU64,
    hasher: RandomState,
}

impl Volume {
    pub fn new(anchor: Handle, serial: u64, base: Vec<u16>, letter: u8, cluster: u64, clones: bool) -> Self {
        Self {
            anchor,
            serial,
            base,
            letter,
            cluster,
            clones,
            makes_links: AtomicBool::new(true),
            dirs: Mutex::default(),
            moves: AtomicU64::new(0),
            hasher: RandomState::new(),
        }
    }

    pub fn open_id(&self, id: u64, how: &How<'_>) -> Res<Handle> {
        self.anchor.open(What::Id(id), how).map_err(|e| match e.0 {
            STATUS_INVALID_PARAMETER
            | STATUS_OBJECT_NAME_NOT_FOUND
            | STATUS_OBJECT_PATH_NOT_FOUND
            | STATUS_NO_SUCH_FILE
            | STATUS_DELETE_PENDING
            | STATUS_FILE_DELETED => ESTALE,
            _ => e.into(),
        })
    }

    pub fn info<T: Default>(&self, class: FS_INFORMATION_CLASS) -> Nt<T> {
        self.anchor.volume(class)
    }

    pub fn share_id(&self) -> Option<u64> {
        self.anchor.info().ok().map(|i| i.id())
    }

    pub fn dir(self: &Arc<Self>, id: u64) -> Arc<Dir> {
        let mut dirs = lock(&self.dirs);
        if let Some(d) = dirs.get(&id).and_then(Weak::upgrade) {
            return d;
        }
        let dir = Arc::new(Dir {
            volume: self.clone(),
            id,
            open: Mutex::default(),
            path: Mutex::default(),
            names: Mutex::default(),
            scan: Mutex::default(),
            watched: AtomicBool::new(false),
        });
        dirs.insert(id, Arc::downgrade(&dir));
        dir
    }

    pub fn moved(&self) {
        self.moves.fetch_add(1, Ordering::SeqCst);
    }

    pub fn paths(self: &Arc<Self>, names: Vec<(u64, Vec<u16>)>) -> Res<Vec<PathBuf>> {
        let path = |(dir, name): (u64, Vec<u16>)| match self.dir(dir).path() {
            Ok((above, _)) => self.relative(&above, &name).map(Ok),
            Err(ESTALE) => None,
            // It may be a name that matters, so this must not pass for none.
            Err(e) => Some(Err(e)),
        };
        names.into_iter().filter_map(path).collect()
    }

    pub fn relative(&self, dir: &[u16], name: &[u16]) -> Option<PathBuf> {
        const BACKSLASH: u16 = b'\\' as u16;
        let mut path = dir.strip_suffix(&[BACKSLASH]).unwrap_or(dir).to_vec();
        if !name.is_empty() {
            path.push(BACKSLASH);
            path.extend_from_slice(name);
        }
        let base = self.base.strip_suffix(&[BACKSLASH]).unwrap_or(&self.base);
        let (start, rest) = path.split_at_checked(base.len())?;
        if !same_but_case(start, base) {
            return None;
        }
        match rest {
            [] => Some(PathBuf::new()),
            [BACKSLASH, rest @ ..] => Some(OsString::from_wide(rest).into()),
            _ => None,
        }
    }
}

struct Opened {
    handle: Arc<Handle>,
    used: Instant,
}

struct KnownPath {
    path: Arc<[u16]>,
    since: Instant,
    moves: u64,
}

#[derive(Default)]
struct Names {
    single: HashMap<Vec<u16>, u64>,
    since: Option<Instant>,
    asked: usize,
    list: Option<Arc<Snapshot>>,
}

impl Names {
    fn drop_old(&mut self) {
        if self.since.is_some_and(|t| t.elapsed() > KEEP_NAMES) {
            self.single = HashMap::new();
            self.since = None;
        }
    }
}

pub struct Dir {
    pub volume: Arc<Volume>,
    pub id: u64,
    open: Mutex<Option<Opened>>,
    path: Mutex<Option<KnownPath>>,
    names: Mutex<Names>,
    /// Held while the directory is read, because the handle has only one position.
    scan: Mutex<()>,
    watched: AtomicBool,
}

impl Drop for Dir {
    fn drop(&mut self) {
        let mut dirs = lock(&self.volume.dirs);
        if dirs.get(&self.id).is_some_and(|d| d.strong_count() == 0) {
            dirs.remove(&self.id);
        }
    }
}

pub struct Found {
    pub info: Info,
    pub listed: Vec<u16>,
    pub alias: bool,
}

pub fn is_missing(e: Failed) -> bool {
    matches!(
        e.0,
        STATUS_OBJECT_NAME_NOT_FOUND
            | STATUS_OBJECT_PATH_NOT_FOUND
            | STATUS_NO_SUCH_FILE
            | STATUS_DELETE_PENDING
            | STATUS_FILE_DELETED
    )
}

fn may_be_short(name: &[u16]) -> bool {
    name.contains(&b'~'.into())
}

impl Dir {
    pub fn handle(self: &Arc<Self>) -> Res<Arc<Handle>> {
        let now = Instant::now();
        let mut open = lock(&self.open);
        if let Some(o) = &mut *open {
            o.used = now;
            return Ok(o.handle.clone());
        }
        let how = How { options: FILE_DIRECTORY_FILE, ..How::existing(FILE_LIST_DIRECTORY | FILE_TRAVERSE) };
        let handle = self.volume.open_id(self.id, &how)?;
        let handle = Arc::new(handle);
        *open = Some(Opened { handle: handle.clone(), used: now });
        drop(open);
        self.watch();
        Ok(handle)
    }

    pub fn if_exists(self: &Arc<Self>) -> Res<Option<Arc<Handle>>> {
        match self.handle() {
            Err(ESTALE) => Ok(None),
            h => h.map(Some),
        }
    }

    fn watch(self: &Arc<Self>) {
        if !self.watched.swap(true, Ordering::SeqCst) {
            janitor::watch(self);
        }
    }

    pub fn tidy(&self) -> bool {
        self.watched.store(false, Ordering::SeqCst);
        let old = |list: &mut Arc<Snapshot>| list.taken.elapsed() > KEEP_NAMES;
        let mut names = lock(&self.names);
        let list = names.list.take_if(old);
        names.drop_old();
        let mut left = names.list.is_some() || names.since.is_some();
        drop(names);
        let mut open = lock(&self.open);
        let opened = open.take_if(|o| o.used.elapsed() > KEEP_OPEN);
        left |= open.is_some();
        drop(open);
        drop((list, opened));
        left && !self.watched.swap(true, Ordering::SeqCst)
    }

    pub fn path(self: &Arc<Self>) -> Res<(Arc<[u16]>, bool)> {
        let moves = self.volume.moves.load(Ordering::SeqCst);
        let since = Instant::now();
        let mut known = lock(&self.path);
        if let Some(k) = &*known
            && k.moves == moves
            && since.saturating_duration_since(k.since) < KEEP_PATH
        {
            return Ok((k.path.clone(), false));
        }
        // NTFS moves files that are still open to a place of their own when they are deleted.
        let deleted: Vec<u16> = r"\$Extend\$Deleted\".encode_utf16().collect();
        match self.handle().and_then(|h| Ok(h.path()?)) {
            Ok(p) if !p.starts_with(&deleted) => {
                let path: Arc<[u16]> = p.into();
                *known = Some(KnownPath { path: path.clone(), since, moves });
                Ok((path, false))
            }
            Ok(_) | Err(ESTALE) => known.as_ref().map(|k| (k.path.clone(), true)).ok_or(ESTALE),
            Err(e) => Err(e),
        }
    }

    /// Whether a file that was found by `name` is listed with exactly this one. It is as good as
    /// certain if the file was listed so before, unless `name` may be a short one: a file gets
    /// that of another after this one is gone, or keeps the name it had as its short one.
    pub fn lists(self: &Arc<Self>, name: &[u16], id: u64, before: bool) -> Res<bool> {
        Ok(before && !may_be_short(name) || self.listed_name(name, id)? == name)
    }

    pub fn find(self: &Arc<Self>, name: &Name<'_>) -> Res<Option<Found>> {
        match (self.find_wide(name.wide())?, name.with_plain_end()) {
            (None, Some(plain)) => self.find_wide(&plain),
            (found, _) => Ok(found),
        }
    }

    pub fn find_wide(self: &Arc<Self>, wide: &[u16]) -> Res<Option<Found>> {
        let info = match self.handle()?.info_of(wide) {
            Err(e) if is_missing(e) => return Ok(None),
            i => i?,
        };
        let listed = self.listed_name(wide, info.id())?;
        let alias = listed != wide;
        Ok((!alias || same_but_case(&listed, wide)).then_some(Found { info, listed, alias }))
    }

    fn listed_name(self: &Arc<Self>, name: &[u16], id: u64) -> Res<Vec<u16>> {
        if self.knows(name, id) {
            return Ok(name.to_vec());
        }
        let mut names = lock(&self.names);
        names.asked += 1;
        let many = names.asked > FEW + names.list.as_ref().map_or(0, |l| l.items.len() / 32);
        drop(names);
        if many {
            self.read_list()?;
            if self.knows(name, id) {
                return Ok(name.to_vec());
            }
        }
        let how = How { options: FILE_DIRECTORY_FILE, ..How::existing(FILE_LIST_DIRECTORY) };
        // Its own handle, because the pattern of the first query stays with a handle.
        let dir = self.handle()?.open(What::Name(&[]), &how)?;
        let mut buf = [0u64; 512];
        let mut first = true;
        while dir.read_dir(&mut buf, false, first.then_some(name))? {
            first = false;
            if let Some(e) = dir_entries(&buf).find(|e| e.id == id) {
                if e.name == name {
                    self.learn(name, id);
                }
                return Ok(e.name.to_vec());
            }
        }
        Err(EBUSY)
    }

    fn knows(&self, name: &[u16], id: u64) -> bool {
        if may_be_short(name) {
            return false;
        }
        let mut names = lock(&self.names);
        names.drop_old();
        names.single.get(name) == Some(&id)
            || names.list.as_ref().is_some_and(|l| {
                l.taken.elapsed() < KEEP_NAMES && l.has(self.volume.position(name), name, id)
            })
    }

    pub fn learn(&self, name: &[u16], id: u64) {
        let mut names = lock(&self.names);
        names.drop_old();
        names.since.get_or_insert_with(Instant::now);
        names.single.insert(name.to_vec(), id);
    }

    /// Has to be called when a name was only changed in case.
    pub fn unlearn(&self) {
        *lock(&self.names) = Names::default();
    }

    pub fn last_list(&self) -> Option<Arc<Snapshot>> {
        lock(&self.names).list.clone().filter(|l| l.taken.elapsed() < KEEP_NAMES)
    }

    pub fn read_list(self: &Arc<Self>) -> Res<Arc<Snapshot>> {
        let handle = self.handle()?;
        let scan = lock(&self.scan);
        let mut list =
            Snapshot { taken: Instant::now(), items: Vec::new(), text: Vec::new(), wide: Vec::new() };
        let mut buf = vec![0u64; LIST_BUF / 8];
        let mut start = true;
        while handle.read_dir(&mut buf, start, None)? {
            start = false;
            for e in dir_entries(&buf) {
                list.add(self.volume.position(e.name), e.id, file_type(e.attributes, e.tag), e.name);
            }
        }
        drop(scan);
        list.sort();
        let list = Arc::new(list);
        let mut names = lock(&self.names);
        names.asked = 0;
        names.list = Some(list.clone());
        drop(names);
        self.watch();
        Ok(list)
    }
}

impl Volume {
    /// Where a name belongs in a list. The guest continues to read a directory at some place, and
    /// that must not move when other files come and go, so the order is that of a hash.
    fn position(&self, name: &[u16]) -> u64 {
        // The smallest ones are for `.` and `..`, and the guest takes it for a signed number.
        (self.hasher.hash_one(name) >> 1).max(DOTS as u64 + 1)
    }
}

const DOTS: usize = 2;

struct Item {
    position: u64,
    id: u64,
    kind: u32,
    guest: u32,
    os: (u32, u32),
    wide: (u32, u32),
}

pub struct Snapshot {
    taken: Instant,
    items: Vec<Item>,
    text: Vec<u8>,
    wide: Vec<u16>,
}

impl Snapshot {
    fn add(&mut self, position: u64, id: u64, kind: u32, name: &[u16]) {
        let position = match name {
            [46] => 1,
            [46, 46] => 2,
            _ => position,
        };
        let mut text = |wide: &[u16]| {
            let start = self.text.len() as u32;
            self.text.extend_from_slice(OsString::from_wide(wide).as_encoded_bytes());
            let end = self.text.len() as u32;
            self.text.push(0);
            (start, end)
        };
        let os = text(name);
        let guest = guest_differs(name).map_or(os.0, |g| text(&g).0);
        let start = self.wide.len() as u32;
        self.wide.extend_from_slice(name);
        self.items.push(Item { position, id, kind, guest, os, wide: (start, self.wide.len() as u32) });
    }

    fn sort(&mut self) {
        self.items.sort_unstable_by_key(|i| i.position);
        let mut last = 0;
        for i in &mut self.items {
            i.position = i.position.max(last + 1);
            last = i.position;
        }
    }

    fn has(&self, position: u64, name: &[u16], id: u64) -> bool {
        let start = self.items.partition_point(|i| i.position < position);
        let same = |i: &Item| i.id == id && self.wide_of(i) == name;
        self.items[start..].iter().take(2).any(same)
    }

    fn wide_of(&self, i: &Item) -> &[u16] {
        &self.wide[i.wide.0 as usize..i.wide.1 as usize]
    }

    pub fn up_to(&self, position: u64) -> usize {
        self.items.partition_point(|i| i.position <= position)
    }
}

pub struct Entry<'a> {
    pub ino: u64,
    pub off: u64,
    pub kind: u8,
    pub name: &'a CStr,
    pub(super) os: &'a OsStr,
    pub(super) wide: &'a [u16],
}

pub struct Entries<'a> {
    pub(super) list: &'a Snapshot,
    pub(super) at: usize,
}

impl<'a> Iterator for Entries<'a> {
    type Item = Entry<'a>;

    fn next(&mut self) -> Option<Entry<'a>> {
        let list = self.list;
        let i = list.items.get(self.at)?;
        self.at += 1;
        let os = &list.text[i.os.0 as usize..i.os.1 as usize];
        Some(Entry {
            ino: i.id,
            off: i.position,
            kind: (i.kind >> 12) as u8,
            name: CStr::from_bytes_until_nul(&list.text[i.guest as usize..]).ok()?,
            // SAFETY: `add` got these bytes from an `OsString`.
            os: unsafe { OsStr::from_encoded_bytes_unchecked(os) },
            wide: list.wide_of(i),
        })
    }
}
