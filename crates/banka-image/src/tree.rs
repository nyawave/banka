use std::{collections::BTreeMap, mem};

use anyhow::{Result, anyhow, bail, ensure};

use crate::tar::{Entry, EntryKind, Time};

const MAX_SYMLINKS: usize = 40;
const NAME_MAX: usize = 255;
const PATH_MAX: usize = 4096;
const MAX_INODES: usize = 1 << 25;

pub(crate) type InodeId = u32;

pub(crate) const ROOT: InodeId = 0;

pub(crate) type Name = Box<[u8]>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attrs {
    pub(crate) mode: u16,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mtime: Time,
    pub(crate) xattrs: Vec<(Name, Name)>,
}

impl Attrs {
    fn implicit_dir() -> Self {
        Self { mode: 0o755, uid: 0, gid: 0, mtime: Time::default(), xattrs: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Dir(BTreeMap<Name, InodeId>),
    File { start_block: u32, size: u64 },
    Symlink(Name),
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
    Fifo,
}

#[derive(Debug, Clone)]
pub(crate) struct Inode {
    pub(crate) attrs: Attrs,
    pub(crate) node: Node,
}

#[derive(Debug, Clone)]
pub(crate) enum Change {
    Whiteout,
    Opaque,
    HardLink(Vec<u8>),
    Put(Box<Inode>),
}

pub(crate) type PathChange = (Vec<u8>, Change);

fn normalize(path: &[u8]) -> Result<Vec<u8>> {
    let shown = || String::from_utf8_lossy(&path[..path.len().min(300)]).into_owned();
    ensure!(!path.contains(&0), "path {:?} contains a NUL byte", shown());
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            _ => {
                ensure!(
                    part.len() <= NAME_MAX,
                    "a component of the path {:?} exceeds {NAME_MAX} bytes",
                    shown()
                );
                parts.push(part);
            }
        }
    }
    let out = parts.join(&b'/');
    ensure!(out.len() < PATH_MAX, "path {:?} is too long", shown());
    Ok(out)
}

fn split_last(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (b"", path),
    }
}

pub(crate) fn change_from_entry(entry: Entry, start_block: u32) -> Result<Option<PathChange>> {
    let mut path = normalize(&entry.path)?;
    let (dir, name) = split_last(&path);
    if let Some(hidden) = name.strip_prefix(b".wh.") {
        return Ok(match hidden {
            b".wh..opq" => Some((dir.to_vec(), Change::Opaque)),
            h if h.starts_with(b".wh.") => None,
            b"" | b"." | b".." => bail!("invalid whiteout {:?}", String::from_utf8_lossy(&path)),
            h => {
                let keep = path.len() - name.len();
                let h = h.to_vec();
                path.truncate(keep);
                path.extend_from_slice(&h);
                Some((path, Change::Whiteout))
            }
        });
    }
    let shown = || String::from_utf8_lossy(&path).into_owned();
    ensure!(
        !path.is_empty() || entry.kind == EntryKind::Dir,
        "the archive replaces the root directory by something else"
    );
    let node = match entry.kind {
        EntryKind::HardLink => {
            let target = normalize(&entry.link)?;
            return Ok(Some((path, Change::HardLink(target))));
        }
        EntryKind::Dir => Node::Dir(BTreeMap::new()),
        EntryKind::File => Node::File { start_block, size: entry.size },
        EntryKind::Symlink => {
            ensure!(
                !entry.link.is_empty() && entry.link.len() < PATH_MAX,
                "symbolic link {:?} has an invalid target",
                shown()
            );
            ensure!(!entry.link.contains(&0), "NUL in the target of {:?}", shown());
            Node::Symlink(entry.link.into())
        }
        EntryKind::CharDevice { major, minor } | EntryKind::BlockDevice { major, minor } => {
            ensure!(
                major < 1 << 12 && minor < 1 << 20,
                "device number {major}:{minor} of {:?} is out of range",
                shown()
            );
            if matches!(entry.kind, EntryKind::CharDevice { .. }) {
                Node::CharDevice { major, minor }
            } else {
                Node::BlockDevice { major, minor }
            }
        }
        EntryKind::Fifo => Node::Fifo,
    };
    let xattrs: BTreeMap<Name, Name> = entry.xattrs.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
    Ok(Some((
        path,
        Change::Put(Box::new(Inode {
            attrs: Attrs {
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                mtime: entry.mtime,
                xattrs: xattrs.into_iter().collect(),
            },
            node,
        })),
    )))
}

pub(crate) struct Tree {
    inodes: Vec<Inode>,
    cache: Option<(Vec<u8>, InodeId)>,
}

impl Tree {
    pub(crate) fn new() -> Self {
        Self {
            inodes: vec![Inode { attrs: Attrs::implicit_dir(), node: Node::Dir(BTreeMap::new()) }],
            cache: None,
        }
    }

    pub(crate) fn inode(&self, id: InodeId) -> &Inode {
        &self.inodes[id as usize]
    }

    pub(crate) fn slots(&self) -> usize {
        self.inodes.len()
    }

    pub(crate) fn apply(&mut self, layer: Vec<PathChange>) -> Result<()> {
        // Whiteouts hide lower layers only, wherever they are in the archive, so they go first.
        for (path, change) in &layer {
            match change {
                Change::Whiteout => self.remove(path)?,
                Change::Opaque => {
                    if let Some(dir) = self.resolve_dir(path, false)? {
                        self.children_mut(dir).clear();
                        self.cache = None;
                    }
                }
                _ => {}
            }
        }
        for (path, change) in layer {
            match change {
                Change::Put(inode) => self.put(&path, *inode)?,
                Change::HardLink(target) => self.link(&path, &target)?,
                Change::Whiteout | Change::Opaque => {}
            }
        }
        Ok(())
    }

    fn children(&self, dir: InodeId) -> &BTreeMap<Name, InodeId> {
        match &self.inodes[dir as usize].node {
            Node::Dir(children) => children,
            _ => unreachable!("only directories are resolved as parents"),
        }
    }

    fn children_mut(&mut self, dir: InodeId) -> &mut BTreeMap<Name, InodeId> {
        match &mut self.inodes[dir as usize].node {
            Node::Dir(children) => children,
            _ => unreachable!("only directories are resolved as parents"),
        }
    }

    fn add(&mut self, inode: Inode) -> Result<InodeId> {
        ensure!(self.inodes.len() < MAX_INODES, "the image has more than {MAX_INODES} files");
        self.inodes.push(inode);
        Ok((self.inodes.len() - 1) as InodeId)
    }

    fn resolve_dir(&mut self, path: &[u8], create: bool) -> Result<Option<InodeId>> {
        if let Some((cached, id)) = &self.cache
            && cached == path
        {
            return Ok(Some(*id));
        }
        fn push(todo: &mut Vec<Name>, path: &[u8]) {
            todo.extend(path.split(|&b| b == b'/').rev().map(Name::from));
        }
        let mut stack = vec![ROOT];
        let mut todo = Vec::new();
        push(&mut todo, path);
        let mut links = 0;
        while let Some(name) = todo.pop() {
            let dir = stack[stack.len() - 1];
            match &*name {
                b"" | b"." => continue,
                b".." => {
                    if stack.len() > 1 {
                        stack.pop();
                    }
                    continue;
                }
                _ => {}
            }
            let child = self.children(dir).get(&name).copied();
            let next = match child.map(|id| (id, &self.inodes[id as usize].node)) {
                Some((id, Node::Dir(_))) => id,
                Some((_, Node::Symlink(target))) => {
                    links += 1;
                    if links > MAX_SYMLINKS {
                        bail!("too many symbolic links on the way to {:?}", String::from_utf8_lossy(path));
                    }
                    if target.starts_with(b"/") {
                        stack.truncate(1);
                    }
                    push(&mut todo, target);
                    continue;
                }
                _ if !create => return Ok(None),
                _ => {
                    ensure!(
                        name.len() <= NAME_MAX,
                        "a symbolic link on the way to {:?} has an overlong component",
                        String::from_utf8_lossy(path)
                    );
                    let id =
                        self.add(Inode { attrs: Attrs::implicit_dir(), node: Node::Dir(BTreeMap::new()) })?;
                    self.children_mut(dir).insert(name, id);
                    id
                }
            };
            stack.push(next);
        }
        let id = stack[stack.len() - 1];
        self.cache = Some((path.to_vec(), id));
        Ok(Some(id))
    }

    fn lookup(&mut self, path: &[u8]) -> Result<Option<InodeId>> {
        let (dir, name) = split_last(path);
        if name.is_empty() {
            return Ok(Some(ROOT));
        }
        Ok(self.resolve_dir(dir, false)?.and_then(|dir| self.children(dir).get(name).copied()))
    }

    fn remove(&mut self, path: &[u8]) -> Result<()> {
        let (dir, name) = split_last(path);
        if let Some(dir) = self.resolve_dir(dir, false)?
            && self.children_mut(dir).remove(name).is_some()
        {
            self.cache = None;
        }
        Ok(())
    }

    fn put(&mut self, path: &[u8], inode: Inode) -> Result<()> {
        let (dir, name) = split_last(path);
        if name.is_empty() {
            self.inodes[ROOT as usize].attrs = inode.attrs;
            return Ok(());
        }
        let parent = self
            .resolve_dir(dir, true)?
            .ok_or_else(|| anyhow!("cannot create the parent of {:?}", String::from_utf8_lossy(path)))?;
        let old = self.children(parent).get(name).copied();
        if let Some(old) = old
            && let (Node::Dir(_), Node::Dir(_)) = (&self.inodes[old as usize].node, &inode.node)
        {
            self.inodes[old as usize].attrs = inode.attrs;
            return Ok(());
        }
        let id = self.add(inode)?;
        self.set_child(parent, name, id);
        Ok(())
    }

    fn link(&mut self, path: &[u8], target: &[u8]) -> Result<()> {
        let shown = |p: &[u8]| String::from_utf8_lossy(p).into_owned();
        let id = self.lookup(target)?.ok_or_else(|| {
            anyhow!("hard link {:?} refers to {:?}, which does not exist", shown(path), shown(target))
        })?;
        ensure!(
            !matches!(self.inodes[id as usize].node, Node::Dir(_)),
            "hard link {:?} refers to the directory {:?}",
            shown(path),
            shown(target)
        );
        let (dir, name) = split_last(path);
        let parent = self
            .resolve_dir(dir, true)?
            .ok_or_else(|| anyhow!("cannot create the parent of {:?}", shown(path)))?;
        self.set_child(parent, name, id);
        Ok(())
    }

    fn set_child(&mut self, parent: InodeId, name: &[u8], id: InodeId) {
        let old = self.children_mut(parent).insert(name.into(), id);
        if old.is_some_and(|old| matches!(self.inodes[old as usize].node, Node::Dir(_) | Node::Symlink(_))) {
            self.cache = None;
        }
    }

    pub(crate) fn retain(&mut self, reachable: impl Fn(InodeId) -> bool) {
        for (id, inode) in self.inodes.iter_mut().enumerate() {
            if !reachable(id as InodeId) {
                drop(mem::replace(&mut inode.node, Node::Fifo));
                inode.attrs.xattrs = Vec::new();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, kind: EntryKind, tag: u32) -> Entry {
        Entry {
            path: path.into(),
            kind,
            mode: 0o700,
            uid: tag,
            gid: 0,
            mtime: Time::default(),
            link: Vec::new(),
            xattrs: Vec::new(),
            size: 1,
            sparse: None,
        }
    }

    fn layer(tag: u32, spec: &[&str]) -> Vec<PathChange> {
        spec.iter()
            .filter_map(|s| {
                let e = if let Some((path, target)) = s.split_once(" -> ") {
                    let mut e = entry(path, EntryKind::Symlink, tag);
                    e.link = target.into();
                    e
                } else if let Some((path, target)) = s.split_once(" = ") {
                    let mut e = entry(path, EntryKind::HardLink, tag);
                    e.link = target.into();
                    e
                } else if s.ends_with('/') {
                    entry(s, EntryKind::Dir, tag)
                } else {
                    entry(s, EntryKind::File, tag)
                };
                change_from_entry(e, tag).unwrap()
            })
            .collect()
    }

    fn dump(tree: &Tree) -> Vec<String> {
        fn walk(tree: &Tree, id: InodeId, prefix: &str, out: &mut Vec<String>) {
            for (name, &child) in tree.children(id) {
                let path = format!("{prefix}{}", String::from_utf8_lossy(name));
                let inode = tree.inode(child);
                let tag = inode.attrs.uid;
                match &inode.node {
                    Node::Dir(_) => {
                        out.push(format!("{path}/ {tag}"));
                        walk(tree, child, &format!("{path}/"), out);
                    }
                    Node::Symlink(t) => {
                        out.push(format!("{path} -> {} {tag}", String::from_utf8_lossy(t)));
                    }
                    _ => out.push(format!("{path} {tag}")),
                }
            }
        }
        let mut out = Vec::new();
        walk(tree, ROOT, "", &mut out);
        out
    }

    fn merge(layers: &[&[&str]]) -> Result<Vec<String>> {
        let mut tree = Tree::new();
        for (i, l) in layers.iter().enumerate() {
            tree.apply(layer(i as u32 + 1, l))?;
        }
        Ok(dump(&tree))
    }

    #[test]
    fn whiteouts_and_replacement() {
        assert_eq!(
            merge(&[
                &["a/", "a/x", "a/y", "b", "c/", "c/1", "d/", "d/1"],
                &["a/y", "a/.wh.y", "a/.wh.x", ".wh.nothing", "b/", "b/in", "c", "d/", "d/2"],
            ])
            .unwrap(),
            ["a/ 1", "a/y 2", "b/ 2", "b/in 2", "c 2", "d/ 2", "d/1 1", "d/2 2"]
        );
    }

    #[test]
    fn opaque_directories() {
        assert_eq!(
            merge(&[
                &["a/", "a/x", "a/s/", "a/s/y"],
                &["a/", "a/new", "a/.wh..wh..opq", "a/s/", "a/s/z", "a/.wh..wh.plnk"],
            ])
            .unwrap(),
            ["a/ 2", "a/new 2", "a/s/ 2", "a/s/z 2"]
        );
    }

    #[test]
    fn whiteout_of_a_replaced_directory() {
        assert_eq!(merge(&[&["a/", "a/x"], &[".wh.a", "a/", "a/y"], &[".wh.a"]]).unwrap(), [""; 0]);
        assert_eq!(merge(&[&["a/", "a/x"], &["a/", "a/y", ".wh.a"]]).unwrap(), ["a/ 2", "a/y 2"]);
    }

    #[test]
    fn symlinked_parents() {
        assert_eq!(
            merge(&[
                &["usr/", "usr/lib/", "lib -> usr/lib", "abs -> /usr/lib/../new"],
                &["lib/x", "abs/y"],
                &["lib/.wh.x"],
            ])
            .unwrap(),
            [
                "abs -> /usr/lib/../new 1",
                "lib -> usr/lib 1",
                "usr/ 1",
                "usr/lib/ 1",
                "usr/new/ 0",
                "usr/new/y 2",
            ]
        );
        assert!(merge(&[&["a -> b", "b -> a", "a/x"]]).is_err());
        assert_eq!(merge(&[&["d/", "l -> d"], &["l/", "l/x"]]).unwrap(), ["d/ 1", "l/ 2", "l/x 2"]);
        assert_eq!(merge(&[&["l -> ../../..", "l/x"]]).unwrap(), ["l -> ../../.. 1", "x 1"]);
    }

    #[test]
    fn cache_is_invalidated() {
        assert_eq!(merge(&[&["d/a", "e/", "d -> e", "d/b"]]).unwrap(), ["d -> e 1", "e/ 1", "e/b 1"]);
        assert_eq!(merge(&[&["d/a"], &["d/b", "d", "d/c"]]).unwrap(), ["d/ 0", "d/c 2"]);
    }

    #[test]
    fn hard_links() {
        let mut tree = Tree::new();
        tree.apply(layer(1, &["a", "b = a"])).unwrap();
        tree.apply(layer(2, &["c = b", "a", "a = a"])).unwrap();
        assert_eq!(dump(&tree), ["a 2", "b 1", "c 1"]);
        let id = |t: &mut Tree, p: &[u8]| t.lookup(p).unwrap().unwrap();
        assert_eq!(id(&mut tree, b"b"), id(&mut tree, b"c"));
        assert!(merge(&[&["b = missing"]]).is_err());
        assert!(merge(&[&["d/", "b = d"]]).is_err());
    }

    #[test]
    fn hostile_names() {
        assert_eq!(normalize(b"../../etc/./passwd").unwrap(), b"etc/passwd");
        assert_eq!(normalize(b"/a//b/../c/").unwrap(), b"a/c");
        assert_eq!(normalize(b"./").unwrap(), b"");
        assert!(normalize(b"a\0b").is_err());
        assert!(normalize(&[b'x'; 256]).is_err());
        assert!(normalize(&b"x/".repeat(3000)).is_err());
        for bad in ["a/.wh.", ".wh..", ".wh..."] {
            assert!(change_from_entry(entry(bad, EntryKind::File, 0), 0).is_err(), "{bad}");
        }
        assert!(change_from_entry(entry("..", EntryKind::File, 0), 0).is_err());
    }
}
