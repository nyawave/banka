use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use banka_os::{FileLock, OpenOptionsExt, sync_dir};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    Credentials, Digest, Platform, Progress, Reference, RegistryError,
    erofs::{self, ImageWriter},
    layer::{self, ConvertedLayer},
    oci::{Client, Descriptor, ResolvedImage},
    tree::Tree,
};

/// Raised whenever images written by older versions must not be used any more.
const FORMAT: u32 = 1;
const ROOTFS: &str = "rootfs.erofs";
const METADATA: &str = "image.json";
const TRASH: &str = "trash";
const NEW_REF: &str = "new-ref";
const MAX_PARALLEL_LAYERS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PullPolicy {
    #[default]
    Missing,
    Always,
}

#[derive(Debug, Clone, Default)]
pub struct PullOptions {
    pub credentials: Option<Credentials>,
    pub platform: Option<Platform>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImageConfig {
    pub env: Vec<String>,
    pub user: String,
    pub workdir: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub reference: String,
    pub digest: Digest,
    pub rootfs: PathBuf,
    pub config: ImageConfig,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GcReport {
    pub images: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ImageStore {
    root: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct RefRecord {
    reference: String,
    digest: Digest,
}

#[derive(Serialize, Deserialize)]
struct ImageRecord {
    format: u32,
    digest: Digest,
    config: ImageConfig,
}

#[derive(Deserialize)]
struct OciConfig {
    architecture: Option<String>,
    os: Option<String>,
    config: Option<OciRunConfig>,
    rootfs: OciRootfs,
}

#[derive(Deserialize, Default)]
struct OciRunConfig {
    #[serde(rename = "Env")]
    env: Option<Vec<String>>,
    #[serde(rename = "User")]
    user: Option<String>,
    #[serde(rename = "WorkingDir")]
    workdir: Option<String>,
    #[serde(rename = "Entrypoint")]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd")]
    cmd: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct OciRootfs {
    diff_ids: Option<Vec<Digest>>,
}

impl ImageStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        let root = std::path::absolute(&dir)
            .with_context(|| format!("invalid image store path {}", dir.display()))?;
        let store = Self { root };
        for dir in ["", "refs", "images", "tmp"] {
            let dir = store.root.join(dir);
            banka_os::create_private_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let _guard = store.lock()?;
        store.clean_tmp()?;
        Ok(store)
    }

    pub fn pull(&self, reference: &str, policy: PullPolicy, progress: &dyn Progress) -> Result<Image> {
        self.pull_with(reference, policy, &PullOptions::default(), progress)
    }

    pub fn pull_with(
        &self,
        reference: &str,
        policy: PullPolicy,
        options: &PullOptions,
        progress: &dyn Progress,
    ) -> Result<Image> {
        let reference: Reference = reference.parse()?;
        if policy == PullPolicy::Missing
            && let Some(image) = self.find(&reference)?
        {
            return Ok(image);
        }
        let mirrors = if options.credentials.is_none() { reference.mirrors() } else { Vec::new() };
        self.download_from_any(&reference, &mirrors, options, progress)
            .with_context(|| format!("cannot pull {reference}"))
    }

    fn download_from_any(
        &self,
        reference: &Reference,
        mirrors: &[Reference],
        options: &PullOptions,
        progress: &dyn Progress,
    ) -> Result<Image> {
        let unavailable = |e: &anyhow::Error| {
            let e = e.downcast_ref();
            matches!(e, Some(RegistryError::Status { .. } | RegistryError::Network { .. }))
        };
        let mut result = self.download(reference, reference, options, progress);
        for mirror in mirrors {
            let Err(e) = &result else { break };
            if !unavailable(e) {
                break;
            }
            progress.message(&format!("{e:#}; trying {}", mirror.registry()));
            match self.download(reference, mirror, options, progress) {
                Err(_) => {}
                ok => result = ok,
            }
        }
        result
    }

    pub fn get(&self, reference: &str) -> Result<Option<Image>> {
        self.find(&reference.parse()?)
    }

    pub fn list(&self) -> Result<Vec<Image>> {
        let mut out = Vec::new();
        for (_, record) in self.refs()? {
            out.extend(self.load(&record.reference, &record.digest)?);
        }
        out.sort_by(|a, b| a.reference.cmp(&b.reference));
        Ok(out)
    }

    pub fn remove(&self, reference: &str) -> Result<bool> {
        let reference: Reference = reference.parse()?;
        let _guard = self.lock()?;
        let path = self.ref_path(&reference);
        let Some(record) = read_json::<RefRecord>(&path)? else {
            return Ok(false);
        };
        fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
        sync_dir(&self.root.join("refs"))?;
        let shared = self.refs()?.iter().any(|(_, r)| r.digest == record.digest);
        if !shared {
            self.delete_image(&self.image_dir(&record.digest))?;
        }
        Ok(true)
    }

    /// Pass the digests of all images that existing sandboxes were created from.
    pub fn gc(&self, keep: &[Digest]) -> Result<GcReport> {
        let _guard = self.lock()?;
        self.clean_tmp()?;
        let used: Vec<Digest> = self.refs()?.into_iter().map(|(_, r)| r.digest).collect();
        let mut report = GcReport::default();
        for entry in read_dir(&self.root.join("images"))? {
            let digest =
                entry.file_name().to_str().and_then(|name| format!("sha256:{name}").parse::<Digest>().ok());
            let path = entry.path();
            let valid = || {
                read_json::<ImageRecord>(&path.join(METADATA))
                    .is_ok_and(|r| r.is_some_and(|r| r.format == FORMAT))
            };
            if digest.is_some_and(|d| keep.contains(&d) || used.contains(&d) && valid()) {
                continue;
            }
            report.bytes += banka_os::allocated(&path.join(ROOTFS)).unwrap_or(0);
            report.images += 1;
            self.delete_image(&path)?;
        }
        Ok(report)
    }

    /// Never held during network access.
    fn lock(&self) -> Result<FileLock> {
        let path = self.root.join("lock");
        FileLock::acquire(&path, true).with_context(|| format!("cannot lock {}", path.display()))
    }

    fn image_dir(&self, digest: &Digest) -> PathBuf {
        self.root.join("images").join(digest.hex())
    }

    fn ref_path(&self, reference: &Reference) -> PathBuf {
        let key = Digest::of(reference.to_string().as_bytes());
        self.root.join("refs").join(key.hex())
    }

    fn refs(&self) -> Result<Vec<(PathBuf, RefRecord)>> {
        let mut out = Vec::new();
        for entry in read_dir(&self.root.join("refs"))? {
            let path = entry.path();
            if let Some(record) = read_json(&path)? {
                out.push((path, record));
            }
        }
        Ok(out)
    }

    fn find(&self, reference: &Reference) -> Result<Option<Image>> {
        match read_json::<RefRecord>(&self.ref_path(reference))? {
            Some(record) => self.load(&record.reference, &record.digest),
            None => Ok(None),
        }
    }

    fn load(&self, reference: &str, digest: &Digest) -> Result<Option<Image>> {
        let dir = self.image_dir(digest);
        let Some(record) = read_json::<ImageRecord>(&dir.join(METADATA))? else {
            return Ok(None);
        };
        let rootfs = dir.join(ROOTFS);
        let size = match banka_os::allocated(&rootfs) {
            Ok(size) => size,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(e).with_context(|| format!("cannot access {}", rootfs.display()));
            }
        };
        if record.format != FORMAT || record.digest != *digest {
            return Ok(None);
        }
        Ok(Some(Image {
            reference: reference.to_owned(),
            digest: *digest,
            rootfs,
            config: record.config,
            size,
        }))
    }

    fn download(
        &self,
        reference: &Reference,
        source: &Reference,
        options: &PullOptions,
        progress: &dyn Progress,
    ) -> Result<Image> {
        let platform = options.platform.clone().unwrap_or_else(Platform::host);
        let cancelled = AtomicBool::new(false);
        let client = Client::new(source, options.credentials.clone(), progress, &cancelled)?;
        let resolved = client.resolve(source, &platform)?;
        let digest = resolved.digest;
        if let Some(image) = self.publish(reference, &digest, None)? {
            return Ok(image);
        }

        let tmp = self.root.join("tmp");
        let lock_path = tmp.join(format!("{}.lock", digest.hex()));
        let lock = match FileLock::try_acquire(&lock_path, true)? {
            Some(lock) => lock,
            None => {
                progress.message("waiting for another process that is pulling this image");
                FileLock::acquire(&lock_path, true)?
            }
        };
        let staging = tmp.join(digest.hex());
        let result = match self.publish(reference, &digest, None) {
            Ok(None) => build(&client, &resolved, &platform, &staging, &cancelled, progress)
                .and_then(|()| self.publish(reference, &digest, Some(&staging)))
                .and_then(|image| image.context("the image was removed while it was pulled")),
            Ok(Some(image)) => Ok(image),
            Err(e) => Err(e),
        };
        let _ = remove_all(&staging);
        let _ = lock.remove(&lock_path);
        result
    }

    fn publish(
        &self,
        reference: &Reference,
        digest: &Digest,
        staged: Option<&Path>,
    ) -> Result<Option<Image>> {
        let name = reference.to_string();
        let _guard = self.lock()?;
        if let Some(staged) = staged {
            let dir = self.image_dir(digest);
            if dir.exists() {
                self.delete_image(&dir)?;
            }
            fs::rename(staged, &dir)
                .with_context(|| format!("cannot move the image to {}", dir.display()))?;
            sync_dir(&self.root.join("images"))?;
        }
        let Some(image) = self.load(&name, digest)? else {
            return Ok(None);
        };
        let path = self.ref_path(reference);
        let current = read_json::<RefRecord>(&path)?;
        if current.is_none_or(|r| r.digest != *digest) {
            let record = RefRecord { reference: name, digest: *digest };
            let tmp = self.root.join("tmp").join(NEW_REF);
            write_json(&tmp, &record)?;
            fs::rename(&tmp, &path).with_context(|| format!("cannot replace {}", path.display()))?;
            sync_dir(&self.root.join("refs"))?;
        }
        Ok(Some(image))
    }

    /// Needs the store lock.
    fn delete_image(&self, dir: &Path) -> Result<()> {
        let trash = self.root.join("tmp").join(TRASH);
        remove_all(&trash)?;
        match fs::rename(dir, &trash) {
            Ok(()) => remove_all(&trash),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("cannot remove {}", dir.display())),
        }
    }

    fn clean_tmp(&self) -> Result<()> {
        let tmp = self.root.join("tmp");
        remove_all(&tmp.join(TRASH))?;
        remove_all(&tmp.join(NEW_REF))?;
        let mut names: Vec<_> = read_dir(&tmp)?
            .iter()
            .map(|e| {
                let mut path = e.path();
                path.set_extension("");
                path
            })
            .collect();
        names.sort();
        names.dedup();
        for staging in names {
            let lock_path = staging.with_extension("lock");
            if let Some(lock) = FileLock::try_acquire(&lock_path, true)
                .with_context(|| format!("cannot lock {}", lock_path.display()))?
            {
                remove_all(&staging)?;
                lock.remove(&lock_path).with_context(|| format!("cannot remove {}", lock_path.display()))?;
            }
        }
        Ok(())
    }
}

fn build(
    client: &Client<'_>,
    resolved: &ResolvedImage,
    platform: &Platform,
    staging: &Path,
    cancelled: &AtomicBool,
    progress: &dyn Progress,
) -> Result<()> {
    let manifest = &resolved.manifest;
    let config = client.small_blob(&manifest.config).context("cannot fetch the image configuration")?;
    let config: OciConfig = serde_json::from_slice(&config).context("malformed image configuration")?;
    let (os, architecture) = (
        config.os.as_deref().unwrap_or(&platform.os),
        config.architecture.as_deref().unwrap_or(&platform.architecture),
    );
    if (os, architecture) != (&platform.os, &platform.architecture) {
        bail!(RegistryError::NoMatchingPlatform {
            wanted: platform.to_string(),
            available: format!("{os}/{architecture}"),
        });
    }
    let diff_ids = config.rootfs.diff_ids.unwrap_or_default();
    ensure!(
        diff_ids.len() == manifest.layers.len(),
        "the image has {} layers but its configuration lists {}",
        manifest.layers.len(),
        diff_ids.len()
    );
    if let Some(layer) = manifest
        .layers
        .iter()
        .find(|l| l.media_type.contains("encrypted") || l.media_type.contains("foreign"))
    {
        bail!(RegistryError::Unsupported(format!("layers of type {} are not supported", layer.media_type)));
    }

    remove_all(staging)?;
    banka_os::create_private_dir(staging).with_context(|| format!("cannot create {}", staging.display()))?;
    let writer = ImageWriter::create(&staging.join(ROOTFS))?;
    let layers: Vec<(&Descriptor, Digest)> = manifest.layers.iter().zip(diff_ids).collect();
    let layers = fetch_layers(client, &layers, &writer, cancelled, progress)?;
    let mut tree = Tree::new();
    for (i, changes) in layers.into_iter().enumerate() {
        tree.apply(changes).with_context(|| format!("cannot apply layer {}", i + 1))?;
    }
    let mut options = erofs::Options::default();
    options.uuid.copy_from_slice(&resolved.digest.as_bytes()[..16]);
    options.label[..5].copy_from_slice(b"banka");
    let summary = writer.finish(tree, &options)?;
    tracing::debug!(
        digest = %resolved.digest,
        inodes = summary.inodes,
        size = summary.size,
        "image converted"
    );

    let run = config.config.unwrap_or_default();
    write_json(
        &staging.join(METADATA),
        &ImageRecord {
            format: FORMAT,
            digest: resolved.digest,
            config: ImageConfig {
                env: run.env.unwrap_or_default(),
                user: run.user.unwrap_or_default(),
                workdir: run.workdir.unwrap_or_default(),
                entrypoint: run.entrypoint.unwrap_or_default(),
                cmd: run.cmd.unwrap_or_default(),
            },
        },
    )?;
    sync_dir(staging)?;
    Ok(())
}

fn fetch_layers(
    client: &Client<'_>,
    layers: &[(&Descriptor, Digest)],
    writer: &ImageWriter,
    cancelled: &AtomicBool,
    progress: &dyn Progress,
) -> Result<Vec<Vec<crate::tree::PathChange>>> {
    let mut unique: Vec<(&Descriptor, Digest)> = Vec::new();
    let mut source = Vec::with_capacity(layers.len());
    for &(blob, diff_id) in layers {
        let known = unique.iter().position(|(b, d)| (b.digest, *d) == (blob.digest, diff_id));
        source.push(known.unwrap_or(unique.len()));
        if known.is_none() {
            unique.push((blob, diff_id));
        }
    }
    progress.begin(unique.len(), unique.iter().map(|(b, _)| b.size).sum());
    let mut order: Vec<usize> = (0..unique.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(unique[i].0.size));

    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<_>>> = unique.iter().map(|_| Mutex::new(None)).collect();
    let failure = Mutex::new(None);
    let work = || {
        while let Some(&index) = order.get(next.fetch_add(1, Ordering::Relaxed)) {
            let (blob, diff_id) = &unique[index];
            match fetch_layer(client, blob, diff_id, writer, cancelled) {
                Ok(changes) => {
                    *results[index].lock().unwrap_or_else(PoisonError::into_inner) = Some(changes);
                }
                Err(e) => {
                    failure.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert(e);
                    cancelled.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }
    };
    thread::scope(|scope| -> Result<()> {
        for _ in 1..unique.len().min(MAX_PARALLEL_LAYERS) {
            thread::Builder::new()
                .name("layer".to_owned())
                .spawn_scoped(scope, work)
                .inspect_err(|_| cancelled.store(true, Ordering::Relaxed))
                .context("cannot start a thread")?;
        }
        work();
        Ok(())
    })?;
    if let Some(e) = failure.into_inner().unwrap_or_else(PoisonError::into_inner) {
        return Err(e);
    }
    let mut results: Vec<_> =
        results.into_iter().map(|r| r.into_inner().unwrap_or_else(PoisonError::into_inner)).collect();
    source
        .iter()
        .enumerate()
        .map(|(i, &from)| {
            let result =
                if source[i + 1..].contains(&from) { results[from].clone() } else { results[from].take() };
            result.ok_or_else(|| anyhow!("layer {} was not converted", i + 1))
        })
        .collect()
}

fn fetch_layer(
    client: &Client<'_>,
    blob: &Descriptor,
    expected_diff_id: &Digest,
    writer: &ImageWriter,
    cancelled: &AtomicBool,
) -> Result<Vec<crate::tree::PathChange>> {
    let ConvertedLayer { changes, blob_digest, diff_id } =
        layer::convert(client.blob(blob), writer, cancelled)
            .with_context(|| format!("layer {}", blob.digest))?;
    for (what, expected, actual) in
        [("layer", blob.digest, blob_digest), ("uncompressed layer", *expected_diff_id, diff_id)]
    {
        if expected != actual {
            bail!(RegistryError::DigestMismatch { what: what.into(), expected, actual });
        }
    }
    Ok(changes)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(data) => Ok(serde_json::from_slice(&data)
            .inspect_err(|e| tracing::warn!("ignoring the damaged {}: {e}", path.display()))
            .ok()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let write = || -> Result<()> {
        let mut file = OpenOptions::new().write(true).create(true).truncate(true).private().open(path)?;
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        Ok(())
    };
    write().with_context(|| format!("cannot write {}", path.display()))
}

fn read_dir(path: &Path) -> Result<Vec<fs::DirEntry>> {
    fs::read_dir(path).and_then(Iterator::collect).with_context(|| format!("cannot list {}", path.display()))
}

fn remove_all(path: &Path) -> Result<()> {
    let result = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) => Err(e),
    };
    match result {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("cannot remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
