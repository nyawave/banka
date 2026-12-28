use std::{
    io::{self, BufRead, Read},
    mem,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

use anyhow::{Context, Result, anyhow, bail};

use crate::{
    Digest, RegistryError,
    digest::Hasher,
    erofs::ImageWriter,
    tar::{EntryKind, TarReader},
    tree::{PathChange, change_from_entry},
};

const CHUNK: usize = 256 << 10;
const QUEUE: usize = 4;

pub(crate) struct ConvertedLayer {
    pub(crate) changes: Vec<PathChange>,
    pub(crate) blob_digest: Digest,
    pub(crate) diff_id: Digest,
}

/// Nothing is verified here: the caller must compare both digests before it trusts the result.
pub(crate) fn convert(
    source: impl Read + Send,
    image: &ImageWriter,
    cancelled: &AtomicBool,
) -> Result<ConvertedLayer> {
    let pool = Pool::default();
    let (raw_tx, raw_rx) = sync_channel(QUEUE);
    let (hash_tx, hash_rx) = sync_channel::<Arc<Chunk>>(QUEUE);
    let (tar_tx, tar_rx) = sync_channel(QUEUE);
    thread::scope(|scope| {
        let pool = &pool;
        let spawn = |name: &str| thread::Builder::new().name(name.to_owned());
        let read = spawn("layer-read")
            .spawn_scoped(scope, move || hash_and_forward(source, pool, &raw_tx, cancelled))
            .context("cannot start a thread")?;
        let unpack = spawn("layer-unpack")
            .spawn_scoped(scope, move || decompress(ChunkReader::new(raw_rx), pool, &[hash_tx, tar_tx]))
            .context("cannot start a thread")?;
        let hash = spawn("layer-hash")
            .spawn_scoped(scope, move || {
                let mut hasher = Hasher::new();
                for chunk in hash_rx {
                    hasher.update(&chunk.data);
                }
                hasher.finish()
            })
            .context("cannot start a thread")?;

        let mut input = ChunkReader::new(tar_rx);
        let changes = unpack_tar(&mut input, image);
        if changes.is_ok() {
            // The digests cover everything, including what follows the end of the archive.
            while input.next_chunk() {}
        }
        drop(input);

        // A stage whose predecessor failed sees a truncated stream, so the first error is the
        // interesting one. A stage whose successor failed just stops.
        let blob_digest = join(read)?;
        join(unpack)?;
        let changes = changes?;
        Ok(ConvertedLayer {
            changes,
            blob_digest: blob_digest.context("the layer was not read completely")?,
            diff_id: hash.join().map_err(|_| anyhow!("a hashing thread panicked"))?,
        })
    })
}

fn join<T>(handle: thread::ScopedJoinHandle<'_, Result<T>>) -> Result<T> {
    handle.join().unwrap_or_else(|_| Err(anyhow!("a layer conversion thread panicked")))
}

fn hash_and_forward(
    mut source: impl Read,
    pool: &Pool,
    next: &SyncSender<Arc<Chunk>>,
    cancelled: &AtomicBool,
) -> Result<Option<Digest>> {
    let mut hasher = Hasher::new();
    loop {
        if cancelled.load(Ordering::Relaxed) {
            bail!(RegistryError::Cancelled);
        }
        let mut chunk = pool.get();
        let eof = fill(&mut source, &mut chunk.data).map_err(|e| {
            e.downcast::<RegistryError>().map_or_else(anyhow::Error::from, anyhow::Error::from)
        })?;
        if !chunk.data.is_empty() {
            hasher.update(&chunk.data);
            if next.send(Arc::new(chunk)).is_err() {
                return Ok(None);
            }
        }
        if eof {
            return Ok(Some(hasher.finish()));
        }
    }
}

fn fill(source: &mut impl Read, buffer: &mut Vec<u8>) -> io::Result<bool> {
    buffer.resize(CHUNK, 0);
    let mut have = 0;
    let result = loop {
        if have == CHUNK {
            break Ok(false);
        }
        match source.read(&mut buffer[have..]) {
            Ok(0) => break Ok(true),
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    buffer.truncate(have);
    result
}

fn decompress(mut input: ChunkReader, pool: &Pool, next: &[SyncSender<Arc<Chunk>>; 2]) -> Result<()> {
    let magic: [u8; 4] = {
        let head = input.fill_buf()?;
        std::array::from_fn(|i| head.get(i).copied().unwrap_or(0))
    };
    match magic {
        [0x1f, 0x8b, ..] => {
            pump(flate2::bufread::MultiGzDecoder::new(&mut input), pool, next).context("invalid gzip data")?
        }
        [0x28, 0xb5, 0x2f, 0xfd] | [0x50..=0x5f, 0x2a, 0x4d, 0x18] => {
            let decoder = zstd::stream::read::Decoder::with_buffer(&mut input)
                .context("cannot start zstd decompression")?;
            pump(decoder, pool, next).context("invalid zstd data")?;
        }
        _ => pump(&mut input, pool, next)?,
    }
    Ok(())
}

fn pump(mut source: impl Read, pool: &Pool, next: &[SyncSender<Arc<Chunk>>; 2]) -> io::Result<()> {
    loop {
        let mut chunk = pool.get();
        let eof = fill(&mut source, &mut chunk.data)?;
        if !chunk.data.is_empty() {
            let chunk = Arc::new(chunk);
            if next.iter().any(|n| n.send(chunk.clone()).is_err()) {
                return Ok(());
            }
        }
        if eof {
            return Ok(());
        }
    }
}

pub(crate) fn unpack_tar(input: impl BufRead, image: &ImageWriter) -> Result<Vec<PathChange>> {
    let mut tar = TarReader::new(input);
    let mut out = image.stream();
    let mut changes = Vec::new();
    while let Some(mut entry) = tar.next_entry().context("invalid layer archive")? {
        let mut start = 0;
        if entry.kind == EntryKind::File {
            let write = |tar: &mut TarReader<_>, out: &mut _| -> io::Result<u32> {
                store_file(tar, out, entry.size, entry.sparse.as_deref())
            };
            start = write(&mut tar, &mut out)
                .with_context(|| format!("cannot store {:?}", String::from_utf8_lossy(&entry.path)))?;
            entry.sparse = None;
        }
        changes.extend(change_from_entry(entry, start)?);
    }
    out.finish().context("cannot write to the image")?;
    Ok(changes)
}

fn store_file(
    tar: &mut TarReader<impl BufRead>,
    out: &mut crate::erofs::DataStream<'_>,
    size: u64,
    sparse: Option<&[(u64, u64)]>,
) -> io::Result<u32> {
    let start = out.begin(size)?;
    let whole = [(0, size)];
    let mut at = 0;
    for &(offset, len) in sparse.unwrap_or(&whole) {
        out.write_zeros(offset - at)?;
        let mut left = len;
        while left > 0 {
            let data = tar.data()?;
            let n = data.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            out.write(&data[..n])?;
            tar.consume(n);
            left -= n as u64;
        }
        at = offset + len;
    }
    out.write_zeros(size - at)?;
    out.end();
    Ok(start)
}

#[derive(Default)]
struct Pool(Arc<Mutex<Vec<Vec<u8>>>>);

struct Chunk {
    data: Vec<u8>,
    home: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Pool {
    fn get(&self) -> Chunk {
        let recycled = self.0.lock().unwrap_or_else(PoisonError::into_inner).pop();
        Chunk { data: recycled.unwrap_or_default(), home: self.0.clone() }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.home.lock().unwrap_or_else(PoisonError::into_inner).push(mem::take(&mut self.data));
    }
}

struct ChunkReader {
    source: Receiver<Arc<Chunk>>,
    current: Option<Arc<Chunk>>,
    at: usize,
}

impl ChunkReader {
    fn new(source: Receiver<Arc<Chunk>>) -> Self {
        Self { source, current: None, at: 0 }
    }

    fn next_chunk(&mut self) -> bool {
        self.current = None;
        self.at = 0;
        self.current = self.source.recv().ok();
        self.current.is_some()
    }
}

impl BufRead for ChunkReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.current.as_ref().is_none_or(|c| self.at >= c.data.len()) {
            self.next_chunk();
        }
        Ok(self.current.as_ref().map_or(&[], |c| &c.data[self.at..]))
    }

    fn consume(&mut self, n: usize) {
        self.at += n;
    }
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let data = self.fill_buf()?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        self.consume(n);
        Ok(n)
    }
}
