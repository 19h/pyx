//! File access that avoids the blocking thread pool when the kernel already has the data.

use crate::BoxError;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body, Frame, SizeHint};
use std::fs::File;
use std::io;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// Largest piece of a file held in memory for one response
const CHUNK: u64 = 256 * 1024;

/// Whether to use only the slow, portable way. For tests, in debug builds.
fn portable_only() -> bool {
    static PORTABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PORTABLE.get_or_init(|| cfg!(debug_assertions) && std::env::var_os("PYX_PORTABLE_IO").is_some())
}

/// Where a file is stored
#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Storage {
    Disk,
    Memory,
    /// Opening, reading or closing a file can wait for a server, for another process, or for
    /// maintenance of the file system. Such a wait on one of the few threads that handle all
    /// connections could stop the whole server.
    MayBlock,
}

#[cfg(target_os = "linux")]
impl Storage {
    /// Of an open file or directory. Blocking.
    fn of(file: impl std::os::fd::AsFd) -> rustix::io::Result<Self> {
        // From linux/magic.h. Missing on purpose: ZFS, where a rollback, a receive or a failed
        // pool blocks everything, and overlayfs, whose layers can be on any file system.
        const EXT4: u32 = 0xEF53;
        const XFS: u32 = 0x5846_5342;
        const BTRFS: u32 = 0x9123_683E;
        const F2FS: u32 = 0xF2F5_2010;
        const TMPFS: u32 = 0x0102_1994;
        Ok(match rustix::fs::fstatfs(file)?.f_type as u32 {
            EXT4 | XFS | BTRFS | F2FS => Self::Disk,
            TMPFS => Self::Memory,
            _ => Self::MayBlock,
        })
    }
}

/// Identifies a mounted file system
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq)]
struct Mount {
    device: (u32, u32),
    id: u64,
    /// Whether the numbers are never used again. Otherwise, another file system can get them.
    unique: bool,
}

#[cfg(target_os = "linux")]
impl Mount {
    /// The one that a directory is on. Never waits.
    fn of(directory: &impl std::os::fd::AsFd) -> rustix::io::Result<Self> {
        use rustix::fs::{AtFlags, StatxFlags, statx};
        // Since Linux 6.8. Older versions ignore it.
        const MNT_ID_UNIQUE: StatxFlags = StatxFlags::from_bits_retain(0x4000);
        let flags = AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC;
        let found = statx(directory, "", flags, MNT_ID_UNIQUE)?;
        Ok(Self {
            device: (found.stx_dev_major, found.stx_dev_minor),
            id: found.stx_mnt_id,
            unique: found.stx_mask & MNT_ID_UNIQUE.bits() != 0,
        })
    }
}

/// The file systems seen so far, and when they were examined
#[cfg(target_os = "linux")]
static KNOWN: parking_lot::RwLock<Vec<(Mount, Storage, Instant)>> = parking_lot::RwLock::new(Vec::new());

/// None until [`CachedDir::examine`] has run.
#[cfg(target_os = "linux")]
fn known_storage(mount: Mount) -> Option<Storage> {
    let known = KNOWN.read();
    let (_, storage, examined) = known.iter().find(|(known, ..)| *known == mount)?;
    (mount.unique || examined.elapsed() < Duration::from_secs(10)).then_some(*storage)
}

/// Opens files below a directory without ever waiting for a disk.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct CachedDir {
    directory: std::os::fd::OwnedFd,
    /// Never [`Storage::MayBlock`]
    storage: Storage,
}

/// The answer is not in the kernel's cache, or needs a closer look.
#[derive(Debug)]
pub struct NotCached;

#[cfg(target_os = "linux")]
impl CachedDir {
    pub fn open(path: &std::path::Path) -> Result<Self, NotCached> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        if portable_only() {
            return Err(NotCached);
        }
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = openat2(CWD, path, flags, Mode::empty(), ResolveFlags::CACHED)
            .map_err(|_| NotCached)?;
        let mount = Mount::of(&directory).map_err(|_| NotCached)?;
        match known_storage(mount) {
            Some(Storage::MayBlock) | None => Err(NotCached),
            Some(storage) => Ok(Self { directory, storage }),
        }
    }

    /// Find out whether [`Self::open`] may be used for a directory. Blocking.
    pub fn examine(path: &std::path::Path) {
        use rustix::fs::{Mode, OFlags, open};
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let Ok(directory) = open(path, flags, Mode::empty()) else { return };
        let Ok(mount) = Mount::of(&directory) else { return };
        if known_storage(mount).is_none()
            && let Ok(storage) = Storage::of(&directory)
        {
            let mut known = KNOWN.write();
            known.retain(|(known, ..)| *known != mount);
            known.push((mount, storage, Instant::now()));
        }
    }

    /// Open a file or directory. None if it does not exist.
    ///
    /// SECURITY: the kernel refuses every path that leaves the directory, also through
    /// symlinks and while files are being moved.
    pub fn open_file(&self, path: &std::path::Path) -> Result<Option<ServedFile>, NotCached> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
        // Without NONBLOCK, opening a pipe waits for its other end.
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        // Other file systems mounted below the directory may block.
        let resolve = ResolveFlags::BENEATH
            | ResolveFlags::NO_XDEV
            | ResolveFlags::NO_MAGICLINKS
            | ResolveFlags::CACHED;
        match openat2(&self.directory, path, flags, Mode::empty(), resolve) {
            Ok(fd) => Ok(Some(ServedFile::new(File::from(fd), self.storage))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => Err(NotCached),
        }
    }
}

/// An open file
pub struct ServedFile {
    /// None only while being dropped
    file: Option<File>,
    storage: Storage,
}

impl ServedFile {
    pub fn new(file: File, storage: Storage) -> Self {
        Self { file: Some(file), storage }
    }
}

impl std::ops::Deref for ServedFile {
    type Target = File;

    fn deref(&self) -> &File {
        self.file.as_ref().expect("only taken by drop")
    }
}

impl Drop for ServedFile {
    fn drop(&mut self) {
        let file = self.file.take();
        // Closing can also wait.
        if self.storage == Storage::MayBlock
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn_blocking(move || drop(file));
        }
    }
}

/// Read what is in memory. None if that needs the disk or is not supported.
#[cfg(target_os = "linux")]
fn read_cached(file: &ServedFile, offset: u64, length: usize) -> Option<Bytes> {
    use std::os::fd::AsRawFd;
    if portable_only() {
        return None;
    }
    let mut buffer = BytesMut::with_capacity(length);
    let spare = buffer.spare_capacity_mut();
    let target = libc::iovec {
        iov_base: spare.as_mut_ptr().cast(),
        iov_len: length.min(spare.len()),
    };
    let offset = libc::off64_t::try_from(offset).ok()?;
    // SAFETY: `target` describes writable memory owned by `buffer`, which outlives the call.
    let read = |flags| unsafe { libc::preadv2(file.as_raw_fd(), &target, 1, offset, flags) };
    let mut result = read(libc::RWF_NOWAIT);
    if result < 0
        && file.storage == Storage::Memory
        && io::Error::last_os_error().raw_os_error() == Some(libc::EOPNOTSUPP)
    {
        result = read(0);
    }
    let read = usize::try_from(result).ok().filter(|n| *n > 0)?;
    // SAFETY: the kernel has just written this many bytes, at most `iov_len`.
    unsafe { buffer.set_len(read) };
    Some(buffer.freeze())
}

#[cfg(not(target_os = "linux"))]
fn read_cached(_: &ServedFile, _: u64, _: usize) -> Option<Bytes> {
    None
}

#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
}

fn read_blocking(file: &File, offset: u64, length: usize) -> io::Result<Bytes> {
    let mut buffer = BytesMut::zeroed(length);
    loop {
        match read_at(file, &mut buffer, offset) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            read => {
                buffer.truncate(read?);
                return Ok(buffer.freeze());
            }
        }
    }
}

/// Part of a file as a response body
pub struct FileBody {
    file: Arc<ServedFile>,
    offset: u64,
    remaining: u64,
    reading: Option<JoinHandle<io::Result<Bytes>>>,
}

impl FileBody {
    pub fn new(file: ServedFile, offset: u64, length: u64) -> Self {
        Self { file: Arc::new(file), offset, remaining: length, reading: None }
    }
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let (offset, length) = (self.offset, self.remaining.min(CHUNK) as usize);
        let cached = match self.reading {
            None => read_cached(&self.file, offset, length),
            Some(_) => None,
        };
        let data = match cached {
            Some(data) => data,
            None => {
                let mut reading = self.reading.take().unwrap_or_else(|| {
                    let file = Arc::clone(&self.file);
                    tokio::task::spawn_blocking(move || read_blocking(&file, offset, length))
                });
                let Poll::Ready(result) = Pin::new(&mut reading).poll(cx) else {
                    self.reading = Some(reading);
                    return Poll::Pending;
                };
                result??
            }
        };
        if data.is_empty() {
            // Content-Length has already been sent, so the response must not look complete.
            self.remaining = 0;
            let error = io::Error::new(io::ErrorKind::UnexpectedEof, "file became shorter");
            return Poll::Ready(Some(Err(error.into())));
        }
        self.offset += data.len() as u64;
        self.remaining -= data.len() as u64;
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn served(file: &tempfile::NamedTempFile) -> ServedFile {
        ServedFile::new(file.reopen().unwrap(), Storage::Disk)
    }

    #[tokio::test]
    async fn reads_exactly_the_requested_part() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &data).unwrap();
        for (start, length) in [(0, 1_000_000), (0, 0), (5, 1), (1, 300_000), (262_144, 262_144), (999_999, 1)] {
            let body = FileBody::new(served(&file), start as u64, length as u64);
            assert_eq!(body.size_hint().exact(), Some(length as u64));
            let read = body.collect().await.unwrap().to_bytes();
            assert!(read == data[start..start + length], "{length} from {start}");
            let slow = read_blocking(&file.reopen().unwrap(), start as u64, length).unwrap();
            assert!(slow == data[start..start + length], "{length} from {start}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_that_may_block_is_never_used_directly() {
        use std::path::Path;
        // Answers of another process or a server come from file systems of unknown kinds.
        assert_eq!(Storage::of(File::open("/proc").unwrap()), Ok(Storage::MayBlock));
        assert!(CachedDir::open(Path::new("/proc")).is_err());
        CachedDir::examine(Path::new("/proc"));
        assert!(CachedDir::open(Path::new("/proc")).is_err());
        // Nor when it is mounted below a directory
        CachedDir::examine(Path::new("/"));
        if let Ok(root) = CachedDir::open(Path::new("/")) {
            assert!(root.open_file(Path::new("proc/version")).is_err());
        }
    }

    /// Numbers of an unmounted file system can go to a network file system.
    #[cfg(target_os = "linux")]
    #[test]
    fn verdicts_expire_unless_the_mount_id_is_unique() {
        let long_ago = Instant::now().checked_sub(Duration::from_secs(11)).unwrap();
        for unique in [false, true] {
            let mount = Mount { device: (u32::MAX, u32::MAX), id: u64::MAX, unique };
            KNOWN.write().push((mount, Storage::Disk, long_ago));
            assert_eq!(known_storage(mount), unique.then_some(Storage::Disk));
        }
    }

    /// Closing a file on a network file system can wait for its server.
    #[cfg(unix)]
    #[test]
    fn files_that_may_block_are_closed_on_a_blocking_thread() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let runtime = tokio::runtime::Builder::new_multi_thread().max_blocking_threads(1).build().unwrap();
        let _inside = runtime.enter();
        // Nothing can be closed there until `busy` is dropped.
        let (busy, wait) = std::sync::mpsc::channel::<()>();
        runtime.spawn_blocking(move || wait.recv());
        let close = |storage| {
            let (end, file) = UnixStream::pair().unwrap();
            end.set_nonblocking(true).unwrap();
            drop(ServedFile::new(File::from(std::os::fd::OwnedFd::from(file)), storage));
            end
        };
        let is_closed = |mut end: &UnixStream| matches!(end.read(&mut [0]), Ok(0));
        assert!(is_closed(&close(Storage::Disk)));
        let end = close(Storage::MayBlock);
        assert!(!is_closed(&end));
        drop(busy);
        let start = std::time::Instant::now();
        while !is_closed(&end) {
            assert!(start.elapsed().as_secs() < 10, "never closed");
            std::thread::yield_now();
        }
    }

    #[tokio::test]
    async fn a_shortened_file_is_an_error() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "short").unwrap();
        let body = FileBody::new(served(&file), 0, 100);
        assert!(body.collect().await.is_err());
    }
}
