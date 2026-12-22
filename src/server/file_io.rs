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
use tokio::task::JoinHandle;

/// Largest piece of a file held in memory for one response
const CHUNK: u64 = 256 * 1024;

/// Whether to use only the slow, portable way. For tests, in debug builds.
fn portable_only() -> bool {
    static PORTABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PORTABLE.get_or_init(|| cfg!(debug_assertions) && std::env::var_os("PYX_PORTABLE_IO").is_some())
}

/// Opens files below a directory without ever waiting for a disk.
#[cfg(target_os = "linux")]
pub struct CachedDir(std::os::fd::OwnedFd);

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
        openat2(CWD, path, flags, Mode::empty(), ResolveFlags::CACHED)
            .map(Self)
            .map_err(|_| NotCached)
    }

    /// Open a file or directory. None if it does not exist.
    ///
    /// SECURITY: the kernel refuses every path that leaves the directory, also through
    /// symlinks and while files are being moved.
    pub fn open_file(&self, path: &std::path::Path) -> Result<Option<File>, NotCached> {
        use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
        // Without NONBLOCK, opening a pipe waits for its other end.
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::CACHED;
        match openat2(&self.0, path, flags, Mode::empty(), resolve) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => Err(NotCached),
        }
    }
}

/// Read what is in memory. None if that needs the disk or is not supported.
#[cfg(target_os = "linux")]
fn read_cached(file: &File, offset: u64, length: usize) -> Option<Bytes> {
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
        && io::Error::last_os_error().raw_os_error() == Some(libc::EOPNOTSUPP)
        && rustix::fs::fstatfs(file).is_ok_and(|fs| fs.f_type == libc::TMPFS_MAGIC)
    {
        // Already in memory, so there is nothing to wait for
        result = read(0);
    }
    let read = usize::try_from(result).ok().filter(|n| *n > 0)?;
    // SAFETY: the kernel has just written this many bytes, at most `iov_len`.
    unsafe { buffer.set_len(read) };
    Some(buffer.freeze())
}

#[cfg(not(target_os = "linux"))]
fn read_cached(_: &File, _: u64, _: usize) -> Option<Bytes> {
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
    file: Arc<File>,
    offset: u64,
    remaining: u64,
    reading: Option<JoinHandle<io::Result<Bytes>>>,
}

impl FileBody {
    pub fn new(file: File, offset: u64, length: u64) -> Self {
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

    #[tokio::test]
    async fn reads_exactly_the_requested_part() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &data).unwrap();
        for (start, length) in [(0, 1_000_000), (0, 0), (5, 1), (1, 300_000), (262_144, 262_144), (999_999, 1)] {
            let body = FileBody::new(file.reopen().unwrap(), start as u64, length as u64);
            assert_eq!(body.size_hint().exact(), Some(length as u64));
            let read = body.collect().await.unwrap().to_bytes();
            assert!(read == data[start..start + length], "{length} from {start}");
            let slow = read_blocking(&file.reopen().unwrap(), start as u64, length).unwrap();
            assert!(slow == data[start..start + length], "{length} from {start}");
        }
    }

    #[tokio::test]
    async fn a_shortened_file_is_an_error() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "short").unwrap();
        let body = FileBody::new(file.reopen().unwrap(), 0, 100);
        assert!(body.collect().await.is_err());
    }
}
