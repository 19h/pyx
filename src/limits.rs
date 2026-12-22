//! Connection limits and shutdown state shared by the TCP and QUIC listeners.

use lru::LruCache;
use parking_lot::Mutex;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

pub const DEFAULT_MAX_CONNECTIONS: u32 = 100_000;
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: u32 = 100;
/// Bounds the memory used for counters
const MAX_TRACKED_IPS: usize = 100_000;

/// For IPv6, count by /64 prefix, since one client usually controls all of it.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

pub struct ConnectionLimits {
    max_total: u32,
    /// 0 = unlimited
    max_per_ip: u32,
    total: Arc<Semaphore>,
    per_ip: Mutex<LruCache<IpAddr, Arc<AtomicUsize>>>,
    shutdown: watch::Sender<bool>,
    rejections: Mutex<Rejections>,
}

/// Rejected connections that have not been logged yet
#[derive(Default)]
struct Rejections {
    count: u64,
    last_logged: Option<Instant>,
}

/// Holds a connection's place in the limits until dropped.
pub struct ConnectionGuard {
    per_ip: Option<Arc<AtomicUsize>>,
    _total: OwnedSemaphorePermit,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some(per_ip) = &self.per_ip {
            per_ip.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitReached {
    #[error("per-IP connection limit reached")]
    PerIp,
    #[error("global connection limit reached")]
    Total,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_IP)
    }
}

impl ConnectionLimits {
    /// `max_per_ip` of 0 means unlimited.
    pub fn new(max_total: u32, max_per_ip: u32) -> Self {
        Self {
            max_total,
            max_per_ip,
            total: Arc::new(Semaphore::new(max_total as usize)),
            per_ip: Mutex::new(LruCache::new(NonZeroUsize::new(MAX_TRACKED_IPS).unwrap())),
            shutdown: watch::Sender::new(false),
            rejections: Mutex::default(),
        }
    }

    /// Log a rejected connection, at most once a second: a flood must not also fill the log.
    pub fn log_rejection(&self, peer: SocketAddr, reason: LimitReached) {
        let mut rejections = self.rejections.lock();
        rejections.count += 1;
        if rejections.last_logged.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            let count = std::mem::take(&mut rejections.count);
            rejections.last_logged = Some(Instant::now());
            drop(rejections);
            tracing::warn!("Rejecting {}: {} ({} rejected since last logged)", peer, reason, count);
        }
    }

    pub fn acquire(&self, ip: IpAddr) -> Result<ConnectionGuard, LimitReached> {
        let mut guard = self.acquire_total()?;
        if self.max_per_ip == 0 {
            return Ok(guard);
        }
        let per_ip = Arc::clone(self.per_ip.lock().get_or_insert(client_key(ip), Default::default));
        let previous = per_ip.fetch_add(1, Ordering::Relaxed);
        guard.per_ip = Some(per_ip);
        if previous >= self.max_per_ip as usize {
            return Err(LimitReached::PerIp);
        }
        Ok(guard)
    }

    /// Only count towards the total, for services where one client may open many connections
    pub fn acquire_total(&self) -> Result<ConnectionGuard, LimitReached> {
        let total = Arc::clone(&self.total)
            .try_acquire_owned()
            .map_err(|_| LimitReached::Total)?;
        Ok(ConnectionGuard { per_ip: None, _total: total })
    }

    /// Tell all listeners to stop and all connections to finish
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Completes once shutdown has begun
    pub fn shutdown(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut receiver = self.shutdown.subscribe();
        async move {
            // Fails only if the server is gone, which means the same
            let _ = receiver.wait_for(|begun| *begun).await;
        }
    }

    /// Completes once no connection is left. Only useful after listeners have stopped.
    pub async fn drained(&self) {
        let _ = self.total.acquire_many(self.max_total).await;
    }
}

/// Allow as many open files as the system lets this process have. Returns the new limit.
#[cfg(unix)]
pub fn raise_open_files() -> Option<u64> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    if current == maximum || setrlimit(Resource::Nofile, Rlimit { current: maximum, maximum }).is_ok() {
        maximum
    } else {
        current
    }
}

#[cfg(not(unix))]
pub fn raise_open_files() -> Option<u64> {
    None
}

/// The most connections to accept with this many open files: a proxied connection needs two.
pub fn connections_for(open_files: Option<u64>) -> u32 {
    // For listeners, logs and the runtime
    const RESERVED: u64 = 100;
    let most = open_files.map_or(u64::MAX, |n| n.saturating_sub(RESERVED) / 2);
    u32::try_from(most).unwrap_or(u32::MAX).max(1)
}

/// Bind a TCP listener with a long queue for new connections. The system may shorten it.
pub fn listen(addr: SocketAddr) -> std::io::Result<TcpListener> {
    const BACKLOG: u32 = 16_384;
    let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
    // As TcpListener::bind does; on Windows, this would let others take the port.
    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(BACKLOG)
}

/// Listeners on `::` see IPv4 clients as `::ffff:192.0.2.1`. Upstreams and logs should get the
/// real address.
pub fn canonical(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

/// Accept a connection, waiting between failed attempts
pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => return (stream, canonical(peer)),
            // Concerns only the one connection
            Err(e) if matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted) => {}
            Err(e) => {
                // Usually out of file descriptors; retrying at once would keep a core busy.
                tracing::warn!("Accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_client_and_releases() {
        let limits = ConnectionLimits::new(1_000, DEFAULT_MAX_CONNECTIONS_PER_IP);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut held: Vec<_> = (0..DEFAULT_MAX_CONNECTIONS_PER_IP)
            .map(|i| limits.acquire(ip(&format!("2001:db8::{i:x}"))).unwrap())
            .collect();
        assert_eq!(limits.acquire(ip("2001:db8::ffff")).err(), Some(LimitReached::PerIp));
        assert!(limits.acquire(ip("2001:db8:0:1::1")).is_ok());
        assert!(limits.acquire(ip("192.0.2.1")).is_ok());
        held.pop();
        assert!(limits.acquire(ip("2001:db8::ffff")).is_ok());
        drop(held);
        assert_eq!(limits.total.available_permits(), 1_000);
    }

    #[test]
    fn open_files_limit_connections() {
        assert_eq!(connections_for(Some(1_024)), 462);
        assert_eq!(connections_for(Some(10)), 1);
        assert_eq!(connections_for(None), u32::MAX);
        assert_eq!(connections_for(Some(u64::MAX)), u32::MAX);
    }

    #[test]
    fn configured_limits() {
        let ip = "192.0.2.1".parse().unwrap();
        let limits = ConnectionLimits::new(2, 0);
        let _held = [limits.acquire(ip).unwrap(), limits.acquire(ip).unwrap()];
        assert_eq!(limits.acquire(ip).err(), Some(LimitReached::Total));
        // An IPv4 client is the same client on an IPv6 socket.
        let limits = ConnectionLimits::new(5, 1);
        let _held = limits.acquire(ip).unwrap();
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(limits.acquire(mapped).err(), Some(LimitReached::PerIp));
        assert!(limits.acquire_total().is_ok());
    }
}
