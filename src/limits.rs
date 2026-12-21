//! Connection limits shared by the TCP and QUIC listeners.

use lru::LruCache;
use parking_lot::Mutex;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_CONNECTIONS: usize = 10_000;
const MAX_CONNECTIONS_PER_IP: usize = 100;
/// Bounds the memory used for counters
const MAX_TRACKED_IPS: usize = 100_000;

/// For IPv6, count by /64 prefix, since one client usually controls all of it.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

pub struct ConnectionLimits {
    total: Arc<Semaphore>,
    per_ip: Mutex<LruCache<IpAddr, Arc<AtomicUsize>>>,
}

/// Holds a connection's place in the limits until dropped.
pub struct ConnectionGuard {
    per_ip: Arc<AtomicUsize>,
    _total: OwnedSemaphorePermit,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.per_ip.fetch_sub(1, Ordering::Relaxed);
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
        Self {
            total: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            per_ip: Mutex::new(LruCache::new(NonZeroUsize::new(MAX_TRACKED_IPS).unwrap())),
        }
    }
}

impl ConnectionLimits {
    pub fn acquire(&self, ip: IpAddr) -> Result<ConnectionGuard, LimitReached> {
        let total = Arc::clone(&self.total)
            .try_acquire_owned()
            .map_err(|_| LimitReached::Total)?;
        let per_ip = Arc::clone(self.per_ip.lock().get_or_insert(client_key(ip), Default::default));
        let previous = per_ip.fetch_add(1, Ordering::Relaxed);
        let guard = ConnectionGuard { per_ip, _total: total };
        if previous >= MAX_CONNECTIONS_PER_IP {
            return Err(LimitReached::PerIp);
        }
        Ok(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_per_client_and_releases() {
        let limits = ConnectionLimits::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut held: Vec<_> = (0..MAX_CONNECTIONS_PER_IP)
            .map(|i| limits.acquire(ip(&format!("2001:db8::{i:x}"))).unwrap())
            .collect();
        assert_eq!(limits.acquire(ip("2001:db8::ffff")).err(), Some(LimitReached::PerIp));
        assert!(limits.acquire(ip("2001:db8:0:1::1")).is_ok());
        assert!(limits.acquire(ip("192.0.2.1")).is_ok());
        held.pop();
        assert!(limits.acquire(ip("2001:db8::ffff")).is_ok());
        drop(held);
        assert_eq!(limits.total.available_permits(), MAX_CONNECTIONS);
    }
}
