//! Rate limiting: token buckets keyed by caller + route
//! class.
//!
//! Three independent ceilings, all configuration
//! ([`crate::config::ServerLimits`]), all answering the
//! same exact `429 rate_limited` with `Retry-After`:
//!
//! - per peer IP, all routes (blunt flood ceiling; applied
//!   in the transport before auth, so credential guessing
//!   is throttled too);
//! - per peer IP, job submission (protecting is the heavy
//!   operation; the queue cap alone would let one caller
//!   keep it permanently full);
//! - per package+device, key delivery (inside
//!   [`crate::keys`], so a leaked device token cannot be
//!   used to farm wrapped keys at line rate).
//!
//! Buckets refill continuously. The clock is injected
//! (`now_unix_ms`) so tests drive refill deterministically
//! instead of sleeping. Bucket state is in memory only:
//! a restart resets allowances, which is safe (limits are
//! abuse ceilings, not billing) and documented.

use std::collections::HashMap;
use std::sync::Mutex;

/// One token bucket: `capacity` burst, refilled at
/// `refill_per_ms`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// Outcome of one [`RateLimiter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    /// Request may proceed.
    Allowed,
    /// Refused; retry after this many seconds (≥ 1).
    Limited {
        /// Seconds until one token is available again.
        retry_after_seconds: u64,
    },
}

/// Keyed token-bucket limiter. Cheap to share; one lock,
/// held only for the bucket arithmetic.
#[derive(Debug)]
pub struct RateLimiter {
    capacity: f64,
    refill_per_ms: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
    max_buckets: usize,
}

impl RateLimiter {
    /// `limit` requests per `window_seconds`, burst =
    /// `limit`. `max_buckets` bounds memory: beyond it the
    /// oldest-idle buckets are evicted (an evicted caller
    /// simply starts with a full bucket again — the bound
    /// exists so key-spraying cannot grow memory forever).
    #[must_use]
    pub fn new(limit: u32, window_seconds: u64) -> Self {
        let capacity = f64::from(limit.max(1));
        Self {
            capacity,
            #[allow(clippy::cast_precision_loss)]
            refill_per_ms: capacity / (window_seconds.max(1) as f64 * 1000.0),
            buckets: Mutex::new(HashMap::new()),
            max_buckets: 65_536,
        }
    }

    /// Consume one token for `key` at `now_unix_ms`.
    #[allow(clippy::cast_precision_loss)]
    pub fn check(&self, key: &str, now_unix_ms: u64) -> RateDecision {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if buckets.len() >= self.max_buckets && !buckets.contains_key(key) {
            // Evict the idlest quarter; full buckets carry
            // no information worth keeping.
            let mut idle: Vec<(u64, String)> = buckets
                .iter()
                .map(|(name, bucket)| (bucket.last_refill_ms, name.clone()))
                .collect();
            idle.sort_unstable();
            for (_, name) in idle.into_iter().take(self.max_buckets / 4) {
                buckets.remove(&name);
            }
        }
        let bucket = buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.capacity,
            last_refill_ms: now_unix_ms,
        });
        let elapsed_ms = now_unix_ms.saturating_sub(bucket.last_refill_ms);
        bucket.tokens = (bucket.tokens + elapsed_ms as f64 * self.refill_per_ms).min(self.capacity);
        bucket.last_refill_ms = now_unix_ms;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateDecision::Allowed
        } else {
            let missing = 1.0 - bucket.tokens;
            let wait_ms = (missing / self.refill_per_ms).ceil();
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let retry_after_seconds = ((wait_ms / 1000.0).ceil() as u64).max(1);
            RateDecision::Limited {
                retry_after_seconds,
            }
        }
    }
}

/// Current unix time in milliseconds (0 before the epoch).
#[must_use]
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}
