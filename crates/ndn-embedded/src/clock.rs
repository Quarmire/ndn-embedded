//! Monotonic clock abstraction for PIT expiry.

/// Monotonic millisecond counter. Wrap-around is OK; the forwarder uses
/// wrapping subtraction, so lifetimes up to `~24 days` survive a `u32` wrap.
pub trait Clock {
    fn now_ms(&self) -> u32;
}

/// Always-zero clock; pair with eviction strategies that don't need time.
#[derive(Clone, Copy, Default)]
pub struct NoOpClock;

impl Clock for NoOpClock {
    #[inline]
    fn now_ms(&self) -> u32 {
        0
    }
}

/// Clock backed by a function pointer (e.g. a hardware timer read).
pub struct FnClock(pub fn() -> u32);

impl Clock for FnClock {
    #[inline]
    fn now_ms(&self) -> u32 {
        (self.0)()
    }
}
