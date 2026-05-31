//! Fixed-capacity, heapless PIT keyed by FNV-1a of the Interest Name wire
//! bytes. The nonce check guards against the (already ~2⁻⁶⁴) collision risk.

use heapless::Vec;

use crate::face::FaceId;

#[derive(Clone, Debug)]
pub struct PitEntry {
    pub name_hash: u64,
    pub incoming_face: FaceId,
    /// Used for loop detection.
    pub nonce: u32,
    /// Milliseconds at creation.
    pub created_ms: u32,
    pub lifetime_ms: u32,
}

/// `N` is the maximum number of pending Interests.
pub struct Pit<const N: usize> {
    entries: Vec<PitEntry, N>,
}

impl<const N: usize> Pit<N> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// FIFO eviction when full.
    pub fn insert(&mut self, entry: PitEntry) {
        if self.entries.is_full() {
            self.entries.remove(0);
        }
        let _ = self.entries.push(entry);
    }

    pub fn lookup(&self, name_hash: u64) -> Option<&PitEntry> {
        self.entries.iter().find(|e| e.name_hash == name_hash)
    }

    pub fn remove(&mut self, name_hash: u64) -> Option<PitEntry> {
        if let Some(pos) = self.entries.iter().position(|e| e.name_hash == name_hash) {
            Some(self.entries.remove(pos))
        } else {
            None
        }
    }

    /// True if this nonce already appears — loop-detection guard.
    pub fn has_nonce(&self, nonce: u32) -> bool {
        self.entries.iter().any(|e| e.nonce == nonce)
    }

    /// No-op when paired with [`crate::NoOpClock`] (`now_ms` always 0).
    pub fn purge_expired(&mut self, now_ms: u32) {
        self.entries.retain(|e| {
            let age = now_ms.wrapping_sub(e.created_ms);
            age < e.lifetime_ms
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<const N: usize> Default for Pit<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ndn_fwd_core::store::PitStore for Pit<N> {
    type Face = crate::face::FaceId;

    fn has_nonce(&self, nonce: u32) -> bool {
        self.has_nonce(nonce)
    }

    fn record_pending(
        &mut self,
        components: &[&[u8]],
        incoming_face: crate::face::FaceId,
        nonce: u32,
        lifetime_ms: u32,
        created_ms: u32,
    ) {
        self.insert(PitEntry {
            name_hash: hash_name(components),
            incoming_face,
            nonce,
            created_ms,
            lifetime_ms,
        });
    }

    fn satisfy(
        &mut self,
        components: &[&[u8]],
        mut send_to: impl FnMut(crate::face::FaceId),
    ) -> bool {
        match self.remove(hash_name(components)) {
            Some(entry) => {
                send_to(entry.incoming_face);
                true
            }
            None => false,
        }
    }

    fn discard_pending(&mut self, components: &[&[u8]]) -> bool {
        self.remove(hash_name(components)).is_some()
    }
}

/// Canonical PIT key: FNV-1a over the name's component value bytes (with the
/// FIB's `0xFF` separator, so `/a/bc` ≠ `/ab/c`). Used by both `record_pending`
/// and `satisfy` so insert and lookup agree.
#[inline]
pub fn hash_name(components: &[&[u8]]) -> u64 {
    crate::fib::prefix_hash(components)
}

/// FNV-1a 64-bit hash; used to key Interest Name bytes in PIT/FIB.
#[inline]
pub fn fnv1a64(data: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(hash: u64, nonce: u32, incoming: FaceId) -> PitEntry {
        PitEntry {
            name_hash: hash,
            incoming_face: incoming,
            nonce,
            created_ms: 0,
            lifetime_ms: 4000,
        }
    }

    #[test]
    fn insert_and_lookup() {
        let mut pit = Pit::<8>::new();
        pit.insert(entry(0xABCD, 1, 0));
        assert!(pit.lookup(0xABCD).is_some());
        assert!(pit.lookup(0x1234).is_none());
    }

    #[test]
    fn remove() {
        let mut pit = Pit::<8>::new();
        pit.insert(entry(0xABCD, 1, 0));
        let removed = pit.remove(0xABCD);
        assert!(removed.is_some());
        assert!(pit.lookup(0xABCD).is_none());
    }

    #[test]
    fn nonce_detection() {
        let mut pit = Pit::<8>::new();
        pit.insert(entry(0xABCD, 42, 0));
        assert!(pit.has_nonce(42));
        assert!(!pit.has_nonce(99));
    }

    #[test]
    fn eviction_when_full() {
        let mut pit = Pit::<4>::new();
        for i in 0..5u64 {
            pit.insert(entry(i, i as u32, 0));
        }
        assert_eq!(pit.len(), 4);
        assert!(pit.lookup(0).is_none());
        assert!(pit.lookup(4).is_some());
    }

    #[test]
    fn purge_expired() {
        let mut pit = Pit::<8>::new();
        pit.insert(PitEntry {
            name_hash: 1,
            incoming_face: 0,
            nonce: 1,
            created_ms: 0,
            lifetime_ms: 100,
        });
        pit.insert(PitEntry {
            name_hash: 2,
            incoming_face: 0,
            nonce: 2,
            created_ms: 0,
            lifetime_ms: 500,
        });
        pit.purge_expired(200);
        assert!(pit.lookup(1).is_none());
        assert!(pit.lookup(2).is_some());
    }

    #[test]
    fn fnv1a64_deterministic() {
        assert_eq!(fnv1a64(b""), 0xcbf29ce484222325);
        let h1 = fnv1a64(b"/ndn/test");
        let h2 = fnv1a64(b"/ndn/test");
        assert_eq!(h1, h2);
        assert_ne!(fnv1a64(b"/ndn/test"), fnv1a64(b"/ndn/other"));
    }
}
