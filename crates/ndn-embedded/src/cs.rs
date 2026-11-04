//! Fixed-capacity Content Store with round-robin eviction. Feature-gated
//! (`cs`) because the cache costs RAM and sensor-style producers rarely
//! benefit from it.

use crate::pit::fnv1a64;

pub struct CsEntry<const MAX_LEN: usize> {
    /// FNV-1a of the Data Name wire bytes.
    pub name_hash: u64,
    data: [u8; MAX_LEN],
    len: usize,
    /// 0 means "always stale".
    pub freshness_ms: u32,
    pub stored_ms: u32,
}

impl<const MAX_LEN: usize> CsEntry<MAX_LEN> {
    fn empty() -> Self {
        Self {
            name_hash: 0,
            data: [0u8; MAX_LEN],
            len: 0,
            freshness_ms: 0,
            stored_ms: 0,
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.data[..self.len]
    }

    pub fn is_fresh(&self, now_ms: u32) -> bool {
        ndn_fwd_core::freshness::fresh_for(now_ms, self.stored_ms, self.freshness_ms)
    }
}

/// `N` slots, each up to `MAX_LEN` bytes of Data wire.
pub struct ContentStore<const N: usize, const MAX_LEN: usize> {
    entries: [CsEntry<MAX_LEN>; N],
    next_slot: usize,
    count: usize,
}

impl<const N: usize, const MAX_LEN: usize> ContentStore<N, MAX_LEN> {
    pub fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| CsEntry::empty()),
            next_slot: 0,
            count: 0,
        }
    }

    /// The cached Data wire for `name_hash`. A stale entry answers only an
    /// Interest without `must_be_fresh`, as NFD's CS does: immutable Data
    /// (FreshnessPeriod 0) is fetched by exact name.
    pub fn lookup(&self, name_hash: u64, must_be_fresh: bool, now_ms: u32) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|e| e.len > 0 && e.name_hash == name_hash)
            .filter(|e| !must_be_fresh || e.is_fresh(now_ms))
            .map(CsEntry::data)
    }

    /// `data` is silently truncated to `MAX_LEN`; size `MAX_LEN` to the
    /// link MTU.
    pub fn insert(&mut self, name_hash: u64, data: &[u8], freshness_ms: u32, now_ms: u32) {
        for entry in self.entries.iter_mut() {
            if entry.len > 0 && entry.name_hash == name_hash {
                let n = data.len().min(MAX_LEN);
                entry.data[..n].copy_from_slice(&data[..n]);
                entry.len = n;
                entry.freshness_ms = freshness_ms;
                entry.stored_ms = now_ms;
                return;
            }
        }

        let slot = self.next_slot;
        let n = data.len().min(MAX_LEN);
        self.entries[slot].name_hash = name_hash;
        self.entries[slot].data[..n].copy_from_slice(&data[..n]);
        self.entries[slot].len = n;
        self.entries[slot].freshness_ms = freshness_ms;
        self.entries[slot].stored_ms = now_ms;

        self.next_slot = (slot + 1) % N;
        if self.count < N {
            self.count += 1;
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn hash_name(name_wire: &[u8]) -> u64 {
        fnv1a64(name_wire)
    }
}

impl<const N: usize, const MAX_LEN: usize> Default for ContentStore<N, MAX_LEN> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, const MAX_LEN: usize> ndn_fwd_core::store::CsStore
    for ContentStore<N, MAX_LEN>
{
    fn lookup(&self, components: &[&[u8]], must_be_fresh: bool, now_ms: u32) -> Option<&[u8]> {
        self.lookup(crate::pit::hash_name(components), must_be_fresh, now_ms)
    }

    fn admit(&mut self, components: &[&[u8]], wire: &[u8], freshness_ms: u32, now_ms: u32) {
        self.insert(
            crate::pit::hash_name(components),
            wire,
            freshness_ms,
            now_ms,
        );
    }

    fn len(&self) -> usize {
        ContentStore::len(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_lookup() {
        let mut cs = ContentStore::<4, 64>::new();
        cs.insert(0xABCD, b"data-bytes", 1000, 0);
        let result = cs.lookup(0xABCD, true, 500);
        assert_eq!(result, Some(b"data-bytes" as &[u8]));
    }

    #[test]
    fn stale_entry_answers_only_without_must_be_fresh() {
        let mut cs = ContentStore::<4, 64>::new();
        cs.insert(0xABCD, b"data", 100, 0);
        assert!(cs.lookup(0xABCD, true, 200).is_none());
        assert_eq!(cs.lookup(0xABCD, false, 200), Some(b"data" as &[u8]));
    }

    #[test]
    fn round_robin_eviction() {
        let mut cs = ContentStore::<2, 32>::new();
        cs.insert(1, b"one", 1000, 0);
        cs.insert(2, b"two", 1000, 0);
        cs.insert(3, b"three", 1000, 0);
        assert!(cs.lookup(1, false, 0).is_none());
        assert!(cs.lookup(2, false, 0).is_some());
        assert!(cs.lookup(3, false, 0).is_some());
    }
}
