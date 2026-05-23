//! Heapless FIB keyed by `(prefix_hash, prefix_len)`. Linear scan beats a
//! hash map for the 4–16 static routes typical on an MCU.

use heapless::Vec;

use crate::face::FaceId;
use crate::pit::fnv1a64;

#[derive(Clone, Debug)]
pub struct FibEntry {
    pub prefix_hash: u64,
    /// 0 means default route.
    pub prefix_len: u8,
    pub nexthop: FaceId,
    pub cost: u8,
}

pub struct Fib<const N: usize> {
    entries: Vec<FibEntry, N>,
}

impl<const N: usize> Fib<N> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Replaces an existing matching entry; silently drops on a full table.
    pub fn add(&mut self, entry: FibEntry) {
        for e in self.entries.iter_mut() {
            if e.prefix_hash == entry.prefix_hash && e.prefix_len == entry.prefix_len {
                e.nexthop = entry.nexthop;
                e.cost = entry.cost;
                return;
            }
        }
        let _ = self.entries.push(entry);
    }

    /// Slash-delimited convenience: `fib.add_route("/ndn/sensor", 1)`. Caps
    /// at 16 components and silently returns on overflow or a full table.
    pub fn add_route(&mut self, prefix: &str, nexthop: FaceId) {
        let mut components: heapless::Vec<&[u8], 16> = heapless::Vec::new();
        for part in prefix.split('/') {
            if part.is_empty() {
                continue;
            }
            if components.push(part.as_bytes()).is_err() {
                return;
            }
        }
        self.add(FibEntry {
            prefix_hash: hash_prefix(&components),
            prefix_len: components.len() as u8,
            nexthop,
            cost: 0,
        });
    }

    pub fn remove(&mut self, prefix_hash: u64, prefix_len: u8) {
        self.entries
            .retain(|e| !(e.prefix_hash == prefix_hash && e.prefix_len == prefix_len));
    }

    /// `components` is per-component Name TLV *value* bytes.
    ///
    /// Confirms each entry's prefix by hash, then defers the longest-wins
    /// selection to [`ndn_fwd_core::lpm::longest_match`] so the rule stays
    /// identical to the native engine's trie.
    pub fn lookup(&self, components: &[&[u8]]) -> Option<FaceId> {
        ndn_fwd_core::lpm::longest_match(
            components.len(),
            self.entries.iter().filter_map(|entry| {
                let plen = entry.prefix_len as usize;
                (plen <= components.len() && hash_prefix(&components[..plen]) == entry.prefix_hash)
                    .then_some((plen, entry.nexthop))
            }),
        )
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl<const N: usize> Default for Fib<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ndn_fwd_core::store::FibStore for Fib<N> {
    type Face = FaceId;

    fn lpm(&self, components: &[&[u8]]) -> Option<FaceId> {
        self.lookup(components)
    }
}

/// FNV-1a over the components with a 0xFF separator so `/a/bc` ≠ `/ab/c`.
fn hash_prefix(components: &[&[u8]]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for (i, comp) in components.iter().enumerate() {
        if i > 0 {
            hash ^= 0xFF_u64;
            hash = hash.wrapping_mul(PRIME);
        }
        for &b in *comp {
            hash ^= b as u64;
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

/// Helper for pre-computing `FibEntry::prefix_hash` in static routes.
pub fn prefix_hash(components: &[&[u8]]) -> u64 {
    hash_prefix(components)
}

pub fn single_component_hash(comp: &[u8]) -> u64 {
    fnv1a64(comp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(comps: &[&[u8]], nexthop: FaceId) -> FibEntry {
        FibEntry {
            prefix_hash: prefix_hash(comps),
            prefix_len: comps.len() as u8,
            nexthop,
            cost: 0,
        }
    }

    #[test]
    fn basic_lookup() {
        let mut fib = Fib::<8>::new();
        fib.add(entry(&[b"ndn"], 1));
        fib.add(entry(&[b"ndn", b"ucla"], 2));
        let result = fib.lookup(&[b"ndn" as &[u8], b"ucla", b"data"]);
        assert_eq!(result, Some(2));
    }

    #[test]
    fn default_route() {
        let mut fib = Fib::<4>::new();
        fib.add(FibEntry {
            prefix_hash: prefix_hash(&[]),
            prefix_len: 0,
            nexthop: 3,
            cost: 0,
        });

        let result = fib.lookup(&[b"anything"]);
        assert_eq!(result, Some(3));
    }

    #[test]
    fn no_match_returns_none() {
        let fib = Fib::<4>::new();
        assert_eq!(fib.lookup(&[b"ndn"]), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let mut fib = Fib::<8>::new();
        fib.add(entry(&[b"ndn"], 1));
        fib.add(entry(&[b"ndn", b"edu"], 2));
        fib.add(entry(&[b"ndn", b"edu", b"ucla"], 3));

        assert_eq!(fib.lookup(&[b"ndn", b"edu", b"ucla", b"data"]), Some(3));
        assert_eq!(fib.lookup(&[b"ndn", b"edu", b"mit", b"data"]), Some(2));
        assert_eq!(fib.lookup(&[b"ndn", b"something"]), Some(1));
    }

    #[test]
    fn update_existing_route() {
        let mut fib = Fib::<4>::new();
        fib.add(entry(&[b"ndn"], 1));
        fib.add(FibEntry {
            prefix_hash: prefix_hash(&[b"ndn"]),
            prefix_len: 1,
            nexthop: 99,
            cost: 0,
        });
        assert_eq!(fib.len(), 1);
        assert_eq!(fib.lookup(&[b"ndn", b"test"]), Some(99));
    }

    #[test]
    fn remove_route() {
        let mut fib = Fib::<4>::new();
        fib.add(entry(&[b"ndn"], 1));
        fib.remove(prefix_hash(&[b"ndn"]), 1);
        assert_eq!(fib.lookup(&[b"ndn"]), None);
    }
}
