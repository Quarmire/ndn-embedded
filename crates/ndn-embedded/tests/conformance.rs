//! Cross-impl forwarding conformance.
//!
//! Drives the shared vectors in `ndn_fwd_core::conformance` through *both*
//! forwarder table implementations — the constrained linear FIB here in
//! `ndn_embedded` and the native trie in `ndn_store` — and asserts they agree.
//! The two use different containers (linear FNV-hash scan vs `Name` trie); this
//! is what stops them drifting from the one selection rule in
//! `ndn_fwd_core::lpm`.

use bytes::Bytes;
use ndn_embedded::fib::{Fib, FibEntry, prefix_hash};
use ndn_fwd_core::conformance::{FRESH_FOR_CASES, LPM_CASES, LPM_ROUTES};
use ndn_fwd_core::freshness::fresh_for;
use ndn_packet::{Name, NameComponent};
use ndn_store::fib::{Fib as NativeFib, FibEntry as NativeFibEntry, FibNexthop};

/// `/a/b` → `["a", "b"]`, skipping empty segments.
fn components(name: &str) -> Vec<&[u8]> {
    name.split('/')
        .filter(|s| !s.is_empty())
        .map(str::as_bytes)
        .collect()
}

fn native_name(name: &str) -> Name {
    Name::from_components(
        components(name)
            .into_iter()
            .map(|c| NameComponent::generic(Bytes::copy_from_slice(c))),
    )
}

/// The constrained linear FIB resolves every LPM vector as specified.
#[test]
fn conformance_lpm_constrained_table() {
    let mut fib = Fib::<8>::new();
    for route in LPM_ROUTES {
        let comps = components(route.prefix);
        fib.add(FibEntry {
            prefix_hash: prefix_hash(&comps),
            prefix_len: comps.len() as u8,
            nexthop: route.nexthop as u8,
            cost: 0,
        });
    }

    for case in LPM_CASES {
        let got = fib.lookup(&components(case.name)).map(u32::from);
        assert_eq!(
            got, case.expect,
            "constrained FIB disagreed on {}",
            case.name
        );
    }
}

/// The native trie resolves every LPM vector identically — same rule, different
/// container.
#[test]
fn conformance_lpm_native_trie() {
    let fib = NativeFib::new();
    for route in LPM_ROUTES {
        fib.insert(
            &native_name(route.prefix),
            NativeFibEntry::new(vec![FibNexthop {
                face_id: route.nexthop,
                cost: 0,
            }]),
        );
    }

    for case in LPM_CASES {
        let got = fib
            .lpm(&native_name(case.name))
            .map(|e| e.nexthops[0].face_id);
        assert_eq!(got, case.expect, "native trie disagreed on {}", case.name);
    }
}

/// Both freshness predicate forms match the shared vectors.
#[test]
fn conformance_freshness() {
    for case in FRESH_FOR_CASES {
        assert_eq!(
            fresh_for(case.now, case.stored, case.period),
            case.fresh,
            "fresh_for disagreed on now={} stored={} period={}",
            case.now,
            case.stored,
            case.period,
        );
    }
}
