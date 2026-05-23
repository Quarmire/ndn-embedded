//! Read-only NFD management surface (feature `mgmt`, implies `alloc`).
//!
//! Answers `/localhost/nfd/status/general` with the spec **NFD ForwarderStatus**
//! (GeneralStatus) dataset, encoded by the shared [`ndn_mgmt_wire`] codec — so a
//! constrained node's status is byte-identical to the native engine's by
//! construction, and the dashboard introspects it with one parser.
//!
//! Reports the live table counts (FIB/PIT/CS). `NNameTreeEntries`,
//! `NMeasurementsEntries`, and the forwarder-wide packet counters are 0 on a
//! constrained node (no name tree / measurements table, counters not yet
//! aggregated). The spec binary lists (`fib/list`, `faces/list`) need prefix
//! names / a persistent face table the hash-keyed tables don't keep — out for
//! now.

use ndn_mgmt_wire::GeneralStatus;

/// `/localhost/nfd/status/general` — the only recognised query for now.
pub fn is_status_general(components: &[&[u8]]) -> bool {
    components.len() == 4
        && components[0] == b"localhost"
        && components[1] == b"nfd"
        && components[2] == b"status"
        && components[3] == b"general"
}

/// Build the `status/general` response Data into `out`, named after the query
/// `components`. `now_ms` is the local clock (reported as CurrentTimestamp;
/// constrained nodes have no Unix epoch, so StartTimestamp stays 0).
/// Returns the encoded Data length.
pub fn build_status_general(
    out: &mut [u8],
    components: &[&[u8]],
    now_ms: u32,
    n_fib: usize,
    n_pit: usize,
    n_cs: usize,
) -> Option<usize> {
    let status = GeneralStatus {
        nfd_version: alloc::format!("ndn-embedded {}", env!("CARGO_PKG_VERSION")),
        start_timestamp_ms: 0,
        current_timestamp_ms: now_ms as u64,
        n_fib_entries: n_fib as u64,
        n_pit_entries: n_pit as u64,
        n_cs_entries: n_cs as u64,
        ..Default::default()
    };
    let content = status.encode();
    crate::wire::encode_data(out, components, &content)
}
