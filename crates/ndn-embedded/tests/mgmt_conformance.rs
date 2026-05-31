//! The embedded `status/general` response is a real Data carrying the spec NFD
//! ForwarderStatus (GeneralStatus) dataset — decodable by the shared
//! `ndn-mgmt-wire` codec, hence byte-identical to the native engine's output by
//! construction (both use that one codec).
#![cfg(feature = "mgmt")]

use bytes::Bytes;
use ndn_embedded::mgmt;
use ndn_mgmt_wire::GeneralStatus;
use ndn_packet::Data;

#[test]
fn status_general_response_is_spec_general_status() {
    let name: [&[u8]; 4] = [b"localhost", b"nfd", b"status", b"general"];
    assert!(mgmt::is_status_general(&name));

    let mut out = [0u8; 256];
    let n = mgmt::build_status_general(
        &mut out, &name, 1234, /*fib*/ 3, /*pit*/ 1, /*cs*/ 2,
    )
    .expect("encode status/general");

    // It's a valid Data named after the query…
    let data = Data::decode(Bytes::copy_from_slice(&out[..n])).expect("decode Data");
    let comps: Vec<&[u8]> = data
        .name
        .components()
        .iter()
        .map(|c| c.value.as_ref())
        .collect();
    assert_eq!(comps, name);

    // …whose Content is the spec GeneralStatus dataset.
    let content = data.content().expect("Data has content");
    let gs = GeneralStatus::decode(content.clone()).expect("decode GeneralStatus");
    assert_eq!(gs.n_fib_entries, 3);
    assert_eq!(gs.n_pit_entries, 1);
    assert_eq!(gs.n_cs_entries, 2);
    assert_eq!(gs.current_timestamp_ms, 1234);
    assert!(gs.nfd_version.starts_with("ndn-embedded"));
}

#[test]
fn non_status_names_are_not_status_general() {
    assert!(!mgmt::is_status_general(&[
        b"localhost",
        b"nfd",
        b"faces",
        b"list"
    ]));
    assert!(!mgmt::is_status_general(&[b"ndn", b"sensor"]));
}
