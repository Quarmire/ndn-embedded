//! Single-threaded NDN forwarder. `process_packet` walks the
//! Interest/Data/LP pipeline; `run_one_tick` purges expired PIT entries.

use bytes::Bytes;
use ndn_fwd_core::pipeline::{ForwardAction, InterestDecision};
use ndn_fwd_core::store::{CsStore, NoCs, PitStore};
use ndn_fwd_core::strategy::{BestRoute, DecideCtx, Strategy};
use ndn_packet::{Data, Interest, lp::LpPacket};
use ndn_signals_core::NoSignals;

use crate::clock::Clock;
use crate::face::{ErasedFace, FaceId};
use crate::fib::Fib;
use crate::pit::Pit;

const T_INTEREST: u8 = 0x05;
const T_DATA: u8 = 0x06;
/// NDNLPv2 outer TLV.
const T_LP: u8 = 0x64;

const DEFAULT_LIFETIME_MS: u32 = 4000;

/// Upper bound on an LP-wrapped Interest fragment we copy to a stack scratch
/// buffer in order to decrement its HopLimit. Sized to a classic MTU; larger
/// fragments are dropped rather than forwarded undecremented.
const MAX_FRAGMENT_WIRE: usize = 1500;

/// Cap on name components extracted for FIB lookup and PIT keying. The same cap
/// is used on the Interest and Data paths so a name's PIT key is identical on
/// insert and satisfy.
const MAX_NAME_COMPONENTS: usize = 32;

/// Scheduled-forward queue capacity (feature `sched`).
#[cfg(feature = "sched")]
const MAX_PENDING: usize = 8;
/// Max wire bytes buffered per scheduled forward (feature `sched`); larger
/// Interests can't be scheduled and fall through to an immediate send.
#[cfg(feature = "sched")]
const MAX_SCHEDULED_WIRE: usize = 256;

/// A forward deferred by `ForwardAction::After` until `fire_ms`, keyed by
/// `name_hash` so overhearing the same Interest can cancel (suppress) it.
#[cfg(feature = "sched")]
struct PendingForward {
    fire_ms: u32,
    face: FaceId,
    name_hash: u64,
    wire: heapless::Vec<u8, MAX_SCHEDULED_WIRE>,
}

/// `P` = PIT capacity, `F` = FIB capacity, `C` = clock impl, `Cs` = Content
/// Store (defaults to [`NoCs`] — no caching — for the constrained floor).
pub struct Forwarder<const P: usize, const F: usize, C: Clock, Cs: CsStore = NoCs> {
    pub pit: Pit<P>,
    pub fib: Fib<F>,
    pub cs: Cs,
    clock: C,
    /// Forwards deferred by `ForwardAction::After`, drained in `run_one_tick`.
    #[cfg(feature = "sched")]
    pending: heapless::Vec<PendingForward, MAX_PENDING>,
}

impl<const P: usize, const F: usize, C: Clock> Forwarder<P, F, C, NoCs> {
    /// A forwarder with no Content Store.
    pub fn new(fib: Fib<F>, clock: C) -> Self {
        Self {
            pit: Pit::new(),
            fib,
            cs: NoCs,
            clock,
            #[cfg(feature = "sched")]
            pending: heapless::Vec::new(),
        }
    }
}

impl<const P: usize, const F: usize, C: Clock, Cs: CsStore> Forwarder<P, F, C, Cs> {
    /// A forwarder backed by the given Content Store.
    pub fn with_cs(fib: Fib<F>, clock: C, cs: Cs) -> Self {
        Self {
            pit: Pit::new(),
            fib,
            cs,
            clock,
            #[cfg(feature = "sched")]
            pending: heapless::Vec::new(),
        }
    }

    /// Main entry point; runs the Interest/Data pipeline against `faces`.
    ///
    /// `raw` is the caller-owned receive buffer, taken by mutable reference so
    /// the forwarder can decrement an Interest's HopLimit in place without
    /// allocating (sans-IO: the I/O shell owns the buffer, the core mutates and
    /// re-emits it).
    pub fn process_packet(
        &mut self,
        raw: &mut [u8],
        incoming_face: FaceId,
        faces: &mut [&mut dyn ErasedFace],
    ) {
        if raw.is_empty() {
            return;
        }

        match raw[0] {
            T_INTEREST => self.process_interest(raw, incoming_face, faces),
            T_DATA => self.process_data(raw, incoming_face, faces),
            T_LP => self.process_lp(raw, incoming_face, faces),
            _ => {}
        }
    }

    /// Periodic housekeeping: fire any scheduled forwards now due (feature
    /// `sched`) and purge expired PIT entries. `faces` is needed to emit the
    /// due forwards.
    pub fn run_one_tick(&mut self, faces: &mut [&mut dyn ErasedFace]) {
        let now = self.clock.now_ms();
        #[cfg(feature = "sched")]
        {
            let mut i = 0;
            while i < self.pending.len() {
                // fire_ms <= now under wrapping u32 arithmetic.
                let due = now.wrapping_sub(self.pending[i].fire_ms) < 0x8000_0000;
                if due {
                    let p = self.pending.remove(i);
                    send_to(faces, p.face, &p.wire);
                } else {
                    i += 1;
                }
            }
        }
        #[cfg(not(feature = "sched"))]
        let _ = &mut *faces;
        self.pit.purge_expired(now);
    }

    fn process_interest(
        &mut self,
        raw: &mut [u8],
        incoming_face: FaceId,
        faces: &mut [&mut dyn ErasedFace],
    ) {
        let Ok(interest) = Interest::decode(Bytes::copy_from_slice(raw)) else {
            return;
        };

        let nonce = interest.nonce().unwrap_or(0);
        let components: heapless::Vec<&[u8], MAX_NAME_COMPONENTS> = interest
            .name
            .components()
            .iter()
            .map(|c| c.value.as_ref())
            .collect();
        let now_ms = self.clock.now_ms();

        // Overhearing the same Interest cancels any forward we had scheduled for
        // it — the suppression mechanic (feature `sched`; no-op otherwise).
        #[cfg(feature = "sched")]
        self.overhear(crate::pit::hash_name(components.as_slice()));

        // Local management query: answer /localhost/nfd/status/general from the
        // live table counts and stop. (Feature `mgmt`; no-op otherwise.)
        #[cfg(feature = "mgmt")]
        if crate::mgmt::is_status_general(components.as_slice()) {
            let mut resp = [0u8; 256];
            if let Some(n) = crate::mgmt::build_status_general(
                &mut resp,
                components.as_slice(),
                now_ms,
                self.fib.len(),
                self.pit.len(),
                self.cs.len(),
            ) && let Some(face) = faces.iter_mut().find(|f| f.face_id() == incoming_face)
            {
                let _ = face.send(&resp[..n]);
            }
            return;
        }

        // Content Store hit: serve the cached Data straight back to the
        // requester and stop — no forwarding, no PIT entry. (No-op with NoCs.)
        // A stale entry answers only an Interest without MustBeFresh.
        let must_be_fresh = interest.selectors().must_be_fresh;
        if let Some(cached) = self.cs.lookup(components.as_slice(), must_be_fresh, now_ms) {
            if let Some(face) = faces.iter_mut().find(|f| f.face_id() == incoming_face) {
                let _ = face.send(cached);
            }
            return;
        }

        // The admission + forwarding decision tree is single-sourced in
        // ndn-fwd-core, which queries the FIB/PIT through the storage traits;
        // this shell only applies the result.
        let decision = ndn_fwd_core::pipeline::decide_interest_with(
            &self.fib,
            &self.pit,
            components.as_slice(),
            interest.hop_limit(),
            nonce,
            incoming_face,
        );

        let InterestDecision::Forward {
            nexthop,
            decrement_hop_limit,
        } = decision
        else {
            return;
        };

        let lifetime_ms = interest
            .lifetime()
            .map(|d| d.as_millis() as u32)
            .unwrap_or(DEFAULT_LIFETIME_MS);

        let name_hash = crate::pit::hash_name(components.as_slice());

        // PIT insert goes through the storage trait, keyed by the same
        // component slices used for the FIB lookup.
        self.pit.record_pending(
            components.as_slice(),
            incoming_face,
            nonce,
            lifetime_ms,
            now_ms,
        );

        if decrement_hop_limit {
            let _ = ndn_packet::interest::decrement_hop_limit_in_place(raw);
        }

        // The strategy turns the FIB's candidate nexthops into an action list;
        // the shell enacts whatever it emits. Best-route over the single
        // constrained-FIB nexthop yields one immediate forward today; the same
        // seam carries multicast / scheduled / suppressed actions once the FIB
        // offers multiple nexthops.
        let mut actions: heapless::Vec<ForwardAction<FaceId>, 4> = heapless::Vec::new();
        // The built-in forwarder is signal-agnostic (BestRoute ignores the
        // view); measured strategies read a real store via the same seam.
        let decide_ctx = DecideCtx {
            components: components.as_slice(),
            nexthops: &[nexthop],
            incoming: incoming_face,
            now_ms,
            signals: &NoSignals,
        };
        BestRoute.decide(&decide_ctx, &mut |a| {
            let _ = actions.push(a);
        });
        self.enact(&actions, raw, name_hash, faces, now_ms);
    }

    /// Enact a strategy's forwarding actions for an Interest `wire`. `Now`
    /// sends immediately (multiple = multicast); `After` schedules (feature
    /// `sched`) or, without a scheduler, degrades to an immediate send.
    fn enact(
        &mut self,
        actions: &[ForwardAction<FaceId>],
        wire: &[u8],
        _name_hash: u64,
        faces: &mut [&mut dyn ErasedFace],
        _now_ms: u32,
    ) {
        for action in actions {
            match *action {
                ForwardAction::Now(face) => send_to(faces, face, wire),
                ForwardAction::After(face, _delay) => {
                    #[cfg(feature = "sched")]
                    self.schedule(face, _now_ms.wrapping_add(_delay), _name_hash, wire);
                    #[cfg(not(feature = "sched"))]
                    send_to(faces, face, wire);
                }
            }
        }
    }

    /// Buffer a forward to fire at `fire_ms` (feature `sched`). Over-sized wires
    /// (> `MAX_SCHEDULED_WIRE`) can't be scheduled and are dropped; a full queue
    /// evicts the oldest entry.
    #[cfg(feature = "sched")]
    fn schedule(&mut self, face: FaceId, fire_ms: u32, name_hash: u64, wire: &[u8]) {
        let mut buf: heapless::Vec<u8, MAX_SCHEDULED_WIRE> = heapless::Vec::new();
        if buf.extend_from_slice(wire).is_err() {
            return;
        }
        if self.pending.is_full() {
            let _ = self.pending.remove(0);
        }
        let _ = self.pending.push(PendingForward {
            fire_ms,
            face,
            name_hash,
            wire: buf,
        });
    }

    /// Cancel any scheduled forward for `name_hash` — the suppression mechanic
    /// when the same Interest is overheard before our timer fires (feature
    /// `sched`). Returns whether anything was cancelled.
    #[cfg(feature = "sched")]
    fn overhear(&mut self, name_hash: u64) -> bool {
        let before = self.pending.len();
        let mut i = 0;
        while i < self.pending.len() {
            if self.pending[i].name_hash == name_hash {
                let _ = self.pending.remove(i);
            } else {
                i += 1;
            }
        }
        self.pending.len() != before
    }

    fn process_data(
        &mut self,
        raw: &[u8],
        _incoming_face: FaceId,
        faces: &mut [&mut dyn ErasedFace],
    ) {
        let Ok(data) = Data::decode(Bytes::copy_from_slice(raw)) else {
            return;
        };

        let components: heapless::Vec<&[u8], MAX_NAME_COMPONENTS> = data
            .name
            .components()
            .iter()
            .map(|c| c.value.as_ref())
            .collect();

        let freshness_ms = data
            .meta_info()
            .and_then(|mi| mi.freshness_period)
            .map(|d| d.as_millis() as u32)
            .unwrap_or(0);
        let now_ms = self.clock.now_ms();

        // The Data decision is single-sourced in ndn-fwd-core: it satisfies any
        // pending Interest(s) through the PIT trait, sends the Data to each
        // recorded downstream face via the closure, and admits solicited Data to
        // the Content Store. Unsolicited Data (no PIT match) is dropped.
        let _ = ndn_fwd_core::pipeline::decide_data(
            &mut self.pit,
            &mut self.cs,
            components.as_slice(),
            raw,
            freshness_ms,
            now_ms,
            |incoming_face| {
                if let Some(face) = faces.iter_mut().find(|f| f.face_id() == incoming_face) {
                    let _ = face.send(raw);
                }
            },
        );
    }

    fn process_lp(&mut self, raw: &[u8], incoming_face: FaceId, faces: &mut [&mut dyn ErasedFace]) {
        let Ok(lp) = LpPacket::decode(Bytes::copy_from_slice(raw)) else {
            return;
        };

        if lp.nack.is_some() {
            if let Some(fragment) = lp.fragment
                && let Ok(interest) = Interest::decode(fragment)
            {
                let components: heapless::Vec<&[u8], MAX_NAME_COMPONENTS> = interest
                    .name
                    .components()
                    .iter()
                    .map(|c| c.value.as_ref())
                    .collect();
                self.pit.discard_pending(components.as_slice());
            }
            return;
        }

        if let Some(fragment) = lp.fragment {
            let frag_slice = fragment.as_ref();
            if frag_slice.is_empty() {
                return;
            }
            match frag_slice[0] {
                T_INTEREST => {
                    // The fragment is an owned, immutable `Bytes`; copy it into a
                    // bounded scratch buffer so the Interest path can decrement
                    // HopLimit in place. Over-sized fragments are dropped.
                    let mut scratch: heapless::Vec<u8, MAX_FRAGMENT_WIRE> = heapless::Vec::new();
                    if scratch.extend_from_slice(frag_slice).is_err() {
                        return;
                    }
                    self.process_interest(&mut scratch, incoming_face, faces);
                }
                T_DATA => self.process_data(frag_slice, incoming_face, faces),
                _ => {}
            }
        }
    }
}

/// Send `wire` out the face with id `face_id`, if present in `faces`.
fn send_to(faces: &mut [&mut dyn ErasedFace], face_id: FaceId, wire: &[u8]) {
    if let Some(face) = faces.iter_mut().find(|f| f.face_id() == face_id) {
        let _ = face.send(wire);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::FibEntry;
    use crate::fib::prefix_hash;
    use crate::wire::{encode_data, encode_interest};
    use crate::{Fib, NoOpClock};

    struct MockFace {
        id: FaceId,
        sent: heapless::Vec<heapless::Vec<u8, 512>, 8>,
    }

    impl MockFace {
        fn new(id: FaceId) -> Self {
            Self {
                id,
                sent: heapless::Vec::new(),
            }
        }
    }

    impl ErasedFace for MockFace {
        fn recv(&mut self, _buf: &mut [u8]) -> nb::Result<usize, ()> {
            Err(nb::Error::WouldBlock)
        }

        fn send(&mut self, buf: &[u8]) -> nb::Result<(), ()> {
            let mut v = heapless::Vec::new();
            for &b in buf {
                let _ = v.push(b);
            }
            let _ = self.sent.push(v);
            Ok(())
        }

        fn face_id(&self) -> FaceId {
            self.id
        }
    }

    fn make_forwarder() -> Forwarder<16, 4, NoOpClock> {
        let mut fib = Fib::<4>::new();
        fib.add(FibEntry {
            prefix_hash: prefix_hash(&[b"ndn"]),
            prefix_len: 1,
            nexthop: 1,
            cost: 0,
        });
        Forwarder::new(fib, NoOpClock)
    }

    #[test]
    fn interest_forwarded_and_pit_inserted() {
        let mut fw = make_forwarder();
        let mut face0 = MockFace::new(0);
        let mut face1 = MockFace::new(1);

        let mut interest_buf = [0u8; 256];
        let n = encode_interest(
            &mut interest_buf,
            &[b"ndn", b"sensor"],
            42,
            4000,
            false,
            false,
        )
        .unwrap();

        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
            fw.process_packet(&mut interest_buf[..n], 0, &mut faces);
        }

        assert_eq!(face1.sent.len(), 1);
        assert_eq!(fw.pit.len(), 1);
    }

    #[test]
    fn hop_limit_decremented_on_forward() {
        let mut fw = make_forwarder();
        let mut face0 = MockFace::new(0);
        let mut face1 = MockFace::new(1);

        // Hand-built Interest /ndn with Nonce=42 and HopLimit=5:
        //   05 10                      Interest, len 16
        //     07 05 08 03 6e 64 6e     Name = /ndn
        //     0a 04 00 00 00 2a        Nonce = 42
        //     22 01 05                 HopLimit = 5  (TLV type 0x22)
        let mut wire = [
            0x05, 0x10, 0x07, 0x05, 0x08, 0x03, b'n', b'd', b'n', 0x0a, 0x04, 0x00, 0x00, 0x00,
            0x2a, 0x22, 0x01, 0x05,
        ];
        const HOP_LIMIT_BYTE: usize = 17;
        assert_eq!(wire[HOP_LIMIT_BYTE], 5);

        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
            fw.process_packet(&mut wire, 0, &mut faces);
        }

        assert_eq!(face1.sent.len(), 1, "Interest must be forwarded on face 1");
        assert_eq!(
            face1.sent[0][HOP_LIMIT_BYTE], 4,
            "forwarded HopLimit must be decremented to 4"
        );
        // The forwarder mutates the caller's buffer in place (sans-IO).
        assert_eq!(wire[HOP_LIMIT_BYTE], 4);
    }

    #[test]
    fn duplicate_nonce_dropped() {
        let mut fw = make_forwarder();
        let mut face0 = MockFace::new(0);
        let mut face1 = MockFace::new(1);

        let mut buf = [0u8; 256];
        let n = encode_interest(&mut buf, &[b"ndn", b"sensor"], 99, 4000, false, false).unwrap();

        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
            fw.process_packet(&mut buf[..n], 0, &mut faces);
            fw.process_packet(&mut buf[..n], 0, &mut faces);
        }

        assert_eq!(face1.sent.len(), 1);
        assert_eq!(fw.pit.len(), 1);
    }

    #[test]
    fn data_satisfies_pit() {
        let mut fw = make_forwarder();
        let mut face0 = MockFace::new(0);
        let mut face1 = MockFace::new(1);

        let mut ibuf = [0u8; 256];
        let n = encode_interest(&mut ibuf, &[b"ndn", b"sensor"], 7, 4000, false, false).unwrap();
        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
            fw.process_packet(&mut ibuf[..n], 0, &mut faces);
        }
        assert_eq!(fw.pit.len(), 1);

        let mut dbuf = [0u8; 256];
        let dn = encode_data(&mut dbuf, &[b"ndn", b"sensor"], b"22C").unwrap();
        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
            fw.process_packet(&mut dbuf[..dn], 1, &mut faces);
        }

        // The matching Data satisfies the PIT entry via PitStore::satisfy: the
        // entry is consumed and the Data is sent back to the recorded
        // downstream face (face 0).
        assert_eq!(fw.pit.len(), 0, "PIT entry must be consumed");
        assert_eq!(face0.sent.len(), 1, "Data must reach the downstream face");
        // face 1 holds the earlier forwarded Interest (it is the nexthop), not
        // the Data.
        assert_eq!(face1.sent.len(), 1);
    }

    #[test]
    fn unknown_packet_type_dropped_silently() {
        let mut fw = make_forwarder();
        let mut face0 = MockFace::new(0);
        let mut face1 = MockFace::new(1);
        let mut garbage = [0xFFu8, 0x01, 0x00];
        let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
        fw.process_packet(&mut garbage, 0, &mut faces);
    }

    #[cfg(feature = "cs")]
    mod cs {
        use super::*;
        use crate::cs::ContentStore;
        use crate::pit::hash_name;

        fn fib_ndn() -> Fib<4> {
            let mut fib = Fib::<4>::new();
            fib.add(FibEntry {
                prefix_hash: prefix_hash(&[b"ndn"]),
                prefix_len: 1,
                nexthop: 1,
                cost: 0,
            });
            fib
        }

        #[test]
        fn solicited_data_admitted_to_cache() {
            let mut fw = Forwarder::<16, 4, NoOpClock, _>::with_cs(
                fib_ndn(),
                NoOpClock,
                ContentStore::<4, 256>::new(),
            );
            let mut face0 = MockFace::new(0);
            let mut face1 = MockFace::new(1);

            let mut ibuf = [0u8; 256];
            let n =
                encode_interest(&mut ibuf, &[b"ndn", b"sensor"], 7, 4000, false, false).unwrap();
            let mut dbuf = [0u8; 256];
            let dn = encode_data(&mut dbuf, &[b"ndn", b"sensor"], b"22C").unwrap();
            {
                let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
                fw.process_packet(&mut ibuf[..n], 0, &mut faces);
                fw.process_packet(&mut dbuf[..dn], 1, &mut faces);
            }

            assert_eq!(fw.pit.len(), 0, "PIT consumed");
            assert_eq!(fw.cs.len(), 1, "solicited Data must be admitted to the CS");
        }

        #[test]
        fn interest_served_from_cache() {
            // Pre-seed the CS with a fresh Data for /ndn/sensor.
            let mut store = ContentStore::<4, 256>::new();
            let mut dbuf = [0u8; 256];
            let dn = encode_data(&mut dbuf, &[b"ndn", b"sensor"], b"22C").unwrap();
            store.insert(hash_name(&[b"ndn", b"sensor"]), &dbuf[..dn], 10_000, 0);

            let mut fw = Forwarder::<16, 4, NoOpClock, _>::with_cs(fib_ndn(), NoOpClock, store);
            let mut face0 = MockFace::new(0);
            let mut face1 = MockFace::new(1);

            let mut ibuf = [0u8; 256];
            let n =
                encode_interest(&mut ibuf, &[b"ndn", b"sensor"], 7, 4000, false, false).unwrap();
            {
                let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
                fw.process_packet(&mut ibuf[..n], 0, &mut faces);
            }

            // Served from cache to the requester (face 0); not forwarded to the
            // FIB nexthop (face 1), and no PIT entry created.
            assert_eq!(face0.sent.len(), 1, "cached Data returned to requester");
            assert_eq!(face0.sent[0].as_slice(), &dbuf[..dn]);
            assert_eq!(face1.sent.len(), 0, "must not forward on a cache hit");
            assert_eq!(fw.pit.len(), 0, "no PIT entry on a cache hit");
        }

        /// FreshnessPeriod-0 Data is admitted stale. As in NFD's CS, it then
        /// answers an exact-name Interest without MustBeFresh from the cache,
        /// and never a MustBeFresh one, which is forwarded.
        #[test]
        fn stale_data_served_to_exact_name_but_not_must_be_fresh() {
            let mut fw = Forwarder::<16, 4, NoOpClock, _>::with_cs(
                fib_ndn(),
                NoOpClock,
                ContentStore::<4, 256>::new(),
            );
            let mut face0 = MockFace::new(0);
            let mut face1 = MockFace::new(1);
            let interest = |nonce: u32, must_be_fresh: bool| {
                let mut buf = [0u8; 256];
                let n = encode_interest(
                    &mut buf,
                    &[b"ndn", b"blob", b"v1"],
                    nonce,
                    4000,
                    false,
                    must_be_fresh,
                )
                .unwrap();
                (buf, n)
            };
            // No FreshnessPeriod: stale from the moment it is cached.
            let mut dbuf = [0u8; 256];
            let dn = encode_data(&mut dbuf, &[b"ndn", b"blob", b"v1"], b"immutable").unwrap();

            let (mut first, n1) = interest(1, false);
            let (mut exact, n2) = interest(2, false);
            let (mut fresh, n3) = interest(3, true);
            {
                let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
                fw.process_packet(&mut first[..n1], 0, &mut faces);
                fw.process_packet(&mut dbuf[..dn], 1, &mut faces);
            }
            assert_eq!(face0.sent.len(), 1, "the Data reaches the requester");
            assert_eq!(face1.sent.len(), 1, "the first Interest is forwarded");

            {
                let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
                fw.process_packet(&mut exact[..n2], 0, &mut faces);
            }
            assert_eq!(
                face0.sent.len(),
                2,
                "a stale entry must answer an exact-name Interest without MustBeFresh"
            );
            assert_eq!(face0.sent[1].as_slice(), &dbuf[..dn]);
            assert_eq!(face1.sent.len(), 1, "a cache hit is not forwarded");

            {
                let mut faces: [&mut dyn ErasedFace; 2] = [&mut face0, &mut face1];
                fw.process_packet(&mut fresh[..n3], 0, &mut faces);
            }
            assert_eq!(
                face0.sent.len(),
                2,
                "a stale entry must not answer a MustBeFresh Interest"
            );
            assert_eq!(face1.sent.len(), 2, "the MustBeFresh Interest is forwarded");
        }
    }

    /// `enact` fans an Interest out to every `Now` face (multicast-ready),
    /// which the single-nexthop send path could not do.
    #[test]
    fn enact_multicasts_to_all_now_faces() {
        let mut fw = make_forwarder();
        let mut f0 = MockFace::new(0);
        let mut f1 = MockFace::new(2);
        let actions = [ForwardAction::Now(0u8), ForwardAction::Now(2u8)];
        {
            let mut faces: [&mut dyn ErasedFace; 2] = [&mut f0, &mut f1];
            fw.enact(&actions, b"wire", 0xABCD, &mut faces, 0);
        }
        assert_eq!(f0.sent.len(), 1);
        assert_eq!(f1.sent.len(), 1);
    }

    #[cfg(feature = "sched")]
    mod sched {
        use super::*;
        use crate::clock::Clock;
        use core::sync::atomic::{AtomicU32, Ordering};

        /// A clock the test can advance (no_std: borrows a stack atomic).
        struct SharedClock<'a>(&'a AtomicU32);
        impl Clock for SharedClock<'_> {
            fn now_ms(&self) -> u32 {
                self.0.load(Ordering::Relaxed)
            }
        }

        #[test]
        fn after_fires_on_the_tick_when_due() {
            let now = AtomicU32::new(0);
            let mut fw = Forwarder::<16, 4, _>::new(Fib::<4>::new(), SharedClock(&now));
            let mut f1 = MockFace::new(1);
            {
                let mut faces: [&mut dyn ErasedFace; 1] = [&mut f1];
                fw.enact(
                    &[ForwardAction::After(1, 100)],
                    b"deferred",
                    0x11,
                    &mut faces,
                    0,
                );
                assert_eq!(fw.pending.len(), 1, "scheduled, not yet sent");
                fw.run_one_tick(&mut faces); // now=0 — not due
                assert_eq!(fw.pending.len(), 1, "still pending before the delay");
                now.store(100, Ordering::Relaxed);
                fw.run_one_tick(&mut faces); // now=100 — due
                assert_eq!(fw.pending.len(), 0, "drained after firing");
            }
            assert_eq!(f1.sent.len(), 1, "scheduled forward fires once due");
            assert_eq!(f1.sent[0].as_slice(), b"deferred");
        }

        #[test]
        fn overhearing_suppresses_a_scheduled_forward() {
            let now = AtomicU32::new(0);
            let mut fw = Forwarder::<16, 4, _>::new(Fib::<4>::new(), SharedClock(&now));
            let mut f1 = MockFace::new(1);
            {
                let mut faces: [&mut dyn ErasedFace; 1] = [&mut f1];
                fw.enact(
                    &[ForwardAction::After(1, 100)],
                    b"deferred",
                    0x22,
                    &mut faces,
                    0,
                );
                assert_eq!(fw.pending.len(), 1);
                assert!(fw.overhear(0x22), "overhear cancels the pending forward");
                assert_eq!(fw.pending.len(), 0);
                now.store(200, Ordering::Relaxed);
                fw.run_one_tick(&mut faces);
            }
            assert_eq!(f1.sent.len(), 0, "suppressed forward must never fire");
        }
    }
}
