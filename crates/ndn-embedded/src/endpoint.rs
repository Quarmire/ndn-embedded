//! App-side endpoints — the `no_std`, allocation-free analog of the native
//! `Consumer` / `Producer` (`ndn-app`). The **names and argument shape** match
//! the native API on purpose, so application logic reads the same on a server
//! and on a Cortex-M; the *execution model* is the documented divergence:
//!
//! | axis        | native (`ndn-app`)                | embedded (here)                 |
//! |-------------|-----------------------------------|---------------------------------|
//! | suspension  | `async fn … .await`               | `nb::Result` poll (`WouldBlock`)|
//! | result      | owned `Data` / `Bytes`            | borrowed `&[u8]` into a buffer  |
//! | sizing      | heap                              | const-generic `MTU` buffer      |
//!
//! `consumer.fetch(name).await?` (native) ↔ `nb::block!(consumer.fetch(name))?`
//! (embedded, or driven from an event loop). Both express one Interest and
//! resolve to the matching Data; the embedded form just yields `WouldBlock`
//! where the native form awaits.

use crate::face::{Face, FaceId};
use crate::pit::fnv1a64;
use crate::wire;

const TYPE_DATA: u64 = 0x06;
const TYPE_NAME: u64 = 0x07;
const TYPE_NAME_COMPONENT: u64 = 0x08;
const TYPE_CONTENT: u64 = 0x15;
const TYPE_SIGNATURE_INFO: u64 = 0x16;
const TYPE_SIGNATURE_VALUE: u64 = 0x17;
const TYPE_SIGNATURE_TYPE: u64 = 0x1b;

/// Failure modes shared by both endpoints. `Face(E)` surfaces the underlying
/// transport error; `Encode` means a name/packet did not fit the `MTU` buffer.
#[derive(Debug)]
pub enum EndpointError<E> {
    /// A name or packet exceeded the const-generic `MTU` buffer.
    Encode,
    /// The underlying face reported a (non-`WouldBlock`) error.
    Face(E),
}

/// App-side request endpoint: express an Interest, poll for the matching Data.
///
/// Borrows a single face (the link to the upstream forwarder), mirroring how
/// the native `Consumer` borrows a `Connection`. `MTU` sizes the internal
/// scratch/receive buffer.
pub struct Consumer<'f, F: Face, const MTU: usize = 256> {
    face: &'f mut F,
    buf: [u8; MTU],
    /// `Some(hash)` while an Interest is in flight; the FNV-1a of its Name TLV.
    expect: Option<u64>,
    nonce: u32,
}

impl<'f, F: Face, const MTU: usize> Consumer<'f, F, MTU> {
    /// Wrap the upstream face. `seed` initialises the Interest nonce sequence
    /// (use a HW RNG read or a `static` counter — distinct per reboot avoids
    /// loop-detection collisions on a shared link).
    pub fn new(face: &'f mut F, seed: u32) -> Self {
        Self {
            face,
            buf: [0u8; MTU],
            expect: None,
            nonce: seed,
        }
    }

    /// Fetch `name`. Poll-shaped: the first call encodes and sends the Interest,
    /// subsequent calls poll the face and return the Data wire once a packet
    /// whose Name matches arrives. Foreign packets are ignored (`WouldBlock`).
    ///
    /// Native analog: `consumer.fetch(name).await`. Exact-name match
    /// (no `CanBePrefix`); the returned slice borrows the internal buffer until
    /// the next call.
    pub fn fetch(&mut self, name: &str) -> nb::Result<&[u8], EndpointError<F::Error>> {
        if self.expect.is_none() {
            // Linear-congruential step — deterministic, no entropy dependency.
            self.nonce = self
                .nonce
                .wrapping_mul(1_664_525)
                .wrapping_add(1_013_904_223);
            let n = wire::encode_interest_name(&mut self.buf, name, self.nonce, 4000, false, false)
                .ok_or(nb::Error::Other(EndpointError::Encode))?;
            let want = {
                let (full, _) =
                    parse_name(&self.buf[..n]).ok_or(nb::Error::Other(EndpointError::Encode))?;
                fnv1a64(full)
            };
            match self.face.send(&self.buf[..n]) {
                Ok(()) => {}
                Err(nb::Error::WouldBlock) => return Err(nb::Error::WouldBlock),
                Err(nb::Error::Other(e)) => return Err(nb::Error::Other(EndpointError::Face(e))),
            }
            self.expect = Some(want);
            return Err(nb::Error::WouldBlock);
        }

        let want = self.expect.unwrap();
        let n = match self.face.recv(&mut self.buf) {
            Ok(n) => n,
            Err(nb::Error::WouldBlock) => return Err(nb::Error::WouldBlock),
            Err(nb::Error::Other(e)) => return Err(nb::Error::Other(EndpointError::Face(e))),
        };
        // The Name TLV is byte-identical in Interest and Data, so the hashes agree.
        let matched = parse_name(&self.buf[..n]).map(|(full, _)| fnv1a64(full)) == Some(want);
        if matched {
            self.expect = None;
            Ok(&self.buf[..n])
        } else {
            Err(nb::Error::WouldBlock)
        }
    }

    /// Abandon the in-flight Interest (e.g. on an app-level timeout) so the next
    /// `fetch` starts a fresh request.
    pub fn cancel(&mut self) {
        self.expect = None;
    }
}

/// App-side response endpoint: answer Interests under a registered prefix.
///
/// Mirrors the native `Producer`: `new(face, prefix)` then `serve(handler)`.
/// The native `serve` runs an `async` loop; the embedded `serve` polls one
/// Interest per call (drive it from your event loop).
pub struct Producer<'f, 'p, F: Face, const MTU: usize = 256> {
    face: &'f mut F,
    prefix: &'p str,
    buf: [u8; MTU],
}

impl<'f, 'p, F: Face, const MTU: usize> Producer<'f, 'p, F, MTU> {
    /// Register `prefix` on the upstream face. Infallible like the native
    /// constructor; an over-long prefix surfaces later as `Encode` from `serve`.
    pub fn new(face: &'f mut F, prefix: &'p str) -> Self {
        Self {
            face,
            prefix,
            buf: [0u8; MTU],
        }
    }

    /// Poll for one Interest under the prefix and answer it. `handler` is called
    /// with the requested Name's component-value region and a content-output
    /// buffer; it returns the number of content bytes written, or `None` to
    /// decline (leaving the Interest unsatisfied).
    ///
    /// `Ok(())` — a Data was built and sent. `WouldBlock` — nothing to read, the
    /// Interest was outside the prefix, or the handler declined. Native analog:
    /// `producer.serve(|interest, responder| async move { … })`.
    pub fn serve<H>(&mut self, mut handler: H) -> nb::Result<(), EndpointError<F::Error>>
    where
        H: FnMut(&[u8], &mut [u8]) -> Option<usize>,
    {
        let n = match self.face.recv(&mut self.buf) {
            Ok(n) => n,
            Err(nb::Error::WouldBlock) => return Err(nb::Error::WouldBlock),
            Err(nb::Error::Other(e)) => return Err(nb::Error::Other(EndpointError::Face(e))),
        };

        // Locate the requested name; bail (as "not ours") on a malformed packet.
        let Some((_, comps)) = parse_name(&self.buf[..n]) else {
            return Err(nb::Error::WouldBlock);
        };

        // Component-boundary prefix test: byte-prefix over length-delimited
        // component TLVs == component-sequence prefix.
        let mut pfx = [0u8; 64];
        let plen = encode_components(&mut pfx, self.prefix)
            .ok_or(nb::Error::Other(EndpointError::Encode))?;
        if !comps.starts_with(&pfx[..plen]) {
            return Err(nb::Error::WouldBlock);
        }

        // Copy the name out so the receive buffer is free to build the Data.
        let mut name_val = [0u8; 128];
        if comps.len() > name_val.len() {
            return Err(nb::Error::Other(EndpointError::Encode));
        }
        name_val[..comps.len()].copy_from_slice(comps);
        let name_len = comps.len();

        let mut content = [0u8; 256];
        let Some(clen) = handler(&name_val[..name_len], &mut content) else {
            return Err(nb::Error::WouldBlock); // declined
        };

        let dn =
            encode_data_from_name_value(&mut self.buf, &name_val[..name_len], &content[..clen])
                .ok_or(nb::Error::Other(EndpointError::Encode))?;
        match self.face.send(&self.buf[..dn]) {
            Ok(()) => Ok(()),
            Err(nb::Error::WouldBlock) => Err(nb::Error::WouldBlock),
            Err(nb::Error::Other(e)) => Err(nb::Error::Other(EndpointError::Face(e))),
        }
    }

    /// The registered prefix. Mirrors native `Producer::prefix`.
    pub fn prefix(&self) -> &str {
        self.prefix
    }
}

/// Face id of the link an endpoint is bound to.
impl<F: Face, const MTU: usize> Consumer<'_, F, MTU> {
    pub fn face_id(&self) -> FaceId {
        self.face.face_id()
    }
}

// wire helpers: local varint, no ndn-tlv dependency on the floor

fn put(buf: &mut [u8], pos: usize, d: &[u8]) -> Option<usize> {
    let end = pos.checked_add(d.len())?;
    buf.get_mut(pos..end)?.copy_from_slice(d);
    Some(end)
}

fn write_var(buf: &mut [u8], pos: usize, val: u64) -> Option<usize> {
    if val < 0xFD {
        put(buf, pos, &[val as u8])
    } else if val <= 0xFFFF {
        let b = (val as u16).to_be_bytes();
        put(buf, pos, &[0xFD, b[0], b[1]])
    } else if val <= 0xFFFF_FFFF {
        let b = (val as u32).to_be_bytes();
        put(buf, pos, &[0xFE, b[0], b[1], b[2], b[3]])
    } else {
        let b = val.to_be_bytes();
        put(
            buf,
            pos,
            &[0xFF, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]],
        )
    }
}

fn read_var(buf: &[u8]) -> Option<(u64, usize)> {
    match *buf.first()? {
        0xFF => {
            let b = buf.get(1..9)?;
            Some((u64::from_be_bytes(b.try_into().ok()?), 9))
        }
        0xFE => {
            let b: [u8; 4] = buf.get(1..5)?.try_into().ok()?;
            Some((u32::from_be_bytes(b) as u64, 5))
        }
        0xFD => {
            let b: [u8; 2] = buf.get(1..3)?.try_into().ok()?;
            Some((u16::from_be_bytes(b) as u64, 3))
        }
        v => Some((v as u64, 1)),
    }
}

fn write_one(buf: &mut [u8], pos: usize, typ: u64, val: &[u8]) -> Option<usize> {
    let pos = write_var(buf, pos, typ)?;
    let pos = write_var(buf, pos, val.len() as u64)?;
    put(buf, pos, val)
}

/// Returns `(full Name TLV, component-value region)` from an Interest/Data wire.
fn parse_name(wire: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_outer_t, ot) = read_var(wire)?;
    let (_outer_l, ol) = read_var(wire.get(ot..)?)?;
    let inner = wire.get(ot + ol..)?;
    let (t, tl) = read_var(inner)?;
    if t != TYPE_NAME {
        return None;
    }
    let (l, ll) = read_var(inner.get(tl..)?)?;
    let val_start = tl + ll;
    let val_end = val_start.checked_add(l as usize)?;
    let full = inner.get(..val_end)?;
    let comps = inner.get(val_start..val_end)?;
    Some((full, comps))
}

fn encode_components(buf: &mut [u8], name: &str) -> Option<usize> {
    let mut pos = 0;
    for part in name.split('/') {
        if part.is_empty() {
            continue;
        }
        pos = write_one(buf, pos, TYPE_NAME_COMPONENT, part.as_bytes())?;
    }
    Some(pos)
}

/// Build an unsigned Data echoing `name_value` (a pre-encoded component region),
/// byte-compatible with [`wire::encode_data`] (DigestSha256 zero-stub signature).
fn encode_data_from_name_value(buf: &mut [u8], name_value: &[u8], content: &[u8]) -> Option<usize> {
    let mut inner = [0u8; 512];
    let mut pos = 0;
    pos = write_one(&mut inner, pos, TYPE_NAME, name_value)?;
    pos = write_one(&mut inner, pos, TYPE_CONTENT, content)?;
    let mut si = [0u8; 4];
    let si_len = write_one(&mut si, 0, TYPE_SIGNATURE_TYPE, &[0u8])?;
    pos = write_one(&mut inner, pos, TYPE_SIGNATURE_INFO, &si[..si_len])?;
    pos = write_one(&mut inner, pos, TYPE_SIGNATURE_VALUE, &[0u8; 32])?;
    write_one(buf, 0, TYPE_DATA, &inner[..pos])
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use core::convert::Infallible;
    use std::collections::VecDeque;
    use std::vec::Vec;

    /// Loopback face: `recv` drains `inbox`, `send` appends to `outbox`.
    struct MockFace {
        inbox: VecDeque<Vec<u8>>,
        outbox: Vec<Vec<u8>>,
        id: FaceId,
    }

    impl MockFace {
        fn new() -> Self {
            Self {
                inbox: VecDeque::new(),
                outbox: Vec::new(),
                id: 1,
            }
        }
        fn deliver(&mut self, pkt: &[u8]) {
            self.inbox.push_back(pkt.to_vec());
        }
    }

    impl Face for MockFace {
        type Error = Infallible;
        fn recv(&mut self, buf: &mut [u8]) -> nb::Result<usize, Infallible> {
            match self.inbox.pop_front() {
                Some(p) => {
                    buf[..p.len()].copy_from_slice(&p);
                    Ok(p.len())
                }
                None => Err(nb::Error::WouldBlock),
            }
        }
        fn send(&mut self, buf: &[u8]) -> nb::Result<(), Infallible> {
            self.outbox.push(buf.to_vec());
            Ok(())
        }
        fn face_id(&self) -> FaceId {
            self.id
        }
    }

    #[test]
    fn consumer_fetch_sends_interest_then_matches_data() {
        use bytes::Bytes;
        use ndn_packet::Interest;

        let mut face = MockFace::new();
        let mut c: Consumer<_> = Consumer::new(&mut face, 0xC0FFEE);

        // First call sends the Interest and yields WouldBlock.
        assert!(matches!(
            c.fetch("/ndn/sensor/temp"),
            Err(nb::Error::WouldBlock)
        ));
        assert_eq!(c.face.outbox.len(), 1, "Interest was transmitted");
        let interest =
            Interest::decode(Bytes::copy_from_slice(&c.face.outbox[0])).expect("interest");
        assert_eq!(interest.name.len(), 3);

        // A Data for the *wrong* name is ignored.
        let mut wrong = [0u8; 128];
        let wn = wire::encode_data_name(&mut wrong, "/ndn/sensor/humidity", b"50%").unwrap();
        c.face.deliver(&wrong[..wn]);
        assert!(matches!(
            c.fetch("/ndn/sensor/temp"),
            Err(nb::Error::WouldBlock)
        ));

        // The matching Data resolves the fetch.
        let mut right = [0u8; 128];
        let rn = wire::encode_data_name(&mut right, "/ndn/sensor/temp", b"22C").unwrap();
        c.face.deliver(&right[..rn]);
        let data_wire = c.fetch("/ndn/sensor/temp").expect("resolved");
        let data = ndn_packet::Data::decode(Bytes::copy_from_slice(data_wire)).expect("data");
        assert_eq!(data.content().map(|b| b.as_ref()), Some(b"22C" as &[u8]));
    }

    #[test]
    fn producer_serves_interest_under_prefix_only() {
        use bytes::Bytes;
        use ndn_packet::Data;

        let mut face = MockFace::new();
        // An Interest under the prefix, and one outside it.
        let mut i1 = [0u8; 128];
        let n1 = wire::encode_interest_name(&mut i1, "/app/led/1", 7, 4000, false, false).unwrap();
        let mut i2 = [0u8; 128];
        let n2 = wire::encode_interest_name(&mut i2, "/other/x", 8, 4000, false, false).unwrap();
        face.deliver(&i1[..n1]);
        face.deliver(&i2[..n2]);

        let mut p: Producer<_> = Producer::new(&mut face, "/app");

        // First Interest is under /app -> served.
        p.serve(|_name, out| {
            out[..2].copy_from_slice(b"on");
            Some(2)
        })
        .expect("served");
        assert_eq!(p.face.outbox.len(), 1, "Data was sent");
        let data = Data::decode(Bytes::copy_from_slice(&p.face.outbox[0])).expect("data");
        assert_eq!(data.name.len(), 3);
        assert_eq!(data.content().map(|b| b.as_ref()), Some(b"on" as &[u8]));

        // Second Interest is outside /app -> not served (WouldBlock, no send).
        assert!(matches!(
            p.serve(|_n, _o| Some(0)),
            Err(nb::Error::WouldBlock)
        ));
        assert_eq!(p.face.outbox.len(), 1, "no Data for foreign prefix");
    }
}
