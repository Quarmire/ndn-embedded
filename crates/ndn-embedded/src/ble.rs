//! BLE face over a platform-neutral [`BlePlatform`] trait, speaking one of two
//! wire framings selected per face (see [`BleFraming`]):
//!
//! - [`BleFraming::Ndnts`] (crate default) — the NDNts
//!   `@ndn/web-bluetooth-transport` 1-byte fragmentation header. Interops with
//!   NDNts (Web Bluetooth) and esp8266ndn `BleServerTransport`.
//! - [`BleFraming::Ndnlpv2`] — one NDNLPv2 `LpPacket` (TLV `0x64`) per ATT
//!   write, matching the native ndn-rs BLE faces (`ndn-face-bluetooth` /
//!   `ndn-ble-framing`). This is what lets an ESP32 running this face exchange
//!   packets with an ndn-rs desktop BLE central over the shared GATT profile.
//!
//! Both framings share the GATT service / characteristic UUIDs below.

use bytes::Bytes;
use heapless::Vec;
use ndn_packet::lp::{LpPacket, encode_lp_packet};

use crate::face::{Face, FaceId};

pub const BLE_SERVICE_UUID: &str = "099577e3-0788-412a-8824-395084d97391";
/// Server-to-client notify (TX from forwarder's perspective).
pub const BLE_TX_CHAR_UUID: &str = "972f9527-0d83-4261-b95d-b1b2fc73bde4";
/// Client-to-server write (RX into forwarder).
pub const BLE_RX_CHAR_UUID: &str = "cc5abb89-a541-46d8-a351-2f95a6a81f49";

/// The service UUID as 16 big-endian bytes (canonical string order). Pass
/// through [`uuid_le`] before handing to a GATT stack or advertising payload.
pub const BLE_SERVICE_UUID_BYTES: [u8; 16] = [
    0x09, 0x95, 0x77, 0xe3, 0x07, 0x88, 0x41, 0x2a, 0x88, 0x24, 0x39, 0x50, 0x84, 0xd9, 0x73, 0x91,
];
/// Server-to-client notify characteristic, 16 big-endian bytes.
pub const BLE_TX_CHAR_UUID_BYTES: [u8; 16] = [
    0x97, 0x2f, 0x95, 0x27, 0x0d, 0x83, 0x42, 0x61, 0xb9, 0x5d, 0xb1, 0xb2, 0xfc, 0x73, 0xbd, 0xe4,
];
/// Client-to-server write characteristic, 16 big-endian bytes.
pub const BLE_RX_CHAR_UUID_BYTES: [u8; 16] = [
    0xcc, 0x5a, 0xbb, 0x89, 0xa5, 0x41, 0x46, 0xd8, 0xa3, 0x51, 0x2f, 0x95, 0xa6, 0xa8, 0x1f, 0x49,
];

/// Reverse a 16-byte UUID from canonical big-endian (string order) to the
/// little-endian byte order expected on the BLE wire and by most Rust GATT
/// stacks (e.g. trouble-host's `Uuid::new_long`, `AdStructure::ServiceUuids128`).
/// Skipping this registers a byte-reversed UUID, so the central's service
/// discovery silently fails to match.
pub const fn uuid_le(mut b: [u8; 16]) -> [u8; 16] {
    let mut i = 0;
    while i < 8 {
        let t = b[i];
        b[i] = b[15 - i];
        b[15 - i] = t;
        i += 1;
    }
    b
}

/// Hardware abstraction for a BLE GATT peripheral. All methods must be
/// non-blocking and back themselves with interrupt-driven ring buffers.
pub trait BlePlatform {
    type Error: core::fmt::Debug;

    /// `att_mtu − 3`; typically 20 (BLE 4), 244 (nRF52 extended), or 509 (BLE 5).
    fn max_payload(&self) -> usize;

    /// True when at least one central is subscribed; otherwise
    /// [`EmbeddedBleFace::send`] drops outgoing packets.
    fn is_subscribed(&self) -> bool;

    fn try_recv_fragment(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error>;
    fn try_send_fragment(&mut self, fragment: &[u8]) -> nb::Result<(), Self::Error>;
}

/// Wire framing carried over the shared GATT characteristics. Selected per
/// face; the two are incompatible on the wire, so both peers must agree.
///
/// Mirrors `ndn_ble_framing::BleFraming` on the native side, but the crate
/// default here is [`Ndnts`](BleFraming::Ndnts) — the framing this face has
/// always spoken — so existing call sites keep their behavior unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BleFraming {
    /// NDNts / esp8266ndn 1-byte fragmentation header (first fragment
    /// `0x80 | seq`, continuations `seq & 0x7F`, unfragmented packets bare).
    /// Fits a legacy 31-byte advertisement; interops with browsers.
    #[default]
    Ndnts,
    /// ndn-rs native NDNLPv2: one `LpPacket` (TLV `0x64`) per ATT write,
    /// wire-compatible with the native `ndn-face-bluetooth` central.
    Ndnlpv2,
}

/// `PKT` is the max reassembled NDN packet; `FRAG` is the per-call stack
/// scratch (defaults match the maximum ATT MTU).
pub struct EmbeddedBleFace<B: BlePlatform, const PKT: usize = 1024, const FRAG: usize = 512> {
    id: FaceId,
    platform: B,
    framing: BleFraming,
    asm_buf: Vec<u8, PKT>,
    asm_active: bool,
}

impl<B: BlePlatform, const PKT: usize, const FRAG: usize> EmbeddedBleFace<B, PKT, FRAG> {
    /// New face speaking the crate-default [`BleFraming::Ndnts`] framing.
    /// Behavior-preserving for all existing call sites.
    pub fn new(id: FaceId, platform: B) -> Self {
        Self::with_framing(id, platform, BleFraming::Ndnts)
    }

    /// New face speaking [`BleFraming::Ndnlpv2`], for interop with the native
    /// ndn-rs BLE central. Note: NDNLPv2 mode routes packets through the shared
    /// `ndn_packet` LP codec, which allocates, so this mode requires a global
    /// allocator (the `Ndnts` default stays allocation-free).
    pub fn new_ndnlpv2(id: FaceId, platform: B) -> Self {
        Self::with_framing(id, platform, BleFraming::Ndnlpv2)
    }

    /// New face with an explicit [`BleFraming`].
    pub fn with_framing(id: FaceId, platform: B, framing: BleFraming) -> Self {
        Self {
            id,
            platform,
            framing,
            asm_buf: Vec::new(),
            asm_active: false,
        }
    }

    /// The wire framing this face speaks.
    pub fn framing(&self) -> BleFraming {
        self.framing
    }

    pub fn platform(&self) -> &B {
        &self.platform
    }

    pub fn platform_mut(&mut self) -> &mut B {
        &mut self.platform
    }

    fn check_complete(&self) -> Option<usize> {
        tlv_packet_end(&self.asm_buf)
    }

    /// NDNts 1-byte-header receive path (reassembly into `asm_buf`).
    fn recv_ndnts(&mut self, frag: &[u8], buf: &mut [u8]) -> nb::Result<usize, B::Error> {
        // NDNts framing: high bit of the leading byte marks a first fragment.
        let first_byte = frag[0];
        if first_byte & 0x80 != 0 {
            self.asm_buf.clear();
            self.asm_active = true;
            if self.asm_buf.extend_from_slice(&frag[1..]).is_err() {
                self.asm_active = false;
                return Err(nb::Error::WouldBlock);
            }
        } else if self.asm_active {
            if self.asm_buf.extend_from_slice(&frag[1..]).is_err() {
                self.asm_active = false;
                return Err(nb::Error::WouldBlock);
            }
        } else {
            if frag.len() > buf.len() {
                return Err(nb::Error::WouldBlock);
            }
            buf[..frag.len()].copy_from_slice(frag);
            return Ok(frag.len());
        }

        match self.check_complete() {
            Some(len) if len <= buf.len() => {
                buf[..len].copy_from_slice(&self.asm_buf[..len]);
                let remaining = self.asm_buf.len() - len;
                self.asm_buf.copy_within(len.., 0);
                self.asm_buf.truncate(remaining);
                if remaining == 0 {
                    self.asm_active = false;
                }
                Ok(len)
            }
            _ => Err(nb::Error::WouldBlock),
        }
    }

    /// NDNLPv2 receive path: each ATT write is one `LpPacket`. Decode it with
    /// the shared `ndn_packet` LP codec (never hand-rolled) and hand the caller
    /// the bare network-layer packet (Interest/Data) it carries, stripping any
    /// LP headers (PitToken, Nack, …). Frames with no fragment (Ack/Nack-only)
    /// and multi-fragment frames yield nothing — the latter would need the
    /// std-only `ndn_packet::fragment::ReassemblyBuffer`, which is unavailable
    /// no_std; see the module-level note on the fragmentation gap.
    fn recv_ndnlpv2(frag: &[u8], buf: &mut [u8]) -> nb::Result<usize, B::Error> {
        let lp = match LpPacket::decode(Bytes::copy_from_slice(frag)) {
            Ok(lp) => lp,
            Err(_) => return Err(nb::Error::WouldBlock),
        };
        if lp.is_fragmented() {
            return Err(nb::Error::WouldBlock);
        }
        match lp.fragment {
            Some(inner) if inner.len() <= buf.len() => {
                buf[..inner.len()].copy_from_slice(&inner);
                Ok(inner.len())
            }
            _ => Err(nb::Error::WouldBlock),
        }
    }

    /// NDNts 1-byte-header send path (fragments with a per-fragment seq byte).
    fn send_ndnts(&mut self, buf: &[u8]) -> nb::Result<(), B::Error> {
        let max_payload = self.platform.max_payload();
        if max_payload == 0 {
            return Err(nb::Error::WouldBlock);
        }

        if buf.len() <= max_payload {
            return self.platform.try_send_fragment(buf);
        }

        let frag_payload = max_payload.saturating_sub(1);
        let mut seq: u8 = 0;
        let mut is_first = true;
        let mut offset = 0;
        let mut frag_buf = [0u8; FRAG];

        while offset < buf.len() {
            let end = (offset + frag_payload).min(buf.len());
            let chunk = &buf[offset..end];
            let header = if is_first {
                is_first = false;
                0x80 | (seq & 0x7F)
            } else {
                seq & 0x7F
            };
            seq = seq.wrapping_add(1);
            let frag_len = 1 + chunk.len();
            frag_buf[0] = header;
            frag_buf[1..frag_len].copy_from_slice(chunk);
            self.platform.try_send_fragment(&frag_buf[..frag_len])?;
            offset = end;
        }
        Ok(())
    }

    /// NDNLPv2 send path: wrap the bare Interest/Data in one `LpPacket` via the
    /// shared `encode_lp_packet` (already-LP input passes through unchanged) and
    /// emit it in a single ATT write. A wrap larger than the negotiated MTU
    /// would need LP-layer fragmentation (the std-only `fragment_packet`),
    /// unavailable no_std, so it is dropped (returns `Ok`, matching the
    /// contract's "send may drop") rather than emitting an incompatible frame.
    fn send_ndnlpv2(&mut self, buf: &[u8]) -> nb::Result<(), B::Error> {
        let max_payload = self.platform.max_payload();
        if max_payload == 0 {
            return Err(nb::Error::WouldBlock);
        }
        let lp = encode_lp_packet(buf);
        if lp.len() > max_payload {
            return Ok(());
        }
        self.platform.try_send_fragment(&lp)
    }
}

impl<B: BlePlatform, const PKT: usize, const FRAG: usize> Face for EmbeddedBleFace<B, PKT, FRAG> {
    type Error = B::Error;

    fn recv(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error> {
        let mut tmp = [0u8; FRAG];
        let n = self.platform.try_recv_fragment(&mut tmp)?;
        if n == 0 {
            return Err(nb::Error::WouldBlock);
        }
        let frag = &tmp[..n];

        match self.framing {
            BleFraming::Ndnts => self.recv_ndnts(frag, buf),
            BleFraming::Ndnlpv2 => Self::recv_ndnlpv2(frag, buf),
        }
    }

    fn send(&mut self, buf: &[u8]) -> nb::Result<(), Self::Error> {
        if !self.platform.is_subscribed() {
            return Ok(());
        }
        match self.framing {
            BleFraming::Ndnts => self.send_ndnts(buf),
            BleFraming::Ndnlpv2 => self.send_ndnlpv2(buf),
        }
    }

    fn face_id(&self) -> FaceId {
        self.id
    }
}

fn parse_varlength(buf: &[u8]) -> Option<(u64, usize)> {
    match buf.first().copied()? {
        b if b <= 252 => Some((b as u64, 1)),
        253 if buf.len() >= 3 => {
            Some((u16::from_be_bytes(buf[1..3].try_into().unwrap()) as u64, 3))
        }
        254 if buf.len() >= 5 => {
            Some((u32::from_be_bytes(buf[1..5].try_into().unwrap()) as u64, 5))
        }
        255 if buf.len() >= 9 => Some((u64::from_be_bytes(buf[1..9].try_into().unwrap()), 9)),
        _ => None,
    }
}

fn tlv_packet_end(buf: &[u8]) -> Option<usize> {
    let (_, type_len) = parse_varlength(buf)?;
    let (length, length_len) = parse_varlength(&buf[type_len..])?;
    let total = type_len + length_len + length as usize;
    if buf.len() >= total {
        Some(total)
    } else {
        None
    }
}

/// Owned, fixed-capacity BLE fragment for cross-task channels. Deliberately
/// self-contained (`[u8; N]` + length, no `heapless` in the type) so a binary
/// crate can use a different `heapless` major than this crate without a type
/// clash — common when pairing with a GATT stack like trouble-host.
#[derive(Clone, Copy)]
pub struct BleFragment<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for BleFragment<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BleFragment<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// Copy `src` in; returns `None` if it exceeds the `N`-byte capacity.
    pub fn from_slice(src: &[u8]) -> Option<Self> {
        if src.len() > N {
            return None;
        }
        let mut buf = [0u8; N];
        buf[..src.len()].copy_from_slice(src);
        Some(Self {
            buf,
            len: src.len(),
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A [`BlePlatform`] backed by a pair of embassy channels, bridging an async
/// GATT server to the synchronous [`EmbeddedBleFace`]:
///
/// - The GATT *write* handler pushes received fragments into `rx`.
/// - The GATT *notify* loop drains `tx` and sends each fragment.
///
/// The forwarder side reads `rx` and writes `tx` through the `BlePlatform`
/// trait. `FRAG` is the per-fragment byte capacity (≈ negotiated MTU); `DEPTH`
/// is each channel's slot count.
///
/// ```ignore
/// use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
/// use embassy_sync::channel::Channel;
/// use ndn_embedded::ble::{BleFragment, ChannelBlePlatform, EmbeddedBleFace};
///
/// static RX: Channel<CriticalSectionRawMutex, BleFragment<244>, 16> = Channel::new();
/// static TX: Channel<CriticalSectionRawMutex, BleFragment<244>, 16> = Channel::new();
///
/// let platform = ChannelBlePlatform::new(&RX, &TX, 244);
/// let mut face = EmbeddedBleFace::<_, 1024, 244>::new(1, platform);
/// ```
#[cfg(feature = "embassy")]
pub struct ChannelBlePlatform<'a, M, const FRAG: usize, const DEPTH: usize>
where
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    rx: &'a embassy_sync::channel::Channel<M, BleFragment<FRAG>, DEPTH>,
    tx: &'a embassy_sync::channel::Channel<M, BleFragment<FRAG>, DEPTH>,
    mtu: usize,
}

#[cfg(feature = "embassy")]
impl<'a, M, const FRAG: usize, const DEPTH: usize> ChannelBlePlatform<'a, M, FRAG, DEPTH>
where
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    /// `mtu` is the usable per-notification payload (negotiated ATT MTU − 3);
    /// fragments larger than this are split by [`EmbeddedBleFace::send`].
    pub fn new(
        rx: &'a embassy_sync::channel::Channel<M, BleFragment<FRAG>, DEPTH>,
        tx: &'a embassy_sync::channel::Channel<M, BleFragment<FRAG>, DEPTH>,
        mtu: usize,
    ) -> Self {
        Self { rx, tx, mtu }
    }
}

#[cfg(feature = "embassy")]
impl<M, const FRAG: usize, const DEPTH: usize> BlePlatform
    for ChannelBlePlatform<'_, M, FRAG, DEPTH>
where
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    type Error = core::convert::Infallible;

    fn max_payload(&self) -> usize {
        self.mtu
    }

    /// Always `true`: the GATT stack drops notifications to unsubscribed
    /// centrals on its own, so back-pressure is handled by the `tx` channel.
    fn is_subscribed(&self) -> bool {
        true
    }

    fn try_recv_fragment(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error> {
        match self.rx.try_receive() {
            Ok(frag) => {
                let n = frag.len().min(buf.len());
                buf[..n].copy_from_slice(&frag.as_slice()[..n]);
                Ok(n)
            }
            Err(_) => Err(nb::Error::WouldBlock),
        }
    }

    fn try_send_fragment(&mut self, frag: &[u8]) -> nb::Result<(), Self::Error> {
        let f = BleFragment::from_slice(frag).ok_or(nb::Error::WouldBlock)?;
        self.tx.try_send(f).map_err(|_| nb::Error::WouldBlock)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Frag = heapless::Vec<u8, 512>;

    struct MockBle {
        rx_frags: heapless::Deque<Frag, 32>,
        tx_log: heapless::Vec<u8, 4096>,
        subscribed: bool,
        max_payload: usize,
    }

    impl MockBle {
        fn new(max_payload: usize) -> Self {
            Self {
                rx_frags: heapless::Deque::new(),
                tx_log: heapless::Vec::new(),
                subscribed: true,
                max_payload,
            }
        }

        fn push_fragment(&mut self, data: &[u8]) {
            let mut v: Frag = heapless::Vec::new();
            v.extend_from_slice(data).unwrap();
            self.rx_frags.push_back(v).unwrap();
        }
    }

    impl BlePlatform for MockBle {
        type Error = core::convert::Infallible;
        fn max_payload(&self) -> usize {
            self.max_payload
        }
        fn is_subscribed(&self) -> bool {
            self.subscribed
        }
        fn try_recv_fragment(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error> {
            let frag = self.rx_frags.pop_front().ok_or(nb::Error::WouldBlock)?;
            let n = frag.len().min(buf.len());
            buf[..n].copy_from_slice(&frag[..n]);
            Ok(n)
        }
        fn try_send_fragment(&mut self, frag: &[u8]) -> nb::Result<(), Self::Error> {
            self.tx_log.extend_from_slice(frag).unwrap();
            Ok(())
        }
    }

    fn make_pkt(type_byte: u8, payload: &[u8]) -> heapless::Vec<u8, 256> {
        let mut v = heapless::Vec::new();
        v.push(type_byte).unwrap();
        v.push(payload.len() as u8).unwrap();
        v.extend_from_slice(payload).unwrap();
        v
    }

    #[test]
    fn recv_unfragmented() {
        let pkt = make_pkt(0x05, b"hello");
        let mut ble = MockBle::new(64);
        ble.push_fragment(&pkt);

        let mut face = EmbeddedBleFace::<_, 1024, 512>::new(0, ble);
        let mut buf = [0u8; 256];
        let n = nb::block!(face.recv(&mut buf)).unwrap();
        assert_eq!(&buf[..n], &pkt[..]);
    }

    #[test]
    fn recv_two_fragments() {
        let mut ble = MockBle::new(64);
        // Packet (type=6, length=4, value=[1,2,3,4]) split across two frags.
        let f1 = [0x80u8, 0x06, 0x04, 0x01, 0x02];
        let f2 = [0x01u8, 0x03, 0x04];
        ble.push_fragment(&f1);
        ble.push_fragment(&f2);

        let mut face = EmbeddedBleFace::<_, 1024, 512>::new(0, ble);
        let mut buf = [0u8; 256];

        assert!(face.recv(&mut buf).is_err());
        let n = nb::block!(face.recv(&mut buf)).unwrap();
        assert_eq!(&buf[..n], &[0x06, 0x04, 0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn send_unfragmented() {
        let pkt = make_pkt(0x05, &[1, 2, 3]);
        let ble = MockBle::new(64);
        let mut face = EmbeddedBleFace::<_, 1024, 512>::new(0, ble);
        face.send(&pkt).unwrap();
        assert_eq!(&face.platform().tx_log[..], &pkt[..]);
    }

    #[test]
    fn send_fragmented_roundtrip() {
        let payload = [0xAAu8; 10];
        let pkt = make_pkt(0x06, &payload);
        let ble = MockBle::new(4);
        let mut face = EmbeddedBleFace::<_, 1024, 512>::new(0, ble);
        face.send(&pkt).unwrap();

        let wire = face.platform().tx_log.clone();
        let ble2 = MockBle::new(4);
        let mut recv_face = EmbeddedBleFace::<_, 1024, 512>::new(0, ble2);

        let mut cursor = &wire[..];
        while !cursor.is_empty() {
            let n = 4.min(cursor.len());
            recv_face.platform_mut().push_fragment(&cursor[..n]);
            cursor = &cursor[n..];
        }

        let mut buf = [0u8; 256];
        let mut result = None;
        for _ in 0..10 {
            match recv_face.recv(&mut buf) {
                Ok(n) => {
                    result = Some(n);
                    break;
                }
                Err(nb::Error::WouldBlock) => {}
                Err(e) => panic!("unexpected error: {:?}", e),
            }
        }
        let n = result.expect("should have received complete packet");
        assert_eq!(&buf[..n], &pkt[..]);
    }

    /// Regression guard against NDNts / esp8266ndn / ndn-face-native UUID drift.
    #[test]
    fn gatt_uuids_match_ndnts_and_desktop() {
        assert_eq!(BLE_SERVICE_UUID, "099577e3-0788-412a-8824-395084d97391");
        assert_eq!(BLE_TX_CHAR_UUID, "972f9527-0d83-4261-b95d-b1b2fc73bde4");
        assert_eq!(BLE_RX_CHAR_UUID, "cc5abb89-a541-46d8-a351-2f95a6a81f49");
    }

    /// The byte-array constants must equal the parsed string UUIDs, and
    /// `uuid_le` must be its own inverse.
    #[test]
    fn uuid_bytes_and_le_roundtrip() {
        fn parse(s: &str) -> [u8; 16] {
            let mut out = [0u8; 16];
            let mut i = 0;
            for byte_hex in s.split('-').flat_map(|seg| seg.as_bytes().chunks(2)) {
                let hi = (byte_hex[0] as char).to_digit(16).unwrap() as u8;
                let lo = (byte_hex[1] as char).to_digit(16).unwrap() as u8;
                out[i] = (hi << 4) | lo;
                i += 1;
            }
            out
        }
        assert_eq!(BLE_SERVICE_UUID_BYTES, parse(BLE_SERVICE_UUID));
        assert_eq!(BLE_TX_CHAR_UUID_BYTES, parse(BLE_TX_CHAR_UUID));
        assert_eq!(BLE_RX_CHAR_UUID_BYTES, parse(BLE_RX_CHAR_UUID));
        // le() is an involution.
        assert_eq!(
            uuid_le(uuid_le(BLE_SERVICE_UUID_BYTES)),
            BLE_SERVICE_UUID_BYTES
        );
        // and actually reverses.
        let mut manual = BLE_SERVICE_UUID_BYTES;
        manual.reverse();
        assert_eq!(uuid_le(BLE_SERVICE_UUID_BYTES), manual);
    }

    #[test]
    fn ble_fragment_roundtrip() {
        let f = BleFragment::<8>::from_slice(&[1, 2, 3]).unwrap();
        assert_eq!(f.len(), 3);
        assert_eq!(f.as_slice(), &[1, 2, 3]);
        assert!(BleFragment::<2>::from_slice(&[1, 2, 3]).is_none());
        assert!(BleFragment::<8>::new().is_empty());
    }

    // --- NDNLPv2 framing mode (interop with the native ndn-rs BLE central) ---

    use ndn_packet::encode::encode_interest;
    use ndn_packet::lp::{encode_lp_packet, encode_lp_reliable, is_lp_packet};
    use ndn_packet::{Name, NameComponent};

    fn real_interest(comps: &[&[u8]]) -> bytes::Bytes {
        let name = Name::from_components(
            comps
                .iter()
                .map(|c| NameComponent::generic(bytes::Bytes::copy_from_slice(c))),
        );
        encode_interest(&name, None)
    }

    /// The crate default stays NDNts — existing call sites are unchanged.
    #[test]
    fn new_defaults_to_ndnts_framing() {
        let face = EmbeddedBleFace::<_, 1024, 512>::new(0, MockBle::new(64));
        assert_eq!(face.framing(), BleFraming::Ndnts);
        let face = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(64));
        assert_eq!(face.framing(), BleFraming::Ndnlpv2);
    }

    /// Sending in NDNLPv2 mode emits exactly one `LpPacket` (TLV `0x64`) per
    /// write, decodable by the shared `ndn_packet` LP codec back to the input.
    #[test]
    fn ndnlpv2_send_emits_one_lppacket() {
        let interest = real_interest(&[b"ndn", b"sensor", b"temp"]);
        let mut face = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(244));
        face.send(&interest).unwrap();

        let wire = face.platform().tx_log.clone();
        assert!(is_lp_packet(&wire), "NDNLPv2 send must produce an LpPacket");
        let lp = LpPacket::decode(bytes::Bytes::copy_from_slice(&wire)).unwrap();
        assert_eq!(lp.fragment.as_deref(), Some(&interest[..]));
    }

    /// Full round-trip through two NDNLPv2 faces: encode via `send`, decode via
    /// `recv`. This is the wire path an ndn-embedded watch and an ndn-rs laptop
    /// central share.
    #[test]
    fn ndnlpv2_send_recv_roundtrip() {
        let interest = real_interest(&[b"ndn", b"watch", b"ping"]);

        let mut tx = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(244));
        tx.send(&interest).unwrap();
        let wire = tx.platform().tx_log.clone();

        let mut rx = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(1, MockBle::new(244));
        rx.platform_mut().push_fragment(&wire);
        let mut buf = [0u8; 512];
        let n = nb::block!(rx.recv(&mut buf)).unwrap();
        assert_eq!(&buf[..n], &interest[..]);
    }

    /// A frame produced by the native side's `encode_lp_packet` (what
    /// `ndn_ble_framing::BleFraming::Ndnlpv2` emits for a sub-MTU packet) is
    /// unwrapped to the bare network packet on receive — proving the
    /// laptop → watch direction is wire-compatible.
    #[test]
    fn ndnlpv2_recv_accepts_native_frame() {
        let interest = real_interest(&[b"ndn", b"laptop"]);
        let native_wire = encode_lp_packet(&interest); // exactly what ndn-rs sends

        let mut rx = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(244));
        rx.platform_mut().push_fragment(&native_wire);
        let mut buf = [0u8; 512];
        let n = nb::block!(rx.recv(&mut buf)).unwrap();
        assert_eq!(&buf[..n], &interest[..]);
    }

    /// Reusing `LpPacket::decode` means LP headers (here a reliability
    /// `TxSequence`) are stripped and only the network packet is delivered —
    /// something a hand-rolled unwrap would miss.
    #[test]
    fn ndnlpv2_recv_strips_lp_headers() {
        let interest = real_interest(&[b"ndn", b"hdr"]);
        let wire = encode_lp_reliable(&interest, 7, None, &[]);
        assert!(is_lp_packet(&wire));

        let mut rx = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(244));
        rx.platform_mut().push_fragment(&wire);
        let mut buf = [0u8; 512];
        let n = nb::block!(rx.recv(&mut buf)).unwrap();
        assert_eq!(&buf[..n], &interest[..]);
    }

    /// Documented gap: multi-fragment NDNLPv2 packets need the std-only
    /// `ReassemblyBuffer`, so each fragment is dropped (WouldBlock) rather than
    /// mis-delivered as a partial packet.
    #[test]
    fn ndnlpv2_recv_drops_multi_fragment() {
        use ndn_packet::fragment::fragment_packet;
        let mut big = [0u8; 2000];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let frags = fragment_packet(&big, 200, 0);
        assert!(frags.len() > 1, "must actually fragment");

        let mut rx = EmbeddedBleFace::<_, 1024, 512>::new_ndnlpv2(0, MockBle::new(244));
        let mut buf = [0u8; 512];
        for f in &frags {
            rx.platform_mut().push_fragment(f);
            assert!(matches!(rx.recv(&mut buf), Err(nb::Error::WouldBlock)));
        }
    }
}
