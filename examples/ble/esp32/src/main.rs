//! ESP32 BLE peripheral — NDN-over-BLE GATT server. Single source, two chips.
//!
//! Advertises the NDNts-compatible GATT service (UUID `099577e3-…`) with a
//! `Write-Without-Response` CS characteristic (Interest in) and a `Notify` SC
//! characteristic (Data out). Interoperable with the Android NDN BLE Test
//! client in "ESP32 (NDNts)" framing mode.
//!
//! ```sh
//! cargo c3   # WeAct ESP32-C3 Core Board (RISC-V)
//! cargo s3   # Seeed XIAO ESP32-S3 (Xtensa)
//! ```
//!
//! Architecture:
//! - `trouble-host` runs the GATT server on the embassy executor under
//!   `esp-rtos`.
//! - GATT write events push fragments into an embassy `Channel` (`RX_FRAGS`);
//!   the notify path drains `TX_FRAGS`.
//! - `ndn_task` owns the synchronous `EmbeddedBleFace` + `Forwarder`, bridged
//!   to those channels via a `ChannelPlatform` implementation of `BlePlatform`.
//!
//! Chip differences are limited to the `DEVICE_NAME` constant and the
//! `portable-atomic` feature (RISC-V only — see Cargo.toml). The C3 also has
//! `blink-only` / `blink-rtos` boot-diagnostic binaries in `src/bin/`.
//!
//! Flashing note: some dev kits re-enter the ROM download loop after
//! espflash's reset; a physical unplug-replug (no buttons) clears it.

#![no_std]
#![no_main]

use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_futures::select::select;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::ble::controller::BleConnector;
use heapless::Vec as HVec;
use log::{info, warn};

use ndn_embedded::ble::{BlePlatform, EmbeddedBleFace};
use ndn_embedded::face::Face;
use ndn_embedded::wire::encode_data_name;
use ndn_embedded::{Fib, FnClock, Forwarder};
use trouble_host::prelude::*;

esp_bootloader_esp_idf::esp_app_desc!();

// ── Chip identity ─────────────────────────────────────────────────────────────

#[cfg(feature = "esp32c3")]
const DEVICE_NAME: &[u8] = b"ndn-rs-esp32c3";
#[cfg(feature = "esp32s3")]
const DEVICE_NAME: &[u8] = b"ndn-rs-esp32s3";

const GREETING: &[u8] = b"Hello from ndn-rs embedded!";

// ── BLE protocol constants (NDNts-compatible) ────────────────────────────────
//
// Bytes are in canonical big-endian string order (`099577e3-…`). Both
// trouble-host's `Uuid::new_long` and the BLE advertising wire format want
// little-endian, so everything goes through `le()` before hitting the wire.

const NDN_SERVICE_UUID_BYTES: [u8; 16] = [
    0x09, 0x95, 0x77, 0xe3, 0x07, 0x88, 0x41, 0x2a, 0x88, 0x24, 0x39, 0x50, 0x84, 0xd9, 0x73, 0x91,
];
const NDN_CS_CHAR_UUID_BYTES: [u8; 16] = [
    0xcc, 0x5a, 0xbb, 0x89, 0xa5, 0x41, 0x46, 0xd8, 0xa3, 0x51, 0x2f, 0x95, 0xa6, 0xa8, 0x1f, 0x49,
];
const NDN_SC_CHAR_UUID_BYTES: [u8; 16] = [
    0x97, 0x2f, 0x95, 0x27, 0x0d, 0x83, 0x42, 0x61, 0xb9, 0x5d, 0xb1, 0xb2, 0xfc, 0x73, 0xbd, 0xe4,
];

/// Reverse a 16-byte UUID from canonical big-endian to BLE little-endian.
/// trouble-host's `Uuid::new_long` and `AdStructure::ServiceUuids128` both
/// expect little-endian; without this the GATT table registers a
/// byte-reversed UUID and the central's service discovery fails.
const fn le(mut b: [u8; 16]) -> [u8; 16] {
    let mut i = 0;
    while i < 8 {
        let t = b[i];
        b[i] = b[15 - i];
        b[15 - i] = t;
        i += 1;
    }
    b
}

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 2;
const FRAG_MAX: usize = 244;

type Fragment = HVec<u8, FRAG_MAX>;
static RX_FRAGS: Channel<CriticalSectionRawMutex, Fragment, 16> = Channel::new();
static TX_FRAGS: Channel<CriticalSectionRawMutex, Fragment, 16> = Channel::new();

#[gatt_server]
struct Server {
    ndn: NdnService,
}

#[gatt_service(uuid = Uuid::new_long(le(NDN_SERVICE_UUID_BYTES)))]
struct NdnService {
    /// Client → server: each write carries one NDNts-framed fragment.
    #[characteristic(uuid = Uuid::new_long(le(NDN_CS_CHAR_UUID_BYTES)), write, write_without_response)]
    cs: heapless::Vec<u8, FRAG_MAX>,

    /// Server → client: subscribed-notify pushes outgoing fragments.
    /// Stored value unused; real payloads go through `notify(&conn, &fragment)`.
    #[characteristic(uuid = Uuid::new_long(le(NDN_SC_CHAR_UUID_BYTES)), read, notify)]
    sc: heapless::Vec<u8, FRAG_MAX>,
}

// ── Entry point ──────────────────────────────────────────────────────────────

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    esp_println::logger::init_logger_from_env();
    info!("NDN BLE ESP32 starting up");

    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Heap before esp_rtos::start: esp-rtos wires its embassy task arena off
    // this heap, and later allocations (inside BleConnector::new) need it ready.
    esp_alloc::heap_allocator!(size: 72 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int =
        esp_hal::interrupt::software::SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    let connector = BleConnector::new(peripherals.BT, Default::default())
        .expect("BleConnector::new failed");
    let controller: ExternalController<_, 20> = ExternalController::new(connector);

    spawner.spawn(ndn_task().unwrap());
    info!("NDN forwarder task spawned; entering BLE stack");
    ble_run(controller).await;
}

// ── BLE stack runner ─────────────────────────────────────────────────────────

async fn ble_run<C: Controller>(controller: C) {
    let address: Address = Address::random([0xff, 0x8f, 0x1a, 0x05, 0xe4, 0xff]);
    info!("BLE address = {:?}", address);

    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let stack = trouble_host::new(controller, &mut resources).set_random_address(address);
    let Host {
        runner,
        mut peripheral,
        ..
    } = stack.build();

    let server = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: core::str::from_utf8(DEVICE_NAME).unwrap(),
        appearance: &appearance::power_device::GENERIC_POWER_DEVICE,
    }))
    .expect("Server::new failed");

    let _ = join(ble_runner_task(runner), async {
        loop {
            match advertise(&mut peripheral, &server).await {
                Ok(conn) => {
                    info!("[adv] central connected");
                    let events = gatt_events_task(&server, &conn);
                    let notifier = notifier_task(&server, &conn);
                    select(events, notifier).await;
                    info!("[adv] connection closed, re-advertising");
                }
                Err(e) => {
                    warn!("[adv] error: {:?}", e);
                }
            }
        }
    })
    .await;
}

async fn ble_runner_task<C: Controller, P: PacketPool>(mut runner: Runner<'_, C, P>) {
    loop {
        if let Err(e) = runner.run().await {
            warn!("[ble_runner] error: {:?}", e);
        }
    }
}

async fn advertise<'a, 'b, C: Controller>(
    peripheral: &mut Peripheral<'a, C, DefaultPacketPool>,
    server: &'b Server<'a>,
) -> Result<GattConnection<'a, 'b, DefaultPacketPool>, BleHostError<C::Error>> {
    // 128-bit service UUID (18 B) + name (16 B) + flags (3 B) = 37 B > the
    // 31-byte adv limit. Service UUID in the adv packet (Android filters on
    // it), name in the scan-response packet (its own 31-byte budget).
    let mut adv_data = [0u8; 31];
    let adv_len = AdStructure::encode_slice(
        &[
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::ServiceUuids128(&[le(NDN_SERVICE_UUID_BYTES)]),
        ],
        &mut adv_data[..],
    )?;
    let mut scan_data = [0u8; 31];
    let scan_len = AdStructure::encode_slice(
        &[AdStructure::CompleteLocalName(DEVICE_NAME)],
        &mut scan_data[..],
    )?;
    let advertiser = peripheral
        .advertise(
            &Default::default(),
            Advertisement::ConnectableScannableUndirected {
                adv_data: &adv_data[..adv_len],
                scan_data: &scan_data[..scan_len],
            },
        )
        .await?;
    info!("[adv] advertising NDN service");
    let conn = advertiser.accept().await?.with_attribute_server(server)?;
    Ok(conn)
}

async fn gatt_events_task<P: PacketPool>(
    server: &Server<'_>,
    conn: &GattConnection<'_, '_, P>,
) -> Result<(), trouble_host::Error> {
    let cs_handle = server.ndn.cs.handle;
    loop {
        match conn.next().await {
            GattConnectionEvent::Disconnected { reason } => {
                info!("[gatt] disconnected: {:?}", reason);
                return Ok(());
            }
            GattConnectionEvent::Gatt { event } => {
                let reply = match event {
                    GattEvent::Write(event) if event.handle() == cs_handle => {
                        let data = event.data();
                        let mut frag = Fragment::new();
                        if frag.extend_from_slice(data).is_ok() {
                            let _ = RX_FRAGS.try_send(frag);
                        } else {
                            warn!("[gatt] CS write {} bytes > FRAG_MAX={}", data.len(), FRAG_MAX);
                        }
                        event.accept()
                    }
                    GattEvent::Read(event) => event.accept(),
                    GattEvent::Write(event) => event.accept(),
                    _ => continue,
                };
                match reply {
                    Ok(reply) => reply.send().await,
                    Err(e) => warn!("[gatt] reply error: {:?}", e),
                }
            }
            _ => {}
        }
    }
}

async fn notifier_task<P: PacketPool>(
    server: &Server<'_>,
    conn: &GattConnection<'_, '_, P>,
) -> Result<(), trouble_host::Error> {
    loop {
        let frag = TX_FRAGS.receive().await;
        if let Err(e) = server.ndn.sc.notify(conn, &frag).await {
            warn!("[notify] error: {:?}", e);
        }
    }
}

// ── NDN forwarder task ───────────────────────────────────────────────────────

struct ChannelPlatform {
    subscribed: bool,
    mtu: usize,
}

impl ChannelPlatform {
    fn new() -> Self {
        Self {
            subscribed: true,
            mtu: FRAG_MAX,
        }
    }
}

impl BlePlatform for ChannelPlatform {
    type Error = core::convert::Infallible;

    fn max_payload(&self) -> usize {
        self.mtu
    }
    fn is_subscribed(&self) -> bool {
        self.subscribed
    }

    fn try_recv_fragment(&mut self, buf: &mut [u8]) -> nb::Result<usize, Self::Error> {
        match RX_FRAGS.try_receive() {
            Ok(frag) => {
                let n = frag.len().min(buf.len());
                buf[..n].copy_from_slice(&frag[..n]);
                Ok(n)
            }
            Err(_) => Err(nb::Error::WouldBlock),
        }
    }

    fn try_send_fragment(&mut self, frag: &[u8]) -> nb::Result<(), Self::Error> {
        let mut v = Fragment::new();
        if v.extend_from_slice(frag).is_err() {
            return Err(nb::Error::WouldBlock);
        }
        TX_FRAGS.try_send(v).map_err(|_| nb::Error::WouldBlock)?;
        Ok(())
    }
}

#[embassy_executor::task]
async fn ndn_task() {
    info!("NDN task: initializing forwarder");

    let clock = FnClock(|| (embassy_time::Instant::now().as_millis() & 0xFFFF_FFFF) as u32);

    let mut fib = Fib::<8>::new();
    fib.add_route("/ndn/ble/esp32", 1);
    let fw_cell: RefCell<Forwarder<32, 8, _>> = RefCell::new(Forwarder::new(fib, clock));
    let _ = &fw_cell;

    let platform = ChannelPlatform::new();
    let mut face = EmbeddedBleFace::<_, 1024, FRAG_MAX>::new(1, platform);

    let mut pkt_buf = [0u8; 1024];
    let mut resp_buf = [0u8; 512];
    let mut counter: u32 = 0;

    loop {
        match face.recv(&mut pkt_buf) {
            Ok(n) => {
                let raw = &pkt_buf[..n];
                if !raw.is_empty() && raw[0] == 0x05 {
                    counter = counter.wrapping_add(1);
                    if let Some(len) = encode_data_name(&mut resp_buf, "/ndn/ble/esp32", GREETING) {
                        info!("Interest received ({n} bytes); responding ({len} bytes, count={counter})");
                        if let Err(e) = face.send(&resp_buf[..len]) {
                            warn!("send: {:?}", e);
                        }
                    }
                }
            }
            Err(nb::Error::WouldBlock) => {
                Timer::after(Duration::from_millis(5)).await;
            }
            Err(nb::Error::Other(e)) => warn!("recv: {:?}", e),
        }
    }
}
