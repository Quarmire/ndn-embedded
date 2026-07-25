//! `no_std` NDN forwarder for bare-metal MCUs (Cortex-M / RISC-V / ESP32).
//! Reuses the `ndn-tlv` / `ndn-packet` core; replaces async + OS services
//! with synchronous, allocation-optional alternatives.
//!
//! Features:
//!
//! - `alloc` — heap-backed collections (needs a global allocator)
//! - `cs`    — optional content store
//! - `ipc`   — app↔forwarder SPSC queues
//! - `ble`   — Bluetooth LE platform glue
//!
//! ```rust,ignore
//! use ndn_embedded::{Forwarder, Fib, NoOpClock, wire};
//!
//! let mut fib = Fib::<8>::new();
//! fib.add_route("/ndn/sensor", 1);
//! let mut fw = Forwarder::<64, 8, _>::new(fib, NoOpClock);
//!
//! let mut buf = [0u8; 256];
//! let n = wire::encode_interest_name(&mut buf, "/ndn/sensor/temp", 42, 4000, false, false)?;
//! // fw.process_packet(&mut buf[..n], incoming_face_id, &mut faces);
//! // fw.run_one_tick();
//! ```
#![allow(missing_docs)]
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod clock;
pub mod face;
pub mod fib;
pub mod pit;
pub mod signals;
// The NDN-packet parse/build path (needs `bytes`/heap) — gated so a no-heap consumer skips it.
#[cfg(feature = "forwarder")]
pub mod endpoint;
#[cfg(feature = "forwarder")]
pub mod forwarder;
#[cfg(feature = "forwarder")]
pub mod wire;

#[cfg(feature = "cs")]
pub mod cs;

#[cfg(feature = "ipc")]
pub mod ipc;

#[cfg(feature = "mgmt")]
pub mod mgmt;

/// Ed25519 Data sign/verify, re-exported from the shared no_std `ndn-crypto-core`
/// (feature `crypto`). Embedded does not re-implement the signed-Data wire — it
/// uses the same core as the native engine.
#[cfg(feature = "crypto")]
pub use ndn_crypto_core as crypto;

#[cfg(feature = "ble")]
pub mod ble;

pub mod cobs;

#[cfg(feature = "ble")]
pub use ble::{BlePlatform, EmbeddedBleFace};
pub use clock::{Clock, FnClock, NoOpClock};
#[cfg(feature = "forwarder")]
pub use endpoint::{Consumer, EndpointError, Producer};
pub use face::{ErasedFace, Face, FaceId};
pub use fib::{Fib, FibEntry};
#[cfg(feature = "forwarder")]
pub use forwarder::Forwarder;
pub use pit::{Pit, PitEntry};
pub use signals::SignalTable;
