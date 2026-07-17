# ndn-embedded

A `no_std` NDN forwarder for bare-metal microcontrollers (Cortex-M / RISC-V /
ESP32), built on the [ndn-rs](https://github.com/Quarmire/ndn-rs) `no_std` core
(`ndn-tlv` / `ndn-packet`). It is the constrained-device path of the ecosystem:
the same wire codec and packet types as the desktop engine, but with the async
runtime and OS services replaced by synchronous, allocation-optional
alternatives. Use it when a sensor, wearable, or actuator has to *be* an NDN
node — a first-class producer or a forwarder — rather than tunnel through a
gateway.

## What it provides

- **Forwarder** — a synchronous `Forwarder` over fixed-capacity `Fib`, `Pit`,
  and (optional) content store `Cs`. No allocator required in the base
  configuration; sizes are `const` generics, so RAM use is known at compile time.
- **Faces** — a `Face` trait plus an `ErasedFace` for heterogeneous face sets,
  and `Producer` / `Consumer` endpoints for on-device apps.
- **Wire codec** — `wire` helpers that encode/decode Interest and Data directly
  over the shared `ndn-tlv` / `ndn-packet` codec (no bespoke wire format).
- **COBS framing** — `cobs` for serial / UART NDN links (byte-compatible with
  `ndn-face-serial::cobs`).
- **BLE GATT face** — `EmbeddedBleFace` over a platform-neutral `BlePlatform`
  trait, speaking one of two wire framings on a shared GATT profile:
  - **NDNts framing** (default) — the `@ndn/web-bluetooth-transport` 1-byte
    fragmentation header; interoperates with NDNts (Web Bluetooth) and
    esp8266ndn.
  - **NDNLPv2 framing** — one or more NDNLPv2 `LpPacket`s per ATT write,
    wire-compatible with the native ndn-rs BLE central (`ndn-face-bluetooth` /
    `ndn-ble-framing`). Packets larger than the negotiated ATT MTU are
    LP-fragmented on send and reassembled on receive by a fixed-capacity,
    heap-free reassembler, so an ESP32 and an ndn-rs desktop exchange
    arbitrarily-sized packets over the same GATT service.
- Optional Ed25519 Data sign/verify (`crypto` feature) via the shared
  `ndn-crypto-core` — embedded does not re-implement the signed-Data wire.

An ESP32 BLE example lives under [`examples/`](examples/).

## Features

| feature   | effect                                                        |
|-----------|---------------------------------------------------------------|
| `alloc`   | heap-backed collections (needs a global allocator)            |
| `cs`      | content store                                                 |
| `ipc`     | app↔forwarder SPSC queues                                     |
| `sched`   | scheduled forwards + overhear suppression                     |
| `crypto`  | Ed25519 sign/verify of Data                                   |
| `mgmt`    | read-only NFD `ForwarderStatus` dataset                       |
| `ble`     | BLE GATT face (`BlePlatform` + `EmbeddedBleFace`)             |
| `embassy` | `ChannelBlePlatform` bridging an async GATT server to the face |

## Ecosystem

Part of the [ndn-rs](https://github.com/Quarmire/ndn-rs) ecosystem — the
`no_std` sibling to its desktop forwarder and to the
[ndn-ext](https://github.com/Quarmire/ndn-ext) face collection (whose
`ndn-face-bluetooth` is the native peer of the BLE face above). See
[`ATTRIBUTION.md`](ATTRIBUTION.md) for upstream credits.
