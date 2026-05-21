# NDN-over-BLE on ESP32

A bare-metal NDN forwarder that serves Data over Bluetooth LE as a GATT
peripheral, from a single source tree, for two chips:

| Chip | Board tested | Arch | Alias |
|------|--------------|------|-------|
| ESP32-C3 | WeAct ESP32-C3 Core Board | RISC-V (`riscv32imc`) | `cargo c3` |
| ESP32-S3 | Seeed XIAO ESP32-S3 | Xtensa LX7 | `cargo s3` |

It advertises the NDNts-compatible service UUID `099577e3-…`, accepts a
central, and answers Interests under `/ndn/ble/esp32`. Interoperable with the
Android **NDN BLE Test** app (`examples/ble/android`) in "ESP32 (NDNts)"
framing mode.

## One-time setup

```sh
# Rust esp fork (builds both Xtensa and RISC-V targets) + flasher
cargo install espup espflash
espup install
. ~/export-esp.sh        # add to your shell profile, or the flash script sources it
```

## Build + flash + monitor

The easiest path is the helper script (handles toolchain env, the BOOT-mode
prompt, and the post-flash replug reminder):

```sh
./flash.sh c3            # WeAct ESP32-C3
./flash.sh s3            # Seeed XIAO ESP32-S3
./flash.sh c3 --no-monitor
PORT=/dev/cu.usbmodem1401 ./flash.sh c3
```

Or drive cargo directly with the chip aliases (build + flash + monitor via
the espflash runner):

```sh
cargo c3                 # = run --release --features esp32c3 --target riscv32imc-...
cargo s3                 # = run --release --features esp32s3 --target xtensa-esp32s3-...
```

## Verify

1. Flash (above). If the board stays in the ROM download loop (no app log),
   unplug + replug it with no buttons held — some dev kits latch the boot
   strap across espflash's reset.
2. In the Android NDN BLE Test app: select **ESP32 (NDNts)** framing, tap
   **Scan**. The board appears as `ndn-rs-esp32c3` / `ndn-rs-esp32s3`.
3. Tap it to connect, wait for "Ready", tap **Send Interest**. The serial
   monitor logs `Interest received … responding`, and the app shows the Data
   payload "Hello from ndn-rs embedded!".

## Layout

- `src/main.rs` — the firmware. Chip differences are just the `DEVICE_NAME`
  constant and the `portable-atomic` Cargo feature (RISC-V only). The
  `trouble-host` GATT server bridges to a synchronous `EmbeddedBleFace` +
  `Forwarder` via embassy channels.
- `src/bin/blink_only.rs`, `src/bin/blink_rtos.rs` — GPIO8 boot-diagnostic
  binaries (ESP32-C3 only). Flash these to localize a boot hang when a board
  shows no serial output:
  `cargo build --release --features esp32c3 --target riscv32imc-unknown-none-elf --bin blink-rtos`.

## Diagnostics / history

The C3 originally hung in `BleConnector::new()` on the esp-radio 0.17 pin;
upgrading to the current published esp-rs set (esp-hal 1.1 / esp-radio 0.18 /
esp-rtos 0.3) fixed it. Full diagnosis:
[`docs/notes/esp32c3-ble-runtime-hang-2026-05-21.md`](../../../docs/notes/esp32c3-ble-runtime-hang-2026-05-21.md).
