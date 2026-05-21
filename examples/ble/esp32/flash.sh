#!/usr/bin/env bash
# Build + flash the NDN-over-BLE firmware to an ESP32-C3 or ESP32-S3.
#
#   ./flash.sh c3            # build + flash + monitor a WeAct ESP32-C3
#   ./flash.sh s3            # build + flash + monitor a Seeed XIAO ESP32-S3
#   ./flash.sh c3 --no-monitor
#   PORT=/dev/cu.usbmodem1401 ./flash.sh c3
#
# Prerequisites (one-time):
#   cargo install espup espflash
#   espup install                 # installs the esp Rust fork (Xtensa + RISC-V)
#
# The esp toolchain env is sourced automatically from ~/export-esp.sh.
set -euo pipefail

CHIP="${1:-}"
MONITOR=1
[ "${2:-}" = "--no-monitor" ] && MONITOR=0

case "$CHIP" in
    c3|esp32c3) FEATURE=esp32c3; TARGET=riscv32imc-unknown-none-elf; CHIPID=esp32c3 ;;
    s3|esp32s3) FEATURE=esp32s3; TARGET=xtensa-esp32s3-none-elf;     CHIPID=esp32s3 ;;
    *) echo "usage: $0 {c3|s3} [--no-monitor]" >&2; exit 1 ;;
esac

cd "$(dirname "$0")"

# esp toolchain environment (Xtensa + RISC-V Rust fork).
if [ -f "$HOME/export-esp.sh" ]; then
    # shellcheck disable=SC1091
    . "$HOME/export-esp.sh"
else
    echo "warning: ~/export-esp.sh not found — run 'espup install' first" >&2
fi

echo ">> Building $CHIPID firmware ..."
cargo build --release --no-default-features --features "$FEATURE" --target "$TARGET"
BIN="target/$TARGET/release/ndn-ble-esp32"

echo
echo ">> Put the board in DOWNLOAD mode now:"
echo "     hold BOOT, briefly press RESET, release BOOT"
read -r -p "   Press Enter when ready to flash ... " _

FLASH_ARGS=(flash --chip "$CHIPID")
[ "$MONITOR" = 1 ] && FLASH_ARGS+=(--monitor)
[ -n "${PORT:-}" ] && FLASH_ARGS+=(--port "$PORT")
FLASH_ARGS+=("$BIN")

espflash "${FLASH_ARGS[@]}"

echo
echo ">> Flashed. If the board sits in the ROM download loop (no app output),"
echo "   unplug + replug it (no buttons) to boot the firmware."
echo "   Then scan for 'ndn-rs-$CHIPID' in the Android NDN BLE Test app"
echo "   (ESP32/NDNts framing mode), connect, and Send Interest."
