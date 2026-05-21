//! Minimal GPIO8 blink — no BLE, no NDN, no async runtime.
//!
//! Use this binary as a hardware sanity check: if it blinks, the board boots
//! and is healthy. If it doesn't, the board is stuck in DOWNLOAD mode, has a
//! damaged BOOT strap (GPIO9), or the LED itself isn't wired to GPIO8 on
//! your dev kit. Either way, the main `ndn-ble-esp32c3` firmware's failure
//! to blink is *not* a software issue.
//!
//! Build + flash:
//!
//! ```sh
//! cargo run --release --bin blink-only
//! ```

#![no_std]
#![no_main]

use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::delay::Delay;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::main;

esp_bootloader_esp_idf::esp_app_desc!();

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    let mut led = Output::new(peripherals.GPIO8, Level::Low, OutputConfig::default());
    let delay = Delay::new();
    loop {
        led.toggle();
        delay.delay_millis(250);
    }
}
