//! Embassy-executor-driven blink with esp-rtos. No BLE, no NDN.
//!
//! Toggles GPIO8 every 250 ms via `Timer::after` inside an embassy task.
//! Difference from `blink-only`:
//!
//! - `blink-only` uses `Delay::delay_millis` (busy loop, no executor).
//! - `blink-rtos` exercises `esp_rtos::start`, the embassy executor, and
//!   `embassy_time::Timer` (the bits the real BLE firmware depends on
//!   before it ever touches the radio).
//!
//! Diagnostic matrix:
//!
//! | blink-only | blink-rtos | ndn-ble-esp32c3 | conclusion             |
//! |------------|------------|-----------------|------------------------|
//! | blinks     | blinks     | blinks          | full firmware healthy  |
//! | blinks     | blinks     | silent          | BLE/radio init hangs   |
//! | blinks     | silent     | silent          | esp-rtos / executor    |
//! | silent     | silent     | silent          | board hardware issue   |

#![no_std]
#![no_main]

use embassy_executor::Spawner;
use embassy_time::{Duration, Timer};
use esp_backtrace as _;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::timer::timg::TimerGroup;

esp_bootloader_esp_idf::esp_app_desc!();

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    let led_pin = peripherals.GPIO8;

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let sw_int =
        esp_hal::interrupt::software::SoftwareInterruptControl::new(peripherals.SW_INTERRUPT);
    esp_rtos::start(timg0.timer0, sw_int.software_interrupt0);

    spawner.spawn(blink_task(led_pin.into()).unwrap());

    // Park here; tasks keep running.
    loop {
        Timer::after(Duration::from_secs(60)).await;
    }
}

#[embassy_executor::task]
async fn blink_task(pin: esp_hal::gpio::AnyPin<'static>) {
    let mut led = Output::new(pin, Level::Low, OutputConfig::default());
    loop {
        led.toggle();
        Timer::after(Duration::from_millis(250)).await;
    }
}
