# Attribution

## Ecosystem

`ndn-embedded` is the `no_std` member of the [ndn-rs](https://github.com/Quarmire/ndn-rs)
ecosystem and builds directly on its crates:

- **[ndn-rs](https://github.com/Quarmire/ndn-rs)** — the `no_std` core
  (`ndn-tlv`, `ndn-packet`, `ndn-crypto-core`) whose wire codec, NDNLPv2
  `LpPacket` framing, and Ed25519 signed-Data this crate reuses unchanged. The
  native desktop forwarder is the peer this crate interoperates with.
- **[ndn-ext](https://github.com/Quarmire/ndn-ext)** — the native face
  collection; `ndn-face-bluetooth` / `ndn-ble-framing` are the desktop peers of
  the BLE face's NDNLPv2 mode, and `ndn-face-serial::cobs` is the peer of the
  COBS serial framing.

## Interop credits

- **NDNts** `@ndn/web-bluetooth-transport` (yoursunny) — the BLE GATT face
  interoperates with it; 1-byte fragmentation framing + GATT UUIDs from it.
- **esp8266ndn** — BLE UUID / framing compatibility.
