# usb-rea-rs

Lightweight Rust companion for [`emirmrkaljevic/usb-rea`](https://github.com/emirmrkaljevic/usb-rea).

## Features

1. **Streaming USB capture pre-filter (`prefilter`)** — Streams large `.pcap` / `.pcapng` captures (`LINKTYPE_USB_LINUX` 189, `LINKTYPE_USB_LINUX_MMAPPED` 220, `LINKTYPE_USBPCAP` 249) in constant memory, filtering by bus, device, endpoint, direction, transfer type, or payload length while optionally preserving `GET_DESCRIPTOR` packets for VID:PID recovery.
2. **`usb-rea infer` JSON inspector (`inspect`)** — Strongly-typed `serde` loader and human-readable summary for `usb-rea`'s `Protocol` JSON output (commands, byte roles, bitfields, lookups, counters, all 11 checksums, handshakes, states, responses).
3. **Native Rust `nusb` driver crate emitter (`emit-rust`)** — Generates a standalone, zero-warning Rust crate using pure-Rust `nusb` (0.2.x) with handshake replay, typed `set_<cmd>()` methods, bitfield packing, lookup validation, and all 11 checksum algorithms.
4. **Native `nusb` command runner (`run`)** — Encodes and previews exact packet bytes in **dry-run mode by default**; requires explicit `--yes` to open real USB hardware and transmit.
5. **Ergonomic wrapper (`wrap`)** — Thin passthrough to `usb-rea` (`$USB_REA_BIN` or `/home/kt/projects/usb-rea/.venv/bin/usb-rea`) with optional streaming pre-filtering beforehand.

## Usage

```bash
# Stream-filter a multi-GB capture down to one device before analysis
usb-rea-rs prefilter big.pcapng -o lean.pcap --bus 1 --device 5

# Inspect a `usb-rea infer` JSON file
usb-rea-rs inspect protocol.json

# Generate a standalone native Rust nusb driver crate
usb-rea-rs emit-rust protocol.json -o ./my-device-driver

# Dry-run a command (shows exact hex bytes + checksums, never touches USB)
usb-rea-rs run protocol.json fan 1200 --seq 1

# Transmit to real hardware (explicit safety gate)
usb-rea-rs run protocol.json fan 1200 --seq 1 --yes

# Pre-filter + passthrough to usb-rea
usb-rea-rs wrap --prefilter big.pcapng --filtered-out lean.pcap --device 5 -- report big.pcapng -o report.md
```

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

MIT
