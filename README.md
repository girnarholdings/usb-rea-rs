<p align="center">
  <img src="assets/logo.svg" alt="usb-rea-rs" width="680">
</p>

<p align="center">
  <a href="https://github.com/girnarholdings/usb-rea-rs/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/girnarholdings/usb-rea-rs/ci.yml?branch=main&style=flat-square&label=CI" alt="CI">
  </a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-orange?style=flat-square&logo=rust" alt="Rust 2024">
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="License: MIT">
  </a>
  <img src="https://img.shields.io/badge/nusb-0.2%20pure--Rust-06b6d4?style=flat-square" alt="nusb 0.2">
</p>

<p align="center">
  <strong>High-performance Rust companion for <a href="https://github.com/emirmrkaljevic/usb-rea"><code>usb-rea</code></a></strong><br>
  Constant-memory USB capture pre-filtering · Typed protocol inspection · Native pure-Rust <code>nusb</code> driver generation &amp; dry-run execution
</p>

---

## Why `usb-rea-rs`?

Reverse-engineering a USB device typically starts with a multi-gigabyte `usbmon` or `USBPcap` capture and ends with needing a fast, reliable native driver. `usb-rea-rs` bridges both ends of [`usb-rea`](https://github.com/emirmrkaljevic/usb-rea) in a single **1.3 MiB** stripped Rust binary with zero C dependencies:

- **Constant-memory streaming pre-filter (`prefilter`)** — Filters massive `.pcap` / `.pcapng` captures (`LINKTYPE_USB_LINUX` 189, `LINKTYPE_USB_LINUX_MMAPPED` 220, `LINKTYPE_USBPCAP` 249) by bus, device, endpoint, direction, transfer type, or payload length while preserving `GET_DESCRIPTOR` packets for `VID:PID` recovery.
- **Typed `usb-rea infer` inspector (`inspect`)** — Validates and summarizes `Protocol` JSON specs (commands, all 11 byte roles, bitfields, lookups, counters, all 11 checksums, handshakes, states, and responses).
- **Standalone Rust `nusb` driver emitter (`emit-rust`)** — Generates a self-contained, zero-warning Cargo crate using pure-Rust `nusb` (`0.2.x`) with handshake replay, typed `set_<cmd>()` methods, bitfield packing, lookup validation, and offline unit tests.
- **Safety-gated native runner (`run`)** — Encodes and previews exact packet hex bytes in **dry-run mode by default**; requires an explicit `--yes` flag to open USB hardware and transmit.
- **Ergonomic passthrough (`wrap`)** — Optionally stream-filters a capture and forwards directly to `usb-rea` (`$USB_REA_BIN`).

---

## Architecture

```mermaid
flowchart LR
    A[".pcap / .pcapng<br/>(usbmon / USBPcap)"] -->|prefilter<br/>O(1) streaming| B["Lean .pcap<br/>(VID:PID preserved)"]
    B -->|usb-rea infer<br/>or wrap| C["protocol.json<br/>(usb-rea schema)"]
    C -->|inspect| D["Human summary<br/>or normalized JSON"]
    C -->|emit-rust| E["Standalone Rust Crate<br/>(pure-Rust nusb 0.2)"]
    C -->|run| F{"--yes<br/>safety gate"}
    F -->|default| G["Dry-run hex preview<br/>(zero hardware I/O)"]
    F -->|--yes| H["USB Hardware<br/>(via nusb)"]
```

---

## Installation & Build

Requires Rust **1.85+** (Rust 2024 edition).

```bash
git clone https://github.com/girnarholdings/usb-rea-rs.git
cd usb-rea-rs

# Optimized release build (opt-level=3, fat LTO, single codegen unit, stripped)
# Produces a ~1.3 MiB binary at target/release/usb-rea-rs
cargo build --release

# Size-optimized build (opt-level="z", inherits release LTO & stripping)
cargo build --profile release-small

# Install into ~/.cargo/bin
cargo install --path .
```

---

## CLI Summary

| Command | Purpose | Hardware I/O |
| --- | --- | --- |
| `prefilter` | Stream-filter `.pcap` / `.pcapng` captures into a lean `.pcap` in constant memory | None |
| `inspect` | Parse and summarize a `usb-rea infer` JSON protocol specification | None |
| `emit-rust` | Emit a standalone pure-Rust `nusb` driver crate from a protocol JSON | None |
| `run` | Encode and preview (or with `--yes`, transmit) a command via `nusb` | **Dry-run by default**; `--yes` to send |
| `wrap` | Optional pre-filter + passthrough to `usb-rea` (`$USB_REA_BIN`) | Delegates to `usb-rea` |

---

## Quickstart

```bash
# 1. Shrink a multi-GB capture down to a single USB device (keeps GET_DESCRIPTOR for VID:PID)
usb-rea-rs prefilter big.pcapng -o lean.pcap --bus 1 --device 5

# 2. Inspect a `usb-rea infer` protocol specification
usb-rea-rs inspect protocol.json

# 3. Generate a standalone, pure-Rust `nusb` driver crate
usb-rea-rs emit-rust protocol.json -o ./my-device-driver --name my-device-driver

# 4. Dry-run a command (prints exact hex bytes + checksums, never touches USB)
usb-rea-rs run protocol.json fan 1200 --seq 1

# 5. Transmit to real USB hardware (explicit --yes safety gate)
usb-rea-rs run protocol.json fan 1200 --seq 1 --yes

# 6. Pre-filter and invoke `usb-rea` in one step
usb-rea-rs wrap --prefilter big.pcapng --filtered-out lean.pcap --device 5 -- report big.pcapng -o report.md
```

---

## Documentation

- [**CLI Reference**](docs/CLI.md) — Complete flag-by-flag documentation for `prefilter`, `inspect`, `emit-rust`, `run`, and `wrap`.
- [**Architecture**](docs/ARCHITECTURE.md) — Streaming `pcap`/`pcapng` engine, `usb-rea` schema mapping, all 11 checksum algorithms, `nusb` emitter, and the `--yes` safety gate.
- [**Alternatives & Comparison**](docs/ALTERNATIVES.md) — How `usb-rea-rs` compares to `usb-rea`, Cynthion/Facedancer, `hid-bpf`, and `usbrply`.

---

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## License

[MIT](LICENSE)
