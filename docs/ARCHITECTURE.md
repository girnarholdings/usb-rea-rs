# Architecture

`usb-rea-rs` is organized as a lean, zero-C-dependency Rust library (`src/lib.rs`) paired with a thin `clap` CLI (`src/main.rs`). Each stage of the USB reverse-engineering workflow maps to a dedicated module:

```text
src/
├── main.rs         # CLI argument parsing and formatting
├── lib.rs          # Public library exports
├── pcap_filter.rs  # Constant-memory streaming pcap/pcapng USB filter
├── schema.rs       # Strongly-typed serde schema for `usb-rea infer` JSON + encoder
├── checksums.rs    # All 11 `usb-rea` checksum / CRC algorithms
├── emit.rs         # Standalone pure-Rust `nusb` driver crate generator
├── runner.rs       # Native `nusb` command runner with `--yes` safety gate
└── wrapper.rs      # Ergonomic passthrough wrapper for `usb-rea`
```

---

## 1. Streaming `pcap` / `pcapng` Pre-Filter (`src/pcap_filter.rs`)

Large USB captures (multi-GB `usbmon` or Windows `USBPcap` traces) can overwhelm Python-based analyzers when loaded into memory. `pcap_filter` streams captures in a single pass using `BufReader` → `BufWriter` in **O(1) memory** (bounded by a single packet buffer).

### Supported Capture Formats & Linktypes

- **Containers**: Classic `.pcap` (microsecond and nanosecond magic, both endiannesses) and `.pcapng` (Section Header Block, Interface Description Block, Enhanced Packet Block, Simple Packet Block).
- **USB Linktypes**:
  - `189` — `LINKTYPE_USB_LINUX` (48-byte `usbmon` header)
  - `220` — `LINKTYPE_USB_LINUX_MMAPPED` (64-byte `usbmon` header)
  - `249` — `LINKTYPE_USBPCAP` (27-byte Windows `USBPcap` header)

### Header Parsing & VID:PID Preservation

For each packet, `parse_usb_meta` extracts `(bus, device, endpoint, xfer_type, payload_len)` directly from the raw linktype header without allocating intermediate structs. When `keep_descriptors` is enabled (the default), `GET_DESCRIPTOR` control transfers (`bRequest == 6` on control endpoint 0) for the target device are automatically preserved even if they don't match endpoint/length filters, ensuring downstream `usb-rea` can still recover `VID:PID`.

The output is always normalized to a clean standard `.pcap` file using the detected USB linktype, alongside a `FilterStats` summary (packet counts, byte reduction, and per-`(bus, device)` histogram).

---

## 2. `usb-rea` Schema Mapping & Deterministic Encoder (`src/schema.rs`)

`src/schema.rs` defines strongly-typed `serde` structs matching `usb-rea`'s `Protocol.to_dict()` JSON output:

| Rust Struct | `usb-rea` Concept |
| --- | --- |
| `Protocol` | Top-level inferred protocol (`vid`, `pid`, `commands`, `unmatched`, `hid`, `background`, `responses`, `observations`, `handshake`, `states`, `switches`, `streams`). |
| `Command` | Single command transfer (`endpoint`, `xfer_type`, `setup`, `length`, `fields`, `confidence`, multi-packet `steps`, `requires`, `switch`). |
| `Field` | Byte/bit role (`offset`, `kind`, `width`, `endian`, `const`, `index`, `scale`, `bias`, `table`, `step`, `algo`, `covers`, `source`, `bit_offset`, `bit_width`, `echo`, `limits`, `signed`). |
| `FieldKind` | Enum covering all 11 roles: `const`, `command`, `value`, `bitfield`, `lookup`, `counter`, `checksum`, `echo`, `reading`, `session`, `unknown`. |
| `Response`, `BackgroundPoll`, `HandshakeStep`, `Observation`, `StatePrecondition`, `StateSwitch` | Supporting protocol metadata for inspection and driver emission. |

### Deterministic Packet Encoding

`Command::encode_all(values, seq)` encodes the primary command packet and any follow-up `steps` in order:

1. **Template initialization**: Populates fixed `const` and `command` bytes.
2. **Value & bitfield packing**: Applies linear scaling `(v * scale + bias).round()`, endian-aware integer writes (`le` / `be`), and bit-shifted `bitfield` masks.
3. **Lookup tables**: Validates inputs against captured `table` mappings, failing fast with `EncodeError::LookupMiss` if an unknown value is passed.
4. **Counters**: Applies `seq * step` wrapping arithmetic for rolling sequence bytes.
5. **Checksums**: Computes any `checksum` field over its `covers: (start, end)` slice (including cross-packet checksums via `source`) using `src/checksums.rs`.

---

## 3. All 11 Checksum & CRC Algorithms (`src/checksums.rs`)

`usb-rea-rs` implements the exact 11 algorithms supported by `usb-rea` (`src/usb_rea/checksums.py`), verified against standard CRC catalogue check vectors (`b"123456789"`):

| Algorithm | Width | Parameters / Formula | Check (`"123456789"`) |
| --- | --- | --- | --- |
| `sum8` | 1 B | `sum(bytes) & 0xFF` | — |
| `xor8` | 1 B | `xor(bytes)` | — |
| `neg_sum8` | 1 B | `(-sum(bytes)) & 0xFF` | — |
| `inv_sum8` | 1 B | `(~sum(bytes)) & 0xFF` | — |
| `crc8` | 1 B | poly `0x07`, init `0x00`, refin `false`, refout `false`, xorout `0x00` | `0xF4` |
| `crc8_maxim` | 1 B | poly `0x31`, init `0x00`, refin `true`, refout `true`, xorout `0x00` | `0xA1` |
| `sum16` | 2 B | `sum(bytes) & 0xFFFF` | — |
| `crc16_ccitt_false` | 2 B | poly `0x1021`, init `0xFFFF`, refin `false`, refout `false`, xorout `0x0000` | `0x29B1` |
| `crc16_xmodem` | 2 B | poly `0x1021`, init `0x0000`, refin `false`, refout `false`, xorout `0x0000` | `0x31C3` |
| `crc16_modbus` | 2 B | poly `0x8005`, init `0xFFFF`, refin `true`, refout `true`, xorout `0x0000` | `0x4B37` |
| `crc16_kermit` | 2 B | poly `0x1021`, init `0x0000`, refin `true`, refout `true`, xorout `0x0000` | `0x2189` |

---

## 4. Pure-Rust `nusb` Driver Emitter (`src/emit.rs`)

`emit::write_crate` transforms a `Protocol` into a standalone Rust crate (`Cargo.toml` + `src/lib.rs`) targeting **`nusb 0.2.9`** — a pure-Rust USB library that talks directly to Linux `usbfs` / macOS IOKit / Windows WinUSB without `libusb` C bindings.

The emitted crate includes:
- `Device::open()` (locates `VID:PID`, opens device, detaches kernel driver if needed, claims interface, and replays any `handshake` steps).
- Pure `encode_<cmd>()` functions for offline testing and packet verification.
- High-level `Device::set_<cmd>()` methods handling Control, Interrupt, and Bulk transfers.
- Self-contained checksum helpers, lookup validation, and unit tests (`cargo test` passes offline with zero hardware attached).

---

## 5. Native `nusb` Runner & `--yes` Safety Gate (`src/runner.rs`)

`runner::execute_command` enforces a strict two-phase design:

1. **Plan (`plan_command`)**: Pure, side-effect-free packet encoding that produces a `RunReport` containing every step's endpoint, transfer type, setup packet hex, and payload hex.
2. **Safety Gate (`confirm: bool`)**: Unless `--yes` is explicitly passed on the CLI, `execute_command` returns the `RunReport` immediately with `dry_run: true` and **never calls `nusb::list_devices()` or opens any USB handle**.
3. **Transmit**: When `confirm == true`, `nusb` locates `VID:PID`, detaches/claims `--interface`, and sends each transfer (`control_out`, `Interrupt Out`, or `Bulk Out`) with a 1-second timeout.
