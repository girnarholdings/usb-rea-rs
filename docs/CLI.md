# CLI Reference

Complete flag-by-flag reference for every `usb-rea-rs` subcommand.

```text
usb-rea-rs <COMMAND> [OPTIONS]
```

Run `usb-rea-rs --help` or `usb-rea-rs <command> --help` for built-in usage text.

---

## `prefilter`

Stream-filter a large USB `.pcap` or `.pcapng` capture into a lean `.pcap` file ready for `usb-rea`. Processes captures in a single constant-memory pass (`BufReader` → `BufWriter`).

```bash
usb-rea-rs prefilter <INPUT> -o <OUT> [OPTIONS]
```

### Arguments & Flags

| Flag / Arg | Type | Default | Description |
| --- | --- | --- | --- |
| `<INPUT>` | `PathBuf` | *(required)* | Input `.pcap` or `.pcapng` capture file (`LINKTYPE_USB_LINUX` 189, `LINKTYPE_USB_LINUX_MMAPPED` 220, or `LINKTYPE_USBPCAP` 249). |
| `-o, --out <OUT>` | `PathBuf` | *(required)* | Output filtered `.pcap` file path. |
| `--bus <BUS>` | `u16` | none | Filter by USB bus number. |
| `--device <DEVICE>` | `u16` | none | Filter by USB device address. |
| `--endpoint <ENDPOINT>` | `u8` (dec or `0x` hex) | none | Filter by endpoint (e.g. `1`, `0x01`, `0x81`). Values `>= 0x80` match the exact endpoint byte including direction bit; values `< 0x80` match the 7-bit endpoint number unless `--direction` is also set. |
| `--direction <DIRECTION>` | `in` \| `out` | none | Filter by USB transfer direction. |
| `--xfer <XFER>` | `iso` \| `interrupt` \| `control` \| `bulk` | none | Filter by USB transfer type (`0`=iso, `1`=interrupt, `2`=control, `3`=bulk). |
| `--min-len <MIN_LEN>` | `usize` | none | Minimum payload length in bytes. |
| `--max-len <MAX_LEN>` | `usize` | none | Maximum payload length in bytes. |
| `--keep-descriptors` | `bool` | `true` | Always preserve `GET_DESCRIPTOR` control transfers for the target device so `usb-rea` can recover `VID:PID`. |
| `--json` | `bool` | `false` | Print `FilterStats` (linktype, total/kept/dropped packets, bytes in/out, per-device counts) as pretty-printed JSON. |

### Example

```bash
usb-rea-rs prefilter capture.pcapng -o device5.pcap \
  --bus 1 --device 5 --endpoint 0x01 --direction out --min-len 4 --json
```

---

## `inspect`

Load, validate, and summarize a `usb-rea infer` JSON protocol specification.

```bash
usb-rea-rs inspect <SPEC> [OPTIONS]
```

### Arguments & Flags

| Flag / Arg | Type | Default | Description |
| --- | --- | --- | --- |
| `<SPEC>` | `PathBuf` | *(required)* | Path to a `usb-rea infer` JSON file (`Protocol.to_dict()`). |
| `--json` | `bool` | `false` | Emit the normalized, strongly-typed `Protocol` struct as pretty-printed JSON instead of the human-readable summary. |

### Example

```bash
usb-rea-rs inspect protocol.json
usb-rea-rs inspect protocol.json --json | jq '.commands[].name'
```

---

## `emit-rust`

Generate a standalone, zero-warning native Rust driver crate using pure-Rust `nusb` (`0.2.x`) from a `usb-rea infer` JSON file.

```bash
usb-rea-rs emit-rust <SPEC> -o <OUT> [OPTIONS]
```

### Arguments & Flags

| Flag / Arg | Type | Default | Description |
| --- | --- | --- | --- |
| `<SPEC>` | `PathBuf` | *(required)* | Path to a `usb-rea infer` JSON file. |
| `-o, --out <OUT>` | `PathBuf` | *(required)* | Output directory for the generated Cargo crate (`Cargo.toml` + `src/lib.rs`). |
| `--name <NAME>` | `String` | derived from `VID:PID` | Override the generated Cargo package name. |

### Generated Crate Contents

- `Cargo.toml` — standalone crate depending on `nusb = "0.2.9"` (pure Rust, no `libusb` C dependency).
- `src/lib.rs` — `Device::open()`, handshake replay, typed `set_<cmd>()` methods, pure-function `encode_<cmd>()` encoders, bitfield packing, lookup table validation, all 11 checksum algorithms, and offline unit tests.

### Example

```bash
usb-rea-rs emit-rust protocol.json -o ./kraken-driver --name kraken-driver
cd kraken-driver && cargo test
```

---

## `run`

Encode and optionally execute an inferred command natively via `nusb`.

> **Safety Gate:** `run` operates in **dry-run mode by default** — it encodes every packet (including multi-step sequences, bitfields, counters, lookups, and checksums) and prints the exact hex bytes without opening any USB device. Passing `--yes` is required to open real USB hardware and transmit.

```bash
usb-rea-rs run <SPEC> <COMMAND> [VALUES...] [OPTIONS]
```

### Arguments & Flags

| Flag / Arg | Type | Default | Description |
| --- | --- | --- | --- |
| `<SPEC>` | `PathBuf` | *(required)* | Path to a `usb-rea infer` JSON file. |
| `<COMMAND>` | `String` | *(required)* | Command name from the inferred protocol. |
| `[VALUES...]` | `f64` (variadic) | none | Positional numeric arguments for the command (negative numbers supported). |
| `--seq <SEQ>` | `u64` | `1` | Rolling sequence counter value for `counter` fields. |
| `--interface <INTERFACE>` | `u8` | `0` | USB interface number to detach and claim when transmitting to hardware. |
| `--yes` | `bool` | `false` | **Safety gate.** Actually open the matching `VID:PID` device via `nusb` and transmit the transfer(s). |
| `--json` | `bool` | `false` | Print the `RunReport` (command, `vid`, `pid`, `dry_run`, and planned/sent transfers) as pretty-printed JSON. |

### Example

```bash
# Safe dry-run preview (never touches hardware)
usb-rea-rs run protocol.json fan 1200 --seq 1

# Transmit to real USB hardware
usb-rea-rs run protocol.json fan 1200 --seq 1 --interface 0 --yes
```

---

## `wrap`

Thin ergonomic passthrough to the Python [`usb-rea`](https://github.com/emirmrkaljevic/usb-rea) binary, with optional streaming pre-filtering beforehand.

The target `usb-rea` executable is resolved from `$USB_REA_BIN` if set, falling back to `/home/kt/projects/usb-rea/.venv/bin/usb-rea`.

```bash
usb-rea-rs wrap [OPTIONS] -- <USB_REA_ARGS...>
```

### Arguments & Flags

| Flag / Arg | Type | Default | Description |
| --- | --- | --- | --- |
| `--prefilter <INPUT>` | `PathBuf` | none | Optional input `.pcap` / `.pcapng` to stream-filter before invoking `usb-rea`. |
| `--filtered-out <OUT>` | `PathBuf` | none | Output path for the filtered `.pcap` (required when `--prefilter` is set). Any occurrence of `<INPUT>` in `<USB_REA_ARGS...>` is automatically rewritten to `<OUT>`. |
| `--bus <BUS>` | `u16` | none | USB bus filter (used with `--prefilter`). |
| `--device <DEVICE>` | `u16` | none | USB device filter (used with `--prefilter`). |
| `--endpoint <ENDPOINT>` | `u8` (dec or `0x` hex) | none | Endpoint filter (used with `--prefilter`). |
| `--dry-run` | `bool` | `false` | Print the resolved `usb-rea` command line without executing it. |
| `-- <ARGS...>` | `String` (variadic) | none | Arguments passed verbatim to `usb-rea`. |

### Example

```bash
# Preview resolved command without running usb-rea
usb-rea-rs wrap --dry-run -- report capture.pcap -o report.md

# Stream-filter first, then pass the lean capture to usb-rea
usb-rea-rs wrap \
  --prefilter huge.pcapng --filtered-out lean.pcap --bus 1 --device 5 \
  -- infer huge.pcapng -o protocol.json
```
