# Alternatives & Ecosystem Comparison

`usb-rea-rs` is designed as a **high-performance Rust companion** to [`usb-rea`](https://github.com/emirmrkaljevic/usb-rea), not a replacement for protocol inference. Here is how it compares to related tools in the USB reverse-engineering ecosystem.

## Comparison Matrix

| Tool | Primary Role | Language / Runtime | Large Capture Handling | Driver Output | Hardware Required |
| --- | --- | --- | --- | --- | --- |
| **`usb-rea-rs`** | Streaming pcap pre-filter, typed `usb-rea` JSON inspector, pure-Rust `nusb` driver emitter & dry-run runner | **Rust** (single ~1.3 MiB static-feel binary, no `libusb`) | **O(1) streaming** (`pcap` & `pcapng`, usbmon + USBPcap) | Standalone **Rust `nusb` crate** | None for prefilter/inspect/emit/dry-run; optional `--yes` to send |
| **[`usb-rea`](https://github.com/emirmrkaljevic/usb-rea)** | Automatic USB protocol inference from captures (fields, scaling, checksums, handshakes, state machines) | Python (`.venv`) | Loads capture into Python memory | Python (`pyusb`) driver & Markdown report | None for analysis; `pyusb` for replay |
| **[Cynthion / Facedancer](https://greatscottgadgets.com/cynthion/)** | Hardware USB protocol analyzer, MITM proxy, and programmable USB device emulation | FPGA + Python (Great Scott Gadgets) | Hardware-level wire capture (HS/FS/LS) | Python Facedancer device/proxy scripts | **Yes** (Cynthion / GreatFET hardware) |
| **[`hid-bpf`](https://docs.kernel.org/hid/hid-bpf.html)** | In-kernel eBPF programs to fix, remap, or filter Linux HID descriptors and reports | C / eBPF (Linux kernel) | N/A (live kernel HID hook) | Kernel eBPF object (`.bpf.o`) | Linux kernel >= 6.3 + HID device |
| **[`usbrply`](https://github.com/JohnDMcMaster/usbrply)** | Convert Wireshark USB captures directly into raw replay scripts | Python | Parses `.pcap` / `.pcapng` in Python | Raw Python (`libusb`) or C replay script (no field inference) | None for generation; target device for replay |

---

## When to Use What

- **Use `usb-rea-rs` + `usb-rea` together** when you have multi-GB Wireshark/`usbmon`/`USBPcap` captures and want to infer a structured protocol, inspect it cleanly, and ship a **native, zero-`libusb` Rust driver crate**.
  1. `usb-rea-rs prefilter` shrinks a multi-GB capture to a single device in constant memory.
  2. `usb-rea infer` discovers commands, linear scaling, bitfields, lookups, counters, and checksums.
  3. `usb-rea-rs emit-rust` compiles that spec into a standalone Rust `nusb` crate (or `usb-rea-rs run` tests commands safely with dry-run by default).
- **Use Cynthion / Facedancer** when software capture (`usbmon` / `USBPcap`) isn't enough — e.g., capturing enumeration timing, low-level electrical/bus states, or actively MITM-ing a host-device link.
- **Use `hid-bpf`** when your device is a standard Linux HID device and you want a persistent, in-kernel quirk or report fixup rather than a userspace driver.
- **Use `usbrply`** when you only need a quick verbatim packet replay script from a capture without inferring parameter fields, checksums, or typed APIs.
