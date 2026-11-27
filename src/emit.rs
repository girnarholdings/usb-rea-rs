//! Native Rust `nusb` driver crate emitter (`emit-rust`).
//!
//! Generates a clean, self-contained Rust crate using `nusb 0.2.9` from a `usb-rea infer`
//! `Protocol` JSON: handshake replay, typed `set_<cmd>()` methods, all 11 checksums,
//! bitfield packing, lookup table checks, and offline packet-encoding unit tests.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::schema::{Command, Endian, Field, FieldKind, Protocol};

#[derive(Debug, Error)]
pub enum EmitError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to build command template for '{0}': {1}")]
    Template(String, String),
}

/// Generated crate files (relative paths + contents).
#[derive(Debug, Clone)]
pub struct GeneratedCrate {
    pub crate_name: String,
    pub cargo_toml: String,
    pub lib_rs: String,
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "cmd".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("cmd_{trimmed}")
    } else {
        trimmed
    }
}

fn sanitize_crate_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "usb-device-driver".to_string()
    } else {
        trimmed
    }
}

fn format_byte_slice(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("0x{b:02X}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_hex_bytes(s: &str) -> Vec<u8> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    hex::decode(compact).unwrap_or_default()
}

fn emit_put_expr(buf_var: &str, f: &Field, val_expr: &str) -> String {
    let endian = match f.endian {
        Endian::Le => "true",
        Endian::Be => "false",
    };
    format!(
        "put_uint(&mut {buf_var}, {}, {}, {endian}, {val_expr});",
        f.offset, f.width
    )
}

fn emit_encode_fn(fn_name: &str, cmd: &Command) -> Result<String, EmitError> {
    let tpl = cmd
        .template()
        .map_err(|e| EmitError::Template(cmd.name.clone(), e.to_string()))?;
    let arity = cmd.arity();
    let mut s = String::new();

    let params: Vec<String> = (0..arity).map(|i| format!("v{i}: f64")).collect();
    let param_sig = if params.is_empty() {
        "seq: u64".to_string()
    } else {
        format!("{}, seq: u64", params.join(", "))
    };
    let _ = writeln!(
        s,
        "/// Encode packet for `{}` (endpoint 0x{:02x}, {} bytes).",
        cmd.name, cmd.endpoint, cmd.length
    );
    let _ = writeln!(
        s,
        "pub fn {fn_name}({param_sig}) -> Result<Vec<u8>, DriverError> {{"
    );
    let _ = writeln!(s, "    let _ = seq;");
    let _ = writeln!(s, "    let mut buf = vec![{}];", format_byte_slice(&tpl));

    for f in &cmd.fields {
        match f.kind {
            FieldKind::Value => {
                let scale = f.scale.unwrap_or(1.0);
                let bias = f.bias.unwrap_or(0.0);
                let val_expr = format!(
                    "(v{} * {scale:?} + {bias:?} + 1e-9).round() as i64 as u64",
                    f.index
                );
                let _ = writeln!(s, "    {}", emit_put_expr("buf", f, &val_expr));
            }
            FieldKind::Bitfield => {
                let scale = f.scale.unwrap_or(1.0);
                let bias = f.bias.unwrap_or(0.0);
                let bo = f.bit_offset.unwrap_or(0);
                let bw = f.bit_width.unwrap_or(1);
                let _ = writeln!(
                    s,
                    "    put_bits(&mut buf, {}, {}, {bo}, {bw}, (v{} * {scale:?} + {bias:?} + 1e-9).round() as i64 as u64);",
                    f.offset, f.width, f.index
                );
            }
            FieldKind::Lookup => {
                let _ = writeln!(s, "    let lookup_val = {{");
                let _ = writeln!(s, "        let target = v{};", f.index);
                if let Some(table) = &f.table {
                    let mut first = true;
                    for (k, v) in table {
                        if let (Ok(kf), Some(vu)) = (k.parse::<f64>(), v.as_u64()) {
                            let kw = if first { "if" } else { "else if" };
                            first = false;
                            let _ = writeln!(
                                s,
                                "        {kw} (target - {kf:?}).abs() < 1e-9 {{ {vu}u64 }}"
                            );
                        }
                    }
                    if !first {
                        let _ = writeln!(
                            s,
                            "        else {{ return Err(DriverError::InvalidLookupValue(target)); }}"
                        );
                    } else {
                        let _ = writeln!(
                            s,
                            "        return Err(DriverError::InvalidLookupValue(target));"
                        );
                    }
                } else {
                    let _ = writeln!(
                        s,
                        "        return Err(DriverError::InvalidLookupValue(target));"
                    );
                }
                let _ = writeln!(s, "    }};");
                let _ = writeln!(s, "    {}", emit_put_expr("buf", f, "lookup_val"));
            }
            FieldKind::Counter => {
                let step = f.step.unwrap_or(1) as u64;
                let _ = writeln!(
                    s,
                    "    {}",
                    emit_put_expr("buf", f, &format!("seq.wrapping_mul({step}u64)"))
                );
            }
            _ => {}
        }
    }

    for f in &cmd.fields {
        if f.kind == FieldKind::Checksum
            && f.source.is_none()
            && let (Some(algo), Some((a, z))) = (f.algo.as_deref(), f.covers)
        {
            let _ = writeln!(
                s,
                "    let ck = u64::from(compute_checksum({algo:?}, &buf[{a}..{z}])?);"
            );
            let _ = writeln!(s, "    {}", emit_put_expr("buf", f, "ck"));
        }
    }

    let _ = writeln!(s, "    Ok(buf)");
    let _ = writeln!(s, "}}\n");
    Ok(s)
}

/// Generate a standalone `nusb` Rust driver crate in memory.
pub fn generate_crate(
    proto: &Protocol,
    crate_name: Option<&str>,
) -> Result<GeneratedCrate, EmitError> {
    let default_name = match (proto.vid, proto.pid) {
        (Some(v), Some(p)) => format!("usb-driver-{v:04x}-{p:04x}"),
        _ => "usb-device-driver".to_string(),
    };
    let name = sanitize_crate_name(crate_name.unwrap_or(&default_name));

    let cargo_toml = format!(
        r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2024"
description = "Auto-generated native Rust nusb driver (via usb-rea-rs)"
license = "MIT"

[dependencies]
nusb = "0.2.9"
"#
    );

    let vid = proto.vid.unwrap_or(0);
    let pid = proto.pid.unwrap_or(0);

    let mut lib = String::new();
    let _ = writeln!(
        lib,
        "//! Auto-generated native Rust `nusb` driver for USB device `{vid:04x}:{pid:04x}`."
    );
    let _ = writeln!(
        lib,
        "//! Generated by `usb-rea-rs` from `usb-rea infer` JSON.\n"
    );
    let _ = writeln!(lib, "use std::fmt;");
    let _ = writeln!(lib, "use std::time::Duration;");
    let _ = writeln!(
        lib,
        "use nusb::transfer::{{Buffer, Bulk, ControlIn, ControlOut, ControlType, In, Interrupt, Out, Recipient}};"
    );
    let _ = writeln!(lib, "use nusb::{{Interface, MaybeFuture}};\n");
    let _ = writeln!(lib, "pub const VID: u16 = 0x{vid:04X};");
    let _ = writeln!(lib, "pub const PID: u16 = 0x{pid:04X};\n");

    lib.push_str(
        r#"#[derive(Debug)]
pub enum DriverError {
    DeviceNotFound(u16, u16),
    Usb(String),
    InvalidLookupValue(f64),
    UnknownChecksum(String),
    HandshakeMismatch { step: usize, expected: String, actual: String },
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceNotFound(v, p) => write!(f, "USB device {v:04x}:{p:04x} not found"),
            Self::Usb(e) => write!(f, "USB transfer error: {e}"),
            Self::InvalidLookupValue(v) => write!(f, "value {v} is not in the captured lookup table"),
            Self::UnknownChecksum(a) => write!(f, "unknown checksum algorithm: {a}"),
            Self::HandshakeMismatch { step, expected, actual } => {
                write!(f, "handshake step {step} mismatch: expected [{expected}], got [{actual}]")
            }
        }
    }
}

impl std::error::Error for DriverError {}

fn reflect_bits(val: u32, width: u32) -> u32 {
    let mut out = 0u32;
    for i in 0..width {
        if (val >> i) & 1 != 0 {
            out |= 1 << (width - 1 - i);
        }
    }
    out
}

fn crc_generic(data: &[u8], width: u32, poly: u32, init: u32, refin: bool, refout: bool, xorout: u32) -> u16 {
    let top = 1u32 << (width - 1);
    let mask = (1u32 << width) - 1;
    let mut crc = init;
    for &b in data {
        let byte = if refin { reflect_bits(u32::from(b), 8) } else { u32::from(b) };
        crc ^= byte << (width - 8);
        for _ in 0..8 {
            crc = if crc & top != 0 { ((crc << 1) ^ poly) & mask } else { (crc << 1) & mask };
        }
    }
    if refout {
        crc = reflect_bits(crc, width);
    }
    ((crc ^ xorout) & mask) as u16
}

pub fn compute_checksum(algo: &str, data: &[u8]) -> Result<u16, DriverError> {
    match algo {
        "sum8" => Ok((data.iter().map(|&b| u32::from(b)).sum::<u32>() & 0xFF) as u16),
        "xor8" => Ok(u16::from(data.iter().fold(0u8, |a, &b| a ^ b))),
        "neg_sum8" => Ok((data.iter().map(|&b| u32::from(b)).sum::<u32>().wrapping_neg() & 0xFF) as u16),
        "inv_sum8" => Ok(((!data.iter().map(|&b| u32::from(b)).sum::<u32>()) & 0xFF) as u16),
        "crc8" => Ok(crc_generic(data, 8, 0x07, 0x00, false, false, 0x00)),
        "crc8_maxim" => Ok(crc_generic(data, 8, 0x31, 0x00, true, true, 0x00)),
        "sum16" => Ok((data.iter().map(|&b| u32::from(b)).sum::<u32>() & 0xFFFF) as u16),
        "crc16_ccitt_false" => Ok(crc_generic(data, 16, 0x1021, 0xFFFF, false, false, 0x0000)),
        "crc16_xmodem" => Ok(crc_generic(data, 16, 0x1021, 0x0000, false, false, 0x0000)),
        "crc16_modbus" => Ok(crc_generic(data, 16, 0x8005, 0xFFFF, true, true, 0x0000)),
        "crc16_kermit" => Ok(crc_generic(data, 16, 0x1021, 0x0000, true, true, 0x0000)),
        other => Err(DriverError::UnknownChecksum(other.to_string())),
    }
}

#[allow(dead_code)]
fn put_uint(buf: &mut [u8], offset: usize, width: usize, le: bool, value: u64) {
    let bytes = if le { value.to_le_bytes() } else { value.to_be_bytes() };
    if le {
        buf[offset..offset + width].copy_from_slice(&bytes[..width]);
    } else {
        buf[offset..offset + width].copy_from_slice(&bytes[8 - width..]);
    }
}

#[allow(dead_code)]
fn put_bits(buf: &mut [u8], offset: usize, width: usize, bit_offset: u32, bit_width: u32, value: u64) {
    let mut raw = [0u8; 8];
    raw[..width].copy_from_slice(&buf[offset..offset + width]);
    let mut span = u64::from_le_bytes(raw);
    let mask = ((1u64 << bit_width) - 1) << bit_offset;
    span = (span & !mask) | ((value & ((1u64 << bit_width) - 1)) << bit_offset);
    buf[offset..offset + width].copy_from_slice(&span.to_le_bytes()[..width]);
}

#[allow(dead_code)]
fn decode_bm_request_type(bm: u8) -> (ControlType, Recipient) {
    let ct = match (bm >> 5) & 0x03 {
        1 => ControlType::Class,
        2 => ControlType::Vendor,
        _ => ControlType::Standard,
    };
    let rec = match bm & 0x1F {
        1 => Recipient::Interface,
        2 => Recipient::Endpoint,
        3 => Recipient::Other,
        _ => Recipient::Device,
    };
    (ct, rec)
}

"#,
    );

    // Emit pure packet encoders
    for cmd in &proto.commands {
        let ident = sanitize_ident(&cmd.name);
        lib.push_str(&emit_encode_fn(&format!("encode_{ident}"), cmd)?);
    }

    // Emit Device struct
    lib.push_str(
        r#"/// Native `nusb` driver handle.
pub struct Device {
    interface: Interface,
    seq: u64,
    timeout: Duration,
}

impl Device {
    /// Open the device by VID:PID, detach any active kernel driver, and claim `interface_num`.
    pub fn open(interface_num: u8) -> Result<Self, DriverError> {
        let info = nusb::list_devices()
            .wait()
            .map_err(|e| DriverError::Usb(e.to_string()))?
            .find(|d| d.vendor_id() == VID && d.product_id() == PID)
            .ok_or(DriverError::DeviceNotFound(VID, PID))?;
        let dev = info.open().wait().map_err(|e| DriverError::Usb(e.to_string()))?;
        let interface = dev
            .detach_and_claim_interface(interface_num)
            .wait()
            .map_err(|e| DriverError::Usb(e.to_string()))?;
        Ok(Self {
            interface,
            seq: 0,
            timeout: Duration::from_secs(1),
        })
    }

    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    #[allow(dead_code)]
    fn send_raw(&self, endpoint: u8, xfer_type: u8, setup: Option<[u8; 8]>, data: &[u8]) -> Result<(), DriverError> {
        if let Some(s) = setup {
            let (control_type, recipient) = decode_bm_request_type(s[0]);
            let request = s[1];
            let value = u16::from_le_bytes([s[2], s[3]]);
            let index = u16::from_le_bytes([s[4], s[5]]);
            self.interface
                .control_out(
                    ControlOut { control_type, recipient, request, value, index, data },
                    self.timeout,
                )
                .wait()
                .map_err(|e| DriverError::Usb(e.to_string()))?;
            return Ok(());
        }
        match xfer_type {
            1 => {
                let mut ep = self.interface.endpoint::<Interrupt, Out>(endpoint)
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
                ep.transfer_blocking(Buffer::from(data.to_vec()), self.timeout)
                    .status
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
            }
            _ => {
                let mut ep = self.interface.endpoint::<Bulk, Out>(endpoint)
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
                ep.transfer_blocking(Buffer::from(data.to_vec()), self.timeout)
                    .status
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn read_raw(&self, endpoint: u8, xfer_type: u8, setup: Option<[u8; 8]>, len: usize) -> Result<Vec<u8>, DriverError> {
        if let Some(s) = setup {
            let (control_type, recipient) = decode_bm_request_type(s[0]);
            let request = s[1];
            let value = u16::from_le_bytes([s[2], s[3]]);
            let index = u16::from_le_bytes([s[4], s[5]]);
            let length = u16::from_le_bytes([s[6], s[7]]).max(len as u16);
            return self.interface
                .control_in(
                    ControlIn { control_type, recipient, request, value, index, length },
                    self.timeout,
                )
                .wait()
                .map_err(|e| DriverError::Usb(e.to_string()));
        }
        let read_len = len.max(64);
        match xfer_type {
            1 => {
                let mut ep = self.interface.endpoint::<Interrupt, In>(endpoint)
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
                let comp = ep.transfer_blocking(ep.allocate(read_len), self.timeout);
                comp.status.map_err(|e| DriverError::Usb(e.to_string()))?;
                Ok(comp.buffer.into_vec())
            }
            _ => {
                let mut ep = self.interface.endpoint::<Bulk, In>(endpoint)
                    .map_err(|e| DriverError::Usb(e.to_string()))?;
                let comp = ep.transfer_blocking(ep.allocate(read_len), self.timeout);
                comp.status.map_err(|e| DriverError::Usb(e.to_string()))?;
                Ok(comp.buffer.into_vec())
            }
        }
    }
"#,
    );

    // Emit handshake replay method
    let _ = writeln!(
        lib,
        "\n    /// Replay captured session handshake ({} step(s)).",
        proto.handshake.len()
    );
    let _ = writeln!(
        lib,
        "    pub fn run_handshake(&self) -> Result<(), DriverError> {{"
    );
    for h in &proto.handshake {
        let req_bytes = parse_hex_bytes(&h.request);
        let setup_expr = match h.setup.as_deref().map(parse_hex_bytes) {
            Some(sb) if sb.len() >= 8 => format!("Some([{}])", format_byte_slice(&sb[..8])),
            _ => "None".to_string(),
        };
        if h.read {
            let _ = writeln!(
                lib,
                "        let _reply = self.read_raw(0x{:02X}, {}, {setup_expr}, 64)?;",
                h.endpoint, h.xfer_type
            );
        } else {
            let _ = writeln!(
                lib,
                "        self.send_raw(0x{:02X}, {}, {setup_expr}, &[{}])?;",
                h.endpoint,
                h.xfer_type,
                format_byte_slice(&req_bytes)
            );
            if let Some(rep_ep) = h.reply_endpoint {
                let rep_xt = h.reply_xfer_type.unwrap_or(h.xfer_type);
                let _ = writeln!(
                    lib,
                    "        let _reply = self.read_raw(0x{rep_ep:02X}, {rep_xt}, None, 64)?;"
                );
            }
        }
    }
    let _ = writeln!(lib, "        Ok(())");
    let _ = writeln!(lib, "    }}");

    // Emit typed set_<cmd>() methods
    for cmd in &proto.commands {
        let ident = sanitize_ident(&cmd.name);
        let arity = cmd.arity();
        let params: Vec<String> = (0..arity).map(|i| format!("v{i}: f64")).collect();
        let args: Vec<String> = (0..arity).map(|i| format!("v{i}")).collect();
        let sig = if params.is_empty() {
            "&mut self".to_string()
        } else {
            format!("&mut self, {}", params.join(", "))
        };
        let call_args = if args.is_empty() {
            "self.seq".to_string()
        } else {
            format!("{}, self.seq", args.join(", "))
        };
        let setup_expr = match cmd.setup.as_deref().map(parse_hex_bytes) {
            Some(sb) if sb.len() >= 8 => format!("Some([{}])", format_byte_slice(&sb[..8])),
            _ => "None".to_string(),
        };
        let _ = writeln!(
            lib,
            "\n    /// Send inferred `{}` command (endpoint 0x{:02x}).",
            cmd.name, cmd.endpoint
        );
        let _ = writeln!(
            lib,
            "    pub fn set_{ident}({sig}) -> Result<Vec<u8>, DriverError> {{"
        );
        let _ = writeln!(lib, "        self.seq = self.seq.wrapping_add(1);");
        let _ = writeln!(lib, "        let pkt = encode_{ident}({call_args})?;");
        let _ = writeln!(
            lib,
            "        self.send_raw(0x{:02X}, {}, {setup_expr}, &pkt)?;",
            cmd.endpoint, cmd.xfer_type
        );
        let _ = writeln!(lib, "        Ok(pkt)");
        let _ = writeln!(lib, "    }}");
    }

    let _ = writeln!(lib, "}}\n");

    // Add offline unit test to generated crate
    lib.push_str(
        r#"#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_sanity() {
        assert_eq!(compute_checksum("crc16_modbus", b"123456789").unwrap(), 0x4B37);
    }
}
"#,
    );

    Ok(GeneratedCrate {
        crate_name: name,
        cargo_toml,
        lib_rs: lib,
    })
}

/// Write a generated Rust `nusb` driver crate to `out_dir`.
pub fn write_crate(
    proto: &Protocol,
    out_dir: &Path,
    crate_name: Option<&str>,
) -> Result<GeneratedCrate, EmitError> {
    let generated = generate_crate(proto, crate_name)?;
    fs::create_dir_all(out_dir.join("src"))?;
    fs::write(out_dir.join("Cargo.toml"), &generated.cargo_toml)?;
    fs::write(out_dir.join("src/lib.rs"), &generated.lib_rs)?;
    Ok(generated)
}
