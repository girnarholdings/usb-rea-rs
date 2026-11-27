//! Native `nusb` command runner with strict `--yes` safety gate.
//!
//! By default (`confirm = false`), `execute_command` operates in dry-run mode:
//! it encodes the exact packet(s) and returns a `RunReport` with hex bytes without
//! touching any USB hardware. Passing `confirm = true` (`--yes`) opens the target
//! device via pure-Rust `nusb` and transmits the transfer(s).

use std::time::Duration;

use nusb::transfer::{Buffer, Bulk, ControlOut, ControlType, Interrupt, Out, Recipient};
use nusb::MaybeFuture;
use serde::Serialize;
use thiserror::Error;

use crate::schema::{EncodeError, Protocol, xfer_type_name};

#[derive(Debug, Error)]
pub enum RunError {
    #[error("encode error: {0}")]
    Encode(#[from] EncodeError),
    #[error("protocol has no VID:PID; cannot open USB hardware")]
    MissingVidPid,
    #[error("invalid setup hex '{0}': {1}")]
    InvalidSetupHex(String, String),
    #[error("USB device {0:04x}:{1:04x} not found")]
    DeviceNotFound(u16, u16),
    #[error("USB error: {0}")]
    Usb(String),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PlannedTransfer {
    pub step: usize,
    pub endpoint: u8,
    pub xfer_type: String,
    pub setup_hex: Option<String>,
    pub payload_hex: String,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RunReport {
    pub command: String,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub dry_run: bool,
    pub transfers: Vec<PlannedTransfer>,
}

/// Build the exact packet plan for a command without touching USB hardware.
pub fn plan_command(
    proto: &Protocol,
    command_name: &str,
    values: &[f64],
    seq: u64,
) -> Result<RunReport, RunError> {
    let cmd = proto
        .find_command(command_name)
        .ok_or_else(|| EncodeError::CommandNotFound(command_name.to_string()))?;
    let packets = cmd.encode_all(values, seq)?;
    let steps = std::iter::once(cmd).chain(cmd.steps.iter());

    let mut transfers = Vec::with_capacity(packets.len());
    for (i, (step_cmd, pkt)) in steps.zip(packets).enumerate() {
        transfers.push(PlannedTransfer {
            step: i + 1,
            endpoint: step_cmd.endpoint,
            xfer_type: xfer_type_name(step_cmd.xfer_type).to_string(),
            setup_hex: step_cmd.setup.clone(),
            payload_hex: pkt
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" "),
            payload_len: pkt.len(),
        });
    }

    Ok(RunReport {
        command: cmd.name.clone(),
        vid: proto.vid,
        pid: proto.pid,
        dry_run: true,
        transfers,
    })
}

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

/// Execute (or dry-run) an inferred command via pure-Rust `nusb`.
///
/// When `confirm` is `false`, returns the dry-run `RunReport` without touching hardware.
pub fn execute_command(
    proto: &Protocol,
    command_name: &str,
    values: &[f64],
    seq: u64,
    interface_num: u8,
    confirm: bool,
) -> Result<RunReport, RunError> {
    let mut report = plan_command(proto, command_name, values, seq)?;
    if !confirm {
        return Ok(report);
    }

    let (vid, pid) = match (proto.vid, proto.pid) {
        (Some(v), Some(p)) => (v, p),
        _ => return Err(RunError::MissingVidPid),
    };

    let info = nusb::list_devices()
        .wait()
        .map_err(|e| RunError::Usb(e.to_string()))?
        .find(|d| d.vendor_id() == vid && d.product_id() == pid)
        .ok_or(RunError::DeviceNotFound(vid, pid))?;

    let dev = info
        .open()
        .wait()
        .map_err(|e| RunError::Usb(e.to_string()))?;
    let interface = dev
        .detach_and_claim_interface(interface_num)
        .wait()
        .map_err(|e| RunError::Usb(e.to_string()))?;

    let timeout = Duration::from_secs(1);
    for t in &report.transfers {
        let payload = hex::decode(t.payload_hex.replace(' ', ""))
            .map_err(|e| RunError::Usb(e.to_string()))?;
        if let Some(setup_str) = &t.setup_hex {
            let s = hex::decode(setup_str.replace(' ', ""))
                .map_err(|e| RunError::InvalidSetupHex(setup_str.clone(), e.to_string()))?;
            if s.len() < 8 {
                return Err(RunError::InvalidSetupHex(
                    setup_str.clone(),
                    "setup packet must be 8 bytes".to_string(),
                ));
            }
            let (control_type, recipient) = decode_bm_request_type(s[0]);
            let request = s[1];
            let value = u16::from_le_bytes([s[2], s[3]]);
            let index = u16::from_le_bytes([s[4], s[5]]);
            interface
                .control_out(
                    ControlOut {
                        control_type,
                        recipient,
                        request,
                        value,
                        index,
                        data: &payload,
                    },
                    timeout,
                )
                .wait()
                .map_err(|e| RunError::Usb(e.to_string()))?;
        } else if t.xfer_type == "interrupt" {
            let mut ep = interface
                .endpoint::<Interrupt, Out>(t.endpoint)
                .map_err(|e| RunError::Usb(e.to_string()))?;
            ep.transfer_blocking(Buffer::from(payload), timeout)
                .status
                .map_err(|e| RunError::Usb(e.to_string()))?;
        } else {
            let mut ep = interface
                .endpoint::<Bulk, Out>(t.endpoint)
                .map_err(|e| RunError::Usb(e.to_string()))?;
            ep.transfer_blocking(Buffer::from(payload), timeout)
                .status
                .map_err(|e| RunError::Usb(e.to_string()))?;
        }
    }

    report.dry_run = false;
    Ok(report)
}
