use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;

use tempfile::tempdir;
use usb_rea_rs::checksums::{ALL_ALGORITHMS, compute};
use usb_rea_rs::emit;
use usb_rea_rs::pcap_filter::{
    Direction, FilterOptions, LINKTYPE_USB_LINUX_MMAPPED, LINKTYPE_USBPCAP, prefilter_file,
    prefilter_stream,
};
use usb_rea_rs::runner::execute_command;
use usb_rea_rs::schema::Protocol;
use usb_rea_rs::wrapper::prepare_invocation;

fn make_usbmon_mmapped_pkt(
    bus: u16,
    dev: u8,
    ep: u8,
    xfer_type: u8,
    payload: &[u8],
    setup: Option<[u8; 8]>,
) -> Vec<u8> {
    let mut raw = vec![0u8; 64 + payload.len()];
    raw[8] = b'S'; // event_type
    raw[9] = xfer_type;
    raw[10] = ep;
    raw[11] = dev;
    raw[12..14].copy_from_slice(&bus.to_le_bytes());
    raw[14] = if setup.is_some() { 0 } else { b'-' };
    raw[36..40].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    if let Some(s) = setup {
        raw[40..48].copy_from_slice(&s);
    }
    raw[64..].copy_from_slice(payload);
    raw
}

fn make_usbpcap_pkt(bus: u16, dev: u16, ep: u8, xfer_type: u8, payload: &[u8]) -> Vec<u8> {
    let hlen: u16 = 27;
    let mut raw = vec![0u8; hlen as usize + payload.len()];
    raw[0..2].copy_from_slice(&hlen.to_le_bytes());
    raw[16] = 0; // submission
    raw[17..19].copy_from_slice(&bus.to_le_bytes());
    raw[19..21].copy_from_slice(&dev.to_le_bytes());
    raw[21] = ep;
    raw[22] = xfer_type;
    raw[23..27].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    raw[27..].copy_from_slice(payload);
    raw
}

fn build_pcap(linktype: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&linktype.to_le_bytes());
    for (i, p) in packets.iter().enumerate() {
        out.extend_from_slice(&(1700000000u32 + i as u32).to_le_bytes());
        out.extend_from_slice(&123456u32.to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn build_pcapng(linktype: u16, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    // SHB (28 bytes)
    out.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // BOM LE
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&(-1i64).to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());

    // IDB (20 bytes)
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&linktype.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());

    // EPBs
    for (i, p) in packets.iter().enumerate() {
        let padded = (p.len() + 3) & !3;
        let blen = (32 + padded) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&blen.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // iid
        let ts: u64 = 1_700_000_000_000_000 + (i as u64) * 1_000;
        out.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&(ts as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p);
        out.resize(out.len() + (padded - p.len()), 0);
        out.extend_from_slice(&blen.to_le_bytes());
    }
    out
}

fn sample_protocol_json() -> &'static str {
    r#"{
      "vid": 7793,
      "pid": 5902,
      "commands": [
        {
          "name": "fan",
          "endpoint": 1,
          "xfer_type": 3,
          "setup": null,
          "length": 8,
          "confidence": 1.0,
          "frames": [10, 20, 30],
          "samples": [],
          "notes": [],
          "steps": [],
          "fields": [
            {"offset": 0, "kind": "const", "width": 1, "endian": "le", "const": 90},
            {"offset": 1, "kind": "counter", "width": 1, "endian": "le", "step": 1},
            {"offset": 2, "kind": "command", "width": 1, "endian": "le", "const": 16},
            {"offset": 3, "kind": "value", "width": 2, "endian": "be", "index": 0, "scale": 1.0, "bias": 0.0},
            {"offset": 5, "kind": "const", "width": 1, "endian": "le", "const": 0},
            {"offset": 6, "kind": "checksum", "width": 2, "endian": "le", "algo": "crc16_modbus", "covers": [0, 6]}
          ]
        },
        {
          "name": "mode",
          "endpoint": 1,
          "xfer_type": 3,
          "setup": null,
          "length": 6,
          "confidence": 1.0,
          "frames": [40, 50],
          "samples": [],
          "notes": [],
          "steps": [],
          "fields": [
            {"offset": 0, "kind": "const", "width": 1, "endian": "le", "const": 90},
            {"offset": 1, "kind": "lookup", "width": 1, "endian": "le", "index": 0, "table": {"1.0": 17, "2.0": 34, "3.0": 71}},
            {"offset": 2, "kind": "bitfield", "width": 1, "endian": "le", "const": 128, "index": 1, "scale": 1.0, "bias": 0.0, "bit_offset": 1, "bit_width": 3},
            {"offset": 3, "kind": "const", "width": 1, "endian": "le", "const": 0},
            {"offset": 4, "kind": "checksum", "width": 2, "endian": "le", "algo": "crc16_modbus", "covers": [0, 4]}
          ]
        }
      ],
      "handshake": [
        {
          "step": 1,
          "frame": 2,
          "time": 0.01,
          "endpoint": 1,
          "xfer_type": 3,
          "setup": null,
          "read": false,
          "request": "5a 00 01 00",
          "reply": "5a 00 01 aa",
          "reply_frame": 3,
          "reply_endpoint": 129,
          "reply_xfer_type": 3,
          "expect": "5a 00 01 ??"
        }
      ],
      "states": [
        {
          "command": "fan",
          "state": "mode",
          "value": 3.0,
          "source": "command",
          "count": 3,
          "other_values": [1.0, 2.0]
        }
      ],
      "responses": [],
      "background": [],
      "observations": [],
      "streams": [],
      "hid": [],
      "unmatched": [],
      "switches": []
    }"#
}

#[test]
fn prefilter_pcap_usbmon_and_usbpcap() {
    let pkts = vec![
        // Target device (bus 1, dev 5), GET_DESCRIPTOR setup (should be kept by keep_descriptors)
        make_usbmon_mmapped_pkt(
            1,
            5,
            0x00,
            2,
            &[],
            Some([0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00]),
        ),
        // Target device bulk OUT on ep 0x01
        make_usbmon_mmapped_pkt(1, 5, 0x01, 3, &[0x5A, 0x01, 0x10, 0x00], None),
        // Target device bulk IN on ep 0x81 (filtered out by Direction::Out)
        make_usbmon_mmapped_pkt(1, 5, 0x81, 3, &[0x5A, 0x01, 0x99], None),
        // Different device (bus 1, dev 9)
        make_usbmon_mmapped_pkt(1, 9, 0x01, 3, &[0xDE, 0xAD], None),
    ];
    let pcap = build_pcap(LINKTYPE_USB_LINUX_MMAPPED, &pkts);
    let opts = FilterOptions {
        bus: Some(1),
        device: Some(5),
        endpoint: Some(0x01),
        direction: Some(Direction::Out),
        keep_descriptors: true,
        ..Default::default()
    };

    let mut out = Vec::new();
    let stats = prefilter_stream(&mut Cursor::new(&pcap), &mut out, &opts).unwrap();
    assert_eq!(stats.linktype, LINKTYPE_USB_LINUX_MMAPPED);
    assert_eq!(stats.total_packets, 4);
    assert_eq!(stats.kept_packets, 2); // descriptor + ep 0x01 OUT
    assert_eq!(stats.dropped_packets, 2);
    assert_eq!(&out[0..4], &0xA1B2_C3D4u32.to_le_bytes());

    // Also test USBPcap linktype 249
    let win_pkts = vec![
        make_usbpcap_pkt(2, 3, 0x02, 3, &[0x01, 0x02, 0x03]),
        make_usbpcap_pkt(2, 4, 0x02, 3, &[0x04, 0x05]),
    ];
    let win_pcap = build_pcap(LINKTYPE_USBPCAP, &win_pkts);
    let mut win_out = Vec::new();
    let win_stats = prefilter_stream(
        &mut Cursor::new(&win_pcap),
        &mut win_out,
        &FilterOptions {
            device: Some(3),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(win_stats.linktype, LINKTYPE_USBPCAP);
    assert_eq!(win_stats.kept_packets, 1);
    assert_eq!(win_stats.dropped_packets, 1);
}

#[test]
fn prefilter_pcapng_stream() {
    let pkts = vec![
        make_usbmon_mmapped_pkt(3, 7, 0x01, 3, &[0xAA, 0xBB], None),
        make_usbmon_mmapped_pkt(3, 8, 0x01, 3, &[0xCC, 0xDD], None),
    ];
    let pcapng = build_pcapng(LINKTYPE_USB_LINUX_MMAPPED as u16, &pkts);
    let dir = tempdir().unwrap();
    let in_path = dir.path().join("in.pcapng");
    let out_path = dir.path().join("out.pcap");
    std::fs::write(&in_path, &pcapng).unwrap();

    let stats = prefilter_file(
        &in_path,
        &out_path,
        &FilterOptions {
            device: Some(7),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(stats.total_packets, 2);
    assert_eq!(stats.kept_packets, 1);
    assert!(out_path.exists());
}

#[test]
fn infer_json_roundtrip_and_dry_run_encoding() {
    let proto = Protocol::from_json_str(sample_protocol_json()).unwrap();
    let roundtripped = Protocol::from_json_str(&serde_json::to_string(&proto).unwrap()).unwrap();
    assert_eq!(proto, roundtripped);

    let summary = proto.format_summary();
    assert!(summary.contains("1e71:170e"));
    assert!(summary.contains("fan"));
    assert!(summary.contains("crc16_modbus"));

    // Dry-run `fan` with value 1200 (0x04B0) and seq=2:
    // bytes[0..6] = [0x5A, 0x02, 0x10, 0x04, 0xB0, 0x00]
    let report = execute_command(&proto, "fan", &[1200.0], 2, 0, false).unwrap();
    assert!(report.dry_run);
    assert_eq!(report.transfers.len(), 1);
    let prefix = [0x5Au8, 0x02, 0x10, 0x04, 0xB0, 0x00];
    let crc = compute("crc16_modbus", &prefix).unwrap().to_le_bytes();
    let expected = format!("5a 02 10 04 b0 00 {:02x} {:02x}", crc[0], crc[1]);
    assert_eq!(report.transfers[0].payload_hex, expected);

    // Dry-run `mode` with lookup=3 (0x47) and bitfield=5 (shifted << 1 = 0x0A, OR const 0x80 = 0x8A)
    let mode_report = execute_command(&proto, "mode", &[3.0, 5.0], 1, 0, false).unwrap();
    let mode_prefix = [0x5Au8, 0x47, 0x8A, 0x00];
    let mode_crc = compute("crc16_modbus", &mode_prefix).unwrap().to_le_bytes();
    assert_eq!(
        mode_report.transfers[0].payload_hex,
        format!("5a 47 8a 00 {:02x} {:02x}", mode_crc[0], mode_crc[1])
    );

    // Lookup miss fails cleanly
    assert!(execute_command(&proto, "mode", &[99.0, 1.0], 1, 0, false).is_err());
}

#[test]
fn all_11_checksums_covered() {
    assert_eq!(ALL_ALGORITHMS.len(), 11);
    for algo in ALL_ALGORITHMS {
        assert!(compute(algo, b"usb-rea-rs").is_ok());
    }
}

#[test]
fn emit_rust_generates_valid_compilable_crate() {
    let proto = Protocol::from_json_str(sample_protocol_json()).unwrap();
    let dir = tempdir().unwrap();
    let generated = emit::write_crate(&proto, dir.path(), Some("kraken-driver-test")).unwrap();
    assert_eq!(generated.crate_name, "kraken-driver-test");
    assert!(generated.lib_rs.contains("pub fn set_fan"));
    assert!(generated.lib_rs.contains("pub fn set_mode"));
    assert!(generated.lib_rs.contains("pub fn run_handshake"));
    assert!(generated.cargo_toml.contains("nusb = \"0.2.9\""));

    // Verify generated crate compiles and passes its offline unit test with zero warnings
    let status = Command::new("cargo")
        .arg("test")
        .arg("--offline")
        .arg("--manifest-path")
        .arg(dir.path().join("Cargo.toml"))
        .env("RUSTFLAGS", "-D warnings")
        .status()
        .expect("failed to invoke cargo test on generated crate");
    assert!(
        status.success(),
        "generated Rust driver crate failed cargo test"
    );
}

#[test]
fn wrapper_prepares_invocation_with_prefilter_without_executing_usb_rea() {
    let pkts = vec![
        make_usbmon_mmapped_pkt(1, 2, 0x01, 3, &[0x01, 0x02], None),
        make_usbmon_mmapped_pkt(1, 9, 0x01, 3, &[0xFF], None),
    ];
    let dir = tempdir().unwrap();
    let raw_pcap = dir.path().join("raw.pcap");
    let filtered_pcap = dir.path().join("filtered.pcap");
    std::fs::write(&raw_pcap, build_pcap(LINKTYPE_USB_LINUX_MMAPPED, &pkts)).unwrap();

    let args = vec![
        "report".to_string(),
        raw_pcap.to_string_lossy().into_owned(),
        "-o".to_string(),
        "report.md".to_string(),
    ];
    let inv = prepare_invocation(
        Some(PathBuf::from("/fake/usb-rea")),
        Some(&raw_pcap),
        Some(&filtered_pcap),
        Some(&FilterOptions {
            device: Some(2),
            ..Default::default()
        }),
        &args,
    )
    .unwrap();

    assert_eq!(inv.program, PathBuf::from("/fake/usb-rea"));
    assert_eq!(inv.args[1], filtered_pcap.to_string_lossy());
    assert_eq!(inv.filter_stats.unwrap().kept_packets, 1);
}
