//! Streaming `pcap` / `pcapng` USB pre-filter.
//!
//! Reads captures in a single streaming pass (`BufReader` -> `BufWriter`, constant memory)
//! supporting:
//! - `189` `LINKTYPE_USB_LINUX` (48-byte usbmon header)
//! - `220` `LINKTYPE_USB_LINUX_MMAPPED` (64-byte usbmon header)
//! - `249` `LINKTYPE_USBPCAP` (27-byte Windows USBPcap header)
//!
//! Outputs a standard `.pcap` file ready for `usb-rea`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use serde::Serialize;
use thiserror::Error;

pub const LINKTYPE_USB_LINUX: u32 = 189;
pub const LINKTYPE_USB_LINUX_MMAPPED: u32 = 220;
pub const LINKTYPE_USBPCAP: u32 = 249;

#[derive(Debug, Error)]
pub enum FilterError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("unsupported or invalid capture magic: {0:02x?}")]
    InvalidMagic([u8; 4]),
    #[error("corrupt pcapng block (length {0} < 12)")]
    CorruptBlock(u32),
    #[error("no USB linktype interface found in capture")]
    NoUsbLinktype,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

/// Filter criteria for streaming USB capture pre-filtering.
#[derive(Debug, Clone, Default)]
pub struct FilterOptions {
    pub bus: Option<u16>,
    pub device: Option<u16>,
    /// Endpoint filter. If `>= 0x80` matches exact endpoint byte (with direction bit);
    /// if `< 0x80` matches either exact OUT endpoint or the 7-bit endpoint number regardless of direction
    /// unless `direction` is also set.
    pub endpoint: Option<u8>,
    pub direction: Option<Direction>,
    /// USB transfer type: 0=iso, 1=interrupt, 2=control, 3=bulk.
    pub xfer_type: Option<u8>,
    pub min_payload_len: Option<usize>,
    pub max_payload_len: Option<usize>,
    /// Keep `GET_DESCRIPTOR` control transfers for the target device (so `usb-rea` can extract VID:PID).
    pub keep_descriptors: bool,
}

/// Summary statistics returned after streaming pre-filter completes.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FilterStats {
    pub linktype: u32,
    pub total_packets: u64,
    pub kept_packets: u64,
    pub dropped_packets: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Per-(bus, device) packet counts observed in input.
    pub device_counts: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy)]
struct UsbPacketMeta {
    bus: u16,
    device: u16,
    endpoint: u8,
    xfer_type: u8,
    payload_len: usize,
    is_get_descriptor: bool,
}

fn parse_usb_meta(linktype: u32, raw: &[u8]) -> Option<UsbPacketMeta> {
    match linktype {
        LINKTYPE_USB_LINUX | LINKTYPE_USB_LINUX_MMAPPED => {
            let hdr_len = if linktype == LINKTYPE_USB_LINUX_MMAPPED {
                64
            } else {
                48
            };
            if raw.len() < 48 {
                return None;
            }
            // usbmon struct: <QcBBBHccqiiII8s
            // offset 8: event_type (1B), 9: xfer_type (1B), 10: ep (1B), 11: dev (1B),
            // 12..14: bus (u16 LE), 14: flag_setup (1B), 36..40: len_cap (u32 LE), 40..48: setup (8B)
            let xfer_type = raw[9];
            let endpoint = raw[10];
            let device = u16::from(raw[11]);
            let bus = u16::from_le_bytes([raw[12], raw[13]]);
            let flag_setup = raw[14];
            let len_cap = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]) as usize;
            let payload_len = raw.len().saturating_sub(hdr_len).min(len_cap);
            let is_get_descriptor = xfer_type == 2
                && ((flag_setup == 0 && raw[41] == 6)
                    || (endpoint & 0x7F == 0
                        && payload_len >= 12
                        && raw.get(hdr_len + 1) == Some(&1)));
            Some(UsbPacketMeta {
                bus,
                device,
                endpoint,
                xfer_type,
                payload_len,
                is_get_descriptor,
            })
        }
        LINKTYPE_USBPCAP => {
            if raw.len() < 27 {
                return None;
            }
            // USBPcap struct: <HQIHBHHBBI
            // 0..2: hlen (u16), 16: info (u8), 17..19: bus (u16), 19..21: dev (u16),
            // 21: ep (u8), 22: xfer_type (u8), 23..27: dlen (u32)
            let hlen = u16::from_le_bytes([raw[0], raw[1]]) as usize;
            let bus = u16::from_le_bytes([raw[17], raw[18]]);
            let device = u16::from_le_bytes([raw[19], raw[20]]);
            let endpoint = raw[21];
            let xfer_type = raw[22];
            let dlen = u32::from_le_bytes([raw[23], raw[24], raw[25], raw[26]]) as usize;
            let payload_len = raw.len().saturating_sub(hlen).min(dlen);
            let is_get_descriptor = xfer_type == 2
                && ((raw.get(27) == Some(&0) && raw.get(hlen + 1) == Some(&6))
                    || (endpoint & 0x7F == 0
                        && payload_len >= 12
                        && raw.get(hlen + 1) == Some(&1)));
            Some(UsbPacketMeta {
                bus,
                device,
                endpoint,
                xfer_type,
                payload_len,
                is_get_descriptor,
            })
        }
        _ => None,
    }
}

impl FilterOptions {
    fn matches(&self, meta: UsbPacketMeta) -> bool {
        if let Some(bus) = self.bus
            && meta.bus != bus
        {
            return false;
        }
        if let Some(dev) = self.device
            && meta.device != dev
        {
            return false;
        }
        if self.keep_descriptors && meta.is_get_descriptor {
            return true;
        }
        if let Some(dir) = self.direction {
            let is_in = (meta.endpoint & 0x80) != 0;
            match dir {
                Direction::In if !is_in => return false,
                Direction::Out if is_in => return false,
                _ => {}
            }
        }
        if let Some(ep) = self.endpoint {
            if ep >= 0x80 {
                if meta.endpoint != ep {
                    return false;
                }
            } else if (meta.endpoint & 0x7F) != ep {
                return false;
            }
        }
        if let Some(xt) = self.xfer_type
            && meta.xfer_type != xt
        {
            return false;
        }
        if let Some(min_len) = self.min_payload_len
            && meta.payload_len < min_len
        {
            return false;
        }
        if let Some(max_len) = self.max_payload_len
            && meta.payload_len > max_len
        {
            return false;
        }
        true
    }
}

fn read_u16(buf: &[u8], le: bool) -> u16 {
    if le {
        u16::from_le_bytes([buf[0], buf[1]])
    } else {
        u16::from_be_bytes([buf[0], buf[1]])
    }
}

fn read_u32(buf: &[u8], le: bool) -> u32 {
    if le {
        u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
    } else {
        u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])
    }
}

fn write_pcap_global_header<W: Write>(w: &mut W, linktype: u32) -> io::Result<u64> {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // microsecond LE pcap
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // major
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // minor
    // thiszone=0, sigfigs=0
    hdr[16..20].copy_from_slice(&0x0004_0000u32.to_le_bytes()); // snaplen 256 KiB
    hdr[20..24].copy_from_slice(&linktype.to_le_bytes());
    w.write_all(&hdr)?;
    Ok(24)
}

fn write_pcap_packet<W: Write>(
    w: &mut W,
    ts_sec: u32,
    ts_usec: u32,
    orig_len: u32,
    data: &[u8],
) -> io::Result<u64> {
    let mut phdr = [0u8; 16];
    phdr[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    phdr[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    phdr[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
    phdr[12..16].copy_from_slice(&orig_len.to_le_bytes());
    w.write_all(&phdr)?;
    w.write_all(data)?;
    Ok(16 + data.len() as u64)
}

/// Stream-filter a `.pcap` or `.pcapng` file from `input` to `output` (standard `.pcap`).
pub fn prefilter_file(
    input: &Path,
    output: &Path,
    opts: &FilterOptions,
) -> Result<FilterStats, FilterError> {
    let f_in = File::open(input)?;
    let f_out = File::create(output)?;
    let mut reader = BufReader::with_capacity(64 * 1024, f_in);
    let mut writer = BufWriter::with_capacity(64 * 1024, f_out);
    let stats = prefilter_stream(&mut reader, &mut writer, opts)?;
    writer.flush()?;
    Ok(stats)
}

/// Stream-filter a `.pcap` or `.pcapng` byte stream into a standard `.pcap` stream.
pub fn prefilter_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    opts: &FilterOptions,
) -> Result<FilterStats, FilterError> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;

    match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] => filter_pcap(reader, writer, opts, true, false),
        [0xA1, 0xB2, 0xC3, 0xD4] => filter_pcap(reader, writer, opts, false, false),
        [0x4D, 0x3C, 0xB2, 0xA1] => filter_pcap(reader, writer, opts, true, true),
        [0xA1, 0xB2, 0x3C, 0x4D] => filter_pcap(reader, writer, opts, false, true),
        [0x0A, 0x0D, 0x0D, 0x0A] => filter_pcapng(reader, writer, opts),
        other => Err(FilterError::InvalidMagic(other)),
    }
}

fn filter_pcap<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    opts: &FilterOptions,
    le: bool,
    nano: bool,
) -> Result<FilterStats, FilterError> {
    let mut rest_hdr = [0u8; 20];
    reader.read_exact(&mut rest_hdr)?;
    let linktype = read_u32(&rest_hdr[16..20], le);

    let mut stats = FilterStats {
        linktype,
        bytes_in: 24,
        ..Default::default()
    };
    stats.bytes_out += write_pcap_global_header(writer, linktype)?;

    let mut phdr = [0u8; 16];
    let mut pkt_buf = Vec::new();
    loop {
        match reader.read_exact(&mut phdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
        let sec = read_u32(&phdr[0..4], le);
        let frac = read_u32(&phdr[4..8], le);
        let incl = read_u32(&phdr[8..12], le) as usize;
        let orig = read_u32(&phdr[12..16], le);

        pkt_buf.resize(incl, 0);
        reader.read_exact(&mut pkt_buf)?;
        stats.bytes_in += 16 + incl as u64;
        stats.total_packets += 1;

        let keep = match parse_usb_meta(linktype, &pkt_buf) {
            Some(meta) => {
                *stats
                    .device_counts
                    .entry(format!("bus{}:dev{}", meta.bus, meta.device))
                    .or_insert(0) += 1;
                opts.matches(meta)
            }
            None => false,
        };

        if keep {
            let usec = if nano { frac / 1000 } else { frac };
            stats.bytes_out += write_pcap_packet(writer, sec, usec, orig, &pkt_buf)?;
            stats.kept_packets += 1;
        } else {
            stats.dropped_packets += 1;
        }
    }
    Ok(stats)
}

fn filter_pcapng<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    opts: &FilterOptions,
) -> Result<FilterStats, FilterError> {
    // First 4 bytes (SHB block type 0x0A0D0D0A) were already consumed.
    let mut le = true;
    let mut ifaces: Vec<(u32, f64)> = Vec::new();
    let mut out_linktype: Option<u32> = None;
    let mut stats = FilterStats {
        bytes_in: 4,
        ..Default::default()
    };

    let mut body = Vec::new();
    let mut first_block = true;

    loop {
        let btype = if first_block {
            first_block = false;
            0x0A0D_0D0Au32
        } else {
            let mut tb = [0u8; 4];
            match reader.read_exact(&mut tb) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            stats.bytes_in += 4;
            if tb == [0x0A, 0x0D, 0x0D, 0x0A] {
                0x0A0D_0D0A
            } else {
                read_u32(&tb, le)
            }
        };

        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes)?;
        stats.bytes_in += 4;

        if btype == 0x0A0D_0D0A {
            // Section Header Block: next 4 bytes are Byte-Order Magic
            let mut bom = [0u8; 4];
            reader.read_exact(&mut bom)?;
            stats.bytes_in += 4;
            le = bom == [0x4D, 0x3C, 0x2B, 0x1A];
            let blen = read_u32(&len_bytes, le);
            if blen < 16 {
                return Err(FilterError::CorruptBlock(blen));
            }
            let remaining = (blen as usize) - 12;
            body.resize(remaining, 0);
            reader.read_exact(&mut body)?;
            stats.bytes_in += remaining as u64;
            ifaces.clear();
            continue;
        }

        let blen = read_u32(&len_bytes, le);
        if blen < 12 {
            return Err(FilterError::CorruptBlock(blen));
        }
        let remaining = (blen as usize) - 8;
        body.resize(remaining, 0);
        reader.read_exact(&mut body)?;
        stats.bytes_in += remaining as u64;

        let payload_body = &body[..remaining - 4]; // strip trailing block_total_length

        match btype {
            1 => {
                // Interface Description Block (IDB)
                if payload_body.len() >= 8 {
                    let lt = u32::from(read_u16(&payload_body[0..2], le));
                    let mut res = 1e-6f64;
                    let mut o = 8usize;
                    while o + 4 <= payload_body.len() {
                        let code = read_u16(&payload_body[o..o + 2], le);
                        let opt_len = read_u16(&payload_body[o + 2..o + 4], le) as usize;
                        if code == 0 {
                            break;
                        }
                        if code == 9 && opt_len >= 1 && o + 4 < payload_body.len() {
                            let v = payload_body[o + 4];
                            res = if (v & 0x80) != 0 {
                                2.0f64.powi(-(i32::from(v & 0x7F)))
                            } else {
                                10.0f64.powi(-i32::from(v))
                            };
                        }
                        o += 4 + ((opt_len + 3) & !3);
                    }
                    ifaces.push((lt, res));
                    if out_linktype.is_none()
                        && matches!(
                            lt,
                            LINKTYPE_USB_LINUX | LINKTYPE_USB_LINUX_MMAPPED | LINKTYPE_USBPCAP
                        )
                    {
                        out_linktype = Some(lt);
                        stats.linktype = lt;
                        stats.bytes_out += write_pcap_global_header(writer, lt)?;
                    }
                }
            }
            6 => {
                // Enhanced Packet Block (EPB)
                if payload_body.len() < 20 {
                    continue;
                }
                let iid = read_u32(&payload_body[0..4], le) as usize;
                let hi = u64::from(read_u32(&payload_body[4..8], le));
                let lo = u64::from(read_u32(&payload_body[8..12], le));
                let cap_len = read_u32(&payload_body[12..16], le) as usize;
                let orig_len = read_u32(&payload_body[16..20], le);
                if 20 + cap_len > payload_body.len() {
                    continue;
                }
                let (lt, res) = ifaces
                    .get(iid)
                    .copied()
                    .unwrap_or((LINKTYPE_USB_LINUX_MMAPPED, 1e-6));
                if out_linktype.is_none() {
                    out_linktype = Some(lt);
                    stats.linktype = lt;
                    stats.bytes_out += write_pcap_global_header(writer, lt)?;
                }
                let pkt = &payload_body[20..20 + cap_len];
                stats.total_packets += 1;

                let keep = if Some(lt) == out_linktype {
                    match parse_usb_meta(lt, pkt) {
                        Some(meta) => {
                            *stats
                                .device_counts
                                .entry(format!("bus{}:dev{}", meta.bus, meta.device))
                                .or_insert(0) += 1;
                            opts.matches(meta)
                        }
                        None => false,
                    }
                } else {
                    false
                };

                if keep {
                    let ts = ((hi << 32) | lo) as f64 * res;
                    let sec = ts.trunc() as u32;
                    let usec = ((ts - f64::from(sec)) * 1_000_000.0).round() as u32;
                    stats.bytes_out += write_pcap_packet(writer, sec, usec, orig_len, pkt)?;
                    stats.kept_packets += 1;
                } else {
                    stats.dropped_packets += 1;
                }
            }
            3 => {
                // Simple Packet Block (SPB)
                if payload_body.len() < 4 {
                    continue;
                }
                let orig_len = read_u32(&payload_body[0..4], le);
                let (lt, _) = ifaces
                    .first()
                    .copied()
                    .unwrap_or((LINKTYPE_USB_LINUX_MMAPPED, 1e-6));
                if out_linktype.is_none() {
                    out_linktype = Some(lt);
                    stats.linktype = lt;
                    stats.bytes_out += write_pcap_global_header(writer, lt)?;
                }
                let pkt = &payload_body[4..];
                stats.total_packets += 1;
                let keep = match parse_usb_meta(lt, pkt) {
                    Some(meta) => {
                        *stats
                            .device_counts
                            .entry(format!("bus{}:dev{}", meta.bus, meta.device))
                            .or_insert(0) += 1;
                        opts.matches(meta)
                    }
                    None => false,
                };
                if keep {
                    stats.bytes_out += write_pcap_packet(writer, 0, 0, orig_len, pkt)?;
                    stats.kept_packets += 1;
                } else {
                    stats.dropped_packets += 1;
                }
            }
            _ => {}
        }
    }

    if out_linktype.is_none() {
        return Err(FilterError::NoUsbLinktype);
    }
    Ok(stats)
}
