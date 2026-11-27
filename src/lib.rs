//! Lightweight Rust companion for `usb-rea`.
//!
//! Provides:
//! - [`pcap_filter`]: streaming `pcap`/`pcapng` USB pre-filter (constant memory)
//! - [`schema`]: strongly-typed `usb-rea infer` JSON loader, inspector, and packet encoder
//! - [`checksums`]: all 11 `usb-rea` checksum/CRC algorithms
//! - [`emit`]: standalone native Rust `nusb` driver crate generator
//! - [`runner`]: native `nusb` command runner (dry-run by default, strict `--yes` gate)
//! - [`wrapper`]: thin passthrough wrapper to `usb-rea` with optional pre-filtering

pub mod checksums;
pub mod emit;
pub mod pcap_filter;
pub mod runner;
pub mod schema;
pub mod wrapper;
