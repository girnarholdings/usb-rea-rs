//! All 11 checksum / CRC algorithms supported by `usb-rea` (`src/usb_rea/checksums.py`).

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChecksumError {
    #[error("unknown checksum algorithm: {0}")]
    UnknownAlgorithm(String),
}

/// All supported `usb-rea` checksum algorithm names.
pub const ALL_ALGORITHMS: &[&str] = &[
    "sum8",
    "xor8",
    "neg_sum8",
    "inv_sum8",
    "crc8",
    "crc8_maxim",
    "sum16",
    "crc16_ccitt_false",
    "crc16_xmodem",
    "crc16_modbus",
    "crc16_kermit",
];

fn reflect_bits(val: u32, width: u32) -> u32 {
    let mut out = 0u32;
    for i in 0..width {
        if (val >> i) & 1 != 0 {
            out |= 1 << (width - 1 - i);
        }
    }
    out
}

fn crc_generic(
    data: &[u8],
    width: u32,
    poly: u32,
    init: u32,
    refin: bool,
    refout: bool,
    xorout: u32,
) -> u16 {
    let top = 1u32 << (width - 1);
    let mask = (1u32 << width) - 1;
    let mut crc = init;
    for &b in data {
        let byte = if refin {
            reflect_bits(u32::from(b), 8)
        } else {
            u32::from(b)
        };
        crc ^= byte << (width - 8);
        for _ in 0..8 {
            if crc & top != 0 {
                crc = ((crc << 1) ^ poly) & mask;
            } else {
                crc = (crc << 1) & mask;
            }
        }
    }
    if refout {
        crc = reflect_bits(crc, width);
    }
    ((crc ^ xorout) & mask) as u16
}

/// Width in bytes (1 or 2) of a `usb-rea` checksum algorithm.
pub fn width(algo: &str) -> Result<usize, ChecksumError> {
    match algo {
        "sum8" | "xor8" | "neg_sum8" | "inv_sum8" | "crc8" | "crc8_maxim" => Ok(1),
        "sum16" | "crc16_ccitt_false" | "crc16_xmodem" | "crc16_modbus" | "crc16_kermit" => Ok(2),
        other => Err(ChecksumError::UnknownAlgorithm(other.to_string())),
    }
}

/// Compute a `usb-rea` checksum/CRC over `data`.
pub fn compute(algo: &str, data: &[u8]) -> Result<u16, ChecksumError> {
    match algo {
        "sum8" => {
            let s: u32 = data.iter().map(|&b| u32::from(b)).sum();
            Ok((s & 0xFF) as u16)
        }
        "xor8" => Ok(u16::from(data.iter().fold(0u8, |acc, &b| acc ^ b))),
        "neg_sum8" => {
            let s: u32 = data.iter().map(|&b| u32::from(b)).sum();
            Ok((s.wrapping_neg() & 0xFF) as u16)
        }
        "inv_sum8" => {
            let s: u32 = data.iter().map(|&b| u32::from(b)).sum();
            Ok(((!s) & 0xFF) as u16)
        }
        "crc8" => Ok(crc_generic(data, 8, 0x07, 0x00, false, false, 0x00)),
        "crc8_maxim" => Ok(crc_generic(data, 8, 0x31, 0x00, true, true, 0x00)),
        "sum16" => {
            let s: u32 = data.iter().map(|&b| u32::from(b)).sum();
            Ok((s & 0xFFFF) as u16)
        }
        "crc16_ccitt_false" => Ok(crc_generic(data, 16, 0x1021, 0xFFFF, false, false, 0x0000)),
        "crc16_xmodem" => Ok(crc_generic(data, 16, 0x1021, 0x0000, false, false, 0x0000)),
        "crc16_modbus" => Ok(crc_generic(data, 16, 0x8005, 0xFFFF, true, true, 0x0000)),
        "crc16_kermit" => Ok(crc_generic(data, 16, 0x1021, 0x0000, true, true, 0x0000)),
        other => Err(ChecksumError::UnknownAlgorithm(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK: &[u8] = b"123456789";

    #[test]
    fn standard_crc_check_vectors() {
        // Standard CRC catalogue check values for ASCII "123456789"
        assert_eq!(compute("crc8", CHECK).unwrap(), 0xF4);
        assert_eq!(compute("crc8_maxim", CHECK).unwrap(), 0xA1);
        assert_eq!(compute("crc16_ccitt_false", CHECK).unwrap(), 0x29B1);
        assert_eq!(compute("crc16_xmodem", CHECK).unwrap(), 0x31C3);
        assert_eq!(compute("crc16_modbus", CHECK).unwrap(), 0x4B37);
        assert_eq!(compute("crc16_kermit", CHECK).unwrap(), 0x2189);
    }

    #[test]
    fn simple_checksum_vectors() {
        let data = [0x01u8, 0x02, 0x03, 0xF0];
        // sum = 0xF6 (246)
        assert_eq!(compute("sum8", &data).unwrap(), 0xF6);
        assert_eq!(compute("xor8", &data).unwrap(), 0xF0);
        assert_eq!(compute("neg_sum8", &data).unwrap(), 0x0A);
        assert_eq!(compute("inv_sum8", &data).unwrap(), 0x09);
        assert_eq!(compute("sum16", &[0xFF, 0xFF, 0x02]).unwrap(), 0x0200);
    }

    #[test]
    fn all_algorithms_have_valid_widths() {
        assert_eq!(ALL_ALGORITHMS.len(), 11);
        for &algo in ALL_ALGORITHMS {
            let w = width(algo).unwrap();
            assert!(w == 1 || w == 2);
            compute(algo, CHECK).unwrap();
        }
        assert!(compute("unknown_crc", CHECK).is_err());
        assert!(width("unknown_crc").is_err());
    }
}
