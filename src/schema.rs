//! Strongly-typed serde schema matching `usb-rea infer` JSON output (`Protocol.to_dict()`),
//! plus deterministic packet encoding and human-readable protocol inspection.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::checksums::{self, ChecksumError};

#[derive(Debug, Error)]
pub enum EncodeError {
    #[error("command '{0}' requires at least {1} value(s), got {2}")]
    MissingValue(String, usize, usize),
    #[error("lookup value {0} not in captured table (known: {1:?})")]
    LookupMiss(f64, Vec<String>),
    #[error("field '{0}' missing required attribute '{1}'")]
    MissingFieldAttr(&'static str, &'static str),
    #[error("checksum error: {0}")]
    Checksum(#[from] ChecksumError),
    #[error("invalid field bounds: offset={offset}, width={width}, len={len}")]
    OutOfBounds {
        offset: usize,
        width: usize,
        len: usize,
    },
    #[error("checksum references missing previous packet index {0}")]
    MissingPrevPacket(usize),
    #[error("command '{0}' not found in protocol")]
    CommandNotFound(String),
}

/// Top-level `usb-rea infer` JSON structure (`Protocol.to_dict()`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Protocol {
    #[serde(default)]
    pub vid: Option<u16>,
    #[serde(default)]
    pub pid: Option<u16>,
    #[serde(default)]
    pub commands: Vec<Command>,
    #[serde(default)]
    pub unmatched: Vec<String>,
    #[serde(default)]
    pub hid: Vec<Value>,
    #[serde(default)]
    pub background: Vec<BackgroundPoll>,
    #[serde(default)]
    pub responses: Vec<Response>,
    #[serde(default)]
    pub observations: Vec<Observation>,
    #[serde(default)]
    pub handshake: Vec<HandshakeStep>,
    #[serde(default)]
    pub states: Vec<StatePrecondition>,
    #[serde(default)]
    pub switches: Vec<StateSwitch>,
    #[serde(default)]
    pub streams: Vec<Value>,
}

/// One inferred command (with optional follow-up `steps` for multi-packet transactions).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Command {
    pub name: String,
    pub endpoint: u8,
    pub xfer_type: u8,
    #[serde(default)]
    pub setup: Option<String>,
    pub length: usize,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub frames: Vec<u64>,
    #[serde(default)]
    pub samples: Vec<Value>,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub steps: Vec<Command>,
    #[serde(default)]
    pub requires: Option<Vec<StatePrecondition>>,
    #[serde(default)]
    pub switch: Option<StateSwitch>,
}

/// Byte role within a command or device reply (`infer.Field`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Field {
    pub offset: usize,
    pub kind: FieldKind,
    #[serde(default = "default_width")]
    pub width: usize,
    #[serde(default = "default_endian")]
    pub endian: Endian,
    #[serde(default)]
    pub r#const: Option<u64>,
    #[serde(default)]
    pub index: usize,
    #[serde(default)]
    pub scale: Option<f64>,
    #[serde(default)]
    pub bias: Option<f64>,
    /// Lookup table: JSON keys are stringified numbers (e.g. `"1.0"` or `"1"`),
    /// values are either integer bytes (for command lookups) or strings (for named mode replies).
    #[serde(default)]
    pub table: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub step: Option<i64>,
    #[serde(default)]
    pub algo: Option<String>,
    #[serde(default)]
    pub covers: Option<(usize, usize)>,
    #[serde(default)]
    pub source: Option<usize>,
    #[serde(default)]
    pub bit_offset: Option<u32>,
    #[serde(default)]
    pub bit_width: Option<u32>,
    #[serde(default)]
    pub echo: Option<usize>,
    #[serde(default)]
    pub limits: Option<(i64, i64)>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub signed: bool,
    #[serde(default)]
    pub observed: Vec<Value>,
    #[serde(default)]
    pub frames: Vec<u64>,
}

fn default_width() -> usize {
    1
}

fn default_endian() -> Endian {
    Endian::Le
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Endian {
    Le,
    Be,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Const,
    Command,
    Value,
    Bitfield,
    Lookup,
    Counter,
    Checksum,
    Echo,
    Reading,
    Session,
    Unknown,
}

/// Device reply paired with a command, background poll, or control read (`responses.Response`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Response {
    pub query: String,
    pub source: String,
    pub query_endpoint: u8,
    pub query_xfer_type: u8,
    #[serde(default)]
    pub query_setup: Option<String>,
    #[serde(default)]
    pub query_payload: String,
    pub endpoint: u8,
    pub xfer_type: u8,
    pub length: usize,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub answered: usize,
    #[serde(default)]
    pub queries: usize,
    #[serde(default)]
    pub latency_ms: f64,
    #[serde(default)]
    pub samples: Vec<Value>,
    #[serde(default)]
    pub packet: usize,
    #[serde(default)]
    pub request: Option<Command>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Periodic poll/keep-alive filtered out by the pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BackgroundPoll {
    pub endpoint: u8,
    pub xfer_type: u8,
    #[serde(default)]
    pub setup: Option<String>,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub period: f64,
    #[serde(default)]
    pub frames: Vec<u64>,
}

/// `'seen ...'` marker observation matched against reply bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Observation {
    pub label: String,
    pub time: f64,
    pub name: String,
    pub value: Value,
    #[serde(default)]
    pub matched: Vec<String>,
}

/// One step of a pre-action session handshake (`handshake.py`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandshakeStep {
    pub step: usize,
    #[serde(default)]
    pub frame: u64,
    #[serde(default)]
    pub time: f64,
    pub endpoint: u8,
    pub xfer_type: u8,
    #[serde(default)]
    pub setup: Option<String>,
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub request: String,
    #[serde(default)]
    pub reply: Option<String>,
    #[serde(default)]
    pub reply_frame: Option<u64>,
    #[serde(default)]
    pub reply_endpoint: Option<u8>,
    #[serde(default)]
    pub reply_xfer_type: Option<u8>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub request_checksum: Option<HandshakeChecksum>,
    #[serde(default)]
    pub reply_checksum: Option<HandshakeChecksum>,
    #[serde(default)]
    pub uses: Vec<TokenUse>,
    #[serde(default)]
    pub tokens: Vec<Value>,
    #[serde(default)]
    pub echoes: Vec<Value>,
    #[serde(default)]
    pub expect: Option<String>,
    #[serde(default)]
    pub retries: Vec<Value>,
    #[serde(default)]
    pub reopens: Vec<Value>,
    #[serde(default)]
    pub branches: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandshakeChecksum {
    pub algo: String,
    pub width: usize,
    pub endian: Endian,
    #[serde(default)]
    pub start: usize,
    #[serde(default)]
    pub covers: Option<(usize, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TokenUse {
    pub step: usize,
    #[serde(default)]
    pub reply_offset: usize,
    pub offset: usize,
    pub width: usize,
}

/// State precondition (`states.py`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatePrecondition {
    #[serde(default)]
    pub command: Option<String>,
    pub state: String,
    pub value: Value,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub other_values: Vec<Value>,
    #[serde(default)]
    pub setter_frames: Vec<u64>,
    #[serde(default)]
    pub frames: Vec<u64>,
    #[serde(default)]
    pub setter: Option<Value>,
}

/// In-action state switch (`states.py`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StateSwitch {
    #[serde(default)]
    pub command: Option<String>,
    pub state: String,
    pub enter: Value,
    #[serde(default)]
    pub restore: Option<Value>,
    #[serde(default)]
    pub count: usize,
}

pub fn xfer_type_name(xfer_type: u8) -> &'static str {
    match xfer_type {
        0 => "iso",
        1 => "interrupt",
        2 => "control",
        3 => "bulk",
        _ => "unknown",
    }
}

fn put_uint(
    buf: &mut [u8],
    offset: usize,
    width: usize,
    endian: Endian,
    value: u64,
) -> Result<(), EncodeError> {
    if offset + width > buf.len() || width == 0 || width > 8 {
        return Err(EncodeError::OutOfBounds {
            offset,
            width,
            len: buf.len(),
        });
    }
    let bytes = match endian {
        Endian::Le => value.to_le_bytes(),
        Endian::Be => value.to_be_bytes(),
    };
    match endian {
        Endian::Le => buf[offset..offset + width].copy_from_slice(&bytes[..width]),
        Endian::Be => buf[offset..offset + width].copy_from_slice(&bytes[8 - width..]),
    }
    Ok(())
}

fn put_bits(
    buf: &mut [u8],
    offset: usize,
    width: usize,
    bit_offset: u32,
    bit_width: u32,
    value: u64,
) -> Result<(), EncodeError> {
    if offset + width > buf.len() || width == 0 || width > 8 {
        return Err(EncodeError::OutOfBounds {
            offset,
            width,
            len: buf.len(),
        });
    }
    let mut raw_arr = [0u8; 8];
    raw_arr[..width].copy_from_slice(&buf[offset..offset + width]);
    let mut span = u64::from_le_bytes(raw_arr);
    let mask = ((1u64 << bit_width) - 1) << bit_offset;
    let masked_val = (value & ((1u64 << bit_width) - 1)) << bit_offset;
    span = (span & !mask) | masked_val;
    buf[offset..offset + width].copy_from_slice(&span.to_le_bytes()[..width]);
    Ok(())
}

fn lookup_table_value(table: &BTreeMap<String, Value>, target: f64) -> Option<u64> {
    for (k, v) in table {
        if let Ok(parsed) = k.parse::<f64>()
            && (parsed - target).abs() < 1e-9
        {
            return v.as_u64();
        }
    }
    None
}

impl Command {
    /// Number of positional numeric arguments required by this command (including `steps`).
    pub fn arity(&self) -> usize {
        std::iter::once(self)
            .chain(self.steps.iter())
            .flat_map(|c| c.fields.iter())
            .filter(|f| {
                matches!(
                    f.kind,
                    FieldKind::Value | FieldKind::Bitfield | FieldKind::Lookup
                )
            })
            .map(|f| f.index + 1)
            .max()
            .unwrap_or(0)
    }

    /// Build the static template bytes (constants + constant bitfield mask bits).
    pub fn template(&self) -> Result<Vec<u8>, EncodeError> {
        let mut buf = vec![0u8; self.length];
        for f in &self.fields {
            match f.kind {
                FieldKind::Const | FieldKind::Command => {
                    if let Some(c) = f.r#const {
                        put_uint(&mut buf, f.offset, f.width, f.endian, c)?;
                    }
                }
                FieldKind::Bitfield => {
                    if let Some(c) = f.r#const {
                        put_uint(&mut buf, f.offset, f.width, Endian::Le, c)?;
                    }
                }
                _ => {}
            }
        }
        Ok(buf)
    }

    /// Encode this single packet with the given argument values and rolling counter `seq`.
    pub fn encode(
        &self,
        values: &[f64],
        seq: u64,
        prev: &[Vec<u8>],
    ) -> Result<Vec<u8>, EncodeError> {
        let mut buf = self.template()?;
        for f in &self.fields {
            match f.kind {
                FieldKind::Value => {
                    let val = *values.get(f.index).ok_or_else(|| {
                        EncodeError::MissingValue(self.name.clone(), f.index + 1, values.len())
                    })?;
                    let scale = f.scale.unwrap_or(1.0);
                    let bias = f.bias.unwrap_or(0.0);
                    let raw = (val * scale + bias + 1e-9).round() as i64 as u64;
                    put_uint(&mut buf, f.offset, f.width, f.endian, raw)?;
                }
                FieldKind::Bitfield => {
                    let val = *values.get(f.index).ok_or_else(|| {
                        EncodeError::MissingValue(self.name.clone(), f.index + 1, values.len())
                    })?;
                    let scale = f.scale.unwrap_or(1.0);
                    let bias = f.bias.unwrap_or(0.0);
                    let bit_offset = f
                        .bit_offset
                        .ok_or(EncodeError::MissingFieldAttr("bitfield", "bit_offset"))?;
                    let bit_width = f
                        .bit_width
                        .ok_or(EncodeError::MissingFieldAttr("bitfield", "bit_width"))?;
                    let raw = (val * scale + bias + 1e-9).round() as i64 as u64;
                    put_bits(&mut buf, f.offset, f.width, bit_offset, bit_width, raw)?;
                }
                FieldKind::Lookup => {
                    let val = *values.get(f.index).ok_or_else(|| {
                        EncodeError::MissingValue(self.name.clone(), f.index + 1, values.len())
                    })?;
                    let table = f
                        .table
                        .as_ref()
                        .ok_or(EncodeError::MissingFieldAttr("lookup", "table"))?;
                    let raw = lookup_table_value(table, val).ok_or_else(|| {
                        EncodeError::LookupMiss(val, table.keys().cloned().collect())
                    })?;
                    put_uint(&mut buf, f.offset, f.width, f.endian, raw)?;
                }
                FieldKind::Counter => {
                    let step = f.step.unwrap_or(1) as u64;
                    put_uint(
                        &mut buf,
                        f.offset,
                        f.width,
                        f.endian,
                        seq.wrapping_mul(step),
                    )?;
                }
                _ => {}
            }
        }
        for f in &self.fields {
            if f.kind == FieldKind::Checksum {
                let algo = f
                    .algo
                    .as_deref()
                    .ok_or(EncodeError::MissingFieldAttr("checksum", "algo"))?;
                let (start, end) = f
                    .covers
                    .ok_or(EncodeError::MissingFieldAttr("checksum", "covers"))?;
                let src: &[u8] = match f.source {
                    None => &buf,
                    Some(idx) => prev.get(idx).ok_or(EncodeError::MissingPrevPacket(idx))?,
                };
                if end > src.len() || start > end {
                    return Err(EncodeError::OutOfBounds {
                        offset: start,
                        width: end.saturating_sub(start),
                        len: src.len(),
                    });
                }
                let ck = checksums::compute(algo, &src[start..end])?;
                put_uint(&mut buf, f.offset, f.width, f.endian, u64::from(ck))?;
            }
        }
        Ok(buf)
    }

    /// Encode all packets in a (possibly multi-packet) command transaction.
    pub fn encode_all(&self, values: &[f64], seq: u64) -> Result<Vec<Vec<u8>>, EncodeError> {
        let mut out = Vec::with_capacity(1 + self.steps.len());
        for (i, step) in std::iter::once(self).chain(self.steps.iter()).enumerate() {
            let pkt = step.encode(values, seq.wrapping_add(i as u64), &out)?;
            out.push(pkt);
        }
        Ok(out)
    }
}

impl Field {
    /// Human-readable one-line description matching `usb-rea`'s `Field.describe()`.
    pub fn describe(&self) -> String {
        let prefix = match self.width {
            4 => format!(
                "{}32{} ",
                if self.signed { "i" } else { "u" },
                if self.endian == Endian::Le {
                    "le"
                } else {
                    "be"
                }
            ),
            2 => format!(
                "{}16{} ",
                if self.signed { "i" } else { "u" },
                if self.endian == Endian::Le {
                    "le"
                } else {
                    "be"
                }
            ),
            _ => {
                if self.signed {
                    "i8 ".to_string()
                } else {
                    String::new()
                }
            }
        };
        match self.kind {
            FieldKind::Const | FieldKind::Command => {
                format!("0x{:02x}", self.r#const.unwrap_or(0))
            }
            FieldKind::Value => {
                let v = if self.index == 0 {
                    "value".to_string()
                } else {
                    format!("value[{}]", self.index)
                };
                format!(
                    "{prefix}round({v} * {} + {})",
                    self.scale.unwrap_or(1.0),
                    self.bias.unwrap_or(0.0)
                )
            }
            FieldKind::Bitfield => {
                let v = if self.index == 0 {
                    "value".to_string()
                } else {
                    format!("value[{}]", self.index)
                };
                let bo = self.bit_offset.unwrap_or(0);
                let bw = self.bit_width.unwrap_or(1);
                format!(
                    "bits[{bo}:{}] = round({v} * {} + {})",
                    bo + bw,
                    self.scale.unwrap_or(1.0),
                    self.bias.unwrap_or(0.0)
                )
            }
            FieldKind::Lookup => {
                let entries = self
                    .table
                    .as_ref()
                    .map(|t| {
                        t.iter()
                            .map(|(k, v)| format!("{k}->0x{:02x}", v.as_u64().unwrap_or(0)))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                format!("lookup {entries}")
            }
            FieldKind::Counter => format!("counter (+{} per message)", self.step.unwrap_or(1)),
            FieldKind::Checksum => {
                let algo = self.algo.as_deref().unwrap_or("?");
                let (a, z) = self.covers.unwrap_or((0, 0));
                let src = match self.source {
                    Some(idx) => format!("packet{}", idx + 1),
                    None => "bytes".to_string(),
                };
                format!("{prefix}{algo}({src}[{a}:{z}])")
            }
            FieldKind::Echo => format!("= query byte {}", self.echo.unwrap_or(0)),
            FieldKind::Reading => {
                let name = self.name.as_deref().unwrap_or("reading");
                match self.limits {
                    Some((lo, hi)) => format!("{prefix}{name} ({lo}..{hi})"),
                    None => format!("{prefix}{name}"),
                }
            }
            FieldKind::Session => "session token".to_string(),
            FieldKind::Unknown => "?".to_string(),
        }
    }
}

impl Protocol {
    /// Load a `Protocol` from a `usb-rea infer` JSON string.
    pub fn from_json_str(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Look up a command by name (case-insensitive).
    pub fn find_command(&self, name: &str) -> Option<&Command> {
        self.commands
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Render a concise, human-readable summary of the inferred protocol.
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        match (self.vid, self.pid) {
            (Some(v), Some(p)) => {
                let _ = writeln!(out, "USB Device: {v:04x}:{p:04x}");
            }
            _ => {
                let _ = writeln!(out, "USB Device: unknown VID:PID");
            }
        }
        let _ = writeln!(
            out,
            "Summary: {} command(s), {} handshake step(s), {} response(s), {} state rule(s), {} stream(s), {} background poll(s)",
            self.commands.len(),
            self.handshake.len(),
            self.responses.len(),
            self.states.len(),
            self.streams.len(),
            self.background.len(),
        );
        if !self.handshake.is_empty() {
            let _ = writeln!(out, "\nHandshake:");
            for h in &self.handshake {
                let _ = writeln!(
                    out,
                    "  {}. ep=0x{:02x} ({}) req=[{}] -> expect=[{}]",
                    h.step,
                    h.endpoint,
                    xfer_type_name(h.xfer_type),
                    if h.request.is_empty() {
                        "control read"
                    } else {
                        &h.request
                    },
                    h.expect.as_deref().unwrap_or("no reply")
                );
            }
        }
        if !self.commands.is_empty() {
            let _ = writeln!(out, "\nCommands:");
            for c in &self.commands {
                let fields_desc = c
                    .fields
                    .iter()
                    .map(Field::describe)
                    .collect::<Vec<_>>()
                    .join(" | ");
                let _ = writeln!(
                    out,
                    "  {:<14} {:3.0}%  ep=0x{:02x} {:<9} {}B (arity={})  {}",
                    c.name,
                    c.confidence * 100.0,
                    c.endpoint,
                    xfer_type_name(c.xfer_type),
                    c.length,
                    c.arity(),
                    fields_desc
                );
            }
        }
        if !self.states.is_empty() {
            let _ = writeln!(out, "\nState preconditions:");
            for s in &self.states {
                let _ = writeln!(
                    out,
                    "  {} requires {} == {} ({}x)",
                    s.command.as_deref().unwrap_or("?"),
                    s.state,
                    s.value,
                    s.count
                );
            }
        }
        if !self.responses.is_empty() {
            let _ = writeln!(out, "\nDevice responses:");
            for r in &self.responses {
                let fields_desc = r
                    .fields
                    .iter()
                    .map(Field::describe)
                    .collect::<Vec<_>>()
                    .join(" | ");
                let _ = writeln!(
                    out,
                    "  {:<14} ep=0x{:02x} {}B ({}/{})  {}",
                    r.query, r.endpoint, r.length, r.answered, r.queries, fields_desc
                );
            }
        }
        out
    }
}
