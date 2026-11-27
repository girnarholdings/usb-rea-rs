//! Thin ergonomic passthrough wrapper to `usb-rea`, with optional streaming pre-filtering.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use thiserror::Error;

use crate::pcap_filter::{FilterError, FilterOptions, FilterStats, prefilter_file};

pub const DEFAULT_USB_REA_BIN: &str = "/home/kt/projects/usb-rea/.venv/bin/usb-rea";

#[derive(Debug, Error)]
pub enum WrapError {
    #[error("prefilter error: {0}")]
    Prefilter(#[from] FilterError),
    #[error("failed to execute `{0}`: {1}")]
    Exec(PathBuf, std::io::Error),
}

/// Resolved invocation plan for `usb-rea` (inspectable/testable without executing `usb-rea`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapInvocation {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub prefiltered_path: Option<PathBuf>,
    pub filter_stats: Option<FilterStats>,
}

/// Resolve the `usb-rea` binary path from `$USB_REA_BIN` or the default local venv path.
pub fn resolve_usb_rea_bin() -> PathBuf {
    env::var_os("USB_REA_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_USB_REA_BIN))
}

/// Build a `WrapInvocation`, optionally running the streaming pre-filter on `capture_in`
/// into `filtered_out` and substituting the filtered path into `usb_rea_args`.
pub fn prepare_invocation(
    program: Option<PathBuf>,
    capture_in: Option<&Path>,
    filtered_out: Option<&Path>,
    filter_opts: Option<&FilterOptions>,
    usb_rea_args: &[String],
) -> Result<WrapInvocation, WrapError> {
    let bin = program.unwrap_or_else(resolve_usb_rea_bin);
    let mut final_args = usb_rea_args.to_vec();
    let mut prefiltered_path = None;
    let mut filter_stats = None;

    if let (Some(src), Some(dst), Some(opts)) = (capture_in, filtered_out, filter_opts) {
        let stats = prefilter_file(src, dst, opts)?;
        let src_str = src.to_string_lossy();
        let dst_str = dst.to_string_lossy().into_owned();
        let mut replaced = false;
        for arg in &mut final_args {
            if arg == src_str.as_ref() {
                *arg = dst_str.clone();
                replaced = true;
            }
        }
        if !replaced {
            final_args.push(dst_str);
        }
        prefiltered_path = Some(dst.to_path_buf());
        filter_stats = Some(stats);
    }

    Ok(WrapInvocation {
        program: bin,
        args: final_args,
        prefiltered_path,
        filter_stats,
    })
}

/// Execute the prepared `WrapInvocation`.
pub fn run_invocation(inv: &WrapInvocation) -> Result<ExitStatus, WrapError> {
    Command::new(&inv.program)
        .args(&inv.args)
        .status()
        .map_err(|e| WrapError::Exec(inv.program.clone(), e))
}
