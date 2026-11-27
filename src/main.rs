//! `usb-rea-rs` CLI entrypoint.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use usb_rea_rs::emit;
use usb_rea_rs::pcap_filter::{Direction, FilterOptions, prefilter_file};
use usb_rea_rs::runner::execute_command;
use usb_rea_rs::schema::Protocol;
use usb_rea_rs::wrapper::{prepare_invocation, run_invocation};

#[derive(Parser)]
#[command(
    name = "usb-rea-rs",
    version,
    about = "Lightweight Rust companion for usb-rea: streaming USB pcap/pcapng pre-filter, infer JSON inspector, native nusb driver emitter & runner"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliDirection {
    In,
    Out,
}

impl From<CliDirection> for Direction {
    fn from(d: CliDirection) -> Self {
        match d {
            CliDirection::In => Direction::In,
            CliDirection::Out => Direction::Out,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliXferType {
    Iso,
    Interrupt,
    Control,
    Bulk,
}

impl From<CliXferType> for u8 {
    fn from(x: CliXferType) -> Self {
        match x {
            CliXferType::Iso => 0,
            CliXferType::Interrupt => 1,
            CliXferType::Control => 2,
            CliXferType::Bulk => 3,
        }
    }
}

fn parse_u8_radix(s: &str) -> Result<u8, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u8>().map_err(|e| e.to_string())
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Stream-filter a large USB .pcap or .pcapng capture into a lean .pcap for usb-rea
    Prefilter {
        /// Input .pcap or .pcapng file
        input: PathBuf,
        /// Output filtered .pcap file
        #[arg(short, long)]
        out: PathBuf,
        /// Filter by USB bus number
        #[arg(long)]
        bus: Option<u16>,
        /// Filter by USB device address
        #[arg(long)]
        device: Option<u16>,
        /// Filter by endpoint (decimal or 0x-prefixed hex, e.g. 0x01 or 0x81)
        #[arg(long, value_parser = parse_u8_radix)]
        endpoint: Option<u8>,
        /// Filter by direction (in/out)
        #[arg(long)]
        direction: Option<CliDirection>,
        /// Filter by transfer type
        #[arg(long)]
        xfer: Option<CliXferType>,
        /// Minimum payload length in bytes
        #[arg(long)]
        min_len: Option<usize>,
        /// Maximum payload length in bytes
        #[arg(long)]
        max_len: Option<usize>,
        /// Always keep GET_DESCRIPTOR packets for the target device (preserves VID:PID)
        #[arg(long, default_value_t = true)]
        keep_descriptors: bool,
        /// Print filter statistics as JSON
        #[arg(long)]
        json: bool,
    },

    /// Load and inspect a `usb-rea infer` JSON protocol specification
    Inspect {
        /// Path to `usb-rea infer` JSON file
        spec: PathBuf,
        /// Print normalized protocol as JSON instead of human summary
        #[arg(long)]
        json: bool,
    },

    /// Emit a standalone native Rust `nusb` driver crate from a `usb-rea infer` JSON file
    EmitRust {
        /// Path to `usb-rea infer` JSON file
        spec: PathBuf,
        /// Output directory for the generated Rust crate
        #[arg(short, long)]
        out: PathBuf,
        /// Override generated Cargo package name
        #[arg(long)]
        name: Option<String>,
    },

    /// Encode and (with --yes) execute an inferred command natively via `nusb`
    Run {
        /// Path to `usb-rea infer` JSON file
        spec: PathBuf,
        /// Command name from the inferred protocol
        command: String,
        /// Positional numeric arguments for the command
        #[arg(allow_hyphen_values = true)]
        values: Vec<f64>,
        /// Rolling sequence counter value
        #[arg(long, default_value_t = 1)]
        seq: u64,
        /// USB interface number to claim when sending to hardware
        #[arg(long, default_value_t = 0)]
        interface: u8,
        /// Actually open USB hardware and send packets (default is dry-run preview)
        #[arg(long)]
        yes: bool,
        /// Output result as JSON
        #[arg(long)]
        json: bool,
    },

    /// Thin ergonomic passthrough to `usb-rea` (with optional streaming pre-filter)
    Wrap {
        /// Optional input capture to stream-filter before calling usb-rea
        #[arg(long)]
        prefilter: Option<PathBuf>,
        /// Output path for the filtered capture (required when --prefilter is set)
        #[arg(long)]
        filtered_out: Option<PathBuf>,
        /// Bus filter (used with --prefilter)
        #[arg(long)]
        bus: Option<u16>,
        /// Device filter (used with --prefilter)
        #[arg(long)]
        device: Option<u16>,
        /// Endpoint filter (used with --prefilter)
        #[arg(long, value_parser = parse_u8_radix)]
        endpoint: Option<u8>,
        /// Print resolved command without executing usb-rea
        #[arg(long)]
        dry_run: bool,
        /// Arguments passed verbatim to usb-rea (put after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn load_protocol(path: &PathBuf) -> Result<Protocol> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read protocol JSON: {}", path.display()))?;
    Protocol::from_json_str(&raw)
        .with_context(|| format!("failed to parse usb-rea infer JSON: {}", path.display()))
}

fn run_cli() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Prefilter {
            input,
            out,
            bus,
            device,
            endpoint,
            direction,
            xfer,
            min_len,
            max_len,
            keep_descriptors,
            json,
        } => {
            let opts = FilterOptions {
                bus,
                device,
                endpoint,
                direction: direction.map(Into::into),
                xfer_type: xfer.map(Into::into),
                min_payload_len: min_len,
                max_payload_len: max_len,
                keep_descriptors,
            };
            let stats = prefilter_file(&input, &out, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "prefiltered {} -> {}: kept {}/{} packets (linktype {}, {} B -> {} B)",
                    input.display(),
                    out.display(),
                    stats.kept_packets,
                    stats.total_packets,
                    stats.linktype,
                    stats.bytes_in,
                    stats.bytes_out
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Inspect { spec, json } => {
            let proto = load_protocol(&spec)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&proto)?);
            } else {
                print!("{}", proto.format_summary());
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::EmitRust { spec, out, name } => {
            let proto = load_protocol(&spec)?;
            let generated = emit::write_crate(&proto, &out, name.as_deref())?;
            println!(
                "generated Rust nusb driver crate `{}` at {}",
                generated.crate_name,
                out.display()
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::Run {
            spec,
            command,
            values,
            seq,
            interface,
            yes,
            json,
        } => {
            let proto = load_protocol(&spec)?;
            let report = execute_command(&proto, &command, &values, seq, interface, yes)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let mode = if report.dry_run {
                    "DRY-RUN (pass --yes to transmit to USB hardware)"
                } else {
                    "SENT"
                };
                println!(
                    "[{mode}] command={} device={}",
                    report.command,
                    match (report.vid, report.pid) {
                        (Some(v), Some(p)) => format!("{v:04x}:{p:04x}"),
                        _ => "unknown".to_string(),
                    }
                );
                for t in &report.transfers {
                    println!(
                        "  step {}: ep=0x{:02x} {} ({}B){}{} [{}]",
                        t.step,
                        t.endpoint,
                        t.xfer_type,
                        t.payload_len,
                        if t.setup_hex.is_some() { " setup=" } else { "" },
                        t.setup_hex.as_deref().unwrap_or(""),
                        t.payload_hex
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Wrap {
            prefilter,
            filtered_out,
            bus,
            device,
            endpoint,
            dry_run,
            args,
        } => {
            let opts = prefilter.as_ref().map(|_| FilterOptions {
                bus,
                device,
                endpoint,
                keep_descriptors: true,
                ..Default::default()
            });
            let inv = prepare_invocation(
                None,
                prefilter.as_deref(),
                filtered_out.as_deref(),
                opts.as_ref(),
                &args,
            )?;
            if dry_run {
                println!("{} {}", inv.program.display(), inv.args.join(" "));
                return Ok(ExitCode::SUCCESS);
            }
            let status = run_invocation(&inv)?;
            Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
        }
    }
}

fn main() -> ExitCode {
    match run_cli() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
