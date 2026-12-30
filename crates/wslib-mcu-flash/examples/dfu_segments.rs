//! Writes images to a DfuSe device in one session:
//! `dfu_segments [--layout-only] <usb-serial> [<address>=<file> ...]`.
//! With `--layout-only` or no segments it prints what it found and writes nothing.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use wslib_error::Chain;
use wslib_mcu_flash::FlashError;
use wslib_mcu_flash::dfu;
use wslib_mcu_flash::progress::{FlashProgress, FlashStage, Progress};

struct Stdout {
    start: Instant,
    last_percent: Option<u64>,
}

impl Stdout {
    fn line(&self, text: &str) {
        println!("[{:8.3}s] {text}", self.start.elapsed().as_secs_f64());
    }
}

impl FlashProgress for Stdout {
    fn on_progress(&mut self, progress: Progress) {
        match progress.cause() {
            Some(cause) => self.line(&format!("{progress}: {}", Chain::new(cause))),
            None => self.line(&progress.to_string()),
        }
    }

    fn on_stage(&mut self, stage: FlashStage, message: &str) {
        self.line(&format!("{stage:?}: {message}"));
    }

    fn on_bytes(&mut self, done: u64, total: u64) {
        let percent = done * 100 / total.max(1);
        if self
            .last_percent
            .is_none_or(|last| percent >= last + 5 || done == total)
        {
            self.last_percent = Some(percent);
            self.line(&format!("{done}/{total} bytes ({percent}%)"));
        }
    }
}

fn parse_segment(arg: &str) -> Result<(u32, PathBuf), String> {
    let (address, file) = arg
        .split_once('=')
        .ok_or_else(|| format!("expected <address>=<file>, got {arg}"))?;
    let parsed = match address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => address.parse(),
    };
    let address = parsed.map_err(|e| format!("bad address {address}: {e}"))?;
    Ok((address, PathBuf::from(file)))
}

fn run(serial: &str, segments: &[(u32, PathBuf)], layout_only: bool) -> Result<(), FlashError> {
    let mut progress = Stdout {
        start: Instant::now(),
        last_percent: None,
    };

    let devices: Vec<_> = dfu::list_devices()?
        .into_iter()
        .filter(|d| d.serial == serial)
        .collect();
    if devices.is_empty() {
        progress.line(&format!("list_devices: nothing with serial {serial}"));
    }
    for d in &devices {
        progress.line(&format!(
            "list_devices: {:04x}:{:04x} {} \"{}\" ({}) mode {:?}",
            d.vid, d.pid, d.serial, d.display_name, d.manufacturer, d.mode
        ));
    }

    let layout = dfu::memory_layout(serial, 0)?;
    progress.line(&format!(
        "memory_layout alt 0: \"{}\" at 0x{:08X}, {} bytes in {} pages",
        layout.name,
        layout.address,
        layout.size(),
        layout.pages.len()
    ));

    if layout_only || segments.is_empty() {
        progress.line("layout only: nothing written");
        return Ok(());
    }

    let segments: Vec<_> = segments
        .iter()
        .map(|(address, path)| (*address, path.as_path()))
        .collect();
    for (address, path) in &segments {
        progress.line(&format!("segment 0x{address:08X} <- {}", path.display()));
    }
    dfu::flash_segments(serial, &segments, &mut progress)?;
    progress.line("done");
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let layout_only = args.iter().any(|a| a == "--layout-only");
    args.retain(|a| a != "--layout-only");
    let Some((serial, rest)) = args.split_first() else {
        eprintln!("usage: dfu_segments [--layout-only] <usb-serial> [<address>=<file> ...]");
        return ExitCode::from(2);
    };
    let segments = match rest
        .iter()
        .map(|a| parse_segment(a))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(segments) => segments,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    match run(serial, &segments, layout_only) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", Chain::new(&e));
            ExitCode::FAILURE
        }
    }
}
