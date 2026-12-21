//! edi-player CLI — hand-use surface for the clean-room funscript player.
//!
//! Usage:
//!   edi-player validate <file.funscript>
//!   edi-player play <file.funscript...> --rate-ms N [--out <file>]
//!   edi-player defs <definitions.csv>
//!
//! `play` drives a RecordingSink and prints the emitted command stream as
//! `at_ms axis pos` lines. No real device is touched by this binary.

use edi_player::{Funscript, RecordingSink, ScriptSet, emit_stream, parse_definitions};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or_else(usage)?;
    match cmd.as_str() {
        "validate" => {
            let path = rest.first().ok_or_else(usage)?;
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            let script = Funscript::parse(&text).map_err(|e| format!("{path}: {e}"))?;
            println!(
                "{path}: OK — {} actions, duration {} ms, inverted={}",
                script.actions.len(),
                script.duration_ms(),
                script.inverted
            );
            Ok(())
        }
        "play" => {
            let mut rate_ms: i64 = 20;
            let mut out_path: Option<String> = None;
            let mut files: Vec<String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--rate-ms" => {
                        i += 1;
                        rate_ms = rest
                            .get(i)
                            .and_then(|v| v.parse().ok())
                            .filter(|v| *v > 0)
                            .ok_or_else(|| "--rate-ms needs a positive integer".to_string())?;
                    }
                    "--out" => {
                        i += 1;
                        out_path = Some(rest.get(i).cloned().ok_or_else(usage)?);
                    }
                    other => files.push(other.to_string()),
                }
                i += 1;
            }
            if files.is_empty() {
                return Err(usage());
            }
            let mut pairs = Vec::new();
            for f in &files {
                let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
                pairs.push((f.clone(), text));
            }
            let set = ScriptSet::from_files(pairs).map_err(|e| e.to_string())?;
            let mut sink = RecordingSink::default();
            emit_stream(&set, rate_ms, &mut sink);
            let mut out = String::new();
            for c in &sink.commands {
                out.push_str(&format!("{} {} {}\n", c.at_ms, c.axis.0, c.pos));
            }
            match out_path {
                Some(p) => std::fs::write(&p, out).map_err(|e| format!("{p}: {e}"))?,
                None => print!("{out}"),
            }
            Ok(())
        }
        "defs" => {
            let path = rest.first().ok_or_else(usage)?;
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            for d in parse_definitions(&text)? {
                println!("{}\t{}", d.name, d.file);
            }
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: edi-player validate <file.funscript> | \
     edi-player play <file.funscript...> --rate-ms N [--out <file>] | \
     edi-player defs <definitions.csv>"
        .to_string()
}
