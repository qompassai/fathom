//! Pipeline runner for the Check stage's mechanics-declaration
//! checker (craft-anything adoption item 3, plan row 8): the
//! standing, re-runnable form of `fathom_core::checkstage`.
//!
//! Usage: `check_stage <mechanics.json> [self-test.json]`.
//! Reads one `mechanics/1` declaration and, when presented, one
//! `self-test/1` artefact, prints the `selftest-report/1`
//! evaluation as JSON, and exits 0 when every declared mechanic
//! is discharged, 1 when any mechanic is failed or open, 2 when
//! an input is refused (malformed, wrong format, inconsistent)
//! or cannot be read.
//!
//! This is a pipeline stage, not a tool: it is not in the MCP
//! catalog and carries no tool shape. The library does the
//! checking; this runner only feeds it files and reports.

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use fathom_core::checkstage::evaluate_mechanics;
use fathom_core::limits::BEHAVIOUR_BYTES_MAX;

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("check_stage: {message}");
    ExitCode::from(2)
}

fn read_bounded(path: &Path) -> Result<String, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(BEHAVIOUR_BYTES_MAX as u64 + 1)
        .read_to_end(&mut bytes)?;
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 && args.len() != 2 {
        return fail("usage: check_stage <mechanics.json> [self-test.json]");
    }
    let mechanics = match read_bounded(Path::new(&args[0])) {
        Ok(text) => text,
        Err(error) => return fail(error),
    };
    let self_test = if args.len() == 2 {
        match read_bounded(Path::new(&args[1])) {
            Ok(text) => Some(text),
            Err(error) => return fail(error),
        }
    } else {
        None
    };
    let report = match evaluate_mechanics(&mechanics, self_test.as_deref()) {
        Ok(report) => report,
        Err(error) => return fail(error),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(text) => println!("{text}"),
        Err(error) => return fail(error),
    }
    if report["complete"] == true {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    run()
}
