//! selftest-core CLI — the hand surface of the protocol. Same
//! library, same verdicts as the code surface (dual-usability).
//!
//! Usage:
//!   selftest-core validate --mechanics <mechanics.json> --self-test <self-test.json> [--json]
//!   selftest-core check-selftest --self-test <self-test.json> [--json]
//!   selftest-core formats
//!
//! Exit codes: 0 = complete (every obligation/mechanic discharged),
//! 1 = open or failed items remain, 2 = parse/format error or usage.

use std::process::ExitCode;

fn arg<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn emit(report: &selftest_core::Report, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(report).expect("report serializes")
        );
    } else {
        print!("{}", selftest_core::render_text(report));
    }
    if report.complete {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    match args.first().map(|s| s.as_str()) {
        Some("formats") => {
            println!("mechanics format: {}", selftest_core::MECHANICS_FORMAT);
            println!("self-test format: {}", selftest_core::SELF_TEST_FORMAT);
            println!("report format:    {}", selftest_core::REPORT_FORMAT);
            ExitCode::from(0)
        }
        Some("check-selftest") => {
            let Some(path) = arg(&args, "--self-test") else {
                eprintln!(
                    "usage: selftest-core check-selftest --self-test <self-test.json> [--json]"
                );
                return ExitCode::from(2);
            };
            let text = match read(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            match selftest_core::parse_self_test(&text) {
                Ok(st) => emit(&selftest_core::validate_self_test(&st), json),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        Some("validate") => {
            let (Some(mpath), Some(spath)) = (arg(&args, "--mechanics"), arg(&args, "--self-test"))
            else {
                eprintln!("usage: selftest-core validate --mechanics <mechanics.json> --self-test <self-test.json> [--json]");
                return ExitCode::from(2);
            };
            let (mtext, stext) = match (read(mpath), read(spath)) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let parsed = selftest_core::parse_mechanics(&mtext)
                .and_then(|m| selftest_core::parse_self_test(&stext).map(|s| (m, s)));
            match parsed {
                Ok((m, s)) => emit(&selftest_core::validate(&m, &s), json),
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("usage: selftest-core <validate|check-selftest|formats> ...");
            ExitCode::from(2)
        }
    }
}
