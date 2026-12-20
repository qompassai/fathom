//! fathom-intake CLI — the by-hand surface of fathom's
//! intake module (the corpus-screening pipeline, folded into
//! fathom 2026-12-09; see the crate README).
//!
//! Exit codes (estate idiom): 0 = every item cleared; 1 = at least
//! one item HELD (none blocked/refused); 2 = at least one item
//! BLOCKED or REFUSED, or the run itself was refused.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fathom_intake::config::Config;
use fathom_intake::cue::{CueSelector, emit_cue, load_gated_line};
use fathom_intake::decl::{Declaration, build_declaration};
use fathom_intake::pipeline::{screen_run, verify_declaration};
use fathom_intake::sandbox::Sandbox;

const USAGE: &str = "\
fathom-intake — fathom's corpus-screening intake module

USAGE:
  fathom-intake declare --root DIR --out FILE [--declared-by TEXT]
                        [--consumer TEXT] [--origin-class CLASS]
                        [--origin-name TEXT]
  fathom-intake verify-declaration FILE
  fathom-intake screen --declaration FILE [--state-dir DIR]
                        [--closure-flake-dir DIR] [--config FILE]
                        [--password-entry NAME]...
  fathom-intake preflight [--closure-flake-dir DIR] [--state-dir DIR]
  fathom-intake cue --line N | --slug SLUG [--manifest FILE]
                        [--spool DIR] [--config FILE]
  fathom-intake version

A run exists only inside an operator-authored declaration
(`corpus-declaration/1`): path + sha256 per item, provenance, the
named consumer. `declare` builds one over a directory after two
independent enumerations of the root agree.

The sandbox memory bound is a declared budget: config key
`sandbox_memory_bytes` or env `FATHOM_INTAKE_SANDBOX_MEMORY_BYTES`
(bytes; default 4294967296, ceiling 17179869184 — a declaration
above the ceiling is refused before anything runs). The effective
value and its source are named in every run record.

Sealed archives: `screen --password-entry NAME` (repeatable)
names `pass` entries whose values may open password-encrypted
archives in the run. Names only ever cross this surface: values
are resolved on the host from the password store, held in
memory, staged on tmpfs, and fed to the sandboxed openers on
stdin — never in argv, a log, or the run record (which names
the entries tried). Attempts are bounded to the supplied set,
in order; a set that opens nothing yields
ARCHIVE_PASSWORD_REJECTED, and an unresolvable entry refuses
the run (ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE) before anything
runs. Without the flag, sealed archives are held unexamined,
exactly as before.

Exit codes: 0 all cleared · 1 any held · 2 any blocked/refused or
run refusal.
";

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(argv: &[String]) -> Result<Args, String> {
        let mut positional = Vec::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < argv.len() {
            let arg = &argv[i];
            if let Some(flag) = arg.strip_prefix("--") {
                // Value flags take the next argument; all flags in
                // this CLI take values.
                if i + 1 >= argv.len() {
                    return Err(format!("flag --{flag} needs a value"));
                }
                flags.push((flag.to_string(), Some(argv[i + 1].clone())));
                i += 2;
            } else {
                positional.push(arg.clone());
                i += 1;
            }
        }
        Ok(Args { positional, flags })
    }

    fn flag(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.as_deref())
    }

    /// Every occurrence of a repeatable flag, in order.
    fn flags_all(&self, name: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(k, _)| k == name)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
}

fn load_config(args: &Args) -> Result<Config, String> {
    let mut config = Config::default_with_xdg();
    let config_path = args
        .flag("config")
        .map(PathBuf::from)
        .unwrap_or_else(Config::config_file_path);
    if config_path.is_file() {
        let text = std::fs::read_to_string(&config_path)
            .map_err(|e| format!("read config {}: {e}", config_path.display()))?;
        config.apply_file(&text)?;
    }
    config.apply_env()?;
    if let Some(dir) = args.flag("state-dir") {
        config.state_dir = PathBuf::from(dir);
    }
    if let Some(dir) = args.flag("closure-flake-dir") {
        config.closure_flake_dir = PathBuf::from(dir);
    }
    Ok(config)
}

fn now_text() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn cmd_declare(args: &Args) -> Result<ExitCode, String> {
    let root = args.flag("root").ok_or("--root is required")?;
    let out = args.flag("out").ok_or("--out is required")?;
    let declared_by = args.flag("declared-by").unwrap_or("operator");
    let consumer = args.flag("consumer").unwrap_or("unspecified");
    let origin_class = args.flag("origin-class").unwrap_or("corpus");
    let origin_name = args.flag("origin-name").unwrap_or("");
    let decl = build_declaration(
        Path::new(root),
        declared_by,
        &now_text(),
        consumer,
        origin_class,
        origin_name,
    )
    .map_err(|e| e.0)?;
    let rendered = decl.render();
    std::fs::write(out, &rendered).map_err(|e| format!("write declaration {out}: {e}"))?;
    println!(
        "declaration written: {} items, sha256 {}",
        decl.items.len(),
        fathom_intake::sha256::sha256_hex(rendered.as_bytes())
    );
    Ok(ExitCode::from(0))
}

fn read_declaration(path: &str) -> Result<(Declaration, PathBuf), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read declaration {path}: {e}"))?;
    let decl = Declaration::parse(&bytes).map_err(|e| e.0)?;
    let base_dir = Path::new(path)
        .parent()
        .map(|p| {
            if p.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((decl, base_dir))
}

fn cmd_verify_declaration(args: &Args) -> Result<ExitCode, String> {
    let file = args.positional.first().ok_or("declaration file required")?;
    let (decl, base_dir) = read_declaration(file)?;
    let record = verify_declaration(&decl, &base_dir);
    println!("{}", record.render());
    let bad = record
        .get("items_bad")
        .and_then(|v| match v {
            fathom_intake::json::Json::U64(n) => Some(*n),
            _ => None,
        })
        .unwrap_or(0);
    Ok(ExitCode::from(if bad == 0 { 0 } else { 2 }))
}

fn cmd_screen(args: &Args) -> Result<ExitCode, String> {
    let file = args
        .flag("declaration")
        .ok_or("--declaration is required")?;
    let (decl, base_dir) = read_declaration(file)?;
    let config = load_config(args)?;
    let password_entries = args.flags_all("password-entry");
    match screen_run(&config, &decl, &base_dir, &password_entries) {
        Ok(outcome) => {
            if let Some(stat) = outcome.record.get("stat_card") {
                println!("{}", stat.render());
            }
            println!(
                "run record: {}",
                outcome.run_dir.join("run-record.json").display()
            );
            Ok(ExitCode::from(outcome.exit_code as u8))
        }
        Err(envelope) => {
            eprintln!("{}", envelope.to_json().render());
            Ok(ExitCode::from(2))
        }
    }
}

/// The fathom -> ardor translation cue (`fathom-translation-cue/1`):
/// gate the named manifest line, fingerprint the placed tree
/// (fathom-native, the same code the extraction census runs),
/// and emit the cue into the ardor spool. Exit 0 = emitted or
/// already emitted; 2 = a named CUE_* refusal envelope.
fn cmd_cue(args: &Args) -> Result<ExitCode, String> {
    let mut config = load_config(args)?;
    if let Some(manifest) = args.flag("manifest") {
        config.cue_manifest_path = PathBuf::from(manifest);
    }
    if let Some(spool) = args.flag("spool") {
        config.cue_spool_dir = PathBuf::from(spool);
    }
    let line = match args.flag("line") {
        Some(raw) => Some(
            raw.parse::<u64>()
                .map_err(|_| format!("--line must be a 1-based number, got {raw:?}"))?,
        ),
        None => None,
    };
    let selector = CueSelector {
        line,
        slug: args.flag("slug").map(|s| s.to_string()),
    };
    // Gate first: the gated line names the placed tree the
    // fingerprint runs over. emit_cue re-reads the manifest
    // and re-applies the whole gate at emission time.
    let gated = match load_gated_line(&config, &selector) {
        Ok(gated) => gated,
        Err(envelope) => {
            eprintln!("{}", envelope.to_json().render());
            return Ok(ExitCode::from(2));
        }
    };
    let fingerprint = fathom_native::game::engine_fingerprint(&gated.game_dir);
    let engine = fathom_intake::cue::parse_json(&fingerprint.to_string())
        .map_err(|e| format!("fingerprint projection failed: {e}"))?;
    let emitted_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match emit_cue(&config, &selector, &engine, emitted_unix) {
        Ok(receipt) => {
            println!("{}", receipt.to_json().render());
            Ok(ExitCode::from(0))
        }
        Err(envelope) => {
            eprintln!("{}", envelope.to_json().render());
            Ok(ExitCode::from(2))
        }
    }
}

fn cmd_preflight(args: &Args) -> Result<ExitCode, String> {
    let config = load_config(args)?;
    match Sandbox::preflight(&config) {
        Ok(sandbox) => {
            println!(
                "preflight OK; closure at {}",
                sandbox.closure_path().display()
            );
            Ok(ExitCode::from(0))
        }
        Err(envelope) => {
            eprintln!("{}", envelope.to_json().render());
            Ok(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    }
    let command = argv[0].as_str();
    let rest = &argv[1..];
    let result = match command {
        "declare" => Args::parse(rest).and_then(|a| cmd_declare(&a)),
        "verify-declaration" => Args::parse(rest).and_then(|a| cmd_verify_declaration(&a)),
        "screen" => Args::parse(rest).and_then(|a| cmd_screen(&a)),
        "preflight" => Args::parse(rest).and_then(|a| cmd_preflight(&a)),
        "cue" => Args::parse(rest).and_then(|a| cmd_cue(&a)),
        "version" => {
            println!("fathom-intake {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::from(0))
        }
        "help" | "--help" | "-h" => {
            print!("{USAGE}");
            Ok(ExitCode::from(0))
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}
