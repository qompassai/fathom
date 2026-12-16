//! Standalone driver for the protected-metadata decoder,
//! used by the rung acceptance run: decode a protected
//! global-metadata.dat and write the reconstruction plus
//! its manifest. Exit code 1 with the refusal on stderr
//! when the input is not a member of the family.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: decode_protected_metadata <protected.dat> <output.dat> <manifest.json>");
        return ExitCode::from(2);
    }
    let data = match std::fs::read(&args[1]) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[1]);
            return ExitCode::FAILURE;
        }
    };
    match fathom_native::protected_metadata::decode_bytes(&data) {
        Ok(decoded) => {
            if let Err(e) = std::fs::write(&args[2], &decoded.bytes) {
                eprintln!("cannot write {}: {e}", args[2]);
                return ExitCode::FAILURE;
            }
            let manifest = serde_json::to_string_pretty(&decoded.manifest).unwrap_or_default();
            if let Err(e) = std::fs::write(&args[3], manifest) {
                eprintln!("cannot write {}: {e}", args[3]);
                return ExitCode::FAILURE;
            }
            println!("{}", decoded.manifest["output"]);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("refused: {e}");
            ExitCode::FAILURE
        }
    }
}
