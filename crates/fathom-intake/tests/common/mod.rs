//! Shared fixtures for the integration tests: temp dirs, fake
//! gates of record, and declaration construction over real files.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fathom_intake::Declaration;
use fathom_intake::config::Config;
use fathom_intake::decl::build_declaration;
use fathom_intake::json::Json;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fathom-intake-test-{}-{}-{}",
        label,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write a fake gate-of-record shell script that logs its argv to
/// `log` and exits with `exit_code`, printing `stdout_text`.
pub fn fake_gate(dir: &Path, name: &str, log: &Path, exit_code: i32, stdout_text: &str) -> PathBuf {
    let script = dir.join(name);
    let body = format!(
        "#!/bin/sh\necho \"$@\" >> '{}'\nprintf '%s' '{}'\nexit {}\n",
        log.display(),
        stdout_text.replace('\'', "'\\''"),
        exit_code
    );
    fs::write(&script, body).unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();
    script
}

/// A config rooted in a temp state dir, with the given fake gates.
pub fn test_config(state_dir: &Path, gguf_radar: &Path, model_gate: &Path) -> Config {
    let mut config = Config::default_with_xdg();
    config.state_dir = state_dir.to_path_buf();
    config.gguf_radar_path = gguf_radar.to_path_buf();
    config.model_gate_path = model_gate.to_path_buf();
    config
}

/// Minimal GGUF-shaped bytes: magic + version + counts. The fake
/// gates never parse it; the sniffer routes on the magic.
pub fn gguf_bytes() -> Vec<u8> {
    let mut bytes = b"GGUF".to_vec();
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes
}

/// Write `files` (name, bytes) into `root`, then build a
/// declaration over the root with the given origin.
pub fn declare(
    root: &Path,
    files: &[(&str, Vec<u8>)],
    origin_class: &str,
    origin_name: &str,
) -> Declaration {
    for (name, bytes) in files {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, bytes).unwrap();
    }
    build_declaration(
        root,
        "test-operator",
        "unix:0",
        "test-consumer",
        origin_class,
        origin_name,
    )
    .unwrap()
}

/// Find an item record by index in a run record.
pub fn item_record(run: &Json, index: usize) -> &Json {
    match run.get("items") {
        Some(Json::Array(items)) => &items[index],
        _ => panic!("run record has no items array"),
    }
}

/// All check codes recorded for an item.
pub fn check_codes(item: &Json) -> Vec<String> {
    match item.get("checks") {
        Some(Json::Array(checks)) => checks
            .iter()
            .filter_map(|c| c.get("code").and_then(Json::as_str).map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

pub fn verdict_code(item: &Json) -> Option<String> {
    item.get("verdict")
        .and_then(|v| v.get("code"))
        .and_then(Json::as_str)
        .map(str::to_string)
}
