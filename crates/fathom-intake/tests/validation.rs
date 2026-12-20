//! Validation half: the pipeline doing its ordinary job correctly.

mod common;

use common::*;
use fathom_intake::pipeline::screen_run;
use fathom_intake::verify_declaration;
use std::fs;

#[test]
fn clean_gguf_clears_through_the_gate() {
    let root = temp_dir("val-clean-root");
    let state = temp_dir("val-clean-state");
    let gate_dir = temp_dir("val-clean-gates");
    let gguf_log = gate_dir.join("gguf.log");
    let model_log = gate_dir.join("model.log");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gguf_log, 0, "CLEAN");
    let model = fake_gate(&gate_dir, "model_gate.py", &model_log, 0, "CLEAN");
    let config = test_config(&state, &gguf, &model);

    let decl = declare(
        &root,
        &[("model.gguf", gguf_bytes())],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 0);
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_CLEARED"));
    assert!(check_codes(item).iter().any(|c| c == "MODEL_GATE_CLEAN"));
    // The GGUF gate was used; the generic model gate was not.
    assert!(
        fs::read_to_string(&gguf_log)
            .unwrap()
            .contains("model.gguf")
    );
    assert!(!model_log.exists());
}

#[test]
fn safetensors_routes_to_model_gate() {
    let root = temp_dir("val-st-root");
    let state = temp_dir("val-st-state");
    let gate_dir = temp_dir("val-st-gates");
    let gguf_log = gate_dir.join("gguf.log");
    let model_log = gate_dir.join("model.log");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gguf_log, 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &model_log,
        0,
        "{\"verdict\": \"CLEAN\"}",
    );
    let config = test_config(&state, &gguf, &model);

    // safetensors: u64 header length + JSON header + payload bytes.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    bytes.extend_from_slice(&[0u8; 16]);
    let decl = declare(
        &root,
        &[("weights.safetensors", bytes)],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert!(
        fs::read_to_string(&model_log)
            .unwrap()
            .contains("weights.safetensors")
    );
    assert!(!gguf_log.exists());
}

#[test]
fn unknown_type_is_held_not_cleared() {
    let root = temp_dir("val-unknown-root");
    let state = temp_dir("val-unknown-state");
    let gate_dir = temp_dir("val-unknown-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "");
    let model = fake_gate(&gate_dir, "model_gate.py", &gate_dir.join("m.log"), 0, "");
    let config = test_config(&state, &gguf, &model);

    let decl = declare(
        &root,
        &[("notes.txt", b" perfectly ordinary text".to_vec())],
        "corpus",
        "",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 1);
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_HELD"));
    assert!(check_codes(item).iter().any(|c| c == "TYPE_UNKNOWN"));
}

#[test]
fn declaration_verification_round_trip() {
    let root = temp_dir("val-verify-root");
    let decl = declare(
        &root,
        &[("a.bin", vec![1, 2, 3]), ("sub/b.bin", vec![4, 5])],
        "corpus",
        "",
    );
    let record = verify_declaration(&decl, &root);
    assert_eq!(
        record.get("items_ok"),
        Some(&fathom_intake::json::Json::U64(2))
    );
    assert_eq!(
        record.get("items_bad"),
        Some(&fathom_intake::json::Json::U64(0))
    );
}

// ---- Extract-memory cure (2026-12-11): the run record names the
// sandbox envelope the run executed under.

#[test]
fn run_record_names_default_sandbox_memory() {
    let root = temp_dir("val-memdef-root");
    let state = temp_dir("val-memdef-state");
    let gate_dir = temp_dir("val-memdef-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &gate_dir.join("m.log"),
        0,
        "CLEAN",
    );
    let config = test_config(&state, &gguf, &model);
    let decl = declare(
        &root,
        &[("notes.txt", b"plain notes".to_vec())],
        "external",
        "someone/notes",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    let sandbox = outcome
        .record
        .get("sandbox")
        .expect("run record names the sandbox envelope");
    assert_eq!(
        sandbox.get("memory_max_bytes"),
        Some(&fathom_intake::json::Json::U64(4_294_967_296))
    );
    assert_eq!(
        sandbox.get("memory_source").and_then(|j| j.as_str()),
        Some("default")
    );
    assert_eq!(
        sandbox.get("memory_ceiling_bytes"),
        Some(&fathom_intake::json::Json::U64(17_179_869_184))
    );
}

#[test]
fn run_record_names_declared_sandbox_memory() {
    let root = temp_dir("val-memdecl-root");
    let state = temp_dir("val-memdecl-state");
    let gate_dir = temp_dir("val-memdecl-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &gate_dir.join("m.log"),
        0,
        "CLEAN",
    );
    let mut config = test_config(&state, &gguf, &model);
    config
        .apply_file("sandbox_memory_bytes = 8589934592\n")
        .unwrap();
    let decl = declare(
        &root,
        &[("notes.txt", b"plain notes".to_vec())],
        "external",
        "someone/notes",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    let sandbox = outcome
        .record
        .get("sandbox")
        .expect("run record names the sandbox envelope");
    assert_eq!(
        sandbox.get("memory_max_bytes"),
        Some(&fathom_intake::json::Json::U64(8_589_934_592))
    );
    assert_eq!(
        sandbox.get("memory_source").and_then(|j| j.as_str()),
        Some("declared")
    );
}
