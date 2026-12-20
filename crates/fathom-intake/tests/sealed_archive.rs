//! Sealed-archive password supply: the resolution layer.
//!
//! These tests cover the part of the capability that runs
//! before any sandbox work — entry-name validation, `pass`
//! resolution, fail-fast refusal, and the record's hygiene
//! (names of record, values nowhere). The sandboxed attempt
//! machinery itself is exercised by the primo gate of record
//! (a unit environment has no realised closure); the script
//! forms it drives are pinned by unit tests in `sandbox.rs`
//! and `passwords.rs`.

mod common;

use common::*;
use fathom_intake::json::Json;
use fathom_intake::pipeline::screen_run;
use std::fs;

/// A fake `pass`: logs its argv, prints `stdout_text`, exits
/// with `exit_code` — the `fake_gate` shape under the pass name.
fn fake_pass(
    dir: &std::path::Path,
    log: &std::path::Path,
    exit_code: i32,
    stdout_text: &str,
) -> std::path::PathBuf {
    fake_gate(dir, "pass", log, exit_code, stdout_text)
}

fn plain_decl(root: &std::path::Path) -> fathom_intake::Declaration {
    declare(
        root,
        &[("notes.txt", b" perfectly ordinary text".to_vec())],
        "corpus",
        "",
    )
}

#[test]
fn unresolvable_entry_refuses_the_run_by_name() {
    let root = temp_dir("sealed-refused-root");
    let state = temp_dir("sealed-refused-state");
    let gate_dir = temp_dir("sealed-refused-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "");
    let model = fake_gate(&gate_dir, "model_gate.py", &gate_dir.join("m.log"), 0, "");
    let pass = fake_pass(&gate_dir, &gate_dir.join("pass.log"), 1, "");
    let mut config = test_config(&state, &gguf, &model);
    config.pass_path = pass;

    let decl = plain_decl(&root);
    let entries = vec!["distributors/kimochi".to_string()];
    let err = screen_run(&config, &decl, &root, &entries)
        .err()
        .expect("an unresolvable entry refuses the run");
    assert_eq!(err.code, "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE");
    assert_eq!(
        err.details.get("entry").and_then(Json::as_str),
        Some("distributors/kimochi")
    );
    // Refused before the run directory exists: nothing retained.
    assert!(!state.join("runs").exists());
}

#[test]
fn invalid_entry_name_refuses_before_any_resolution() {
    let root = temp_dir("sealed-badname-root");
    let state = temp_dir("sealed-badname-state");
    let gate_dir = temp_dir("sealed-badname-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "");
    let model = fake_gate(&gate_dir, "model_gate.py", &gate_dir.join("m.log"), 0, "");
    // The fake pass would succeed if it were ever invoked; the
    // name contract must refuse first.
    let pass_log = gate_dir.join("pass.log");
    let pass = fake_pass(&gate_dir, &pass_log, 0, "unused\n");
    let mut config = test_config(&state, &gguf, &model);
    config.pass_path = pass;

    let decl = plain_decl(&root);
    let entries = vec!["-p".to_string()];
    let err = screen_run(&config, &decl, &root, &entries)
        .err()
        .expect("a flag-shaped entry name refuses the run");
    assert_eq!(err.code, "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE");
    assert_eq!(
        err.details.get("check").and_then(Json::as_str),
        Some("entry-name")
    );
    assert!(
        !pass_log.exists(),
        "pass must not be invoked for an invalid name"
    );
}

#[test]
fn entry_cap_refuses_the_run() {
    let root = temp_dir("sealed-cap-root");
    let state = temp_dir("sealed-cap-state");
    let gate_dir = temp_dir("sealed-cap-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "");
    let model = fake_gate(&gate_dir, "model_gate.py", &gate_dir.join("m.log"), 0, "");
    let pass = fake_pass(&gate_dir, &gate_dir.join("pass.log"), 0, "unused\n");
    let mut config = test_config(&state, &gguf, &model);
    config.pass_path = pass;

    let decl = plain_decl(&root);
    let entries: Vec<String> = (0..17).map(|i| format!("distributors/e{i}")).collect();
    let err = screen_run(&config, &decl, &root, &entries)
        .err()
        .expect("an over-cap entry list refuses the run");
    assert_eq!(err.code, "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE");
}

#[test]
fn resolved_entries_are_of_record_by_name_and_never_by_value() {
    let root = temp_dir("sealed-ok-root");
    let state = temp_dir("sealed-ok-state");
    let gate_dir = temp_dir("sealed-ok-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "");
    let model = fake_gate(&gate_dir, "model_gate.py", &gate_dir.join("m.log"), 0, "");
    let pass_log = gate_dir.join("pass.log");
    let secret_value = "test-value-9f2-not-a-real-password";
    let pass = fake_pass(&gate_dir, &pass_log, 0, &format!("{secret_value}\n"));
    let mut config = test_config(&state, &gguf, &model);
    config.pass_path = pass;

    let decl = plain_decl(&root);
    let entries = vec!["distributors/kimochi".to_string()];
    let outcome = screen_run(&config, &decl, &root, &entries).expect("the run proceeds");
    // The item is an unrouteable text file: held, not cleared —
    // the run completing at all is what this test is about.
    assert_eq!(outcome.exit_code, 1);

    let supplied = outcome
        .record
        .get("archive_passwords")
        .and_then(|p| p.get("supplied"));
    assert_eq!(supplied, Some(&Json::from(true)));
    let names = match outcome
        .record
        .get("archive_passwords")
        .and_then(|p| p.get("entries"))
    {
        Some(Json::Array(items)) => items,
        _ => panic!("entries recorded as an array"),
    };
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].as_str(), Some("distributors/kimochi"));

    // Hygiene: the resolved value appears nowhere in the
    // rendered record, and the only thing pass was ever asked
    // for is the entry name.
    let rendered = outcome.record.render();
    assert!(
        !rendered.contains(secret_value),
        "the password value must never enter the run record"
    );
    let pass_argv = fs::read_to_string(&pass_log).unwrap();
    assert!(pass_argv.contains("show distributors/kimochi"));
    assert!(!pass_argv.contains(secret_value));
}
