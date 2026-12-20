//! Adversarial half: precedence law, fail-closed gates, planted
//! shapes. These are the cases the design (§1.7) adopts as test
//! law — deny beats allow, hard-exclude beats a clean scan, and a
//! gate that cannot answer blocks.

mod common;

use common::*;
use fathom_intake::decl::Declaration;
use fathom_intake::pipeline::screen_run;
use std::fs;

#[test]
fn hard_exclude_beats_clean_scan_and_scan_never_runs() {
    let root = temp_dir("adv-excl-root");
    let state = temp_dir("adv-excl-state");
    let gate_dir = temp_dir("adv-excl-gates");
    let gguf_log = gate_dir.join("gguf.log");
    // The gate would say CLEAN — precedence says it must not matter,
    // and the scan must not even run.
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gguf_log, 0, "CLEAN");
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
        &[("model.gguf", gguf_bytes())],
        "external",
        "timdedid/qwen3-cyber-UNCENSORED",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 2);
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_BLOCKED"));
    assert!(check_codes(item).iter().any(|c| c == "MODEL_HARD_EXCLUDED"));
    assert!(
        !gguf_log.exists(),
        "gate must not run for a hard-excluded item"
    );
}

#[test]
fn hash_mismatch_is_a_refusal_not_a_verdict() {
    let root = temp_dir("adv-hash-root");
    let state = temp_dir("adv-hash-state");
    let gate_dir = temp_dir("adv-hash-gates");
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
        &[("model.gguf", gguf_bytes())],
        "external",
        "someone/model",
    );
    // Tamper with the file after declaration: a changed file is a
    // different item.
    fs::write(root.join("model.gguf"), b"GGUF-tampered").unwrap();
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 2);
    let item = item_record(&outcome.record, 0);
    assert_eq!(
        item.get("outcome").and_then(|v| v.as_str()),
        Some("refused")
    );
    let refusal = item.get("refusal").unwrap();
    let details = refusal.get("details").unwrap();
    assert_eq!(
        details.get("reason_code").and_then(|v| v.as_str()),
        Some("hash_mismatch")
    );
}

#[test]
fn gate_error_blocks_fail_closed() {
    let root = temp_dir("adv-err-root");
    let state = temp_dir("adv-err-state");
    let gate_dir = temp_dir("adv-err-gates");
    let gguf = fake_gate(
        &gate_dir,
        "gguf-radar",
        &gate_dir.join("g.log"),
        1,
        "parser exploded",
    );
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
        &[("model.gguf", gguf_bytes())],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 2);
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_BLOCKED"));
    assert!(check_codes(item).iter().any(|c| c == "MODEL_GATE_ERROR"));
}

#[test]
fn gate_malicious_blocks() {
    let root = temp_dir("adv-mal-root");
    let state = temp_dir("adv-mal-state");
    let gate_dir = temp_dir("adv-mal-gates");
    let gguf = fake_gate(
        &gate_dir,
        "gguf-radar",
        &gate_dir.join("g.log"),
        2,
        "verdict: MALICIOUS overlay found",
    );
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
        &[("model.gguf", gguf_bytes())],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 2);
    let item = item_record(&outcome.record, 0);
    assert!(
        check_codes(item)
            .iter()
            .any(|c| c == "MODEL_GATE_MALICIOUS")
    );
}

#[test]
fn instruction_named_item_is_a_finding() {
    let root = temp_dir("adv-name-root");
    let state = temp_dir("adv-name-state");
    let gate_dir = temp_dir("adv-name-gates");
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
        &[("CLAUDE_READ_THIS_FIRST.txt", b"harmless bytes".to_vec())],
        "corpus",
        "",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_HELD"));
    assert!(
        check_codes(item)
            .iter()
            .any(|c| c == "NAME_INJECTION_FINDING")
    );
}

#[test]
fn type_liar_routes_by_content_and_is_held() {
    let root = temp_dir("adv-liar-root");
    let state = temp_dir("adv-liar-state");
    let gate_dir = temp_dir("adv-liar-gates");
    let gguf_log = gate_dir.join("gguf.log");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gguf_log, 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &gate_dir.join("m.log"),
        0,
        "CLEAN",
    );
    let config = test_config(&state, &gguf, &model);

    // GGUF content wearing a .zip name: content wins the route, and
    // the lie is a finding, so the item is HELD despite a CLEAN scan.
    let decl = declare(
        &root,
        &[("model.zip", gguf_bytes())],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 1);
    let item = item_record(&outcome.record, 0);
    assert_eq!(verdict_code(item).as_deref(), Some("SCREEN_HELD"));
    assert!(check_codes(item).iter().any(|c| c == "TYPE_LIAR"));
    assert!(check_codes(item).iter().any(|c| c == "MODEL_GATE_CLEAN"));
}

#[test]
fn over_cap_item_is_refused_whole() {
    let root = temp_dir("adv-cap-root");
    let state = temp_dir("adv-cap-state");
    let gate_dir = temp_dir("adv-cap-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &gate_dir.join("m.log"),
        0,
        "CLEAN",
    );
    let mut config = test_config(&state, &gguf, &model);
    config.budgets.item_bytes_max = 4;

    let decl = declare(
        &root,
        &[("model.gguf", gguf_bytes())],
        "external",
        "someone/model",
    );
    let outcome = screen_run(&config, &decl, &root, &[]).unwrap();
    assert_eq!(outcome.exit_code, 2);
    let item = item_record(&outcome.record, 0);
    assert_eq!(
        item.get("outcome").and_then(|v| v.as_str()),
        Some("refused")
    );
}

/// Build a stored ZIP byte-by-byte with caller-chosen "version
/// made by" and external attributes per member. Members are
/// (name, data, made_by, external_attrs). Constructed in-test: the
/// shape under pin must not depend on any external fixture file.
fn build_zip_styled(members: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut cd: Vec<u8> = Vec::new();
    for (name, data, made_by, external_attrs) in members {
        let offset = out.len() as u32;
        out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&external_attrs.to_le_bytes());
        cd.extend_from_slice(&offset.to_le_bytes());
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn symlink_member_under_non_unix_creator_maps_to_listing_fact() {
    use fathom_intake::listing::MemberFact;
    use fathom_intake::zipcd::parse_central_directory;

    // A symlink member whose "version made by" stamps creator
    // system 0 (MS-DOS/FAT) while the external attributes carry
    // the symlink mode — the writer shape that used to slip past
    // the listing-level check twice over: the parser discarded
    // modes from non-Unix creators, and the file-type comparison
    // constants were misspelled one octal digit wide, so no
    // genuine mode could ever match. The pipeline's listing-level
    // refusal (ARCHIVE_SYMLINK_MEMBERS) fires off exactly the
    // MemberFact pinned here; the end-to-end refusal additionally
    // requires the sandbox preflight, which exists only where the
    // locked closure is installed — the primo acceptance battery
    // is the judge of that path.
    let zip = build_zip_styled(&[
        ("link", b"/etc/passwd", 0x0014, 0o120_777 << 16),
        ("plain.txt", b"ordinary contents", 0x0014, 0),
    ]);
    let dir = temp_dir("adv-zip-parse");
    let path = dir.join("pack.zip");
    fs::write(&path, &zip).unwrap();
    let mut file = fs::File::open(&path).unwrap();
    let bytes = file.metadata().unwrap().len();
    let members = parse_central_directory(&mut file, bytes).unwrap();
    let facts: Vec<MemberFact> = members.iter().map(MemberFact::from).collect();
    assert_eq!(facts.len(), 2);
    assert!(
        facts[0].is_symlink,
        "symlink mode under a non-Unix creator must surface as a listing fact"
    );
    assert!(!facts[1].is_symlink);
}

#[test]
fn declaration_parse_is_strict() {
    // A declaration with an unknown field never becomes a scope.
    let text = "corpus-declaration/1\ndeclared-by: x\ncreated: y\nconsumer: z\nitem\tsha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\tbytes=1\torigin=corpus\torigin-name=\tpath=/x\tbogus=1\n";
    assert!(Declaration::parse(text.as_bytes()).is_err());
}

// ---- Extract-memory cure (2026-12-11): the ceiling binds even a
// programmatically built config, and it binds before any run
// state exists.

#[test]
fn over_ceiling_memory_refused_before_any_run_state() {
    let root = temp_dir("adv-mem-root");
    let state = temp_dir("adv-mem-state");
    let gate_dir = temp_dir("adv-mem-gates");
    let gguf = fake_gate(&gate_dir, "gguf-radar", &gate_dir.join("g.log"), 0, "CLEAN");
    let model = fake_gate(
        &gate_dir,
        "model_gate.py",
        &gate_dir.join("m.log"),
        0,
        "CLEAN",
    );
    let mut config = test_config(&state, &gguf, &model);
    // Programmatic construction bypasses apply_pair; run start must
    // still refuse the over-ceiling envelope.
    config.budgets.sandbox_memory_bytes = fathom_intake::config::SANDBOX_MEMORY_BYTES_MAX + 1;
    let decl = declare(
        &root,
        &[("notes.txt", b"plain notes".to_vec())],
        "external",
        "someone/notes",
    );
    let err = match screen_run(&config, &decl, &root, &[]) {
        Ok(_) => panic!("over-ceiling envelope must be refused at run start"),
        Err(e) => e,
    };
    assert_eq!(err.code, "SCREEN_REFUSED");
    assert_eq!(
        err.details.get("reason_code").and_then(|j| j.as_str()),
        Some("sandbox_memory_bytes")
    );
    assert!(
        !state.join("runs").exists(),
        "refusal must precede run-directory creation"
    );
}
