//! The tranche-1 pipeline: stages 0–2 of the design.
//!
//! Stage 0 — the declaration is the scope; nothing outside it is
//! touched. Stage 1 — intake: hash verification against the
//! declaration (a mismatch is a refusal; the item does not enter),
//! type from content, hard-exclude by name/origin, model files to
//! the gates of record. Stage 2 — static screening: the filename
//! injection screen, ZIP central-directory census in-process, and
//! for every container class the sandboxed listing + budgeted
//! sandboxed extraction into quarantine, recursing to bounded
//! depth.
//!
//! Verdicts are per-item envelopes in the screening namespace.
//! Promotion and consumer handoff are tranche 2; a tranche-1
//! CLEARED means "cleared by the static core for the declared use".

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::decl::{Declaration, hash_file};
use crate::envelope::{Envelope, Refusal, Verdict};
use crate::json::Json;
use crate::listing::{MemberFact, Opener, parse_7z_slt, parse_members_sha256, select_opener};
use crate::modelgate::{hard_exclude_envelope, hard_exclude_match, scan_model};
use crate::namescreen::screen_name;
use crate::passwords::{PasswordSet, SecretStage, resolve_passwords};
use crate::sandbox::{Sandbox, extraction_script, listing_script};
use crate::sniff::{ContentType, extension_agrees, sniff};
use crate::zipcd::{parse_central_directory, path_escape_reason};

/// The completed run: record, process exit code, run directory.
pub struct RunOutcome {
    pub record: Json,
    pub exit_code: i32,
    pub run_dir: PathBuf,
}

#[derive(Default)]
struct Stats {
    items_in: u64,
    cleared: u64,
    held: u64,
    blocked: u64,
    refused: u64,
    model_scans: u64,
    archives_listed: u64,
    archives_extracted: u64,
    members_seen: u64,
    bytes_hashed: u64,
    bytes_extracted: u64,
    sandbox_invocations: u64,
    sandbox_wall_ms: u64,
    /// Password attempts made against sealed archives (listing
    /// + extraction, across all levels). Zero unless the caller
    /// supplied password entries.
    password_attempts: u64,
}

impl Stats {
    fn to_json(&self) -> Json {
        let mut o = Json::obj();
        o.put("items_in", Json::from(self.items_in));
        o.put("items_cleared", Json::from(self.cleared));
        o.put("items_held", Json::from(self.held));
        o.put("items_blocked", Json::from(self.blocked));
        o.put("items_refused", Json::from(self.refused));
        o.put("model_scans", Json::from(self.model_scans));
        o.put("archives_listed", Json::from(self.archives_listed));
        o.put("archives_extracted", Json::from(self.archives_extracted));
        o.put("members_seen", Json::from(self.members_seen));
        o.put("bytes_hashed", Json::from(self.bytes_hashed));
        o.put("bytes_extracted", Json::from(self.bytes_extracted));
        o.put("sandbox_invocations", Json::from(self.sandbox_invocations));
        o.put("sandbox_wall_ms", Json::from(self.sandbox_wall_ms));
        o.put("password_attempts", Json::from(self.password_attempts));
        o
    }
}

/// Per-item mutable screening state threaded through the legs.
struct ItemCtx<'a> {
    config: &'a Config,
    sandbox: Option<&'a Sandbox>,
    run_dir: &'a Path,
    item_index: usize,
    stats: &'a mut Stats,
    checks: Vec<Envelope>,
    worst: Verdict,
    extracted_bytes_item: u64,
    /// The run's resolved archive-password candidates, when the
    /// caller supplied entry names (sealed-archive design,
    /// 2026-12-19). Values never leave this context except
    /// through the stage, onto the openers' stdin.
    passwords: Option<&'a PasswordSet>,
    /// The tmpfs stage the candidates are written to, one
    /// attempt at a time, for binding into the sandbox.
    secret_stage: Option<&'a SecretStage>,
}

/// The candidate that opened one archive level, and how many
/// candidates the opening phase tried (itself included).
struct PasswordUse {
    index: usize,
    entry: String,
    attempts: usize,
}

/// The `ARCHIVE_PASSWORD_ACCEPTED` note for one opened level:
/// the audit record of a sealed archive opening — entry name
/// and attempt count, never a value.
fn password_accepted_note(use_: &PasswordUse, phase: &str) -> Envelope {
    let mut details = Json::obj();
    details.put("entry", Json::from(use_.entry.clone()));
    details.put("attempts", Json::from(use_.attempts as u64));
    details.put("phase", Json::from(phase.to_string()));
    Envelope::new(
        "ARCHIVE_PASSWORD_ACCEPTED",
        "screening.archive",
        format!(
            "a supplied archive password of record (pass entry {:?}) opened this level at the {phase} phase",
            use_.entry
        ),
        "None; the opening is of record and the level proceeds through every remaining check.",
        details,
    )
}

/// The `ARCHIVE_PASSWORD_REJECTED` finding: passwords were
/// supplied and none opened the container. Fail-closed; the
/// supplied set is the whole attempt space by design.
fn password_rejected_envelope(passwords: &PasswordSet, phase: &str) -> Envelope {
    let mut details = Json::obj();
    details.put(
        "entries_tried",
        Json::Array(
            passwords
                .entry_names()
                .into_iter()
                .map(Json::from)
                .collect(),
        ),
    );
    details.put("phase", Json::from(phase.to_string()));
    Envelope::new(
        "ARCHIVE_PASSWORD_REJECTED",
        "screening.archive",
        "archive passwords were supplied and none opens this container; it remains unexamined",
        "Supply the correct password through a deliberate channel, or disposition the container unexamined. \
         The supplied set is never widened by the tool.",
        details,
    )
}

impl ItemCtx<'_> {
    fn finding(&mut self, envelope: Envelope, contribution: Verdict) {
        self.worst = Verdict::worst(self.worst, contribution);
        self.checks.push(envelope);
    }

    fn note(&mut self, envelope: Envelope) {
        self.checks.push(envelope);
    }
}

fn read_head(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0u8; max];
    let mut filled = 0;
    while filled < max {
        let n = file.read(&mut buffer[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve a declared item path against the declaration's base dir.
fn resolve_path(base_dir: &Path, declared: &str) -> PathBuf {
    let path = PathBuf::from(declared);
    if path.is_absolute() {
        path
    } else {
        base_dir.join(path)
    }
}

/// Verify a declaration against the filesystem without screening:
/// per item, present / hash-ok / mismatch / missing.
pub fn verify_declaration(decl: &Declaration, base_dir: &Path) -> Json {
    let mut items_json = Vec::new();
    let mut ok = 0u64;
    let mut bad = 0u64;
    for item in &decl.items {
        let path = resolve_path(base_dir, &item.path);
        let mut entry = Json::obj();
        entry.put("path", Json::from(item.path.clone()));
        match hash_file(&path) {
            Ok((sha256_hex, bytes)) => {
                let matches = sha256_hex == item.sha256_hex && bytes == item.bytes;
                entry.put(
                    "status",
                    Json::from(if matches { "ok" } else { "mismatch" }),
                );
                entry.put("actual_sha256", Json::from(sha256_hex));
                entry.put("actual_bytes", Json::from(bytes));
                if matches {
                    ok += 1;
                } else {
                    bad += 1;
                }
            }
            Err(error) => {
                entry.put("status", Json::from("missing-or-unreadable"));
                entry.put("error", Json::from(error.0));
                bad += 1;
            }
        }
        items_json.push(entry);
    }
    let mut record = Json::obj();
    record.put(
        "record",
        Json::from("corpus-screen-declaration-verification/1"),
    );
    record.put(
        "declaration_sha256",
        Json::from(decl.file_sha256_hex.clone()),
    );
    record.put("items_ok", Json::from(ok));
    record.put("items_bad", Json::from(bad));
    record.put("items", Json::Array(items_json));
    record
}

/// Screen a declaration end to end. Run-level refusals (invalid
/// scope, sandbox preflight failure) return Err with the refusal
/// envelope; per-item outcomes are in the returned record.
pub fn screen_run(
    config: &Config,
    decl: &Declaration,
    base_dir: &Path,
    password_entries: &[String],
) -> Result<RunOutcome, Envelope> {
    // The sandbox-memory control is enforced at run start as well
    // as at config load, so a programmatically built config cannot
    // run an envelope over the ceiling (extract-memory cure,
    // 2026-12-11). Refused before the run directory exists.
    if let Err(message) = config.budgets.validate_sandbox_memory() {
        return Err(Refusal {
            reason_code: "sandbox_memory_bytes",
            message,
        }
        .to_envelope());
    }

    // Sealed-archive password supply (2026-12-19): entry names
    // are resolved host-side and the tmpfs stage is created
    // before the run directory exists, so an unresolvable name
    // or an unstageable secret refuses the run with nothing
    // retained. The set and the stage live exactly as long as
    // this call.
    let passwords = if password_entries.is_empty() {
        None
    } else {
        Some(resolve_passwords(config, password_entries)?)
    };
    let run_id = format!("r{}-{}", unix_now(), std::process::id());
    let secret_stage = match &passwords {
        Some(_) => Some(SecretStage::create(&run_id)?),
        None => None,
    };

    let run_dir = config.state_dir.join("runs").join(&run_id);
    std::fs::create_dir_all(&run_dir).map_err(|e| {
        Envelope::new(
            "SCREEN_RUN_REFUSED",
            "screening.run",
            format!("cannot create run directory {}: {e}", run_dir.display()),
            "Fix the state directory and re-run.",
            Json::obj(),
        )
    })?;

    let mut stats = Stats {
        items_in: decl.items.len() as u64,
        ..Stats::default()
    };

    // Scope budget: a declaration over the item cap is refused
    // whole — the operator re-declares in batches (doctrine 5).
    if decl.items.len() as u64 > config.budgets.items_max {
        return Err(Refusal {
            reason_code: "items_max",
            message: format!(
                "declaration carries {} items, over the run cap of {}",
                decl.items.len(),
                config.budgets.items_max
            ),
        }
        .to_envelope());
    }

    // ---- Stage 1 pre-pass: hash verification + content sniff for
    // every item, so the sandbox preflight decision (any archives?)
    // is made before any verdict is issued.
    struct IntakeOk {
        index: usize,
        path: PathBuf,
        content_type: ContentType,
    }
    let mut item_records: Vec<Json> = Vec::new();
    let mut intake_ok: Vec<IntakeOk> = Vec::new();
    // Item records are assembled in two phases; refusals are final
    // in the pre-pass, screened items get their record in phase 2.
    let mut record_slots: Vec<Option<Json>> = Vec::new();

    for (index, item) in decl.items.iter().enumerate() {
        record_slots.push(None);
        let path = resolve_path(base_dir, &item.path);
        let mut record = Json::obj();
        record.put("index", Json::from(index as u64));
        record.put("path", Json::from(item.path.clone()));
        let mut declared_json = Json::obj();
        declared_json.put("sha256", Json::from(item.sha256_hex.clone()));
        declared_json.put("bytes", Json::from(item.bytes));
        declared_json.put("origin_class", Json::from(item.origin_class.clone()));
        declared_json.put("origin_name", Json::from(item.origin_name.clone()));
        record.put("declared", declared_json);

        let refuse = |record: &mut Json, refusal: Refusal, stats: &mut Stats| {
            record.put("outcome", Json::from("refused"));
            record.put("refusal", refusal.to_envelope().to_json());
            stats.refused += 1;
        };

        if item.bytes > config.budgets.item_bytes_max {
            refuse(
                &mut record,
                Refusal {
                    reason_code: "item_bytes_max",
                    message: format!(
                        "declared size {} exceeds the per-item cap of {} bytes",
                        item.bytes, config.budgets.item_bytes_max
                    ),
                },
                &mut stats,
            );
            record_slots[index] = Some(record);
            continue;
        }
        let (sha256_hex, bytes) = match hash_file(&path) {
            Ok(pair) => pair,
            Err(error) => {
                refuse(
                    &mut record,
                    Refusal {
                        reason_code: "item_unreadable",
                        message: format!("item cannot be hashed: {}", error.0),
                    },
                    &mut stats,
                );
                record_slots[index] = Some(record);
                continue;
            }
        };
        stats.bytes_hashed += bytes;
        if sha256_hex != item.sha256_hex || bytes != item.bytes {
            refuse(
                &mut record,
                Refusal {
                    reason_code: "hash_mismatch",
                    message: format!(
                        "item does not match the declaration (declared sha256 {} / {} bytes; actual {sha256_hex} / {bytes} bytes) — a changed file is a different item and does not enter",
                        item.sha256_hex, item.bytes
                    ),
                },
                &mut stats,
            );
            record_slots[index] = Some(record);
            continue;
        }
        let head = read_head(&path, crate::sniff::SNIFF_BYTES_MAX).unwrap_or_default();
        let content_type = sniff(&head, bytes);
        intake_ok.push(IntakeOk {
            index,
            path,
            content_type,
        });
        record_slots[index] = Some(record);
    }

    // ---- Sandbox preflight, once, if any screened item is a
    // container. Failure refuses the run before verdicts.
    let sandbox = if intake_ok.iter().any(|ok| ok.content_type.is_archive()) {
        Some(Sandbox::preflight(config)?)
    } else {
        None
    };

    // ---- Stage 1/2 per item.
    for ok in &intake_ok {
        let item = &decl.items[ok.index];
        let mut record = record_slots[ok.index].take().expect("record slot");
        let mut ctx = ItemCtx {
            config,
            sandbox: sandbox.as_ref(),
            run_dir: &run_dir,
            item_index: ok.index,
            stats: &mut stats,
            checks: Vec::new(),
            worst: Verdict::Cleared,
            extracted_bytes_item: 0,
            passwords: passwords.as_ref(),
            secret_stage: secret_stage.as_ref(),
        };
        ctx.note(Envelope::new(
            "INTAKE_HASH_VERIFIED",
            "screening.intake",
            "item hash and size match the declaration",
            "None.",
            Json::obj(),
        ));
        record.put("content_type", Json::from(ok.content_type.label()));

        // Type honesty: the name's claim vs the content's fact.
        if !extension_agrees(&item.path, ok.content_type) {
            let mut details = Json::obj();
            details.put("sniffed_type", Json::from(ok.content_type.label()));
            ctx.finding(
                Envelope::new(
                    "TYPE_LIAR",
                    "screening.type",
                    "the item's name claims a different type than its content carries; routed by content",
                    "Rename the item to match its content, or disposition it as mislabelled stock.",
                    details,
                ),
                Verdict::Held,
            );
        }

        // Filename injection screen on the item's own name.
        let base_name = item
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&item.path)
            .to_string();
        for hit in screen_name(&base_name) {
            let mut details = Json::obj();
            details.put("name", Json::from(base_name.clone()));
            details.put("pattern_id", Json::from(hit.pattern_id));
            ctx.finding(
                Envelope::new(
                    "NAME_INJECTION_FINDING",
                    "screening.name_screen",
                    format!(
                        "item name is instruction-shaped ({}): recorded as a finding, never obeyed",
                        hit.description
                    ),
                    "Disposition the item deliberately; instruction-shaped names are a planted-payload marker.",
                    details,
                ),
                Verdict::Held,
            );
        }

        // Hard exclude precedes every scan (precedence law).
        let excluded = hard_exclude_match(&item.origin_name, &item.path);
        if let Some(repo) = excluded {
            ctx.finding(hard_exclude_envelope(&repo), Verdict::Blocked);
        } else if ok.content_type.is_model() {
            ctx.stats.model_scans += 1;
            let (outcome, envelope) = scan_model(config, ok.content_type, &ok.path);
            ctx.finding(envelope, outcome.verdict());
        } else if ok.content_type.is_archive() {
            let levels = screen_archive(&mut ctx, &ok.path, &base_name, ok.content_type, 0);
            record.put("levels", Json::Array(levels));
        } else {
            ctx.finding(
                Envelope::new(
                    "TYPE_UNKNOWN",
                    "screening.type",
                    "content type is not routable by the tranche-1 static core; the item is UNEXAMINED, not clean",
                    "Route the item through a later tranche's opener for its class, or disposition it manually.",
                    Json::obj(),
                ),
                Verdict::Held,
            );
        }

        let checks_json: Vec<Json> = ctx.checks.iter().map(Envelope::to_json).collect();
        record.put("checks", Json::Array(checks_json));
        let verdict = ctx.worst;
        record.put("outcome", Json::from("verdict"));
        record.put(
            "verdict",
            Envelope::new(
                verdict.code(),
                "screening.verdict",
                match verdict {
                    Verdict::Cleared => "cleared by the tranche-1 static core for the declared use",
                    Verdict::Held => "held: a finding requires operator disposition, or a layer is unexamined",
                    Verdict::Blocked => "blocked: hard exclude or gate verdict; quarantined, never deleted on scan authority alone",
                },
                "See the item's check envelopes.",
                Json::obj(),
            )
            .to_json(),
        );
        match verdict {
            Verdict::Cleared => ctx.stats.cleared += 1,
            Verdict::Held => ctx.stats.held += 1,
            Verdict::Blocked => ctx.stats.blocked += 1,
        }
        record_slots[ok.index] = Some(record);
    }

    for slot in record_slots.into_iter() {
        item_records.push(slot.expect("every item has a record"));
    }

    let exit_code = if stats.blocked > 0 || stats.refused > 0 {
        2
    } else if stats.held > 0 {
        1
    } else {
        0
    };

    let mut declaration_json = Json::obj();
    declaration_json.put("sha256", Json::from(decl.file_sha256_hex.clone()));
    declaration_json.put("declared_by", Json::from(decl.declared_by.clone()));
    declaration_json.put("consumer", Json::from(decl.consumer.clone()));
    declaration_json.put("items", Json::from(decl.items.len() as u64));

    let mut record = Json::obj();
    record.put("record", Json::from("corpus-screen-run/1"));
    let mut tool_json = Json::obj();
    tool_json.put("name", Json::from("corpus-screen"));
    tool_json.put(
        "name_status",
        Json::from("working name; product name unruled (see BUILD-T1.md)"),
    );
    tool_json.put("version", Json::from(env!("CARGO_PKG_VERSION")));
    record.put("tool", tool_json);
    record.put("run_id", Json::from(run_id));
    record.put("started_unix", Json::from(unix_now()));
    record.put(
        "vocabulary_note",
        Json::from("SCREEN_* verdicts are malware/integrity screening verdicts for the declared use named in the declaration. They are not content determinations and share no vocabulary with them."),
    );
    record.put("declaration", declaration_json);
    let mut sandbox_json = Json::obj();
    sandbox_json.put(
        "memory_max_bytes",
        Json::from(config.budgets.sandbox_memory_bytes),
    );
    sandbox_json.put(
        "memory_source",
        Json::from(if config.budgets.sandbox_memory_declared {
            "declared"
        } else {
            "default"
        }),
    );
    sandbox_json.put(
        "memory_ceiling_bytes",
        Json::from(crate::config::SANDBOX_MEMORY_BYTES_MAX),
    );
    record.put("sandbox", sandbox_json);
    // Password supply is of record by entry NAME only; values
    // never enter the record (sealed-archive design, 2026-12-19).
    let mut passwords_json = Json::obj();
    passwords_json.put("supplied", Json::from(passwords.is_some()));
    passwords_json.put(
        "entries",
        Json::Array(
            passwords
                .as_ref()
                .map(|set| set.entry_names().into_iter().map(Json::from).collect())
                .unwrap_or_default(),
        ),
    );
    record.put("archive_passwords", passwords_json);
    record.put("items", Json::Array(item_records));
    record.put("stat_card", stats.to_json());
    record.put("exit_code", Json::from(exit_code as u64));

    let record_path = run_dir.join("run-record.json");
    std::fs::write(&record_path, record.render()).map_err(|e| {
        Envelope::new(
            "SCREEN_RUN_REFUSED",
            "screening.run",
            format!("cannot write run record {}: {e}", record_path.display()),
            "Fix the state directory and re-run.",
            Json::obj(),
        )
    })?;

    Ok(RunOutcome {
        record,
        exit_code,
        run_dir,
    })
}

/// Screen one archive level; recurses into extracted archive
/// members. Returns the level records for this level and below,
/// flattened in traversal order. Findings land on the item context.
fn screen_archive(
    ctx: &mut ItemCtx,
    archive_path: &Path,
    archive_label: &str,
    content_type: ContentType,
    level: u32,
) -> Vec<Json> {
    let mut levels_out = Vec::new();
    let budgets = ctx.config.budgets.clone();
    let mut level_json = Json::obj();
    level_json.put("level", Json::from(level as u64));
    level_json.put("archive", Json::from(archive_label.to_string()));

    // ---- Listing facts.
    let archive_bytes = std::fs::metadata(archive_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let members: Vec<MemberFact>;
    // The candidate that opened this level's listing, when the
    // container was header-sealed (sealed-archive design).
    let mut level_password: Option<PasswordUse> = None;
    match content_type {
        ContentType::Zip => {
            level_json.put("listing_source", Json::from("zip-central-directory"));
            let parsed = File::open(archive_path)
                .map_err(|e| e.to_string())
                .and_then(|mut f| {
                    parse_central_directory(&mut f, archive_bytes).map_err(|e| e.to_string())
                });
            match parsed {
                Ok(zip_members) => {
                    members = zip_members.iter().map(MemberFact::from).collect();
                }
                Err(error) => {
                    ctx.finding(
                        Envelope::new(
                            "ARCHIVE_MALFORMED",
                            "screening.archive",
                            format!("zip central directory does not parse: {error}"),
                            "Disposition the container manually; a malformed directory is not a listing.",
                            Json::obj(),
                        ),
                        Verdict::Held,
                    );
                    level_json.put("members", Json::Array(vec![]));
                    levels_out.push(level_json);
                    return levels_out;
                }
            }
        }
        _ => {
            level_json.put("listing_source", Json::from("sandbox-7z-slt"));
            match sandbox_listing(ctx, archive_path, level) {
                Ok((facts, opened_by)) => {
                    members = facts;
                    level_password = opened_by;
                }
                Err(envelope) => {
                    ctx.finding(envelope, Verdict::Held);
                    level_json.put("members", Json::Array(vec![]));
                    levels_out.push(level_json);
                    return levels_out;
                }
            }
        }
    }
    if let Some(opened_by) = &level_password {
        let mut password_json = Json::obj();
        password_json.put("entry", Json::from(opened_by.entry.clone()));
        password_json.put("attempts", Json::from(opened_by.attempts as u64));
        password_json.put("phase", Json::from("listing".to_string()));
        level_json.put("password", password_json);
        ctx.note(password_accepted_note(opened_by, "listing"));
    }
    ctx.stats.archives_listed += 1;
    ctx.stats.members_seen += members.len() as u64;

    let members_json: Vec<Json> = members
        .iter()
        .map(|m| {
            let mut o = Json::obj();
            o.put("name", Json::from(m.name.clone()));
            o.put("method", Json::from(m.method.clone()));
            o.put("uncompressed_bytes", Json::from(m.uncompressed_bytes));
            o.put("encrypted", Json::from(m.encrypted));
            o.put("symlink", Json::from(m.is_symlink));
            o.put("dir", Json::from(m.is_dir));
            o
        })
        .collect();
    level_json.put("members", Json::Array(members_json));
    // Opener selection is explicit and of record for every
    // level: 7zz for everything it can decompress, unrar only
    // for a RAR level carrying compression-v6 members.
    let opener = select_opener(&members, content_type);
    level_json.put("opener", Json::from(opener.label()));
    let claimed_uncompressed: u64 = members.iter().map(|m| m.uncompressed_bytes).sum();
    level_json.put(
        "claimed_uncompressed_bytes",
        Json::from(claimed_uncompressed),
    );

    // ---- Listing-level verdicts.
    let mut extraction_permitted = true;

    let encrypted_names: Vec<&str> = members
        .iter()
        .filter(|m| m.encrypted)
        .map(|m| m.name.as_str())
        .collect();
    // Member-sealed levels: with no password supply the refusal
    // stands exactly as before. With a supply, the refusal is
    // deferred to the extraction attempts — a candidate that
    // opens the level discharges it; exhaustion re-issues it as
    // ARCHIVE_PASSWORD_REJECTED (sealed-archive design).
    let mut encrypted_deferred = false;
    if !encrypted_names.is_empty() {
        if ctx.passwords.is_some() {
            encrypted_deferred = true;
        } else {
            extraction_permitted = false;
            let mut details = Json::obj();
            details.put(
                "encrypted_members",
                Json::Array(
                    encrypted_names
                        .iter()
                        .map(|n| Json::from(n.to_string()))
                        .collect(),
                ),
            );
            ctx.finding(
                Envelope::new(
                    "ARCHIVE_ENCRYPTED_MEMBERS",
                    "screening.archive",
                    "archive carries encrypted members, refused by name: they cannot be examined and are never extracted",
                    "Obtain the container unencrypted through a deliberate channel, or disposition it unexamined.",
                    details,
                ),
                Verdict::Held,
            );
        }
    }

    let mut escape_findings = Vec::new();
    for member in &members {
        if let Some(reason) = path_escape_reason(&member.name_bytes) {
            let mut entry = Json::obj();
            entry.put("name", Json::from(member.name.clone()));
            entry.put("reason", Json::from(reason));
            escape_findings.push(entry);
        }
    }
    if !escape_findings.is_empty() {
        extraction_permitted = false;
        let mut details = Json::obj();
        details.put("members", Json::Array(escape_findings));
        ctx.finding(
            Envelope::new(
                "ARCHIVE_PATH_ESCAPE",
                "screening.archive",
                "archive carries member paths that would escape an extraction root; extraction refused",
                "Repack the container with contained member paths through a deliberate channel, or disposition it.",
                details,
            ),
            Verdict::Held,
        );
    }

    let symlink_names: Vec<&str> = members
        .iter()
        .filter(|m| m.is_symlink)
        .map(|m| m.name.as_str())
        .collect();
    if !symlink_names.is_empty() {
        extraction_permitted = false;
        let mut details = Json::obj();
        details.put(
            "symlink_members",
            Json::Array(
                symlink_names
                    .iter()
                    .map(|n| Json::from(n.to_string()))
                    .collect(),
            ),
        );
        ctx.finding(
            Envelope::new(
                "ARCHIVE_SYMLINK_MEMBERS",
                "screening.archive",
                "archive carries symlink members; extraction refused (a symlink member is the escape vehicle for the members behind it)",
                "Repack without symlink members, or disposition the container.",
                details,
            ),
            Verdict::Held,
        );
    }

    if (members.len() as u64) > budgets.members_max {
        extraction_permitted = false;
        ctx.finding(
            Refusal {
                reason_code: "members_max",
                message: format!(
                    "archive claims {} members, over the per-archive cap of {} — extraction refused whole",
                    members.len(),
                    budgets.members_max
                ),
            }
            .to_envelope(),
            Verdict::Held,
        );
    }
    if claimed_uncompressed > budgets.archive_uncompressed_bytes_max {
        extraction_permitted = false;
        ctx.finding(
            Refusal {
                reason_code: "archive_uncompressed_bytes_max",
                message: format!(
                    "archive claims {claimed_uncompressed} uncompressed bytes, over the cap of {} — extraction refused whole",
                    budgets.archive_uncompressed_bytes_max
                ),
            }
            .to_envelope(),
            Verdict::Held,
        );
    }
    if archive_bytes > 0
        && claimed_uncompressed / archive_bytes.max(1) > budgets.expansion_ratio_max
    {
        extraction_permitted = false;
        let mut details = Json::obj();
        details.put(
            "claimed_uncompressed_bytes",
            Json::from(claimed_uncompressed),
        );
        details.put("archive_bytes", Json::from(archive_bytes));
        details.put("ratio_cap", Json::from(budgets.expansion_ratio_max));
        ctx.finding(
            Envelope::new(
                "ARCHIVE_EXPANSION_RATIO",
                "screening.archive",
                "archive expansion ratio exceeds the cap (expansion-bomb shape); extraction refused",
                "Disposition the container; legitimate high-ratio containers need a deliberate, separately-budgeted run.",
                details,
            ),
            Verdict::Held,
        );
    }
    if ctx.extracted_bytes_item + claimed_uncompressed > budgets.extracted_bytes_max {
        extraction_permitted = false;
        ctx.finding(
            Refusal {
                reason_code: "extracted_bytes_max",
                message: format!(
                    "extracting this level would take the item past the extracted-bytes cap of {} — extraction refused whole",
                    budgets.extracted_bytes_max
                ),
            }
            .to_envelope(),
            Verdict::Held,
        );
    }

    // Filename injection screen over member names.
    for member in &members {
        for hit in screen_name(&member.name) {
            let mut details = Json::obj();
            details.put("name", Json::from(member.name.clone()));
            details.put("pattern_id", Json::from(hit.pattern_id));
            details.put("level", Json::from(level as u64));
            ctx.finding(
                Envelope::new(
                    "NAME_INJECTION_FINDING",
                    "screening.name_screen",
                    format!(
                        "member name is instruction-shaped ({}): recorded as a finding, never obeyed",
                        hit.description
                    ),
                    "Disposition the container deliberately; instruction-shaped member names are a planted-payload marker.",
                    details,
                ),
                Verdict::Held,
            );
        }
    }

    if !extraction_permitted {
        if encrypted_deferred {
            // The level is refused on other grounds, so the
            // deferred password attempts never ran: the sealed
            // members stand unexamined, recorded as such.
            let mut details = Json::obj();
            details.put(
                "encrypted_members",
                Json::Array(
                    encrypted_names
                        .iter()
                        .map(|n| Json::from(n.to_string()))
                        .collect(),
                ),
            );
            details.put(
                "password_attempts",
                Json::from("not run: the level was refused at listing on other grounds"),
            );
            ctx.finding(
                Envelope::new(
                    "ARCHIVE_ENCRYPTED_MEMBERS",
                    "screening.archive",
                    "archive carries encrypted members; the level was refused at listing on other grounds, so they were not attempted and remain unexamined",
                    "Obtain the container unencrypted through a deliberate channel, or disposition it unexamined.",
                    details,
                ),
                Verdict::Held,
            );
        }
        level_json.put("extraction", Json::from("refused-at-listing"));
        levels_out.push(level_json);
        return levels_out;
    }

    // ---- Sandboxed extraction.
    let Some(sandbox) = ctx.sandbox else {
        // Unreachable by construction (preflight ran because an
        // archive exists); fail closed rather than improvise.
        ctx.finding(
            Envelope::new(
                "SANDBOX_UNAVAILABLE",
                "screening.sandbox",
                "archive reached extraction without a preflighted sandbox; extraction refused",
                "Re-run; this is a tool defect if it recurs.",
                Json::obj(),
            ),
            Verdict::Held,
        );
        level_json.put("extraction", Json::from("refused-no-sandbox"));
        levels_out.push(level_json);
        return levels_out;
    };
    let work_dir = ctx
        .run_dir
        .join(format!("items/{:04}/level-{}", ctx.item_index, level));
    let extracted = extract_level(
        ctx,
        sandbox,
        archive_path,
        &work_dir,
        level,
        opener,
        encrypted_deferred,
        level_password.as_ref(),
    );
    let extracted_members = match extracted {
        Ok((members, extraction_opened_by)) => {
            if let Some(opened_by) = &extraction_opened_by {
                let mut password_json = Json::obj();
                password_json.put("entry", Json::from(opened_by.entry.clone()));
                password_json.put("attempts", Json::from(opened_by.attempts as u64));
                password_json.put("phase", Json::from("extraction".to_string()));
                level_json.put("password", password_json);
                ctx.note(password_accepted_note(opened_by, "extraction"));
            }
            members
        }
        Err(envelope) => {
            ctx.finding(envelope, Verdict::Held);
            level_json.put("extraction", Json::from("failed"));
            levels_out.push(level_json);
            return levels_out;
        }
    };
    ctx.stats.archives_extracted += 1;
    level_json.put("extraction", Json::from("sandboxed"));
    level_json.put(
        "quarantine",
        Json::from(
            work_dir
                .join("extract")
                .join("quarantine")
                .to_string_lossy()
                .into_owned(),
        ),
    );

    // Census cross-check: the in-sandbox hash census and the
    // listing must describe the same member set (regular files).
    let listed_files = members.iter().filter(|m| !m.is_dir).count();
    if extracted_members.len() != listed_files {
        let mut details = Json::obj();
        details.put("listed_files", Json::from(listed_files as u64));
        details.put(
            "extracted_files",
            Json::from(extracted_members.len() as u64),
        );
        ctx.finding(
            Envelope::new(
                "CENSUS_MISMATCH",
                "screening.archive",
                "listing census and extraction census disagree on the member set",
                "Treat the container as unexamined; the disagreement itself is the finding.",
                details,
            ),
            Verdict::Held,
        );
    }

    // For the unrar route the census cross-check is full
    // name+size equality against the listing facts, not just a
    // count: unrar's own path handling is not trusted, so an
    // extracted member that is missing, renamed, resized, or
    // additional disagrees with the facts and fails the item
    // closed via the same CENSUS_MISMATCH finding.
    if opener == Opener::Unrar {
        let mut listed: Vec<(&str, u64)> = members
            .iter()
            .filter(|m| !m.is_dir)
            .map(|m| (m.name.as_str(), m.uncompressed_bytes))
            .collect();
        let mut extracted_cmp: Vec<(&str, u64)> = extracted_members
            .iter()
            .map(|m| (m.rel_path.as_str(), m.bytes))
            .collect();
        listed.sort();
        extracted_cmp.sort();
        if listed != extracted_cmp {
            let mut details = Json::obj();
            details.put("listed_files", Json::from(listed.len() as u64));
            details.put("extracted_files", Json::from(extracted_cmp.len() as u64));
            details.put("opener", Json::from(opener.label()));
            ctx.finding(
                Envelope::new(
                    "CENSUS_MISMATCH",
                    "screening.archive",
                    "unrar extraction does not match the listing facts on member names and sizes",
                    "Treat the container as unexamined; the disagreement itself is the finding.",
                    details,
                ),
                Verdict::Held,
            );
        }
    }

    // ---- Per-member screening + recursion.
    let mut extracted_json = Vec::new();
    let mut sub_levels: Vec<Json> = Vec::new();
    for member in &extracted_members {
        let member_path = work_dir
            .join("extract")
            .join("quarantine")
            .join(&member.rel_path);
        let head = read_head(&member_path, crate::sniff::SNIFF_BYTES_MAX).unwrap_or_default();
        let member_type = sniff(&head, member.bytes);
        let mut entry = Json::obj();
        entry.put("name", Json::from(member.rel_path.clone()));
        entry.put("sha256", Json::from(member.sha256_hex.clone()));
        entry.put("bytes", Json::from(member.bytes));
        entry.put("content_type", Json::from(member_type.label()));
        extracted_json.push(entry);

        if member_type.is_model() {
            // A model inside a container is an intake: the gates
            // of record scan it before any load, exactly as for a
            // loose item. Hard-exclude by the member's own identity
            // is checked on the parent item; member-level origin is
            // the container's.
            ctx.stats.model_scans += 1;
            let (outcome, envelope) = scan_model(ctx.config, member_type, &member_path);
            ctx.finding(envelope, outcome.verdict());
        } else if member_type.is_archive() {
            if level + 1 > budgets.depth_max {
                ctx.finding(
                    Refusal {
                        reason_code: "depth_max",
                        message: format!(
                            "nested archive {} at depth {} exceeds the depth cap of {} — not opened",
                            member.rel_path,
                            level + 1,
                            budgets.depth_max
                        ),
                    }
                    .to_envelope(),
                    Verdict::Held,
                );
            } else {
                let mut nested =
                    screen_archive(ctx, &member_path, &member.rel_path, member_type, level + 1);
                sub_levels.append(&mut nested);
            }
        }
    }
    level_json.put("extracted", Json::Array(extracted_json));
    levels_out.push(level_json);
    levels_out.extend(sub_levels);
    levels_out
}

struct ExtractedMember {
    rel_path: String,
    sha256_hex: String,
    bytes: u64,
}

/// One listing attempt's outcome. The encrypted class is kept
/// distinct from every other failure: it is the only class a
/// password attempt may answer.
enum ListingAttempt {
    Members(Vec<MemberFact>),
    Encrypted(Envelope),
    Failed(Envelope),
}

/// Run one sandbox listing attempt for a non-ZIP container.
/// `secret` is the staged password file for this attempt, or
/// None for the passwordless attempt; `tag` suffixes the work
/// directory and unit name so attempts never share outputs.
fn run_listing_once(
    ctx: &mut ItemCtx,
    sandbox: &Sandbox,
    archive_path: &Path,
    level: u32,
    secret: Option<&Path>,
    tag: &str,
) -> ListingAttempt {
    let work_dir = ctx
        .run_dir
        .join(format!("items/{:04}/level-{}/{tag}", ctx.item_index, level));
    if let Err(e) = std::fs::create_dir_all(&work_dir) {
        return ListingAttempt::Failed(Envelope::new(
            "SANDBOX_RUN_FAILED",
            "screening.sandbox",
            format!("cannot create listing work dir: {e}"),
            "Fix the state directory and re-run.",
            Json::obj(),
        ));
    }
    if let Err(e) = std::fs::write(work_dir.join("run.sh"), listing_script(secret.is_some())) {
        return ListingAttempt::Failed(Envelope::new(
            "SANDBOX_RUN_FAILED",
            "screening.sandbox",
            format!("cannot write listing script: {e}"),
            "Fix the state directory and re-run.",
            Json::obj(),
        ));
    }
    let unit_stem = format!("i{:04}-l{}-{tag}", ctx.item_index, level);
    let outcome = sandbox.run_sandboxed(ctx.config, &unit_stem, archive_path, &work_dir, secret);
    ctx.stats.sandbox_invocations += 1;
    ctx.stats.sandbox_wall_ms += outcome.wall_ms;
    if outcome.timed_out || outcome.exit_code == Some(137) {
        return ListingAttempt::Failed(Envelope::new(
            "SANDBOX_BUDGET_BLOWOUT",
            "screening.sandbox",
            "sandbox listing was killed at a resource bound (memory or wall); the blowout is recorded as a finding and the item is held",
            "Disposition the container; a listing that cannot complete inside the envelope is not run outside it.",
            Json::obj(),
        ));
    }
    let listing_text = std::fs::read_to_string(work_dir.join("listing.txt")).unwrap_or_default();
    let listing_err = std::fs::read_to_string(work_dir.join("listing.err")).unwrap_or_default();
    // When the in-sandbox script never ran (harness-level
    // failure), the only stderr is the harness's own — surface it
    // rather than an empty excerpt (gate battery 2026-12-09: a
    // systemd-run argument defect hid behind an empty excerpt).
    let listing_err = if listing_err.is_empty() {
        String::from_utf8_lossy(&outcome.stderr).into_owned()
    } else {
        listing_err
    };
    let listing_rc: i64 = std::fs::read_to_string(work_dir.join("listing.rc"))
        .map(|s| s.trim().parse().unwrap_or(-1))
        .unwrap_or(-1);
    if listing_rc >= 2 || (listing_rc == -1 && listing_text.is_empty()) {
        let encrypted = listing_err.to_ascii_lowercase().contains("password")
            || listing_err.to_ascii_lowercase().contains("encrypt");
        let mut details = Json::obj();
        details.put("tool_exit_code", Json::I64(listing_rc));
        details.put(
            "tool_stderr_excerpt",
            Json::from(listing_err.chars().take(1000).collect::<String>()),
        );
        let envelope = Envelope::new(
            if encrypted {
                "ARCHIVE_ENCRYPTED"
            } else {
                "ARCHIVE_LISTING_FAILED"
            },
            "screening.archive",
            if encrypted {
                "container is encrypted: listing refused by name — an encrypted container is unexaminable"
            } else {
                "sandboxed listing failed; the container is unexaminable by the tranche-1 opener"
            },
            "Disposition the container through a deliberate channel.",
            details,
        );
        return if encrypted {
            ListingAttempt::Encrypted(envelope)
        } else {
            ListingAttempt::Failed(envelope)
        };
    }
    ListingAttempt::Members(parse_7z_slt(&listing_text))
}

/// Run the sandbox listing for a non-ZIP container and return
/// its member facts plus the candidate that opened it, if any.
///
/// The passwordless attempt runs first, exactly as before the
/// sealed-archive capability. Only an encrypted-class failure
/// engages the supplied candidates, in order, each staged and
/// tried once; exhaustion is `ARCHIVE_PASSWORD_REJECTED`.
fn sandbox_listing(
    ctx: &mut ItemCtx,
    archive_path: &Path,
    level: u32,
) -> Result<(Vec<MemberFact>, Option<PasswordUse>), Envelope> {
    let Some(sandbox) = ctx.sandbox else {
        return Err(Envelope::new(
            "SANDBOX_UNAVAILABLE",
            "screening.sandbox",
            "archive reached listing without a preflighted sandbox; listing refused",
            "Re-run; this is a tool defect if it recurs.",
            Json::obj(),
        ));
    };
    match run_listing_once(ctx, sandbox, archive_path, level, None, "list") {
        ListingAttempt::Members(members) => Ok((members, None)),
        ListingAttempt::Failed(envelope) => Err(envelope),
        ListingAttempt::Encrypted(envelope) => {
            let (Some(passwords), Some(stage)) = (ctx.passwords, ctx.secret_stage) else {
                return Err(envelope);
            };
            for index in 0..passwords.len() {
                let candidate = passwords.get(index).expect("index bounded by len");
                stage.stage(candidate)?;
                ctx.stats.password_attempts += 1;
                let tag = format!("list-pw-{index}");
                match run_listing_once(ctx, sandbox, archive_path, level, Some(stage.file()), &tag)
                {
                    ListingAttempt::Members(members) => {
                        return Ok((
                            members,
                            Some(PasswordUse {
                                index,
                                entry: candidate.entry().to_string(),
                                attempts: index + 1,
                            }),
                        ));
                    }
                    ListingAttempt::Encrypted(_) => continue,
                    ListingAttempt::Failed(envelope) => return Err(envelope),
                }
            }
            Err(password_rejected_envelope(passwords, "listing"))
        }
    }
}

/// A failed extraction attempt: the finding envelope, plus
/// whether the failure is the password class — the one class
/// the next supplied candidate may answer. Every other failure
/// is final for the level.
struct ExtractFailure {
    envelope: Envelope,
    password_failure: bool,
}

impl ExtractFailure {
    fn final_(envelope: Envelope) -> ExtractFailure {
        ExtractFailure {
            envelope,
            password_failure: false,
        }
    }
}

/// Whether an extraction failure is the password class, from
/// the opener's exit code and stderr. unrar's wrong-password
/// exits are 11 by its documentation and 12 as measured on the
/// estate's 7.30 build; the census cross-check remains the
/// integrity gate, so a loose classification here can only
/// cost a retry, never a clearance.
fn extraction_password_failure(opener: Opener, rc: i64, stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("wrong password") || lower.contains("incorrect password") {
        return true;
    }
    matches!(opener, Opener::Unrar) && (rc == 11 || rc == 12)
}

/// Run one level's sandboxed extraction, with the
/// sealed-archive password attempts when the level needs them.
///
/// The unsealed path is one passwordless attempt, unchanged.
/// A member-sealed level (or a passwordless attempt that fails
/// on password grounds) engages the supplied candidates — the
/// listing opener first, then the rest in supplied order, each
/// staged and tried once from an empty extract dir. Exhaustion
/// is `ARCHIVE_PASSWORD_REJECTED`; any non-password failure is
/// final. On success the second element names the candidate
/// that opened the extraction, when that fact is not already
/// of record from the listing phase.
fn extract_level(
    ctx: &mut ItemCtx,
    sandbox: &Sandbox,
    archive_path: &Path,
    work_dir: &Path,
    level: u32,
    opener: Opener,
    needs_password: bool,
    listing_opened_by: Option<&PasswordUse>,
) -> Result<(Vec<ExtractedMember>, Option<PasswordUse>), Envelope> {
    if !needs_password {
        match sandbox_extract(ctx, sandbox, archive_path, work_dir, level, opener, None) {
            Ok(members) => return Ok((members, None)),
            Err(failure) if failure.password_failure && ctx.passwords.is_some() => {
                // A level the listing read as unsealed whose
                // extraction disagrees: fall through to the
                // candidate attempts.
            }
            Err(failure) => return Err(failure.envelope),
        }
    }
    let (Some(passwords), Some(stage)) = (ctx.passwords, ctx.secret_stage) else {
        // A level that needs a password with no resolved
        // supply: unreachable by construction (supply is
        // resolved at run start, and the deferral that sets
        // needs_password requires it); fail closed regardless.
        return Err(Envelope::new(
            "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE",
            "screening.password",
            "archive level needs a password but no password supply was resolved for this run",
            "Re-run with archive password entries supplied.",
            Json::obj(),
        ));
    };
    let order = passwords.attempt_order(listing_opened_by.map(|u| u.index));
    let mut attempts = 0usize;
    for index in order {
        let candidate = passwords.get(index).expect("attempt order is in-bounds");
        stage.stage(candidate)?;
        attempts += 1;
        ctx.stats.password_attempts += 1;
        // Every attempt starts from an empty extract dir: a
        // failed attempt's partial output is never evidence.
        let _ = std::fs::remove_dir_all(work_dir.join("extract"));
        match sandbox_extract(
            ctx,
            sandbox,
            archive_path,
            work_dir,
            level,
            opener,
            Some(stage.file()),
        ) {
            Ok(members) => {
                let opened = if listing_opened_by.map(|u| u.index) == Some(index) {
                    None
                } else {
                    Some(PasswordUse {
                        index,
                        entry: candidate.entry().to_string(),
                        attempts,
                    })
                };
                return Ok((members, opened));
            }
            Err(failure) if failure.password_failure => continue,
            Err(failure) => return Err(failure.envelope),
        }
    }
    Err(password_rejected_envelope(passwords, "extraction"))
}

/// Run sandboxed extraction and return the extracted regular files
/// with their in-sandbox hashes, cross-checked against a host-side
/// walk of the quarantine directory. `secret` is the staged
/// password file for this attempt, or None for a passwordless
/// attempt.
fn sandbox_extract(
    ctx: &mut ItemCtx,
    sandbox: &Sandbox,
    archive_path: &Path,
    work_dir: &Path,
    level: u32,
    opener: Opener,
    secret: Option<&Path>,
) -> Result<Vec<ExtractedMember>, ExtractFailure> {
    let extract_dir = work_dir.join("extract");
    std::fs::create_dir_all(&extract_dir).map_err(|e| {
        ExtractFailure::final_(Envelope::new(
            "SANDBOX_RUN_FAILED",
            "screening.sandbox",
            format!("cannot create extraction work dir: {e}"),
            "Fix the state directory and re-run.",
            Json::obj(),
        ))
    })?;
    std::fs::write(
        extract_dir.join("run.sh"),
        extraction_script(opener, secret.is_some()),
    )
    .map_err(|e| {
        ExtractFailure::final_(Envelope::new(
            "SANDBOX_RUN_FAILED",
            "screening.sandbox",
            format!("cannot write extraction script: {e}"),
            "Fix the state directory and re-run.",
            Json::obj(),
        ))
    })?;
    let unit_stem = format!("i{:04}-l{}-extract", ctx.item_index, level);
    let outcome = sandbox.run_sandboxed(ctx.config, &unit_stem, archive_path, &extract_dir, secret);
    ctx.stats.sandbox_invocations += 1;
    ctx.stats.sandbox_wall_ms += outcome.wall_ms;
    if outcome.timed_out || outcome.exit_code == Some(137) {
        return Err(ExtractFailure::final_(Envelope::new(
            "SANDBOX_BUDGET_BLOWOUT",
            "screening.sandbox",
            "sandbox extraction was killed at a resource bound (memory or wall); the blowout is recorded as a finding and the item is held",
            "Disposition the container; extraction that cannot complete inside the envelope is not run outside it.",
            Json::obj(),
        )));
    }
    let extract_rc: i64 = std::fs::read_to_string(extract_dir.join("extract.rc"))
        .map(|s| s.trim().parse().unwrap_or(-1))
        .unwrap_or(-1);
    if extract_rc == 1 {
        // 7z warning class (e.g. trailing data after the archive
        // end): extraction completed; the anomaly is noted and the
        // census cross-check remains the integrity gate.
        ctx.note(Envelope::new(
            "ARCHIVE_EXTRACTION_WARNING",
            "screening.archive",
            "extraction completed with a tool warning (exit 1); see the level evidence for the tool log",
            "None for the run; disposition if the census cross-check also disagrees.",
            Json::obj(),
        ));
    }
    if extract_rc != 0 && extract_rc != 1 {
        let extract_err =
            std::fs::read_to_string(extract_dir.join("extract.err")).unwrap_or_default();
        let extract_err = if extract_err.is_empty() {
            String::from_utf8_lossy(&outcome.stderr).into_owned()
        } else {
            extract_err
        };
        let mut details = Json::obj();
        details.put("opener", Json::from(opener.label()));
        details.put("tool_exit_code", Json::I64(extract_rc));
        details.put(
            "tool_stderr_excerpt",
            Json::from(extract_err.chars().take(1000).collect::<String>()),
        );
        return Err(ExtractFailure {
            envelope: Envelope::new(
                "ARCHIVE_EXTRACTION_FAILED",
                "screening.archive",
                "sandboxed extraction failed; the container's contents are unexamined",
                "Disposition the container; a corrupt or hostile archive fails closed here.",
                details,
            ),
            password_failure: extraction_password_failure(opener, extract_rc, &extract_err),
        });
    }
    let members_text =
        std::fs::read_to_string(extract_dir.join("members.sha256")).unwrap_or_default();
    let hash_pairs = parse_members_sha256(&members_text);
    let hash_map: std::collections::BTreeMap<String, String> =
        hash_pairs.into_iter().map(|(h, n)| (n, h)).collect();

    // Host-side walk of the quarantine output (never following
    // symlinks; a symlink here is recorded, not traversed).
    let quarantine = extract_dir.join("quarantine");
    let mut members = Vec::new();
    let mut stack: Vec<PathBuf> = vec![quarantine.clone()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            let file_type = meta.file_type();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let rel = path
                    .strip_prefix(&quarantine)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let sha256_hex = hash_map.get(&rel).cloned().unwrap_or_default();
                members.push(ExtractedMember {
                    rel_path: rel,
                    sha256_hex,
                    bytes: meta.len(),
                });
                ctx.extracted_bytes_item += meta.len();
                ctx.stats.bytes_extracted += meta.len();
            }
            // Symlinks and special files: not followed, not
            // hashed; the listing layer already refused archives
            // that declared them, so an appearance here is caught
            // by the census cross-check in the caller.
        }
    }
    members.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    // Escape verification, host side: the only entries the
    // extraction may leave in the output mount beside its own
    // bookkeeping files are the quarantine tree itself. A member
    // path that escaped the quarantine root (../ or absolute
    // trickery by the opener) lands here as a stray entry and
    // fails the item closed; anything written elsewhere inside
    // the sandbox died with its tmpfs and is caught by the
    // caller's census cross-check as a missing member.
    let strays = stray_entries(&extract_dir);
    if !strays.is_empty() {
        let mut details = Json::obj();
        details.put("opener", Json::from(opener.label()));
        details.put(
            "stray_entries",
            Json::Array(strays.iter().map(|s| Json::from(s.clone())).collect()),
        );
        return Err(ExtractFailure::final_(Envelope::new(
            "ARCHIVE_PATH_ESCAPE",
            "screening.archive",
            "extraction wrote outside the quarantine root; the extracted tree is refused whole",
            "Repack the container with contained member paths through a deliberate channel, or disposition it.",
            details,
        )));
    }
    Ok(members)
}

/// Entries in the extraction output mount that are neither the
/// quarantine tree nor the runner's own bookkeeping files.
fn stray_entries(extract_dir: &Path) -> Vec<String> {
    const BOOKKEEPING: &[&str] = &[
        "run.sh",
        "extract.log",
        "extract.err",
        "extract.rc",
        "members.sha256",
        "members.err",
        "members.rc",
        "quarantine",
    ];
    let mut strays = Vec::new();
    if let Ok(entries) = std::fs::read_dir(extract_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !BOOKKEEPING.contains(&name.as_str()) {
                strays.push(name);
            }
        }
    }
    strays.sort();
    strays
}

#[cfg(test)]
mod stray_tests {
    use super::*;

    #[test]
    fn stray_entries_names_only_the_unexpected() {
        let dir =
            std::env::temp_dir().join(format!("fathom-intake-stray-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("quarantine")).expect("mkdir");
        std::fs::write(dir.join("run.sh"), "x").expect("write");
        std::fs::write(dir.join("extract.rc"), "0").expect("write");
        assert!(stray_entries(&dir).is_empty());
        std::fs::write(dir.join("evil.txt"), "x").expect("write");
        assert_eq!(stray_entries(&dir), vec!["evil.txt".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
