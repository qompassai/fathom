//! Magic-first intake dispatcher (`route_intake_artifact`).
//!
//! The front door a reverse-engineering lane calls first on
//! an unknown container or artefact. Identification is by
//! bytes, never by extension: the dispatcher's signature
//! table is matched against the file's head, every claim
//! carries its evidence (matched signature, offset, the
//! dispatcher's own structural checks, a declared
//! confidence), and the file's extension is recorded only
//! as the claim the name makes — it never selects the
//! reader. This is the RE5 remainder of the ASTRA 6.3 audit
//! plan: signature/offset/confidence routing over fathom's
//! landed readers, with ambiguity as a named outcome and a
//! custody manifest retained for every routed artefact.
//!
//! Outcome vocabulary (exactly one per artefact):
//!
//! - `routed` — one anchor claim, its reader is registered
//!   in this build, and the reader was invoked; the
//!   reader's own outcome (ok, or its error verbatim) is
//!   part of the manifest. A reader error does not change
//!   the outcome: identification and reading are separate
//!   facts, and the custody record keeps both.
//! - `identified` — one anchor claim with a registered
//!   reader, but the caller passed `invoke: false`.
//! - `identified_reader_pending` — one anchor claim whose
//!   reader is not registered in this build (an unlanded
//!   branch, or a family with no single-file reader yet).
//!   The reader is named; nothing is invoked.
//! - `ambiguous` — two or more claims the dispatcher cannot
//!   resolve by its declared rules (an anchor claim plus an
//!   embedded claim of another family it does not wrap, or
//!   several anchor claims). The candidate set is named;
//!   nothing is invoked and nothing is silently picked.
//! - `identified_embedded` — no anchor claim, but a
//!   signature was found embedded at a nonzero offset
//!   (today: a UnityFS bundle behind a stub or wrapper the
//!   table does not know). The offset is recorded; the
//!   anchored readers cannot read at an offset, so nothing
//!   is invoked.
//! - `identified_candidate` — no byte claim at all, but the
//!   one name-assisted candidate the table declares: a file
//!   named `global-metadata.dat` whose head does not carry
//!   the standard IL2CPP magic is a candidate protected
//!   metadata file. The protection removes the magic by
//!   construction, so bytes alone cannot claim it; the
//!   candidate is labelled low-confidence and name-assisted
//!   wherever it appears.
//! - `unidentified` — no claim. The refusal names every
//!   family that was checked and every observation the head
//!   still supports (a partial signature prefix, an `MZ`
//!   header with no PE signature behind it).
//!
//! The custody manifest (`intake-custody/1`) records the
//! subject path and SHA-256, the extension claim, the
//! identification with its evidence, and the reader outcome,
//! and is retained through `proof::retain_export` under the
//! mode `intake_dispatch`, keyed by the subject SHA-256 —
//! the same retention idiom as the census readers.
//!
//! Scope: one file per call. A directory target is refused
//! by name — `census_game_tree` is the tree front door and
//! already routes containers by the magic it reads; this
//! tool is the per-artefact router beneath it. Nothing here
//! changes any existing reader's behaviour: readers are
//! invoked through the registry, under the caller's config
//! and policy, exactly as a direct call would be.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Availability, Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

/// Bytes of file head the matcher reads. The embedded
/// UnityFS scan window is this same span; a bundle buried
/// deeper is outside the dispatcher's declared window and
/// is named as a limitation, never silently missed.
const HEAD_BYTES_MAX: usize = 65_536;
/// The UnityFS signature, NUL included.
const UNITYFS_SIGNATURE: &[u8; 8] = b"UnityFS\0";
/// The standard IL2CPP metadata magic (`0xFAB11BAF` LE).
const IL2CPP_METADATA_MAGIC: &[u8; 4] = b"\xaf\x1b\xb1\xfa";
/// The miHoYo protected-metadata magic on ZZZ's
/// `global-metadata.dat` — distinct from the `mhy1` bundle
/// container, as the audit plan's ZZZ notes record.
const MHY_METADATA_MAGIC: &[u8; 4] = b"MHY\0";
/// Smallest file the name-assisted protected-metadata
/// candidate will claim: the protection inserts a block
/// after a 256-byte header region, so a real candidate is
/// never a stub.
const PROTECTED_METADATA_MIN_BYTES: u64 = 1_024;
/// Confidence cost of a failed dispatcher structural check.
const STRUCTURAL_FAILURE_COST: f64 = 0.15;
/// Lowest confidence a structurally-damaged anchor claim
/// may carry; below this the claim would be a guess.
const CONFIDENCE_FLOOR: f64 = 0.50;

/// How a claim was anchored in the bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Tier {
    /// Signature at its declared offset (offset 0 for every
    /// family in the table; PE anchors through its own
    /// header pointer).
    Anchor,
    /// Signature found at a nonzero offset inside the
    /// scanned head window.
    Embedded,
    /// No byte claim: the declared name-assisted candidate.
    Candidate,
}

/// One identification claim with its evidence.
#[derive(Clone, Debug)]
struct Claim {
    family: &'static str,
    tier: Tier,
    offset: u64,
    confidence: f64,
    /// The reader this build would route to, when the
    /// family has one at all.
    reader: Option<&'static str>,
    /// Why the reader may not run (unlanded branch, no
    /// single-file reader), stated wherever the claim is.
    pending_note: Option<&'static str>,
    /// Family this claim's format wraps, when the wrap is
    /// part of the format: an embedded claim of the wrapped
    /// family is an observation, not a rival.
    wraps: Option<&'static str>,
    /// The evidence: matched signature and the structural
    /// checks the dispatcher itself ran, pass or fail.
    evidence: Value,
}

/// How the claim set resolves before any reader runs.
#[derive(Clone, Debug)]
enum Resolution {
    /// Exactly one anchor claim (index into the claims).
    Single(usize),
    /// Claims the declared rules cannot resolve.
    Ambiguous,
    /// Only embedded claims (first index kept as primary).
    EmbeddedOnly(usize),
    /// Only the name-assisted candidate.
    CandidateOnly(usize),
    /// No claims at all.
    None,
}

/// The full identification of one artefact.
#[derive(Clone, Debug)]
struct Identification {
    claims: Vec<Claim>,
    observations: Vec<String>,
    resolution: Resolution,
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Apply the structural-check bookkeeping to a confidence:
/// each failed check costs a declared amount, floored, and
/// is named in the claim's evidence.
fn grade(base: f64, checks: &Value) -> f64 {
    let failed = checks
        .as_object()
        .map(|object| {
            object
                .values()
                .filter(|value| value.as_bool() == Some(false))
                .count()
        })
        .unwrap_or(0);
    (base - STRUCTURAL_FAILURE_COST * failed as f64).max(CONFIDENCE_FLOOR)
}

/// The PE half of the match, computed by the IO layer
/// because the signature sits behind the header pointer
/// (`e_lfanew`), which can live past the head window.
#[derive(Clone, Debug)]
enum PeCheck {
    /// No `MZ` at offset 0.
    NoMz,
    /// `MZ` present, but no valid PE signature behind it;
    /// the reason says which step failed.
    MzNoSignature { reason: String },
    /// Both signatures verified.
    Pe { offset: u32, machine: u16 },
}

/// Read the PE structure: `MZ` at 0, `e_lfanew` u32 at
/// 0x3C, `PE\0\0` at `e_lfanew`, a nonzero COFF machine.
/// Reads past the head window by seek when the pointer
/// says to — bounded by the file length throughout.
fn check_pe(file: &mut std::fs::File, head: &[u8], file_len: u64) -> PeCheck {
    if head.len() < 2 || &head[0..2] != b"MZ" {
        return PeCheck::NoMz;
    }
    let Some(e_lfanew) = u32_le(head, 0x3C) else {
        return PeCheck::MzNoSignature {
            reason: "file is shorter than the 0x40-byte DOS header that carries e_lfanew"
                .to_string(),
        };
    };
    let pe_at = u64::from(e_lfanew);
    if pe_at + 6 > file_len {
        return PeCheck::MzNoSignature {
            reason: format!("e_lfanew points at {pe_at}, past the {file_len}-byte file's end"),
        };
    }
    let signature = if pe_at as usize + 4 <= head.len() {
        head[pe_at as usize..pe_at as usize + 4].to_vec()
    } else {
        let mut buffer = [0_u8; 4];
        if file.seek(SeekFrom::Start(pe_at)).is_err() || file.read_exact(&mut buffer).is_err() {
            return PeCheck::MzNoSignature {
                reason: format!("cannot read the signature at e_lfanew {pe_at}"),
            };
        }
        buffer.to_vec()
    };
    if signature != b"PE\0\0" {
        return PeCheck::MzNoSignature {
            reason: format!(
                "no PE\\0\\0 signature at e_lfanew {pe_at} (found {})",
                hex(&signature)
            ),
        };
    }
    let machine = if pe_at as usize + 6 <= head.len() {
        u16_le(head, pe_at as usize + 4).unwrap_or(0)
    } else {
        let mut buffer = [0_u8; 2];
        match file
            .seek(SeekFrom::Start(pe_at + 4))
            .and_then(|_| file.read_exact(&mut buffer))
        {
            Ok(()) => u16::from_le_bytes(buffer),
            Err(_) => 0,
        }
    };
    if machine == 0 {
        return PeCheck::MzNoSignature {
            reason: format!("PE signature at {pe_at} carries a zero COFF machine field"),
        };
    }
    PeCheck::Pe {
        offset: e_lfanew,
        machine,
    }
}

/// Identify one artefact from its head bytes. Pure: the
/// same inputs always give the same claims, which is what
/// the fixture corpus pins.
fn identify(head: &[u8], file_len: u64, file_name: &str, pe: &PeCheck) -> Identification {
    let mut claims: Vec<Claim> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let at0 = |magic: &[u8]| head.len() >= magic.len() && &head[..magic.len()] == magic;

    // --- Wwise AKPK package --------------------------------
    if at0(b"AKPK") {
        let mut checks = json!({});
        let mut notes: Vec<String> = Vec::new();
        if file_len >= 28 {
            let header_size = u64::from(u32_le(head, 4).unwrap_or(0));
            let reconciles = header_size
                == 24u64
                    .saturating_add(u64::from(u32_le(head, 12).unwrap_or(0)))
                    .saturating_add(u64::from(u32_le(head, 16).unwrap_or(0)))
                    .saturating_add(u64::from(u32_le(head, 20).unwrap_or(0)))
                    .saturating_add(u64::from(u32_le(head, 24).unwrap_or(0)).saturating_sub(4));
            checks["akpk_header_sizes_reconcile"] = json!(reconciles);
            notes.push(format!(
                "header {} bytes, version {}",
                header_size,
                u32_le(head, 8).unwrap_or(0)
            ));
        } else {
            checks["akpk_header_sizes_reconcile"] = json!(false);
            notes.push(format!(
                "file is {file_len} bytes, shorter than the 28-byte AKPK header"
            ));
        }
        let confidence = grade(0.99, &checks);
        claims.push(Claim {
            family: "akpk",
            tier: Tier::Anchor,
            offset: 0,
            confidence,
            reader: Some("census_akpk_container"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "checks": checks,
                "magic": "AKPK",
                "magic_hex": hex(b"AKPK"),
                "notes": notes,
                "offset": 0,
            }),
        });
    }

    // --- CRI Sofdec USM container --------------------------
    if at0(b"CRID") {
        let checks = json!({"usm_chunk_header_present": file_len >= 8});
        claims.push(Claim {
            family: "sofdec_usm",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.99, &checks),
            reader: Some("census_cri_usm"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "checks": checks,
                "first_chunk_size_be": u32_be(head, 4),
                "magic": "CRID",
                "magic_hex": hex(b"CRID"),
                "offset": 0,
            }),
        });
    }

    // --- miHoYo mhy0/mhy1 block container ------------------
    if at0(b"mhy0") || at0(b"mhy1") {
        let magic = &head[..4];
        claims.push(Claim {
            family: "mhy1",
            tier: Tier::Anchor,
            offset: 0,
            confidence: 0.98,
            reader: Some("inspect_mhy1_container"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "decode_reader": "decode_mhy1_container",
                "magic": String::from_utf8_lossy(magic).into_owned(),
                "magic_hex": hex(magic),
                "offset": 0,
            }),
        });
    }

    // --- UnityFS bundle ------------------------------------
    if at0(UNITYFS_SIGNATURE) {
        let version = u32_be(head, 8).unwrap_or(0);
        let in_range = (6..=8).contains(&version);
        let checks = json!({"unityfs_format_version_supported": in_range});
        claims.push(Claim {
            family: "unityfs",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.99, &checks),
            reader: Some("inspect_unity_bundle"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "checks": checks,
                "format_version": version,
                "magic": "UnityFS\\0",
                "magic_hex": hex(UNITYFS_SIGNATURE),
                "offset": 0,
            }),
        });
    }

    // --- Godot PCK pack ------------------------------------
    if at0(crate::akpk::GODOT_PCK_MAGIC) {
        let pack_version = u32_le(head, 4).unwrap_or(0);
        let pack_version_known = [1, 2].contains(&pack_version);
        let checks = json!({"godot_pack_version_known": pack_version_known});
        claims.push(Claim {
            family: "godot_pck",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.99, &checks),
            reader: Some("inspect_godot_pck"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "checks": checks,
                "magic": "GDPC",
                "magic_hex": hex(crate::akpk::GODOT_PCK_MAGIC),
                "offset": 0,
                "pack_version": pack_version,
            }),
        });
    }

    // --- Godot ctex texture container ----------------------
    if at0(b"GST2") {
        let version = u32_le(head, 4).unwrap_or(0);
        let checks = json!({"ctex_version_supported": version == 1});
        claims.push(Claim {
            family: "godot_ctex",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.97, &checks),
            reader: Some("decode_godot_textures"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "checks": checks,
                "magic": "GST2",
                "magic_hex": hex(b"GST2"),
                "offset": 0,
                "version": version,
            }),
        });
    }

    // --- Protected Unity bundle (MPAB1 / MPSC1) ------------
    if at0(b"MPAB1") {
        let checks = json!({"mpab1_header_complete": file_len >= 69});
        claims.push(Claim {
            family: "protected_bundle",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.90, &checks),
            reader: Some("inspect_protected_bundle"),
            pending_note: None,
            wraps: Some("unityfs"),
            evidence: json!({
                "checks": checks,
                "magic": "MPAB1",
                "magic_hex": hex(b"MPAB1"),
                "offset": 0,
                "variant": "mpab1",
            }),
        });
    }
    if at0(b"MPSC1") {
        let version = head.get(5).copied().unwrap_or(0);
        let header_len = u64::from(u32_le(head, 6).unwrap_or(0));
        let tag_len = u64::from(u32_le(head, 10).unwrap_or(0));
        let layout_ok = version == 1
            && header_len == 14 + tag_len
            && tag_len <= 4_096
            && header_len <= file_len;
        let checks = json!({"mpsc1_header_layout_reconciles": layout_ok});
        claims.push(Claim {
            family: "protected_bundle",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.97, &checks),
            reader: Some("inspect_protected_bundle"),
            pending_note: None,
            wraps: Some("unityfs"),
            evidence: json!({
                "checks": checks,
                "header_len": header_len,
                "magic": "MPSC1",
                "magic_hex": hex(b"MPSC1"),
                "offset": 0,
                "tag_len": tag_len,
                "variant": "mpsc1",
                "version": version,
            }),
        });
    }

    // --- PE (exception-directory census) -------------------
    if let PeCheck::Pe { offset, machine } = pe {
        claims.push(Claim {
            family: "pe",
            tier: Tier::Anchor,
            offset: 0,
            confidence: 0.98,
            reader: Some("census_pe_exception_directory"),
            pending_note: None,
            wraps: None,
            evidence: json!({
                "coff_machine": format!("{machine:#06x}"),
                "magic": "MZ + PE\\0\\0",
                "offset": 0,
                "pe_signature_offset": offset,
            }),
        });
    }

    // --- IL2CPP metadata, standard -------------------------
    if at0(IL2CPP_METADATA_MAGIC) {
        let version = u32_le(head, 4).unwrap_or(0);
        let version_in_range = (24..=31).contains(&version);
        let checks = json!({"metadata_version_in_estate_range": version_in_range});
        claims.push(Claim {
            family: "il2cpp_metadata",
            tier: Tier::Anchor,
            offset: 0,
            confidence: grade(0.95, &checks),
            reader: None,
            pending_note: Some(
                "no single-file metadata census is registered on main; the metadata is consumed as a side input by the il2cpp tooling, and decode_protected_metadata refuses the standard magic by design",
            ),
            wraps: None,
            evidence: json!({
                "checks": checks,
                "magic": "0xFAB11BAF",
                "magic_hex": hex(IL2CPP_METADATA_MAGIC),
                "offset": 0,
                "version": version,
            }),
        });
    }

    // --- IL2CPP metadata, miHoYo-protected (MHY\0) ---------
    if at0(MHY_METADATA_MAGIC) {
        claims.push(Claim {
            family: "il2cpp_metadata_mhy",
            tier: Tier::Anchor,
            offset: 0,
            confidence: 0.90,
            reader: None,
            pending_note: Some(
                "the ZZZ metadata line is closed (D2c): both binaries key every statically reachable transform by runtime heap state, so no static decoder rung exists; RE4's re-scope is uncommissioned",
            ),
            wraps: None,
            evidence: json!({
                "magic": "MHY\\0",
                "magic_hex": hex(MHY_METADATA_MAGIC),
                "offset": 0,
            }),
        });
    }

    // --- Embedded UnityFS scan -----------------------------
    // A UnityFS bundle behind a stub or an unknown wrapper:
    // searched in the head window past offset 0. An anchor
    // UnityFS claim already covers offset 0.
    if !claims.iter().any(|claim| claim.family == "unityfs") {
        if let Some(position) = head
            .windows(UNITYFS_SIGNATURE.len())
            .position(|window| window == UNITYFS_SIGNATURE)
            .filter(|position| *position > 0)
        {
            claims.push(Claim {
                family: "unityfs",
                tier: Tier::Embedded,
                offset: position as u64,
                confidence: 0.80,
                reader: Some("inspect_unity_bundle"),
                pending_note: Some(
                    "the bundle is embedded at a nonzero offset; inspect_unity_bundle reads bundles anchored at offset 0",
                ),
                wraps: None,
                evidence: json!({
                    "magic": "UnityFS\\0",
                    "magic_hex": hex(UNITYFS_SIGNATURE),
                    "offset": position,
                    "scan_window_bytes": head.len(),
                }),
            });
        }
    }

    // --- Observations that survive a refusal ---------------
    if !claims.iter().any(|claim| claim.tier == Tier::Anchor) {
        if let PeCheck::MzNoSignature { reason } = pe {
            observations.push(format!("MZ header without a PE signature: {reason}"));
        }
        // Partial signature prefixes: a file that is only
        // the first bytes of a known magic.
        let magics: [(&str, &[u8]); 10] = [
            ("akpk", b"AKPK"),
            ("sofdec_usm", b"CRID"),
            ("mhy1", b"mhy1"),
            ("unityfs", UNITYFS_SIGNATURE),
            ("godot_pck", crate::akpk::GODOT_PCK_MAGIC),
            ("godot_ctex", b"GST2"),
            ("protected_bundle (MPAB1)", b"MPAB1"),
            ("protected_bundle (MPSC1)", b"MPSC1"),
            ("il2cpp_metadata", IL2CPP_METADATA_MAGIC),
            ("il2cpp_metadata_mhy", MHY_METADATA_MAGIC),
        ];
        if file_len >= 2 {
            for (family, magic) in magics {
                if (file_len as usize) < magic.len()
                    && head[..file_len as usize] == magic[..file_len as usize]
                {
                    observations.push(format!(
                        "file is a {file_len}-byte prefix of the {family} signature"
                    ));
                }
            }
        }
        if file_len == 0 {
            observations.push("file is empty".to_string());
        }
    }

    // --- Resolution ----------------------------------------
    let anchors: Vec<usize> = claims
        .iter()
        .enumerate()
        .filter(|(_, claim)| claim.tier == Tier::Anchor)
        .map(|(index, _)| index)
        .collect();
    let embedded: Vec<usize> = claims
        .iter()
        .enumerate()
        .filter(|(_, claim)| claim.tier == Tier::Embedded)
        .map(|(index, _)| index)
        .collect();
    let resolution = if anchors.len() > 1 {
        Resolution::Ambiguous
    } else if anchors.len() == 1 {
        let primary = &claims[anchors[0]];
        let rival = embedded.iter().any(|index| {
            claims[*index].family != primary.family && primary.wraps != Some(claims[*index].family)
        });
        if rival {
            Resolution::Ambiguous
        } else {
            Resolution::Single(anchors[0])
        }
    } else if !embedded.is_empty() {
        Resolution::EmbeddedOnly(embedded[0])
    } else if file_name == "global-metadata.dat"
        && file_len >= PROTECTED_METADATA_MIN_BYTES
        && !at0(IL2CPP_METADATA_MAGIC)
    {
        // The one name-assisted candidate. The protection
        // strips the standard magic by construction, so the
        // claim rests on the name plus the absence of the
        // standard magic, and says so.
        claims.push(Claim {
            family: "il2cpp_metadata_protected",
            tier: Tier::Candidate,
            offset: 0,
            confidence: 0.30,
            reader: Some("decode_protected_metadata"),
            pending_note: Some(
                "decode_protected_metadata is registered (landed on main 2026-12-16); the claim stays name-assisted because the protection strips the standard magic, and the decoder fits or refuses the file at decode time",
            ),
            wraps: None,
            evidence: json!({
                "basis": "name_assisted",
                "file_name": file_name,
                "head_hex": hex(&head[..head.len().min(8)]),
                "magic": null,
                "offset": 0,
                "standard_magic_absent": true,
            }),
        });
        Resolution::CandidateOnly(claims.len() - 1)
    } else {
        Resolution::None
    };

    Identification {
        claims,
        observations,
        resolution,
    }
}

/// Whether a reader tool is registered and available in
/// this build's registry.
fn reader_available(registry: &Registry, name: &str) -> bool {
    registry.descriptors().iter().any(|descriptor| {
        descriptor.name == name && matches!(descriptor.availability, Availability::Available)
    })
}

/// The compact headline kept from a reader's evidence:
/// its finding kinds and coverage — enough to bind the
/// custody record to the reader's run without restating
/// the reader's whole census.
fn reader_headline(value: &Value) -> Value {
    let kinds: Vec<Value> = value["findings"]
        .as_array()
        .map(|findings| {
            findings
                .iter()
                .filter_map(|finding| finding["kind"].as_str().map(Value::from))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "coverage": value["coverage"],
        "finding_kinds": kinds,
        "subject_sha256": value["subject"]["sha256"],
    })
}

/// Route one unknown container or artefact by its bytes:
/// identify it against the signature table, invoke the
/// landed reader for the identified family, and retain a
/// custody manifest for the artefact. See the module
/// documentation for the outcome vocabulary.
pub fn route_intake_artifact(registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let target_raw = require_str(args, "target")?;
    let path = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat intake target {}: {error}", path.display()),
        )
    })?;
    if metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "route_intake_artifact routes one file; for a tree, census_game_tree is the front door — it routes containers by the magic it reads",
        )
        .with_target("intake artifact"));
    }
    let file_len = metadata.len();
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let invoke = args.get("invoke").and_then(Value::as_bool).unwrap_or(true);

    let mut file = std::fs::File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open intake target {}: {error}", path.display()),
        )
    })?;
    let head_len = usize::try_from(file_len.min(HEAD_BYTES_MAX as u64)).unwrap_or(0);
    let mut head = vec![0_u8; head_len];
    file.read_exact(&mut head).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read intake target head: {error}"),
        )
    })?;
    let pe = check_pe(&mut file, &head, file_len);
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let extension_claim = path
        .extension()
        .map(|extension| extension.to_string_lossy().into_owned());

    let identification = identify(&head, file_len, &file_name, &pe);

    // Resolve the outcome and, for a single claim with a
    // registered reader, invoke the reader through the
    // registry under the caller's own config and policy.
    let (outcome, primary_index, reader_block) = match &identification.resolution {
        Resolution::Single(index) => {
            let claim = &identification.claims[*index];
            match claim.reader {
                Some(reader) if reader_available(registry, reader) => {
                    if invoke {
                        let call_args = json!({"target": path.display().to_string()});
                        let block = match registry.call(config, reader, &call_args) {
                            Ok(value) => json!({
                                "error": null,
                                "headline": reader_headline(&value),
                                "status": "ok",
                                "tool": reader,
                            }),
                            Err(error) => json!({
                                "error": {
                                    "code": format!("{:?}", error.code),
                                    "message": error.message,
                                },
                                "headline": null,
                                "status": "error",
                                "tool": reader,
                            }),
                        };
                        ("routed", Some(*index), block)
                    } else {
                        (
                            "identified",
                            Some(*index),
                            json!({
                                "error": null,
                                "headline": null,
                                "status": "not_invoked",
                                "tool": reader,
                            }),
                        )
                    }
                }
                _ => (
                    "identified_reader_pending",
                    Some(*index),
                    json!({
                        "error": null,
                        "headline": null,
                        "status": "pending",
                        "tool": claim.reader,
                    }),
                ),
            }
        }
        Resolution::Ambiguous => (
            "ambiguous",
            None,
            json!({"error": null, "headline": null, "status": "not_invoked", "tool": null}),
        ),
        Resolution::EmbeddedOnly(index) => (
            "identified_embedded",
            Some(*index),
            json!({
                "error": null,
                "headline": null,
                "status": "not_invoked",
                "tool": identification.claims[*index].reader,
            }),
        ),
        Resolution::CandidateOnly(index) => (
            "identified_candidate",
            Some(*index),
            json!({
                "error": null,
                "headline": null,
                "status": "pending",
                "tool": identification.claims[*index].reader,
            }),
        ),
        Resolution::None => (
            "unidentified",
            None,
            json!({"error": null, "headline": null, "status": "not_invoked", "tool": null}),
        ),
    };
    let claim_json = |claim: &Claim| {
        json!({
            "confidence": claim.confidence,
            "evidence": claim.evidence,
            "family": claim.family,
            "offset": claim.offset,
            "pending_note": claim.pending_note,
            "reader": claim.reader,
            "tier": match claim.tier {
                Tier::Anchor => "anchor",
                Tier::Embedded => "embedded",
                Tier::Candidate => "candidate",
            },
        })
    };
    let primary = primary_index.map(|index| claim_json(&identification.claims[index]));
    let candidates: Vec<Value> = identification.claims.iter().map(claim_json).collect();

    let manifest = json!({
        "extension_claim": extension_claim,
        "identification": {
            "candidates": candidates,
            "observations": identification.observations,
            "outcome": outcome,
            "primary": primary,
        },
        "manifest": "intake-custody/1",
        "reader": reader_block,
        "subject": {
            "path": path.display().to_string(),
            "sha256": sha256,
            "size_bytes": file_len,
        },
        "tool": "route_intake_artifact",
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "intake_dispatch", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };

    let mut evidence = Evidence::new("route_intake_artifact", "intake");
    evidence.subject = Some(subject);
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    let reader_ok = manifest["reader"]["status"] == "ok";
    evidence.coverage.exhaustive = outcome == "routed" && reader_ok;
    match outcome {
        "routed" if !reader_ok => evidence.add_unknown(
            "reader outcome",
            format!(
                "the identified reader {} ran and returned an error, recorded verbatim in the custody manifest",
                manifest["reader"]["tool"]
            ),
        ),
        "identified_reader_pending" | "identified_candidate" => evidence.add_unknown(
            "reader",
            identification.claims[primary_index.unwrap_or(0)]
                .pending_note
                .unwrap_or("the identified reader is not registered in this build")
                .to_string(),
        ),
        "ambiguous" => evidence.add_unknown(
            "routing",
            "two or more claims could not be resolved by the declared rules; the candidate set is named and nothing was invoked".to_string(),
        ),
        "identified_embedded" => evidence.add_unknown(
            "routing",
            "the only signature is embedded at a nonzero offset; the anchored readers cannot read it there".to_string(),
        ),
        "unidentified" => evidence.add_unknown(
            "identification",
            "no signature in the table matched the artefact's bytes; the checked families and the surviving observations are recorded".to_string(),
        ),
        _ => {}
    }
    if let Some(note) = &retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "custody manifest retention failed ({note}); the route facts stand, but no proof can bind this run"
            ),
        );
    }
    let mut facts = manifest.clone();
    facts["export_digest"] = json!(digest);
    evidence.add_finding(
        Finding::new("intake_route", Confidence::Observed, facts).with_limitation(
            "identification is by signature and the dispatcher's structural checks only; \
             the routed reader's census is the authority on the artefact's contents",
        ),
    );
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::ConfigFile;
    use std::path::PathBuf;

    fn head_with(prefix: &[u8], total: usize) -> Vec<u8> {
        let mut head = prefix.to_vec();
        head.resize(total, 0);
        head
    }

    fn single(id: &Identification) -> &Claim {
        match &id.resolution {
            Resolution::Single(index) => &id.claims[*index],
            other => panic!("expected Single, got {other:?}"),
        }
    }

    #[test]
    fn akpk_anchor_claim_reconciles() {
        // header_size 24 with empty tables (external size 4
        // reconciles as (4 - 4) = 0 under the layout
        // equation the AKPK reader uses).
        let mut head = Vec::new();
        head.extend_from_slice(b"AKPK");
        head.extend_from_slice(&24u32.to_le_bytes());
        head.extend_from_slice(&1u32.to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes());
        head.extend_from_slice(&0u32.to_le_bytes());
        head.extend_from_slice(&4u32.to_le_bytes());
        let id = identify(&head, 92, "10110.pck", &PeCheck::NoMz);
        let claim = single(&id);
        assert_eq!(claim.family, "akpk");
        assert_eq!(claim.reader, Some("census_akpk_container"));
        assert_eq!(claim.confidence, 0.99);
    }

    #[test]
    fn akpk_truncated_head_loses_confidence() {
        let head = head_with(b"AKPK", 16);
        let id = identify(&head, 16, "x.bin", &PeCheck::NoMz);
        let claim = single(&id);
        assert_eq!(claim.family, "akpk");
        assert!(claim.confidence < 0.99, "{}", claim.confidence);
        assert_eq!(
            claim.evidence["checks"]["akpk_header_sizes_reconcile"],
            json!(false)
        );
    }

    #[test]
    fn extension_never_selects_the_reader() {
        // AKPK bytes under a .blk name still route to the
        // Wwise census; UnityFS bytes under a .usm name
        // still route to the bundle inspector.
        let mut akpk = Vec::new();
        akpk.extend_from_slice(b"AKPK");
        akpk.extend_from_slice(&24u32.to_le_bytes());
        akpk.extend_from_slice(&1u32.to_le_bytes());
        akpk.extend_from_slice(&0u32.to_le_bytes());
        akpk.extend_from_slice(&0u32.to_le_bytes());
        akpk.extend_from_slice(&0u32.to_le_bytes());
        akpk.extend_from_slice(&4u32.to_le_bytes());
        let id = identify(&akpk, 92, "lying.blk", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "akpk");

        let mut bundle = Vec::new();
        bundle.extend_from_slice(UNITYFS_SIGNATURE);
        bundle.extend_from_slice(&8u32.to_be_bytes());
        bundle.resize(64, 0);
        let id = identify(&bundle, 64, "lying.usm", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "unityfs");
    }

    #[test]
    fn crid_mhy_gdpc_gst2_anchor_claims() {
        let id = identify(&head_with(b"CRID", 64), 64, "a.usm", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "sofdec_usm");
        let id = identify(&head_with(b"mhy1", 64), 64, "a.blk", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "mhy1");
        let mut gdpc = Vec::new();
        gdpc.extend_from_slice(b"GDPC");
        gdpc.extend_from_slice(&2u32.to_le_bytes());
        gdpc.resize(64, 0);
        let id = identify(&gdpc, 64, "a.pck", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "godot_pck");
        let mut gst2 = Vec::new();
        gst2.extend_from_slice(b"GST2");
        gst2.extend_from_slice(&1u32.to_le_bytes());
        gst2.resize(64, 0);
        let id = identify(&gst2, 64, "a.ctex", &PeCheck::NoMz);
        let claim = single(&id);
        assert_eq!(claim.family, "godot_ctex");
        assert_eq!(claim.reader, Some("decode_godot_textures"));
    }

    #[test]
    fn pe_claim_and_mz_only_refusal() {
        let pe = PeCheck::Pe {
            offset: 0x80,
            machine: 0x8664,
        };
        let id = identify(&head_with(b"MZ", 256), 256, "a.exe", &pe);
        assert_eq!(single(&id).family, "pe");

        let mz = PeCheck::MzNoSignature {
            reason: "no PE\\0\\0 signature at e_lfanew 0".to_string(),
        };
        let id = identify(&head_with(b"MZ", 514), 514, "a.bin", &mz);
        assert!(matches!(id.resolution, Resolution::None));
        assert!(
            id.observations
                .iter()
                .any(|note| note.contains("MZ header without a PE signature")),
            "{:?}",
            id.observations
        );
    }

    #[test]
    fn mpsc1_wraps_its_unityfs_payload() {
        let mut head = Vec::new();
        head.extend_from_slice(b"MPSC1");
        head.push(1);
        head.extend_from_slice(&78u32.to_le_bytes());
        head.extend_from_slice(&64u32.to_le_bytes());
        head.resize(78, 0);
        head.extend_from_slice(UNITYFS_SIGNATURE);
        head.extend_from_slice(&8u32.to_be_bytes());
        head.resize(256, 0);
        let id = identify(&head, 1704, "scene.pscn", &PeCheck::NoMz);
        let claim = single(&id);
        assert_eq!(claim.family, "protected_bundle");
        assert!(
            id.claims
                .iter()
                .any(|claim| claim.family == "unityfs" && claim.tier == Tier::Embedded),
            "the embedded bundle must be a named claim, not silently dropped"
        );
    }

    #[test]
    fn undeclared_wrapper_is_ambiguous() {
        // A GDPC header with a UnityFS bundle appended:
        // Godot packs do not wrap UnityFS bundles, so the
        // dispatcher must not pick one silently.
        let mut head = Vec::new();
        head.extend_from_slice(b"GDPC");
        head.extend_from_slice(&2u32.to_le_bytes());
        head.resize(64, 0);
        head.extend_from_slice(UNITYFS_SIGNATURE);
        head.extend_from_slice(&8u32.to_be_bytes());
        head.resize(256, 0);
        let id = identify(&head, 1690, "overlap.bin", &PeCheck::NoMz);
        assert!(
            matches!(id.resolution, Resolution::Ambiguous),
            "{:?}",
            id.resolution
        );
        assert_eq!(id.claims.len(), 2);
    }

    #[test]
    fn embedded_only_bundle_is_named_with_its_offset() {
        let mut head = vec![0_u8; 256];
        head.extend_from_slice(UNITYFS_SIGNATURE);
        head.extend_from_slice(&8u32.to_be_bytes());
        head.resize(512, 0);
        let id = identify(&head, 1882, "stub.bin", &PeCheck::NoMz);
        match &id.resolution {
            Resolution::EmbeddedOnly(index) => {
                assert_eq!(id.claims[*index].offset, 256);
                assert_eq!(id.claims[*index].family, "unityfs");
            }
            other => panic!("expected EmbeddedOnly, got {other:?}"),
        }
    }

    #[test]
    fn metadata_magics_claim_their_families() {
        let mut standard = Vec::new();
        standard.extend_from_slice(IL2CPP_METADATA_MAGIC);
        standard.extend_from_slice(&29u32.to_le_bytes());
        standard.resize(256, 0);
        let id = identify(&standard, 8_740_644, "global-metadata.dat", &PeCheck::NoMz);
        let claim = single(&id);
        assert_eq!(claim.family, "il2cpp_metadata");
        assert_eq!(claim.reader, None);

        let mhy = head_with(MHY_METADATA_MAGIC, 256);
        let id = identify(&mhy, 129_027_592, "global-metadata.dat", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "il2cpp_metadata_mhy");
    }

    #[test]
    fn protected_metadata_candidate_needs_the_name() {
        let head = head_with(&[0x2c, 0x0b, 0x2b, 0x37], 2048);
        let id = identify(&head, 13_731_204, "global-metadata.dat", &PeCheck::NoMz);
        match &id.resolution {
            Resolution::CandidateOnly(index) => {
                let claim = &id.claims[*index];
                assert_eq!(claim.family, "il2cpp_metadata_protected");
                assert_eq!(claim.confidence, 0.30);
                assert_eq!(claim.evidence["basis"], json!("name_assisted"));
            }
            other => panic!("expected CandidateOnly, got {other:?}"),
        }
        // The same bytes under any other name claim nothing.
        let id = identify(&head, 13_731_204, "blob.bin", &PeCheck::NoMz);
        assert!(matches!(id.resolution, Resolution::None));
        // And a standard-magic file under the name is the
        // standard family, never the candidate.
        let mut standard = Vec::new();
        standard.extend_from_slice(IL2CPP_METADATA_MAGIC);
        standard.extend_from_slice(&29u32.to_le_bytes());
        standard.resize(2048, 0);
        let id = identify(&standard, 13_731_204, "global-metadata.dat", &PeCheck::NoMz);
        assert_eq!(single(&id).family, "il2cpp_metadata");
    }

    #[test]
    fn unidentified_outcomes_name_what_was_seen() {
        let id = identify(&[], 0, "empty.bin", &PeCheck::NoMz);
        assert!(matches!(id.resolution, Resolution::None));
        assert!(id.observations.iter().any(|note| note.contains("empty")));

        let id = identify(b"AK", 2, "tiny.bin", &PeCheck::NoMz);
        assert!(matches!(id.resolution, Resolution::None));
        assert!(
            id.observations
                .iter()
                .any(|note| note.contains("prefix of the akpk signature")),
            "{:?}",
            id.observations
        );

        let noise: Vec<u8> = (0..256).map(|i| (i * 37 + 11) as u8).collect();
        let id = identify(&noise, 4096, "random.bin", &PeCheck::NoMz);
        assert!(matches!(id.resolution, Resolution::None));
        assert!(id.claims.is_empty());
    }

    // --- handler level ------------------------------------

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-dispatch-test-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_with_root(root: &Path) -> Config {
        Config::from_file_form(ConfigFile {
            allow_tools: Some(vec![
                "census_akpk_container".to_string(),
                "census_cri_usm".to_string(),
                "census_pe_exception_directory".to_string(),
                "inspect_godot_pck".to_string(),
                "inspect_mhy1_container".to_string(),
                "inspect_protected_bundle".to_string(),
                "inspect_unity_bundle".to_string(),
            ]),
            target_roots: Some(vec![root.to_path_buf()]),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn full_registry() -> Registry {
        let mut registry = Registry::new();
        crate::register(&mut registry);
        registry
    }

    fn route(registry: &Registry, config: &Config, path: &Path) -> Value {
        route_intake_artifact(
            registry,
            config,
            &json!({"target": path.display().to_string()}),
        )
        .unwrap()
    }

    fn facts(value: &Value) -> &Value {
        &value["findings"][0]["facts"]
    }

    #[test]
    fn handler_routes_truncated_akpk_and_records_reader_error() {
        let dir = scratch("akpk");
        let file = dir.join("truncated.pck");
        std::fs::write(&file, head_with(b"AKPK", 16)).unwrap();
        let value = route(&full_registry(), &config_with_root(&dir), &file);
        let facts = facts(&value);
        assert_eq!(facts["identification"]["outcome"], json!("routed"));
        assert_eq!(facts["identification"]["primary"]["family"], json!("akpk"));
        assert_eq!(facts["reader"]["status"], json!("error"));
        assert_eq!(facts["manifest"], json!("intake-custody/1"));
        assert_eq!(
            facts["subject"]["sha256"],
            json!(fathom_core::evidence::sha256_hex(&head_with(b"AKPK", 16)))
        );
    }

    #[test]
    fn handler_routes_ctex_and_records_reader_error() {
        // decode_godot_textures landed with the Godot texture rung
        // (vanguard L-1): the ctex claim's reader is registered in
        // this build, so the dispatcher routes the fixture to it;
        // the 64-byte fixture is not a decodable texture, so the
        // reader error is what is recorded.
        let dir = scratch("ctex");
        let file = dir.join("tex.ctex");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GST2");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.resize(64, 0);
        std::fs::write(&file, &bytes).unwrap();
        let value = route(&full_registry(), &config_with_root(&dir), &file);
        let facts = facts(&value);
        assert_eq!(facts["identification"]["outcome"], json!("routed"));
        assert_eq!(
            facts["identification"]["primary"]["family"],
            json!("godot_ctex")
        );
        assert_eq!(facts["reader"]["tool"], json!("decode_godot_textures"));
        assert_eq!(facts["reader"]["status"], json!("error"));
    }

    #[test]
    fn handler_names_protected_candidate_and_refuses_directories() {
        let dir = scratch("candidate");
        let file = dir.join("global-metadata.dat");
        let noise: Vec<u8> = (0..2048).map(|i| (i * 91 + 7) as u8).collect();
        std::fs::write(&file, &noise).unwrap();
        let config = config_with_root(&dir);
        let value = route(&full_registry(), &config, &file);
        assert_eq!(
            facts(&value)["identification"]["outcome"],
            json!("identified_candidate")
        );

        let error = route_intake_artifact(
            &full_registry(),
            &config,
            &json!({"target": dir.display().to_string()}),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
    }

    #[test]
    fn handler_unidentified_records_checked_refusal() {
        let dir = scratch("noise");
        let file = dir.join("random.bin");
        let noise: Vec<u8> = (0..4096).map(|i| (i * 37 + 11) as u8).collect();
        std::fs::write(&file, &noise).unwrap();
        let value = route(&full_registry(), &config_with_root(&dir), &file);
        let facts = facts(&value);
        assert_eq!(facts["identification"]["outcome"], json!("unidentified"));
        assert_eq!(facts["reader"]["status"], json!("not_invoked"));
    }
}
