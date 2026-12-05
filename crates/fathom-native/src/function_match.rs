//! Function matching across two builds of a program
//! (craft-anything adoption programme ITEM 7a, plan row 12,
//! 2026-12-05): line the functions of an older build (`source`)
//! up with those of a newer build (`target`) and report pairs,
//! renames, additions, and removals.
//!
//! Mechanism adapted from the behavioural spec of upstream
//! craft-anything's `analysis/function_match.rs` +
//! `app_builds_line_up` (read as census data in the review seat,
//! never executed): staged matching where each stage only sees
//! what earlier stages left unmatched — exact name, then a Rust
//! name with the compiler hash stripped, then identical body
//! bytes, then body bytes with address fields masked, then a
//! structural similarity pass. A pair needs exactly one candidate
//! on each side; anything else is reported ambiguous, never
//! guessed. Equal names say two functions correspond, not that
//! the code is the same, so every pair also carries the body
//! comparison result.
//!
//! Implementation is fathom-native: the function inventory is
//! read directly with goblin (the `inspect_binary_layout` route —
//! no engine, no second disassembler, no second parser stack).
//! Address masking uses the binary's own relocation table (the
//! offsets a loader would patch) plus, on x86, the rel32 operand
//! of direct call/jump encodings found by a byte scan — a
//! documented heuristic, not a decode. This complements the
//! Ghidra-parity programme and the G3 documentation-transfer
//! matcher (`ghidra::transfer`), which pairs functions inside
//! Ghidra exports by exact hash only; this tool works on the raw
//! artifact, needs no Ghidra run, and recovers renames whose
//! bodies moved or were re-based.
//!
//! Format reach, stated plainly: ELF carries symbol sizes and
//! relocations, so all stages run. Mach-O and PE symbols carry
//! no body size in the tables read here, so for those formats
//! only the name stages run and the envelope records the body
//! stages as an unknown — never as a silent pass.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex, subject_for_file};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Bodies smaller than this say too little to pair on bytes or
/// structure alone (upstream's bound, kept).
pub const MIN_BODY_BYTES: usize = 16;
/// Bodies at least this big make a masked-bytes pair a strong
/// one (upstream's bound, kept).
const STRONG_BODY_BYTES: usize = 64;
/// Lowest shingle similarity the structural stage will pair at.
const SIMILARITY_FLOOR: f64 = 0.5;
/// Shingle width for the structural stage.
const SHINGLE: usize = 4;

/// How a pair was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMethod {
    ExactName,
    NameWithoutHash,
    IdenticalBytes,
    MaskedBytes,
    Similarity,
}

impl MatchMethod {
    pub fn name(self) -> &'static str {
        match self {
            MatchMethod::ExactName => "exact_name",
            MatchMethod::NameWithoutHash => "name_without_hash",
            MatchMethod::IdenticalBytes => "identical_bytes",
            MatchMethod::MaskedBytes => "masked_bytes",
            MatchMethod::Similarity => "similarity",
        }
    }
}

/// What comparing the two bodies found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyStatus {
    Identical,
    SameApartFromAddresses,
    Changed,
    NotCompared,
}

/// One function as seen by the matcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionRef {
    pub entry: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatchedPair {
    pub source: FunctionRef,
    pub target: FunctionRef,
    pub method: MatchMethod,
    pub confidence: String,
    pub body: BodyStatus,
    /// Both sides carry real names and they differ.
    pub renamed: bool,
    /// Structural-stage similarity in [0, 1]; present only for
    /// pairs the similarity stage made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
}

/// Candidates a stage could not tell apart. None is paired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AmbiguousGroup {
    pub method: MatchMethod,
    pub source: Vec<FunctionRef>,
    pub target: Vec<FunctionRef>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct MatchOutcome {
    pub pairs: Vec<MatchedPair>,
    pub ambiguous: Vec<AmbiguousGroup>,
    pub only_source: Vec<FunctionRef>,
    pub only_target: Vec<FunctionRef>,
}

/// One function's facts, computed once.
#[derive(Debug, Clone)]
struct Print {
    entry: u64,
    name: String,
    size: u64,
    body: Option<Vec<u8>>,
    masked: Option<Vec<u8>>,
}

impl Print {
    fn as_ref(&self) -> FunctionRef {
        FunctionRef {
            entry: format!("{:#x}", self.entry),
            name: self.name.clone(),
            size: self.size,
        }
    }
    fn body_status(&self, other: &Print) -> BodyStatus {
        match (&self.body, &other.body) {
            (Some(a), Some(b)) if a == b => BodyStatus::Identical,
            _ => match (&self.masked, &other.masked) {
                (Some(a), Some(b)) if a == b => BodyStatus::SameApartFromAddresses,
                (Some(_), Some(_)) => BodyStatus::Changed,
                _ => BodyStatus::NotCompared,
            },
        }
    }
}

/// The name two builds are compared by at the hash-stripped
/// stage: a trailing `::h<16 hex>` compiler-hash segment removed,
/// else the name itself.
fn name_without_hash(name: &str) -> String {
    if let Some(idx) = name.rfind("::h") {
        let tail = &name[idx + 3..];
        if tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            return name[..idx].to_string();
        }
    }
    name.to_string()
}

/// Mask the address-shaped fields of a body: every byte covered
/// by a relocation whose offset lands inside the body, plus the
/// rel32 operand after a direct call (`E8`), jump (`E9`), or
/// conditional jump (`0F 8x`) encoding. Masked bytes become 0.
fn mask_body(body: &[u8], entry: u64, reloc_offsets: &BTreeSet<u64>) -> Vec<u8> {
    let mut out = body.to_vec();
    for &off in reloc_offsets.range(entry..entry + body.len() as u64) {
        let start = (off - entry) as usize;
        let end = (start + 8).min(out.len());
        out[start..end].fill(0);
    }
    let mut i = 0;
    while i + 1 < out.len() {
        let rel32_at = match out[i] {
            0xE8 | 0xE9 => Some(i + 1),
            0x0F if (0x80..=0x8F).contains(&out[i + 1]) => Some(i + 2),
            _ => None,
        };
        if let Some(start) = rel32_at {
            let end = (start + 4).min(out.len());
            out[start..end].fill(0);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn shingles(body: &[u8]) -> BTreeSet<&[u8]> {
    if body.len() < SHINGLE {
        return BTreeSet::new();
    }
    body.windows(SHINGLE).collect()
}

fn jaccard(a: &BTreeSet<&[u8]>, b: &BTreeSet<&[u8]>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

/// Run one key-based stage: group the still-unmatched functions
/// of both sides by `key`; a key with exactly one candidate per
/// side pairs them, a key with candidates on both sides but not
/// exactly one each is recorded ambiguous and left unmatched.
#[allow(clippy::too_many_arguments)]
fn key_stage(
    source: &[Print],
    target: &[Print],
    matched_s: &mut BTreeSet<usize>,
    matched_t: &mut BTreeSet<usize>,
    method: MatchMethod,
    key: impl Fn(&Print) -> Option<String>,
    outcome: &mut MatchOutcome,
) {
    let mut s_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut t_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, p) in source.iter().enumerate() {
        if !matched_s.contains(&i) {
            if let Some(k) = key(p) {
                s_groups.entry(k).or_default().push(i);
            }
        }
    }
    for (i, p) in target.iter().enumerate() {
        if !matched_t.contains(&i) {
            if let Some(k) = key(p) {
                t_groups.entry(k).or_default().push(i);
            }
        }
    }
    for (k, s_idx) in &s_groups {
        let Some(t_idx) = t_groups.get(k) else {
            continue;
        };
        if s_idx.len() == 1 && t_idx.len() == 1 {
            let (s, t) = (&source[s_idx[0]], &target[t_idx[0]]);
            let body = s.body_status(t);
            let confidence = match method {
                MatchMethod::IdenticalBytes => "high",
                MatchMethod::MaskedBytes => {
                    if s.size >= STRONG_BODY_BYTES as u64 {
                        "high"
                    } else {
                        "medium"
                    }
                }
                _ => match body {
                    BodyStatus::Identical | BodyStatus::SameApartFromAddresses => "high",
                    BodyStatus::Changed => "medium",
                    BodyStatus::NotCompared => "medium",
                },
            };
            outcome.pairs.push(MatchedPair {
                source: s.as_ref(),
                target: t.as_ref(),
                method,
                confidence: confidence.to_string(),
                body,
                renamed: !s.name.is_empty() && !t.name.is_empty() && s.name != t.name,
                similarity: None,
            });
            matched_s.insert(s_idx[0]);
            matched_t.insert(t_idx[0]);
        } else {
            outcome.ambiguous.push(AmbiguousGroup {
                method,
                source: s_idx.iter().map(|&i| source[i].as_ref()).collect(),
                target: t_idx.iter().map(|&i| target[i].as_ref()).collect(),
            });
        }
    }
}

/// The staged matcher. Pure: inventories in, outcome out.
pub fn match_inventories(source: &[Print], target: &[Print]) -> MatchOutcome {
    let mut outcome = MatchOutcome::default();
    let mut matched_s = BTreeSet::new();
    let mut matched_t = BTreeSet::new();

    key_stage(
        source,
        target,
        &mut matched_s,
        &mut matched_t,
        MatchMethod::ExactName,
        |p| (!p.name.is_empty()).then(|| p.name.clone()),
        &mut outcome,
    );
    key_stage(
        source,
        target,
        &mut matched_s,
        &mut matched_t,
        MatchMethod::NameWithoutHash,
        |p| (!p.name.is_empty()).then(|| name_without_hash(&p.name)),
        &mut outcome,
    );
    key_stage(
        source,
        target,
        &mut matched_s,
        &mut matched_t,
        MatchMethod::IdenticalBytes,
        |p| {
            p.body
                .as_ref()
                .filter(|b| b.len() >= MIN_BODY_BYTES)
                .map(|b| sha256_hex(b))
        },
        &mut outcome,
    );
    key_stage(
        source,
        target,
        &mut matched_s,
        &mut matched_t,
        MatchMethod::MaskedBytes,
        |p| {
            p.masked
                .as_ref()
                .filter(|b| b.len() >= MIN_BODY_BYTES)
                .map(|b| sha256_hex(b))
        },
        &mut outcome,
    );

    // Structural stage: greedy best-first over shingle Jaccard,
    // one-to-one; an exact tie for a source function's best
    // candidate is ambiguous, never guessed.
    let s_sets: Vec<BTreeSet<&[u8]>> = source
        .iter()
        .map(|p| p.body.as_deref().map(shingles).unwrap_or_default())
        .collect();
    let t_sets: Vec<BTreeSet<&[u8]>> = target
        .iter()
        .map(|p| p.body.as_deref().map(shingles).unwrap_or_default())
        .collect();
    let mut candidates: Vec<(f64, usize, usize)> = Vec::new();
    for (si, s) in source.iter().enumerate() {
        if matched_s.contains(&si) || s.body.as_ref().is_none_or(|b| b.len() < MIN_BODY_BYTES) {
            continue;
        }
        for (ti, t) in target.iter().enumerate() {
            if matched_t.contains(&ti) || t.body.as_ref().is_none_or(|b| b.len() < MIN_BODY_BYTES) {
                continue;
            }
            let score = jaccard(&s_sets[si], &t_sets[ti]);
            if score >= SIMILARITY_FLOOR {
                candidates.push((score, si, ti));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut best_per_source: HashMap<usize, (f64, usize)> = HashMap::new();
    let mut tied: BTreeSet<usize> = BTreeSet::new();
    for &(score, si, ti) in &candidates {
        match best_per_source.get(&si) {
            None => {
                best_per_source.insert(si, (score, ti));
            }
            Some(&(best, _)) if score == best => {
                tied.insert(si);
            }
            _ => {}
        }
    }
    for &(score, si, ti) in &candidates {
        if matched_s.contains(&si) || matched_t.contains(&ti) {
            continue;
        }
        if tied.contains(&si) {
            outcome.ambiguous.push(AmbiguousGroup {
                method: MatchMethod::Similarity,
                source: vec![source[si].as_ref()],
                target: candidates
                    .iter()
                    .filter(|&&(sc, s2, _)| s2 == si && sc == score)
                    .map(|&(_, _, t2)| target[t2].as_ref())
                    .collect(),
            });
            matched_s.insert(si); // left unmatched on purpose; keeps it out of only_source noise below via ambiguous listing
            continue;
        }
        let (s, t) = (&source[si], &target[ti]);
        outcome.pairs.push(MatchedPair {
            source: s.as_ref(),
            target: t.as_ref(),
            method: MatchMethod::Similarity,
            confidence: if score >= 0.85 {
                "medium".to_string()
            } else {
                "low".to_string()
            },
            body: s.body_status(t),
            renamed: !s.name.is_empty() && !t.name.is_empty() && s.name != t.name,
            similarity: Some((score * 1000.0).round() / 1000.0),
        });
        matched_s.insert(si);
        matched_t.insert(ti);
    }

    // Anything in an ambiguous group is accounted for, not an
    // addition/removal; the rest of the unmatched are only_*.
    let amb_s: BTreeSet<String> = outcome
        .ambiguous
        .iter()
        .flat_map(|g| g.source.iter().map(|f| f.entry.clone()))
        .collect();
    let amb_t: BTreeSet<String> = outcome
        .ambiguous
        .iter()
        .flat_map(|g| g.target.iter().map(|f| f.entry.clone()))
        .collect();
    outcome.only_source = source
        .iter()
        .enumerate()
        .filter(|(i, p)| !matched_s.contains(i) && !amb_s.contains(&format!("{:#x}", p.entry)))
        .map(|(_, p)| p.as_ref())
        .collect();
    outcome.only_target = target
        .iter()
        .enumerate()
        .filter(|(i, p)| !matched_t.contains(i) && !amb_t.contains(&format!("{:#x}", p.entry)))
        .map(|(_, p)| p.as_ref())
        .collect();
    outcome
}

/// One side's extracted inventory plus what extraction could not
/// establish.
struct Inventory {
    prints: Vec<Print>,
    format: String,
    bodies_read: usize,
}

fn elf_inventory(elf: &goblin::elf::Elf, bytes: &[u8]) -> Inventory {
    let mut reloc_offsets: BTreeSet<u64> = BTreeSet::new();
    for reloc in elf
        .dynrelas
        .iter()
        .chain(elf.dynrels.iter())
        .chain(elf.pltrelocs.iter())
    {
        reloc_offsets.insert(reloc.r_offset);
    }
    let body_at = |value: u64, size: u64| -> Option<Vec<u8>> {
        if size == 0 {
            return None;
        }
        for phdr in &elf.program_headers {
            if phdr.p_type != goblin::elf::program_header::PT_LOAD {
                continue;
            }
            let start = phdr.p_vaddr;
            let end = start.saturating_add(phdr.p_filesz);
            if value >= start && value.saturating_add(size) <= end {
                let off = (phdr.p_offset + (value - start)) as usize;
                let len = size as usize;
                return bytes.get(off..off + len).map(|s| s.to_vec());
            }
        }
        None
    };
    let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut prints = Vec::new();
    let mut bodies_read = 0;
    for (syms, strtab) in [(&elf.syms, &elf.strtab), (&elf.dynsyms, &elf.dynstrtab)] {
        for sym in syms.iter() {
            if sym.st_type() != goblin::elf::sym::STT_FUNC || sym.st_shndx == 0 {
                continue;
            }
            let name = strtab.get_at(sym.st_name).unwrap_or("").to_string();
            if !seen.insert((name.clone(), sym.st_value)) {
                continue;
            }
            let body = body_at(sym.st_value, sym.st_size);
            if body.is_some() {
                bodies_read += 1;
            }
            let masked = body
                .as_ref()
                .map(|b| mask_body(b, sym.st_value, &reloc_offsets));
            prints.push(Print {
                entry: sym.st_value,
                name,
                size: sym.st_size,
                body,
                masked,
            });
        }
    }
    prints.sort_by_key(|p| p.entry);
    Inventory {
        prints,
        format: "elf".to_string(),
        bodies_read,
    }
}

fn extract(bytes: &[u8]) -> Result<Inventory, FathomError> {
    match goblin::Object::parse(bytes) {
        Ok(goblin::Object::Elf(elf)) => Ok(elf_inventory(&elf, bytes)),
        Ok(goblin::Object::Mach(goblin::mach::Mach::Binary(macho))) => {
            let mut prints = Vec::new();
            {
                for (name, nlist) in macho.symbols().filter_map(std::result::Result::ok) {
                    if nlist.n_value == 0 {
                        continue;
                    }
                    prints.push(Print {
                        entry: nlist.n_value,
                        name: name.to_string(),
                        size: 0,
                        body: None,
                        masked: None,
                    });
                }
            }
            prints.sort_by_key(|p| p.entry);
            Ok(Inventory {
                prints,
                format: "mach-o".to_string(),
                bodies_read: 0,
            })
        }
        Ok(goblin::Object::PE(pe)) => {
            let mut prints = Vec::new();
            for export in &pe.exports {
                let Some(name) = export.name else { continue };
                prints.push(Print {
                    entry: export.rva as u64,
                    name: name.to_string(),
                    size: 0,
                    body: None,
                    masked: None,
                });
            }
            prints.sort_by_key(|p| p.entry);
            Ok(Inventory {
                prints,
                format: "pe".to_string(),
                bodies_read: 0,
            })
        }
        Ok(_) => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "function matching needs an ELF, Mach-O, or PE binary; this target is another container",
        )),
        Err(e) => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("target is not a parseable binary: {e}"),
        )),
    }
}

fn load_side(
    config: &Config,
    args: &Value,
    field: &str,
) -> Result<(Inventory, String), FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, field)?))?;
    let subject = subject_for_file(&path)?;
    let bytes = std::fs::read(&path).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read {field}: {e}"),
        )
    })?;
    let inventory = extract(&bytes)?;
    Ok((inventory, subject.sha256))
}

/// Line the functions of two builds up: pairs (with renames
/// flagged), ambiguous groups, and the functions only one build
/// has. Read class; both paths are validated targets.
pub fn match_functions_across_builds(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let (source, source_sha) = load_side(config, args, "source")?;
    let (target, target_sha) = load_side(config, args, "target")?;
    let outcome = match_inventories(&source.prints, &target.prints);
    let renamed = outcome.pairs.iter().filter(|p| p.renamed).count();
    let mut evidence = Evidence::new("match_functions_across_builds", "native-layout");
    evidence.coverage.examined = 2;
    evidence.coverage.total = 2;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "function_match",
        Confidence::Derived,
        json!({
            "source_format": source.format,
            "target_format": target.format,
            "source_sha256": source_sha,
            "target_sha256": target_sha,
            "source_functions": source.prints.len(),
            "target_functions": target.prints.len(),
            "source_bodies_read": source.bodies_read,
            "target_bodies_read": target.bodies_read,
            "pairs": outcome.pairs,
            "pair_count": outcome.pairs.len(),
            "renamed_count": renamed,
            "ambiguous": outcome.ambiguous,
            "only_source": outcome.only_source,
            "only_target": outcome.only_target,
            "removed_count": outcome.only_source.len(),
            "added_count": outcome.only_target.len(),
        }),
    ));
    if source.bodies_read < source.prints.len() || target.bodies_read < target.prints.len() {
        evidence.add_unknown(
            "function bodies",
            "some functions carry no readable body (no symbol size or outside a load segment); \
             those functions could only take part in the name stages",
        );
    }
    if source.format != "elf" || target.format != "elf" {
        evidence.add_unknown(
            "body stages on non-ELF targets",
            "Mach-O and PE symbol tables read here carry no body sizes, so only the name \
             stages ran for those sides",
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn print(name: &str, entry: u64, body: &[u8]) -> Print {
        Print {
            entry,
            name: name.to_string(),
            size: body.len() as u64,
            body: Some(body.to_vec()),
            masked: Some(body.to_vec()),
        }
    }

    fn body(seed: u8) -> Vec<u8> {
        (0..48)
            .map(|i| seed.wrapping_mul(31).wrapping_add(i as u8))
            .collect()
    }

    #[test]
    fn validation_exact_name_and_rename_and_delta() {
        let source = vec![
            print("keep", 0x1000, &body(1)),
            print("old_name", 0x2000, &body(2)),
            print("gone", 0x3000, &body(3)),
        ];
        let target = vec![
            print("keep", 0x5000, &body(1)),
            print("new_name", 0x6000, &body(2)),
            print("fresh", 0x7000, &body(4)),
        ];
        let out = match_inventories(&source, &target);
        assert_eq!(out.pairs.len(), 2);
        let rename = out
            .pairs
            .iter()
            .find(|p| p.renamed)
            .expect("rename recovered");
        assert_eq!(rename.source.name, "old_name");
        assert_eq!(rename.target.name, "new_name");
        assert_eq!(rename.method, MatchMethod::IdenticalBytes);
        assert_eq!(out.only_source.len(), 1);
        assert_eq!(out.only_source[0].name, "gone");
        assert_eq!(out.only_target.len(), 1);
        assert_eq!(out.only_target[0].name, "fresh");
    }

    #[test]
    fn validation_masked_bytes_recover_rebased_rename() {
        // Same body apart from the rel32 operand of a call at
        // offset 1..5: raw hashes differ, masked hashes agree.
        let mut a = body(7);
        let mut b = body(7);
        a[0] = 0xE8;
        a[1..5].copy_from_slice(&[0x10, 0x00, 0x00, 0x00]);
        b[0] = 0xE8;
        b[1..5].copy_from_slice(&[0x99, 0x42, 0x00, 0x00]);
        let relocs = BTreeSet::new();
        let source = vec![Print {
            entry: 0x1000,
            name: "before".into(),
            size: a.len() as u64,
            masked: Some(mask_body(&a, 0x1000, &relocs)),
            body: Some(a),
        }];
        let target = vec![Print {
            entry: 0x9000,
            name: "after".into(),
            size: b.len() as u64,
            masked: Some(mask_body(&b, 0x9000, &relocs)),
            body: Some(b),
        }];
        let out = match_inventories(&source, &target);
        assert_eq!(out.pairs.len(), 1);
        assert_eq!(out.pairs[0].method, MatchMethod::MaskedBytes);
        assert_eq!(out.pairs[0].body, BodyStatus::SameApartFromAddresses);
    }

    #[test]
    fn validation_rust_hash_name_pairs() {
        let source = vec![print("crate::run::h0123456789abcdef", 0x1000, &body(5))];
        let mut changed = body(5);
        changed[10] ^= 0xFF;
        let target = vec![print("crate::run::hf1234567890abcde", 0x2000, &changed)];
        let out = match_inventories(&source, &target);
        assert_eq!(out.pairs.len(), 1);
        assert_eq!(out.pairs[0].method, MatchMethod::NameWithoutHash);
        assert_eq!(out.pairs[0].body, BodyStatus::Changed);
    }

    #[test]
    fn adversarial_duplicate_bodies_are_ambiguous_not_guessed() {
        let source = vec![print("s1", 0x1000, &body(9)), print("s2", 0x2000, &body(9))];
        let target = vec![print("t1", 0x5000, &body(9)), print("t2", 0x6000, &body(9))];
        let out = match_inventories(&source, &target);
        assert!(
            out.pairs.is_empty(),
            "identical stubs must not be guessed: {:?}",
            out.pairs
        );
        assert!(!out.ambiguous.is_empty());
        assert!(out.only_source.is_empty() && out.only_target.is_empty());
    }

    #[test]
    fn adversarial_tiny_bodies_do_not_byte_match() {
        let source = vec![print("a", 0x1000, &[0xC3; 4])];
        let target = vec![print("b", 0x2000, &[0xC3; 4])];
        let out = match_inventories(&source, &target);
        assert!(out.pairs.is_empty());
        assert_eq!(out.only_source.len(), 1);
        assert_eq!(out.only_target.len(), 1);
    }
}
