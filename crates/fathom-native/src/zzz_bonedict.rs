//! ZZZ path-hash bone dictionary (leg: art-format-gaps
//! ZZZ-BONEDICT). The fork-clip decoder (`zzz_acl`)
//! names joints by the AnimationClip binding-table path
//! hash (`path_{:08x}`). This module recovers, from the
//! game's own skeleton data, the bone hierarchy path
//! behind each hash, per rig family, and lands the
//! mapping as a separate versioned artefact with its own
//! freeze hash (`assets/zzz_bone_dictionary_v1.json`).
//! The frozen motion documents are never re-emitted or
//! mutated; consumers join against them through
//! [`lookup_bone_name`].
//!
//! The hash function was determined empirically, by
//! full-set reproduction: the binding path hash is
//! CRC-32 (IEEE, reflected, poly 0xEDB88320) over the
//! UTF-8 bytes of the '/'-joined hierarchy path relative
//! to the animated root. From the rig of record (banked
//! block `3570449606.blk`, entry
//! `CAB-c2a8798b6c5246b4c4650244760d887d`, root
//! `NPC_Female_Size01_01_01`) the function regenerates
//! all 231 distinct joint path hashes of the gate clip
//! `NPC_Female_Size01_Ani_MainCity_Sit_Idle_Loop_090` —
//! 231/231, zero collisions in the rig — and every other
//! full-coverage rig in the banked population (NPC
//! crowd prefabs and the other `NPC_Female_Size01_*`
//! prefabs) produces the identical hash→path map for
//! those 231, so the family map is rig-invariant, not a
//! single prefab's accident. The second family
//! (`avatar_female_size03_velina`, rig of record in
//! banked block `4026069176.blk`, entry
//! `CAB-eb91ca5c575dec5efa010b485663add6`, root
//! `Avatar_Female_Size03_Velina`) passes the same
//! full-set gate on its own clip
//! `Avatar_Female_Size03_Velina_Ani_Walk_Loop`:
//! 249/249, zero collisions, and all 15 Velina rigs in
//! that block produce the identical map.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::mhy1::decode_container_entries_estate;
use crate::ue_convert::canonical_json;
use crate::unity::SfSource;
use fathom_core::evidence::sha256_hex;

/// The dictionary artefact, embedded at build time.
const DICTIONARY_JSON: &str = include_str!("../assets/zzz_bone_dictionary_v1.json");

/// CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320,
/// init/xorout 0xFFFFFFFF) — the Unity AnimationClip
/// binding path hash, proven by full-set reproduction
/// against the gate clip (see the module docs).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, e) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *e = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// The binding path hash of one root-relative hierarchy
/// path (the `{:08x}` in the decoder's `path_{:08x}`
/// joint names).
pub fn path_hash(relative_path: &str) -> u32 {
    crc32_ieee(relative_path.as_bytes())
}

/// The parsed, freeze-verified dictionary document.
/// The freeze hash is the SHA-256 of the canonical
/// document without its `freeze` block, under the same
/// canonical writer the clip freeze uses
/// (`ue_convert::canonical_json`).
pub fn bone_dictionary() -> Result<&'static Value, String> {
    static DOC: OnceLock<Value> = OnceLock::new();
    if let Some(doc) = DOC.get() {
        return Ok(doc);
    }
    let doc: Value = serde_json::from_str(DICTIONARY_JSON)
        .map_err(|e| format!("bone dictionary does not parse: {e}"))?;
    let stored = doc
        .get("freeze")
        .and_then(|f| f.get("sha256"))
        .and_then(Value::as_str)
        .ok_or_else(|| "bone dictionary carries no freeze hash".to_string())?;
    let mut bare = doc.clone();
    bare.as_object_mut()
        .expect("dictionary root is an object")
        .remove("freeze");
    let actual = sha256_hex(canonical_json(&bare).as_bytes());
    if actual != stored {
        return Err(format!(
            "bone dictionary freeze hash mismatch: stored {stored}, computed {actual}"
        ));
    }
    Ok(DOC.get_or_init(|| doc))
}

/// Resolve one binding path hash to its bone hierarchy
/// path within a rig family of the dictionary (e.g.
/// `"npc_female_size01"`). `None` when the family or the
/// hash is not in the dictionary — an unresolved hash is
/// reported, never guessed.
pub fn lookup_bone_name(family: &str, path_hash: u32) -> Option<String> {
    let doc = bone_dictionary().ok()?;
    let families = doc.get("families")?.as_array()?;
    let fam = families
        .iter()
        .find(|f| f.get("name").and_then(Value::as_str) == Some(family))?;
    let key = format!("{path_hash:08x}");
    fam.get("entries")?.get(&key)?.as_str().map(str::to_string)
}

fn rd_i32(b: &[u8], off: usize, little: bool) -> Option<i32> {
    let raw: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
    Some(if little {
        i32::from_le_bytes(raw)
    } else {
        i32::from_be_bytes(raw)
    })
}

fn rd_i64(b: &[u8], off: usize, little: bool) -> Option<i64> {
    let raw: [u8; 8] = b.get(off..off + 8)?.try_into().ok()?;
    Some(if little {
        i64::from_le_bytes(raw)
    } else {
        i64::from_be_bytes(raw)
    })
}

/// GameObject `m_Name`, fixed layout (component PPtr
/// array, `m_Layer`, then the string) — the layout
/// `unity::decode_game_object_name` documents; copied
/// here because that helper is module-private.
fn go_name(slice: &[u8], little: bool) -> Option<String> {
    let components = rd_i32(slice, 0, little)?;
    if !(0..=10_000).contains(&components) {
        return None;
    }
    let mut off = 4usize.checked_add(usize::try_from(components).ok()?.checked_mul(12)?)?;
    off = off.checked_add(4)?; // m_Layer
    let len = rd_i32(slice, off, little)?;
    if !(0..=4096).contains(&len) {
        return None;
    }
    off = off.checked_add(4)?;
    let raw = slice.get(off..off + usize::try_from(len).ok()?)?;
    String::from_utf8(raw.to_vec()).ok()
}

/// Transform fixed layout: m_GameObject PPtr at 0,
/// local rotation/position/scale (40 bytes), then
/// m_Children (i32 count + 12-byte PPtrs), then the
/// m_Father PPtr. Returns (game-object path id, father
/// transform path id).
fn transform_links(slice: &[u8], little: bool) -> Option<(i64, i64)> {
    let go = rd_i64(slice, 4, little)?;
    let n = rd_i32(slice, 52, little)?;
    if !(0..=10_000).contains(&n) {
        return None;
    }
    let father = rd_i64(slice, 56 + n as usize * 12 + 4, little)?;
    Some((go, father))
}

/// The root-relative hierarchy paths of one serialized
/// file (the form the binding hash covers), sorted.
fn file_relative_paths(source: &SfSource) -> Vec<String> {
    let Ok(summary) = source.parse_capped(1_000_000) else {
        return Vec::new();
    };
    let mut go_names: BTreeMap<i64, String> = BTreeMap::new();
    let mut transforms: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for payload in &summary.payloads {
        match payload.class_id {
            1 => {
                if let Ok(Some(b)) = source.payload(&summary, payload) {
                    if let Some(n) = go_name(&b, summary.little) {
                        go_names.insert(payload.path_id, n);
                    }
                }
            }
            4 => {
                if let Ok(Some(b)) = source.payload(&summary, payload) {
                    if let Some(t) = transform_links(&b, summary.little) {
                        transforms.insert(payload.path_id, t);
                    }
                }
            }
            _ => {}
        }
    }
    let name_of = |tid: &i64| -> String {
        transforms
            .get(tid)
            .and_then(|(go, _)| go_names.get(go))
            .cloned()
            .unwrap_or_else(|| format!("<missing:{tid}>"))
    };
    let mut out = Vec::new();
    for tid in transforms.keys() {
        let mut parts: Vec<String> = vec![name_of(tid)];
        let mut cur = *tid;
        let mut guard = 0;
        while let Some((_, father)) = transforms.get(&cur) {
            if *father == 0 || guard > 512 {
                break;
            }
            parts.push(name_of(father));
            cur = *father;
            guard += 1;
        }
        parts.reverse();
        if parts.len() > 1 {
            out.push(parts[1..].join("/"));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every rig in one mhy1 block: (entry name, root name,
/// sorted root-relative hierarchy paths). The skeleton
/// extraction the dictionary is generated from; game
/// data is read as data only, never executed.
pub fn extract_rig_paths(block_bytes: &[u8]) -> Result<Vec<(String, Vec<String>)>, String> {
    let (_doc, _undecoded, entries) =
        decode_container_entries_estate(block_bytes).map_err(|e| e.message)?;
    let mut rigs = Vec::new();
    for (ename, ebytes) in &entries {
        if ename.ends_with(".resS") {
            continue;
        }
        let source = SfSource::Memory(Rc::clone(ebytes));
        let paths = file_relative_paths(&source);
        if paths.is_empty() {
            continue;
        }
        rigs.push((ename.clone(), paths));
    }
    Ok(rigs)
}

/// Build one family's entry map from a rig's relative
/// paths: hash → path. Err on a CRC collision between
/// two distinct paths (the dictionary must never carry
/// an ambiguous entry).
pub fn family_entries(relative_paths: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut entries = BTreeMap::new();
    for path in relative_paths {
        let key = format!("{:08x}", path_hash(path));
        if let Some(prev) = entries.insert(key.clone(), path.clone()) {
            if prev != *path {
                return Err(format!(
                    "CRC-32 collision in rig: {key} for both {prev:?} and {path:?}"
                ));
            }
        }
    }
    Ok(entries)
}

/// Freeze a dictionary document: insert the `freeze`
/// block carrying the SHA-256 of the canonical document
/// without it. Deterministic — the same input document
/// freezes to the same bytes.
pub fn freeze_dictionary(doc: &Value) -> Result<Value, String> {
    let root = doc
        .as_object()
        .ok_or_else(|| "the dictionary root is not an object".to_string())?;
    if root.contains_key("freeze") {
        return Err("the dictionary already carries a freeze block".to_string());
    }
    let hash = sha256_hex(canonical_json(doc).as_bytes());
    let mut frozen = doc.clone();
    frozen
        .as_object_mut()
        .expect("validated as an object")
        .insert("freeze".to_string(), json!({ "sha256": hash }));
    Ok(frozen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_vectors() {
        assert_eq!(crc32_ieee(b""), 0);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"Bip001"), 0xA6BC_6C3D);
    }

    #[test]
    fn dictionary_freeze_verifies_and_entries_are_self_consistent() {
        let doc = bone_dictionary().expect("dictionary parses and freeze verifies");
        assert_eq!(
            doc.get("format").and_then(Value::as_str),
            Some("fathom-zzz-bone-dictionary/1")
        );
        let families = doc["families"].as_array().expect("families array");
        assert!(!families.is_empty());
        for fam in families {
            let entries = fam["entries"].as_object().expect("entries object");
            assert!(!entries.is_empty());
            for (key, path) in entries {
                let path = path.as_str().expect("entry path is a string");
                assert_eq!(
                    format!("{:08x}", path_hash(path)),
                    *key,
                    "entry {key} does not rehash to its key"
                );
            }
        }
    }

    #[test]
    fn gate_clip_spot_entries_resolve() {
        // The example hash named in the leg record.
        assert_eq!(
            lookup_bone_name("npc_female_size01", 0x3630_cbe5).as_deref(),
            Some(
                "Bip001/Bip001 Pelvis/Bip001 Spine/Bip001 Spine1/Bip001 Spine2/Bip001 Neck/Bip001 Head/Ctr_R_Hair_01/Ctr_R_Hair_02"
            )
        );
        // An unknown hash and an unknown family resolve
        // to nothing, never to a guess.
        assert_eq!(lookup_bone_name("npc_female_size01", 0xDEAD_BEEF), None);
        assert_eq!(lookup_bone_name("no_such_family", 0x3630_cbe5), None);
    }

    /// Generator + full gate, inert unless the rig
    /// block env vars are set. For each family whose
    /// block is named (ZZZ_BONEDICT_GEN_BLK for
    /// npc_female_size01, ZZZ_BONEDICT_GEN_BLK_VELINA
    /// for avatar_female_size03_velina), regenerates
    /// the family entries from the rig of record,
    /// asserts they equal the shipped dictionary's,
    /// and asserts the family's gate hash list
    /// (ZZZ_BONEDICT_GATE_HASHES /
    /// ZZZ_BONEDICT_GATE_HASHES_VELINA, one hex hash
    /// per line) resolves in full. When
    /// ZZZ_BONEDICT_GEN_OUT is set, writes the
    /// regenerated frozen dictionary there for the
    /// twin-run byte-identity check.
    #[test]
    fn zzz_bonedict_generate_and_gate() {
        let doc = bone_dictionary().expect("shipped dictionary");
        let specs = [
            (
                "npc_female_size01",
                "ZZZ_BONEDICT_GEN_BLK",
                "CAB-c2a8798b6c5246b4c4650244760d887d",
                "ZZZ_BONEDICT_GATE_HASHES",
            ),
            (
                "avatar_female_size03_velina",
                "ZZZ_BONEDICT_GEN_BLK_VELINA",
                "CAB-eb91ca5c575dec5efa010b485663add6",
                "ZZZ_BONEDICT_GATE_HASHES_VELINA",
            ),
        ];
        let mut ran = false;
        for (family, blk_env, entry_of_record, gate_env) in specs {
            let Ok(blk) = std::env::var(blk_env) else {
                continue;
            };
            ran = true;
            let bytes = std::fs::read(&blk).expect("rig block readable");
            let rigs = extract_rig_paths(&bytes).expect("rig extraction");
            let (_e, paths) = rigs
                .iter()
                .find(|(e, _)| e == entry_of_record)
                .expect("rig of record entry present in block");
            let generated = family_entries(paths).expect("family entries");
            let shipped: BTreeMap<String, String> = doc["families"]
                .as_array()
                .expect("families")
                .iter()
                .find(|f| f["name"] == json!(family))
                .expect("family present")["entries"]
                .as_object()
                .expect("entries")
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("path string").to_string()))
                .collect();
            assert_eq!(
                generated, shipped,
                "{family}: regenerated entries differ from shipped"
            );
            if let Ok(gate_file) = std::env::var(gate_env) {
                let gate: Vec<String> = std::fs::read_to_string(&gate_file)
                    .expect("gate hash file")
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
                let resolved = gate.iter().filter(|h| shipped.contains_key(*h)).count();
                assert_eq!(
                    resolved,
                    gate.len(),
                    "{family} gate resolution {resolved}/{}",
                    gate.len()
                );
                eprintln!(
                    "zzz-bonedict gate {family}: {resolved}/{} resolved",
                    gate.len()
                );
            }
        }
        if ran {
            if let Ok(out) = std::env::var("ZZZ_BONEDICT_GEN_OUT") {
                let mut bare = doc.clone();
                bare.as_object_mut().expect("object").remove("freeze");
                let frozen = freeze_dictionary(&bare).expect("freeze");
                std::fs::write(&out, canonical_json(&frozen)).expect("write regenerated");
            }
        }
    }
}
