//! ZZZ clip census probe, rung 2 (lane
//! re-engine-rung2-impl-20261216).
//!
//! Drives the landed in-crate seam: the estate mhy1
//! decode (`mhy1::decode_container_entries_estate`)
//! yields verified entry bytes; each entry becomes an
//! `SfSource::Memory` source; every AnimationClip
//! payload is parsed with `unity::parse_animation_clip`
//! and accounted per clip:
//!
//! - `metadata`: the fork grammar walked the clip to
//!   its exact end and the metadata of record was read
//!   (frames, sample rate, duration, binding count,
//!   lane count from the fork lane field and from the
//!   binding table's lane range);
//! - `parsed_no_fork`: the clip parses under the
//!   retained (estate) grammar;
//! - `parse_failed`: outside both grammars.
//!
//! The fork's key-value decode (entropy-coded
//! sub-streams, `.resS` internals) is an open problem
//! of record: a `metadata` clip's curves are NOT
//! measured, only its metadata is. One JSONL ledger
//! line per .blk file. Inert unless ZZZ_PROBE_BLOCKS
//! is set. Resumable: files already present in the
//! shard outputs are skipped.
//!
//! The pinned test (`zzz_fork_pinned_clip`) reproduces
//! the semantics lane's proven clip values against the
//! real payload: inert unless ZZZ_FORK_PIN_PAYLOAD
//! names the dumped Monster_Palicus_Ani_Walk_B_Loop
//! payload file.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

use crate::mhy1::decode_container_entries_estate;
use crate::unity::{parse_animation_clip, SfSource};
use crate::unity_clip_census::binding_lane_range;

/// Read the AnimationClip name: the payload's first
/// field under the retained grammar (a length-prefixed
/// string). The one part of the fork's clip layout
/// verified to parse byte-exactly even where the full
/// grammar fails later (muscle section).
fn clip_name(bytes: &[u8], little: bool) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    let len = if little {
        i32::from_le_bytes(bytes[0..4].try_into().ok()?)
    } else {
        i32::from_be_bytes(bytes[0..4].try_into().ok()?)
    };
    if !(0..=4096).contains(&len) {
        return None;
    }
    let raw = bytes.get(4..4 + len as usize)?;
    String::from_utf8(raw.to_vec()).ok()
}

/// The per-clip metadata account for one payload.
fn clip_meta(bytes: &[u8], little: bool, name: Option<String>) -> Value {
    match parse_animation_clip(bytes, little, true) {
        Some((record, _curves, raw)) => {
            let muscle = &record["muscle_clip"];
            if muscle.get("fork").is_some() {
                let fork = &muscle["fork"];
                let (lanes_min, lanes_max) = raw
                    .as_ref()
                    .map(|r| binding_lane_range(&r.bindings))
                    .unwrap_or((0, 0));
                json!({
                    "bindings": record["generic_bindings"],
                    "duration_seconds": record["duration_seconds"],
                    "frames": fork["frames"],
                    "lanes_field": fork["lanes"],
                    "lanes_max": lanes_max,
                    "lanes_min": lanes_min,
                    "name": name,
                    "rate": fork["sample_rate"],
                    "ress_size": record["fork_streamed_data"]["size"],
                    "status": "metadata",
                    "substream2_header_match": fork["substream2_header_match"],
                })
            } else {
                json!({"name": name, "status": "parsed_no_fork"})
            }
        }
        None => json!({"name": name, "status": "parse_failed"}),
    }
}

fn probe_line(blocks: &Path, name: &str) -> Value {
    let path = blocks.join(name);
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return json!({"blk": name, "size": size, "read_error": e.to_string()});
        }
    };
    let sha = fathom_core::evidence::sha256_hex(&bytes);
    match decode_container_entries_estate(&bytes) {
        Err(e) => json!({"blk": name, "sha256": sha, "size": size, "decode_error": e.message}),
        Ok((document, _undecoded, entries)) => {
            let entry_meta: Vec<Value> = entries
                .iter()
                .map(|(n, b)| json!({"name": n, "size": b.len()}))
                .collect();
            let dec = json!({
                "all_entries_verified": document["all_entries_verified"],
                "block_count": document["block_count"],
                "blocks_decoded": document["blocks_decoded"],
                "entry_count": document["entry_count"],
                "sub_container_count": document["sub_container_count"],
                "undecoded_block_count": document["undecoded_block_count"],
                "undecoded_blocks": document["undecoded_blocks"],
                "entries": entry_meta,
            });
            let mut clip_heads: Vec<Value> = Vec::new();
            let mut clip_metas: Vec<Value> = Vec::new();
            for (ename, ebytes) in &entries {
                if ename.ends_with(".resS") {
                    continue;
                }
                let source = SfSource::Memory(Rc::clone(ebytes));
                let Ok(summary) = source.parse_capped(1_000_000) else {
                    continue;
                };
                for payload in &summary.payloads {
                    if payload.class_id != 74 {
                        continue;
                    }
                    let Ok(Some(bytes)) = source.payload(&summary, payload) else {
                        continue;
                    };
                    let cname = clip_name(&bytes, summary.little);
                    clip_heads.push(json!({
                        "source": format!("{name}!{ename}"),
                        "path_id": payload.path_id,
                        "payload_bytes": payload.byte_size,
                        "name": cname,
                    }));
                    clip_metas.push(clip_meta(&bytes, summary.little, cname));
                }
            }
            json!({
                "blk": name, "sha256": sha, "size": size,
                "decode": dec, "clip_heads": clip_heads, "clip_meta": clip_metas,
            })
        }
    }
}

#[test]
fn zzz_clip_census_probe() {
    let Ok(blocks_dir) = std::env::var("ZZZ_PROBE_BLOCKS") else {
        return;
    };
    let out_dir = std::env::var("ZZZ_PROBE_OUT").expect("ZZZ_PROBE_OUT must be set");
    let threads: usize = std::env::var("ZZZ_PROBE_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    let blocks = PathBuf::from(&blocks_dir);
    let mut names: Vec<String> = std::fs::read_dir(&blocks)
        .expect("blocks dir readable")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".blk"))
        .collect();
    names.sort();
    let total = names.len();
    let mut done: HashSet<String> = HashSet::new();
    if let Ok(rd) = std::fs::read_dir(&out_dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("shard") {
                if let Ok(text) = std::fs::read_to_string(e.path()) {
                    for line in text.lines() {
                        if let Ok(v) = serde_json::from_str::<Value>(line) {
                            if let Some(b) = v.get("blk").and_then(Value::as_str) {
                                done.insert(b.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let todo: Vec<String> = names.into_iter().filter(|n| !done.contains(n)).collect();
    eprintln!(
        "zzz-probe: population={total} already_done={} todo={}",
        done.len(),
        todo.len()
    );
    let todo = Arc::new(todo);
    let blocks = Arc::new(blocks);
    let out_dir = Arc::new(PathBuf::from(out_dir));
    let idx = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for t in 0..threads {
        let todo2 = Arc::clone(&todo);
        let blocks2 = Arc::clone(&blocks);
        let out2 = Arc::clone(&out_dir);
        let idx2 = Arc::clone(&idx);
        handles.push(std::thread::spawn(move || {
            let shard = out2.join(format!("shard{t}.jsonl"));
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&shard)
                .expect("shard writable");
            loop {
                let i = idx2.fetch_add(1, Ordering::SeqCst);
                if i >= todo2.len() {
                    break;
                }
                let line = probe_line(&blocks2, &todo2[i]);
                writeln!(f, "{line}").expect("shard write");
                f.flush().expect("shard flush");
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread");
    }
    eprintln!("zzz-probe: chunk complete");
}

/// The pinned reproduction: the semantics lane's proven
/// clip (Monster_Palicus_Ani_Walk_B_Loop, payload
/// 27,264 B from 1000337454.blk) must parse under the
/// fork grammar to exactly the proven values.
#[test]
fn zzz_fork_pinned_clip() {
    let Ok(path) = std::env::var("ZZZ_FORK_PIN_PAYLOAD") else {
        return;
    };
    let bytes = std::fs::read(&path).expect("pinned payload readable");
    let (record, _curves, raw) =
        parse_animation_clip(&bytes, true, true).expect("fork clip parses end to end");
    assert_eq!(record["name"], json!("Monster_Palicus_Ani_Walk_B_Loop"));
    let fork = &record["muscle_clip"]["fork"];
    assert_eq!(fork["frames"], json!(118));
    assert_eq!(fork["sample_rate"], json!(60.0));
    let duration = record["duration_seconds"]
        .as_f64()
        .expect("duration present");
    assert!(
        (duration - 118.0 / 60.0).abs() < 1e-4,
        "duration {duration} != 1.9667"
    );
    assert_eq!(record["generic_bindings"], json!(254));
    assert_eq!(fork["lanes"], json!(814));
    assert_eq!(fork["lane_field"], json!(831));
    let raw = raw.expect("raw retained on the keyframe path");
    assert_eq!(binding_lane_range(&raw.bindings), (814, 814));
    assert_eq!(record["fork_streamed_data"]["size"], json!(27_720));
}

/// One-off payload dump for failure dissection: inert
/// unless ZZZ_DUMP_BLK names a .blk file and
/// ZZZ_DUMP_NAME a clip-name substring.
#[test]
fn zzz_dump_one_payload() {
    let Ok(blk) = std::env::var("ZZZ_DUMP_BLK") else {
        return;
    };
    let needle = std::env::var("ZZZ_DUMP_NAME").expect("ZZZ_DUMP_NAME");
    let out = std::env::var("ZZZ_DUMP_OUT").expect("ZZZ_DUMP_OUT");
    let bytes = std::fs::read(&blk).expect("blk readable");
    let (_doc, _u, entries) = decode_container_entries_estate(&bytes).expect("decode");
    for (ename, ebytes) in &entries {
        if ename.ends_with(".resS") {
            continue;
        }
        let source = SfSource::Memory(Rc::clone(ebytes));
        let Ok(summary) = source.parse_capped(1_000_000) else {
            continue;
        };
        for payload in &summary.payloads {
            if payload.class_id != 74 {
                continue;
            }
            let Ok(Some(pbytes)) = source.payload(&summary, payload) else {
                continue;
            };
            let cname = clip_name(&pbytes, summary.little).unwrap_or_default();
            if cname.contains(&needle) {
                std::fs::write(format!("{out}/{cname}.bin"), &pbytes).expect("write payload");
                eprintln!("dumped {cname} ({} bytes) from {ename}", pbytes.len());
                return;
            }
        }
    }
    panic!("clip {needle} not found in {blk}");
}

/// Specimen export (lane kc-zzz-curve, phase 1/2):
/// inert unless ZZZ_SPEC_BLOCKS_DIR, ZZZ_SPEC_LIST
/// (comma-separated .blk names) and ZZZ_SPEC_OUT are
/// set. For every fork-metadata AnimationClip in the
/// listed blocks, writes the payload bytes and the
/// companion .resS entry bytes (the first .resS entry
/// following the clip entry in the container entry
/// order, per the semantics record layout) via the
/// landed `decode_container_entries_estate` seam, plus
/// one manifest JSONL line per clip.
#[test]
fn zzz_specimen_export() {
    let Ok(blocks_dir) = std::env::var("ZZZ_SPEC_BLOCKS_DIR") else {
        return;
    };
    let list = std::env::var("ZZZ_SPEC_LIST").expect("ZZZ_SPEC_LIST");
    let out_dir = PathBuf::from(std::env::var("ZZZ_SPEC_OUT").expect("ZZZ_SPEC_OUT"));
    let payload_dir = out_dir.join("payloads");
    let ress_dir = out_dir.join("ress");
    std::fs::create_dir_all(&payload_dir).expect("payload dir");
    std::fs::create_dir_all(&ress_dir).expect("ress dir");
    let mut manifest = std::fs::File::create(out_dir.join("manifest.jsonl")).expect("manifest");
    let mut counts = json!({"blks": 0, "fork_clips": 0, "ress_written": 0});
    for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let bytes = std::fs::read(Path::new(&blocks_dir).join(name)).expect("blk readable");
        let (_doc, _u, entries) = decode_container_entries_estate(&bytes).expect("decode entries");
        counts["blks"] = json!(counts["blks"].as_u64().unwrap_or(0) + 1);
        for (i, (ename, ebytes)) in entries.iter().enumerate() {
            if ename.ends_with(".resS") {
                continue;
            }
            // Companion: first .resS entry after this entry.
            let companion = entries[i + 1..]
                .iter()
                .find(|(n, _)| n.ends_with(".resS"));
            let source = SfSource::Memory(Rc::clone(ebytes));
            let Ok(summary) = source.parse_capped(1_000_000) else {
                continue;
            };
            for payload in &summary.payloads {
                if payload.class_id != 74 {
                    continue;
                }
                let Ok(Some(pbytes)) = source.payload(&summary, payload) else {
                    continue;
                };
                let cname = clip_name(&pbytes, summary.little).unwrap_or_default();
                let meta = clip_meta(&pbytes, summary.little, Some(cname.clone()));
                if meta["status"] != json!("metadata") {
                    continue;
                }
                let stem = format!(
                    "{}__{}",
                    name.trim_end_matches(".blk"),
                    cname.replace(|ch: char| !ch.is_ascii_alphanumeric(), "_")
                );
                std::fs::write(payload_dir.join(format!("{stem}.bin")), &pbytes)
                    .expect("write payload");
                let mut ress_name: Option<String> = None;
                let mut ress_size: Option<usize> = None;
                if let Some((rn, rb)) = companion {
                    std::fs::write(ress_dir.join(format!("{stem}.resS")), rb.as_slice())
                        .expect("write ress");
                    ress_name = Some((*rn).clone());
                    ress_size = Some(rb.len());
                    counts["ress_written"] =
                        json!(counts["ress_written"].as_u64().unwrap_or(0) + 1);
                }
                counts["fork_clips"] = json!(counts["fork_clips"].as_u64().unwrap_or(0) + 1);
                writeln!(
                    manifest,
                    "{}",
                    json!({
                        "blk": name, "entry": ename, "clip": cname,
                        "payload_bytes": pbytes.len(),
                        "payload_sha256": fathom_core::evidence::sha256_hex(pbytes.as_slice()),
                        "ress_entry": ress_name, "ress_bytes": ress_size,
                        "frames": meta["frames"], "lanes": meta["lanes_max"],
                        "bindings": meta["bindings"], "rate": meta["rate"],
                        "ress_size_field": meta["ress_size"],
                    })
                )
                .expect("manifest line");
            }
        }
    }
    eprintln!("specimen-export: {counts}");
}
#[test]
fn zzz_bindprobe() {
    let Ok(path) = std::env::var("ZZZ_FORK_PIN_PAYLOAD") else { return; };
    let bytes = std::fs::read(&path).expect("pinned payload readable");
    let (record, _curves, raw) =
        crate::unity::parse_animation_clip(&bytes, true, true).expect("fork clip parses");
    let raw = raw.expect("raw retained");
    let mut transform_paths: Vec<u32> = Vec::new();
    let mut float_bindings = 0usize;
    let mut pptr = 0usize;
    let mut int_bindings = 0usize;
    let mut other = 0usize;
    for b in &raw.bindings {
        if b.is_pptr_curve { pptr += 1; continue; }
        if b.tail_flags[0] != 0 { int_bindings += 1; continue; }
        if b.type_id == 4 {
            if !transform_paths.contains(&b.path) { transform_paths.push(b.path); }
        } else { float_bindings += 1; }
    }
    eprintln!("bindings={} distinct_transform_paths={} float_bindings={} pptr={} int={} other={}",
        raw.bindings.len(), transform_paths.len(), float_bindings, pptr, int_bindings, other);
    eprintln!("record generic_bindings={}", record["generic_bindings"]);
    // attribute histogram for type-4 bindings
    let mut attrs: std::collections::BTreeMap<u32, usize> = Default::default();
    for b in &raw.bindings { if b.type_id == 4 && !b.is_pptr_curve { *attrs.entry(b.attribute).or_default() += 1; } }
    eprintln!("type4 attribute histogram: {attrs:?}");
    // are transform bindings grouped contiguously by path?
    let mut grouped = true;
    let mut seen: Vec<u32> = Vec::new();
    for b in &raw.bindings {
        if b.type_id != 4 || b.is_pptr_curve { continue; }
        if seen.last() == Some(&b.path) { continue; }
        if seen.contains(&b.path) { grouped = false; }
        seen.push(b.path);
    }
    eprintln!("transform bindings grouped by path: {grouped}");
}
