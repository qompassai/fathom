//! ZZZ fork-clip ACL decode and conversion (lane
//! kc-zzz-curve build leg, 2026-12-28).
//!
//! Clean-room decoder for the fork AnimationClip
//! payloads of Zenless Zone Zero, written from the
//! codec specification of record (hatch
//! `~/workspace/art-format-gaps-20261227/ZZZ-CODEC-SPEC.md`)
//! and the specimen-verified format model in the lane
//! record (hatch
//! `~/workspace/art-format-gaps-20261227/ZZZ-BUILD-RECORD.md`).
//! ACL upstream was a study oracle for the format only;
//! no upstream code is vendored or copied here.
//!
//! The identification (evidence-closed): a fork clip
//! payload carries ACL `compressed_tracks` blobs — a
//! transform blob (tag `0xac11ac11`, version 7–8,
//! algorithm 0, track-type 12) and usually a scalar
//! blob (same tag, version 100 = the HoYo patched
//! scalar format, track-type 0) — plus an 88-byte
//! `compressed_database` descriptor (tag `0xac11db01`)
//! binding them to the companion `.resS`, which is
//! ACL database bulk data holding the samples the
//! payload segments strip out.
//!
//! Refusal discipline: every structural identity the
//! specimens carry is checked exactly (FNV-1a blob
//! hashes, per-kind sub-track counts against the
//! header, per-segment bit-size identities, constant
//! region extent, `.resS` record grammar, descriptor
//! hash bindings, decoded lane total against the
//! caller's binding table). A clip that fails any
//! check is refused with the check named — never
//! repaired, never partially converted. Rotation
//! format other than 3 and the segment-range validity
//! bound are spec residual R1 gates: formats and
//! ranges the specimens did not verify are refused by
//! name (see the build record for the R1 evidence).

use std::path::Path;

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::ue_convert::{canonical_json, freeze_clip};
use crate::unity::{GenericBindingRow, parse_animation_clip};
use crate::unity_clip_census::binding_lane_range;

/// The ACL tracks tag (`compressed_tracks`).
const TAG_TRACKS: u32 = 0xac11_ac11;
/// The ACL database descriptor tag.
const TAG_DATABASE: u32 = 0xac11_db01;
/// FNV-1a/32 seed and prime (ACL buffer hashes).
const FNV_SEED: u32 = 0x811c_9dc5;
const FNV_PRIME: u32 = 0x0100_0193;
/// Rotation format the specimens verify (the pinned
/// family's format 3, drop-w variable). Any other
/// rotation format is spec residual R1: refused.
const ROTATION_FORMAT_VERIFIED: u32 = 3;
/// Rotation validity bound: a decoded rotation whose
/// |xyz|^2 exceeds this is a misassigned segment range
/// (spec residual R1) and refuses the clip. Legitimate
/// range-box corner overshoot reaches 1.238 on the
/// specimen set; observed misassignments reach 14.1.
const ROTATION_VALIDITY_MAX: f64 = 2.0;
/// Work bounds (Tiger Style: named, with units).
const TRACKS_MAX: u32 = 8192;
const SAMPLES_MAX: u32 = 1_000_000;
const SEGMENTS_MAX: u32 = 65_536;
/// The freeze format's own limits, enforced here so a
/// refusal names the format rule (mirrors the
/// MovieScene leg of `ue_convert`).
const CHANNELS_MAX: usize = 1024;
const KEYS_PER_CHANNEL_MAX: usize = 65_536;
/// Dummy sub-track marker in the variable list (the
/// rotation group is padded to a multiple of four with
/// dummies that carry format/range slots but no lane).
const DUMMY_TRACK: u32 = u32::MAX;

/// One decoded fork clip: dense per-frame samples for
/// every transform track (rotation as unit quaternions
/// xyzw, translation and scale as xyz) and every
/// scalar track, in track order.
pub struct ForkClip {
    /// Samples per track (frames).
    pub num_samples: u32,
    /// Sample rate in frames per second.
    pub sample_rate: f32,
    /// `[track][frame]` unit quaternions (x, y, z, w).
    pub rotation: Vec<Vec<[f32; 4]>>,
    /// `[track][frame]` translations (x, y, z).
    pub translation: Vec<Vec<[f32; 3]>>,
    /// `[track][frame]` scales (x, y, z).
    pub scale: Vec<Vec<[f32; 3]>>,
    /// `[track][frame]` scalar values.
    pub scalar: Vec<Vec<f32>>,
}

impl ForkClip {
    /// The lane total the binding table must account:
    /// ten lanes per transform track (4 rotation +
    /// 3 translation + 3 scale) plus one per scalar
    /// track — the census lane identity.
    pub fn lanes(&self) -> usize {
        self.rotation.len() * 10 + self.scalar.len()
    }
}

/// FNV-1a/32 over `bytes` (the ACL buffer hash).
fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = FNV_SEED;
    for byte in bytes {
        hash = (hash ^ u32::from(*byte)).wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Checked little-endian reads against untrusted
/// payload bytes; every failure is a named refusal.
fn u32_at(data: &[u8], off: usize) -> Result<u32, String> {
    let raw = data
        .get(off..off.checked_add(4).ok_or("offset overflow")?)
        .ok_or_else(|| format!("u32 read at {off} out of bounds ({} bytes)", data.len()))?;
    Ok(u32::from_le_bytes(raw.try_into().expect("four bytes")))
}

fn u16_at(data: &[u8], off: usize) -> Result<u16, String> {
    let raw = data
        .get(off..off.checked_add(2).ok_or("offset overflow")?)
        .ok_or_else(|| format!("u16 read at {off} out of bounds ({} bytes)", data.len()))?;
    Ok(u16::from_le_bytes(raw.try_into().expect("two bytes")))
}

fn f32_at(data: &[u8], off: usize) -> Result<f32, String> {
    Ok(f32::from_bits(u32_at(data, off)?))
}

/// A checked byte slice of `data`.
fn slice_at<'a>(data: &'a [u8], off: usize, len: usize) -> Result<&'a [u8], String> {
    let end = off.checked_add(len).ok_or("offset overflow")?;
    data.get(off..end)
        .ok_or_else(|| format!("slice at {off}..{end} out of bounds ({} bytes)", data.len()))
}

/// MSB-first bit reader over one segment source (the
/// payload segment bytes or one `.resS` chunk). Reads
/// past the end yield zero bits, as the file omits
/// final padding; reads are bounded to the source
/// length plus 16 zero bytes, the prototype-proven
/// allowance.
struct BitReader<'a> {
    bytes: &'a [u8],
    pos_bits: usize,
    limit_bits: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        BitReader {
            bytes,
            pos_bits: 0,
            limit_bits: (bytes.len() + 16) * 8,
        }
    }

    fn read(&mut self, num_bits: u32) -> Result<u32, String> {
        if num_bits > 32 {
            return Err(format!("bit read of {num_bits} exceeds 32"));
        }
        let end = self
            .pos_bits
            .checked_add(num_bits as usize)
            .ok_or("bit position overflow")?;
        if end > self.limit_bits {
            return Err("bit overrun past segment source".to_string());
        }
        let mut value: u32 = 0;
        for _ in 0..num_bits {
            let byte = self.bytes.get(self.pos_bits / 8).copied().unwrap_or(0);
            let bit = (byte >> (7 - (self.pos_bits % 8))) & 1;
            value = (value << 1) | u32::from(bit);
            self.pos_bits += 1;
        }
        Ok(value)
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        Ok(f32::from_bits(self.read(32)?))
    }
}

/// The 32-byte `compressed_tracks` buffer header.
struct TracksHeader {
    size: u32,
    hash: u32,
    version: u16,
    track_type: u8,
    num_tracks: u32,
    num_samples: u32,
    sample_rate: f32,
    misc: u32,
}

/// Parse and hash-verify one tracks buffer header at
/// `off` (the buffer start, eight bytes before its
/// tag). The FNV check covers bytes [8, size) of the
/// buffer, per the native `is_valid`.
fn tracks_header(data: &[u8], off: usize) -> Result<TracksHeader, String> {
    let size = u32_at(data, off)?;
    let hash = u32_at(data, off + 4)?;
    if u32_at(data, off + 8)? != TAG_TRACKS {
        return Err(format!("buffer at {off} does not carry the tracks tag"));
    }
    let version = u16_at(data, off + 12)?;
    let algorithm = *data.get(off + 14).ok_or("header out of bounds")?;
    if algorithm != 0 {
        return Err(format!("algorithm {algorithm} is not the ACL stock 0"));
    }
    let track_type = *data.get(off + 15).ok_or("header out of bounds")?;
    let num_tracks = u32_at(data, off + 16)?;
    let num_samples = u32_at(data, off + 20)?;
    let sample_rate = f32_at(data, off + 24)?;
    let misc = u32_at(data, off + 28)?;
    if size < 32 || off.checked_add(size as usize).ok_or("size overflow")? > data.len() {
        return Err(format!(
            "buffer at {off} declares size {size} outside the payload ({} bytes)",
            data.len()
        ));
    }
    if num_tracks > TRACKS_MAX {
        return Err(format!(
            "track count {num_tracks} over the bound {TRACKS_MAX}"
        ));
    }
    if num_samples == 0 || num_samples > SAMPLES_MAX {
        return Err(format!(
            "sample count {num_samples} outside 1..={SAMPLES_MAX}"
        ));
    }
    if !sample_rate.is_finite() || sample_rate <= 0.0 {
        return Err(format!(
            "sample rate {sample_rate} is not positive and finite"
        ));
    }
    let body = slice_at(data, off + 8, (size - 8) as usize)?;
    if fnv1a(body) != hash {
        return Err(format!("buffer at {off} fails its FNV-1a hash check"));
    }
    Ok(TracksHeader {
        size,
        hash,
        version,
        track_type,
        num_tracks,
        num_samples,
        sample_rate,
        misc,
    })
}

/// Locate the tracks buffers and the database
/// descriptor in a fork payload by their tags. Returns
/// (transform offset, scalar offset, descriptor
/// offset); offsets address buffer starts (tag − 8).
fn find_buffers(data: &[u8]) -> Result<(Option<usize>, Option<usize>, Option<usize>), String> {
    let mut transform: Option<usize> = None;
    let mut scalar: Option<usize> = None;
    let mut descriptor: Option<usize> = None;
    let mut pos = 0usize;
    while let Some(rel) = find_tag(&data[pos..], &TAG_TRACKS.to_le_bytes()) {
        let tag_at = pos + rel;
        if tag_at >= 8 {
            let off = tag_at - 8;
            let track_type = data.get(off + 15).copied().unwrap_or(u8::MAX);
            match track_type {
                12 => {
                    if transform.is_some() {
                        return Err("payload carries two transform tracks buffers".to_string());
                    }
                    transform = Some(off);
                }
                0 => {
                    if scalar.is_some() {
                        return Err("payload carries two scalar tracks buffers".to_string());
                    }
                    scalar = Some(off);
                }
                _ => {}
            }
        }
        pos = tag_at + 4;
    }
    if let Some(rel) = find_tag(data, &TAG_DATABASE.to_le_bytes()) {
        if rel >= 8 {
            descriptor = Some(rel - 8);
        }
    }
    Ok((transform, scalar, descriptor))
}

/// First occurrence of `needle` in `haystack`.
fn find_tag(haystack: &[u8], needle: &[u8; 4]) -> Option<usize> {
    haystack
        .windows(4)
        .position(|window| window == needle.as_slice())
}

/// One (min, extent) range entry.
type RangeEntry = ([f32; 3], [f32; 3]);

/// Untranspose range data: per kind, entries are
/// stored in groups of up to four as six rows
/// (min x/y/z, extent x/y/z) of group-width values.
/// `raw` is the flat component stream (floats for the
/// clip range, bytes for a segment range); the entry
/// count per kind is `counts`.
fn build_range<T: Copy>(
    raw: &[T],
    counts: &[usize],
    read: fn(&T) -> f32,
) -> Result<Vec<RangeEntry>, String> {
    let total: usize = counts.iter().sum();
    if raw.len() != total * 6 {
        return Err(format!(
            "range data carries {} values for {total} entries ({} expected)",
            raw.len(),
            total * 6
        ));
    }
    let mut out = Vec::with_capacity(total);
    let mut pos = 0usize;
    for &count in counts {
        let mut done = 0usize;
        while done < count {
            let width = (count - done).min(4);
            let group = &raw[pos..pos + 6 * width];
            pos += 6 * width;
            for j in 0..width {
                let min = [
                    read(&group[j]),
                    read(&group[width + j]),
                    read(&group[2 * width + j]),
                ];
                let extent = [
                    read(&group[3 * width + j]),
                    read(&group[4 * width + j]),
                    read(&group[5 * width + j]),
                ];
                out.push((min, extent));
            }
            done += width;
        }
    }
    Ok(out)
}

/// Build one segment's range entries from its raw
/// bytes, with the native per-kind layout (R1 record,
/// Rule A): rotation entries are stored transposed in
/// groups of four (the rotation count is already
/// padded to a multiple of four), while translation
/// and scale entries are stored sequentially — six
/// consecutive bytes each (min xyz, extent xyz).
fn build_segment_range(raw: &[u8], counts: &[usize]) -> Result<Vec<RangeEntry>, String> {
    let total: usize = counts.iter().sum();
    if raw.len() != total * 6 {
        return Err(format!(
            "segment range data carries {} bytes for {total} entries ({} expected)",
            raw.len(),
            total * 6
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend(build_range(
        &raw[..counts[KIND_R] * 6],
        &counts[KIND_R..=KIND_R],
        |v| f32::from(*v),
    )?);
    let mut start = counts[KIND_R] * 6;
    for &count in &counts[KIND_T..] {
        for i in 0..count {
            let e = &raw[start + 6 * i..start + 6 * i + 6];
            out.push((
                [f32::from(e[0]), f32::from(e[1]), f32::from(e[2])],
                [f32::from(e[3]), f32::from(e[4]), f32::from(e[5])],
            ));
        }
        start += count * 6;
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Transform blob (stock ACL path, version 7–8,
// track-type 12). Layout per the spec of record as
// verified against the specimen set; see the build
// record for the verified model and its residuals.
// ---------------------------------------------------------------------

/// Sub-track kind indices in the packed type blocks.
const KIND_R: usize = 0;
const KIND_T: usize = 1;
const KIND_S: usize = 2;

/// The parsed transform header block: everything the
/// segment decode needs, with all header identities
/// already reconciled.
struct TransformHead {
    size: u32,
    num_samples: u32,
    sample_rate: f32,
    /// The variable list: (track, kind) in stream
    /// order — animated rotations (with the group's
    /// dummy padding), then translations, then scales.
    anim_var: Vec<(u32, usize)>,
    /// Clip-range index per variable entry, or -1 for
    /// a dummy (dummies are excluded from the clip
    /// range, which covers real animated sub-tracks).
    real_index: Vec<i64>,
    /// Per-kind variable counts (dummies included in
    /// the rotation count) for segment range building.
    var_counts: [usize; 3],
    /// Kind count actually present (2 without scale).
    num_kinds: usize,
    clip_range: Vec<RangeEntry>,
    /// Constant sub-track values: (track, kind) to the
    /// stored triple (rotations carry xyz; w is
    /// reconstructed like the animated path).
    const_values: Vec<((u32, usize), [f32; 3])>,
    seg_headers: Vec<[u32; 5]>,
    seg_starts: Vec<u32>,
}

/// Read the 13 header words after the tracks header.
fn header_words(data: &[u8], base: usize) -> Result<[u32; 13], String> {
    let mut words = [0u32; 13];
    for (i, word) in words.iter_mut().enumerate() {
        *word = u32_at(data, base + i * 4)?;
    }
    Ok(words)
}

/// Parse the packed 2-bit sub-track types: one block
/// per kind, each block padded to a multiple of 16
/// codes (one u32), codes MSB-first within each word.
fn sub_track_types(
    data: &[u8],
    base: usize,
    offset: u32,
    num_tracks: u32,
    num_kinds: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let stride = (num_tracks as usize).div_ceil(16) * 16;
    let word_count = (stride * num_kinds).div_ceil(16);
    let mut codes: Vec<u8> = Vec::with_capacity(word_count * 16);
    for w in 0..word_count {
        let word = u32_at(data, base + offset as usize + w * 4)?;
        for i in 0..16 {
            codes.push(((word >> (30 - 2 * i)) & 3) as u8);
        }
    }
    let mut blocks = Vec::with_capacity(num_kinds);
    for kind in 0..num_kinds {
        let block = &codes[kind * stride..kind * stride + num_tracks as usize];
        blocks.push(block.to_vec());
    }
    Ok(blocks)
}

/// Parse and reconcile the transform header block.
fn parse_transform_head(data: &[u8], off: usize) -> Result<TransformHead, String> {
    let header = tracks_header(data, off)?;
    let rotation_format = (header.misc >> 8) & 3;
    if rotation_format != ROTATION_FORMAT_VERIFIED {
        return Err(format!(
            "rotation format {rotation_format} unverified (spec R1)"
        ));
    }
    if header.version != 7 && header.version != 8 {
        return Err(format!("transform version {} refused", header.version));
    }
    if header.track_type != 12 {
        return Err(format!(
            "transform track_type {} refused",
            header.track_type
        ));
    }
    let base = off + 32;
    let words = header_words(data, base)?;
    let num_segments = words[0];
    if num_segments == 0 || num_segments > SEGMENTS_MAX {
        return Err(format!(
            "segment count {num_segments} outside 1..={SEGMENTS_MAX}"
        ));
    }
    let num_variable = words[1];
    let has_scale = header.misc & 1 != 0;
    let num_kinds = if has_scale { 3 } else { 2 };
    let mut seg_starts: Vec<u32> = Vec::with_capacity(num_segments as usize + 1);
    for i in 0..num_segments as usize {
        seg_starts.push(u32_at(data, base + 52 + i * 4)?);
    }
    seg_starts.push(header.num_samples);
    for pair in seg_starts.windows(2) {
        if pair[1] < pair[0] || pair[1] > header.num_samples {
            return Err(
                "segment start indices are not monotone within the sample count".to_string(),
            );
        }
    }
    let types = sub_track_types(data, base, words[10], header.num_tracks, num_kinds)?;
    let mut anim: Vec<(u32, usize)> = Vec::new();
    let mut consts: Vec<(u32, usize)> = Vec::new();
    let mut anim_counts = [0usize; 3];
    let mut const_counts = [0usize; 3];
    for kind in 0..num_kinds {
        for (track, &code) in types[kind].iter().enumerate() {
            match code {
                2 => {
                    anim.push((track as u32, kind));
                    anim_counts[kind] += 1;
                }
                1 => {
                    consts.push((track as u32, kind));
                    const_counts[kind] += 1;
                }
                0 => {}
                other => return Err(format!("sub-track type code {other} refused")),
            }
        }
    }
    let header_anim = [words[2], words[3], words[4]];
    let header_const = [words[5], words[6], words[7]];
    for kind in 0..num_kinds {
        if anim_counts[kind] != header_anim[kind] as usize
            || const_counts[kind] != header_const[kind] as usize
        {
            return Err(format!(
                "kind {kind} count mismatch: types give {} animated / {} constant, header says {} / {}",
                anim_counts[kind], const_counts[kind], header_anim[kind], header_const[kind]
            ));
        }
    }
    // The rotation group is padded to a multiple of
    // four with dummy variable entries.
    let pad = (4 - anim_counts[KIND_R] % 4) % 4;
    if anim.len() + pad != num_variable as usize {
        return Err(format!(
            "variable count {num_variable} != animated {} + rotation pad {pad}",
            anim.len()
        ));
    }
    let mut anim_var: Vec<(u32, usize)> = Vec::with_capacity(num_variable as usize);
    let mut real_index: Vec<i64> = Vec::with_capacity(num_variable as usize);
    for (i, &entry) in anim.iter().enumerate() {
        if i == anim_counts[KIND_R] {
            for _ in 0..pad {
                anim_var.push((DUMMY_TRACK, KIND_R));
                real_index.push(-1);
            }
        }
        anim_var.push(entry);
        real_index.push(i as i64);
    }
    if anim_counts[KIND_R] == anim.len() {
        for _ in 0..pad {
            anim_var.push((DUMMY_TRACK, KIND_R));
            real_index.push(-1);
        }
    }
    let mut var_counts = [0usize; 3];
    for &(_, kind) in &anim_var {
        var_counts[kind] += 1;
    }
    // Clip range: real animated sub-tracks only.
    let float_count = anim.len() * 6;
    let mut raw: Vec<f32> = Vec::with_capacity(float_count);
    for i in 0..float_count {
        raw.push(f32_at(data, base + words[12] as usize + i * 4)?);
    }
    let clip_range = build_range(&raw, &anim_counts[..num_kinds], |v| *v)?;
    // Constant sub-track values, in kind order.
    let mut cursor = base + words[11] as usize;
    let const_end = base + words[12] as usize;
    let mut const_values = Vec::with_capacity(consts.len());
    for kind in 0..num_kinds {
        let kind_tracks: Vec<u32> = consts
            .iter()
            .filter(|(_, k)| *k == kind)
            .map(|&(track, _)| track)
            .collect();
        if kind == KIND_R {
            // Rule B: constant rotations are stored
            // transposed in groups of up to four —
            // three component rows (x, y, z) of
            // group-width floats per group.
            let mut done = 0usize;
            while done < kind_tracks.len() {
                let width = (kind_tracks.len() - done).min(4);
                let mut rows = [[0f32; 4]; 3];
                for row in &mut rows {
                    for slot in &mut row[..width] {
                        *slot = f32_at(data, cursor)?;
                        cursor += 4;
                    }
                }
                for (j, &track) in kind_tracks[done..done + width].iter().enumerate() {
                    const_values.push(((track, kind), [rows[0][j], rows[1][j], rows[2][j]]));
                }
                done += width;
            }
            continue;
        }
        for &track in &kind_tracks {
            let mut triple = [0f32; 3];
            for slot in &mut triple {
                *slot = f32_at(data, cursor)?;
                cursor += 4;
            }
            const_values.push(((track, kind), triple));
        }
    }
    if cursor != const_end {
        return Err(format!(
            "constant region extent mismatch: consumed {} bytes, header extent {}",
            cursor - base,
            words[12]
        ));
    }
    let mut seg_headers = Vec::with_capacity(num_segments as usize);
    for i in 0..num_segments as usize {
        let mut seg_header = [0u32; 5];
        for (j, word) in seg_header.iter_mut().enumerate() {
            *word = u32_at(data, base + words[9] as usize + i * 20 + j * 4)?;
        }
        seg_headers.push(seg_header);
    }
    Ok(TransformHead {
        size: header.size,
        num_samples: header.num_samples,
        sample_rate: header.sample_rate,
        anim_var,
        real_index,
        var_counts,
        num_kinds,
        clip_range,
        const_values,
        seg_headers,
        seg_starts,
    })
}

/// The dequantised value of one sub-track sample.
fn dequant(
    quantized: [u32; 3],
    bits: u32,
    clip_entry: &RangeEntry,
    seg_entry: Option<&RangeEntry>,
) -> [f32; 3] {
    let (clip_min, clip_extent) = clip_entry;
    let mut out = [0f32; 3];
    if bits == 0 {
        for c in 0..3 {
            out[c] = match seg_entry {
                Some((seg_min, _)) => clip_min[c] + (seg_min[c] / 255.0) * clip_extent[c],
                None => clip_min[c],
            };
        }
        return out;
    }
    let denom = ((1u64 << bits) - 1) as f32;
    for c in 0..3 {
        let t = quantized[c] as f32 / denom;
        out[c] = match seg_entry {
            Some((seg_min, seg_extent)) => {
                let seg_min_v = clip_min[c] + (seg_min[c] / 255.0) * clip_extent[c];
                let seg_ext_v = (seg_extent[c] / 255.0) * clip_extent[c];
                seg_min_v + t * seg_ext_v
            }
            None => clip_min[c] + t * clip_extent[c],
        };
    }
    out
}

/// Decode every segment of the transform blob into
/// the output arrays (animated entries only; the
/// caller pre-filled defaults and constants).
#[allow(clippy::too_many_arguments)]
fn decode_transform_segments(
    data: &[u8],
    off: usize,
    head: &TransformHead,
    chunks: Option<&[&[u8]]>,
    rotation: &mut [Vec<[f32; 4]>],
    translation: &mut [Vec<[f32; 3]>],
    scale: &mut [Vec<[f32; 3]>],
) -> Result<(), String> {
    let base = off + 32;
    let num_segments = head.seg_headers.len();
    let num_variable = head.anim_var.len();
    let range_size = if num_segments > 1 {
        6 * num_variable
    } else {
        0
    };
    for (seg, seg_header) in head.seg_headers.iter().enumerate() {
        let seg_data = base + seg_header[3] as usize;
        let format = slice_at(data, seg_data, num_variable)?;
        let mut sums = [0u32; 3];
        for (ai, &(_, kind)) in head.anim_var.iter().enumerate() {
            sums[kind] += u32::from(format[ai]);
        }
        if 3 * sums[KIND_R] != seg_header[1]
            || 3 * sums[KIND_T] != seg_header[2]
            || seg_header[0] != seg_header[1] + seg_header[2] + 3 * sums[KIND_S]
        {
            return Err(format!(
                "seg{seg} bit-size identity fails: pose={} rot={} trans={} vs format sums r{} t{} s{}",
                seg_header[0], seg_header[1], seg_header[2], sums[0], sums[1], sums[2]
            ));
        }
        let seg_range = if num_segments > 1 {
            // Rule A: the native seek starts the range
            // block at align2(seg_data + num_variable);
            // the pad is the parity of the segment data
            // offset plus the variable count. The bit
            // data start below is unchanged: the pad is
            // always absorbed by its 4-byte alignment.
            let pad = (seg_header[3] as usize + num_variable) & 1;
            let raw = slice_at(data, seg_data + num_variable + pad, range_size)?;
            Some(build_segment_range(
                raw,
                &head.var_counts[..head.num_kinds],
            )?)
        } else {
            None
        };
        let rel = seg_header[3] as usize + num_variable + range_size;
        let bit_start = base + (rel + 3) / 4 * 4;
        let seg_end = if seg + 1 < num_segments {
            head.seg_headers[seg + 1][3]
        } else {
            head.size - 32
        };
        let seg_end_abs = base + seg_end as usize;
        if bit_start > seg_end_abs {
            return Err(format!("seg{seg} bit data starts past its segment end"));
        }
        let tier0 = slice_at(data, bit_start, seg_end_abs - bit_start)?;
        let seg_samples = (head.seg_starts[seg + 1] - head.seg_starts[seg]) as usize;
        if seg_samples > 32 {
            return Err(format!(
                "seg{seg} spans {seg_samples} samples; the one-word sample bitset cannot carry it"
            ));
        }
        let indices = seg_header[4];
        let mut tier: Vec<usize> = Vec::new();
        let mut rest: Vec<usize> = Vec::new();
        match chunks {
            None => {
                // No database: every sample must be
                // present in the payload segment.
                if seg_samples > 32 || indices != full_mask(seg_samples) {
                    return Err(format!(
                        "seg{seg} strips samples to a database but no descriptor/.resS was supplied"
                    ));
                }
                tier = (0..seg_samples).collect();
            }
            Some(_) => {
                for i in 0..seg_samples {
                    if (indices >> (31 - i)) & 1 == 1 {
                        tier.push(i);
                    } else {
                        rest.push(i);
                    }
                }
            }
        }
        let chunk =
            if rest.is_empty() {
                None
            } else {
                match chunks {
                    Some(all) => Some(*all.get(seg).ok_or_else(|| {
                        format!("seg{seg} needs a database chunk, none available")
                    })?),
                    None => None,
                }
            };
        let sources: [(&[u8], &[usize]); 2] = [(tier0, &tier), (chunk.unwrap_or(&[]), &rest)];
        for (source, samples) in sources {
            if samples.is_empty() {
                continue;
            }
            let mut reader = BitReader::new(source);
            for &sample in samples {
                let frame = (head.seg_starts[seg] as usize + sample) as u32;
                decode_one_sample(
                    &mut reader,
                    format,
                    head,
                    seg_range.as_deref(),
                    frame,
                    rotation,
                    translation,
                    scale,
                )?;
            }
        }
    }
    Ok(())
}

/// The sample-indices word with the first `count`
/// sample bits set (samples are MSB-first).
fn full_mask(count: usize) -> u32 {
    if count == 0 {
        0
    } else if count >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - count)
    }
}

/// Decode one sample's variable sub-tracks from the
/// bit stream, in variable-list order.
#[allow(clippy::too_many_arguments)]
fn decode_one_sample(
    reader: &mut BitReader,
    format: &[u8],
    head: &TransformHead,
    seg_range: Option<&[RangeEntry]>,
    frame: u32,
    rotation: &mut [Vec<[f32; 4]>],
    translation: &mut [Vec<[f32; 3]>],
    scale: &mut [Vec<[f32; 3]>],
) -> Result<(), String> {
    for (ai, &(track, kind)) in head.anim_var.iter().enumerate() {
        let bits = u32::from(format[ai]);
        if bits == 32 {
            let value = [reader.read_f32()?, reader.read_f32()?, reader.read_f32()?];
            if track != DUMMY_TRACK {
                store_triple(value, kind, track, frame, rotation, translation, scale);
            }
            continue;
        }
        if bits == 0 {
            if track != DUMMY_TRACK {
                let clip_entry = &head.clip_range[head.real_index[ai] as usize];
                let seg_entry = seg_range.map(|range| &range[ai]);
                let value = dequant([0, 0, 0], 0, clip_entry, seg_entry);
                store_triple(value, kind, track, frame, rotation, translation, scale);
            }
            continue;
        }
        let quantized = [reader.read(bits)?, reader.read(bits)?, reader.read(bits)?];
        if track == DUMMY_TRACK {
            continue;
        }
        let clip_entry = &head.clip_range[head.real_index[ai] as usize];
        let seg_entry = seg_range.map(|range| &range[ai]);
        let value = dequant(quantized, bits, clip_entry, seg_entry);
        store_triple(value, kind, track, frame, rotation, translation, scale);
    }
    Ok(())
}

/// Store one decoded triple into the output array of
/// its kind.
fn store_triple(
    value: [f32; 3],
    kind: usize,
    track: u32,
    frame: u32,
    rotation: &mut [Vec<[f32; 4]>],
    translation: &mut [Vec<[f32; 3]>],
    scale: &mut [Vec<[f32; 3]>],
) {
    let frame = frame as usize;
    match kind {
        KIND_R => {
            let slot = &mut rotation[track as usize][frame];
            slot[0] = value[0];
            slot[1] = value[1];
            slot[2] = value[2];
        }
        KIND_T => translation[track as usize][frame] = value,
        _ => scale[track as usize][frame] = value,
    }
}

/// Reconstruct w and normalise one rotation, checking
/// the R1 validity bound on the way.
fn finish_rotation(xyz: [f32; 3], track: u32, frame: u32) -> Result<[f32; 4], String> {
    let s = f64::from(xyz[0]).powi(2) + f64::from(xyz[1]).powi(2) + f64::from(xyz[2]).powi(2);
    if !s.is_finite() || s > ROTATION_VALIDITY_MAX {
        return Err(format!(
            "rotation range validity: frame {frame} track {track}R |xyz|^2 {s:.3} over the bound {ROTATION_VALIDITY_MAX} (spec R1 residual)"
        ));
    }
    let w = (1.0 - s).max(0.0).sqrt();
    let norm = (s + w * w).sqrt().max(f64::MIN_POSITIVE);
    Ok([
        (f64::from(xyz[0]) / norm) as f32,
        (f64::from(xyz[1]) / norm) as f32,
        (f64::from(xyz[2]) / norm) as f32,
        (w / norm) as f32,
    ])
}

/// Decode the transform blob at `off` into dense
/// per-track arrays.
fn decode_transform(
    data: &[u8],
    off: usize,
    num_tracks: u32,
    chunks: Option<&[&[u8]]>,
) -> Result<
    (
        Vec<Vec<[f32; 4]>>,
        Vec<Vec<[f32; 3]>>,
        Vec<Vec<[f32; 3]>>,
        f32,
    ),
    String,
> {
    let head = parse_transform_head(data, off)?;
    let frames = head.num_samples as usize;
    let tracks = num_tracks as usize;
    let mut rotation = vec![vec![[0.0, 0.0, 0.0, 1.0]; frames]; tracks];
    let mut translation = vec![vec![[0.0; 3]; frames]; tracks];
    let mut scale = vec![vec![[1.0; 3]; frames]; tracks];
    // Constants broadcast over every frame.
    for &((track, kind), triple) in &head.const_values {
        for frame in 0..frames {
            store_triple(
                triple,
                kind,
                track,
                frame as u32,
                &mut rotation,
                &mut translation,
                &mut scale,
            );
        }
    }
    decode_transform_segments(
        data,
        off,
        &head,
        chunks,
        &mut rotation,
        &mut translation,
        &mut scale,
    )?;
    // Rotation finalisation for animated and constant
    // rotations alike (defaults stay identity): the
    // stored w slot is a placeholder until here.
    let mut animated_or_const: Vec<bool> = vec![false; tracks];
    for &(track, kind) in head.anim_var.iter() {
        if kind == KIND_R && track != DUMMY_TRACK {
            animated_or_const[track as usize] = true;
        }
    }
    for &((track, kind), _) in &head.const_values {
        if kind == KIND_R {
            animated_or_const[track as usize] = true;
        }
    }
    for (track, needed) in animated_or_const.iter().enumerate() {
        if !needed {
            continue;
        }
        for frame in 0..frames {
            let xyz = [
                rotation[track][frame][0],
                rotation[track][frame][1],
                rotation[track][frame][2],
            ];
            rotation[track][frame] = finish_rotation(xyz, track as u32, frame as u32)?;
        }
    }
    for track in 0..tracks {
        for frame in 0..frames {
            for value in translation[track][frame]
                .iter()
                .chain(scale[track][frame].iter())
            {
                if !value.is_finite() {
                    return Err(format!(
                        "frame {frame} track {track} carries a non-finite value"
                    ));
                }
            }
        }
    }
    Ok((rotation, translation, scale, head.sample_rate))
}

// ---------------------------------------------------------------------
// Scalar blob (the HoYo patched format, version 100,
// track-type 0). Layout verified by the pinned clip's
// decode; see the build record.
// ---------------------------------------------------------------------

/// The parsed HoYo scalar header block.
struct ScalarHead {
    num_samples: u32,
    sample_rate: f32,
    /// Animated track indices, in track order.
    anim: Vec<u32>,
    /// Constant values: (track, value) in track order.
    consts: Vec<(u32, f32)>,
    /// (min, extent) per animated track, in track
    /// order, aligned with `anim`.
    ranges: Vec<(f32, f32)>,
    seg_headers: Vec<[u32; 5]>,
    seg_starts: Vec<u32>,
    /// `range_data_size`: the segment format-byte count
    /// (equals the animated track count).
    format_count: usize,
}

/// Parse and reconcile the scalar header block.
fn parse_scalar_head(data: &[u8], off: usize) -> Result<ScalarHead, String> {
    let header = tracks_header(data, off)?;
    if header.version != 100 {
        return Err(format!("scalar version {} refused", header.version));
    }
    if header.track_type != 0 {
        return Err(format!("scalar track_type {} refused", header.track_type));
    }
    let base = off + 32;
    let mut words = [0u32; 7];
    for (i, word) in words.iter_mut().enumerate() {
        *word = u32_at(data, base + i * 4)?;
    }
    let range_data_size = words[0] as usize;
    let num_segments = words[1];
    if num_segments == 0 || num_segments > SEGMENTS_MAX {
        return Err(format!(
            "scalar segment count {num_segments} outside 1..={SEGMENTS_MAX}"
        ));
    }
    // A one-segment blob carries a degenerate starts
    // array (the word at +28 is the constant 24, not a
    // start index); its only segment starts at 0.
    let seg_starts = if num_segments == 1 {
        vec![0, header.num_samples]
    } else {
        let mut starts: Vec<u32> = Vec::with_capacity(num_segments as usize + 1);
        for i in 0..num_segments as usize {
            starts.push(u32_at(data, base + 28 + i * 4)?);
        }
        starts.push(header.num_samples);
        starts
    };
    for pair in seg_starts.windows(2) {
        if pair[1] < pair[0] || pair[1] > header.num_samples {
            return Err(
                "scalar segment starts are not monotone within the sample count".to_string(),
            );
        }
    }
    // Track type codes: packed 2-bit per track,
    // MSB-first in u32 entries.
    let word_count = (header.num_tracks as usize).div_ceil(16);
    let mut codes: Vec<u8> = Vec::with_capacity(word_count * 16);
    for w in 0..word_count {
        let word = u32_at(data, base + words[3] as usize + w * 4)?;
        for i in 0..16 {
            codes.push(((word >> (30 - 2 * i)) & 3) as u8);
        }
    }
    codes.truncate(header.num_tracks as usize);
    let mut anim: Vec<u32> = Vec::new();
    let mut const_tracks: Vec<u32> = Vec::new();
    for (track, &code) in codes.iter().enumerate() {
        match code {
            2 => anim.push(track as u32),
            1 => const_tracks.push(track as u32),
            0 => {}
            other => return Err(format!("scalar track type code {other} refused")),
        }
    }
    if range_data_size != anim.len() {
        return Err(format!(
            "scalar range_data_size {range_data_size} != animated track count {}",
            anim.len()
        ));
    }
    let mut consts = Vec::with_capacity(const_tracks.len());
    for (i, &track) in const_tracks.iter().enumerate() {
        consts.push((track, f32_at(data, base + words[5] as usize + i * 4)?));
    }
    let mut ranges = Vec::with_capacity(anim.len());
    for i in 0..anim.len() {
        let min = f32_at(data, base + words[6] as usize + i * 8)?;
        let extent = f32_at(data, base + words[6] as usize + i * 8 + 4)?;
        ranges.push((min, extent));
    }
    let mut seg_headers = Vec::with_capacity(num_segments as usize);
    for i in 0..num_segments as usize {
        let mut seg_header = [0u32; 5];
        for (j, word) in seg_header.iter_mut().enumerate() {
            *word = u32_at(data, base + words[2] as usize + i * 20 + j * 4)?;
        }
        seg_headers.push(seg_header);
    }
    Ok(ScalarHead {
        num_samples: header.num_samples,
        sample_rate: header.sample_rate,
        anim,
        consts,
        ranges,
        seg_headers,
        seg_starts,
        format_count: range_data_size,
    })
}

/// Decode the scalar blob at `off`.
fn decode_scalar(
    data: &[u8],
    off: usize,
    num_tracks: u32,
    size: u32,
    chunks: Option<&[&[u8]]>,
) -> Result<Vec<Vec<f32>>, String> {
    let head = parse_scalar_head(data, off)?;
    let base = off + 32;
    let frames = head.num_samples as usize;
    let mut out = vec![vec![0.0f32; frames]; num_tracks as usize];
    for &(track, value) in &head.consts {
        for slot in &mut out[track as usize] {
            *slot = value;
        }
    }
    let num_segments = head.seg_headers.len();
    for (seg, seg_header) in head.seg_headers.iter().enumerate() {
        let seg_data = base + seg_header[3] as usize;
        let format = slice_at(data, seg_data, head.format_count)?;
        let sum: u32 = format.iter().map(|b| u32::from(*b)).sum();
        if sum != seg_header[0] {
            return Err(format!(
                "scalar seg{seg} bit-size identity fails: pose={} vs format sum {sum}",
                seg_header[0]
            ));
        }
        let rel = seg_header[3] as usize + head.format_count;
        let bit_start = base + (rel + 3) / 4 * 4;
        let seg_end = if seg + 1 < num_segments {
            head.seg_headers[seg + 1][3]
        } else {
            size - 32
        };
        let seg_end_abs = base + seg_end as usize;
        if bit_start > seg_end_abs {
            return Err(format!(
                "scalar seg{seg} bit data starts past its segment end"
            ));
        }
        let tier0 = slice_at(data, bit_start, seg_end_abs - bit_start)?;
        let seg_samples = (head.seg_starts[seg + 1] - head.seg_starts[seg]) as usize;
        if seg_samples > 32 {
            return Err(format!(
                "scalar seg{seg} spans {seg_samples} samples; the one-word sample bitset cannot carry it"
            ));
        }
        let indices = seg_header[4];
        let mut tier: Vec<usize> = Vec::new();
        let mut rest: Vec<usize> = Vec::new();
        match chunks {
            None => {
                if indices != full_mask(seg_samples) {
                    return Err(format!(
                        "scalar seg{seg} strips samples to a database but no descriptor/.resS was supplied"
                    ));
                }
                tier = (0..seg_samples).collect();
            }
            Some(_) => {
                for i in 0..seg_samples {
                    if (indices >> (31 - i)) & 1 == 1 {
                        tier.push(i);
                    } else {
                        rest.push(i);
                    }
                }
            }
        }
        let chunk = if rest.is_empty() {
            None
        } else {
            match chunks {
                Some(all) => Some(*all.get(seg).ok_or_else(|| {
                    format!("scalar seg{seg} needs a database chunk, none available")
                })?),
                None => None,
            }
        };
        let sources: [(&[u8], &[usize]); 2] = [(tier0, &tier), (chunk.unwrap_or(&[]), &rest)];
        for (source, samples) in sources {
            if samples.is_empty() {
                continue;
            }
            let mut reader = BitReader::new(source);
            for &sample in samples {
                let frame = head.seg_starts[seg] as usize + sample;
                for (j, &track) in head.anim.iter().enumerate() {
                    let bits = u32::from(format[j]);
                    let (min, extent) = head.ranges[j];
                    let value = match bits {
                        32 => reader.read_f32()?,
                        0 => min,
                        _ => {
                            let q = reader.read(bits)?;
                            min + (q as f32 / ((1u64 << bits) - 1) as f32) * extent
                        }
                    };
                    if !value.is_finite() {
                        return Err(format!("scalar frame {frame} track {track} is non-finite"));
                    }
                    out[track as usize][frame] = value;
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// The .resS database bulk data and the descriptor.
// ---------------------------------------------------------------------

/// Parse the `.resS` companion: header
/// [0, unpadded bulk size, record total], then 20-byte
/// runtime records (transform first, then scalar),
/// then the chunks. Only the first `bulk size` bytes
/// are this clip's bulk data; a shared file may carry
/// trailing bytes. Returns (first transform record
/// hash, transform chunks, scalar chunks, bulk size).
fn parse_ress<'a>(
    ress: &'a [u8],
    transform_segments: usize,
    scalar_segments: usize,
) -> Result<(u32, Vec<&'a [u8]>, Vec<&'a [u8]>, u32), String> {
    if u32_at(ress, 0)? != 0 {
        return Err(".resS header word 0 is not zero".to_string());
    }
    let bulk_size = u32_at(ress, 4)?;
    let total = u32_at(ress, 8)? as usize;
    if total != transform_segments + scalar_segments {
        return Err(format!(
            ".resS record total {total} != segment total {}",
            transform_segments + scalar_segments
        ));
    }
    if (bulk_size as usize) < 12 + 20 * total || bulk_size as usize > ress.len() {
        return Err(format!(
            ".resS bulk size {bulk_size} outside its file ({} bytes, {total} records)",
            ress.len()
        ));
    }
    let bulk = &ress[..bulk_size as usize];
    let mut offsets: Vec<usize> = Vec::with_capacity(total);
    let mut first_hash = 0u32;
    for i in 0..total {
        let record = 8 + 20 * i;
        if i == 0 {
            first_hash = u32_at(bulk, record + 4)?;
        }
        offsets.push(u32_at(bulk, record + 12)? as usize);
    }
    let first_chunk = 12 + 20 * total;
    if total > 0 && offsets[0] != first_chunk {
        return Err(format!(
            ".resS first chunk offset {} != {} (12 + 20 * records)",
            offsets[0], first_chunk
        ));
    }
    // Chunk offsets are non-decreasing, not strictly
    // increasing: equal neighbours are an empty chunk,
    // which is how the encoder records a segment that
    // contributes no bulk data (its pose bit size is
    // zero, or every sample is payload-resident so the
    // chunk is never read). An offset may also equal
    // the bulk end (an empty final chunk); only a
    // decrease or an offset past the bulk end is
    // malformed.
    for pair in offsets.windows(2) {
        if pair[1] < pair[0] || pair[1] > bulk.len() {
            return Err(".resS chunk offsets are not increasing within the bulk data".to_string());
        }
    }
    let mut transform_chunks = Vec::with_capacity(transform_segments);
    let mut scalar_chunks = Vec::with_capacity(scalar_segments);
    for i in 0..total {
        let end = if i + 1 < total {
            offsets[i + 1]
        } else {
            bulk.len()
        };
        let chunk = &bulk[offsets[i]..end];
        if i < transform_segments {
            transform_chunks.push(chunk);
        } else {
            scalar_chunks.push(chunk);
        }
    }
    Ok((first_hash, transform_chunks, scalar_chunks, bulk_size))
}

/// Verify the 88-byte database descriptor against the
/// two blobs and the `.resS` bulk size.
fn check_descriptor(
    data: &[u8],
    off: usize,
    transform_hash: u32,
    scalar_hash: Option<u32>,
    segment_total: usize,
    bulk_size: Option<u32>,
) -> Result<(), String> {
    let size = u32_at(data, off)?;
    if size != 88 {
        return Err(format!("database descriptor size {size} != 88"));
    }
    let hash = u32_at(data, off + 4)?;
    if u32_at(data, off + 8)? != TAG_DATABASE {
        return Err("descriptor does not carry the database tag".to_string());
    }
    if fnv1a(slice_at(data, off + 8, 80)?) != hash {
        return Err("database descriptor fails its FNV-1a hash check".to_string());
    }
    let word = |i: usize| u32_at(data, off + i * 4);
    if word(8)? as usize != segment_total {
        return Err(format!(
            "descriptor segment total {} != {}",
            word(8)?,
            segment_total
        ));
    }
    if let Some(bulk) = bulk_size {
        if word(11)? != bulk {
            return Err(format!(
                "descriptor bulk size {} != .resS bulk size {bulk}",
                word(11)?
            ));
        }
    }
    if word(18)? != transform_hash {
        return Err("descriptor transform hash does not match the transform blob".to_string());
    }
    if let Some(scalar) = scalar_hash {
        if word(20)? != scalar {
            return Err("descriptor scalar hash does not match the scalar blob".to_string());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Top-level decode and conversion.
// ---------------------------------------------------------------------

/// Slice the companion `.resS` entry to this clip's
/// streamed data, per the fork streamed-data
/// descriptor in the payload tail (the unity
/// grammar's descriptor read): its first word is the
/// offset of this clip's slice inside a shared entry
/// and its size word is the slice length. The pinned
/// family is the offset-0 special case and keeps the
/// whole entry. A non-zero offset whose slice falls
/// outside the entry is a named refusal.
fn streamed_data_slice<'a>(payload: &[u8], ress: &'a [u8]) -> Result<&'a [u8], String> {
    let Some((record, _curves, _raw)) = crate::unity::parse_animation_clip(payload, true, false)
    else {
        return Ok(ress);
    };
    let Some(streamed) = record.get("fork_streamed_data") else {
        return Ok(ress);
    };
    let offset = streamed["offset"].as_u64().unwrap_or(0) as usize;
    if offset == 0 {
        return Ok(ress);
    }
    let size = streamed["size"].as_u64().unwrap_or(0) as usize;
    let end = offset
        .checked_add(size)
        .filter(|end| *end <= ress.len())
        .ok_or_else(|| {
            format!(
                "streamed-data slice [{offset}, +{size}) outside the .resS entry ({} bytes)",
                ress.len()
            )
        })?;
    Ok(&ress[offset..end])
}

/// Decode a fork clip payload (and its `.resS`
/// companion when the payload carries a database
/// descriptor) into dense per-frame samples.
pub fn decode_fork_clip(payload: &[u8], ress: Option<&[u8]>) -> Result<ForkClip, String> {
    let (transform_off, scalar_off, descriptor_off) = find_buffers(payload)?;
    let transform_off = transform_off.ok_or("no transform tracks buffer in the payload")?;
    let transform_header = tracks_header(payload, transform_off)?;
    let scalar_header = match scalar_off {
        Some(off) => Some(tracks_header(payload, off)?),
        None => None,
    };
    let transform_segments = header_words(payload, transform_off + 32)?[0] as usize;
    let scalar_segments = match scalar_off {
        Some(off) => parse_scalar_head(payload, off)?.seg_headers.len(),
        None => 0,
    };
    let (transform_chunks, scalar_chunks) = match descriptor_off {
        Some(off) => {
            let ress = ress.ok_or("database descriptor present but no .resS supplied")?;
            let ress = streamed_data_slice(payload, ress)?;
            let (first_hash, t_chunks, s_chunks, bulk_size) =
                parse_ress(ress, transform_segments, scalar_segments)?;
            if first_hash != transform_header.hash {
                return Err(
                    ".resS first record hash does not match the transform blob hash".to_string(),
                );
            }
            check_descriptor(
                payload,
                off,
                transform_header.hash,
                scalar_header.as_ref().map(|h| h.hash),
                transform_segments + scalar_segments,
                Some(bulk_size),
            )?;
            (Some(t_chunks), Some(s_chunks))
        }
        None => (None, None),
    };
    let (rotation, translation, scale, sample_rate) = decode_transform(
        payload,
        transform_off,
        transform_header.num_tracks,
        transform_chunks.as_deref(),
    )?;
    let scalar = match (scalar_off, scalar_header) {
        (Some(off), Some(header)) => {
            if header.num_samples != transform_header.num_samples {
                return Err(format!(
                    "scalar sample count {} != transform {}",
                    header.num_samples, transform_header.num_samples
                ));
            }
            if (header.sample_rate - transform_header.sample_rate).abs() > 0.001 {
                return Err(format!(
                    "scalar sample rate {} != transform {}",
                    header.sample_rate, transform_header.sample_rate
                ));
            }
            decode_scalar(
                payload,
                off,
                header.num_tracks,
                header.size,
                scalar_chunks.as_deref(),
            )?
        }
        _ => Vec::new(),
    };
    Ok(ForkClip {
        num_samples: transform_header.num_samples,
        sample_rate,
        rotation,
        translation,
        scale,
        scalar,
    })
}

/// The sample rate as a reduced rational (frames per
/// second), the freeze format's rate shape.
fn rate_rational(rate: f32) -> Result<(i64, i64), String> {
    if !rate.is_finite() || rate <= 0.0 || rate > 1_000_000.0 {
        return Err(format!("sample rate {rate} outside the convertible range"));
    }
    let scaled = (f64::from(rate) * 1000.0).round() as i64;
    let mut num = scaled;
    let mut den: i64 = 1000;
    let mut a = num.abs();
    let mut b = den;
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    if a > 0 {
        num /= a;
        den /= a;
    }
    Ok((num, den))
}

/// One freeze-format channel row.
fn vec_channel(name: &str, property: &str, keys: Vec<Value>) -> Value {
    json!({
        "keys": keys,
        "target": { "kind": "joint", "name": name, "property": property },
    })
}

/// Key rows for a dense vec3/vec4 sample column.
fn vec_keys<T: Copy>(column: &[T], render: fn(&T) -> Value, frames: usize) -> Vec<Value> {
    let mut keys = Vec::with_capacity(frames);
    for (frame, value) in column.iter().enumerate() {
        keys.push(json!({
            "frame": frame,
            "interp": if frame + 1 == frames { "step" } else { "linear" },
            "key_type": "keyframe",
            "value": render(value),
        }));
    }
    keys
}

/// Build the thawed `torogao-motion-clip/2` document
/// for a decoded fork clip. `bindings` is the clip's
/// generic binding table in payload order; decoded
/// lanes are accounted against it exactly (the census
/// lane identity), transform tracks follow the
/// distinct binding paths in first-appearance order,
/// and scalar tracks follow the float bindings in
/// table order — the estate's muscle-curve convention.
pub(crate) fn fork_clip_document(
    name: &str,
    clip: &ForkClip,
    bindings: &[GenericBindingRow],
) -> Result<Value, String> {
    let (min_lanes, max_lanes) = binding_lane_range(bindings);
    if min_lanes != max_lanes {
        return Err(format!(
            "binding lane account is ambiguous ({min_lanes}..{max_lanes}); refusing to guess"
        ));
    }
    if max_lanes as usize != clip.lanes() {
        return Err(format!(
            "decoded lanes {} misaccount against the binding table's {}",
            clip.lanes(),
            max_lanes
        ));
    }
    let frames = clip.num_samples as usize;
    if frames > KEYS_PER_CHANNEL_MAX {
        return Err(format!(
            "clip carries {frames} samples per channel, over the format's {KEYS_PER_CHANNEL_MAX}"
        ));
    }
    // Assign transform tracks to distinct type-4
    // binding paths in first-appearance order.
    let mut track_of_path: std::collections::BTreeMap<u32, usize> =
        std::collections::BTreeMap::new();
    for binding in bindings {
        if binding.type_id == 4 && !binding.is_pptr_curve && binding.tail_flags[0] == 0 {
            let next = track_of_path.len();
            track_of_path.entry(binding.path).or_insert(next);
        }
    }
    if track_of_path.len() != clip.rotation.len() {
        return Err(format!(
            "distinct transform binding paths {} != transform tracks {}",
            track_of_path.len(),
            clip.rotation.len()
        ));
    }
    let mut channels: Vec<Value> = Vec::new();
    let mut scalar_cursor = 0usize;
    for binding in bindings {
        if binding.is_pptr_curve || binding.tail_flags[0] != 0 {
            continue; // takes no lanes (the account already proved exact)
        }
        if binding.type_id == 4 {
            let track = track_of_path[&binding.path];
            let joint = format!("path_{:08x}", binding.path);
            match binding.attribute {
                1 => channels.push(vec_channel(
                    &joint,
                    "translation",
                    vec_keys(
                        &clip.translation[track],
                        |v| json!([v[0], v[1], v[2]]),
                        frames,
                    ),
                )),
                2 => channels.push(vec_channel(
                    &joint,
                    "rotation",
                    vec_keys(
                        &clip.rotation[track],
                        |v| json!([v[0], v[1], v[2], v[3]]),
                        frames,
                    ),
                )),
                3 => channels.push(vec_channel(
                    &joint,
                    "scale",
                    vec_keys(&clip.scale[track], |v| json!([v[0], v[1], v[2]]), frames),
                )),
                4 => return Err(
                    "euler rotation binding in a fork clip; the ACL lane account cannot carry it"
                        .to_string(),
                ),
                other => {
                    return Err(format!(
                        "transform binding attribute {other} takes one lane; the fork lane layout has no such lane"
                    ));
                }
            }
        } else {
            let track = scalar_cursor;
            scalar_cursor += 1;
            let column = clip.scalar.get(track).ok_or_else(|| {
                format!(
                    "float binding overruns the {} scalar tracks",
                    clip.scalar.len()
                )
            })?;
            let keys = vec_keys(column, |v| json!(v), frames);
            channels.push(json!({
                "keys": keys,
                "target": {
                    "kind": "parameter",
                    "name": format!("path_{:08x}_attr_{:08x}", binding.path, binding.attribute),
                    "property": "value",
                },
            }));
        }
    }
    if scalar_cursor != clip.scalar.len() {
        return Err(format!(
            "float bindings consume {scalar_cursor} of {} scalar tracks",
            clip.scalar.len()
        ));
    }
    if channels.len() > CHANNELS_MAX {
        return Err(format!(
            "clip carries {} channels, over the format's {CHANNELS_MAX}",
            channels.len()
        ));
    }
    // The rig is the binding roster's canonical hash:
    // the clip's joint/parameter set, content-addressed
    // exactly as the cooked leg addresses its roster.
    let roster: Vec<Value> = bindings
        .iter()
        .map(|b| {
            json!({
                "attribute": b.attribute,
                "custom_type": b.custom_type,
                "is_pptr_curve": b.is_pptr_curve,
                "path": b.path,
                "script_path": b.script_path,
                "type_id": b.type_id,
            })
        })
        .collect();
    let rig = fathom_core::evidence::sha256_hex(canonical_json(&json!(roster)).as_bytes());
    let (rate_num, rate_den) = rate_rational(clip.sample_rate)?;
    let mut doc = json!({
        "channels": channels,
        "format": "torogao-motion-clip/2",
        "loop": null,
        "name": name,
        "range": { "end": clip.num_samples as i64 - 1, "start": 0 },
        "rate": { "den": rate_den, "num": rate_num },
        "rig": rig,
    });
    doc["op_log"] = json!([{
        "actor": "agent",
        "op": "converted from a ZZZ fork AnimationClip (ACL compressed_tracks) by fathom zzz_acl",
        "seq": 0,
        "session": "fathom-zzz-acl-20261228",
    }]);
    Ok(doc)
}

/// Decode, build, and freeze a fork clip into its
/// final `torogao-motion-clip/2` document (the freeze
/// block attached by the substrate's own route).
pub(crate) fn convert_fork_clip(
    name: &str,
    payload: &[u8],
    ress: Option<&[u8]>,
    bindings: &[GenericBindingRow],
) -> Result<Value, String> {
    let clip = decode_fork_clip(payload, ress)?;
    let doc = fork_clip_document(name, &clip, bindings)?;
    freeze_clip(&doc)
}

/// Byte bound for one production-surface input file (the
/// payload or the companion `.resS`). Specimen inputs are
/// ~28 KiB; the bound exists so a misdirected target is
/// refused by name instead of read without limit.
const FORK_CLIP_FILE_BYTES_MAX: u64 = 67_108_864;

/// A decoder refusal in the surface's structured form:
/// the error message is the decoder's exact reason, and
/// `details` carries it again under `refusal` with
/// `status: "refused"`, so a caller can branch on the
/// structure and quote the name verbatim.
fn refusal(reason: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, reason.clone()).with_details(json!({
        "refusal": reason,
        "status": "refused",
        "tool": "convert_zzz_fork_clip",
    }))
}

/// Read one input file under the byte bound; failures
/// name the file and the cause, never panic.
fn read_fork_clip_file(path: &Path, what: &str) -> Result<Vec<u8>, FathomError> {
    let len = std::fs::metadata(path)
        .map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot stat {what} {}: {error}", path.display()),
            )
        })?
        .len();
    if len > FORK_CLIP_FILE_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "{what} {} is {len} bytes, over the {FORK_CLIP_FILE_BYTES_MAX}-byte bound for one fork-clip input",
                path.display()
            ),
        ));
    }
    std::fs::read(path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read {what} {}: {error}", path.display()),
        )
    })
}

/// Visibility note: `fork_clip_document` and
/// `convert_fork_clip` are `pub(crate)`, not `pub` --
/// their signatures carry the crate-private
/// `GenericBindingRow`, and the production surface of
/// record is the tool handler below, whose signature
/// uses only public types. (As a `#[cfg(test)]` module
/// the wider visibility warned about nothing; as a
/// production module it would trip private-bounds
/// warnings on every build.)
///
/// The production tool surface for this decoder
/// (`convert_zzz_fork_clip`, registered in `crate::register`):
/// convert one fork-clip payload file (`target`) plus its
/// optional companion `.resS` (`ress`) into the frozen
/// torogao-motion-clip/2 document. The clip name and the
/// generic binding table the conversion accounts against
/// are parsed from the payload itself (the specimen gates
/// do the same via `parse_animation_clip`), so the surface
/// needs no manifest or sidecar beyond the `.resS`. ZZZ
/// payloads are the little-endian serialised form, as in
/// every gate of record. Decoder refusals surface through
/// [`refusal`] with their names intact.
pub fn convert_zzz_fork_clip(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let payload = read_fork_clip_file(&target, "target")?;
    let ress = match args.get("ress") {
        Some(value) => {
            let ress_arg = value.as_str().ok_or_else(|| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    "ress must be a string path under a configured target root",
                )
            })?;
            let ress_path = paths::validate_target(config, Path::new(ress_arg))?;
            Some(read_fork_clip_file(&ress_path, "ress")?)
        }
        None => None,
    };
    let (record, _curves, raw) = parse_animation_clip(&payload, true, true).ok_or_else(|| {
        refusal("clip payload did not parse (structure outside the retained grammar)".to_string())
    })?;
    if record["muscle_clip"].get("fork").is_none() {
        return Err(refusal(
            "clip carries no fork data (muscle_clip.fork absent); not a ZZZ fork clip".to_string(),
        ));
    }
    let raw =
        raw.ok_or_else(|| refusal("fork clip parsed without retained raw data".to_string()))?;
    let name = record["name"]
        .as_str()
        .ok_or_else(|| refusal("clip payload carries no name".to_string()))?;
    convert_fork_clip(name, &payload, ress.as_deref(), &raw.bindings).map_err(refusal)
}

// ---------------------------------------------------------------------
// Tests: always-on unit checks, plus the env-gated
// specimen and population gates (the seat's
// established pattern; inert without their env vars).
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::mhy1::decode_container_entries_estate;
    use crate::unity::{SfSource, parse_animation_clip};

    #[test]
    fn fnv_seed_and_bit_reader() {
        assert_eq!(fnv1a(&[]), 0x811c_9dc5);
        let bytes = [0b1011_0001u8, 0b0110_0000];
        let mut reader = BitReader::new(&bytes);
        assert_eq!(reader.read(1).unwrap(), 1);
        assert_eq!(reader.read(3).unwrap(), 0b011);
        assert_eq!(reader.read(4).unwrap(), 0b0001);
        assert_eq!(reader.read(2).unwrap(), 0b01);
        // Past the end reads as zero bits (file omits
        // final padding), within the allowance.
        let mut tail = BitReader::new(&bytes);
        assert_eq!(
            tail.read(32).unwrap(),
            0b1011_0001_0110_0000_0000_0000_0000_0000
        );
    }

    #[test]
    fn range_transposition() {
        let raw: Vec<f32> = (0..30).map(|v| v as f32).collect();
        let entries = build_range(&raw, &[5], |v| *v).unwrap();
        assert_eq!(entries[0], ([0.0, 4.0, 8.0], [12.0, 16.0, 20.0]));
        assert_eq!(entries[3], ([3.0, 7.0, 11.0], [15.0, 19.0, 23.0]));
        assert_eq!(entries[4], ([24.0, 25.0, 26.0], [27.0, 28.0, 29.0]));
        assert!(build_range(&raw[..29], &[5], |v| *v).is_err());
    }

    #[test]
    fn segment_range_layout() {
        // Rotation count 4 (one full group, transposed),
        // then one translation and one scale entry,
        // stored sequentially (Rule A).
        let mut raw: Vec<u8> = (0..24).collect();
        raw.extend([100, 101, 102, 103, 104, 105]);
        raw.extend([200, 201, 202, 203, 204, 205]);
        let entries = build_segment_range(&raw, &[4, 1, 1]).unwrap();
        assert_eq!(entries[0], ([0.0, 4.0, 8.0], [12.0, 16.0, 20.0]));
        assert_eq!(entries[3], ([3.0, 7.0, 11.0], [15.0, 19.0, 23.0]));
        assert_eq!(entries[4], ([100.0, 101.0, 102.0], [103.0, 104.0, 105.0]));
        assert_eq!(entries[5], ([200.0, 201.0, 202.0], [203.0, 204.0, 205.0]));
        assert!(build_segment_range(&raw[..35], &[4, 1, 1]).is_err());
    }

    #[test]
    fn rate_and_mask() {
        assert_eq!(rate_rational(60.0).unwrap(), (60, 1));
        assert_eq!(rate_rational(29.97).unwrap(), (2997, 100));
        assert!(rate_rational(0.0).is_err());
        assert_eq!(full_mask(0), 0);
        assert_eq!(full_mask(3), 0xe000_0000);
        assert_eq!(full_mask(32), u32::MAX);
    }

    /// The payload's first length-prefixed string (the
    /// clip name), mirroring the probe's reader.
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

    /// The production surface refuses an unparseable
    /// payload by name, in its structured form (the
    /// error's details carry status "refused" and the
    /// refusal text verbatim) -- no panic, no partial
    /// document.
    #[test]
    fn surface_refuses_unparseable_payload_by_name() {
        use fathom_core::config::ConfigFile;
        let dir = std::env::temp_dir().join(format!("fathom-zzz-surface-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("clip.bin"), b"not an animation clip payload").unwrap();
        let config = Config::from_file_form(ConfigFile {
            target_roots: Some(vec![dir.clone()]),
            ..ConfigFile::default()
        })
        .unwrap();
        let registry = Registry::new();
        // validate_target canonicalises the argument, so
        // the call names the file by its absolute path
        // under the configured root (the handler-test
        // pattern of record, e.g. audio_re).
        let target = dir.join("clip.bin");
        let error = convert_zzz_fork_clip(
            &registry,
            &config,
            &json!({"target": target.to_str().unwrap()}),
        )
        .expect_err("garbage payload refuses");
        assert!(
            error.message.contains("did not parse"),
            "refusal names the cause: {}",
            error.message
        );
        let details = error.details.expect("structured refusal details");
        assert_eq!(details["status"], "refused");
        assert_eq!(details["refusal"], error.message);
        assert_eq!(details["tool"], "convert_zzz_fork_clip");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The production surface requires `target`: a call
    /// without it is an invalid request, not a panic.
    #[test]
    fn surface_requires_target_argument() {
        use fathom_core::config::ConfigFile;
        let config = Config::from_file_form(ConfigFile::default()).unwrap();
        let registry = Registry::new();
        let error = convert_zzz_fork_clip(&registry, &config, &json!({}))
            .expect_err("missing target refuses");
        assert_eq!(error.code, ErrorCode::InvalidRequest);
    }

    /// Gate 1 + 2 + 4: the specimen gate. Inert unless
    /// ZZZ_ACL_SPEC_DIR names the specimen directory;
    /// ZZZ_ACL_SPEC_OUT names the ledger file. Every
    /// specimen is accounted converted or refused by
    /// name; the pinned clip must convert with its
    /// lanes accounted; two planted corruptions of the
    /// pinned clip must refuse by name.
    #[test]
    fn zzz_acl_specimen_gate() {
        let Ok(dir) = std::env::var("ZZZ_ACL_SPEC_DIR") else {
            return;
        };
        let out = std::env::var("ZZZ_ACL_SPEC_OUT").expect("ZZZ_ACL_SPEC_OUT must be set");
        let root = PathBuf::from(&dir);
        let manifest = std::fs::read_to_string(root.join("manifest.jsonl")).expect("manifest");
        let mut ledger: Vec<Value> = Vec::new();
        let mut converted = 0usize;
        let mut refused = 0usize;
        for line in manifest.lines() {
            let entry: Value = serde_json::from_str(line).expect("manifest line");
            let blk_stem = entry["blk"].as_str().unwrap().trim_end_matches(".blk");
            let clip = entry["clip"].as_str().unwrap();
            let stem = format!("{blk_stem}__{}", clip.replace(' ', "_"));
            let payload = std::fs::read(root.join(format!("payloads/{stem}.bin")))
                .unwrap_or_else(|_| panic!("payload for {stem}"));
            let sha = fathom_core::evidence::sha256_hex(&payload);
            assert_eq!(
                sha,
                entry["payload_sha256"].as_str().unwrap(),
                "payload sha mismatch for {stem}"
            );
            let (record, _curves, raw) = parse_animation_clip(&payload, true, true)
                .unwrap_or_else(|| panic!("{stem} parses"));
            let fork = &record["muscle_clip"]["fork"];
            assert_eq!(fork["frames"], entry["frames"], "{stem} frames");
            // No fork-lanes assertion here: the fork lane_field is a
            // per-rig constant (census values 557/558/813/814 only),
            // not the binding lane total the manifest records; the
            // binding identity is asserted below against the raw table.
            let raw = raw.unwrap_or_else(|| panic!("{stem} raw retained"));
            assert_eq!(
                binding_lane_range(&raw.bindings),
                (
                    entry["lanes"].as_u64().unwrap(),
                    entry["lanes"].as_u64().unwrap()
                ),
                "{stem} binding lane range"
            );
            let ress = std::fs::read(root.join(format!("ress/{stem}.resS")))
                .unwrap_or_else(|_| panic!(".resS for {stem}"));
            match convert_fork_clip(clip, &payload, Some(&ress), &raw.bindings) {
                Ok(doc) => {
                    let again = convert_fork_clip(clip, &payload, Some(&ress), &raw.bindings)
                        .expect("second conversion");
                    assert_eq!(
                        doc["freeze"]["sha256"], again["freeze"]["sha256"],
                        "{stem} twin freeze"
                    );
                    converted += 1;
                    ledger.push(json!({
                        "clip": clip, "stem": stem, "status": "converted",
                        "channels": doc["channels"].as_array().map(|c| c.len()),
                        "freeze": doc["freeze"]["sha256"],
                        "lanes": entry["lanes"],
                    }));
                    if clip == "Monster_Palicus_Ani_Walk_B_Loop" {
                        // Planted corruptions of the
                        // pinned clip must refuse by
                        // name: (A) a transform segment
                        // header word, (B) a .resS record
                        // chunk offset.
                        let (toff, _, _) = find_buffers(&payload).unwrap();
                        let base = toff.unwrap() + 32;
                        let seg_off = header_words(&payload, base).unwrap()[9] as usize;
                        let mut plant_a = payload.clone();
                        let word_at = base + seg_off;
                        let word =
                            u32::from_le_bytes(plant_a[word_at..word_at + 4].try_into().unwrap());
                        plant_a[word_at..word_at + 4].copy_from_slice(&(word + 8).to_le_bytes());
                        let reason_a =
                            convert_fork_clip(clip, &plant_a, Some(&ress), &raw.bindings)
                                .expect_err("plant A refuses");
                        let mut plant_b = ress.clone();
                        let off_at = 8 + 12;
                        let word =
                            u32::from_le_bytes(plant_b[off_at..off_at + 4].try_into().unwrap());
                        plant_b[off_at..off_at + 4].copy_from_slice(&(word + 16).to_le_bytes());
                        let reason_b =
                            convert_fork_clip(clip, &payload, Some(&plant_b), &raw.bindings)
                                .expect_err("plant B refuses");
                        ledger.push(json!({
                            "clip": format!("{clip}#plantA-segment-header"),
                            "status": "refused", "reason": reason_a,
                        }));
                        ledger.push(json!({
                            "clip": format!("{clip}#plantB-ress-offset"),
                            "status": "refused", "reason": reason_b,
                        }));
                    }
                }
                Err(reason) => {
                    refused += 1;
                    ledger.push(json!({
                        "clip": clip, "stem": stem, "status": "refused", "reason": reason,
                    }));
                }
            }
        }
        let total = converted + refused;
        eprintln!("zzz-acl specimens: converted={converted} refused={refused} total={total}");
        let mut text = String::new();
        for line in &ledger {
            text.push_str(&line.to_string());
            text.push('\n');
        }
        std::fs::write(&out, text).expect("ledger written");
        assert_eq!(total, manifest.lines().count(), "every specimen accounted");
    }

    /// Gate 5: the population conversion. Inert unless
    /// ZZZ_ACL_BANK_BLOCKS names the banked block
    /// directory; ZZZ_ACL_POP_OUT names the shard
    /// directory; ZZZ_ACL_POP_THREADS the worker count.
    /// One ledger line per AnimationClip in the census
    /// classification of record (metadata / parsed_no_
    /// fork / parse_failed); metadata clips convert or
    /// refuse by name, with twin-freeze byte-identity
    /// checked per converted clip.
    #[test]
    fn zzz_acl_population_gate() {
        let Ok(blocks_dir) = std::env::var("ZZZ_ACL_BANK_BLOCKS") else {
            return;
        };
        let out_dir = std::env::var("ZZZ_ACL_POP_OUT").expect("ZZZ_ACL_POP_OUT must be set");
        let threads: usize = std::env::var("ZZZ_ACL_POP_THREADS")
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
            "zzz-acl population: blocks={total} already_done={} todo={}",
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
                    for line in population_block_lines(&blocks2, &todo2[i]) {
                        writeln!(f, "{line}").expect("shard write");
                    }
                    f.flush().expect("shard flush");
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread");
        }
        eprintln!("zzz-acl population: chunk complete");
    }

    /// Every AnimationClip ledger line for one block.
    fn population_block_lines(blocks: &std::path::Path, name: &str) -> Vec<Value> {
        let path = blocks.join(name);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return vec![json!({"blk": name, "read_error": e.to_string()})],
        };
        let entries = match decode_container_entries_estate(&bytes) {
            Ok((_doc, _undecoded, entries)) => entries,
            Err(e) => return vec![json!({"blk": name, "decode_error": e.message})],
        };
        let mut lines = Vec::new();
        for (entry_idx, (ename, ebytes)) in entries.iter().enumerate() {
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
                let cname = clip_name(&pbytes, summary.little);
                lines.push(population_clip_line(
                    name,
                    &entries,
                    entry_idx,
                    &pbytes,
                    summary.little,
                    cname,
                ));
            }
        }
        if lines.is_empty() {
            lines.push(json!({"blk": name, "clips": 0}));
        }
        lines
    }

    /// One clip's population ledger line.
    fn population_clip_line(
        blk: &str,
        entries: &[(String, Rc<Vec<u8>>)],
        entry_idx: usize,
        pbytes: &[u8],
        little: bool,
        cname: Option<String>,
    ) -> Value {
        let name = cname.clone().unwrap_or_default();
        let (record, _curves, raw) = match parse_animation_clip(pbytes, little, true) {
            Some(triple) => triple,
            None => return json!({"blk": blk, "clip": name, "status": "parse_failed"}),
        };
        if record["muscle_clip"].get("fork").is_none() {
            return json!({"blk": blk, "clip": name, "status": "parsed_no_fork"});
        }
        let raw = match raw {
            Some(raw) => raw,
            None => {
                return json!({
                    "blk": blk, "clip": name, "status": "refused",
                    "reason": "fork clip parsed without retained raw data",
                });
            }
        };
        let ress = entries
            .iter()
            .skip(entry_idx + 1)
            .find(|(ename, _)| ename.ends_with(".resS"))
            .map(|(_, bytes)| bytes.as_slice());
        match convert_fork_clip(&name, pbytes, ress, &raw.bindings) {
            Ok(doc) => {
                let again = convert_fork_clip(&name, pbytes, ress, &raw.bindings);
                let twin = matches!(&again, Ok(second) if second["freeze"]["sha256"] == doc["freeze"]["sha256"]);
                json!({
                    "blk": blk, "clip": name, "status": "converted",
                    "channels": doc["channels"].as_array().map(|c| c.len()),
                    "freeze": doc["freeze"]["sha256"],
                    "lanes": record["muscle_clip"]["fork"]["lanes"],
                    "twin_freeze_equal": twin,
                })
            }
            Err(reason) => json!({
                "blk": blk, "clip": name, "status": "refused", "reason": reason,
            }),
        }
    }
}
