//! Godot audio wrapper transcode (vanguard distance item
//! L-2): `.oggvorbisstr` and `.sample` files are Godot
//! binary resources (RSRC) wrapping standard audio data —
//! an `AudioStreamOggVorbis` whose `OggPacketSequence`
//! carries the Vorbis packets page by page, and an
//! `AudioStreamWAV` whose `data` is PCM, IMA-ADPCM, or a
//! complete QOA stream. This module reads the RSRC
//! container with a bounded Variant reader (the numbering
//! is the binary format's own, per Godot's
//! `resource_format_binary.cpp` — it differs from the
//! `Variant` enum by design) and re-emits the payload in
//! the open format it wraps: Ogg pages are re-framed with
//! the sequence's own granule positions, and WAV samples
//! are written as 16-bit PCM (QOA is decoded with the
//! reference LMS decoder; its decode is byte-exact
//! against ffmpeg's QOA decoder on the measured corpus).
//!
//! Fleet-general: the layouts are Godot's importer
//! outputs, not any one title's. Every file found is
//! accounted in the manifest: transcoded, or refused with
//! the named reason. IMA-ADPCM `.sample` data is the one
//! named non-goal of this rung — it refuses by name; the
//! measured corpus (Modification App: 1,750
//! `.oggvorbisstr` + 115 `.sample`, all QOA) contains none.

use serde_json::{Value, json};
use sha2::Digest;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex, subject_for_file};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, GAME_WALK_DEPTH_MAX, GODOT_AUDIO_BYTES_MAX, GODOT_AUDIO_FILES_MAX,
    GODOT_AUDIO_SAMPLES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

// ---------------------------------------------------------------------
// RSRC (Godot binary resource) reader.
// ---------------------------------------------------------------------

/// Header flag: the resource carries a UID table.
const FORMAT_FLAG_UIDS: u32 = 1 << 1;
/// Header flag: `real_t` values are stored as doubles.
const FORMAT_FLAG_REAL_T_IS_DOUBLE: u32 = 1 << 2;
/// Header flag: a script-class string follows the UID.
const FORMAT_FLAG_HAS_SCRIPT_CLASS: u32 = 1 << 3;
/// Reserved header fields after the script class
/// (`RESERVED_FIELDS` in Godot's saver).
const RESERVED_FIELDS: usize = 11;

/// One decoded Variant value, reduced to the shapes the
/// audio resources use; anything else is carried as its
/// binary-format type number so a refusal can name it.
#[derive(Debug, Clone, PartialEq)]
enum Variant {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    ObjectInternal(usize),
    ObjectExternal,
    Array(Vec<Variant>),
    Dict(Vec<(Variant, Variant)>),
    PackedBytes(Vec<u8>),
    PackedInts(Vec<i64>),
    PackedFloats(Vec<f64>),
    Other(u32),
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    real_double: bool,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "binary resource ends early".to_string())?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }
    fn real(&mut self) -> Result<f64, String> {
        if self.real_double {
            let b = self.take(8)?;
            Ok(f64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        } else {
            let b = self.take(4)?;
            Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64)
        }
    }
    fn text(&mut self) -> Result<String, String> {
        let len = self.u32()? as usize;
        if len > GODOT_AUDIO_BYTES_MAX as usize {
            return Err(format!("string of {len} bytes is over the bound"));
        }
        let raw = self.take(len)?;
        let trimmed = match raw.iter().position(|b| *b == 0) {
            Some(end) => &raw[..end],
            None => raw,
        };
        Ok(String::from_utf8_lossy(trimmed).into_owned())
    }
    fn pad4(&mut self, payload_len: usize) -> Result<(), String> {
        let pad = (4 - (payload_len % 4)) % 4;
        self.take(pad)?;
        Ok(())
    }
}

/// Parses one Variant value. The type numbers are the
/// binary resource format's own (`resource_format_binary.cpp`):
/// NIL 1, BOOL 2, INT 3, FLOAT 4, STRING 5, OBJECT 24,
/// DICTIONARY 26, ARRAY 30, PACKED_BYTE_ARRAY 31,
/// PACKED_INT64_ARRAY 48, INT64 40, DOUBLE 41, and the
/// fixed-size vector/color family in between.
fn parse_variant(reader: &mut Reader) -> Result<Variant, String> {
    let ty = reader.u32()?;
    match ty {
        1 => Ok(Variant::Nil),
        2 => Ok(Variant::Bool(reader.u32()? != 0)),
        3 => {
            let b = reader.take(4)?;
            Ok(Variant::Int(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64))
        }
        40 => Ok(Variant::Int(reader.i64()?)),
        4 => Ok(Variant::Float(reader.real()?)),
        41 => {
            let b = reader.take(8)?;
            Ok(Variant::Float(f64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        5 | 44 => Ok(Variant::Text(reader.text()?)),
        10 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 20 | 50 => {
            let count = match ty {
                10 => 2,
                12 | 13 | 14 | 20 | 50 => {
                    if ty == 13 || ty == 14 {
                        4
                    } else if ty == 20 || ty == 50 {
                        4
                    } else {
                        3
                    }
                }
                15 => 6,
                16 => 9,
                17 => 12,
                _ => 6, // 18 TRANSFORM2D
            };
            for _ in 0..count {
                reader.real()?;
            }
            Ok(Variant::Other(ty))
        }
        45 | 47 | 51 => {
            let count = if ty == 45 { 2 } else if ty == 47 { 3 } else { 4 };
            for _ in 0..count {
                reader.u32()?;
            }
            Ok(Variant::Other(ty))
        }
        11 | 46 => {
            for _ in 0..4 {
                if ty == 11 {
                    reader.real()?;
                } else {
                    reader.u32()?;
                }
            }
            Ok(Variant::Other(ty))
        }
        52 => {
            for _ in 0..16 {
                reader.real()?;
            }
            Ok(Variant::Other(ty))
        }
        22 => {
            // NodePath: u16 name count, u16 subname count
            // (high bit = absolute), then string-table ids
            // or inline strings (id high bit set).
            let names = {
                let b = reader.take(2)?;
                u16::from_le_bytes([b[0], b[1]]) as usize
            };
            let subnames = {
                let b = reader.take(2)?;
                (u16::from_le_bytes([b[0], b[1]]) & 0x7FFF) as usize
            };
            for _ in 0..names + subnames {
                let id = reader.u32()?;
                if id & 0x8000_0000 != 0 {
                    let len = (id & 0x7FFF_FFFF) as usize;
                    reader.take(len)?;
                }
            }
            Ok(Variant::Other(ty))
        }
        23 => {
            reader.u32()?;
            Ok(Variant::Other(ty))
        }
        24 => {
            // Object: EMPTY 0, EXTERNAL_RESOURCE 1 (two
            // strings), INTERNAL_RESOURCE 2 (index),
            // EXTERNAL_RESOURCE_INDEX 3 (index).
            match reader.u32()? {
                0 => Ok(Variant::Nil),
                1 => {
                    reader.text()?;
                    reader.text()?;
                    Ok(Variant::ObjectExternal)
                }
                2 => Ok(Variant::ObjectInternal(reader.u32()? as usize)),
                3 => {
                    reader.u32()?;
                    Ok(Variant::ObjectExternal)
                }
                other => Err(format!("object encoding {other} is not known")),
            }
        }
        26 => {
            let count = reader.u32()? as usize;
            if count > 1_000_000 {
                return Err(format!("dictionary of {count} pairs is over the bound"));
            }
            let mut pairs = Vec::with_capacity(count);
            for _ in 0..count {
                let key = parse_variant(reader)?;
                let value = parse_variant(reader)?;
                pairs.push((key, value));
            }
            Ok(Variant::Dict(pairs))
        }
        30 => {
            let count = reader.u32()? as usize;
            if count > 1_000_000 {
                return Err(format!("array of {count} elements is over the bound"));
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(parse_variant(reader)?);
            }
            Ok(Variant::Array(items))
        }
        31 => {
            let len = reader.u32()? as usize;
            if len > GODOT_AUDIO_BYTES_MAX as usize {
                return Err(format!("packed byte array of {len} bytes is over the bound"));
            }
            let data = reader.take(len)?.to_vec();
            reader.pad4(len)?;
            Ok(Variant::PackedBytes(data))
        }
        32 => {
            let count = reader.u32()? as usize;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let b = reader.take(4)?;
                out.push(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64);
            }
            reader.pad4(count * 4)?;
            Ok(Variant::PackedInts(out))
        }
        48 => {
            let count = reader.u32()? as usize;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(reader.i64()?);
            }
            reader.pad4(count * 8)?;
            Ok(Variant::PackedInts(out))
        }
        33 => {
            let count = reader.u32()? as usize;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let b = reader.take(4)?;
                out.push(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64);
            }
            reader.pad4(count * 4)?;
            Ok(Variant::PackedFloats(out))
        }
        49 => {
            let count = reader.u32()? as usize;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                let b = reader.take(8)?;
                out.push(f64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]));
            }
            reader.pad4(count * 8)?;
            Ok(Variant::PackedFloats(out))
        }
        34 => {
            let count = reader.u32()? as usize;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(Variant::Text(reader.text()?));
            }
            Ok(Variant::Array(items))
        }
        35 | 36 | 37 | 53 => {
            let per = match ty {
                35 => 3,
                36 => 4,
                37 => 2,
                _ => 4,
            };
            let count = reader.u32()? as usize;
            for _ in 0..count * per {
                reader.real()?;
            }
            reader.pad4(count * per * 4)?;
            Ok(Variant::Other(ty))
        }
        other => Err(format!(
            "variant type {other} is not implemented by the audio reader"
        )),
    }
}

/// One internal resource of a parsed RSRC file.
struct RsrcResource {
    /// The resource's class (`AudioStreamOggVorbis`, …).
    class: String,
    /// Properties by name, in file order.
    props: Vec<(String, Variant)>,
}

impl RsrcResource {
    fn get(&self, name: &str) -> Option<&Variant> {
        self.props
            .iter()
            .rev()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

/// Parses one RSRC binary resource: header, string table,
/// external/internal resource tables, then every internal
/// resource's property list.
fn parse_rsrc(bytes: &[u8]) -> Result<(String, Vec<RsrcResource>), String> {
    if bytes.len() < 4 || &bytes[0..4] == b"RSCC" {
        return Err("resource is RSCC-compressed; decompression is not implemented".into());
    }
    if bytes.len() < 4 || &bytes[0..4] != b"RSRC" {
        return Err("file does not start with the RSRC magic".into());
    }
    let mut reader = Reader {
        bytes,
        pos: 4,
        real_double: false,
    };
    let big_endian = reader.u32()?;
    if big_endian != 0 {
        return Err("big-endian binary resource is not supported".into());
    }
    reader.u32()?; // use_real64
    reader.u32()?; // version major
    reader.u32()?; // version minor
    let ver_format = reader.u32()?;
    if ver_format > 6 {
        return Err(format!(
            "binary resource format version {ver_format} is newer than format 6"
        ));
    }
    let class = reader.text()?;
    reader.u64()?; // import metadata offset
    let flags = reader.u32()?;
    reader.u64()?; // uid (read or skipped, per Godot's loader)
    reader.real_double = flags & FORMAT_FLAG_REAL_T_IS_DOUBLE != 0;
    if flags & FORMAT_FLAG_HAS_SCRIPT_CLASS != 0 {
        reader.text()?;
    }
    for _ in 0..RESERVED_FIELDS {
        reader.u32()?;
    }
    let string_count = reader.u32()? as usize;
    if string_count > 1_000_000 {
        return Err(format!("string table of {string_count} is over the bound"));
    }
    let mut strings = Vec::with_capacity(string_count);
    for _ in 0..string_count {
        strings.push(reader.text()?);
    }
    let ext_count = reader.u32()? as usize;
    for _ in 0..ext_count {
        reader.text()?;
        reader.text()?;
        if flags & FORMAT_FLAG_UIDS != 0 {
            reader.u64()?;
        }
    }
    let int_count = reader.u32()? as usize;
    if int_count > 65_536 {
        return Err(format!("{int_count} internal resources is over the bound"));
    }
    let mut offsets = Vec::with_capacity(int_count);
    for _ in 0..int_count {
        reader.text()?;
        offsets.push(reader.u64()? as usize);
    }
    let mut resources = Vec::with_capacity(int_count);
    for offset in offsets {
        if offset >= bytes.len() {
            return Err(format!("internal resource offset {offset} is out of bounds"));
        }
        reader.pos = offset;
        let class = reader.text()?;
        let prop_count = reader.u32()? as usize;
        if prop_count > 65_536 {
            return Err(format!("{prop_count} properties is over the bound"));
        }
        let mut props = Vec::with_capacity(prop_count);
        for _ in 0..prop_count {
            let name_index = reader.u32()? as usize;
            let name = strings
                .get(name_index)
                .cloned()
                .ok_or_else(|| format!("property name index {name_index} is out of bounds"))?;
            let value = parse_variant(&mut reader)?;
            props.push((name, value));
        }
        resources.push(RsrcResource { class, props });
    }
    Ok((class, resources))
}

// ---------------------------------------------------------------------
// Ogg re-framing.
// ---------------------------------------------------------------------

/// The Ogg CRC table (polynomial 0x04c11db7, MSB-first),
/// built at compile time.
const OGG_CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for byte in data {
        crc = (crc << 8) ^ OGG_CRC_TABLE[(((crc >> 24) ^ u32::from(*byte)) & 0xFF) as usize];
    }
    crc
}

/// Frames Vorbis packets into Ogg pages: one page per
/// packet-sequence page, carrying the sequence's own
/// granule position for that page, BOS on the first page
/// and EOS on the last.
fn mux_ogg(pages: &[Vec<Vec<u8>>], granules: &[i64], serial: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (index, (packets, granule)) in pages.iter().zip(granules.iter()).enumerate() {
        let mut segments: Vec<u8> = Vec::new();
        let mut body_len = 0usize;
        for packet in packets {
            body_len += packet.len();
            let mut rest = packet.len();
            loop {
                if rest >= 255 {
                    segments.push(255);
                    rest -= 255;
                } else {
                    segments.push(rest as u8);
                    break;
                }
            }
        }
        let mut header_type = 0u8;
        if index == 0 {
            header_type |= 0x02; // BOS
        }
        if index + 1 == pages.len() {
            header_type |= 0x04; // EOS
        }
        let mut page = Vec::with_capacity(27 + segments.len() + body_len);
        page.extend_from_slice(b"OggS");
        page.push(0); // stream structure version
        page.push(header_type);
        page.extend_from_slice(&granule.to_le_bytes());
        page.extend_from_slice(&serial.to_le_bytes());
        page.extend_from_slice(&(index as u32).to_le_bytes());
        page.extend_from_slice(&[0, 0, 0, 0]); // CRC, patched below
        page.push(segments.len() as u8);
        page.extend_from_slice(&segments);
        for packet in packets {
            page.extend_from_slice(packet);
        }
        let crc = ogg_crc(&page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&page);
    }
    out
}

// ---------------------------------------------------------------------
// QOA decoding (reference LMS decoder).
// ---------------------------------------------------------------------

/// The QOA dequantisation table (qoa.h, MIT): rows are the
/// 16 scalefactors, columns the 8 quantised residuals.
const QOA_DEQUANT: [[i32; 8]; 16] = [
    [1, -1, 3, -3, 5, -5, 7, -7],
    [5, -5, 18, -18, 32, -32, 49, -49],
    [16, -16, 53, -53, 95, -95, 147, -147],
    [34, -34, 113, -113, 203, -203, 315, -315],
    [63, -63, 210, -210, 378, -378, 588, -588],
    [104, -104, 345, -345, 621, -621, 966, -966],
    [158, -158, 528, -528, 950, -950, 1477, -1477],
    [228, -228, 760, -760, 1368, -1368, 2128, -2128],
    [316, -316, 1053, -1053, 1895, -1895, 2947, -2947],
    [422, -422, 1405, -1405, 2529, -2529, 3934, -3934],
    [548, -548, 1828, -1828, 3290, -3290, 5117, -5117],
    [696, -696, 2320, -2320, 4176, -4176, 6496, -6496],
    [868, -868, 2893, -2893, 5207, -5207, 8099, -8099],
    [1064, -1064, 3548, -3548, 6386, -6386, 9933, -9933],
    [1286, -1286, 4288, -4288, 7718, -7718, 12005, -12005],
    [1536, -1536, 5120, -5120, 9216, -9216, 14336, -14336],
];

struct QoaLms {
    history: [i32; 4],
    weights: [i32; 4],
}

impl QoaLms {
    fn predict(&self) -> i32 {
        let mut prediction: i32 = 0;
        for i in 0..4 {
            prediction = prediction.wrapping_add(self.weights[i].wrapping_mul(self.history[i]));
        }
        prediction >> 13
    }
    fn update(&mut self, sample: i32, residual: i32) {
        let delta = residual >> 4;
        for i in 0..4 {
            self.weights[i] = self.weights[i].wrapping_add(if self.history[i] < 0 {
                -delta
            } else {
                delta
            });
        }
        self.history = [self.history[1], self.history[2], self.history[3], sample];
    }
}

fn be_u16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
fn be_i16(data: &[u8], at: usize) -> i16 {
    i16::from_be_bytes([data[at], data[at + 1]])
}
fn be_u32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}
fn be_u64(data: &[u8], at: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&data[at..at + 8]);
    u64::from_be_bytes(buf)
}

/// Decodes one complete QOA stream (the `data` payload of
/// a format-3 `AudioStreamWAV`) to interleaved 16-bit PCM.
/// Returns (channels, sample rate, samples).
fn decode_qoa(data: &[u8]) -> Result<(u32, u32, Vec<i16>), String> {
    if data.len() < 8 || &data[0..4] != b"qoaf" {
        return Err("QOA data does not start with the qoaf magic".into());
    }
    let total_samples = be_u32(data, 4) as usize;
    if total_samples > GODOT_AUDIO_SAMPLES_MAX as usize {
        return Err(format!(
            "QOA stream declares {total_samples} samples per channel, over \
             GODOT_AUDIO_SAMPLES_MAX ({GODOT_AUDIO_SAMPLES_MAX})"
        ));
    }
    let mut pos = 8usize;
    let mut channels = 0u32;
    let mut rate = 0u32;
    let mut pcm: Vec<i16> = Vec::new();
    while pos < data.len() {
        if pos + 8 > data.len() {
            return Err("QOA frame header runs past the data".into());
        }
        let frame_channels = u32::from(data[pos]);
        let frame_rate = (u32::from(data[pos + 1]) << 16)
            | (u32::from(data[pos + 2]) << 8)
            | u32::from(data[pos + 3]);
        let frame_samples = be_u16(data, pos + 4) as usize;
        let frame_size = be_u16(data, pos + 6) as usize;
        if frame_channels == 0 || frame_channels > 8 {
            return Err(format!("QOA frame declares {frame_channels} channels"));
        }
        if channels == 0 {
            channels = frame_channels;
            rate = frame_rate;
        } else if frame_channels != channels || frame_rate != rate {
            return Err("QOA frames disagree on channels or sample rate".into());
        }
        if frame_size < 8 || pos + frame_size > data.len() {
            return Err("QOA frame size runs past the data".into());
        }
        let mut cursor = pos + 8;
        let mut lms: Vec<QoaLms> = Vec::with_capacity(frame_channels as usize);
        for _ in 0..frame_channels {
            if cursor + 16 > data.len() {
                return Err("QOA LMS state runs past the data".into());
            }
            let mut history = [0i32; 4];
            let mut weights = [0i32; 4];
            for i in 0..4 {
                history[i] = i32::from(be_i16(data, cursor + i * 2));
                weights[i] = i32::from(be_i16(data, cursor + 8 + i * 2));
            }
            cursor += 16;
            lms.push(QoaLms { history, weights });
        }
        let slices = frame_samples.div_ceil(20);
        let mut frame_pcm: Vec<Vec<i16>> =
            (0..frame_channels as usize).map(|_| Vec::new()).collect();
        for _ in 0..slices {
            for channel in 0..frame_channels as usize {
                if cursor + 8 > data.len() {
                    return Err("QOA slice runs past the data".into());
                }
                let slice = be_u64(data, cursor);
                cursor += 8;
                let scalefactor = (slice >> 60) as usize;
                let state = &mut lms[channel];
                for i in 0..20 {
                    if frame_pcm[channel].len() >= frame_samples {
                        break;
                    }
                    let qr = ((slice >> (57 - 3 * i)) & 0x7) as usize;
                    let prediction = state.predict();
                    let residual = QOA_DEQUANT[scalefactor][qr];
                    let sample = (prediction + residual).clamp(-32768, 32767);
                    state.update(sample, residual);
                    frame_pcm[channel].push(sample as i16);
                }
            }
        }
        for i in 0..frame_samples {
            for channel in 0..frame_channels as usize {
                pcm.push(frame_pcm[channel][i]);
            }
        }
        if pcm.len() > GODOT_AUDIO_SAMPLES_MAX as usize * 8 {
            return Err("QOA decode exceeds the sample bound".into());
        }
        pos += frame_size;
    }
    if channels == 0 {
        return Err("QOA stream carries no frames".into());
    }
    if total_samples > 0 && pcm.len() != total_samples * channels as usize {
        return Err(format!(
            "QOA stream declares {total_samples} samples per channel but decodes to {}",
            pcm.len() / channels as usize
        ));
    }
    Ok((channels, rate, pcm))
}

// ---------------------------------------------------------------------
// WAV writing.
// ---------------------------------------------------------------------

/// Writes interleaved 16-bit PCM as a canonical WAV file.
fn write_wav(channels: u32, rate: u32, pcm: &[i16]) -> Vec<u8> {
    let data_len = (pcm.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + pcm.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&(channels as u16).to_le_bytes());
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * channels * 2).to_le_bytes()); // byte rate
    out.extend_from_slice(&((channels * 2) as u16).to_le_bytes()); // block align
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for sample in pcm {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

// ---------------------------------------------------------------------
// Per-file transcode.
// ---------------------------------------------------------------------

enum AudioKind {
    OggVorbisStr,
    Sample,
}

fn audio_kind(path: &Path) -> Option<AudioKind> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("oggvorbisstr") => Some(AudioKind::OggVorbisStr),
        Some("sample") => Some(AudioKind::Sample),
        _ => None,
    }
}

struct TranscodeRow {
    row: Value,
    written_bytes: u64,
}

/// Transcodes one `.oggvorbisstr` resource: the stream's
/// `packet_sequence` names an internal `OggPacketSequence`;
/// its pages are re-framed as an Ogg stream.
fn transcode_ogg(
    resource: &RsrcResource,
    resources: &[RsrcResource],
    source_bytes: &[u8],
) -> Result<(Vec<u8>, Value), String> {
    let sequence_index = match resource.get("packet_sequence") {
        Some(Variant::ObjectInternal(index)) => *index,
        _ => return Err("AudioStreamOggVorbis carries no internal packet_sequence".into()),
    };
    let sequence = resources
        .get(sequence_index)
        .ok_or_else(|| format!("packet_sequence index {sequence_index} is out of bounds"))?;
    if sequence.class != "OggPacketSequence" {
        return Err(format!(
            "packet_sequence names a {}, not an OggPacketSequence",
            sequence.class
        ));
    }
    let pages_raw = match sequence.get("packet_data") {
        Some(Variant::Array(pages)) => pages,
        _ => return Err("OggPacketSequence carries no packet_data array".into()),
    };
    let mut pages: Vec<Vec<Vec<u8>>> = Vec::with_capacity(pages_raw.len());
    for page in pages_raw {
        let packets_raw = match page {
            Variant::Array(packets) => packets,
            _ => return Err("a packet_data page is not an array".into()),
        };
        let mut packets = Vec::with_capacity(packets_raw.len());
        for packet in packets_raw {
            match packet {
                Variant::PackedBytes(data) => packets.push(data.clone()),
                _ => return Err("a packet_data packet is not a packed byte array".into()),
            }
        }
        pages.push(packets);
    }
    let granules = match sequence.get("granule_positions") {
        Some(Variant::PackedInts(values)) => values.clone(),
        _ => return Err("OggPacketSequence carries no granule_positions".into()),
    };
    if pages.len() != granules.len() {
        return Err(format!(
            "packet_data has {} pages but granule_positions has {} entries",
            pages.len(),
            granules.len()
        ));
    }
    let first = pages
        .first()
        .and_then(|page| page.first())
        .ok_or_else(|| "packet sequence carries no packets".to_string())?;
    if !first.starts_with(b"\x01vorbis") {
        return Err("the first packet is not a Vorbis identification header".into());
    }
    let sampling_rate = match sequence.get("sampling_rate") {
        Some(Variant::Float(rate)) => *rate,
        _ => 0.0,
    };
    // The page serial derives from the source file's hash:
    // stable for a given input, distinct across inputs.
    let digest = sha2::Sha256::digest(source_bytes);
    let serial = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let ogg = mux_ogg(&pages, &granules, serial);
    let packets: usize = pages.iter().map(|page| page.len()).sum();
    Ok((
        ogg,
        json!({
            "format": "ogg-vorbis",
            "granule_final": granules.last().copied().unwrap_or(0),
            "packets": packets,
            "pages": pages.len(),
            "sampling_rate": sampling_rate,
        }),
    ))
}

/// Transcodes one `.sample` resource (`AudioStreamWAV`) to
/// 16-bit PCM WAV. Formats: 0 = 8-bit PCM, 1 = 16-bit PCM,
/// 2 = IMA-ADPCM (refused by name in this rung), 3 = QOA.
fn transcode_sample(resource: &RsrcResource) -> Result<(Vec<u8>, Value), String> {
    let format = match resource.get("format") {
        Some(Variant::Int(value)) => *value,
        _ => return Err("AudioStreamWAV carries no format".into()),
    };
    let data = match resource.get("data") {
        Some(Variant::PackedBytes(data)) => data,
        _ => return Err("AudioStreamWAV carries no data".into()),
    };
    let stereo = matches!(resource.get("stereo"), Some(Variant::Bool(true)));
    let mix_rate = match resource.get("mix_rate") {
        Some(Variant::Int(value)) if *value > 0 => Some(*value as u32),
        Some(Variant::Float(value)) if *value > 0.0 => Some(*value as u32),
        _ => None,
    };
    let (channels, rate, pcm, format_name): (u32, u32, Vec<i16>, &str) = match format {
        0 => {
            let channels = if stereo { 2 } else { 1 };
            let pcm: Vec<i16> = data
                .iter()
                .map(|byte| (i16::from(*byte) - 128) << 8)
                .collect();
            (channels, mix_rate.unwrap_or(44100), pcm, "pcm-8bit")
        }
        1 => {
            if data.len() % 2 != 0 {
                return Err("16-bit PCM data has an odd byte count".into());
            }
            let channels = if stereo { 2 } else { 1 };
            let pcm: Vec<i16> = data
                .chunks_exact(2)
                .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            (channels, mix_rate.unwrap_or(44100), pcm, "pcm-16bit")
        }
        2 => {
            return Err(
                "IMA-ADPCM sample data (format 2) is not decoded by this rung; \
                 it is named here so the refusal is explicit"
                    .into(),
            );
        }
        3 => {
            let (channels, rate, pcm) = decode_qoa(data)?;
            (channels, rate, pcm, "qoa")
        }
        other => return Err(format!("AudioStreamWAV format {other} is not known")),
    };
    if pcm.len() > GODOT_AUDIO_SAMPLES_MAX as usize * 8 {
        return Err("sample data exceeds the sample bound".into());
    }
    let wav = write_wav(channels, rate, &pcm);
    let mut info = json!({
        "channels": channels,
        "format": format_name,
        "sample_rate": rate,
        "samples_per_channel": if channels > 0 { pcm.len() / channels as usize } else { 0 },
    });
    if let Some(loop_mode) = resource.get("loop_mode") {
        info["loop_mode"] = json!(format!("{loop_mode:?}"));
    }
    Ok((wav, info))
}

fn transcode_file(
    path: &Path,
    relative: &Path,
    kind: &AudioKind,
    output_dir: &Path,
    output_cap_hit: bool,
) -> TranscodeRow {
    let mut row = json!({
        "decoded_bytes": 0,
        "decoded_sha256": Value::Null,
        "format": Value::Null,
        "output": Value::Null,
        "path": relative.display().to_string(),
        "refusal": Value::Null,
        "source_bytes": 0,
        "source_sha256": Value::Null,
        "status": "refused",
    });
    let refuse = |row: &mut Value, reason: String| {
        row["refusal"] = json!(reason);
        TranscodeRow {
            row: row.clone(),
            written_bytes: 0,
        }
    };
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return refuse(&mut row, format!("cannot stat the file: {error}")),
    };
    row["source_bytes"] = json!(metadata.len());
    if metadata.len() > GODOT_AUDIO_BYTES_MAX {
        return refuse(
            &mut row,
            format!(
                "file is {} bytes, over GODOT_AUDIO_BYTES_MAX ({GODOT_AUDIO_BYTES_MAX})",
                metadata.len()
            ),
        );
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return refuse(&mut row, format!("cannot read the file: {error}")),
    };
    row["source_sha256"] = json!(sha256_hex(&bytes));
    if output_cap_hit {
        return refuse(
            &mut row,
            format!(
                "the run's output byte cap (GAME_EXTRACT_BYTES_MAX, \
                 {GAME_EXTRACT_BYTES_MAX}) is already reached"
            ),
        );
    }
    let (class, resources) = match parse_rsrc(&bytes) {
        Ok(parsed) => parsed,
        Err(error) => return refuse(&mut row, error),
    };
    let expected_class = match kind {
        AudioKind::OggVorbisStr => "AudioStreamOggVorbis",
        AudioKind::Sample => "AudioStreamWAV",
    };
    if class != expected_class {
        return refuse(
            &mut row,
            format!("resource class is {class}, not {expected_class}"),
        );
    }
    let Some(resource) = resources.iter().find(|r| r.class == expected_class) else {
        return refuse(
            &mut row,
            format!("no internal {expected_class} resource is present"),
        );
    };
    let (payload, info) = match kind {
        AudioKind::OggVorbisStr => match transcode_ogg(resource, &resources, &bytes) {
            Ok(pair) => pair,
            Err(error) => return refuse(&mut row, error),
        },
        AudioKind::Sample => match transcode_sample(resource) {
            Ok(pair) => pair,
            Err(error) => return refuse(&mut row, error),
        },
    };
    row["format"] = info["format"].clone();
    for (key, value) in info.as_object().unwrap() {
        if key != "format" {
            row[key.as_str()] = value.clone();
        }
    }
    let extension = match kind {
        AudioKind::OggVorbisStr => "ogg",
        AudioKind::Sample => "wav",
    };
    let output_relative = relative.with_extension(extension);
    let destination = output_dir.join(&output_relative);
    if let Some(parent) = destination.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        return refuse(
            &mut row,
            format!("cannot create the output directory: {error}"),
        );
    }
    if let Err(error) = crate::godot::write_atomic(&destination, &payload) {
        return refuse(&mut row, error.message);
    }
    row["decoded_bytes"] = json!(payload.len());
    row["decoded_sha256"] = json!(sha256_hex(&payload));
    row["output"] = json!(output_relative.display().to_string());
    row["status"] = json!("transcoded");
    TranscodeRow {
        row,
        written_bytes: payload.len() as u64,
    }
}

/// Transcode Godot audio wrapper resources
/// (`.oggvorbisstr` and `.sample`) from one file or a
/// directory tree to Ogg Vorbis and WAV files under an
/// output directory, with a manifest accounting for every
/// audio file found: transcoded, or refused with the
/// reason. Fleet-general: the wrappers are Godot's
/// importer outputs for any title.
pub fn transcode_godot_audio(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let mut files: Vec<(PathBuf, PathBuf, AudioKind)> = Vec::new();
    if target.is_file() {
        let kind = audio_kind(&target).ok_or_else(|| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                "target file is not a .oggvorbisstr or .sample audio wrapper",
            )
        })?;
        let name = target
            .file_name()
            .map(|name| PathBuf::from(name.to_os_string()))
            .unwrap_or_default();
        files.push((target.clone(), name, kind));
    } else if target.is_dir() {
        let mut stack: Vec<(PathBuf, usize)> = vec![(target.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            let entries = std::fs::read_dir(&dir).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot list {}: {error}", dir.display()),
                )
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    FathomError::new(
                        ErrorCode::TargetUnavailable,
                        format!("cannot read a directory entry: {error}"),
                    )
                })?;
                let path = entry.path();
                let file_type = entry.file_type().map_err(|error| {
                    FathomError::new(
                        ErrorCode::TargetUnavailable,
                        format!("cannot stat {}: {error}", path.display()),
                    )
                })?;
                if file_type.is_dir() {
                    if depth < GAME_WALK_DEPTH_MAX {
                        stack.push((path, depth + 1));
                    }
                } else if file_type.is_file()
                    && let Some(kind) = audio_kind(&path)
                {
                    let relative = path
                        .strip_prefix(&target)
                        .unwrap_or(&path)
                        .to_path_buf();
                    files.push((path, relative, kind));
                }
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
    } else {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            "target is neither a file nor a directory",
        ));
    }
    if files.len() > GODOT_AUDIO_FILES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "{} audio files found, over GODOT_AUDIO_FILES_MAX ({GODOT_AUDIO_FILES_MAX})",
                files.len()
            ),
        ));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut transcoded: u64 = 0;
    let mut refused: u64 = 0;
    let mut written: u64 = 0;
    let mut source_hashes: Vec<String> = Vec::new();
    for (path, relative, kind) in &files {
        let result = transcode_file(
            path,
            relative,
            kind,
            &output_dir,
            written >= GAME_EXTRACT_BYTES_MAX,
        );
        if let Some(hash) = result.row["source_sha256"].as_str() {
            source_hashes.push(hash.to_string());
        }
        match result.row["status"].as_str() {
            Some("transcoded") => {
                transcoded += 1;
                written += result.written_bytes;
            }
            _ => refused += 1,
        }
        rows.push(result.row);
    }
    let mut run_material = String::new();
    for hash in &source_hashes {
        run_material.push_str(hash);
    }
    let run_sha256 = sha256_hex(run_material.as_bytes());
    let manifest = json!({
        "notes": [
            "every audio wrapper file found is accounted: transcoded to Ogg Vorbis or WAV, or refused with the reason",
            "oggvorbisstr payloads are the source Vorbis packets re-framed onto Ogg pages with the packet sequence's own granule positions; no audio data is re-encoded",
            "sample payloads decode to 16-bit PCM WAV: QOA (format 3) via the reference LMS decoder, PCM (formats 0 and 1) directly; IMA-ADPCM (format 2) refuses by name in this rung",
            "loop points and tags stay in the manifest rows; the WAV carries the audio only",
        ],
        "run_sha256": run_sha256,
        "target": target.display().to_string(),
        "audio": rows,
        "tool": "transcode_godot_audio",
        "totals": {
            "bytes_written": written,
            "files": rows.len(),
            "refused": refused,
            "transcoded": transcoded,
        },
    });
    crate::godot::write_atomic(
        &output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    let (digest, retention_note) =
        match proof::retain_export(config, &run_sha256, "godot_audio_transcode", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("transcode_godot_audio", "godot");
    if target.is_file() {
        evidence.subject = subject_for_file(&target).ok();
    }
    evidence.add_finding(Finding::new(
        "godot_audio_transcode",
        Confidence::Observed,
        json!({
            "bytes_written": written,
            "export_digest": digest,
            "files": rows.len(),
            "output_dir": output_dir.display().to_string(),
            "refused": refused,
            "run_sha256": run_sha256,
            "transcoded": transcoded,
        }),
    ));
    evidence.add_finding(Finding::new(
        "audio_files",
        Confidence::Observed,
        json!({"audio": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if refused > 0 {
        evidence.add_unknown(
            "refusals",
            format!(
                "{refused} of {} audio files refused; the per-file reasons are in the manifest",
                rows.len()
            ),
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "retention failed ({note}); the transcode facts stand, but no proof can bind this run"
            ),
        );
    }
    evidence.coverage.exhaustive = true;
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ogg_mux_reproduces_reference_page() {
        // The identification-header page of a real corpus
        // stream, produced by the reference implementation
        // used to design this mux: one 30-byte Vorbis
        // identification header packet, granule 0, serial
        // 0x4d414450. Muxed here as a one-page stream, so
        // the page carries BOS|EOS (0x06); in the corpus
        // stream itself the same page (BOS only, 0x02) was
        // verified byte-for-byte against the reference.
        let packet = hex_bytes(
            "01766f72626973000000000144ac0000000000000077010000000000b801",
        );
        let pages = vec![vec![packet]];
        let page = mux_ogg(&pages, &[0], 0x4d41_4450);
        let expected = hex_bytes(
            "4f676753000600000000000000005044414d00000000d3b75c68011e\
             01766f72626973000000000144ac0000000000000077010000000000b801",
        );
        assert_eq!(page, expected);
    }

    #[test]
    fn qoa_tiny_stream_decodes_to_reference_pcm() {
        // A one-frame, one-slice QOA stream whose PCM was
        // produced by ffmpeg's QOA decoder.
        let data = hex_bytes(
            "716f6166000000140100ac44001400200064ff38012cfe7020000000000000002053977053977053",
        );
        let (channels, rate, pcm) = decode_qoa(&data).unwrap();
        assert_eq!(channels, 1);
        assert_eq!(rate, 44100);
        assert_eq!(
            pcm,
            vec![
                116, -217, 353, -454, 212, -315, 503, -607, 235, -340, 564, -670, 340, -448, 725,
                -836, 378, -488, 801, -915
            ]
        );
    }

    /// Builds the smallest RSRC carrying one
    /// `AudioStreamWAV` internal resource with `data`
    /// (packed bytes) and `format` (int) properties.
    fn synthetic_sample_rsrc(format: i64, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        let mut wstr = |out: &mut Vec<u8>, s: &str| {
            w32(out, s.len() as u32 + 1);
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        };
        out.extend_from_slice(b"RSRC");
        w32(&mut out, 0); // little-endian
        w32(&mut out, 0); // use_real64
        w32(&mut out, 4); // version major
        w32(&mut out, 7); // version minor
        w32(&mut out, 6); // format version
        wstr(&mut out, "AudioStreamWAV");
        out.extend_from_slice(&0u64.to_le_bytes()); // import md offset
        w32(&mut out, 3); // flags: named scene ids + uids
        out.extend_from_slice(&u64::MAX.to_le_bytes()); // uid
        for _ in 0..RESERVED_FIELDS {
            w32(&mut out, 0);
        }
        // String table.
        let strings = ["data", "format", "resource_local_to_scene", "resource_name", "script"];
        w32(&mut out, strings.len() as u32);
        for s in strings {
            wstr(&mut out, s);
        }
        w32(&mut out, 0); // no external resources
        // Internal resources: the offset is patched after
        // the table entry is written.
        w32(&mut out, 1);
        wstr(&mut out, "local://AudioStreamWAV_test");
        let offset_at = out.len();
        out.extend_from_slice(&0u64.to_le_bytes());
        let resource_at = out.len() as u64;
        out[offset_at..offset_at + 8].copy_from_slice(&resource_at.to_le_bytes());
        wstr(&mut out, "AudioStreamWAV");
        w32(&mut out, 2); // two properties
        w32(&mut out, 0); // "data"
        w32(&mut out, 31); // PACKED_BYTE_ARRAY
        w32(&mut out, data.len() as u32);
        out.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        out.extend(std::iter::repeat_n(0u8, pad));
        w32(&mut out, 1); // "format"
        w32(&mut out, 3); // INT
        out.extend_from_slice(&(format as i32).to_le_bytes());
        out
    }

    #[test]
    fn rsrc_reader_reads_synthetic_sample() {
        let bytes = synthetic_sample_rsrc(1, &[0x01, 0x00, 0xFF, 0x7F]);
        let (class, resources) = parse_rsrc(&bytes).unwrap();
        assert_eq!(class, "AudioStreamWAV");
        assert_eq!(resources.len(), 1);
        let (wav, info) = transcode_sample(&resources[0]).unwrap();
        assert_eq!(info["format"], "pcm-16bit");
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[36..40], b"data");
        let pcm: Vec<i16> = wav[44..]
            .chunks_exact(2)
            .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        assert_eq!(pcm, vec![1, 32767]);
    }

    #[test]
    fn ima_adpcm_refuses_by_name() {
        let bytes = synthetic_sample_rsrc(2, &[0x00, 0x11, 0x22]);
        let (_, resources) = parse_rsrc(&bytes).unwrap();
        let error = transcode_sample(&resources[0]).unwrap_err();
        assert!(error.contains("IMA-ADPCM"), "{error}");
    }

    /// Builds the smallest RSRC carrying an
    /// `AudioStreamOggVorbis` internal resource whose
    /// `packet_sequence` names an internal
    /// `OggPacketSequence` with the given pages (each page
    /// a list of packets) and granule positions.
    fn synthetic_oggvorbisstr_rsrc(pages: &[Vec<Vec<u8>>], granules: &[i64]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());
        let mut wstr = |out: &mut Vec<u8>, s: &str| {
            w32(out, s.len() as u32 + 1);
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        };
        out.extend_from_slice(b"RSRC");
        w32(&mut out, 0); // little-endian
        w32(&mut out, 0); // use_real64
        w32(&mut out, 4); // version major
        w32(&mut out, 7); // version minor
        w32(&mut out, 6); // format version
        wstr(&mut out, "AudioStreamOggVorbis");
        out.extend_from_slice(&0u64.to_le_bytes()); // import md offset
        w32(&mut out, 3); // flags: named scene ids + uids
        out.extend_from_slice(&u64::MAX.to_le_bytes()); // uid
        for _ in 0..RESERVED_FIELDS {
            w32(&mut out, 0);
        }
        let strings = ["packet_data", "granule_positions", "sampling_rate", "packet_sequence"];
        w32(&mut out, strings.len() as u32);
        for s in strings {
            wstr(&mut out, s);
        }
        w32(&mut out, 0); // no external resources
        w32(&mut out, 2); // two internal resources
        wstr(&mut out, "local://OggPacketSequence_test");
        let offset0_at = out.len();
        out.extend_from_slice(&0u64.to_le_bytes());
        wstr(&mut out, "local://AudioStreamOggVorbis_test");
        let offset1_at = out.len();
        out.extend_from_slice(&0u64.to_le_bytes());
        // Resource 0: OggPacketSequence.
        let resource0_at = out.len() as u64;
        out[offset0_at..offset0_at + 8].copy_from_slice(&resource0_at.to_le_bytes());
        wstr(&mut out, "OggPacketSequence");
        w32(&mut out, 3); // three properties
        w32(&mut out, 0); // "packet_data"
        w32(&mut out, 30); // ARRAY
        w32(&mut out, pages.len() as u32);
        for page in pages {
            w32(&mut out, 30); // ARRAY
            w32(&mut out, page.len() as u32);
            for packet in page {
                w32(&mut out, 31); // PACKED_BYTE_ARRAY
                w32(&mut out, packet.len() as u32);
                out.extend_from_slice(packet);
                let pad = (4 - (packet.len() % 4)) % 4;
                out.extend(std::iter::repeat_n(0u8, pad));
            }
        }
        w32(&mut out, 1); // "granule_positions"
        w32(&mut out, 48); // PACKED_INT64_ARRAY
        w32(&mut out, granules.len() as u32);
        for granule in granules {
            out.extend_from_slice(&granule.to_le_bytes());
        }
        w32(&mut out, 2); // "sampling_rate"
        w32(&mut out, 4); // FLOAT
        out.extend_from_slice(&44100.0f32.to_le_bytes());
        // Resource 1: AudioStreamOggVorbis.
        let resource1_at = out.len() as u64;
        out[offset1_at..offset1_at + 8].copy_from_slice(&resource1_at.to_le_bytes());
        wstr(&mut out, "AudioStreamOggVorbis");
        w32(&mut out, 1); // one property
        w32(&mut out, 3); // "packet_sequence"
        w32(&mut out, 24); // OBJECT
        w32(&mut out, 2); // INTERNAL_RESOURCE
        w32(&mut out, 0); // index 0
        out
    }

    /// Walks Ogg pages and returns (packets, granules):
    /// the independent reader half of the sentinel pair —
    /// it shares no code with the mux under test.
    fn read_ogg_pages(bytes: &[u8]) -> (Vec<Vec<u8>>, Vec<i64>) {
        let mut packets = Vec::new();
        let mut granules = Vec::new();
        let mut pos = 0usize;
        let mut current: Vec<u8> = Vec::new();
        while pos < bytes.len() {
            assert_eq!(&bytes[pos..pos + 4], b"OggS", "page magic at {pos}");
            granules.push(i64::from_le_bytes(
                bytes[pos + 6..pos + 14].try_into().unwrap(),
            ));
            let segment_count = bytes[pos + 26] as usize;
            let segments = &bytes[pos + 27..pos + 27 + segment_count];
            let body_len: usize = segments.iter().map(|s| usize::from(*s)).sum();
            let body = &bytes[pos + 27 + segment_count..pos + 27 + segment_count + body_len];
            let mut at = 0usize;
            for segment in segments {
                let take = usize::from(*segment);
                current.extend_from_slice(&body[at..at + take]);
                at += take;
                if take < 255 {
                    packets.push(std::mem::take(&mut current));
                }
            }
            pos += 27 + segment_count + body_len;
        }
        (packets, granules)
    }

    #[test]
    fn synthetic_oggvorbisstr_decodes_packets_byte_exact() {
        // G-24 sentinel (must-pass): a synthetic
        // .oggvorbisstr wrapper decodes to an Ogg stream
        // whose packets, read back by an independent page
        // walker, are byte-identical to the packets the
        // wrapper carried, with the wrapper's own granule
        // positions on the pages.
        let ident = hex_bytes(
            "01766f72626973000000000144ac0000000000000077010000000000b801",
        );
        let comment = vec![0x03, b'v', b'o', b'r', b'b', b'i', b's', 0, 0, 0, 0];
        let audio = vec![0xABu8; 300]; // >255: exercises segment splitting
        let pages = vec![vec![ident.clone()], vec![comment.clone(), audio.clone()]];
        let granules = vec![0i64, 576];
        let bytes = synthetic_oggvorbisstr_rsrc(&pages, &granules);
        let (class, resources) = parse_rsrc(&bytes).unwrap();
        assert_eq!(class, "AudioStreamOggVorbis");
        let stream = resources
            .iter()
            .find(|r| r.class == "AudioStreamOggVorbis")
            .unwrap();
        let (ogg, info) = transcode_ogg(stream, &resources, &bytes).unwrap();
        assert_eq!(info["format"], "ogg-vorbis");
        assert_eq!(info["packets"], 3);
        assert_eq!(info["granule_final"], 576);
        let (packets, page_granules) = read_ogg_pages(&ogg);
        assert_eq!(packets, vec![ident, comment, audio]);
        assert_eq!(page_granules, granules);
    }

    #[test]
    fn corrupted_wrapper_refuses_with_named_reason() {
        // G-24 sentinel (must-fail): a wrapper whose magic
        // is corrupted is refused, with the reason named.
        let mut bytes = synthetic_sample_rsrc(1, &[0x01, 0x00]);
        bytes[0] = b'X';
        let error = match parse_rsrc(&bytes) {
            Ok(_) => panic!("corrupted wrapper parsed without error"),
            Err(error) => error,
        };
        assert!(error.contains("RSRC magic"), "{error}");
    }

    #[test]
    fn truncated_wrapper_refuses() {
        // G-24 sentinel (must-fail): a wrapper cut short
        // mid-resource is refused, never panics and never
        // silently decodes.
        let bytes = synthetic_oggvorbisstr_rsrc(&[vec![vec![0x01, b'v']]], &[0]);
        let cut = &bytes[..bytes.len() / 2];
        assert!(parse_rsrc(cut).is_err());
    }

    #[test]
    fn rscc_wrapper_refuses_by_name() {
        // G-24 negative control: the compressed RSCC form
        // is a named refusal, not a silent skip.
        let mut bytes = synthetic_sample_rsrc(1, &[0x01, 0x00]);
        bytes[0..4].copy_from_slice(b"RSCC");
        let error = match parse_rsrc(&bytes) {
            Ok(_) => panic!("RSCC wrapper parsed without error"),
            Err(error) => error,
        };
        assert!(error.contains("RSCC"), "{error}");
    }

    #[test]
    fn non_vorbis_first_packet_refuses_by_name() {
        // G-24 negative control: a packet sequence whose
        // first packet is not a Vorbis identification
        // header is refused by name.
        let pages = vec![vec![vec![0x02, 0x00, 0x01]]];
        let bytes = synthetic_oggvorbisstr_rsrc(&pages, &[0]);
        let (_, resources) = parse_rsrc(&bytes).unwrap();
        let stream = resources
            .iter()
            .find(|r| r.class == "AudioStreamOggVorbis")
            .unwrap();
        let error = transcode_ogg(stream, &resources, &bytes).unwrap_err();
        assert!(error.contains("Vorbis identification header"), "{error}");
    }
}
