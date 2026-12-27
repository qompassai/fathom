//! Containerised-audio reverse engineering (D-989):
//! FMOD FSB5 banks (standalone, embedded as Unity
//! `.resource` files, which are one or more FSB5 banks
//! concatenated back to back, or carried inside an FMOD
//! Studio `.bank` file — a RIFF/FEV wrapper whose FSB5
//! payload the parser locates and carves automatically,
//! TOOLING-GAP-250-1's second rung), CRI Atom ACB cue sheets
//! with their embedded AFS2 wave archive, RPG Maker MV
//! encrypted audio, and measured analysis of single
//! audio files.
//!
//! Every parser here was built against corpus ground
//! truth, not speculation (the standard the R7 audio
//! census set when it recorded these formats as a named
//! gap): the FSB5 layout follows the published format
//! as implemented by vgmstream's `fsb5.c` and was
//! verified bank-by-bank against Hypno Rhythm's
//! `sharedassets0.resource` (12 concatenated banks, all
//! version 1, codec 15 Custom Vorbis, 44100 Hz, no loop
//! points); the CRI @UTF/AFS2 readers were verified
//! against Yuremizu's BGM.acb (3 HCA streams) and
//! SE.acb (28 HCA streams), including the CueName and
//! Waveform tables. Wwise `.bnk`/`.wem` remains a named
//! gap: the corpus holds no specimen, so no parser is
//! offered for it.
//!
//! Nothing is decoded by this module itself and nothing
//! is played: extraction writes the stored streams
//! verbatim (PCM streams additionally get a synthesised
//! WAV header, which is a rewrap, not a decode). When
//! the operator allowlists `vgmstream-cli`, extraction
//! additionally offers each carved bank to that external
//! decoder and records the outcome per stream.
//!
//! Facts are labelled: header/table facts are Observed,
//! durations and every `analyze_audio_file` measurement
//! are Derived with the method stated.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, AUDIO_ANALYZE_BYTES_MAX, AUDIO_ANALYZE_SEGMENTS_MAX,
    AUDIO_SILENCE_RUNS_MAX, CRI_ACB_BYTES_MAX, CRI_AFS2_ENTRIES_MAX, CRI_USM_BYTES_MAX,
    CRI_USM_FILES_MAX, CRI_UTF_COLUMNS_MAX, CRI_UTF_ROWS_MAX, CRI_UTF_SCHEMA_BYTES_MAX,
    CRI_UTF_STRINGS_BYTES_MAX, FSB5_BANKS_MAX, FSB5_NAME_BYTES_MAX, FSB5_SUBSOUNDS_MAX,
    GAME_EXTRACT_BYTES_MAX, MV_FILE_BYTES_MAX, MV_FILES_MAX, PROCESS_OUTPUT_BYTES_MAX,
    VGMSTREAM_TIMEOUT_SECS,
};
use fathom_core::paths;
use fathom_core::process::{ProcessSpec, run as run_process};
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_le(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn u16_be(bytes: &[u8], at: usize) -> Option<u16> {
    let slice = bytes.get(at..at + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_be(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at + 8)?;
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn round6(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

/// Read `count` bytes at `offset` from a seekable file.
pub(crate) fn read_at(file: &mut File, offset: u64, count: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek target: {error}")))?;
    let mut buffer = vec![0u8; count];
    file.read_exact(&mut buffer)
        .map_err(|error| mismatch(format!("cannot read target: {error}")))?;
    Ok(buffer)
}

/// Write `bytes` to `destination` atomically; returns
/// the payload SHA-256 (the GameMaker lane's pattern).
pub(crate) fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<String> {
    let temp = destination.with_extension("partial");
    {
        let mut file = File::create(&temp)
            .map_err(|error| mismatch(format!("cannot create output file: {error}")))?;
        file.write_all(bytes)
            .map_err(|error| mismatch(format!("cannot write output file: {error}")))?;
    }
    std::fs::rename(&temp, destination)
        .map_err(|error| mismatch(format!("cannot finalise output file: {error}")))?;
    Ok(sha256_hex(bytes))
}

/// Stream-copy `count` bytes at `offset` to
/// `destination` atomically; returns the SHA-256.
fn copy_range_atomic(
    file: &mut File,
    offset: u64,
    count: u64,
    destination: &Path,
) -> Result<String> {
    let temp = destination.with_extension("partial");
    let digest = {
        let mut out = File::create(&temp)
            .map_err(|error| mismatch(format!("cannot create output file: {error}")))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| mismatch(format!("cannot seek target: {error}")))?;
        let mut remaining = count;
        let mut buffer = [0u8; 65_536];
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        while remaining > 0 {
            let take = remaining.min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..take])
                .map_err(|error| mismatch(format!("cannot read target: {error}")))?;
            hasher.update(&buffer[..take]);
            out.write_all(&buffer[..take])
                .map_err(|error| mismatch(format!("cannot write output file: {error}")))?;
            remaining -= take as u64;
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    };
    std::fs::rename(&temp, destination)
        .map_err(|error| mismatch(format!("cannot finalise output file: {error}")))?;
    Ok(digest)
}

// ----------------------------------------------------------------
// FSB5 (FMOD Sound Bank 5)
// ----------------------------------------------------------------

/// FMOD sound-format name for a header codec id
/// (FMOD_SOUND_FORMAT order, as published and as
/// vgmstream's fsb5 reader enumerates it).
fn fsb5_codec_name(codec: u32) -> &'static str {
    match codec {
        0 => "none",
        1 => "pcm8",
        2 => "pcm16",
        3 => "pcm24",
        4 => "pcm32",
        5 => "pcmfloat",
        6 => "gcadpcm",
        7 => "imaadpcm",
        8 => "vag",
        9 => "hevag",
        10 => "xma",
        11 => "mpeg",
        12 => "celt",
        13 => "atrac9",
        14 => "xwma",
        15 => "vorbis",
        16 => "fadpcm",
        17 => "opus",
        _ => "unknown",
    }
}

/// Sample-rate table indexed by the sample header's
/// 4-bit frequency index (published FSB5 layout).
const FSB5_SAMPLE_RATES: [u32; 11] = [
    4_000, 8_000, 11_000, 11_025, 16_000, 22_050, 24_000, 32_000, 44_100, 48_000, 96_000,
];

/// One FSB5 subsound (sample) header, parsed.
#[derive(Default)]
pub(crate) struct Fsb5Subsound {
    pub(crate) channels: Option<u32>,
    /// Byte offset of the stream inside the bank's data
    /// section.
    pub(crate) data_offset: u64,
    /// Stream size in bytes (derived from the next
    /// subsound's offset or the data-section size).
    pub(crate) data_size: u64,
    pub(crate) index: usize,
    pub(crate) loop_end: Option<u32>,
    pub(crate) loop_start: Option<u32>,
    pub(crate) name: Option<String>,
    pub(crate) num_samples: u64,
    pub(crate) sample_rate: Option<u32>,
    /// Extra chunk 11 (FSB Vorbis): the setup-header
    /// id (a CRC32) selecting the bank-external Vorbis
    /// setup packet, when the chunk is present.
    pub(crate) vorbis_setup_id: Option<u32>,
}

/// One FSB5 bank inside a (possibly concatenated) file.
pub(crate) struct Fsb5Bank {
    pub(crate) bank_index: usize,
    /// Absolute file offset of this bank.
    pub(crate) bank_offset: u64,
    /// Total bank length in bytes (header-declared).
    pub(crate) bank_size: u64,
    pub(crate) base_header_size: u64,
    pub(crate) codec: u32,
    pub(crate) data_size: u32,
    pub(crate) limitations: Vec<String>,
    pub(crate) name_table_size: u32,
    pub(crate) sample_headers_size: u32,
    pub(crate) subsounds: Vec<Fsb5Subsound>,
    pub(crate) version: u32,
}

/// Parse one bank's sample-header area. `area` is the
/// bank's declared sample-header bytes; inconsistencies
/// are recorded as limitations, never panics.
fn parse_fsb5_sample_headers(
    area: &[u8],
    count: usize,
    data_size: u32,
    limitations: &mut Vec<String>,
) -> Vec<Fsb5Subsound> {
    let mut subsounds: Vec<Fsb5Subsound> = Vec::new();
    let mut cursor = 0usize;
    for index in 0..count {
        let Some(mode) = u64_le(area, cursor) else {
            limitations.push(format!(
                "subsound {index}: sample header overruns the declared sample-header area"
            ));
            break;
        };
        let mut sub = Fsb5Subsound {
            index,
            ..Fsb5Subsound::default()
        };
        sub.num_samples = (mode >> 34) & 0x3FFF_FFFF;
        sub.data_offset = ((mode >> 7) & 0x07FF_FFFF) << 5;
        sub.channels = Some(match (mode >> 5) & 0x03 {
            0 => 1,
            1 => 2,
            2 => 6,
            _ => 8,
        });
        let rate_index = ((mode >> 1) & 0x0F) as usize;
        sub.sample_rate = FSB5_SAMPLE_RATES.get(rate_index).copied();
        if sub.sample_rate.is_none() {
            limitations.push(format!(
                "subsound {index}: frequency index {rate_index} is outside the published table; sample rate not established"
            ));
        }
        let mut consumed = 8usize;
        if mode & 0x01 != 0 {
            // Extra-flag chain: u32 header (type in bits
            // 25..31, payload size in bits 1..24,
            // continue flag in bit 0) + payload.
            let mut extra_at = cursor + 8;
            loop {
                let Some(extra) = u32_le(area, extra_at) else {
                    limitations.push(format!(
                        "subsound {index}: extra-flag chain overruns the sample-header area"
                    ));
                    break;
                };
                let kind = (extra >> 25) & 0x7F;
                let size = ((extra >> 1) & 0x00FF_FFFF) as usize;
                let payload_at = extra_at + 4;
                let payload = area.get(payload_at..payload_at + size);
                match (kind, payload) {
                    (1, Some(payload)) => {
                        if let Some(channels) = payload.first() {
                            sub.channels = Some(u32::from(*channels));
                        }
                    }
                    (2, Some(payload)) => {
                        if let Some(rate) = u32_le(payload, 0) {
                            sub.sample_rate = Some(rate);
                        }
                    }
                    (3, Some(payload)) => {
                        if let Some(start) = u32_le(payload, 0) {
                            sub.loop_start = Some(start);
                        }
                        if size > 4
                            && let Some(end) = u32_le(payload, 4)
                        {
                            // FMOD stores loop end one
                            // below the exclusive end.
                            sub.loop_end = Some(end.saturating_add(1));
                        }
                    }
                    (11, Some(payload)) => {
                        // FSB Vorbis data chunk: u32
                        // setup id (CRC32 of the setup
                        // packet FMOD holds internally);
                        // the rest is a seek table this
                        // parse does not consume.
                        sub.vorbis_setup_id = u32_le(payload, 0);
                    }
                    (0x0E, Some(payload)) => {
                        if let (Some(channels), Some(layers)) = (sub.channels, u32_le(payload, 0)) {
                            sub.channels = Some(channels.saturating_mul(layers));
                        }
                    }
                    _ => {}
                }
                consumed += 4 + size;
                extra_at = payload_at + size;
                if extra & 0x01 == 0 {
                    break;
                }
                if extra_at >= area.len() {
                    limitations.push(format!(
                        "subsound {index}: extra-flag chain does not terminate inside the sample-header area"
                    ));
                    break;
                }
            }
        }
        subsounds.push(sub);
        cursor += consumed;
        if cursor > area.len() {
            limitations.push(format!(
                "subsound {index}: parsed header bytes overrun the declared sample-header area"
            ));
            break;
        }
    }
    // Stream sizes from consecutive data offsets; the
    // last subsound runs to the data-section end.
    for index in 0..subsounds.len() {
        let start = subsounds[index].data_offset;
        let end = subsounds
            .get(index + 1)
            .map(|next| next.data_offset)
            .unwrap_or(u64::from(data_size));
        if end < start || start > u64::from(data_size) {
            limitations.push(format!(
                "subsound {index}: data offset {start} is inconsistent with the data-section size {data_size}"
            ));
            subsounds[index].data_size = 0;
        } else {
            subsounds[index].data_size = end - start;
        }
    }
    subsounds
}

/// Bound on FSB5-magic candidates examined while
/// carving an FMOD `.bank` wrapper: a real wrapper
/// carries its payload at the first validated candidate;
/// the bound keeps a hostile wrapper's scan finite.
const FSB5_CARVE_CANDIDATES_MAX: usize = 1024;

/// Bound on the chunk size used by the wrapper scan.
const FSB5_CARVE_CHUNK_BYTES: usize = 64 * 1024;

/// Whether the file opens with the FMOD Studio `.bank`
/// wrapper signature: a RIFF header whose form type is
/// `FEV ` (FMOD's event/bank container).
fn is_fmod_bank_wrapper(file: &mut File) -> Result<bool> {
    let head = read_at(file, 0, 12)?;
    Ok(head.len() == 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"FEV ")
}

/// Validate one FSB5-magic candidate inside a wrapper:
/// the header must declare a published version, a
/// subsound count inside the census bound, and a total
/// bank size that fits in the bytes remaining. Returns
/// the declared bank size when the candidate validates.
fn fsb5_candidate_bank_size(file: &mut File, file_len: u64, at: u64) -> Result<Option<u64>> {
    if at + 28 > file_len {
        return Ok(None);
    }
    let head = read_at(file, at, 28)?;
    let version = u32_le(&head, 4).unwrap_or(0);
    let base_header_size: u64 = match version {
        0 => 0x40,
        1 => 0x3C,
        _ => return Ok(None),
    };
    let declared_subsounds = u32_le(&head, 8).unwrap_or(0) as usize;
    if declared_subsounds == 0 || declared_subsounds > FSB5_SUBSOUNDS_MAX {
        return Ok(None);
    }
    let bank_size = base_header_size
        + u64::from(u32_le(&head, 12).unwrap_or(0))
        + u64::from(u32_le(&head, 16).unwrap_or(0))
        + u64::from(u32_le(&head, 20).unwrap_or(0));
    if bank_size < base_header_size || at + bank_size > file_len {
        return Ok(None);
    }
    Ok(Some(bank_size))
}

/// Locate the FSB5 payload inside an FMOD `.bank`
/// (RIFF/FEV) wrapper: a deterministic scan for the
/// FSB5 magic, each candidate validated against the
/// published header layout (see
/// `fsb5_candidate_bank_size`). The first validated
/// candidate is the payload offset; nothing is
/// hard-coded per title. `Ok(None)` means the wrapper
/// carries no valid FSB5 payload.
fn find_fsb5_payload_offset(file: &mut File, file_len: u64) -> Result<Option<u64>> {
    let mut candidates = 0usize;
    let mut base = 0u64;
    let mut carry: Vec<u8> = Vec::new();
    while base < file_len {
        let want = FSB5_CARVE_CHUNK_BYTES.min((file_len - base) as usize);
        let chunk = read_at(file, base, want)?;
        if chunk.is_empty() {
            break;
        }
        let mut window = carry.clone();
        window.extend_from_slice(&chunk);
        let window_base = base - carry.len() as u64;
        let mut search_from = 0usize;
        while let Some(found) = window[search_from..]
            .windows(4)
            .position(|w| w == b"FSB5")
            .map(|pos| search_from + pos)
        {
            let at = window_base + found as u64;
            search_from = found + 1;
            if at == 0 {
                continue;
            }
            candidates += 1;
            if candidates > FSB5_CARVE_CANDIDATES_MAX {
                return Err(unsupported(format!(
                    "FMOD .bank wrapper scan examined {FSB5_CARVE_CANDIDATES_MAX} FSB5-magic candidates without a valid payload; scan stops at the bound"
                )));
            }
            if fsb5_candidate_bank_size(file, file_len, at)?.is_some() {
                return Ok(Some(at));
            }
        }
        let keep = window.len().min(3);
        carry = window[window.len() - keep..].to_vec();
        base += chunk.len() as u64;
    }
    Ok(None)
}

/// Parse every FSB5 bank in a file (a Unity `.resource`
/// is several banks concatenated; bank N+1 starts
/// exactly where bank N's declared size ends). An FMOD
/// Studio `.bank` file (RIFF/FEV wrapper) is carved
/// first: bank iteration starts at the located FSB5
/// payload, whose offset the returned banks carry.
/// Returns the banks plus file-level limitations; a
/// file whose first bank does not parse is an error, a
/// later inconsistency is Partial evidence.
pub(crate) fn parse_fsb5_banks(
    file: &mut File,
    file_len: u64,
) -> Result<(Vec<Fsb5Bank>, Vec<String>)> {
    let mut banks: Vec<Fsb5Bank> = Vec::new();
    let mut file_limitations: Vec<String> = Vec::new();
    let mut offset = 0u64;
    if file_len >= 12 && is_fmod_bank_wrapper(file)? {
        match find_fsb5_payload_offset(file, file_len)? {
            Some(at) => offset = at,
            None => {
                return Err(unsupported(
                    "FMOD .bank (RIFF/FEV) wrapper contains no valid FSB5 payload".into(),
                ));
            }
        }
    }
    while offset < file_len {
        if banks.len() >= FSB5_BANKS_MAX {
            file_limitations.push(format!(
                "bank count exceeds the census bound ({FSB5_BANKS_MAX}); remaining bytes not examined"
            ));
            break;
        }
        let head = read_at(file, offset, 64.min((file_len - offset) as usize))?;
        if !head.starts_with(b"FSB5") {
            if banks.is_empty() {
                return Err(unsupported(
                    "target does not start with the FSB5 magic".into(),
                ));
            }
            file_limitations.push(format!(
                "bytes at offset {offset} after {} bank(s) do not start another FSB5 bank; trailing bytes not examined",
                banks.len()
            ));
            break;
        }
        let version = u32_le(&head, 4).unwrap_or(0);
        let base_header_size: u64 = match version {
            0 => 0x40,
            1 => 0x3C,
            other => {
                if banks.is_empty() {
                    return Err(unsupported(format!(
                        "FSB5 version {other} is not a published version (0 or 1)"
                    )));
                }
                file_limitations.push(format!(
                    "bank at offset {offset} declares FSB5 version {other}; bank iteration stops"
                ));
                break;
            }
        };
        let declared_subsounds = u32_le(&head, 8).unwrap_or(0) as usize;
        let sample_headers_size = u32_le(&head, 12).unwrap_or(0);
        let name_table_size = u32_le(&head, 16).unwrap_or(0);
        let data_size = u32_le(&head, 20).unwrap_or(0);
        let codec = u32_le(&head, 24).unwrap_or(0);
        let bank_size = base_header_size
            + u64::from(sample_headers_size)
            + u64::from(name_table_size)
            + u64::from(data_size);
        let mut limitations: Vec<String> = Vec::new();
        if offset + bank_size > file_len {
            limitations.push(format!(
                "bank declares {bank_size} bytes but only {} remain in the file; bank not parsed further",
                file_len - offset
            ));
            banks.push(Fsb5Bank {
                bank_index: banks.len(),
                bank_offset: offset,
                bank_size,
                base_header_size,
                codec,
                data_size,
                limitations,
                name_table_size,
                sample_headers_size,
                subsounds: Vec::new(),
                version,
            });
            break;
        }
        if declared_subsounds > FSB5_SUBSOUNDS_MAX {
            limitations.push(format!(
                "bank declares {declared_subsounds} subsounds, over the census bound ({FSB5_SUBSOUNDS_MAX}); subsounds not parsed"
            ));
            banks.push(Fsb5Bank {
                bank_index: banks.len(),
                bank_offset: offset,
                bank_size,
                base_header_size,
                codec,
                data_size,
                limitations,
                name_table_size,
                sample_headers_size,
                subsounds: Vec::new(),
                version,
            });
            offset += bank_size;
            continue;
        }
        let area = read_at(
            file,
            offset + base_header_size,
            sample_headers_size as usize,
        )?;
        let mut subsounds =
            parse_fsb5_sample_headers(&area, declared_subsounds, data_size, &mut limitations);
        if name_table_size > 0 && !subsounds.is_empty() {
            let table = read_at(
                file,
                offset + base_header_size + u64::from(sample_headers_size),
                name_table_size as usize,
            )?;
            for sub in &mut subsounds {
                let Some(name_offset) = u32_le(&table, sub.index * 4) else {
                    continue;
                };
                let start = name_offset as usize;
                if start >= table.len() {
                    limitations.push(format!(
                        "subsound {}: name offset {start} is outside the name table",
                        sub.index
                    ));
                    continue;
                }
                let slice = &table[start..];
                let end = slice
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(slice.len());
                if end > FSB5_NAME_BYTES_MAX {
                    limitations.push(format!(
                        "subsound {}: name exceeds the name bound; name not reported",
                        sub.index
                    ));
                    continue;
                }
                sub.name = Some(String::from_utf8_lossy(&slice[..end]).into_owned());
            }
        }
        if subsounds.len() < declared_subsounds {
            limitations.push(format!(
                "bank declares {declared_subsounds} subsounds but {} headers parsed",
                subsounds.len()
            ));
        }
        banks.push(Fsb5Bank {
            bank_index: banks.len(),
            bank_offset: offset,
            bank_size,
            base_header_size,
            codec,
            data_size,
            limitations,
            name_table_size,
            sample_headers_size,
            subsounds,
            version,
        });
        offset += bank_size;
    }
    if offset < file_len && banks.iter().all(|bank| bank.limitations.is_empty()) {
        file_limitations.push(format!(
            "{} trailing bytes after the last complete bank were not examined",
            file_len - offset
        ));
    }
    Ok((banks, file_limitations))
}

/// One subsound as a census row (Observed header facts
/// plus the Derived duration).
pub(crate) fn fsb5_subsound_row(bank: &Fsb5Bank, sub: &Fsb5Subsound) -> Value {
    let duration = match (sub.sample_rate, sub.num_samples) {
        (Some(rate), samples) if rate > 0 => Some(round3(samples as f64 / f64::from(rate))),
        _ => None,
    };
    json!({
        "bank_index": bank.bank_index,
        "channels": sub.channels,
        "codec": fsb5_codec_name(bank.codec),
        "codec_id": bank.codec,
        "data_offset": bank.bank_offset + bank.base_header_size
            + u64::from(bank.sample_headers_size) + u64::from(bank.name_table_size)
            + sub.data_offset,
        "data_size": sub.data_size,
        "duration_seconds": duration,
        "index": sub.index,
        "loop_end": sub.loop_end,
        "loop_start": sub.loop_start,
        "name": sub.name,
        "num_samples": sub.num_samples,
        "sample_rate": sub.sample_rate,
        "vorbis_setup_id": sub.vorbis_setup_id,
    })
}

pub fn census_fsb5_container(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let file_len = subject.size_bytes;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("census_fsb5_container", "fmod");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open target: {error}")))?;
    let (banks, file_limitations) = parse_fsb5_banks(&mut file, file_len)?;
    let mut rows: Vec<Value> = Vec::new();
    let mut bank_rows: Vec<Value> = Vec::new();
    let mut total_subsounds = 0u64;
    for bank in &banks {
        for sub in &bank.subsounds {
            rows.push(fsb5_subsound_row(bank, sub));
        }
        total_subsounds += bank.subsounds.len() as u64;
        bank_rows.push(json!({
            "bank_index": bank.bank_index,
            "bank_offset": bank.bank_offset,
            "bank_size": bank.bank_size,
            "codec": fsb5_codec_name(bank.codec),
            "codec_id": bank.codec,
            "data_size": bank.data_size,
            "limitations": bank.limitations,
            "name_table_size": bank.name_table_size,
            "sample_headers_size": bank.sample_headers_size,
            "subsound_count": bank.subsounds.len(),
            "version": bank.version,
        }));
        for limitation in &bank.limitations {
            evidence.add_unknown(
                "fsb5 bank parse",
                format!("bank {}: {limitation}", bank.bank_index),
            );
        }
    }
    for limitation in &file_limitations {
        evidence.add_unknown("fsb5 bank iteration", limitation.clone());
    }
    let document = json!({"banks": bank_rows, "entries": rows});
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "fsb5_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = total_subsounds;
    evidence.coverage.total = total_subsounds;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    let wrapper_prefix_bytes = banks.first().map(|bank| bank.bank_offset).unwrap_or(0);
    let format = if wrapper_prefix_bytes > 0 {
        "FMOD FSB5 inside an FMOD .bank (RIFF/FEV) wrapper; the payload was located and carved automatically"
    } else {
        "FMOD FSB5 (one or more banks concatenated; a Unity .resource is this form)"
    };
    evidence.add_finding(
        Finding::new(
            "fsb5_census",
            Confidence::Observed,
            json!({
                "bank_count": banks.len(),
                "banks": bank_rows,
                "export_digest": digest,
                "format": format,
                "subsound_count": total_subsounds,
                "target_sha256": sha256,
                "wrapper_prefix_bytes": wrapper_prefix_bytes,
            }),
        )
        .with_limitation(
            "loop points are reported only when the sample header's extra-flag chain carries a loop record (type 3); decoder-side loop metadata is not consulted",
        ),
    );
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// Bits per sample and WAV format tag for the PCM
/// codecs this lane rewraps into WAV containers.
pub(crate) fn fsb5_pcm_format(codec: u32) -> Option<(u16, u16)> {
    // (format tag, bits per sample): 1 = integer PCM,
    // 3 = IEEE float.
    match codec {
        1 => Some((1, 8)),
        2 => Some((1, 16)),
        3 => Some((1, 24)),
        4 => Some((1, 32)),
        5 => Some((3, 32)),
        _ => None,
    }
}

/// Synthesise a WAV container around raw PCM bytes
/// (a rewrap: the samples are copied verbatim).
pub(crate) fn wrap_pcm_as_wav(
    pcm: &[u8],
    format_tag: u16,
    bits: u16,
    channels: u32,
    sample_rate: u32,
) -> Vec<u8> {
    let block_align = channels.max(1) * u32::from(bits / 8);
    let byte_rate = sample_rate * block_align;
    let data_size = pcm.len() as u32;
    let mut out = Vec::with_capacity(44 + pcm.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_size).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&format_tag.to_le_bytes());
    out.extend_from_slice(&(channels as u16).to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&(block_align as u16).to_le_bytes());
    out.extend_from_slice(&bits.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(pcm);
    out
}

/// The decoders root the provisioning lane installed
/// (primo): `~/.local/share/pax/audio-decoders/`.
fn decoders_root() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".local/share/pax/audio-decoders"))
}

/// Locate an installed `vgmstream-cli`: the
/// provisioning seat's current root
/// (`~/.work/seats/audio-decoders`) and the original
/// root (`~/.local/share/pax/audio-decoders`) are both
/// scanned, in that order — the install moved between
/// the provisioning lane and the audio-clip rung
/// (2026-12-08, found on B8: the old root is absent).
pub(crate) fn locate_vgmstream() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join(".work/seats/audio-decoders"));
        roots.push(home.join(".local/share/pax/audio-decoders"));
    }
    if let Some(root) = decoders_root()
        && !roots.contains(&root)
    {
        roots.push(root);
    }
    roots.iter().find_map(|root| locate_vgmstream_cli(root))
}

/// Locate an installed `vgmstream-cli` under the
/// decoders root: version directories are scanned in
/// sorted order and the first binary wins, so the
/// choice is deterministic for a fixed install tree.
fn locate_vgmstream_cli(root: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    entries.sort();
    for dir in entries {
        let candidate = dir.join("vgmstream-cli");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Decode one carved bank's subsound with the external
/// decoder. Returns the decoded bytes on success.
pub(crate) fn vgmstream_decode(
    cli: &Path,
    bank_file: &Path,
    subsound_index: usize,
    decoded_path: &Path,
) -> std::result::Result<Vec<u8>, String> {
    let outcome = run_process(&ProcessSpec {
        args: vec![
            "-i".to_string(),
            "-s".to_string(),
            format!("{}", subsound_index + 1),
            "-o".to_string(),
            decoded_path.display().to_string(),
            bank_file.display().to_string(),
        ],
        cwd: None,
        env: Vec::new(),
        output_cap: PROCESS_OUTPUT_BYTES_MAX,
        program: cli.display().to_string(),
        timeout: Duration::from_secs(VGMSTREAM_TIMEOUT_SECS),
    })
    .map_err(|error| error.message.clone())?;
    if outcome.timed_out {
        return Err("vgmstream-cli timed out".to_string());
    }
    if outcome.exit_code != Some(0) {
        return Err(format!(
            "vgmstream-cli exited with code {:?}",
            outcome.exit_code
        ));
    }
    std::fs::read(decoded_path).map_err(|error| format!("decoded output unreadable: {error}"))
}

pub fn extract_fsb5_audio(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("extract_fsb5_audio", "fmod");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open target: {error}")))?;
    let (banks, file_limitations) = parse_fsb5_banks(&mut file, file_len)?;
    // The external decode leg runs only when the
    // operator allowlisted the program AND it is
    // installed; both facts are reported, never assumed.
    let decode_allowed = config
        .allow_programs
        .iter()
        .any(|name| name == "vgmstream-cli");
    let cli = if decode_allowed {
        locate_vgmstream()
    } else {
        None
    };
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    let mut total_subsounds = 0u64;
    for bank in &banks {
        // Carve the bank once when decoding is possible:
        // vgmstream refuses concatenated containers, so
        // it is offered single-bank files.
        let carved: Option<PathBuf> = if cli.is_some() && !bank.subsounds.is_empty() {
            let carved_path = output_dir.join(format!(".bank{:02}.fsb", bank.bank_index));
            match copy_range_atomic(&mut file, bank.bank_offset, bank.bank_size, &carved_path) {
                Ok(_) => Some(carved_path),
                Err(_) => None,
            }
        } else {
            None
        };
        for sub in &bank.subsounds {
            total_subsounds += 1;
            let mut row = fsb5_subsound_row(bank, sub);
            let data_start = bank.bank_offset
                + bank.base_header_size
                + u64::from(bank.sample_headers_size)
                + u64::from(bank.name_table_size)
                + sub.data_offset;
            let status: &str;
            if sub.data_size == 0 {
                status = "failed";
                row["failure"] = json!("stream size is zero or its data offset is inconsistent");
            } else if spent + sub.data_size > GAME_EXTRACT_BYTES_MAX {
                status = "skipped_budget";
            } else if let Some((tag, bits)) = fsb5_pcm_format(bank.codec) {
                // PCM streams are rewrapped as WAV.
                match read_at(&mut file, data_start, sub.data_size as usize) {
                    Ok(pcm) => {
                        let wav = wrap_pcm_as_wav(
                            &pcm,
                            tag,
                            bits,
                            sub.channels.unwrap_or(1),
                            sub.sample_rate.unwrap_or(0),
                        );
                        let name = format!("bank{:02}_sub{:03}.wav", bank.bank_index, sub.index);
                        match write_atomic(&output_dir.join(&name), &wav) {
                            Ok(digest) => {
                                spent += sub.data_size;
                                row["artifact"] = json!({
                                    "bytes": wav.len(),
                                    "kind": "decoded-pcm",
                                    "path": name,
                                    "sha256": digest,
                                });
                                status = "decoded-pcm";
                            }
                            Err(_) => status = "failed",
                        }
                    }
                    Err(_) => status = "failed",
                }
            } else {
                let extension = "vgmstream-raw";
                let name = format!("bank{:02}_sub{:03}.{extension}", bank.bank_index, sub.index);
                match copy_range_atomic(
                    &mut file,
                    data_start,
                    sub.data_size,
                    &output_dir.join(&name),
                ) {
                    Ok(digest) => {
                        spent += sub.data_size;
                        row["artifact"] = json!({
                            "bytes": sub.data_size,
                            "kind": "raw-stream",
                            "path": name,
                            "sha256": digest,
                        });
                        status = "raw-stream";
                    }
                    Err(_) => status = "failed",
                }
            }
            // Optional external decode of the raw stream.
            let mut decode_status = "not_attempted";
            if status == "raw-stream" {
                match (&cli, &carved) {
                    (Some(cli), Some(carved_path)) => {
                        let decoded_name =
                            format!("bank{:02}_sub{:03}.decoded.wav", bank.bank_index, sub.index);
                        let decoded_path = output_dir.join(&decoded_name);
                        match vgmstream_decode(cli, carved_path, sub.index, &decoded_path) {
                            Ok(bytes) => {
                                row["decoded_artifact"] = json!({
                                    "bytes": bytes.len(),
                                    "kind": "vgmstream-decoded",
                                    "path": decoded_name,
                                    "sha256": sha256_hex(&bytes),
                                });
                                decode_status = "decoded";
                            }
                            Err(reason) => {
                                decode_status = "decode_failed";
                                row["decode_note"] = json!(reason);
                                let _ = std::fs::remove_file(&decoded_path);
                            }
                        }
                    }
                    (Some(_), None) => decode_status = "decode_unavailable",
                    _ => {}
                }
            }
            row["decode_status"] = json!(decode_status);
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(row);
        }
        if let Some(carved_path) = &carved {
            let _ = std::fs::remove_file(carved_path);
        }
        for limitation in &bank.limitations {
            evidence.add_unknown(
                "fsb5 bank parse",
                format!("bank {}: {limitation}", bank.bank_index),
            );
        }
    }
    for limitation in &file_limitations {
        evidence.add_unknown("fsb5 bank iteration", limitation.clone());
    }
    if !decode_allowed {
        evidence.add_unknown(
            "external decode",
            "vgmstream-cli is not in allow_programs; raw streams were extracted without a decode attempt",
        );
    } else if cli.is_none() {
        evidence.add_unknown(
            "external decode",
            "vgmstream-cli is allowlisted but no installed binary was found under the decoders root; decode is pending provisioning",
        );
    }
    let manifest = json!({
        "entries": rows,
        "format": "FMOD FSB5 (one or more banks concatenated)",
        "notes": [
            "PCM streams are rewrapped into WAV containers verbatim (status decoded-pcm); all other codecs are written as raw streams (status raw-stream)",
            "FSB Vorbis uses setup-id codebooks, so a raw Vorbis stream is NOT a standalone Ogg file; decode requires vgmstream-cli or an FMOD runtime",
            "decoded artifacts, when present, were produced by the operator-allowlisted vgmstream-cli from the carved single-bank file",
        ],
        "source_sha256": sha256,
        "totals": {
            "banks": banks.len(),
            "entries": total_subsounds,
            "decoded_pcm": counts.get("decoded-pcm").copied().unwrap_or(0),
            "failed": counts.get("failed").copied().unwrap_or(0),
            "raw_stream": counts.get("raw-stream").copied().unwrap_or(0),
            "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "fsb5_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = total_subsounds;
    evidence.coverage.total = total_subsounds;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "fsb5_extract",
        Confidence::Observed,
        json!({
            "banks": banks.len(),
            "bytes_written": spent,
            "entries": total_subsounds,
            "export_digest": digest,
            "format": "FMOD FSB5",
            "output_dir": output_dir.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": manifest["entries"], "returned": total_subsounds, "total": total_subsounds}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// CRI @UTF tables and AFS2 wave archives (ACB cue sheets)
// ----------------------------------------------------------------

/// One @UTF column: where its values live and their
/// type. Offsets are relative to the table base for
/// default (schema-held) values, or to the row start
/// for per-row values.
struct UtfColumn {
    flag: u8,
    kind: u8,
    name: Option<String>,
    offset: usize,
}

/// A parsed @UTF table header + schema. Section
/// offsets are absolute positions in the source buffer.
struct UtfTable {
    base: usize,
    columns: Vec<UtfColumn>,
    data_offset: usize,
    name: String,
    row_width: usize,
    rows: usize,
    rows_offset: usize,
    strings_offset: usize,
    strings_size: usize,
}

/// A @UTF cell value.
enum UtfValue {
    Data(usize, u32),
    Float(f64),
    Int(i64),
    Str(String),
    UInt(u64),
}

fn utf_value_size(kind: u8) -> Option<usize> {
    match kind {
        0 | 1 => Some(1),
        2 | 3 => Some(2),
        4 | 5 | 8 | 10 => Some(4),
        6 | 7 | 9 | 11 => Some(8),
        _ => None,
    }
}

/// Read a NUL-terminated string from the table's
/// string section at `offset` (bounded, lossy UTF-8 —
/// CRI names are UTF-8 in the corpus).
fn utf_string_at(bytes: &[u8], table: &UtfTable, offset: usize) -> Option<String> {
    if offset >= table.strings_size {
        return None;
    }
    let start = table.strings_offset + offset;
    let slice = bytes.get(start..table.strings_offset + table.strings_size)?;
    let end = slice
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(slice.len());
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

/// Parse the @UTF table at `base` in `bytes`. All
/// multi-byte fields are big-endian. Errors are
/// strings: the caller decides whether a broken
/// subtable is fatal or a recorded limitation.
fn parse_utf(bytes: &[u8], base: usize) -> std::result::Result<UtfTable, String> {
    let head = bytes
        .get(base..base + 0x20)
        .ok_or_else(|| "table header overruns the file".to_string())?;
    if &head[0..4] != b"@UTF" {
        return Err("missing @UTF magic".to_string());
    }
    let table_size = u32_be(head, 4).map(|value| value as usize + 8).unwrap_or(0);
    let version = u16_be(head, 8).unwrap_or(0);
    if version > 1 {
        return Err(format!("@UTF version {version} is not a known version"));
    }
    let rows_offset = u16_be(head, 10)
        .map(|value| value as usize + 8)
        .unwrap_or(0);
    let strings_offset = u32_be(head, 12)
        .map(|value| value as usize + 8)
        .unwrap_or(0);
    let data_offset = u32_be(head, 16)
        .map(|value| value as usize + 8)
        .unwrap_or(0);
    let name_offset = u32_be(head, 20).map(|value| value as usize).unwrap_or(0);
    let columns = u16_be(head, 24).map(|value| value as usize).unwrap_or(0);
    let row_width = u16_be(head, 26).map(|value| value as usize).unwrap_or(0);
    let rows = u32_be(head, 28).map(|value| value as usize).unwrap_or(0);
    if columns == 0 || columns > CRI_UTF_COLUMNS_MAX {
        return Err(format!("@UTF column count {columns} is outside the bound"));
    }
    if rows > CRI_UTF_ROWS_MAX {
        return Err(format!("@UTF row count {rows} is outside the bound"));
    }
    if !(0x20 <= rows_offset
        && rows_offset <= strings_offset
        && strings_offset <= data_offset
        && data_offset <= table_size)
    {
        return Err("@UTF section offsets are not in schema/rows/strings/data order".to_string());
    }
    if base + table_size > bytes.len() {
        return Err("@UTF table size overruns the file".to_string());
    }
    let schema_size = rows_offset - 0x20;
    if schema_size > CRI_UTF_SCHEMA_BYTES_MAX {
        return Err("@UTF schema exceeds the bound".to_string());
    }
    let strings_size = data_offset - strings_offset;
    if strings_size == 0 || strings_size > CRI_UTF_STRINGS_BYTES_MAX {
        return Err("@UTF string section is empty or exceeds the bound".to_string());
    }
    let rows_size = strings_offset - rows_offset;
    if rows
        .checked_mul(row_width)
        .is_some_and(|need| need > rows_size)
    {
        return Err("@UTF rows overrun the rows section".to_string());
    }
    let mut table = UtfTable {
        base,
        columns: Vec::new(),
        data_offset: base + data_offset,
        name: String::new(),
        row_width,
        rows,
        rows_offset: base + rows_offset,
        strings_offset: base + strings_offset,
        strings_size,
    };
    table.name = utf_string_at(bytes, &table, name_offset)
        .ok_or_else(|| "@UTF table name is outside the string section".to_string())?;
    // Schema walk: each column is a 5-byte descriptor
    // (flag+type byte, name offset); default values are
    // stored inline after their descriptor.
    let mut schema_at = 0x20usize;
    let mut row_cursor = 0usize;
    for _ in 0..columns {
        let info = bytes
            .get(base + schema_at)
            .copied()
            .ok_or_else(|| "@UTF schema overruns the schema section".to_string())?;
        let col_name_offset = u32_be(bytes, base + schema_at + 1)
            .map(|value| value as usize)
            .ok_or_else(|| "@UTF schema overruns the schema section".to_string())?;
        schema_at += 5;
        let flag = info & 0xF0;
        let kind = info & 0x0F;
        if flag & 0x80 != 0 || flag & 0x10 == 0 || (flag & 0x20 == 0 && flag & 0x40 == 0) {
            return Err(format!(
                "@UTF column flag {flag:#04x} is not a known combination"
            ));
        }
        let value_size = utf_value_size(kind)
            .ok_or_else(|| format!("@UTF column type {kind} is not a known type"))?;
        let offset = if flag & 0x20 != 0 {
            let offset = schema_at;
            schema_at += value_size;
            if schema_at > rows_offset {
                return Err("@UTF default value overruns the schema section".to_string());
            }
            offset
        } else {
            let offset = row_cursor;
            row_cursor += value_size;
            offset
        };
        let name = if flag & 0x10 != 0 {
            Some(
                utf_string_at(bytes, &table, col_name_offset)
                    .ok_or_else(|| "@UTF column name is outside the string section".to_string())?,
            )
        } else {
            None
        };
        table.columns.push(UtfColumn {
            flag,
            kind,
            name,
            offset,
        });
    }
    Ok(table)
}

/// Read one cell. `row` must be within the table.
fn utf_value(bytes: &[u8], table: &UtfTable, row: usize, column: usize) -> Option<UtfValue> {
    let col = table.columns.get(column)?;
    let at = if col.flag & 0x20 != 0 {
        table.base + col.offset
    } else {
        table.rows_offset + row * table.row_width + col.offset
    };
    match col.kind {
        0 => bytes.get(at).map(|value| UtfValue::UInt(u64::from(*value))),
        1 => bytes
            .get(at)
            .map(|value| UtfValue::Int(i64::from(*value as i8))),
        2 => u16_be(bytes, at).map(|value| UtfValue::UInt(u64::from(value))),
        3 => u16_be(bytes, at).map(|value| UtfValue::Int(i64::from(value as i16))),
        4 => u32_be(bytes, at).map(|value| UtfValue::UInt(u64::from(value))),
        5 => u32_be(bytes, at).map(|value| UtfValue::Int(i64::from(value as i32))),
        6 => u64_be(bytes, at).map(UtfValue::UInt),
        7 => u64_be(bytes, at).map(|value| UtfValue::Int(value as i64)),
        8 => u32_be(bytes, at).map(|value| UtfValue::Float(f64::from(f32::from_bits(value)))),
        9 => u64_be(bytes, at).map(|value| UtfValue::Float(f64::from_bits(value))),
        10 => {
            let offset = u32_be(bytes, at).map(|value| value as usize)?;
            utf_string_at(bytes, table, offset).map(UtfValue::Str)
        }
        11 => {
            let offset = u32_be(bytes, at)?;
            let size = u32_be(bytes, at + 4)?;
            let absolute = table.data_offset + offset as usize;
            if absolute + size as usize > bytes.len() {
                return None;
            }
            Some(UtfValue::Data(absolute, size))
        }
        _ => None,
    }
}

fn utf_column_index(table: &UtfTable, name: &str) -> Option<usize> {
    table
        .columns
        .iter()
        .position(|col| col.name.as_deref() == Some(name))
}

fn utf_string(bytes: &[u8], table: &UtfTable, row: usize, name: &str) -> Option<String> {
    match utf_value(bytes, table, row, utf_column_index(table, name)?) {
        Some(UtfValue::Str(text)) => Some(text),
        _ => None,
    }
}

fn utf_data(bytes: &[u8], table: &UtfTable, row: usize, name: &str) -> Option<(usize, u32)> {
    match utf_value(bytes, table, row, utf_column_index(table, name)?) {
        Some(UtfValue::Data(offset, size)) => Some((offset, size)),
        _ => None,
    }
}

/// Dump one row's scalar cells as a JSON object
/// (data cells are reported as offset/size facts).
fn utf_row_json(bytes: &[u8], table: &UtfTable, row: usize) -> Value {
    let mut object = serde_json::Map::new();
    for (index, col) in table.columns.iter().enumerate() {
        let Some(name) = &col.name else { continue };
        let value = match utf_value(bytes, table, row, index) {
            Some(UtfValue::UInt(value)) => json!(value),
            Some(UtfValue::Int(value)) => json!(value),
            Some(UtfValue::Float(value)) => json!(value),
            Some(UtfValue::Str(text)) => json!(text),
            Some(UtfValue::Data(offset, size)) => json!({"data_offset": offset, "data_size": size}),
            None => Value::Null,
        };
        object.insert(name.clone(), value);
    }
    Value::Object(object)
}

/// One AFS2 entry: a stored wave stream.
struct Afs2Entry {
    id: u32,
    /// Absolute offset in the ACB file.
    offset: usize,
    size: usize,
}

/// Parse the AFS2 archive at `base`, spanning
/// `region_size` bytes. Entry offsets are relative to
/// `base` and are aligned up to the header's offset
/// alignment, as the published AWB/AFS2 reader does.
fn parse_afs2(
    bytes: &[u8],
    base: usize,
    region_size: usize,
) -> std::result::Result<(Vec<Afs2Entry>, u32), String> {
    let head = bytes
        .get(base..base + 16)
        .ok_or_else(|| "AFS2 header overruns the file".to_string())?;
    if &head[0..4] != b"AFS2" {
        return Err("missing AFS2 magic".to_string());
    }
    let offset_size = head[5] as usize;
    if offset_size != 2 && offset_size != 4 {
        return Err(format!("AFS2 offset size {offset_size} is not 2 or 4"));
    }
    let waveid_alignment = u16_le(head, 6).map(|value| value as usize).unwrap_or(0);
    if waveid_alignment != 2 && waveid_alignment != 4 {
        return Err(format!(
            "AFS2 wave-id alignment {waveid_alignment} is not 2 or 4"
        ));
    }
    let count = u32_le(head, 8).map(|value| value as usize).unwrap_or(0);
    if count == 0 || count > CRI_AFS2_ENTRIES_MAX {
        return Err(format!("AFS2 entry count {count} is outside the bound"));
    }
    let offset_alignment = u16_le(head, 12).map(u64::from).unwrap_or(0);
    if offset_alignment == 0 {
        return Err("AFS2 offset alignment is zero".to_string());
    }
    let read_entry_value = |at: usize, size: usize| -> Option<u32> {
        if size == 2 {
            u16_le(bytes, at).map(u32::from)
        } else {
            u32_le(bytes, at)
        }
    };
    let mut ids: Vec<u32> = Vec::with_capacity(count);
    for index in 0..count {
        let at = base + 16 + index * waveid_alignment;
        ids.push(
            read_entry_value(at, waveid_alignment)
                .ok_or_else(|| "AFS2 wave-id table overruns the file".to_string())?,
        );
    }
    let offsets_at = base + 16 + count * waveid_alignment;
    let mut raw_offsets: Vec<u64> = Vec::with_capacity(count + 1);
    for index in 0..count + 1 {
        let at = offsets_at + index * offset_size;
        raw_offsets
            .push(u64::from(read_entry_value(at, offset_size).ok_or_else(
                || "AFS2 offset table overruns the file".to_string(),
            )?));
    }
    let align_up = |value: u64| -> u64 {
        if value.is_multiple_of(offset_alignment) {
            value
        } else {
            value + (offset_alignment - value % offset_alignment)
        }
    };
    let mut entries: Vec<Afs2Entry> = Vec::with_capacity(count);
    for index in 0..count {
        let start = align_up(raw_offsets[index]);
        let next_raw = raw_offsets[index + 1];
        // The final offset names the archive end and is
        // not aligned up past it (the AWB reader's rule).
        let end = if !next_raw.is_multiple_of(offset_alignment) && (next_raw as usize) < region_size
        {
            align_up(next_raw)
        } else {
            next_raw
        };
        if end < start || end as usize > region_size {
            return Err(format!(
                "AFS2 entry {index} span {start}..{end} is outside the archive region"
            ));
        }
        entries.push(Afs2Entry {
            id: ids[index],
            offset: base + start as usize,
            size: (end - start) as usize,
        });
    }
    Ok((entries, offset_alignment as u32))
}

/// The stream kind an AFS2 entry's magic names.
fn afs2_entry_kind(bytes: &[u8], entry: &Afs2Entry) -> &'static str {
    let magic = bytes.get(entry.offset..entry.offset + 4);
    match magic {
        Some(magic) if magic == b"HCA\0" => "hca",
        Some(magic) if magic.len() >= 2 && magic[0] == 0x80 && magic[1] == 0x00 => "adx",
        _ => "bin",
    }
}

/// Everything the two CRI handlers share from one ACB
/// parse.
struct AcbParsed {
    acb_name: Option<String>,
    afs2_base: Option<usize>,
    afs2_size: Option<usize>,
    cue_names: Vec<Value>,
    entries: Vec<Afs2Entry>,
    limitations: Vec<String>,
    waveforms: Vec<Value>,
}

fn load_acb(bytes: &[u8]) -> std::result::Result<AcbParsed, String> {
    if !bytes.starts_with(b"@UTF") {
        return Err("target does not start with the CRI @UTF magic".to_string());
    }
    let top = parse_utf(bytes, 0)?;
    let mut parsed = AcbParsed {
        acb_name: utf_string(bytes, &top, 0, "Name"),
        afs2_base: None,
        afs2_size: None,
        cue_names: Vec::new(),
        entries: Vec::new(),
        limitations: Vec::new(),
        waveforms: Vec::new(),
    };
    // Cue names from the CueNameTable subtable: a real
    // table parse, labelled Observed by the callers.
    match utf_data(bytes, &top, 0, "CueNameTable") {
        Some((offset, _)) => match parse_utf(bytes, offset) {
            Ok(table) => {
                for row in 0..table.rows {
                    parsed.cue_names.push(json!({
                        "cue_index": match utf_value(bytes, &table, row, utf_column_index(&table, "CueIndex").unwrap_or(usize::MAX)) {
                            Some(UtfValue::UInt(value)) => json!(value),
                            _ => Value::Null,
                        },
                        "name": utf_string(bytes, &table, row, "CueName"),
                    }));
                }
            }
            Err(reason) => parsed
                .limitations
                .push(format!("CueNameTable did not parse: {reason}")),
        },
        None => parsed
            .limitations
            .push("the ACB carries no CueNameTable data column".to_string()),
    }
    // Waveform rows: per-stream CRI metadata (encode
    // type, channels, loop flag, sample rate, samples).
    match utf_data(bytes, &top, 0, "WaveformTable") {
        Some((offset, _)) => match parse_utf(bytes, offset) {
            Ok(table) => {
                for row in 0..table.rows {
                    parsed.waveforms.push(utf_row_json(bytes, &table, row));
                }
            }
            Err(reason) => parsed
                .limitations
                .push(format!("WaveformTable did not parse: {reason}")),
        },
        None => parsed
            .limitations
            .push("the ACB carries no WaveformTable data column".to_string()),
    }
    // The embedded wave archive: the AwbFile data
    // column names it exactly; a magic search is the
    // fallback.
    let (base, size) = match utf_data(bytes, &top, 0, "AwbFile") {
        Some((offset, size)) if size > 0 => (offset, size as usize),
        _ => {
            parsed.limitations.push(
                "no AwbFile data column; the AFS2 archive was located by magic search".to_string(),
            );
            let found = bytes
                .windows(4)
                .position(|window| window == b"AFS2")
                .ok_or_else(|| "no AFS2 archive found in the ACB".to_string())?;
            (found, bytes.len() - found)
        }
    };
    parsed.afs2_base = Some(base);
    parsed.afs2_size = Some(size);
    let (entries, _alignment) = parse_afs2(bytes, base, size)?;
    parsed.entries = entries;
    parsed.limitations.push(
        "cue-name-to-waveform pairing follows the cue/synth/track graph, which this lane does not traverse; cue names are reported in CueNameTable order and waveforms in WaveformTable order, unpaired"
            .to_string(),
    );
    Ok(parsed)
}

/// Pair an AFS2 entry with its WaveformTable row: the
/// row whose StreamAwbId (streaming) or MemoryAwbId
/// (in-memory) equals the entry's wave id.
fn waveform_for_entry<'a>(parsed: &'a AcbParsed, entry: &Afs2Entry) -> Option<&'a Value> {
    parsed.waveforms.iter().find(|row| {
        let stream_id = row.get("StreamAwbId").and_then(Value::as_u64);
        let memory_id = row.get("MemoryAwbId").and_then(Value::as_u64);
        stream_id == Some(u64::from(entry.id)) || memory_id == Some(u64::from(entry.id))
    })
}

fn cri_entry_row(bytes: &[u8], parsed: &AcbParsed, index: usize, entry: &Afs2Entry) -> Value {
    json!({
        "index": index,
        "kind": afs2_entry_kind(bytes, entry),
        "offset": entry.offset,
        "size": entry.size,
        "wave_id": entry.id,
        "waveform": waveform_for_entry(parsed, entry),
    })
}

/// Read an ACB target whole, enforcing the size bound.
fn read_acb_target(path: &Path) -> Result<(Vec<u8>, fathom_core::evidence::Subject)> {
    let subject = subject_for_file_with_bound(path, CRI_ACB_BYTES_MAX)?;
    let bytes =
        std::fs::read(path).map_err(|error| mismatch(format!("cannot read target: {error}")))?;
    Ok((bytes, subject))
}

pub fn census_cri_acb(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let (bytes, subject) = read_acb_target(&path)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("census_cri_acb", "cri");
    evidence.subject = Some(subject);
    let parsed = load_acb(&bytes).map_err(mismatch)?;
    let rows: Vec<Value> = parsed
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| cri_entry_row(&bytes, &parsed, index, entry))
        .collect();
    for limitation in &parsed.limitations {
        evidence.add_unknown("cri acb parse", limitation.clone());
    }
    let document = json!({
        "cue_names": parsed.cue_names,
        "entries": rows,
        "waveforms": parsed.waveforms,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "cri_acb_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(
        Finding::new(
            "cri_acb_census",
            Confidence::Observed,
            json!({
                "acb_name": parsed.acb_name,
                "afs2_offset": parsed.afs2_base,
                "afs2_size": parsed.afs2_size,
                "cue_name_count": parsed.cue_names.len(),
                "export_digest": digest,
                "format": "CRI Atom ACB (@UTF cue sheet with embedded AFS2 wave archive)",
                "stream_count": rows.len(),
                "target_sha256": sha256,
                "waveform_count": parsed.waveforms.len(),
            }),
        )
        .with_limitation(
            "entry sizes are AFS2 spans (aligned offset differences) and can include inter-stream padding at the tail",
        ),
    );
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    evidence.add_finding(Finding::new(
        "cue_names",
        Confidence::Observed,
        json!({"entries": parsed.cue_names, "returned": parsed.cue_names.len(), "total": parsed.cue_names.len()}),
    ));
    evidence.add_finding(Finding::new(
        "waveforms",
        Confidence::Observed,
        json!({"entries": parsed.waveforms, "returned": parsed.waveforms.len(), "total": parsed.waveforms.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

pub fn extract_cri_acb(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let (bytes, subject) = read_acb_target(&path)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("extract_cri_acb", "cri");
    evidence.subject = Some(subject);
    let parsed = load_acb(&bytes).map_err(mismatch)?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    for (index, entry) in parsed.entries.iter().enumerate() {
        let mut row = cri_entry_row(&bytes, &parsed, index, entry);
        let kind = afs2_entry_kind(&bytes, entry);
        let mut status = "extracted";
        if spent + entry.size as u64 > GAME_EXTRACT_BYTES_MAX {
            status = "skipped_budget";
        } else {
            let name = format!("stream{:03}.{kind}", entry.id);
            let slice = &bytes[entry.offset..entry.offset + entry.size];
            match write_atomic(&output_dir.join(&name), slice) {
                Ok(digest) => {
                    spent += entry.size as u64;
                    row["artifact"] = json!({
                        "bytes": entry.size,
                        "kind": kind,
                        "path": name,
                        "sha256": digest,
                    });
                }
                Err(_) => status = "failed",
            }
        }
        row["status"] = json!(status);
        *counts.entry(status).or_insert(0) += 1;
        rows.push(row);
    }
    for limitation in &parsed.limitations {
        evidence.add_unknown("cri acb parse", limitation.clone());
    }
    let manifest = json!({
        "cue_names": parsed.cue_names,
        "entries": rows,
        "format": "CRI Atom ACB (AFS2 wave archive)",
        "notes": [
            "entries are the AFS2 stored streams verbatim (HCA/ADX are not decoded by this lane); entry spans can include inter-stream alignment padding at the tail",
            "cue names are the CueNameTable rows in table order; the cue/synth/track pairing graph is not traversed",
        ],
        "source_sha256": sha256,
        "totals": {
            "entries": parsed.entries.len(),
            "extracted": counts.get("extracted").copied().unwrap_or(0),
            "failed": counts.get("failed").copied().unwrap_or(0),
            "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
        },
        "waveforms": parsed.waveforms,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "cri_acb_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "cri_acb_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": rows.len(),
            "export_digest": digest,
            "format": "CRI Atom ACB (AFS2)",
            "output_dir": output_dir.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": manifest["entries"], "returned": rows.len(), "total": rows.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// CRI Sofdec USM containers (census + demux)
// ----------------------------------------------------------------
//
// The USM reader was built against the FFmpeg
// `usmdec.c` demuxer as the differential oracle
// (FFmpeg 9.1, Arch extra 2:9.1-3) and verified
// packet-for-packet against it on the ZZZ corpus:
// a USM file is a sequence of chunks, each a 4-byte
// FourCC plus a big-endian u32 size (the chunk spans
// 8 + size bytes). `CRID` is the container header
// chunk; `@SFV`/`@SFA`/`@ALP`/`@SBT` carry video /
// audio / alpha / subtitle streams. Inside a stream
// chunk, byte 9 is the payload offset (the payload
// starts at chunk_start + payload_offset + 8), the
// big-endian u16 at byte 10 is the trailing padding
// size, byte 12 is the channel number, and byte 15
// is the payload type: 0 = one elementary-stream
// packet (payload length = chunk_size -
// payload_offset - padding, exactly FFmpeg's packet
// size), 1 = the stream header (a @UTF table with
// the codec, dimensions and totals), 2 = a
// header-end marker, 3 = a metadata @UTF table.
// FFmpeg maps video codec ids 1/5/9 to MPEG-1 /
// H.264 / VP9 and audio ids 2/4 to ADX / HCA; the
// same map is used here. Nothing is decoded and no
// decryption is attempted: encrypted or obfuscated
// payloads are *detected* (the first packet of a
// stream is checked for its codec's start magic) and
// named, never silently passed off as clean.

/// One USM stream (one channel of one chunk kind).
struct UsmStream {
    /// Chunk FourCC: `@SFV`, `@SFA`, `@ALP`, `@SBT`.
    chunk_kind: String,
    /// Channel number from the chunk headers.
    channel: u8,
    /// Stream kind: video / audio / alpha / subtitle.
    kind: &'static str,
    /// Codec name once the header table is parsed
    /// (`vp9`, `h264`, `mpeg1video`, `adx`, `hca`),
    /// or `None` when no header table was found.
    codec: Option<String>,
    /// Raw codec id from the header table.
    codec_id: Option<u64>,
    width: Option<u64>,
    height: Option<u64>,
    /// Header-table total frame count (video/alpha).
    total_frames: Option<u64>,
    framerate_n: Option<u64>,
    framerate_d: Option<u64>,
    sampling_rate: Option<u64>,
    channels: Option<u64>,
    /// Header-table total sample count (audio).
    total_samples: Option<u64>,
    /// Data packets seen (payload type 0).
    packets: u64,
    /// Sum of packet payload lengths.
    payload_bytes: u64,
    /// First data packet's first bytes (up to 64),
    /// kept for the codec-magic check.
    first_payload: Vec<u8>,
    /// Payload-type histogram for this stream's
    /// chunks: [type0, type1, type2, type3, other].
    payload_types: [u64; 5],
    /// The full header-table row, when parsed.
    header_row: Option<Value>,
}

/// A parsed USM container.
struct UsmParsed {
    chunk_count: u64,
    crid_chunk_size: Option<u64>,
    /// True when the chunk walk ends exactly at the
    /// end of the file.
    walk_complete: bool,
    streams: Vec<UsmStream>,
    limitations: Vec<String>,
}

fn usm_stream_mut<'a>(
    streams: &'a mut Vec<UsmStream>,
    chunk_kind: &str,
    channel: u8,
) -> &'a mut UsmStream {
    let kind: &'static str = match chunk_kind {
        "@SFA" => "audio",
        "@ALP" => "alpha",
        "@SBT" => "subtitle",
        _ => "video",
    };
    let index = match streams
        .iter()
        .position(|s| s.chunk_kind == chunk_kind && s.channel == channel)
    {
        Some(index) => index,
        None => {
            streams.push(UsmStream {
                chunk_kind: chunk_kind.to_string(),
                channel,
                kind,
                codec: None,
                codec_id: None,
                width: None,
                height: None,
                total_frames: None,
                framerate_n: None,
                framerate_d: None,
                sampling_rate: None,
                channels: None,
                total_samples: None,
                packets: 0,
                payload_bytes: 0,
                first_payload: Vec::new(),
                payload_types: [0; 5],
                header_row: None,
            });
            streams.len() - 1
        }
    };
    &mut streams[index]
}

/// Read one numeric cell of a @UTF row as u64.
fn utf_u64(bytes: &[u8], table: &UtfTable, row: usize, name: &str) -> Option<u64> {
    match utf_value(bytes, table, row, utf_column_index(table, name)?) {
        Some(UtfValue::UInt(value)) => Some(value),
        Some(UtfValue::Int(value)) => u64::try_from(value).ok(),
        _ => None,
    }
}

/// Does a stream's first packet carry its codec's
/// start magic? `None` when the codec is unknown or
/// the stream has no packets. VP9 in USM wraps its
/// frames in IVF framing (the first packet of the
/// ZZZ corpus opens with a full IVF header and the
/// keyframe sync `49 83 42` follows it), so the VP9
/// check searches the first 64 payload bytes for
/// the sync sequence instead of requiring it at
/// offset 0.
fn usm_payload_magic(stream: &UsmStream) -> Option<bool> {
    if stream.first_payload.is_empty() {
        return None;
    }
    let head = &stream.first_payload;
    let found = match stream.codec.as_deref() {
        Some("vp9") => head.windows(3).any(|w| w == [0x49, 0x83, 0x42]),
        Some("h264") => {
            head.windows(4).take(16).any(|w| w == [0, 0, 0, 1])
                || head.windows(3).take(16).any(|w| w == [0, 0, 1])
        }
        Some("mpeg1video") => head.windows(4).take(16).any(|w| w == [0, 0, 1, 0]),
        Some("adx") => head.len() >= 2 && head[0] == 0x80 && head[1] == 0x00,
        Some("hca") => head.len() >= 4 && &head[0..4] == b"HCA\0",
        _ => return None,
    };
    Some(found)
}

/// Parse one USM container's chunk walk. The walk
/// is the census: stream headers are parsed where
/// present, packets are counted and measured, and
/// payload bytes are *not* retained (only each
/// stream's first packet head, for the magic check).
fn parse_usm(bytes: &[u8]) -> std::result::Result<UsmParsed, String> {
    if bytes.len() < 8 || &bytes[0..4] != b"CRID" {
        return Err("missing CRID container header".to_string());
    }
    let mut parsed = UsmParsed {
        chunk_count: 0,
        crid_chunk_size: None,
        walk_complete: false,
        streams: Vec::new(),
        limitations: Vec::new(),
    };
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let magic = &bytes[offset..offset + 4];
        let size = u32_be(bytes, offset + 4)
            .map(|value| value as usize)
            .ok_or_else(|| "chunk header overruns the file".to_string())?;
        if size == 0 {
            parsed
                .limitations
                .push(format!("zero-size chunk at offset {offset}; walk stopped"));
            break;
        }
        let total = 8 + size;
        if offset + total > bytes.len() {
            parsed.limitations.push(format!(
                "chunk at offset {offset} overruns the file; walk stopped"
            ));
            break;
        }
        parsed.chunk_count += 1;
        if magic == b"CRID" {
            parsed.crid_chunk_size = Some(size as u64);
        } else if magic == b"@SFV" || magic == b"@SFA" || magic == b"@ALP" || magic == b"@SBT" {
            let kind = String::from_utf8_lossy(magic).into_owned();
            let payload_offset_byte = bytes[offset + 9] as usize;
            let padding = u16_be(bytes, offset + 10).map(|v| v as usize).unwrap_or(0);
            let channel = bytes[offset + 12];
            let payload_type = bytes[offset + 15];
            let payload_start = offset + payload_offset_byte + 8;
            let payload_len = size.saturating_sub(payload_offset_byte + padding);
            let stream = usm_stream_mut(&mut parsed.streams, &kind, channel);
            let slot = match payload_type {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                _ => 4,
            };
            stream.payload_types[slot] += 1;
            if payload_type == 0 {
                stream.packets += 1;
                stream.payload_bytes += payload_len as u64;
                if stream.first_payload.is_empty() {
                    let take = payload_len.min(64);
                    if let Some(head) = bytes.get(payload_start..payload_start + take) {
                        stream.first_payload = head.to_vec();
                    }
                }
            } else if payload_type == 1 {
                match parse_utf(bytes, payload_start) {
                    Ok(table) => {
                        if table.rows > 0 {
                            stream.header_row = Some(utf_row_json(bytes, &table, 0));
                            if stream.kind == "audio" {
                                stream.codec_id = utf_u64(bytes, &table, 0, "audio_codec");
                                stream.codec = match stream.codec_id {
                                    Some(2) => Some("adx".to_string()),
                                    Some(4) => Some("hca".to_string()),
                                    _ => None,
                                };
                                stream.sampling_rate = utf_u64(bytes, &table, 0, "sampling_rate");
                                stream.channels = utf_u64(bytes, &table, 0, "num_channels");
                                stream.total_samples = utf_u64(bytes, &table, 0, "total_samples");
                            } else {
                                stream.codec_id = utf_u64(bytes, &table, 0, "mpeg_codec");
                                stream.codec = match stream.codec_id {
                                    Some(1) => Some("mpeg1video".to_string()),
                                    Some(5) => Some("h264".to_string()),
                                    Some(9) => Some("vp9".to_string()),
                                    _ => None,
                                };
                                stream.width = utf_u64(bytes, &table, 0, "width");
                                stream.height = utf_u64(bytes, &table, 0, "height");
                                stream.total_frames = utf_u64(bytes, &table, 0, "total_frames");
                                stream.framerate_n = utf_u64(bytes, &table, 0, "framerate_n");
                                stream.framerate_d = utf_u64(bytes, &table, 0, "framerate_d");
                            }
                        }
                    }
                    Err(error) => {
                        parsed.limitations.push(format!(
                            "stream header @UTF for {kind} channel {channel} did not parse: {error}"
                        ));
                    }
                }
            }
        }
        offset += total;
    }
    parsed.walk_complete = offset == bytes.len();
    if !parsed.walk_complete && parsed.limitations.is_empty() {
        parsed.limitations.push(format!(
            "chunk walk stopped at offset {offset} of {} bytes",
            bytes.len()
        ));
    }
    Ok(parsed)
}

/// One stream's census row as JSON.
fn usm_stream_row(stream: &UsmStream) -> Value {
    let duration_seconds = match (
        stream.kind,
        stream.total_frames,
        stream.framerate_n,
        stream.framerate_d,
    ) {
        ("video" | "alpha", Some(frames), Some(n), Some(d)) if n > 0 && d > 0 => {
            Some(frames as f64 * d as f64 / n as f64)
        }
        _ => match (stream.total_samples, stream.sampling_rate) {
            (Some(samples), Some(rate)) if rate > 0 => Some(samples as f64 / rate as f64),
            _ => None,
        },
    };
    json!({
        "channel": stream.channel,
        "chunk_kind": stream.chunk_kind,
        "codec": stream.codec,
        "codec_id": stream.codec_id,
        "duration_seconds": duration_seconds,
        "first_payload_hex": stream.first_payload.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>(),
        "framerate": match (stream.framerate_n, stream.framerate_d) {
            (Some(n), Some(d)) if d > 0 => json!(n as f64 / d as f64),
            _ => Value::Null,
        },
        "header_row": stream.header_row,
        "height": stream.height,
        "kind": stream.kind,
        "num_channels": stream.channels,
        "packets": stream.packets,
        "payload_bytes": stream.payload_bytes,
        "payload_magic_ok": usm_payload_magic(stream),
        "payload_types": {
            "data": stream.payload_types[0],
            "header": stream.payload_types[1],
            "header_end": stream.payload_types[2],
            "metadata": stream.payload_types[3],
            "other": stream.payload_types[4],
        },
        "sampling_rate": stream.sampling_rate,
        "total_frames": stream.total_frames,
        "total_samples": stream.total_samples,
        "width": stream.width,
    })
}

/// Read one USM target whole, enforcing the size bound.
fn read_usm_target(path: &Path) -> Result<(Vec<u8>, fathom_core::evidence::Subject)> {
    let subject = subject_for_file_with_bound(path, CRI_USM_BYTES_MAX)?;
    let bytes =
        std::fs::read(path).map_err(|error| mismatch(format!("cannot read target: {error}")))?;
    Ok((bytes, subject))
}

/// Collect `.usm` files under a directory target,
/// recursively, in sorted order (bounded).
fn collect_usm_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| {
            mismatch(format!("cannot read directory {}: {error}", dir.display()))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| mismatch(format!("cannot read entry: {error}")))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("usm"))
            {
                files.push(path);
            }
        }
    }
    files.sort();
    if files.len() > CRI_USM_FILES_MAX {
        return Err(mismatch(format!(
            "directory holds {} .usm files, over the bound {CRI_USM_FILES_MAX}",
            files.len()
        )));
    }
    Ok(files)
}

/// Census one parsed USM file into a row object.
fn usm_file_row(_path: &Path, display: &str, bytes_len: u64, parsed: &UsmParsed) -> Value {
    let streams: Vec<Value> = parsed.streams.iter().map(usm_stream_row).collect();
    json!({
        "bytes": bytes_len,
        "chunk_count": parsed.chunk_count,
        "crid_chunk_size": parsed.crid_chunk_size,
        "has_alpha": parsed.streams.iter().any(|s| s.kind == "alpha"),
        "has_audio": parsed.streams.iter().any(|s| s.kind == "audio"),
        "has_hca": parsed.streams.iter().any(|s| s.codec.as_deref() == Some("hca")),
        "has_subtitle": parsed.streams.iter().any(|s| s.kind == "subtitle"),
        "limitations": parsed.limitations,
        "path": display,
        "streams": streams,
        "walk_complete": parsed.walk_complete,
    })
}

pub fn census_cri_usm(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let mut evidence = Evidence::new("census_cri_usm", "cri");
    if path.is_dir() {
        // Tree census: every .usm under the target,
        // aggregated. Per-file rows carry the parse
        // facts; a file that does not parse at all is
        // a row with an `error` field, never a silent
        // skip.
        let files = collect_usm_files(&path)?;
        let mut rows: Vec<Value> = Vec::new();
        let mut total_bytes: u64 = 0;
        let mut codec_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut files_with_audio = 0u64;
        let mut files_with_hca = 0u64;
        let mut files_walk_complete = 0u64;
        let mut files_magic_fail = 0u64;
        let mut total_frames: u64 = 0;
        for file in &files {
            let display = file
                .strip_prefix(&path)
                .unwrap_or(file)
                .display()
                .to_string();
            let size = std::fs::metadata(file).map(|m| m.len()).unwrap_or(0);
            total_bytes += size;
            let row = match std::fs::read(file) {
                Ok(bytes) => match parse_usm(&bytes) {
                    Ok(parsed) => {
                        if parsed.walk_complete {
                            files_walk_complete += 1;
                        }
                        if parsed.streams.iter().any(|s| s.kind == "audio") {
                            files_with_audio += 1;
                        }
                        if parsed
                            .streams
                            .iter()
                            .any(|s| s.codec.as_deref() == Some("hca"))
                        {
                            files_with_hca += 1;
                        }
                        if parsed
                            .streams
                            .iter()
                            .any(|s| usm_payload_magic(s) == Some(false))
                        {
                            files_magic_fail += 1;
                        }
                        for stream in &parsed.streams {
                            let key = stream
                                .codec
                                .clone()
                                .unwrap_or_else(|| "unknown".to_string());
                            *codec_counts.entry(key).or_insert(0) += 1;
                            if let Some(frames) = stream.total_frames {
                                total_frames += frames;
                            }
                        }
                        usm_file_row(file, &display, size, &parsed)
                    }
                    Err(error) => json!({"bytes": size, "error": error, "path": display}),
                },
                Err(error) => {
                    json!({"bytes": size, "error": format!("cannot read file: {error}"), "path": display})
                }
            };
            rows.push(row);
        }
        let document = json!({
            "files": rows,
            "format": "CRI Sofdec USM (tree census)",
            "root": path.display().to_string(),
        });
        let (digest, retention_note) =
            match proof::retain_export(config, "tree", "cri_usm_census", &document) {
                Ok(digest) => (Some(digest), None),
                Err(error) => (None, Some(error.message)),
            };
        evidence.coverage.examined = rows.len() as u64;
        evidence.coverage.total = rows.len() as u64;
        evidence.coverage.exhaustive = true;
        evidence.add_finding(
            Finding::new(
                "cri_usm_census",
                Confidence::Observed,
                json!({
                    "codec_stream_counts": codec_counts,
                    "export_digest": digest,
                    "file_count": rows.len(),
                    "files_with_audio": files_with_audio,
                    "files_with_hca": files_with_hca,
                    "files_with_payload_magic_fail": files_magic_fail,
                    "files_walk_complete": files_walk_complete,
                    "format": "CRI Sofdec USM",
                    "total_bytes": total_bytes,
                    "total_frames": total_frames,
                }),
            )
            .with_limitation(
                "payload_magic_ok is a first-packet start-magic check, not a decode: a stream can pass it and still be undecodable, and a fail names the payload as encrypted/obfuscated or non-standard, never which",
            ),
        );
        evidence.add_finding(Finding::new(
            "files",
            Confidence::Observed,
            json!({"entries": document["files"], "returned": rows.len(), "total": rows.len()}),
        ));
        if let Some(note) = retention_note {
            evidence.add_unknown(
                "retention",
                format!(
                    "census retention failed ({note}); the census facts stand, but no proof can bind this run"
                ),
            );
        }
        return Ok(evidence.to_value());
    }
    let (bytes, subject) = read_usm_target(&path)?;
    let sha256 = subject.sha256.clone();
    evidence.subject = Some(subject);
    let parsed = parse_usm(&bytes).map_err(mismatch)?;
    for limitation in &parsed.limitations {
        evidence.add_unknown("cri usm parse", limitation.clone());
    }
    let row = usm_file_row(
        &path,
        &path.display().to_string(),
        bytes.len() as u64,
        &parsed,
    );
    let document = json!({
        "file": row,
        "format": "CRI Sofdec USM",
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "cri_usm_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = parsed.streams.len() as u64;
    evidence.coverage.total = parsed.streams.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(
        Finding::new(
            "cri_usm_census",
            Confidence::Observed,
            json!({
                "chunk_count": parsed.chunk_count,
                "export_digest": digest,
                "format": "CRI Sofdec USM",
                "stream_count": parsed.streams.len(),
                "target_sha256": sha256,
                "walk_complete": parsed.walk_complete,
            }),
        )
        .with_limitation(
            "nothing is decoded and no decryption is attempted; Sofdec Prime video and HCA audio are named as codecs but are not decodable here",
        ),
    );
    evidence.add_finding(Finding::new(
        "streams",
        Confidence::Observed,
        json!({"entries": row["streams"], "returned": parsed.streams.len(), "total": parsed.streams.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

pub fn demux_cri_usm(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let (bytes, subject) = read_usm_target(&path)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("demux_cri_usm", "cri");
    evidence.subject = Some(subject);
    let parsed = parse_usm(&bytes).map_err(mismatch)?;
    // Second walk: append each data packet's payload
    // to its stream's buffer, in file order — the
    // elementary stream, verbatim.
    let mut buffers: BTreeMap<(String, u8), Vec<u8>> = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let magic = &bytes[offset..offset + 4];
        let size = u32_be(&bytes, offset + 4).map(|v| v as usize).unwrap_or(0);
        if size == 0 || offset + 8 + size > bytes.len() {
            break;
        }
        if (magic == b"@SFV" || magic == b"@SFA" || magic == b"@ALP" || magic == b"@SBT")
            && bytes[offset + 15] == 0
        {
            let payload_offset_byte = bytes[offset + 9] as usize;
            let padding = u16_be(&bytes, offset + 10).map(|v| v as usize).unwrap_or(0);
            let payload_len = size.saturating_sub(payload_offset_byte + padding);
            let payload_start = offset + payload_offset_byte + 8;
            if let Some(payload) = bytes.get(payload_start..payload_start + payload_len) {
                buffers
                    .entry((
                        String::from_utf8_lossy(magic).into_owned(),
                        bytes[offset + 12],
                    ))
                    .or_default()
                    .extend_from_slice(payload);
            }
        }
        offset += 8 + size;
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut spent: u64 = 0;
    for stream in &parsed.streams {
        let key = (stream.chunk_kind.clone(), stream.channel);
        let data = buffers.get(&key).cloned().unwrap_or_default();
        let ext = match stream.codec.as_deref() {
            Some("vp9") => "vp9",
            Some("h264") => "h264",
            Some("mpeg1video") => "m1v",
            Some("adx") => "adx",
            Some("hca") => "hca",
            _ => "bin",
        };
        let name = format!("stream_{}_{}.{ext}", stream.kind, stream.channel);
        let mut row = usm_stream_row(stream);
        let mut status = "extracted";
        if spent + data.len() as u64 > GAME_EXTRACT_BYTES_MAX {
            status = "skipped_budget";
        } else {
            match write_atomic(&output_dir.join(&name), &data) {
                Ok(digest) => {
                    spent += data.len() as u64;
                    row["artifact"] = json!({
                        "bytes": data.len(),
                        "kind": ext,
                        "path": name,
                        "sha256": digest,
                    });
                }
                Err(_) => status = "failed",
            }
        }
        row["status"] = json!(status);
        rows.push(row);
    }
    for limitation in &parsed.limitations {
        evidence.add_unknown("cri usm parse", limitation.clone());
    }
    let manifest = json!({
        "format": "CRI Sofdec USM",
        "notes": [
            "elementary streams are the data packets' payloads concatenated verbatim, in file order — the same packet sequence FFmpeg's USM demuxer emits; nothing is decoded and no decryption is attempted",
            "VP9 packets in CRI USM carry IVF framing written by the Sofdec encoder (the first packet opens with an IVF header); the .vp9 output is the verbatim packet concatenation, not a rewrap",
            "Sofdec Prime video and HCA audio, where present, are extracted verbatim and remain undecodable without their respective decoders",
        ],
        "source_sha256": sha256,
        "streams": rows,
        "totals": {
            "bytes_written": spent,
            "streams": rows.len(),
        },
        "walk_complete": parsed.walk_complete,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "cri_usm_demux", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "cri_usm_demux",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "export_digest": digest,
            "format": "CRI Sofdec USM",
            "output_dir": output_dir.display().to_string(),
            "streams": rows.len(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "streams",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// CRI USM VP9 tile-prefix repair
// ----------------------------------------------------------------

/// Strip the CRI per-packet framing from one VP9 stream's data
/// packets: the first packet opens with the 32-byte DKIF stream
/// header the Sofdec encoder writes, and every packet carries a
/// 12-byte frame header ([u32 LE raw frame size][u32 LE frame
/// index][u32 0]). Returns the DKIF header (when present) and the
/// raw VP9 frames. When the first packet carries no DKIF header
/// the packets are treated as raw frames verbatim.
fn cri_vp9_frames<'a>(
    packets: &[&'a [u8]],
) -> std::result::Result<(Option<[u8; 32]>, Vec<&'a [u8]>), String> {
    let mut frames: Vec<&[u8]> = Vec::with_capacity(packets.len());
    let Some(first) = packets.first() else {
        return Ok((None, frames));
    };
    if !(first.len() >= 32 && &first[0..4] == b"DKIF") {
        frames.extend_from_slice(packets);
        return Ok((None, frames));
    }
    let dkif: [u8; 32] = first[..32].try_into().expect("32-byte slice");
    for (index, packet) in packets.iter().enumerate() {
        let mut body = *packet;
        if index == 0 {
            body = &body[32..];
        }
        if body.len() < 12 {
            return Err(format!(
                "packet {index}: shorter than the 12-byte CRI frame header"
            ));
        }
        let raw_size = u32::from_le_bytes(body[0..4].try_into().expect("4-byte slice")) as usize;
        let zero_word = u32::from_le_bytes(body[8..12].try_into().expect("4-byte slice"));
        if zero_word != 0 || raw_size != body.len() - 12 {
            return Err(format!(
                "packet {index}: CRI frame header disagrees with the packet \
                 (size field {raw_size}, trailing word {zero_word}, packet body {})",
                body.len() - 12
            ));
        }
        frames.push(&body[12..]);
    }
    Ok((Some(dkif), frames))
}

/// Repair one VP9 stream's packets and write the repaired IVF;
/// returns the manifest repair block for the stream. Failures are
/// named (stream label + reason) into `failures` and carried in
/// the block itself — a failed stream writes no artifact.
fn repair_vp9_stream(
    stream: &UsmStream,
    packets: &[&[u8]],
    output_dir: &Path,
    spent: &mut u64,
    failures: &mut Vec<String>,
) -> Value {
    let label = format!("{} channel {}", stream.chunk_kind, stream.channel);
    let (dkif, frames) = match cri_vp9_frames(packets) {
        Ok(pair) => pair,
        Err(reason) => {
            failures.push(format!("{label}: {reason}"));
            return json!({"frames": [], "reason": reason, "status": "failed"});
        }
    };
    // Rebuild the IVF the encoder's framing describes: the DKIF
    // header verbatim when present, else a synthesised header
    // from the stream-header @UTF table.
    let mut ivf_in = Vec::new();
    match dkif {
        Some(header) => ivf_in.extend_from_slice(&header),
        None => {
            ivf_in.extend_from_slice(b"DKIF");
            ivf_in.extend_from_slice(&0u16.to_le_bytes());
            ivf_in.extend_from_slice(&32u16.to_le_bytes());
            ivf_in.extend_from_slice(b"VP90");
            ivf_in.extend_from_slice(&(stream.width.unwrap_or(0) as u16).to_le_bytes());
            ivf_in.extend_from_slice(&(stream.height.unwrap_or(0) as u16).to_le_bytes());
            ivf_in.extend_from_slice(&(stream.framerate_n.unwrap_or(0) as u32).to_le_bytes());
            ivf_in.extend_from_slice(&(stream.framerate_d.unwrap_or(0) as u32).to_le_bytes());
            ivf_in.extend_from_slice(&(frames.len() as u32).to_le_bytes());
            ivf_in.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    for (index, frame) in frames.iter().enumerate() {
        ivf_in.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        ivf_in.extend_from_slice(&(index as u64).to_le_bytes());
        ivf_in.extend_from_slice(frame);
    }
    let (repaired, outcomes) = match crate::vp9::repair_ivf(&ivf_in) {
        Ok(pair) => pair,
        Err(error) => {
            failures.push(format!("{label}: {}", error.0));
            return json!({"frames": [], "reason": error.0, "status": "failed"});
        }
    };
    let mut frame_rows: Vec<Value> = Vec::new();
    let mut derived = 0u64;
    let mut standard = 0u64;
    let mut single = 0u64;
    let mut existing = 0u64;
    if outcomes.len() == frames.len() {
        for (index, (frame, outcome)) in frames.iter().zip(outcomes.iter()).enumerate() {
            if outcome.show_existing {
                existing += 1;
            } else if outcome.tile_count <= 1 {
                single += 1;
            } else if outcome.already_standard {
                standard += 1;
            } else {
                derived += 1;
            }
            frame_rows.push(json!({
                "already_standard": outcome.already_standard,
                "frame_type": outcome.frame_type,
                "index": index,
                "input_bytes": frame.len(),
                "output_bytes": outcome.repaired.len(),
                "show_existing": outcome.show_existing,
                "tile_count": outcome.tile_count,
                "tile_sizes": outcome.tile_sizes,
            }));
        }
    }
    let status = if derived > 0 {
        "repaired"
    } else if standard > 0 {
        "already_standard"
    } else {
        "verified"
    };
    let mut block = json!({
        "frames": frame_rows,
        "frames_already_standard": standard,
        "frames_derived": derived,
        "frames_in": frames.len(),
        "frames_out": outcomes.len(),
        "frames_show_existing": existing,
        "frames_single_tile": single,
        "status": status,
    });
    if *spent + repaired.len() as u64 > GAME_EXTRACT_BYTES_MAX {
        block["status"] = json!("skipped_budget");
        return block;
    }
    let name = format!("stream_{}_{}_repaired.ivf", stream.kind, stream.channel);
    match write_atomic(&output_dir.join(&name), &repaired) {
        Ok(digest) => {
            *spent += repaired.len() as u64;
            block["artifact"] = json!({
                "bytes": repaired.len(),
                "kind": "ivf",
                "path": name,
                "sha256": digest,
            });
        }
        Err(_) => {
            failures.push(format!("{label}: artifact write failed"));
            block["reason"] = json!("artifact write failed");
            block["status"] = json!("failed");
        }
    }
    block
}

pub fn repair_cri_usm_vp9(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let (bytes, subject) = read_usm_target(&path)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("repair_cri_usm_vp9", "cri");
    evidence.subject = Some(subject);
    let parsed = parse_usm(&bytes).map_err(mismatch)?;
    // Second walk: keep each data packet separate — the repair
    // works per packet (one coded frame per packet).
    let mut packets: BTreeMap<(String, u8), Vec<&[u8]>> = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 8 <= bytes.len() {
        let magic = &bytes[offset..offset + 4];
        let size = u32_be(&bytes, offset + 4).map(|v| v as usize).unwrap_or(0);
        if size == 0 || offset + 8 + size > bytes.len() {
            break;
        }
        if (magic == b"@SFV" || magic == b"@SFA" || magic == b"@ALP" || magic == b"@SBT")
            && bytes[offset + 15] == 0
        {
            let payload_offset_byte = bytes[offset + 9] as usize;
            let padding = u16_be(&bytes, offset + 10).map(|v| v as usize).unwrap_or(0);
            let payload_len = size.saturating_sub(payload_offset_byte + padding);
            let payload_start = offset + payload_offset_byte + 8;
            if let Some(payload) = bytes.get(payload_start..payload_start + payload_len) {
                packets
                    .entry((
                        String::from_utf8_lossy(magic).into_owned(),
                        bytes[offset + 12],
                    ))
                    .or_default()
                    .push(payload);
            }
        }
        offset += 8 + size;
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    let mut spent: u64 = 0;
    for stream in &parsed.streams {
        let key = (stream.chunk_kind.clone(), stream.channel);
        let stream_packets = packets.get(&key).cloned().unwrap_or_default();
        let mut row = usm_stream_row(stream);
        let repair = if stream.codec.as_deref() == Some("vp9") {
            repair_vp9_stream(
                stream,
                &stream_packets,
                &output_dir,
                &mut spent,
                &mut failures,
            )
        } else {
            json!({"frames": [], "status": "skipped_not_vp9"})
        };
        row["repair"] = repair;
        rows.push(row);
    }
    for limitation in &parsed.limitations {
        evidence.add_unknown("cri usm parse", limitation.clone());
    }
    for failure in &failures {
        evidence.add_unknown("cri usm vp9 repair", failure.clone());
    }
    let streams_failed = failures.len() as u64;
    let streams_repaired = rows
        .iter()
        .filter(|row| {
            matches!(
                row["repair"]["status"].as_str(),
                Some("repaired" | "already_standard" | "verified")
            )
        })
        .count() as u64;
    let manifest = json!({
        "format": "CRI Sofdec USM",
        "notes": [
            "each VP9 data packet carries CRI framing: the first packet opens with the 32-byte DKIF stream header the Sofdec encoder writes, and every packet carries a 12-byte frame header ([u32 LE raw frame size][u32 LE frame index][u32 0]); both are stripped before repair and the DKIF header heads the repaired IVF",
            "tile sizes are recovered by decoding each tile's symbols with a spec VP9 bool decoder over an unbounded buffer: the bits a tile's symbols consume fix its byte extent to within the bool writer's flush extent (at most 23 bits past the pull); a candidate size is accepted when the full tile chain closes the frame exactly at its end under libvpx's end-of-tile criterion (marker bit 0, syntax complete, no bool-reader overrun) — the flush bits past a tile's pull are not required to be zero, matching the shipped CriVvp9 decoder's behaviour; the last tile takes the known remainder under the same flush bound",
            "frames whose stored tile_size prefixes already verify against their tiles pass through unchanged (already_standard); single-tile frames carry no prefix and are verified in place",
            "frames with error_resilient_mode=0 and frame_parallel_decoding_mode=0 require count-based probability adaptation (VP9 sections 8.4 and 9.3.4), which this rung does not implement; a stream holding such a frame is refused and named in its repair block",
            "a stream that fails repair writes no artifact; its repair block names the failing frame and reason",
        ],
        "source_sha256": sha256,
        "streams": rows,
        "totals": {
            "bytes_written": spent,
            "streams": rows.len(),
            "streams_failed": streams_failed,
            "streams_repaired": streams_repaired,
        },
        "walk_complete": parsed.walk_complete,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "cri_usm_vp9_repair", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "cri_usm_vp9_repair",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "export_digest": digest,
            "format": "CRI Sofdec USM",
            "output_dir": output_dir.display().to_string(),
            "streams": rows.len(),
            "streams_failed": streams_failed,
            "streams_repaired": streams_repaired,
        }),
    ));
    evidence.add_finding(Finding::new(
        "streams",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// RPG Maker MV/MZ encrypted audio
// ----------------------------------------------------------------

/// The 16-byte fake header every MV-encrypted file
/// carries (the literal "RPGMV" signature plus the
/// format's fixed version bytes).
const MV_FAKE_HEADER_LEN: usize = 16;

/// Decrypt one MV-encrypted payload: drop the fake
/// header, XOR the first 16 body bytes with the key,
/// copy the rest verbatim. Shared with the MV/MZ image
/// lane in `mvmz` (one decrypt core for the format).
pub(crate) fn mv_decrypt(bytes: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
    if bytes.len() < MV_FAKE_HEADER_LEN || &bytes[0..5] != b"RPGMV" {
        return None;
    }
    let mut out = bytes[MV_FAKE_HEADER_LEN..].to_vec();
    for (index, byte) in out.iter_mut().take(16).enumerate() {
        *byte ^= key[index];
    }
    Some(out)
}

/// The known first 16 plaintext bytes of an MV-encrypted
/// PNG: the 8-byte signature, the IHDR chunk length (13),
/// and the IHDR chunk type. Every byte sits inside the
/// keyed region, so XORing an encrypted image's first 16
/// body bytes against this constant derives the key that
/// encrypted it — the PNG key-derivation route the MV/MZ
/// multi-key clustering in `mvmz` is built on.
pub(crate) const MV_PNG_KNOWN_PREFIX: &[u8; 16] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0DIHDR";

/// Decode a 32-hex-character MV encryption key.
pub(crate) fn mv_key_from_hex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let mut key = [0u8; 16];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(key)
}

/// The bound on the engine script scanned for a
/// hard-coded key literal.
const MV_ENGINE_JS_BYTES_MAX: u64 = 67_108_864;

/// Recover an MV encryption key hard-coded into the
/// engine's own `js/rpg_core.js` — the patched
/// `Decrypter.readEncryptionkey` shape, where the
/// stock read of `dataSystem.encryptionKey` is
/// replaced by a 32-hex-character literal assigned to
/// `_encryptionKey` (and System.json is stripped of
/// the key). Some shipped titles protect their assets
/// this way; without the fallback the MV lanes refuse
/// them even though the key materialises from the
/// holding itself. The key is returned as bytes only:
/// it is never written to a manifest, a log, or an
/// error message, exactly as with the System.json
/// route.
pub(crate) fn mv_engine_key(game_root: &Path) -> Option<[u8; 16]> {
    let engine_path = game_root.join("js/rpg_core.js");
    let metadata = std::fs::metadata(&engine_path).ok()?;
    if metadata.len() > MV_ENGINE_JS_BYTES_MAX {
        return None;
    }
    let bytes = std::fs::read(&engine_path).ok()?;
    let needle = b"_encryptionKey";
    let mut search_from = 0usize;
    while search_from + needle.len() <= bytes.len() {
        let found = bytes[search_from..]
            .windows(needle.len())
            .position(|window| window == needle)?;
        let mut cursor = search_from + found + needle.len();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'=' {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'"' {
                let start = cursor + 1;
                let end = start + 32;
                if end < bytes.len()
                    && bytes[end] == b'"'
                    && let Ok(text) = std::str::from_utf8(&bytes[start..end])
                    && let Some(key) = mv_key_from_hex(text)
                {
                    return Some(key);
                }
            }
        }
        search_from += found + needle.len();
    }
    None
}

/// Derive the candidate key that encrypted one
/// MV-encrypted PNG: fake header present, first 16 body
/// bytes XORed with the known PNG prefix. The result is
/// a *candidate* — it is a real key only when decrypting
/// with it verifies (see `mvmz`); a payload that is not
/// an encrypted PNG yields a garbage candidate that
/// verification rejects.
pub(crate) fn mv_png_candidate_key(bytes: &[u8]) -> Option<[u8; 16]> {
    if bytes.len() < MV_FAKE_HEADER_LEN + 16 || &bytes[0..5] != b"RPGMV" {
        return None;
    }
    let mut key = [0u8; 16];
    for (index, slot) in key.iter_mut().enumerate() {
        *slot = bytes[MV_FAKE_HEADER_LEN + index] ^ MV_PNG_KNOWN_PREFIX[index];
    }
    Some(key)
}
/// Why one encrypted audio file was refused. The lane
/// turns each refusal into a manifest status; no
/// plaintext is written on either arm.
#[derive(Debug, PartialEq, Eq)]
enum MvAudioRefusal {
    /// The payload lacks the RPGMV fake header.
    BadHeader,
    /// Decryption ran but the payload does not carry
    /// the expected container magic (OggS for Ogg,
    /// ftyp for M4A): wrong key or corrupt source.
    Unverified,
}

/// Decrypt one MV/MZ encrypted audio payload and
/// verify its container magic. Plaintext is produced
/// only on verification — the fail-closed counterpart
/// to the image lane's `decrypt_image` in `mvmz`.
fn decrypt_verified_mv_audio(
    bytes: &[u8],
    key: &[u8; 16],
    kind: &str,
) -> std::result::Result<Vec<u8>, MvAudioRefusal> {
    let decrypted = mv_decrypt(bytes, key).ok_or(MvAudioRefusal::BadHeader)?;
    let verified = if kind == "ogg" {
        decrypted.starts_with(b"OggS")
    } else {
        decrypted.get(4..8).is_some_and(|magic| magic == b"ftyp")
    };
    if verified {
        Ok(decrypted)
    } else {
        Err(MvAudioRefusal::Unverified)
    }
}

pub fn extract_rpgmaker_mv_audio(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let mut evidence = Evidence::new("extract_rpgmaker_mv_audio", "rpgmaker");
    // Locate the www root: the target itself or its
    // `www` child must carry data/System.json.
    let www_root = [path.clone(), path.join("www")]
        .into_iter()
        .find(|candidate| candidate.join("data/System.json").is_file())
        .ok_or_else(|| {
            unsupported("no data/System.json under the target or its www directory".into())
        })?;
    let system_path = www_root.join("data/System.json");
    let system_bytes = std::fs::read(&system_path)
        .map_err(|error| mismatch(format!("cannot read System.json: {error}")))?;
    let system: Value = serde_json::from_slice(&system_bytes)
        .map_err(|error| mismatch(format!("System.json is not valid JSON: {error}")))?;
    let (key, key_source) = match system.get("encryptionKey").and_then(Value::as_str) {
        Some(key_text) => (
            mv_key_from_hex(key_text).ok_or_else(|| {
                unsupported("System.json encryptionKey is not 32 hex characters".into())
            })?,
            "system_json",
        ),
        None => match mv_engine_key(&www_root) {
            Some(key) => (key, "engine_literal"),
            None => {
                return Err(unsupported(
                    "System.json carries no encryptionKey and no engine key literal was found in js/rpg_core.js"
                        .into(),
                ));
            }
        },
    };
    let has_encrypted_audio = system
        .get("hasEncryptedAudio")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Bounded sorted walk of the audio tree.
    let audio_root = www_root.join("audio");
    let mut files: Vec<PathBuf> = Vec::new();
    let mut image_files = 0u64;
    if audio_root.is_dir() {
        let mut stack: Vec<PathBuf> = vec![audio_root.clone()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
                .map_err(|error| mismatch(format!("cannot walk audio tree: {error}")))?
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .collect();
            entries.sort();
            for entry in entries {
                if entry.is_dir() {
                    stack.push(entry);
                } else if entry.is_file() {
                    let extension = entry
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    match extension.as_str() {
                        // MV naming (.rpgmvo/.rpgmvm) and the
                        // MZ underscore forms (.ogg_/.m4a_):
                        // identical byte format, different
                        // discovery names.
                        "rpgmvo" | "rpgmvm" | "ogg_" | "m4a_" => files.push(entry),
                        "rpgmvp" | "png_" | "jpg_" | "jpeg_" | "webp_" => image_files += 1,
                        _ => {}
                    }
                }
            }
        }
    }
    files.sort();
    if files.len() > MV_FILES_MAX {
        return Err(mismatch(format!(
            "encrypted audio file count {} exceeds the bound ({MV_FILES_MAX})",
            files.len()
        )));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    for file_path in &files {
        let relative = file_path
            .strip_prefix(&www_root)
            .unwrap_or(file_path)
            .to_path_buf();
        let extension = file_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("")
            .to_lowercase();
        let (out_extension, kind) = if extension == "rpgmvo" || extension == "ogg_" {
            ("ogg", "ogg")
        } else {
            ("m4a", "m4a")
        };
        let mut row = json!({
            "bytes": file_path.metadata().map(|meta| meta.len()).unwrap_or(0),
            "path": relative.display().to_string(),
        });
        let status: &str;
        let size = file_path.metadata().map(|meta| meta.len()).unwrap_or(0);
        if size > MV_FILE_BYTES_MAX || spent + size > GAME_EXTRACT_BYTES_MAX {
            status = "skipped_budget";
        } else {
            match std::fs::read(file_path) {
                Ok(bytes) => match decrypt_verified_mv_audio(&bytes, &key, kind) {
                    Ok(decrypted) => {
                        let out_relative = relative.with_extension(out_extension);
                        let destination = output_dir.join(&out_relative);
                        if let Some(parent) = destination.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        match write_atomic(&destination, &decrypted) {
                            Ok(digest) => {
                                spent += decrypted.len() as u64;
                                row["artifact"] = json!({
                                    "bytes": decrypted.len(),
                                    "kind": kind,
                                    "path": out_relative.display().to_string(),
                                    "sha256": digest,
                                });
                                status = "verified";
                            }
                            Err(_) => status = "failed",
                        }
                    }
                    Err(MvAudioRefusal::BadHeader) => status = "bad_header",
                    Err(MvAudioRefusal::Unverified) => status = "decrypted_unverified",
                },
                Err(_) => status = "failed",
            }
        }
        row["status"] = json!(status);
        *counts.entry(status).or_insert(0) += 1;
        rows.push(row);
    }
    if image_files > 0 {
        evidence.add_unknown(
            "encrypted images",
            format!(
                "{image_files} .rpgmvp image files use the same scheme but are out of this audio lane's scope and were not extracted"
            ),
        );
    }
    evidence.add_unknown(
        "retention",
        "directory targets carry no single subject hash; the manifest is written to the output directory but not proof-retained",
    );
    let manifest = json!({
        "entries": rows,
        "format": "RPG Maker MV/MZ encrypted audio (.rpgmvo/.rpgmvm / MZ .ogg_/.m4a_)",
        "has_encrypted_audio": has_encrypted_audio,
        "key_source": key_source,
        "notes": [
            "decryption drops the 16-byte fake header and XORs the first 16 body bytes with the encryption key (located in System.json, or in the engine's js/rpg_core.js when System.json is stripped of it); the key itself is never recorded",
            "status verified means the decrypted payload carries the expected container magic (OggS for .rpgmvo/.ogg_, ftyp for .rpgmvm/.m4a_)",
            "payloads that fail verification are recorded as decrypted_unverified and never written",
        ],
        "source": www_root.display().to_string(),
        "totals": {
            "bad_header": counts.get("bad_header").copied().unwrap_or(0),
            "decrypted_unverified": counts.get("decrypted_unverified").copied().unwrap_or(0),
            "entries": files.len(),
            "failed": counts.get("failed").copied().unwrap_or(0),
            "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
            "verified": counts.get("verified").copied().unwrap_or(0),
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "rpgmaker_mv_audio_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": files.len(),
            "format": "RPG Maker MV encrypted audio",
            "has_encrypted_audio": has_encrypted_audio,
            "key_source": key_source,
            "output_dir": output_dir.display().to_string(),
            "www_root": www_root.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": manifest["entries"], "returned": rows.len(), "total": rows.len()}),
    ));
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Single-file analysis (header facts + WAV measurements)
// ----------------------------------------------------------------

/// A decoded WAV: format facts plus the sample data.
struct WavData {
    channels: u32,
    sample_rate: u32,
    /// Interleaved samples normalised to [-1, 1).
    samples: Vec<f64>,
}

/// Parse a WAV file's fmt/data chunks over the whole
/// file and decode integer/float PCM to f64 samples.
fn parse_wav(bytes: &[u8]) -> Option<WavData> {
    if !bytes.starts_with(b"RIFF") || bytes.get(8..12) != Some(b"WAVE") {
        return None;
    }
    let mut format_tag = 0u16;
    let mut channels = 0u32;
    let mut sample_rate = 0u32;
    let mut bits = 0u16;
    let mut data: Option<&[u8]> = None;
    let mut pos = 12usize;
    while pos + 8 <= bytes.len() {
        let kind = &bytes[pos..pos + 4];
        let size = u32_le(bytes, pos + 4)? as usize;
        let body_at = pos + 8;
        let body = bytes.get(body_at..body_at + size)?;
        match kind {
            b"fmt " => {
                format_tag = u16_le(body, 0)?;
                channels = u32::from(u16_le(body, 2)?);
                sample_rate = u32_le(body, 4)?;
                bits = u16_le(body, 14)?;
            }
            b"data" => data = Some(body),
            _ => {}
        }
        pos += 8 + size + (size & 1);
    }
    let data = data?;
    if channels == 0 || sample_rate == 0 {
        return None;
    }
    let bytes_per_sample = (bits / 8) as usize;
    if bytes_per_sample == 0 {
        return None;
    }
    let mut samples: Vec<f64> = Vec::with_capacity(data.len() / bytes_per_sample);
    match (format_tag, bits) {
        (1, 8) => {
            for byte in data {
                samples.push((f64::from(*byte) - 128.0) / 128.0);
            }
        }
        (1, 16) => {
            for chunk in data.as_chunks::<2>().0 {
                samples.push(f64::from(i16::from_le_bytes([chunk[0], chunk[1]])) / 32_768.0);
            }
        }
        (1, 24) => {
            for chunk in data.as_chunks::<3>().0 {
                let value =
                    i32::from(chunk[0]) | i32::from(chunk[1]) << 8 | i32::from(chunk[2]) << 16;
                let signed = if value & 0x0080_0000 != 0 {
                    value - 0x0100_0000
                } else {
                    value
                };
                samples.push(f64::from(signed) / 8_388_608.0);
            }
        }
        (1, 32) => {
            for chunk in data.as_chunks::<4>().0 {
                samples.push(
                    f64::from(i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                        / 2_147_483_648.0,
                );
            }
        }
        (3, 32) => {
            for chunk in data.as_chunks::<4>().0 {
                samples.push(f64::from(f32::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3],
                ])));
            }
        }
        (3, 64) => {
            for chunk in data.as_chunks::<8>().0 {
                samples.push(f64::from_le_bytes(*chunk));
            }
        }
        _ => return None,
    }
    let _ = (bits, format_tag);
    Some(WavData {
        channels,
        sample_rate,
        samples,
    })
}

/// Iterative radix-2 FFT (in place) over (re, im).
fn fft(re: &mut [f64], im: &mut [f64]) {
    let n = re.len();
    debug_assert!(n.is_power_of_two() && im.len() == n);
    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let angle = -2.0 * std::f64::consts::PI / len as f64;
        let (w_re, w_im) = (angle.cos(), angle.sin());
        for start in (0..n).step_by(len) {
            let (mut cur_re, mut cur_im) = (1.0f64, 0.0f64);
            for k in 0..len / 2 {
                let (a, b) = (start + k, start + k + len / 2);
                let (t_re, t_im) = (
                    re[b] * cur_re - im[b] * cur_im,
                    re[b] * cur_im + im[b] * cur_re,
                );
                re[b] = re[a] - t_re;
                im[b] = im[a] - t_im;
                re[a] += t_re;
                im[a] += t_im;
                let next_re = cur_re * w_re - cur_im * w_im;
                cur_im = cur_re * w_im + cur_im * w_re;
                cur_re = next_re;
            }
        }
        len <<= 1;
    }
}

/// Derived measurements for one decoded WAV.
fn wav_measurements(wav: &WavData) -> Value {
    let channels = wav.channels.max(1) as usize;
    let frames = wav.samples.len() / channels;
    let mut peak = 0.0f64;
    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    for sample in &wav.samples {
        peak = peak.max(sample.abs());
        sum += sample;
        sum_sq += sample * sample;
    }
    let count = wav.samples.len().max(1) as f64;
    let dc_offset = sum / count;
    let rms = (sum_sq / count).sqrt();
    let crest = if rms > 0.0 { peak / rms } else { 0.0 };
    // Silence map: frames whose every channel is below
    // -50 dBFS, runs of at least 50 ms, in frames.
    let threshold = 0.003_162_277_660_168_379; // 10^(-50/20)
    let min_run = (wav.sample_rate / 20).max(1) as usize;
    let mut silence: Vec<Value> = Vec::new();
    let mut run_start: Option<usize> = None;
    for frame in 0..frames {
        let silent =
            (0..channels).all(|channel| wav.samples[frame * channels + channel].abs() < threshold);
        match (silent, run_start) {
            (true, None) => run_start = Some(frame),
            (false, Some(start)) => {
                if frame - start >= min_run && silence.len() < AUDIO_SILENCE_RUNS_MAX {
                    silence.push(json!([start, frame]));
                }
                run_start = None;
            }
            _ => {}
        }
    }
    if let Some(start) = run_start
        && frames - start >= min_run
        && silence.len() < AUDIO_SILENCE_RUNS_MAX
    {
        silence.push(json!([start, frames]));
    }
    // Zero-crossing rate on the first channel.
    let mut crossings = 0u64;
    for frame in 1..frames {
        let previous = wav.samples[(frame - 1) * channels];
        let current = wav.samples[frame * channels];
        if (previous < 0.0) != (current < 0.0) {
            crossings += 1;
        }
    }
    let duration = frames as f64 / f64::from(wav.sample_rate);
    let zcr_per_second = if duration > 0.0 {
        crossings as f64 / duration
    } else {
        0.0
    };
    // Spectral summary: Hann-windowed radix-2 FFT over
    // up to AUDIO_ANALYZE_SEGMENTS_MAX evenly spaced
    // segments of the first channel.
    let mut spectral = Value::Null;
    let window = if frames >= 256 {
        let mut size = 256usize;
        while size * 2 <= frames && size < 8192 {
            size *= 2;
        }
        size
    } else {
        0
    };
    if let Some(segment_pool) = frames.checked_div(window) {
        let segments = AUDIO_ANALYZE_SEGMENTS_MAX.min(segment_pool).max(1);
        let mut power = vec![0.0f64; window / 2];
        for segment in 0..segments {
            let start = if segments == 1 {
                0
            } else {
                segment * (frames - window) / (segments - 1)
            };
            let mut re = vec![0.0f64; window];
            let mut im = vec![0.0f64; window];
            for (index, slot) in re.iter_mut().enumerate() {
                let hann = 0.5
                    - 0.5 * (2.0 * std::f64::consts::PI * index as f64 / (window - 1) as f64).cos();
                *slot = wav.samples[(start + index) * channels] * hann;
            }
            fft(&mut re, &mut im);
            for bin in 0..window / 2 {
                power[bin] += (re[bin] * re[bin] + im[bin] * im[bin]) / segments as f64;
            }
        }
        let bin_hz = f64::from(wav.sample_rate) / window as f64;
        let mut weighted = 0.0f64;
        let mut magnitude_sum = 0.0f64;
        let bands: [(&str, f64, f64); 5] = [
            ("0-250", 0.0, 250.0),
            ("250-2000", 250.0, 2_000.0),
            ("2000-6000", 2_000.0, 6_000.0),
            ("6000-12000", 6_000.0, 12_000.0),
            ("12000+", 12_000.0, f64::INFINITY),
        ];
        let mut band_power = [0.0f64; 5];
        let mut total_power = 0.0f64;
        for (bin, value) in power.iter().enumerate() {
            let frequency = bin as f64 * bin_hz;
            let magnitude = value.sqrt();
            weighted += frequency * magnitude;
            magnitude_sum += magnitude;
            total_power += value;
            for (band_index, (_, low, high)) in bands.iter().enumerate() {
                if frequency >= *low && frequency < *high {
                    band_power[band_index] += value;
                }
            }
        }
        let centroid = if magnitude_sum > 0.0 {
            weighted / magnitude_sum
        } else {
            0.0
        };
        let mut band_json = serde_json::Map::new();
        for (band_index, (name, _, _)) in bands.iter().enumerate() {
            let share = if total_power > 0.0 {
                band_power[band_index] / total_power
            } else {
                0.0
            };
            band_json.insert((*name).to_string(), json!(round6(share)));
        }
        spectral = json!({
            "band_energy_shares": band_json,
            "fft_window": window,
            "segments": segments,
            "spectral_centroid_hz": round3(centroid),
        });
    }
    json!({
        "crest_factor": round6(crest),
        "crest_factor_db": round3(20.0 * crest.max(1e-12).log10()),
        "dc_offset": round6(dc_offset),
        "duration_seconds": round3(duration),
        "frames": frames,
        "peak": round6(peak),
        "rms": round6(rms),
        "silence_runs": silence,
        "spectral": spectral,
        "zero_crossing_rate_per_second": round3(zcr_per_second),
    })
}

pub fn analyze_audio_file(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, AUDIO_ANALYZE_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let size = subject.size_bytes;
    let mut evidence = Evidence::new("analyze_audio_file", "audio");
    evidence.subject = Some(subject);
    let bytes =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read target: {error}")))?;
    // Container pointers: these magics belong to the
    // container census tools, not this single-file lane.
    if bytes.starts_with(b"FSB5") {
        evidence.add_finding(
            Finding::new(
                "audio_header",
                Confidence::Observed,
                json!({
                    "detected_format": "fsb5",
                    "format": "FMOD FSB5 container",
                    "sha256": sha256,
                    "size_bytes": size,
                }),
            )
            .with_limitation(
                "FSB5 is a container; use census_fsb5_container for its banks and subsounds",
            ),
        );
        return Ok(evidence.to_value());
    }
    if bytes.starts_with(b"HCA\0") {
        evidence.add_finding(
            Finding::new(
                "audio_header",
                Confidence::Observed,
                json!({
                    "detected_format": "hca",
                    "format": "CRI HCA stream",
                    "sha256": sha256,
                    "size_bytes": size,
                }),
            )
            .with_limitation("HCA streams are extracted by extract_cri_acb from their ACB/AFS2 container; this lane does not decode HCA"),
        );
        return Ok(evidence.to_value());
    }
    if bytes.starts_with(b"@UTF") {
        evidence.add_finding(
            Finding::new(
                "audio_header",
                Confidence::Observed,
                json!({
                    "detected_format": "cri_acb",
                    "format": "CRI Atom ACB cue sheet",
                    "sha256": sha256,
                    "size_bytes": size,
                }),
            )
            .with_limitation("an ACB is a container; use census_cri_acb for its streams"),
        );
        return Ok(evidence.to_value());
    }
    // Loose-file header facts reuse the R7 census
    // parsers (the same code census_audio_tree runs).
    let head_len = (bytes.len() as u64).min(fathom_core::limits::AUDIO_HEAD_BYTES_MAX) as usize;
    let head = &bytes[..head_len];
    let tail = &bytes[bytes.len().saturating_sub(65_536)..];
    let facts = if bytes.starts_with(b"RIFF") {
        crate::audio::wav_facts(head, size)
    } else if bytes.starts_with(b"OggS") {
        crate::audio::ogg_facts(head, tail)
    } else if bytes.starts_with(b"fLaC") {
        crate::audio::flac_facts(head)
    } else if bytes.starts_with(b"ID3") || bytes.first() == Some(&0xFF) {
        crate::audio::mp3_facts(head, size)
    } else if bytes.get(4..8).is_some_and(|magic| magic == b"ftyp") {
        crate::audio::m4a_facts(head)
    } else {
        crate::audio::AudioFacts::default()
    };
    evidence.add_finding(Finding::new(
        "audio_header",
        Confidence::Observed,
        json!({
            "channels": facts.channels,
            "codec": facts.codec,
            "duration_basis": facts.duration_basis,
            "duration_seconds": facts.duration_seconds,
            "sample_rate": facts.sample_rate,
            "sha256": sha256,
            "size_bytes": size,
        }),
    ));
    if bytes.starts_with(b"RIFF") {
        match parse_wav(&bytes) {
            Some(wav) => {
                let measurements = wav_measurements(&wav);
                evidence.add_finding(
                    Finding::new(
                        "audio_measurements",
                        Confidence::Derived,
                        measurements,
                    )
                    .with_limitation(
                        "method: samples decoded from integer/float PCM to f64 in [-1, 1); peak/RMS/DC over all channels' samples; silence = frames with every channel below -50 dBFS for at least 50 ms, ranges in frames; zero-crossing rate on the first channel; spectral summary = Hann-windowed radix-2 FFT over up to 8 evenly spaced segments of the first channel, centroid from the averaged magnitude spectrum, band shares from the averaged power spectrum",
                    ),
                );
            }
            None => evidence.add_unknown(
                "measurements",
                "the WAV is not integer/float PCM this lane decodes (or its chunks are inconsistent); header facts only",
            ),
        }
    } else {
        evidence.add_unknown(
            "measurements",
            "sample measurements are implemented for WAV PCM only; other formats are header-census only in this lane",
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::ConfigFile;

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-audio-re-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_with_root(root: &Path) -> Config {
        Config::from_file_form(ConfigFile {
            target_roots: Some(vec![root.to_path_buf()]),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn write_temp(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    // ---- FSB5 fixtures ----

    struct FixtureSub {
        channels_code: u64,
        data: Vec<u8>,
        extras: Vec<(u32, Vec<u8>)>,
        num_samples: u64,
        rate_index: u64,
    }

    fn fixture_sub(num_samples: u64, data_len: usize) -> FixtureSub {
        FixtureSub {
            channels_code: 1,
            data: vec![0x5A; data_len],
            extras: Vec::new(),
            num_samples,
            rate_index: 8,
        }
    }

    /// Build one FSB5 bank (version 1) from fixture
    /// subsounds; data offsets are 32-byte aligned.
    fn fsb5_bank_bytes(codec: u32, subs: &[FixtureSub], names: Option<&[&str]>) -> Vec<u8> {
        let mut headers: Vec<u8> = Vec::new();
        let mut data: Vec<u8> = Vec::new();
        for sub in subs {
            let data_offset = data.len() as u64;
            let mut mode: u64 = 0;
            if !sub.extras.is_empty() {
                mode |= 1;
            }
            mode |= (sub.rate_index & 0x0F) << 1;
            mode |= (sub.channels_code & 0x03) << 5;
            mode |= ((data_offset >> 5) & 0x07FF_FFFF) << 7;
            mode |= (sub.num_samples & 0x3FFF_FFFF) << 34;
            headers.extend_from_slice(&mode.to_le_bytes());
            for (index, (kind, payload)) in sub.extras.iter().enumerate() {
                let continues = u32::from(index + 1 < sub.extras.len());
                let header = ((kind & 0x7F) << 25)
                    | (((payload.len() as u32) & 0x00FF_FFFF) << 1)
                    | continues;
                headers.extend_from_slice(&header.to_le_bytes());
                headers.extend_from_slice(payload);
            }
            data.extend_from_slice(&sub.data);
            while !data.len().is_multiple_of(32) {
                data.push(0);
            }
        }
        let mut name_table: Vec<u8> = Vec::new();
        if let Some(names) = names {
            let mut offsets: Vec<u32> = Vec::new();
            let mut strings: Vec<u8> = Vec::new();
            for name in names {
                offsets.push((names.len() * 4 + strings.len()) as u32);
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
            }
            for offset in offsets {
                name_table.extend_from_slice(&offset.to_le_bytes());
            }
            name_table.extend_from_slice(&strings);
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"FSB5");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(subs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(headers.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&codec.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // 0x1c zero
        out.extend_from_slice(&0u32.to_le_bytes()); // 0x20 flags
        out.extend_from_slice(&[0u8; 16]); // name hash
        out.extend_from_slice(&[0u8; 8]); // sub-hash
        assert_eq!(out.len(), 60);
        out.extend_from_slice(&headers);
        out.extend_from_slice(&name_table);
        out.extend_from_slice(&data);
        out
    }

    fn parse_bytes(bytes: &[u8], tag: &str) -> (Vec<Fsb5Bank>, Vec<String>) {
        let dir = scratch(tag);
        let path = write_temp(&dir, "in.resource", bytes);
        let mut file = File::open(&path).unwrap();
        let len = bytes.len() as u64;
        let parsed = parse_fsb5_banks(&mut file, len).expect("parse");
        std::fs::remove_dir_all(&dir).ok();
        parsed
    }

    #[test]
    fn validation_fsb5_two_pcm_subsounds_and_loop_extra() {
        let mut first = fixture_sub(44_100, 128);
        first.channels_code = 1; // stereo
        let mut loop_payload = Vec::new();
        loop_payload.extend_from_slice(&100u32.to_le_bytes());
        loop_payload.extend_from_slice(&43_998u32.to_le_bytes()); // stored end-1
        first.extras.push((3, loop_payload));
        let mut second = fixture_sub(22_050, 64);
        second.channels_code = 0; // mono
        let bytes = fsb5_bank_bytes(2, &[first, second], None);
        let (banks, limitations) = parse_bytes(&bytes, "fsb-two");
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(banks.len(), 1);
        let bank = &banks[0];
        assert_eq!(bank.codec, 2);
        assert_eq!(bank.subsounds.len(), 2);
        let sub0 = &bank.subsounds[0];
        assert_eq!(sub0.sample_rate, Some(44_100));
        assert_eq!(sub0.channels, Some(2));
        assert_eq!(sub0.num_samples, 44_100);
        assert_eq!(sub0.data_offset, 0);
        assert_eq!(sub0.data_size, 128);
        assert_eq!(sub0.loop_start, Some(100));
        assert_eq!(sub0.loop_end, Some(43_999));
        let sub1 = &bank.subsounds[1];
        assert_eq!(sub1.channels, Some(1));
        assert_eq!(sub1.data_offset, 128);
        assert_eq!(sub1.data_size, 64);
        assert_eq!(sub1.loop_start, None);
    }

    #[test]
    fn validation_fsb5_two_banks_concatenated() {
        let bank_a = fsb5_bank_bytes(15, &[fixture_sub(10_164, 96)], None);
        let bank_b = fsb5_bank_bytes(2, &[fixture_sub(2_338, 64)], None);
        let mut both = bank_a.clone();
        both.extend_from_slice(&bank_b);
        let (banks, limitations) = parse_bytes(&both, "fsb-concat");
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(banks.len(), 2);
        assert_eq!(banks[0].bank_offset, 0);
        assert_eq!(banks[0].codec, 15);
        assert_eq!(banks[1].bank_offset, bank_a.len() as u64);
        assert_eq!(banks[1].codec, 2);
        assert_eq!(banks[1].subsounds[0].num_samples, 2_338);
    }

    #[test]
    fn validation_fsb5_name_table_and_channel_extra() {
        let mut sub = fixture_sub(4_800, 32);
        sub.channels_code = 1;
        sub.extras.push((1, vec![6u8])); // channels override: 6
        let bytes = fsb5_bank_bytes(15, &[sub], Some(&["theme_main"]));
        let (banks, _) = parse_bytes(&bytes, "fsb-names");
        let parsed = &banks[0].subsounds[0];
        assert_eq!(parsed.name.as_deref(), Some("theme_main"));
        assert_eq!(parsed.channels, Some(6));
    }

    /// Wrap an FSB5 payload in a minimal FMOD `.bank`
    /// (RIFF/FEV) wrapper with a junk prefix chunk.
    fn fsb5_bank_wrapper_bytes(payload: &[u8]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"FEV ");
        out.extend_from_slice(b"LIST");
        out.extend_from_slice(&[0xABu8; 37]);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn validation_fsb5_bank_wrapper_is_carved() {
        let payload = fsb5_bank_bytes(15, &[fixture_sub(10_164, 96)], Some(&["theme_main"]));
        let wrapped = fsb5_bank_wrapper_bytes(&payload);
        let prefix = (wrapped.len() - payload.len()) as u64;
        let (banks, limitations) = parse_bytes(&wrapped, "fsb-bank-carve");
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(banks.len(), 1);
        assert_eq!(banks[0].bank_offset, prefix);
        assert_eq!(banks[0].subsounds.len(), 1);
        assert_eq!(banks[0].subsounds[0].name.as_deref(), Some("theme_main"));
        assert_eq!(banks[0].subsounds[0].num_samples, 10_164);
    }

    #[test]
    fn validation_fsb5_bank_wrapper_skips_decoy_magic() {
        let payload = fsb5_bank_bytes(2, &[fixture_sub(100, 64)], None);
        let mut wrapped = fsb5_bank_wrapper_bytes(&payload);
        // Plant a decoy FSB5 magic with an unpublished
        // version in the wrapper prefix; the scan must
        // reject it and find the real payload.
        let decoy_at = 16usize;
        wrapped[decoy_at..decoy_at + 4].copy_from_slice(b"FSB5");
        wrapped[decoy_at + 4..decoy_at + 8].copy_from_slice(&9u32.to_le_bytes());
        let prefix = (wrapped.len() - payload.len()) as u64;
        let (banks, _) = parse_bytes(&wrapped, "fsb-bank-decoy");
        assert_eq!(banks.len(), 1);
        assert_eq!(banks[0].bank_offset, prefix);
        assert_eq!(banks[0].subsounds.len(), 1);
    }

    #[test]
    fn adversarial_fsb5_bank_wrapper_without_payload_is_refused() {
        let dir = scratch("fsb-bank-empty");
        let path = write_temp(&dir, "in.bank", b"RIFF\x00\x00\x00\x00FEV no payload here");
        let mut file = File::open(&path).unwrap();
        let len = std::fs::metadata(&path).unwrap().len();
        let err = match parse_fsb5_banks(&mut file, len) {
            Ok(_) => panic!("must refuse"),
            Err(error) => error,
        };
        assert!(
            err.message.contains("no valid FSB5 payload"),
            "{}",
            err.message
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_fsb5_bank_wrapper_decoy_only_is_refused() {
        let mut wrapped: Vec<u8> = Vec::new();
        wrapped.extend_from_slice(b"RIFF");
        wrapped.extend_from_slice(&0u32.to_le_bytes());
        wrapped.extend_from_slice(b"FEV ");
        wrapped.extend_from_slice(b"FSB5");
        wrapped.extend_from_slice(&9u32.to_le_bytes()); // unpublished version
        wrapped.extend_from_slice(&[0u8; 64]);
        let dir = scratch("fsb-bank-decoy-only");
        let path = write_temp(&dir, "in.bank", &wrapped);
        let mut file = File::open(&path).unwrap();
        let len = wrapped.len() as u64;
        assert!(parse_fsb5_banks(&mut file, len).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_fsb5_embedded_in_non_wrapper_is_refused() {
        // Raw behaviour unchanged: an FSB5 payload behind
        // a non-RIFF/FEV prefix is not carved.
        let payload = fsb5_bank_bytes(2, &[fixture_sub(100, 64)], None);
        let mut bytes = b"JUNKJUNK".to_vec();
        bytes.extend_from_slice(&payload);
        let dir = scratch("fsb-nonwrapper");
        let path = write_temp(&dir, "in.bin", &bytes);
        let mut file = File::open(&path).unwrap();
        let len = bytes.len() as u64;
        assert!(parse_fsb5_banks(&mut file, len).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_fsb5_bad_magic_is_refused() {
        let dir = scratch("fsb-badmagic");
        let path = write_temp(&dir, "in.bin", b"NOPE not a bank at all......");
        let mut file = File::open(&path).unwrap();
        assert!(parse_fsb5_banks(&mut file, 28).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_fsb5_declared_size_past_eof_is_partial_not_panic() {
        let mut bytes = fsb5_bank_bytes(2, &[fixture_sub(100, 64)], None);
        // Lie: data size far past EOF.
        bytes[20..24].copy_from_slice(&9_000_000u32.to_le_bytes());
        let (banks, _) = parse_bytes(&bytes, "fsb-lying");
        assert_eq!(banks.len(), 1);
        assert!(banks[0].subsounds.is_empty());
        assert!(!banks[0].limitations.is_empty());
    }

    #[test]
    fn adversarial_fsb5_lying_data_offset_yields_zero_size_and_limitation() {
        let mut sub = fixture_sub(100, 64);
        sub.data = vec![0x5A; 64];
        let mut bytes = fsb5_bank_bytes(2, &[sub], None);
        // Corrupt the sample header's data offset (bits
        // 7..33) to point past the data section.
        let mode_at = 60usize;
        let mut mode = u64_le(&bytes, mode_at).unwrap();
        mode |= 0xFFFFu64 << 7;
        bytes[mode_at..mode_at + 8].copy_from_slice(&mode.to_le_bytes());
        let (banks, _) = parse_bytes(&bytes, "fsb-badoffset");
        assert_eq!(banks[0].subsounds[0].data_size, 0);
        assert!(
            banks[0]
                .limitations
                .iter()
                .any(|text| text.contains("inconsistent"))
        );
    }

    #[test]
    fn validation_extract_fsb5_pcm_writes_wav_and_manifest() {
        let dir = scratch("fsb-extract");
        let root = dir.clone();
        let bytes = fsb5_bank_bytes(2, &[fixture_sub(1_000, 64)], None);
        let source = write_temp(&root, "bank.resource", &bytes);
        let registry = Registry::new();
        let config = config_with_root(&root);
        let out = root.join("out");
        let value = extract_fsb5_audio(
            &registry,
            &config,
            &json!({"target": source.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .expect("extract");
        let findings = value["findings"].as_array().unwrap();
        let entries = &findings[1]["facts"]["entries"];
        assert_eq!(entries[0]["status"], "decoded-pcm");
        assert!(out.join("bank00_sub000.wav").is_file());
        assert!(out.join("manifest.json").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_extract_fsb5_output_dir_escape_is_refused() {
        let dir = scratch("fsb-escape");
        let outside = scratch("fsb-escape-outside");
        let bytes = fsb5_bank_bytes(2, &[fixture_sub(10, 32)], None);
        let source = write_temp(&dir, "bank.resource", &bytes);
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let result = extract_fsb5_audio(
            &registry,
            &config,
            &json!({
                "target": source.display().to_string(),
                "output_dir": outside.join("loot").display().to_string(),
            }),
        );
        assert!(result.is_err());
        assert!(!outside.join("loot").exists());
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn validation_vgmstream_fake_decoder_is_located_and_run() {
        let dir = scratch("vgm-fake");
        let version_dir = dir.join("vgmstream-r0000");
        std::fs::create_dir_all(&version_dir).unwrap();
        let cli = version_dir.join("vgmstream-cli");
        let script = "#!/bin/sh\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\nprintf 'FAKEWAV' > \"$out\"\nexit 0\n";
        std::fs::write(&cli, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let located = locate_vgmstream_cli(&dir).expect("locate");
        assert_eq!(located, cli);
        let bank = write_temp(&dir, "bank.fsb", b"FSB5 fake");
        let decoded_path = dir.join("out.wav");
        let bytes = vgmstream_decode(&located, &bank, 0, &decoded_path).expect("decode");
        assert_eq!(bytes, b"FAKEWAV");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- CRI fixtures ----

    /// A minimal @UTF table builder: all columns are
    /// per-row; strings and data blobs supplied by the
    /// caller.
    fn utf_table(
        name: &str,
        columns: &[(&str, u8)],
        rows: &[Vec<UtfFixtureCell>],
        data_blobs: &[&[u8]],
    ) -> Vec<u8> {
        // String section: \0 + table name + column names
        // + string cell values (collected in row order).
        let mut strings: Vec<u8> = vec![0];
        let mut string_offsets: std::collections::HashMap<String, u32> =
            std::collections::HashMap::new();
        let mut intern = |text: &str, strings: &mut Vec<u8>| -> u32 {
            if let Some(offset) = string_offsets.get(text) {
                return *offset;
            }
            let offset = strings.len() as u32;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            string_offsets.insert(text.to_string(), offset);
            offset
        };
        let table_name_offset = intern(name, &mut strings);
        let mut column_name_offsets: Vec<u32> = Vec::new();
        for (column_name, _) in columns {
            column_name_offsets.push(intern(column_name, &mut strings));
        }
        // Data section layout first (offsets depend only
        // on blob sizes).
        let mut data_offsets: Vec<u32> = Vec::new();
        let mut data_section: Vec<u8> = Vec::new();
        for blob in data_blobs {
            data_offsets.push(data_section.len() as u32);
            data_section.extend_from_slice(blob);
        }
        // Row width + encoded rows (string cells need
        // their offsets interned before encoding).
        let sizes: Vec<usize> = columns
            .iter()
            .map(|(_, kind)| utf_value_size(*kind).unwrap())
            .collect();
        let row_width: usize = sizes.iter().sum();
        let mut encoded_rows: Vec<u8> = Vec::new();
        let mut blob_cursor = 0usize;
        for row in rows {
            assert_eq!(row.len(), columns.len());
            for (cell, kind) in row.iter().zip(columns.iter().map(|(_, kind)| kind)) {
                match (cell, kind) {
                    (UtfFixtureCell::UInt(value), 0) => encoded_rows.push(*value as u8),
                    (UtfFixtureCell::UInt(value), 2) => {
                        encoded_rows.extend_from_slice(&(*value as u16).to_be_bytes())
                    }
                    (UtfFixtureCell::UInt(value), 4) => {
                        encoded_rows.extend_from_slice(&(*value as u32).to_be_bytes())
                    }
                    (UtfFixtureCell::Str(text), 10) => {
                        let offset = intern(text, &mut strings);
                        encoded_rows.extend_from_slice(&offset.to_be_bytes());
                    }
                    (UtfFixtureCell::Blob(size), 11) => {
                        let offset = data_offsets[blob_cursor];
                        blob_cursor += 1;
                        encoded_rows.extend_from_slice(&offset.to_be_bytes());
                        encoded_rows.extend_from_slice(&(*size as u32).to_be_bytes());
                    }
                    _ => panic!("fixture cell/kind mismatch"),
                }
            }
        }
        let schema_size = columns.len() * 5;
        let rows_offset = 0x20 + schema_size;
        let strings_offset = rows_offset + encoded_rows.len();
        let data_offset = strings_offset + strings.len();
        let total = data_offset + data_section.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"@UTF");
        out.extend_from_slice(&((total - 8) as u32).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&((rows_offset - 8) as u16).to_be_bytes());
        out.extend_from_slice(&((strings_offset - 8) as u32).to_be_bytes());
        out.extend_from_slice(&((data_offset - 8) as u32).to_be_bytes());
        out.extend_from_slice(&table_name_offset.to_be_bytes());
        out.extend_from_slice(&(columns.len() as u16).to_be_bytes());
        out.extend_from_slice(&(row_width as u16).to_be_bytes());
        out.extend_from_slice(&(rows.len() as u32).to_be_bytes());
        assert_eq!(out.len(), 0x20);
        for ((_, kind), name_offset) in columns.iter().zip(column_name_offsets.iter()) {
            out.push(0x50 | kind); // NAME + ROW flags
            out.extend_from_slice(&name_offset.to_be_bytes());
        }
        out.extend_from_slice(&encoded_rows);
        out.extend_from_slice(&strings);
        out.extend_from_slice(&data_section);
        assert_eq!(out.len(), total);
        out
    }

    enum UtfFixtureCell {
        Blob(usize),
        Str(String),
        UInt(u64),
    }

    fn afs2_fixture(streams: &[&[u8]]) -> Vec<u8> {
        let count = streams.len();
        let ids_size = count * 2;
        let offsets_size = (count + 1) * 4;
        let first_offset = 16 + ids_size + offsets_size;
        let mut offsets: Vec<u32> = Vec::new();
        let mut cursor = first_offset;
        for stream in streams {
            offsets.push(cursor as u32);
            cursor += stream.len();
            while !cursor.is_multiple_of(32) {
                cursor += 1;
            }
        }
        offsets.push((cursor) as u32);
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"AFS2");
        out.push(0);
        out.push(4); // offset size
        out.extend_from_slice(&2u16.to_le_bytes()); // wave-id alignment
        out.extend_from_slice(&(count as u32).to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes()); // offset alignment
        out.extend_from_slice(&0u16.to_le_bytes()); // subkey
        for index in 0..count {
            out.extend_from_slice(&(index as u16).to_le_bytes());
        }
        for offset in &offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        for (index, stream) in streams.iter().enumerate() {
            while out.len() < offsets[index] as usize {
                out.push(0);
            }
            out.extend_from_slice(stream);
        }
        out
    }

    fn acb_fixture() -> Vec<u8> {
        let hca_a = {
            let mut bytes = b"HCA\0".to_vec();
            bytes.extend_from_slice(&[0u8; 60]);
            bytes
        };
        let hca_b = {
            let mut bytes = b"HCA\0".to_vec();
            bytes.extend_from_slice(&[1u8; 28]);
            bytes
        };
        let afs2 = afs2_fixture(&[&hca_a, &hca_b]);
        let cue_names = utf_table(
            "CueName",
            &[("CueName", 10), ("CueIndex", 2)],
            &[
                vec![
                    UtfFixtureCell::Str("bgm_one".into()),
                    UtfFixtureCell::UInt(0),
                ],
                vec![
                    UtfFixtureCell::Str("se_two".into()),
                    UtfFixtureCell::UInt(1),
                ],
            ],
            &[],
        );
        let waveforms = utf_table(
            "Waveform",
            &[
                ("MemoryAwbId", 2),
                ("EncodeType", 0),
                ("Streaming", 0),
                ("NumChannels", 0),
                ("LoopFlag", 0),
                ("SamplingRate", 4),
                ("NumSamples", 4),
                ("StreamAwbId", 2),
            ],
            &[
                vec![
                    UtfFixtureCell::UInt(0),
                    UtfFixtureCell::UInt(2),
                    UtfFixtureCell::UInt(0),
                    UtfFixtureCell::UInt(2),
                    UtfFixtureCell::UInt(0),
                    UtfFixtureCell::UInt(44_100),
                    UtfFixtureCell::UInt(22_050),
                    UtfFixtureCell::UInt(0),
                ],
                vec![
                    UtfFixtureCell::UInt(1),
                    UtfFixtureCell::UInt(2),
                    UtfFixtureCell::UInt(0),
                    UtfFixtureCell::UInt(1),
                    UtfFixtureCell::UInt(1),
                    UtfFixtureCell::UInt(48_000),
                    UtfFixtureCell::UInt(48_000),
                    UtfFixtureCell::UInt(1),
                ],
            ],
            &[],
        );
        utf_table(
            "Header",
            &[
                ("Name", 10),
                ("CueNameTable", 11),
                ("WaveformTable", 11),
                ("AwbFile", 11),
            ],
            &[vec![
                UtfFixtureCell::Str("TestAcb".into()),
                UtfFixtureCell::Blob(cue_names.len()),
                UtfFixtureCell::Blob(waveforms.len()),
                UtfFixtureCell::Blob(afs2.len()),
            ]],
            &[&cue_names, &waveforms, &afs2],
        )
    }

    #[test]
    fn validation_cri_acb_census_facts() {
        let bytes = acb_fixture();
        let parsed = load_acb(&bytes).expect("load acb");
        assert_eq!(parsed.acb_name.as_deref(), Some("TestAcb"));
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.entries[0].id, 0);
        assert_eq!(afs2_entry_kind(&bytes, &parsed.entries[0]), "hca");
        assert_eq!(afs2_entry_kind(&bytes, &parsed.entries[1]), "hca");
        assert_eq!(parsed.cue_names.len(), 2);
        assert_eq!(parsed.cue_names[0]["name"], "bgm_one");
        assert_eq!(parsed.cue_names[1]["cue_index"], 1);
        assert_eq!(parsed.waveforms.len(), 2);
        assert_eq!(parsed.waveforms[1]["LoopFlag"], 1);
        assert_eq!(parsed.waveforms[0]["SamplingRate"], 44_100);
        let paired = waveform_for_entry(&parsed, &parsed.entries[1]).expect("pair");
        assert_eq!(paired["NumSamples"], 48_000);
    }

    #[test]
    fn adversarial_cri_bad_magic_is_refused() {
        assert!(load_acb(b"NOPE not an acb").is_err());
    }

    #[test]
    fn adversarial_cri_afs2_count_lies_past_eof() {
        let mut bytes = acb_fixture();
        // Find the AFS2 blob and inflate its entry count.
        let at = bytes
            .windows(4)
            .position(|window| window == b"AFS2")
            .unwrap();
        bytes[at + 8..at + 12].copy_from_slice(&99_999u32.to_le_bytes());
        assert!(load_acb(&bytes).is_err());
    }

    // ---- RPG Maker MV ----

    const TEST_KEY_HEX: &str = "00112233445566778899aabbccddeeff";

    fn mv_encrypt(plain: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"RPGMV\0\0\0\0\x03\x01\x01\x01\x01\x01\x01");
        assert_eq!(out.len(), 16);
        let mut body = plain.to_vec();
        for (index, byte) in body.iter_mut().take(16).enumerate() {
            *byte ^= key[index];
        }
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn validation_mv_encrypt_decrypt_roundtrip() {
        let key = mv_key_from_hex(TEST_KEY_HEX).expect("key");
        let mut plain = b"OggS".to_vec();
        plain.extend_from_slice(&[7u8; 500]);
        let encrypted = mv_encrypt(&plain, &key);
        let decrypted = mv_decrypt(&encrypted, &key).expect("decrypt");
        assert_eq!(decrypted, plain);
    }

    #[test]
    fn adversarial_mv_bad_header_and_bad_key() {
        let key = mv_key_from_hex(TEST_KEY_HEX).expect("key");
        assert!(mv_decrypt(b"OggS without the fake header........", &key).is_none());
        assert!(mv_key_from_hex("00112233").is_none());
        assert!(mv_key_from_hex("zz112233445566778899aabbccddeeff").is_none());
    }

    #[test]
    fn validation_mv_handler_extracts_verified_ogg() {
        let dir = scratch("mv-handler");
        let www = dir.join("www");
        std::fs::create_dir_all(www.join("data")).unwrap();
        std::fs::create_dir_all(www.join("audio/bgm")).unwrap();
        std::fs::write(
            www.join("data/System.json"),
            format!("{{\"encryptionKey\":\"{TEST_KEY_HEX}\",\"hasEncryptedAudio\":true}}"),
        )
        .unwrap();
        let key = mv_key_from_hex(TEST_KEY_HEX).unwrap();
        let mut plain = b"OggS".to_vec();
        plain.extend_from_slice(&[3u8; 200]);
        std::fs::write(www.join("audio/bgm/theme.rpgmvo"), mv_encrypt(&plain, &key)).unwrap();
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let out = dir.join("out");
        let value = extract_rpgmaker_mv_audio(
            &registry,
            &config,
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .expect("extract");
        let findings = value["findings"].as_array().unwrap();
        let entries = &findings[1]["facts"]["entries"];
        assert_eq!(entries[0]["status"], "verified");
        let written = std::fs::read(out.join("audio/bgm/theme.ogg")).unwrap();
        assert_eq!(written, plain);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_mz_handler_extracts_verified_ogg_underscore() {
        // MZ naming: System.json at the game root (no
        // www) and audio as theme.ogg_ — the real
        // extension plus a trailing underscore. The byte
        // format is identical to .rpgmvo.
        let dir = scratch("mz-handler-underscore");
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::fs::create_dir_all(dir.join("audio/bgm")).unwrap();
        std::fs::write(
            dir.join("data/System.json"),
            format!("{{\"encryptionKey\":\"{TEST_KEY_HEX}\",\"hasEncryptedAudio\":true}}"),
        )
        .unwrap();
        let key = mv_key_from_hex(TEST_KEY_HEX).unwrap();
        let mut plain = b"OggS".to_vec();
        plain.extend_from_slice(&[5u8; 200]);
        std::fs::write(dir.join("audio/bgm/theme.ogg_"), mv_encrypt(&plain, &key)).unwrap();
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let out = dir.join("out");
        let value = extract_rpgmaker_mv_audio(
            &registry,
            &config,
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .expect("extract");
        let findings = value["findings"].as_array().unwrap();
        let entries = &findings[1]["facts"]["entries"];
        assert_eq!(entries[0]["status"], "verified");
        let written = std::fs::read(out.join("audio/bgm/theme.ogg")).unwrap();
        assert_eq!(written, plain);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_mv_audio_unverified_payload_is_refused() {
        // The documented contract (skill
        // extract-fathom-rpgmaker): only verified
        // payloads are written; an entry whose decrypted
        // bytes fail the container-magic check is
        // recorded, never written. This plants the C12
        // shape: the entry decrypts under the
        // System.json key but carries no OggS magic —
        // 53 payload bytes, the exact size the live
        // run of record wrote as decrypted_unverified.
        let dir = scratch("mv-audio-unverified");
        let www = dir.join("www");
        std::fs::create_dir_all(www.join("data")).unwrap();
        std::fs::create_dir_all(www.join("audio/bgm")).unwrap();
        std::fs::write(
            www.join("data/System.json"),
            format!("{{\"encryptionKey\":\"{TEST_KEY_HEX}\",\"hasEncryptedAudio\":true}}"),
        )
        .unwrap();
        let key = mv_key_from_hex(TEST_KEY_HEX).unwrap();
        let mut plain = b"ND\"4".to_vec();
        plain.extend_from_slice(&[
            0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ]);
        plain.extend_from_slice(&[0x11u8; 37]);
        assert_eq!(plain.len(), 53);
        assert!(!plain.starts_with(b"OggS"));
        std::fs::write(www.join("audio/bgm/theme.rpgmvo"), mv_encrypt(&plain, &key)).unwrap();
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let out = dir.join("out");
        let value = extract_rpgmaker_mv_audio(
            &registry,
            &config,
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .expect("extract");
        let findings = value["findings"].as_array().unwrap();
        assert_eq!(findings[0]["facts"]["bytes_written"].as_u64().unwrap(), 0);
        let entries = &findings[1]["facts"]["entries"];
        assert_eq!(entries[0]["status"], "decrypted_unverified");
        assert!(entries[0].get("artifact").is_none());
        // No payload file exists: the manifest in the
        // output directory is the only record.
        assert!(!out.join("audio/bgm/theme.ogg").exists());
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["totals"]["decrypted_unverified"].as_u64().unwrap(),
            1
        );
        assert_eq!(manifest["totals"]["verified"].as_u64().unwrap(), 0);
        assert_eq!(manifest["entries"][0]["status"], "decrypted_unverified");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_mv_audio_mixed_tree_writes_only_verified() {
        // A verified entry in the same tree as an
        // unverified one: the verified payload is
        // written byte-identical, the unverified one
        // is refused per file — never an abort of the
        // whole title.
        let dir = scratch("mv-audio-mixed");
        let www = dir.join("www");
        std::fs::create_dir_all(www.join("data")).unwrap();
        std::fs::create_dir_all(www.join("audio/bgm")).unwrap();
        std::fs::write(
            www.join("data/System.json"),
            format!("{{\"encryptionKey\":\"{TEST_KEY_HEX}\",\"hasEncryptedAudio\":true}}"),
        )
        .unwrap();
        let key = mv_key_from_hex(TEST_KEY_HEX).unwrap();
        let mut good = b"OggS".to_vec();
        good.extend_from_slice(&[9u8; 120]);
        std::fs::write(www.join("audio/bgm/good.rpgmvo"), mv_encrypt(&good, &key)).unwrap();
        let bad = vec![0x42u8; 64];
        std::fs::write(www.join("audio/bgm/bad.rpgmvm"), mv_encrypt(&bad, &key)).unwrap();
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let out = dir.join("out");
        let value = extract_rpgmaker_mv_audio(
            &registry,
            &config,
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .expect("extract");
        let findings = value["findings"].as_array().unwrap();
        assert_eq!(
            findings[0]["facts"]["bytes_written"].as_u64().unwrap(),
            good.len() as u64
        );
        let entries = findings[1]["facts"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let good_row = entries
            .iter()
            .find(|row| row["path"].as_str().unwrap().contains("good"))
            .unwrap();
        let bad_row = entries
            .iter()
            .find(|row| row["path"].as_str().unwrap().contains("bad"))
            .unwrap();
        assert_eq!(good_row["status"], "verified");
        assert_eq!(bad_row["status"], "decrypted_unverified");
        assert!(bad_row.get("artifact").is_none());
        assert_eq!(std::fs::read(out.join("audio/bgm/good.ogg")).unwrap(), good);
        assert!(!out.join("audio/bgm/bad.m4a").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- analyze_audio_file ----

    fn sine_wav_bytes(rate: u32, seconds: f64, frequency: f64, amplitude: f64) -> Vec<u8> {
        let frames = (rate as f64 * seconds) as usize;
        let mut pcm: Vec<u8> = Vec::with_capacity(frames * 2);
        for index in 0..frames {
            let phase = 2.0 * std::f64::consts::PI * frequency * index as f64 / rate as f64;
            let sample = (phase.sin() * amplitude * 32_767.0) as i16;
            pcm.extend_from_slice(&sample.to_le_bytes());
        }
        wrap_pcm_as_wav(&pcm, 1, 16, 1, rate)
    }

    #[test]
    fn validation_wav_measurements_match_known_sine() {
        let bytes = sine_wav_bytes(44_100, 1.0, 440.0, 0.5);
        let wav = parse_wav(&bytes).expect("wav");
        let measured = wav_measurements(&wav);
        let peak = measured["peak"].as_f64().unwrap();
        let rms = measured["rms"].as_f64().unwrap();
        assert!((peak - 0.5).abs() < 0.002, "peak {peak}");
        assert!((rms - 0.353_55).abs() < 0.002, "rms {rms}");
        let centroid = measured["spectral"]["spectral_centroid_hz"]
            .as_f64()
            .unwrap();
        assert!((centroid - 440.0).abs() < 15.0, "centroid {centroid}");
        assert_eq!(measured["silence_runs"].as_array().unwrap().len(), 0);
        assert!(measured["dc_offset"].as_f64().unwrap().abs() < 0.001);
    }

    #[test]
    fn validation_analyze_handler_reports_header_and_measurements() {
        let dir = scratch("analyze-handler");
        let path = write_temp(&dir, "tone.wav", &sine_wav_bytes(44_100, 0.5, 440.0, 0.5));
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let value = analyze_audio_file(
            &registry,
            &config,
            &json!({"target": path.display().to_string()}),
        )
        .expect("analyze");
        let findings = value["findings"].as_array().unwrap();
        assert_eq!(findings[0]["facts"]["codec"], "pcm");
        assert_eq!(findings[1]["kind"], "audio_measurements");
        assert_eq!(findings[1]["confidence"], "derived");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_analyze_truncated_wav_yields_no_measurements() {
        let bytes = sine_wav_bytes(44_100, 0.25, 440.0, 0.5);
        let truncated = &bytes[..30];
        assert!(parse_wav(truncated).is_none());
        let dir = scratch("analyze-trunc");
        let path = write_temp(&dir, "broken.wav", truncated);
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let value = analyze_audio_file(
            &registry,
            &config,
            &json!({"target": path.display().to_string()}),
        )
        .expect("analyze");
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "measurements")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_analyze_non_audio_has_no_codec() {
        let dir = scratch("analyze-non");
        let path = write_temp(&dir, "notes.txt", b"definitely not audio bytes at all");
        let registry = Registry::new();
        let config = config_with_root(&dir);
        let value = analyze_audio_file(
            &registry,
            &config,
            &json!({"target": path.display().to_string()}),
        )
        .expect("analyze");
        assert!(value["findings"][0]["facts"]["codec"].is_null());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- USM fixtures ----

    /// Build one USM chunk: FourCC + BE32 size +
    /// a 24-byte chunk header (payload offset byte
    /// 24, padding, channel, payload type) + payload
    /// + padding.
    fn usm_chunk(
        magic: &[u8; 4],
        channel: u8,
        payload_type: u8,
        payload: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        let size = 24 + payload.len() + padding;
        let mut out = Vec::new();
        out.extend_from_slice(magic);
        out.extend_from_slice(&(size as u32).to_be_bytes());
        out.push(0); // skipped byte
        out.push(24); // payload offset byte
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.push(channel);
        out.extend_from_slice(&[0, 0]);
        out.push(payload_type);
        out.extend_from_slice(&0u32.to_be_bytes()); // frame time
        out.extend_from_slice(&3000u32.to_be_bytes()); // frame rate x100
        out.extend_from_slice(&[0; 8]);
        assert_eq!(out.len(), 32);
        out.extend_from_slice(payload);
        out.extend(std::iter::repeat(0u8).take(padding));
        out
    }

    fn usm_fixture() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(usm_chunk(b"CRID", 0, 1, &[0; 16], 0));
        // One video data packet carrying the VP9
        // keyframe sync inside IVF-style framing,
        // and one without any padding.
        let mut packet = vec![0u8; 44];
        packet[40] = 0x82;
        packet[41] = 0x49;
        packet[42] = 0x83;
        packet[43] = 0x42;
        bytes.extend(usm_chunk(b"@SFV", 0, 0, &packet, 3));
        bytes.extend(usm_chunk(b"@SFV", 0, 0, &[1, 2, 3, 4], 0));
        bytes
    }

    #[test]
    fn validation_usm_chunk_walk_counts_packets() {
        let parsed = parse_usm(&usm_fixture()).expect("parse");
        assert!(parsed.walk_complete);
        assert_eq!(parsed.chunk_count, 3);
        assert_eq!(parsed.streams.len(), 1);
        let stream = &parsed.streams[0];
        assert_eq!(stream.kind, "video");
        assert_eq!(stream.packets, 2);
        assert_eq!(stream.payload_bytes, 48);
        // No header table in the fixture: the codec
        // stays unknown and the magic check abstains.
        assert!(stream.codec.is_none());
        assert_eq!(usm_payload_magic(stream), None);
    }

    #[test]
    fn adversarial_usm_bad_magic_is_refused() {
        assert!(parse_usm(b"NOPE........").is_err());
        assert!(parse_usm(b"CRI").is_err());
    }

    #[test]
    fn validation_usm_demux_writes_packets_verbatim() {
        let dir = scratch("usm-demux");
        let target = write_temp(&dir, "fixture.usm", &usm_fixture());
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let config = config_with_root(&dir);
        let value = demux_cri_usm(
            &Registry::new(),
            &config,
            &json!({"target": target.to_string_lossy(), "output_dir": out.to_string_lossy()}),
        )
        .expect("demux");
        let written = std::fs::read(out.join("stream_video_0.bin")).expect("stream file");
        assert_eq!(written.len(), 48);
        assert_eq!(&written[40..44], &[0x82, 0x49, 0x83, 0x42]);
        assert_eq!(&written[44..48], &[1, 2, 3, 4]);
        assert!(value["findings"][0]["facts"]["streams"] == json!(1));
        std::fs::remove_dir_all(&dir).ok();
    }
    /// IVF stream header of the cal-box calibration encode
    /// (128x128, VP9 profile 0), verbatim from the seat
    /// calibration set.
    const VP9_BOX_HEADER_HEX: &str =
        concat!("444b494600002000565039308000800018000000010000000300000000000000",);
    /// cal-box frame 0: a 68-byte single-tile keyframe.
    const VP9_BOX_FRAME_HEX: &str = concat!(
        "824983420007f007f60038241c1842000030600000673fffff59af1147f35655be7ffffb69afb5dbd9fffed52aee8563ff29",
        "7fffff9c9f27fffdc0f0e1ba59c9419d6200",
    );
    /// IVF stream header of the cal-b calibration encode
    /// (568x320, VP9 profile 0).
    const VP9_WIDE_HEADER_HEX: &str =
        concat!("444b494600002000565039303802400118000000010000000c00000000000000",);
    /// cal-b frame 0: a 9,886-byte keyframe with two tile
    /// columns and conformant stored tile_size prefixes
    /// (derived sizes [2441, 7203] when stripped).
    const VP9_WIDE_FRAME_HEX: &str = concat!(
        "8249834200237013f60838241c185c1006e06fc5fd9f97e3ff9ff677bf6bf1fe4ffbadaeed5fef7e4fd5fe47c9f4df17f27c",
        "af53fb3fe63f37eaff33e1eccf95fa3f37e8ff43f17e7da0f91fa3e4fe4fc7f9fc212b2f9ef7e7faeff9ffa8f69ef79cabab",
        "fb4f5dd77d4757e69ae97d9bd8fbaf5dedfdd7f4a7aef7bfa5f57dd1a83d8fbdf69ec7dd748f7bf9ffce7b7ddda9babff8f7",
        "b4f6ffb97aef7bd3bda4aef81ea3d77b4f51edfd47f39ed5b23f53e93a67adf5deafa7fd16eebb664fd62bdfc326a38070fe",
        "08d03af7e4f2df7bdcb969e13c3509fdedfe7f0cec7f3fb37c0ed3c355548b63402c9dd48000000009897fc80837f86a4351",
        "ee82c9be338c9a25c72bb2b8ccf4bf1dfaff3b363d06a086ea852b4518ab63ce4e052759e36867733c8ad939cc726df98acc",
        "e14ff486e0f65029414d7cdc71a6858bfdceafd6af8c7a93d930e73d8958792bf6fea79fb59f583a3971c39abb0083ffb508",
        "fc9958fef8ca480316b005aa5aea6d340c46a2dda34313d03669f1eee7fa891338e6801507ca880518d8c0f1df99e9d40151",
        "e8811602932ba784dda6b4494e885101dbbbffc2dcfff36695a89a80c7fe35a351d38cc91b5aadf71d780950e59d19994188",
        "8d66eee28f5d4236a0b8b0714b86db3e6599b5cfcf782218bed6be9b94112666596a794162f812a5f3692c1c9a412c46dbb2",
        "8adad5ca5e94dff481ae7628cad330547fc9cdda960c75d44518c9de947cdfb5d3aff996de5c91a474cfea1d2090dbd5ec26",
        "50b4e9496c4da35557c33243d00e3912b254cfa253dc9188453cec5ffd72ddaffe32d580c50b7ab5551eff251b9831eb4d2c",
        "4da04800ab7814e2a36d157bd6dbd4e69a31f367ce63bda2be615ff48f92e07a8cb6c30d9edc8949825f0839666b696bfa03",
        "be8546b806ba125fc555e2a81ddeb94eda37429c99c72fb862448c5c2bca4d89e33ef393c89785605f907df5575d7f68c72c",
        "4746f4c79046dff8d5457fbe01ed57a11e7c3c652ebc51894aabde1d0bf896d4ab4d8bbdaaaea1e2a6891da9e34a12067666",
        "2634d3702b189d21438185de765e470f8440e69e9557dbc5ace405f8341bb48988154e237cffa5ee21d69d0bb68de60738d9",
        "a1f6197f624a64daff69635c4a9c6e6e01af2858ec13ffb5ae5f209fee739d324c310af4cba21b8468cc794758c1c2ef59f1",
        "a884ace15d7a33983c250be372a452dcc39d51647dfccd33086e352237f1fba261aef813e5ad16b8e789625081cb0d167c2e",
        "3746696e31ad5be1e08a3ddc88a91f093c948b0a841ea2a34badebf5d13c039a98d208e73b2f2be1313413dbbe8365e40b24",
        "3e7886b7b2dad1dc6b4d7d584010c9e4d813c3b622253f01837cb5a1d3ca43e94b20fb05a09b139d23a0bf8bb5a6e6250b52",
        "e6045a25b938a507201150d26a4670334e57140363bbdb04ed9cb8d02c2a9673068cdd0110dcc65eeb54c6a0c93f290fbc1b",
        "b458974b03f4cf87ff38386ecec788215cf29e8848cff15393e2d19127785aad7c7e2e86351ad8445de4d2c6583d3922c6c3",
        "52b07ffc70559ed1a3d2e6a2d9791611e5ac23935668eab6f3bdf7d890552e0bef9d0b7796d82ad948182a5cff9659f3ea6a",
        "f75a52c986ca73073bdd1607d78d5409d7906f1fa03d7de685c3c41b8103b03ceaff2727752fc22b59edb2b883fcc356f890",
        "8667763276cc0e102f59e0dcc44400a24ec5629c31924618f256dc29eabb234b5cb8b31798c18ca1f161321ba01751f1af4c",
        "45c1143287df36372989cc0d0e253908f731d5b6dacded78b3b0856b3c576e7d5d16fbab81f985183452f3d5527d26469423",
        "b345efd44c1c04552d38c7eff5dc8f6c1cba71f9f24ad2204f28f09a9d9ee2d9847db55ab360b250b43dc93776543adb3fca",
        "28205d6f4f45046b54bd09f7f761f37d9ddd5fede5e7f6e1db6ee3f283e541c8195fb22cef4373177ca0364d3b7b2e192d3c",
        "ea503e887eb81a08527fff3f112a5510f59d2d99659506d26d8ac9178d858e00f59fe6a7200f88109e984bdcfcd014b35fd6",
        "bf5534f454e84b57a84a95202937ea23027e0090bd2a3098c93b5b6330655d1dad5d0a95657abdc2df838b6d962fb591877a",
        "95950e4ba362715bec6f6d403ba77b3dff285560ea6f04919bba2557f69290e642afcd1ca5fd197ad71824094d8dc775b023",
        "0c4ac06dec817d37e3c47aa3fa388ab1c9f6036d7aebbd87c3676d8fc016e697506d3d3ab532ed755d38facd6d8a4f031bd3",
        "47f6282b010811a67f025885b7a19cf32fe83f3ac37ee2f8dde5d708b716b1cbedbdc94d6e2fda4bb4dc4e1d641c9a5c2bef",
        "50ff50f3fea0987c55e30bfd98c411850534646af59cf5226f89ba3e723942a7606d5654fa687265e929e76a64cda3bc7d1b",
        "903fe7fe27ef3634c27e533ce3fe02df6abb4c5aa340155c3668af90cac7a466970885ad7a69835bb4daa7d3922cf5f57bf3",
        "39a501adc6ab115205641500d6b3489ac28b37803a1617d38ce8d7540dd1082cf36c7aade310e0e5ed16883b90875a32f80c",
        "4fda00a194720decca3f3e60531966b7407dabb252e3ec30c66eb4aad36f8d05a4274fdd89f1c1726c980318bbe89c712338",
        "a7a6f2e2cfa3b8bd7610b372d6abc43db300d754e42da0892a956f264359f1fc3e6291ba3fafaadee9907cd055fc904717d7",
        "addae57a75f7bce59156495281079ed65705142a2a8da33c3a5cbcd813f6e187310798dd7bba5babffc5a0adfa9dac71ecb8",
        "1cfcddb711545bdbe73705a78dae4ae6a4d9e1abfc35e328a15e8eab3a7ede1d032d1959fb98169792b1b5f9727225316007",
        "53a64e21113266b3fc8e779999d1eecceaf6948cb0e3ec1098aef1d5c206d735a269357590fa3fdac8e39c0a561d0a1eafa6",
        "6c87d7308add3e711f058da03c38502e2e2e781d83180473383b41cbc97bba1cebfa4eaf002eb31cbefeba57badc43d0ff66",
        "fb0908e1e52b274025aaedf995eeb795038258abaf8d6757d6e120bbac55c5d267d4d7200290476b25397d1629779034e62d",
        "c5ba14a4d7064c540241b6b53bfd7a18f34fe864edf6d99eb5a49966010c584f38c6513f578f11493779674f60329236ea61",
        "c8ac07fe4779b8c76d8faf52b7060fc8a707a23d9389038b091efd21f66303ca8f91bc8b1319af153494e92b6ec160b1fccb",
        "6c1ec0dc699f1434e0b2bb10d645ea497d67baa1ba973d243a41fa56f1063981abb77617b564d9664434279155b57348de44",
        "43b11381a61b8143bd1d00b6ee38d970655c16902d2d829af62bad58c5d79acf468b22a2c71d12f0edb1489fa07f4392ceae",
        "7fb9c0293a732ef2d664300e6ad2193705d9933b66ed2a6ea90ad24f50f01be0455d185ca8ac9b87b9e96a43ce6f08d89786",
        "94d3b0237f3bf2980ecc4e365182d66bb677ad854bc21cf6e4cffdf1d4a7ac3a5373b665a71f4d99119959ddd0f8896e3808",
        "9aafe33416039ad81bd2f893b21ff7c5762b14b70fe9afe821b169b1ed591f0bd9d318d1cd0a0962c3c0967e7b2a8d317781",
        "e29add56a938702710704d8231608807e646445de84a8e3887c07bf7e8946d9ab8484620fbf0bb675990053c91111c1e0e77",
        "7b020b28f93bf79f8d4e941a1cf85f571528cdcc87d9bbd1da94eb52da5e92a59c17fa6d4d89a076cfa9d7e1ba837cc1fba0",
        "21c07be968313e8b6ae4bf43d7f0cf6169072e2aa4ed9581d1497dd9020cb5bf411ddc66ca1d0e586dd8786b613621ce3077",
        "224f1ba399bb1c9fddd9d64a04e7d46517dfe9a978bea274bf5f664199ae33f2e078e3ffff5d747bd135f47de7dfffe3bb04",
        "bfffb48cbfe74b59dddccdcae88312a9e349f528f252090d5ffc43479e46a9fdf0a978f8b496c4cd6629be3af04f9003b5b4",
        "aacae4bed0a4b31d64ed660b67bcdc29df16bd22dbd3c3791e642fe2e834af45cf3d74fe6206ef0005b7f6db4a1de78391e1",
        "b9e726c312acaff511dd97872cb0ee06eaeccbd7dc6b00cc4490c82d4728ef3aee036cacff32ff693c9eff92ba8d0a3bc5fb",
        "9bf196dc6ba9022ac31a7a8f51f385aecb16e79fa0452f10565ecfe975cb3cf9f5c63b9e7d795b3aff22cb4eafee04aa6b9e",
        "1c66499525a6cacaf6df6e60d35cec1d1ea553b9ff243b445764e245d367f047edfbb13e4ef232b198bb5b33b52facfb2bce",
        "84e5dcccf3048b446be4475b742fbab683f8e4d29f6b0032beeec024c9c176d326e7e61888e826c8895abbb9e278bfd2c96f",
        "d6e7ac6de3d30bec32fab2865676428b103bbe529b398e2314c0fd51433edb085b68c087af2ed1161403c754e262c602e423",
        "4ebdc0250bf0282f71e6727374fcffd95b5a5397ff819031a6f99dfb306a819b3e7bf8458e51bd84d499fdcd313765c7ae51",
        "67aa511f0dbc6089ff05704640a09245655dcb7b9f65223e7cc858a9c3e390a1b14de7bd70013b8f31ac587bed896085f262",
        "3dc6f1cefae2aeeac7378d15fc5c819d1a8d2ea40085e90d192ee28ffde6c87ec27ffd5b48536f8e8a402311ddbca45ccb52",
        "fffd22cf95551f30d500ef90983c7238f6c878a1a71c21ee3f10ddfb281001a5def7c168083381e7ee7ffe666a6d22b81f16",
        "7bc3374cc27e787ad99ebcd1474adeaefccdd888c7e71d2983dd411d21940472fe210c3f56277850a5b57883a810bc1da437",
        "22d810c40d3626b7ffb6c063615b4b48bd23e491ba67f5ace248e12bd0485efc064ea3cdce5b5e2546981cf0d4aa92bea225",
        "232fa06dbfe6c5e0a08be77222f3559e37e0be46c1a284b2e6655652fbf521286477dc4acbe74c376a26d1e148aeb2a65377",
        "c7960508d35fdaa980c2f1c24209e9914604d1102e7de6065843aa900adbee759ba71457197fff879dc0032401fc051c6583",
        "92d4bbedbe6f1a5bc43f324567c1e10a6a92f0d9af57def0f0f920434b871c45eeb11462ea5aa07cf9367734e2f4736d128a",
        "8c3f833080111a457aae7587005aa59f5cf0e7c6723e6865f1ba3a62eb90f9397553d73aa29ca31d5de73dc1286030fc918b",
        "26f158871a202c5219c1f45c0714e4d7afd2004e9cba896939e0553b7823cd7aee09455be166094473b039280b8707d8f855",
        "ed530e85b134db961b8ba3bf9bd2687a05e09d3f4781a5e12fe1e9d0c00603892366974136b12059784ef13fefe0c58eada1",
        "04d01da0b7b9ac124dae2d8d34e9d9177da85b98f241ab2a96c67b91fcebfdbba7793a321376db07c6a886bdcb5f203680dd",
        "b23f9a353010f6c94dcd0f6353d98652d621c44886f91aa37f014fe2471dffbb0304a3a320a59668ad49be772da41f6e41f9",
        "82a1addabf42bce29eab7f6b66f30840d2996f69cf06fd8f689df147ed0ccf66d0f493df0b7af6b146df807651e41a1e66d2",
        "6cd69f3701ed43ececb75bbe670a4d9c1f0cb8aeb94bdd779c4e789e3928a5629a30f2003201b4004ae25dd5094989bfb0ea",
        "b0463d39e5eae9fc8930c2e014dbe7d05e2526c87f994125367894a01b64277c1bfa93bbd90585d200869c34d5dbf6807317",
        "bd182c80d9f57bc7d9c5b43c48aaad3147665ed548309de45865e1a1eb5c64ea0b1c0d68a58e66d187bf1801547fd59c1077",
        "a61e19779d965ddaf17feefdfb086d2f9fc6b50bcc707e5c73ed49884e924d3ffc6cafe16be1fecf0d1d3583c191b4572f1b",
        "3cfdd06fd4b7c476e75189fba7ef4d0b80896f896156fab7260513536df1db011bb5cfe8c104e793255bc55084bcf3bed7da",
        "0a8f5af2c55bdabbe4a30a4802b660b2844db5219de0033bf2c9ef34d9bf19e7bff29f92a5b96f319cdec5c7554aa1c2dd79",
        "35bbad5c4f7bdca1024d49ab2f3082a9bff1152070e60504c6bb7141aca460c98d29479771e06f192454df8e0e11c6d69408",
        "4b978d970e7adda29d5043415795325d9cd9cf292e8341a42324205e49016f43af40a93b98f48de67027a13b2adc272bff07",
        "3bf80751501cb6ae35d38e74ce66bfd95b83446a942d40fbbcb72eee0a84187026957de47842cb25a9aa9a7b06131971f86f",
        "7ea75ec14cb89ddac5ad809379b6ff5d49b57171610e64661316c3588f883e0dd2cd24da7a9e22d56047dd9c4e6d6f114674",
        "e62d36a30e647ffbf146a6d7fdc6b5efeac11184b6bf8703f2f4371c4a07767196b8dcccd5de84187be261c34817ff04d5b1",
        "eac48e2b7930036be7e7122c6e431f1a65a1c711795050caf725bf99e633180bf48aa5256eea00efb3606a6a27a839b3528a",
        "738eff9489e503b6c30a591a3e23d8c331cdd65a16204ccd7c5956e2f7c4e8d58a70cc167904b3cbd903d721b37353b7b97b",
        "8102c90385648e7cfc1ed9d67b6377526fe9623e894f5c475dad037880fc8b2cce2f1cbc364f311508c40ac5775321819494",
        "03a984ea2cec26e26b605deceded2912e83869a26a5140f00afe62cd89bd983fdaffffb9b10cf6b58b5cfe10a2b3406c4eed",
        "028fa25430449377477c94908c7d2f95501b27e0a89515629fc659f1c87bca77d75159cb4e98b3dbecc4483e4b9f0260a5fb",
        "28744f2d2cc00f11e12d0332309428812eb64f6cafba059e268cfc519c091a47ec25fe730cd2d7c8af1fe7ef933461101373",
        "cd45d4705140fbbb0460a9afdbd61b6cc0e97645a6d895e7c5ccdb7290831f9dec43abd20f39c3029693535299e794cab5fa",
        "4a0ceb761fc15e6388be6e889ffedc5945ae4603ff905d22a6fd4ba98f3fcd450a22c52be021ba9497f05a98239dcaf7f8a2",
        "d977b723ca9adaa72c1a9b68a90856f53600d22a940c796eeddac6dcb4a070d0419eefd0a36cfda8473e3d82cf367cd2c56e",
        "c266c42612f6742ffe18c1c9505e328976cd366ea3561ed511c98aad9844262e29b0f8fd61742451cef791acef25ef84532f",
        "0645ad1d410e17e95a996d477f971f0de3673ce9729a8d0672c6b4c42f497784779a3c7182fbf05187c897d0b0f726343be8",
        "a32d01dfc14596e3d36ae0062d2600e915de7b9b14a5281216312b357e0455ceb4a026ee928c9f7c39ca2b4b67c7db464baa",
        "bf3bb148d30195979cbd84ab3fed8c5819b552581dfd3965afec2f82614718e85d91a449795af1302efd9909748b1169b250",
        "b86382f81e0f40d722a81015791d23e480da7e2a2735fc75275ac324bc2ed59c555cd4a477be155eb8c51b96f1fe89f4a085",
        "e76afa2e7f662e98afcc296c60f5e798e6cd49cb42c64cb06db60c74008f5be0297f5aced7c9949864a3ad7d32ab654f32ee",
        "54f12fc6246f11bbb9f9266ce5239ed0b16d143a72934fa2d1025131029f953168d7a70bf404b75203ecc7cd852a109b763c",
        "bbee92a7ad21368401399011bd1fdf9d2ee4f57147085f6a1d0db7c0aadc4c4919262775b7b3eb34a1241f4df78bfe3280f5",
        "6e77aab39fac2e0dcb86201724c4352767093efec60bcd3f23915380d9317fe29fd6cda51d1790c69a96621c15b83b915ee6",
        "062e5ad1ecf16820ccdb6ac1982aab909d3536ced97350093620b55b4f2bffdb45d4599a58ecc709744d164177a28f8e3016",
        "f196de58e9171aff824dbc51059ff3b7044ad4c65e78e27ad66d3f4b8d248be43e7a6dbeb276adb3b731b4b6eaeea1aaebc1",
        "1a43147004052d9b813481d6bbe127e11e411faec35b9fb3ab7af6d5a599d7519f47803223a998c4b56cc1a955ee2ae0847a",
        "91fee10abedc13de6fff80d5d71dfbfd43669c0e28fd98eed225cec33c9048348c8d5aceb806a42302029f0af6c6d6434494",
        "1d65d3deedbe2444db674b5c6321baa57f6870d0db965457f12a63470c98030c8c23cf33a7e457cfeb3363bba55bd72565be",
        "b5db1b22448c18467fb14a85617213cf88b7d125459d08bb22fdde64cbc4c4f6faedc1e75d6cf38f5a4055aa69f6fa390418",
        "03b66c60afd5f5b4198e0fd1204a58adf6573842ae8e5fce26e78688fdc73f0896f275d9c4f355067c86a391ea8f78ab4efd",
        "2cfb877eada977d2e9f259a0e802bba9106635a0e38b2e3222f7ab519023648e15a8366837bb7ab930ee937e1d6067724483",
        "78e552749a6d5c5acd699fd6dcda0bbc781bf5de27d5e00db36e42010fc36d4c3366bbd8322a6bb6f27b4a480a2e2f89e4ea",
        "10d6770d313a6f823736324c442aacfd0473bc6b44ed172d353bdb2c2408369648a677918b08182f2efd3ab30a38621f9d8e",
        "f2eeb8e56c07a4fb7aa3b941595a8e2e2ed3b9ec6ff3db9c0f8e95b32ded9d8315424065789079ab3f5b121aff068f25c5c3",
        "cb18326d0542828c84f1f00c27d4b1a6146756142d8655e1c96d27c19cd41f3e0f50c590c6c1fa36b0369d43757d04a0f9bd",
        "6aff7237ae1fb1ca4ba801da33361a521e46030ad71981a3bec5eaa8cad643d740418730c2ac70b4fb91326058b134712259",
        "a3dffb9aa42d63295f7bbb85ba3fc9a70ee607faa6c0e90f3b58692c63493deadb696ca3ce4b5929e4c3ab554aa919fc9aba",
        "67135fcd4cde471f6cee00fc9d6a7de7ac16e11aee610f981f520d12e218fa480668fbfbba7757ff2eeb5042f1f668a11da5",
        "51ec0f97380bf087f96a4bfd09c218529f033467b50778c0d000b5b1f88b5ae1af03a3d47d3f4deb20ba3b3ebf20545348b7",
        "3b59b886685e15a005f3f5ac1647ed14e93dbbe2ea3d1313d1f75eb41d06acb143118c5a837bd2a1aa4637040646fa6626fe",
        "c695991d8bf7b44d36076840ab5499be25ba2206507863fc10db698730d686f38f1ace72336b66d22831b3e9bf761da23aa4",
        "b058d6d2d25a060fea0cf2c02ad31d80ffb9830ae491679b58afe715bde17d1409236b5e2d4738e95d7db010b721697ecdff",
        "ad19893cbb2583cb21951706b3115f019be62f5950b72e3ddf1fc186d26a0a0c3f2793deb0857490ea9a348c921c83fd1e57",
        "17c79bdabc472dc9927537d7fbeb7fac58cbe1d4f186526175f389ff401490ce3337395cd99cb9d2f8bb5404bfef7597bd54",
        "e23c9584b7f9d3473ec13194bec054836ec8c6209f5b2adc490b451c4dc6b063ed14b3dea176df1c8c5f707b359a3a430fc2",
        "f3d7b93f4aad9c915f1c450bcc1c757615c3d93c37233c898fde86adb3e435594aff4e8fa1c59bf4e7912d0c8aca09f89455",
        "7a44eb40f2e66edc58e3af853dfbec99b5f62479f7d4f1a8f816ea39542260e276136f4181cefdd86c4fb3bfb34bec152924",
        "74f3e80e8ea98485dc8b6c2d77a012f975f479b4f348822cf2aa85ce8b2cc2a54e111c61f5517b1ddd0ba05b0ed958b305a6",
        "580665f5d9c8f27a29089a5c2f7cd7a3b0de56bcaf6daa22e8c68ca64b374696614872d76fc972c3ee32b92cccaad5af3c0c",
        "2cceb4a09a825a6b5ba5c5f76416294ccb1d5d6701619e79861e1fa2637ee33e91ca2a20396ea30654a95732d37e920f5be2",
        "c3f2db3650d1df98d8f89483ed6f6711bc90803c103da017d65712e0dc4d2129493fb4f95faae227e1624b6f25b944d8cf3a",
        "7e65bc31a6d8bf680b6ab707b9e2f33505bf6da6bce6905c69ead97c7160d55352b8fa54653742baef7ead569007a4b0b6ff",
        "632c7ca165840d55fbc8c3ed172ccbf72079f7a782b41b9c1b87ecdf28ffccd5ec32cc84e52d69dc450ab1127c7c790d7559",
        "cc3296b01772ef6b4d7046c4c18c9fcd95cac5ae6c61b678da09adb7d3d4737d7d78d8d339b9c08ae6e58c21a099c041c93b",
        "c2ca4bbe30245a55e33ef66caa422a8ad405bc3be1e570c473b274b15dc55f666abd337b4ee7ea563a2914f90dafe24dd608",
        "ca88034f1d8a0bfbd1b361a00198ca646bddf54b9b472d643f8592e7d39985ef7762f3bbe4a7329769ce49d62f5d0c271819",
        "b0dcf1b1c1d78b627a8c27bd03e18d523fbdffd23e545d9fe424497216e26a55cdaff447f612aaf22313633311443de47932",
        "1ab7c52d1405b9468c5fefe4a86e7c2adef34598959c27542d90aa1f628017f13c43702c1818b8fa74426b3502c701add134",
        "5c838dff0f09715f0a59e2f6eeee05a5c04e95fcb341ba9a2c30961f3e51216165a52e7710434333745c57dc02e7a5a7d653",
        "4295125205bdb57835cfec75e6a311ee6085d61fe42d31e6badbed937e64a06cdf52d93fcdecebf28c6bdd7ab6c7f7098cf9",
        "44501378688822954a2c4efd85434e80cee420a05dc14239bfc5eacd18034ac1ccc8707d82af55147b4159076f59f312670e",
        "96fb1f31b33c8652aeb49612c1d8a0d02450e10ecbec7637a2c72db1f7b36643b62fd2a1b775e506c3b201f41df8429b5c0f",
        "4b92afcbfcc21ab2926b980096420b1875a286a8e0443c79eaeca51ea082fd21202094b91dcb05b80fa6363390269bae7134",
        "5bbe067a50314dafe236c8dd666282e82d1c0e290c65fa497382e434bfb1b1f957ea10440cb4fba5e530018fb06ea267a3ac",
        "46f387db67148b637c268324ea849533b01caac72e679683abc94220992040344d6bb3c3b7841f4feeb59b2915618498a670",
        "0e8190dab65609b293015f56737231e63bf0e34551eb600137323978505af4558a9b266cbdc5063ac711ce512236e975aa2b",
        "dc50b4fe0237897480bd92fcc1a7557d99f479c13e02b39eae169a97ac57ce41eb9456b9d16722767a77be8574bfd6bcbb0b",
        "d4a95eec6f1c498cd83f33bb364b2b5f59718c006959e8e9b92d956ce1e2cce69ff7251f1bc3f64f41a4f120d4d93c575ff8",
        "d49f2e87a5181c4a08c54f2859fe7d627ddbd4a96d6b5cc411a2ff9bf02f196fc2b4a16dbcc9c6a6fe792c56a671fcabd5a4",
        "e0673a95df3aae036cd0ecdfea7c1452769c87b11d30b0b18c93bf59289a1fe4949e1885666637594e367fe086c0270e94cb",
        "f18febbb9f1b65fc417057fcd541fabaac906fc7fd1bcfd7eb5c82f6c424382cfa124c4ac709e8e1ca0d9d911249f5ca8429",
        "095cb81ae4c0f5d4e1d78d7683a596dc9baedd377abc3ed78790751a3f658976a98372dcbc9d45a6b562d2fef3c988437b88",
        "19dbaf0f33bd2b8eaa40c9852e8e3acd89159bcf024f3d857da4d0ba2a3a75056896d4ddc694cbe7f33bd36d259c1e71c6b9",
        "159370fb2c185f2d4ada96ec0ae4befee81d2456b4db5b8d88c13d91bc5f702db1b4c4e11ce80f04373550eea2cafc5d8c6c",
        "9d1e8d0302e9d7bc1c7a6c6d172110abe716f414470b259c3c6c8018030db4f75809d67ae8400423cd4659e6ce579a875ef8",
        "822d1c053434f06ab9e2b5336560ec028d76c999e8ed34ae5e73cd1fe1491dc10466abb514be76baf9e7808cf5253f41ac2b",
        "1321e321a438049331242fd3dae793de7a21daa2e8ba77be61f43d407c9076bec75abb9af822c413e492c7c8dda9f2ef132e",
        "7b430d6711a9858c9ee3f12b364a8d3f78f215000c2cc44b5ee3c43410d9c1aaa72b25dc6d7e71862ccec0c14bccc70cf1de",
        "8f456f057edf940d52f5693cd60fa0d4fb73584ddd0cf45e7964ef8121fd15e4e020b92cbebc8f84603c5dfe566027156434",
        "0a01cb37a9c79c113c650f933e2c5fd8e7f3954a41a5b7178dcb1f63fc9036b7a2738b2b6a2cb17d11d97b08fe9986b6cdac",
        "07d10a407db4d44be756933e3e085f8174529e3bd4b21cd8b49196da280e78a8d4d3954ee3dde45e94354b69dc58da8699f0",
        "5fc0dd4370a8b8561048f556632cb1a44c1a0da5768636d8a2acf8dd256e203b51cf1e89cd91ea70be7e6315367d2dbf95ac",
        "7d94be7833f1757208b750570b4aa06c727b36d901f88d673bd7680ea4ee1cc1497da175e45a6c7aa89ee1de28bbc6444995",
        "0468da745c3828863ea211322727d11aacca23db529e8e333b68ddf4345b0beac1a5d33734e749646d7eb8462dfb7f620c33",
        "990dd5470c468dc7ccf18dedf898796b2fa9761de1450dc80d26980307c010d9aebc52dbaa0a49e1ba18796e8db7b57bc6a2",
        "d735f90f33737ed8260978e28e7fb331c09aed74390072f98202d073a31f39803ba98c7d98cf185e6ff4430b633bd14341c9",
        "f9377ec509d180a623c9b9c26468fdacf7664036bc95b55fcdc520060f774b727a3aab07cf5256d81101a6020f49fa6a36cc",
        "e6f8c625df07f9c53985e82c451b8bb617a3aaed24eebec731b389eb68a446a03cc2f0c0a4826464d4a7b748723110750fe5",
        "7ae9f7264f4bf470cf387538f1366da8e14fcc18c96a42f747514e878ded45f49340aded33a31a533f439d14656e18886fd5",
        "8c16a2e50bcf1975b409ce96fad9d182679afd5f2057a2ff696cd0168c25f0d6451c6550cb4f46c5c0fc015ac988408d27ec",
        "ecb3c9ec9c79e30832fb13a2c07941f7a0013f25fcf18e28a5363bf880ef8b5e95bc75d6159ece1fdd6fa751de1acc88efbe",
        "2dd03acd3eed25311956b1205cb7f4986ee1f989a1046dc61312c789fc4a91177c4a049592ae7cb8288294c5d6b46c4658ca",
        "40b07fb1efca0ba1488dc510ad21827ec3bae83bd3fea430ec92c024f95b099631fb7969f33e31e083b4c6423584ef975c9d",
        "8b0127cd0816c4ea81f01756abdd75d2fb67c0e75f94138cb522b716db29226de8c609af2adc6c1977e39f684391c0bcee17",
        "a1c697af812e6b330df06abda079eb76400e8a8e81e819d41d2ccc6bf2e8573b343216d20083db72330d9a89039f44f57ba5",
        "cc6e85e5a2e777e60a45f60a8d5bc95afec72e479acdac41a3a124b790e4b40eb1699005d38558758983f5bff3687841ee32",
        "39a5e07ed59422250a6c10a6b106b0593f75bfc6337cc67625cea25e32fc4349ca1d49372b039240e430b6ca568ee563ffea",
        "a1d1712d72427bf7de131681b36fe9a973bbdc307b7efbd232516003e11a02457463f6256814d396ac986b09be54da548576",
        "37c1b285d40ea09b9b5ed581f97a5fddadb31fcd4365bdb391afd1db0c2d672f4369908d6516fe97a25e1805f50f0c9fb410",
        "6a5a85fe3d7ae8f89fd3c4aca3589b9221bc62b8296995e2a23e71c5d10bd49f3c8c10f7002d11c394bb3993517d96d021a9",
        "1bad1d7e7f065c5e55068bcf5145320093846c11fad8d3fb853e42c33990a7fa632c002fefcbb4884cd3f1a25f320c65655b",
        "e48b39cce2a73ab77817137843bf1c6aafbaee7cce6005c4fd75b1fac7665c8ef3af8a18cea695f313538acfa180113977f4",
        "348396f4177d57cef4bfdded9bea281b32829eabc346ec21994e01a5596ac982488ed104e98fdf653bb2f6b937f085e81545",
        "337d7f5915cfc4359b1ba51c92614ef5c18c33c372dcf266cdf8863ef1c0a7c0843008497f3c2651a435eef8279660b4e640",
        "9412dfb074ad0c080ca7f6f7dc89cd5297f326b9a8541aff2adcab1149cc6fbbdf90947a29eca0bcf9811a4a3936e5653c30",
        "94b7f41d891f5ea4491a3f058b32b08ec877e6c4018661255d9e5a26d32231ca80a7ec2ecc184725e601b8b7d5a216d29856",
        "29a80396758cd1f51ee16ebb506a0d5d03e81a7cd97ec2059fa16bd76dc431cb672af31705a8b407b9ba1d515a8ff0e8f672",
        "ee7f78738f8a9648cada1ff5abe8bf0c5d8ee31b32483dd0abf0c5c0200b331f33b9a4843f84d835669a3d64744751ed0ada",
        "dbd68374b585428044f40a186e02947a4cc3cdac97de500e05531db8eaf2060e8ae7d594df89177618f478102a00960b5359",
        "9bd734a724e253b4487d769b7b36bd19dc55eac13912fe2b008efd2e2845be17711874c9521ee034de97829980252033227f",
        "9abbc2d57039cb068ef126b4839c3fd37a37f231bd5d639b0472fced95860ab63b9212c3934dbe89266d29a6e1ec03315acc",
        "5a7f0142f6fd1bd8d0d8c5afce4a62bcf8b082e202f177c976ccc7866b498396dd801794565931a5ac9a5662184f3305a114",
        "6e32230be33a81f651e99e1eb602145ec10feae1a7db70b9dcc36f02776e0308f976460ffc3efab5ce93c06e1c0122c930fc",
        "02096c6254f45cf75c9ea79bff82c8b8eaa1ba09f220688fb1e431cffbe8c4d51e1cd293c10dc7444264b32e113421da10df",
        "3623606e9d4f1454e02ae95aa3f672f5c698b33db2d0b6717b156d2aa4fcc29e7beaf6d9d6ca3359ff1cd4168f82b74f376b",
        "8cb39b7747445e240c26c9d9714e5835709119ba061f246b646c5a8dd2767ace55081a00",
    );

    // ---- USM VP9 repair fixtures ----
    //
    // The planted frames are real libvpx encodes from the
    // rung's calibration set (seat `calib/`): cal-box frame 0
    // (single tile) and cal-b frame 0 (two tile columns,
    // conformant prefixes). The CRI omission is reproduced
    // in-test by stripping the stored prefixes off the wide
    // frame, mirroring the stripper the investigation used.

    fn hex_bytes(text: &str) -> Vec<u8> {
        let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert!(clean.len() % 2 == 0, "hex fixture has odd length");
        clean
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).expect("hex digit");
                let lo = (pair[1] as char).to_digit(16).expect("hex digit");
                (hi * 16 + lo) as u8
            })
            .collect()
    }

    /// Assemble an IVF stream from a 32-byte DKIF header
    /// and raw frames (timestamps are the frame indices,
    /// matching the repair tool's own IVF construction).
    fn vp9_ivf(header: &[u8], frames: &[&[u8]]) -> Vec<u8> {
        let mut out = header.to_vec();
        for (index, frame) in frames.iter().enumerate() {
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(&(index as u64).to_le_bytes());
            out.extend_from_slice(frame);
        }
        out
    }

    /// Remove a standard frame's stored tile_size prefixes
    /// (the CRI encoder's omission): parse the header, walk
    /// the stored chain, keep header + tile payloads.
    fn vp9_strip_prefixes(frame: &[u8]) -> Vec<u8> {
        let mut stream = crate::vp9::Vp9Stream::new();
        let mut probs = crate::vp9::Probs::defaults();
        let parsed = crate::vp9::parse_uncompressed_header(&mut stream, frame, &mut probs)
            .expect("fixture header parses");
        let start = parsed.uhdr_bytes + parsed.header_size_in_bytes;
        let tiles = parsed.tile_cols() * parsed.tile_rows();
        assert!(tiles > 1, "fixture frame must be multi-tile");
        let mut out = frame[..start].to_vec();
        let mut offset = start;
        for index in 0..tiles {
            if index + 1 < tiles {
                let size = u32::from_be_bytes(frame[offset..offset + 4].try_into().expect("prefix"))
                    as usize;
                out.extend_from_slice(&frame[offset + 4..offset + 4 + size]);
                offset += 4 + size;
            } else {
                out.extend_from_slice(&frame[offset..]);
            }
        }
        out
    }

    #[test]
    fn validation_vp9_repair_derives_missing_tile_prefixes() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        let stripped = vp9_strip_prefixes(&standard);
        // One non-last tile: exactly one 4-byte prefix goes.
        assert_eq!(stripped.len(), standard.len() - 4);
        let ivf = vp9_ivf(&header, &[&stripped]);
        let (repaired, outcomes) = crate::vp9::repair_ivf(&ivf).expect("repair");
        assert_eq!(repaired, vp9_ivf(&header, &[&standard]));
        assert_eq!(outcomes.len(), 1);
        let outcome = &outcomes[0];
        assert_eq!(outcome.tile_count, 2);
        assert_eq!(outcome.tile_sizes, vec![2441, 7203]);
        assert!(!outcome.already_standard);
        assert!(!outcome.show_existing);
    }

    #[test]
    fn validation_vp9_repair_passes_standard_frame_through() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        let ivf = vp9_ivf(&header, &[&standard]);
        let (repaired, outcomes) = crate::vp9::repair_ivf(&ivf).expect("repair");
        assert_eq!(repaired, ivf);
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].already_standard);
        assert_eq!(outcomes[0].tile_sizes, vec![2441, 7203]);
    }

    #[test]
    fn validation_vp9_repair_single_tile_frame_unchanged() {
        let header = hex_bytes(VP9_BOX_HEADER_HEX);
        let frame = hex_bytes(VP9_BOX_FRAME_HEX);
        let ivf = vp9_ivf(&header, &[&frame]);
        let (repaired, outcomes) = crate::vp9::repair_ivf(&ivf).expect("repair");
        assert_eq!(repaired, ivf);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].tile_count, 1);
        assert!(outcomes[0].tile_sizes.is_empty());
    }

    #[test]
    fn adversarial_vp9_repair_rejects_non_ivf_and_truncation() {
        assert!(crate::vp9::repair_ivf(b"NOPE not an ivf stream at all").is_err());
        assert!(crate::vp9::repair_ivf(&[]).is_err());
        let header = hex_bytes(VP9_BOX_HEADER_HEX);
        let frame = hex_bytes(VP9_BOX_FRAME_HEX);
        let ivf = vp9_ivf(&header, &[&frame]);
        // Drop the frame's last bytes: the record overruns.
        assert!(crate::vp9::repair_ivf(&ivf[..ivf.len() - 10]).is_err());
        // A frame record header with no frame behind it.
        assert!(crate::vp9::repair_ivf(&ivf[..header.len() + 6]).is_err());
    }

    #[test]
    fn adversarial_vp9_repair_names_frame_with_unclosable_chain() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        // Corrupt one entropy byte deep inside tile 0 of the
        // standard frame: the stored chain no longer verifies
        // and no derived chain closes — the class-2 failure
        // the population run names per file.
        let mut corrupt = standard.clone();
        corrupt[1000] ^= 0xFF;
        let ivf = vp9_ivf(&header, &[&corrupt]);
        let error = crate::vp9::repair_ivf(&ivf)
            .err()
            .expect("corrupt frame must fail");
        assert!(
            error.0.contains("frame 0") && error.0.contains("no candidate size closes the chain"),
            "unexpected error: {}",
            error.0
        );
        // Same for the stripped form of the corrupted frame.
        let mut corrupt_stripped = vp9_strip_prefixes(&standard);
        corrupt_stripped[1000] ^= 0xFF;
        let ivf = vp9_ivf(&header, &[&corrupt_stripped]);
        let error = crate::vp9::repair_ivf(&ivf)
            .err()
            .expect("corrupt stripped frame must fail");
        assert!(
            error.0.contains("no candidate size closes the chain"),
            "unexpected error: {}",
            error.0
        );
    }

    #[test]
    fn validation_vp9_cri_framing_strips_dkif_and_headers() {
        let header = hex_bytes(VP9_BOX_HEADER_HEX);
        let frame = hex_bytes(VP9_BOX_FRAME_HEX);
        let mut first = header.clone();
        first.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        first.extend_from_slice(&0u32.to_le_bytes());
        first.extend_from_slice(&0u32.to_le_bytes());
        first.extend_from_slice(&frame);
        let mut second = Vec::new();
        second.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        second.extend_from_slice(&1u32.to_le_bytes());
        second.extend_from_slice(&0u32.to_le_bytes());
        second.extend_from_slice(&frame);
        let (dkif, frames) = cri_vp9_frames(&[&first, &second]).expect("framing");
        assert_eq!(dkif.expect("dkif").as_slice(), header.as_slice());
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], frame.as_slice());
        assert_eq!(frames[1], frame.as_slice());
        // No DKIF header: packets are raw frames verbatim.
        let (dkif, frames) = cri_vp9_frames(&[&frame]).expect("raw framing");
        assert!(dkif.is_none());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0], frame.as_slice());
    }

    #[test]
    fn adversarial_vp9_cri_framing_rejects_lying_size_field() {
        let header = hex_bytes(VP9_BOX_HEADER_HEX);
        let frame = hex_bytes(VP9_BOX_FRAME_HEX);
        let mut packet = header.clone();
        // The size field claims one byte more than the body.
        packet.extend_from_slice(&((frame.len() + 1) as u32).to_le_bytes());
        packet.extend_from_slice(&0u32.to_le_bytes());
        packet.extend_from_slice(&0u32.to_le_bytes());
        packet.extend_from_slice(&frame);
        let error = cri_vp9_frames(&[&packet]).expect_err("lying size must fail");
        assert!(error.contains("packet 0"), "unexpected error: {error}");
    }

    /// Minimal @UTF table carrying the video stream-header
    /// fields `parse_usm` reads (kind-4 u32 per-row columns):
    /// mpeg_codec 9 (VP9), width, height, total_frames,
    /// framerate 24/1.
    fn utf_video_header(width: u32, height: u32, frames: u32) -> Vec<u8> {
        let names = [
            "mpeg_codec",
            "width",
            "height",
            "total_frames",
            "framerate_n",
            "framerate_d",
        ];
        let values = [9u32, width, height, frames, 24, 1];
        let mut strings: Vec<u8> = Vec::new();
        strings.extend_from_slice(b"video_stream");
        strings.push(0);
        let mut name_offsets = Vec::new();
        for name in names {
            name_offsets.push(strings.len() as u32);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        let columns = names.len();
        let row_width = 4 * columns;
        let rows_offset = 0x20 + 5 * columns;
        let strings_offset = rows_offset + row_width;
        let data_offset = strings_offset + strings.len();
        let table_size = data_offset;
        let mut out = Vec::new();
        out.extend_from_slice(b"@UTF");
        out.extend_from_slice(&((table_size - 8) as u32).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // version
        out.extend_from_slice(&((rows_offset - 8) as u16).to_be_bytes());
        out.extend_from_slice(&((strings_offset - 8) as u32).to_be_bytes());
        out.extend_from_slice(&((data_offset - 8) as u32).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // table name at strings[0]
        out.extend_from_slice(&(columns as u16).to_be_bytes());
        out.extend_from_slice(&(row_width as u16).to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // one row
        for offset in name_offsets {
            out.push(0x54); // per-row value, named, kind 4 (u32)
            out.extend_from_slice(&offset.to_be_bytes());
        }
        for value in values {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&strings);
        assert_eq!(out.len(), table_size);
        out
    }

    /// A VP9 USM in the real wire shape: CRID chunk, a
    /// header chunk (payload type 1) carrying the @UTF
    /// stream table, then data chunks (type 0) whose
    /// payloads are CRI-framed packets — the first opens
    /// with the DKIF stream header, every packet carries
    /// the 12-byte frame header.
    fn usm_vp9_fixture(header: &[u8], frames: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(usm_chunk(b"CRID", 0, 1, &[0; 16], 0));
        bytes.extend(usm_chunk(
            b"@SFV",
            0,
            1,
            &utf_video_header(568, 320, frames.len() as u32),
            0,
        ));
        for (index, frame) in frames.iter().enumerate() {
            let mut packet = Vec::new();
            if index == 0 {
                packet.extend_from_slice(header);
            }
            packet.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            packet.extend_from_slice(&(index as u32).to_le_bytes());
            packet.extend_from_slice(&0u32.to_le_bytes());
            packet.extend_from_slice(frame);
            bytes.extend(usm_chunk(b"@SFV", 0, 0, &packet, 0));
        }
        bytes
    }

    fn run_vp9_repair(tag: &str, fixture: &[u8]) -> (PathBuf, Value, Value) {
        let dir = scratch(tag);
        let target = write_temp(&dir, "fixture.usm", fixture);
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let config = config_with_root(&dir);
        let value = repair_cri_usm_vp9(
            &Registry::new(),
            &config,
            &json!({"target": target.to_string_lossy(), "output_dir": out.to_string_lossy()}),
        )
        .expect("repair tool");
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap())
                .expect("manifest parses");
        (out, value, manifest)
    }

    #[test]
    fn validation_usm_vp9_repair_writes_artifact_and_manifest() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        let stripped = vp9_strip_prefixes(&standard);
        let fixture = usm_vp9_fixture(&header, &[&stripped]);
        let (out, value, manifest) = run_vp9_repair("usm-vp9-repair", &fixture);
        let written = std::fs::read(out.join("stream_video_0_repaired.ivf")).expect("artifact");
        assert_eq!(written, vp9_ivf(&header, &[&standard]));
        assert_eq!(manifest["totals"]["streams_repaired"], json!(1));
        assert_eq!(manifest["totals"]["streams_failed"], json!(0));
        let repair = &manifest["streams"][0]["repair"];
        assert_eq!(repair["status"], json!("repaired"));
        assert_eq!(repair["frames_derived"], json!(1));
        assert_eq!(repair["frames_in"], json!(1));
        assert_eq!(repair["frames"][0]["tile_sizes"], json!([2441, 7203]));
        assert!(value["findings"][0]["facts"]["streams"] == json!(1));
        std::fs::remove_dir_all(out.parent().unwrap()).ok();
    }

    #[test]
    fn validation_usm_vp9_repair_already_standard_stream() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        let fixture = usm_vp9_fixture(&header, &[&standard]);
        let (out, _value, manifest) = run_vp9_repair("usm-vp9-standard", &fixture);
        let written = std::fs::read(out.join("stream_video_0_repaired.ivf")).expect("artifact");
        assert_eq!(written, vp9_ivf(&header, &[&standard]));
        let repair = &manifest["streams"][0]["repair"];
        assert_eq!(repair["status"], json!("already_standard"));
        assert_eq!(repair["frames_already_standard"], json!(1));
        assert_eq!(repair["frames_derived"], json!(0));
        std::fs::remove_dir_all(out.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_usm_vp9_repair_failed_stream_writes_no_artifact() {
        let header = hex_bytes(VP9_WIDE_HEADER_HEX);
        let standard = hex_bytes(VP9_WIDE_FRAME_HEX);
        let mut corrupt = vp9_strip_prefixes(&standard);
        corrupt[1000] ^= 0xFF;
        let fixture = usm_vp9_fixture(&header, &[&corrupt]);
        let (out, _value, manifest) = run_vp9_repair("usm-vp9-failed", &fixture);
        assert_eq!(manifest["totals"]["streams_failed"], json!(1));
        assert_eq!(manifest["totals"]["streams_repaired"], json!(0));
        let repair = &manifest["streams"][0]["repair"];
        assert_eq!(repair["status"], json!("failed"));
        let reason = repair["reason"].as_str().expect("named reason");
        assert!(
            reason.contains("no candidate size closes the chain"),
            "unexpected reason: {reason}"
        );
        assert!(
            !out.join("stream_video_0_repaired.ivf").exists(),
            "a failed stream must write no artifact"
        );
        std::fs::remove_dir_all(out.parent().unwrap()).ok();
    }
}
