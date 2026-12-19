//! Native FSB5 decode (T2, Maji_Iki consolidation).
//!
//! `extract_fsb5_audio` carves FSB5 banks and rewraps PCM;
//! Vorbis banks (codec 15) it can only write raw, because
//! FSB5 Vorbis is not a standalone Ogg stream: the bank
//! stores raw Vorbis audio packets with no Ogg pages and
//! no setup header. The setup packet (codebooks, floors,
//! residues, modes) lives inside FMOD, selected by a
//! CRC32 carried in the sample header's extra chunk 11.
//! This module closes that gap natively:
//!
//! - the container parse is the factored one in
//!   `audio_re` (census and decode never disagree);
//! - the PCM family (codecs 1-5) decodes directly to WAV;
//! - Vorbis samples are reconstructed into a standard
//!   Ogg Vorbis stream (synthesised identification
//!   header, empty comment header, the setup packet
//!   looked up by CRC32 in the pinned setup table) with
//!   granule positions derived from the setup packet's
//!   mode table, and additionally decoded to PCM (WAV)
//!   through the estate-owned decoder trait, whose
//!   landing implementation is `lewton` (Owner ruling
//!   T2-D2, 2026-12-19);
//! - a setup id missing from the table is refused by
//!   name (`setup_unknown:<crc>`), never force-fit; any
//!   other codec is `not_decoded:<codec>`.
//!
//! The setup table is a data asset (Owner ruling T2-D1,
//! 2026-12-19): `assets/fsb5_vorbis_setup_headers.bin`,
//! derived estate-side from the FMOD setup packets
//! embedded in the estate-provisioned vgmstream-cli
//! r2168 binary (themselves extracted from FMOD by
//! python-fsb5; the table's lineage is the python-fsb5 /
//! Fmod5Sharp / vgmstream community record). Every
//! packet in the asset is keyed by its own CRC32 and was
//! validated by a bit-exact setup parse (this module's
//! `parse_vorbis_setup`) plus end-to-end decode against
//! banked oracle decodes; the asset's SHA-256 is named
//! in every decode manifest. Nothing is played; decode
//! is bytes only (the estate audio-silence rule).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Cursor;
use std::path::Path;
use std::sync::OnceLock;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, GAME_EXTRACT_BYTES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::audio_re::{
    fsb5_pcm_format, fsb5_subsound_row, parse_fsb5_banks, read_at, wrap_pcm_as_wav, write_atomic,
};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// Codec id of FSB Vorbis in the bank header.
const FSB5_CODEC_VORBIS: u32 = 15;
/// Block sizes the FMOD Vorbis id header declares
/// (256 short / 2048 long, the 0xB8 blocksize byte).
const VORBIS_BLOCK_SHORT: u32 = 256;
const VORBIS_BLOCK_LONG: u32 = 2048;
/// Flush an Ogg page once its body reaches this size.
const OGG_FLUSH_BODY_BYTES: usize = 8192;
/// Hard bound on packets in one FSB Vorbis stream.
const VORBIS_PACKETS_MAX: usize = 1_000_000;
/// Serial number of the reconstructed stream (fixed so
/// twin runs are byte-identical).
const OGG_SERIAL: u32 = 1;

// ----------------------------------------------------------------
// Vorbis setup packet parse (bit-exact; mode block flags)
// ----------------------------------------------------------------

/// Number of bits needed to represent `value`
/// (Vorbis `ilog`); ilog(0) is 0.
fn ilog(value: u32) -> u32 {
    if value == 0 {
        0
    } else {
        32 - value.leading_zeros()
    }
}

/// LSB-first bit reader over a packet; every read is
/// bounds-checked and a short packet is an error, never
/// a panic.
struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        BitReader { bytes, bit_pos: 0 }
    }

    fn read(&mut self, count: u32) -> std::result::Result<u64, String> {
        assert!(count <= 32, "bit reads are at most 32 bits");
        let mut value = 0u64;
        for i in 0..count {
            let byte = self
                .bytes
                .get(self.bit_pos / 8)
                .ok_or_else(|| "setup packet ends mid-field".to_string())?;
            let bit = (byte >> (self.bit_pos % 8)) & 1;
            value |= u64::from(bit) << i;
            self.bit_pos += 1;
        }
        Ok(value)
    }

    fn skip(&mut self, count: u64) -> std::result::Result<(), String> {
        let end = self
            .bit_pos
            .checked_add(usize::try_from(count).map_err(|_| "skip overflows usize")?)
            .ok_or_else(|| "skip overflows the packet".to_string())?;
        if end > self.bytes.len() * 8 {
            return Err("setup packet ends mid-field".to_string());
        }
        self.bit_pos = end;
        Ok(())
    }
}

/// The largest `q` with `q^dimensions <= entries`
/// (Vorbis lookup-type-1 quantvals), computed with
/// integers only.
fn lookup1_quantvals(entries: u32, dimensions: u32) -> u64 {
    if entries == 0 || dimensions == 0 {
        return 0;
    }
    if dimensions >= 32 {
        // 2^dimensions already exceeds any u24 entry
        // count, so only q = 1 qualifies.
        return 1;
    }
    fn pow_within(base: u64, exp: u32, limit: u32) -> bool {
        let mut acc: u128 = 1;
        for _ in 0..exp {
            acc *= u128::from(base);
            if acc > u128::from(limit) {
                return false;
            }
        }
        acc <= u128::from(limit)
    }
    let mut lo = 1u64;
    let mut hi = u64::from(entries) + 1; // exclusive: hi never qualifies
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if pow_within(mid, dimensions, entries) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// What the decode needs from a Vorbis setup packet:
/// the mode block flags (short vs long block per mode)
/// and the exact number of bits the packet occupies,
/// so a table entry can be validated byte-exactly.
pub struct VorbisSetupInfo {
    /// One flag per mode: true = long block (2048).
    pub mode_blockflags: Vec<bool>,
    /// Bits consumed by the full setup parse, framing
    /// bit included.
    pub consumed_bits: usize,
}

fn parse_codebook(reader: &mut BitReader) -> std::result::Result<(), String> {
    if reader.read(24)? != 0x564342 {
        return Err("codebook sync pattern is not 'BCV'".to_string());
    }
    let dimensions = u32::try_from(reader.read(16)?).map_err(|_| "dimension overflow")?;
    let entries = u32::try_from(reader.read(24)?).map_err(|_| "entries overflow")?;
    let ordered = reader.read(1)? == 1;
    if ordered {
        let mut current_length = reader.read(5)? + 1;
        let mut current_entry = 0u32;
        while current_entry < entries {
            // A run may legally be zero (the length is
            // skipped); every iteration consumes at
            // least one bit, so the packet bounds the
            // loop.
            let number = u32::try_from(reader.read(ilog(entries - current_entry))?)
                .map_err(|_| "run length overflow")?;
            current_entry = current_entry
                .checked_add(number)
                .filter(|&total| total <= entries)
                .ok_or_else(|| "ordered codebook overruns the entry count".to_string())?;
            current_length += 1;
        }
        let _ = current_length;
    } else {
        let sparse = reader.read(1)? == 1;
        for _ in 0..entries {
            if sparse {
                if reader.read(1)? == 1 {
                    reader.read(5)?;
                }
            } else {
                reader.read(5)?;
            }
        }
    }
    let lookup_type = reader.read(4)?;
    if lookup_type > 2 {
        return Err(format!("codebook lookup type {lookup_type} is undecodable"));
    }
    if lookup_type != 0 {
        reader.read(32)?; // minimum value (float bits)
        reader.read(32)?; // delta value (float bits)
        let value_bits = reader.read(4)? + 1;
        reader.read(1)?; // sequence flag
        let values = if lookup_type == 1 {
            lookup1_quantvals(entries, dimensions)
        } else {
            u64::from(entries) * u64::from(dimensions)
        };
        for _ in 0..values {
            reader.read(u32::try_from(value_bits).map_err(|_| "value bits overflow")?)?;
        }
    }
    Ok(())
}

fn parse_floor(reader: &mut BitReader) -> std::result::Result<(), String> {
    match reader.read(16)? {
        0 => {
            reader.read(8)?; // order
            reader.read(16)?; // rate
            reader.read(16)?; // bark map size
            reader.read(6)?; // amplitude bits
            reader.read(8)?; // amplitude offset
            let books = reader.read(4)? + 1;
            for _ in 0..books {
                reader.read(8)?;
            }
        }
        1 => {
            let partitions = reader.read(5)? as usize;
            let mut classes: Vec<usize> = Vec::with_capacity(partitions);
            let mut maximum_class = 0usize;
            for _ in 0..partitions {
                let class = reader.read(4)? as usize;
                maximum_class = maximum_class.max(class);
                classes.push(class);
            }
            let mut dimensions: Vec<u64> = Vec::with_capacity(maximum_class + 1);
            for _ in 0..=maximum_class {
                dimensions.push(reader.read(3)? + 1);
                let subclasses = reader.read(2)?;
                if subclasses != 0 {
                    reader.read(8)?; // class masterbook
                }
                for _ in 0..(1u64 << subclasses) {
                    reader.read(8)?; // subclass book
                }
            }
            reader.read(2)?; // multiplier
            let rangebits = reader.read(4)?;
            for class in &classes {
                for _ in 0..dimensions[*class] {
                    reader.read(u32::try_from(rangebits).map_err(|_| "rangebits overflow")?)?;
                }
            }
        }
        other => return Err(format!("floor type {other} is undecodable")),
    }
    Ok(())
}

fn parse_residue(reader: &mut BitReader) -> std::result::Result<(), String> {
    let residue_type = reader.read(16)?;
    if residue_type > 2 {
        return Err(format!("residue type {residue_type} is undecodable"));
    }
    reader.read(24)?; // begin
    reader.read(24)?; // end
    reader.read(24)?; // partition size (grouping)
    let partitions = reader.read(6)? + 1;
    reader.read(8)?; // groupbook (classbook)
    let mut cascades: Vec<u64> = Vec::with_capacity(partitions as usize);
    for _ in 0..partitions {
        let low_bits = reader.read(3)?;
        let high_bits = if reader.read(1)? == 1 {
            reader.read(5)?
        } else {
            0
        };
        cascades.push((high_bits << 3) | low_bits);
    }
    for cascade in &cascades {
        for stage in 0..8 {
            if (cascade >> stage) & 1 == 1 {
                reader.read(8)?;
            }
        }
    }
    Ok(())
}

fn parse_mapping(reader: &mut BitReader, channels: u32) -> std::result::Result<(), String> {
    if reader.read(16)? != 0 {
        return Err("mapping type is not 0".to_string());
    }
    let submaps = if reader.read(1)? == 1 {
        reader.read(4)? + 1
    } else {
        1
    };
    if reader.read(1)? == 1 {
        let steps = reader.read(8)? + 1;
        let chan_ilog = ilog(channels.saturating_sub(1));
        for _ in 0..steps {
            reader.read(chan_ilog)?;
            reader.read(chan_ilog)?;
        }
    }
    reader.read(2)?; // reserved
    if submaps > 1 {
        for _ in 0..channels {
            reader.read(4)?;
        }
    }
    for _ in 0..submaps {
        reader.read(8)?; // time placeholder
        reader.read(8)?; // floor
        reader.read(8)?; // residue
    }
    Ok(())
}

/// Parse a Vorbis setup packet bit-exactly, following
/// the setup-header decode of the Vorbis I spec
/// (§4.2.2): codebooks, time transforms, floors,
/// residues, mappings, modes, framing bit. Only the
/// mode block flags are retained; everything else is
/// consumed and validated structurally. `channels` is
/// the stream's channel count (mapping coupling and
/// mux fields are channel-shaped).
pub fn parse_vorbis_setup(
    packet: &[u8],
    channels: u32,
) -> std::result::Result<VorbisSetupInfo, String> {
    if packet.len() < 7 || packet[0] != 5 || &packet[1..7] != b"vorbis" {
        return Err("setup packet does not open with the type-5 'vorbis' preamble".to_string());
    }
    if channels == 0 {
        return Err("channel count is zero".to_string());
    }
    let mut reader = BitReader::new(packet);
    reader.skip(56)?; // type byte + "vorbis"
    let codebooks = reader.read(8)? + 1;
    for _ in 0..codebooks {
        parse_codebook(&mut reader)?;
    }
    let time_transforms = reader.read(6)? + 1;
    for _ in 0..time_transforms {
        if reader.read(16)? != 0 {
            return Err("time-domain transform value is not zero".to_string());
        }
    }
    let floors = reader.read(6)? + 1;
    for _ in 0..floors {
        parse_floor(&mut reader)?;
    }
    let residues = reader.read(6)? + 1;
    for _ in 0..residues {
        parse_residue(&mut reader)?;
    }
    let mappings = reader.read(6)? + 1;
    for _ in 0..mappings {
        parse_mapping(&mut reader, channels)?;
    }
    let modes = reader.read(6)? + 1;
    let mut mode_blockflags: Vec<bool> = Vec::with_capacity(modes as usize);
    for _ in 0..modes {
        mode_blockflags.push(reader.read(1)? == 1);
        reader.read(16)?; // window type
        reader.read(16)?; // transform type
        reader.read(8)?; // mapping
    }
    if reader.read(1)? != 1 {
        return Err("setup packet framing bit is not set".to_string());
    }
    Ok(VorbisSetupInfo {
        mode_blockflags,
        consumed_bits: reader.bit_pos,
    })
}

// ----------------------------------------------------------------
// The pinned setup table (data asset, ruling T2-D1)
// ----------------------------------------------------------------

/// The setup-table asset: magic `FSB5VST1`, a u32
/// entry count, then per entry (sorted by setup id)
/// a u32 setup id, a u32 packet length, and the setup
/// packet bytes. Each id is the CRC32 of its packet.
const SETUP_TABLE_BYTES: &[u8] = include_bytes!("../assets/fsb5_vorbis_setup_headers.bin");

/// (setup id, setup packet) pairs, sorted by id.
type SetupTable = Vec<(u32, &'static [u8])>;

static SETUP_TABLE: OnceLock<std::result::Result<SetupTable, String>> = OnceLock::new();

fn setup_table() -> std::result::Result<&'static SetupTable, String> {
    SETUP_TABLE
        .get_or_init(|| {
            let bytes = SETUP_TABLE_BYTES;
            if bytes.len() < 12 || &bytes[0..8] != b"FSB5VST1" {
                return Err("setup table asset has a bad magic".to_string());
            }
            let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let mut entries: Vec<(u32, &'static [u8])> = Vec::with_capacity(count);
            let mut cursor = 12usize;
            for _ in 0..count {
                let head = bytes
                    .get(cursor..cursor + 8)
                    .ok_or_else(|| "setup table asset is truncated".to_string())?;
                let setup_id = u32::from_le_bytes(head[0..4].try_into().unwrap());
                let length = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                let packet = bytes
                    .get(cursor + 8..cursor + 8 + length)
                    .ok_or_else(|| "setup table asset is truncated".to_string())?;
                entries.push((setup_id, packet));
                cursor += 8 + length;
            }
            if cursor != bytes.len() {
                return Err("setup table asset has trailing bytes".to_string());
            }
            Ok(entries)
        })
        .as_ref()
        .map_err(|error| error.clone())
}

/// The setup packet FMOD would use for `setup_id`,
/// or None when the table does not carry it — the
/// caller refuses by name in that case.
pub fn setup_packet(setup_id: u32) -> std::result::Result<Option<&'static [u8]>, String> {
    let table = setup_table()?;
    Ok(table
        .binary_search_by_key(&setup_id, |entry| entry.0)
        .ok()
        .map(|index| table[index].1))
}

/// Number of entries in the pinned setup table.
pub fn setup_table_entries() -> std::result::Result<usize, String> {
    Ok(setup_table()?.len())
}

/// SHA-256 of the pinned setup-table asset, named in
/// every decode manifest so a decode always states
/// the exact table that produced it.
pub fn setup_table_sha256() -> String {
    sha256_hex(SETUP_TABLE_BYTES)
}

// ----------------------------------------------------------------
// Ogg muxing (estate code; CRC per the Ogg spec)
// ----------------------------------------------------------------

const fn build_ogg_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static OGG_CRC_TABLE: [u32; 256] = build_ogg_crc_table();

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc = (crc << 8) ^ OGG_CRC_TABLE[(((crc >> 24) as u8) ^ byte) as usize];
    }
    crc
}

/// A minimal Ogg page writer: packets in, spec-shaped
/// pages out, with the page granule taken from the
/// last packet completed on each page (-1 on pages
/// where no packet completes, per spec).
struct OggMuxer {
    out: Vec<u8>,
    sequence: u32,
    serial: u32,
    segments: Vec<u8>,
    body: Vec<u8>,
    page_granule: i64,
    page_has_completion: bool,
    page_continued: bool,
    bos_pending: bool,
}

impl OggMuxer {
    fn new(serial: u32) -> Self {
        OggMuxer {
            out: Vec::new(),
            sequence: 0,
            serial,
            segments: Vec::new(),
            body: Vec::new(),
            page_granule: 0,
            page_has_completion: false,
            page_continued: false,
            bos_pending: true,
        }
    }

    fn packet_in(&mut self, packet: &[u8], granule_after: i64, end_of_stream: bool) {
        let mut offset = 0usize;
        loop {
            let avail = 255 - self.segments.len();
            if avail == 0 {
                self.flush_page(false);
                continue;
            }
            let remaining = packet.len() - offset;
            if remaining / 255 < avail {
                let mut rest = remaining;
                while rest >= 255 {
                    self.segments.push(255);
                    rest -= 255;
                }
                self.segments.push(u8::try_from(rest).unwrap_or(255));
                self.body.extend_from_slice(&packet[offset..]);
                self.page_granule = granule_after;
                self.page_has_completion = true;
                break;
            }
            // Fill the page with whole 255-byte segments;
            // the packet continues on the next page.
            let take = avail * 255;
            for _ in 0..avail {
                self.segments.push(255);
            }
            self.body.extend_from_slice(&packet[offset..offset + take]);
            offset += take;
            self.flush_page(false);
            self.page_continued = true;
        }
        if end_of_stream || self.body.len() >= OGG_FLUSH_BODY_BYTES {
            self.flush_page(end_of_stream);
        }
    }

    fn flush_page(&mut self, end_of_stream: bool) {
        if self.segments.is_empty() && !end_of_stream && !self.bos_pending {
            return;
        }
        let mut header_type = 0u8;
        if self.page_continued {
            header_type |= 1;
        }
        if self.bos_pending {
            header_type |= 2;
        }
        if end_of_stream {
            header_type |= 4;
        }
        let granule = if self.page_has_completion {
            self.page_granule
        } else {
            -1
        };
        let mut page = Vec::with_capacity(27 + self.segments.len() + self.body.len());
        page.extend_from_slice(b"OggS");
        page.push(0); // stream structure version
        page.push(header_type);
        page.extend_from_slice(&granule.to_le_bytes());
        page.extend_from_slice(&self.serial.to_le_bytes());
        page.extend_from_slice(&self.sequence.to_le_bytes());
        page.extend_from_slice(&[0, 0, 0, 0]); // CRC, filled below
        page.push(u8::try_from(self.segments.len()).unwrap_or(255));
        page.extend_from_slice(&self.segments);
        page.extend_from_slice(&self.body);
        let crc = ogg_crc(&page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        self.out.extend_from_slice(&page);
        self.sequence += 1;
        self.segments.clear();
        self.body.clear();
        self.page_continued = false;
        self.page_has_completion = false;
        self.bos_pending = false;
    }

    fn finish(mut self, end_of_stream: bool) -> Vec<u8> {
        self.flush_page(end_of_stream);
        self.out
    }
}

// ----------------------------------------------------------------
// Vorbis reconstruction (FSB stream -> Ogg stream)
// ----------------------------------------------------------------

/// The synthesised identification header FMOD's
/// reconstruction uses: version 0, the bank's channels
/// and rate, zero bitrates, 256/2048 blocksizes.
fn build_id_header(channels: u32, sample_rate: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(30);
    out.push(1);
    out.extend_from_slice(b"vorbis");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(u8::try_from(channels).unwrap_or(0));
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // bitrate maximum
    out.extend_from_slice(&0i32.to_le_bytes()); // bitrate nominal
    out.extend_from_slice(&0i32.to_le_bytes()); // bitrate minimum
    out.push(0xB8); // blocksize 0 = 256, blocksize 1 = 2048
    out.push(1); // framing
    out
}

/// An empty comment header (vendor-named, no comments).
fn build_comment_header() -> Vec<u8> {
    let vendor = b"fathom";
    let mut out = Vec::with_capacity(7 + 4 + vendor.len() + 4 + 1);
    out.push(3);
    out.extend_from_slice(b"vorbis");
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(1); // framing
    out
}

/// Split an FSB Vorbis stream into its audio packets:
/// `(u16 length, packet)` sequences; a length of 0 or
/// 0xFFFF ends the stream.
fn split_fsb_vorbis_packets(stream: &[u8]) -> std::result::Result<Vec<&[u8]>, String> {
    let mut packets: Vec<&[u8]> = Vec::new();
    let mut cursor = 0usize;
    while cursor + 2 < stream.len() {
        let length = usize::from(u16::from_le_bytes([stream[cursor], stream[cursor + 1]]));
        if length == 0 || length == 0xFFFF {
            break;
        }
        let start = cursor + 2;
        let end = start
            .checked_add(length)
            .filter(|&end| end <= stream.len())
            .ok_or_else(|| "vorbis packet overruns the stream".to_string())?;
        packets.push(&stream[start..end]);
        if packets.len() >= VORBIS_PACKETS_MAX {
            return Err("vorbis packet count exceeds the decode bound".to_string());
        }
        cursor = end;
    }
    Ok(packets)
}

/// The block size a packet decodes under, from its
/// mode's block flag in the setup packet.
fn packet_blocksize(packet: &[u8], setup: &VorbisSetupInfo) -> std::result::Result<u32, String> {
    if packet.is_empty() {
        return Ok(0);
    }
    let mut reader = BitReader::new(packet);
    if reader.read(1)? != 0 {
        return Err("audio packet has the header-packet bit set".to_string());
    }
    let mode_count = setup.mode_blockflags.len();
    let mode_bits = ilog(u32::try_from(mode_count - 1).map_err(|_| "mode count overflow")?);
    let mode = reader.read(mode_bits)? as usize;
    let long_block = setup
        .mode_blockflags
        .get(mode)
        .ok_or_else(|| format!("packet mode index {mode} is out of range"))?;
    Ok(if *long_block {
        VORBIS_BLOCK_LONG
    } else {
        VORBIS_BLOCK_SHORT
    })
}

/// Reconstruct a standard Ogg Vorbis stream from an
/// FSB Vorbis sample: the three header packets, then
/// the bank's audio packets with granule positions
/// derived from the mode block sizes and clamped to
/// the header-declared sample count.
pub fn reconstruct_vorbis_ogg(
    setup_packet_bytes: &[u8],
    channels: u32,
    sample_rate: u32,
    declared_samples: u64,
    stream: &[u8],
) -> std::result::Result<Vec<u8>, String> {
    let setup = parse_vorbis_setup(setup_packet_bytes, channels)?;
    let packets = split_fsb_vorbis_packets(stream)?;
    let mut mux = OggMuxer::new(OGG_SERIAL);
    mux.packet_in(&build_id_header(channels, sample_rate), 0, false);
    mux.packet_in(&build_comment_header(), 0, false);
    mux.packet_in(setup_packet_bytes, 0, false);
    mux.flush_page(false);
    let mut granule: u64 = 0;
    let mut previous_block: u32 = 0;
    let mut closed = false;
    for (index, packet) in packets.iter().enumerate() {
        let block = packet_blocksize(packet, &setup)?;
        if previous_block != 0 {
            granule = granule.saturating_add(u64::from(block + previous_block) / 4);
        }
        if declared_samples > 0 && granule > declared_samples {
            granule = declared_samples;
        }
        previous_block = block;
        let is_last =
            index + 1 == packets.len() || (declared_samples > 0 && granule == declared_samples);
        mux.packet_in(packet, i64::try_from(granule).unwrap_or(i64::MAX), is_last);
        if is_last {
            closed = true;
            break;
        }
    }
    Ok(mux.finish(!closed))
}

// ----------------------------------------------------------------
// PCM-out (Tranche 2): the decoder behind a trait
// ----------------------------------------------------------------

/// A Vorbis packet decoder: Ogg Vorbis stream in,
/// interleaved i16 PCM out. The trait is estate-owned
/// so the implementation is swappable; the landing
/// implementation is lewton (ruling T2-D2).
pub trait VorbisPcmDecoder {
    /// Decode a whole Ogg Vorbis stream to interleaved
    /// 16-bit PCM.
    fn decode_ogg_to_pcm(&self, ogg: &[u8]) -> std::result::Result<Vec<i16>, String>;
}

/// The lewton-backed decoder (pure Rust, forbid-unsafe
/// upstream; adopted under ruling T2-D2).
pub struct LewtonVorbisDecoder;

impl VorbisPcmDecoder for LewtonVorbisDecoder {
    fn decode_ogg_to_pcm(&self, ogg: &[u8]) -> std::result::Result<Vec<i16>, String> {
        let mut reader = lewton::inside_ogg::OggStreamReader::new(Cursor::new(ogg))
            .map_err(|error| format!("vorbis stream open failed: {error:?}"))?;
        let mut pcm: Vec<i16> = Vec::new();
        loop {
            match reader.read_dec_packet_itl() {
                Ok(Some(packet)) => pcm.extend_from_slice(&packet),
                Ok(None) => break,
                Err(error) => return Err(format!("vorbis decode failed: {error:?}")),
            }
        }
        Ok(pcm)
    }
}

// ----------------------------------------------------------------
// The decode_fsb5 tool
// ----------------------------------------------------------------

/// Decode one FSB5 container natively: PCM samples to
/// WAV, Vorbis samples to reconstructed Ogg plus
/// lewton-decoded WAV, everything else named in the
/// manifest. See the module docs for the format story.
pub fn decode_fsb5(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("decode_fsb5", "fmod");
    evidence.subject = Some(subject);
    let table_entries = setup_table_entries().map_err(mismatch)?;
    let table_sha256 = setup_table_sha256();
    let decoder = LewtonVorbisDecoder;
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open target: {error}")))?;
    let (banks, file_limitations) = parse_fsb5_banks(&mut file, file_len)?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    let mut total_subsounds = 0u64;
    let bump = |counts: &mut BTreeMap<&str, u64>, class: &'static str| {
        *counts.entry(class).or_insert(0) += 1;
    };
    for bank in &banks {
        for sub in &bank.subsounds {
            total_subsounds += 1;
            let mut row = fsb5_subsound_row(bank, sub);
            let data_start = bank.bank_offset
                + bank.base_header_size
                + u64::from(bank.sample_headers_size)
                + u64::from(bank.name_table_size)
                + sub.data_offset;
            let status: String;
            if sub.data_size == 0 {
                status = "failed".to_string();
                row["failure"] = json!("stream size is zero or its data offset is inconsistent");
                bump(&mut counts, "failed");
            } else if spent + sub.data_size > GAME_EXTRACT_BYTES_MAX {
                status = "skipped_budget".to_string();
                bump(&mut counts, "skipped_budget");
            } else if let Some((tag, bits)) = fsb5_pcm_format(bank.codec) {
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
                                status = "decoded-pcm".to_string();
                                bump(&mut counts, "decoded_pcm");
                            }
                            Err(_) => {
                                status = "failed".to_string();
                                bump(&mut counts, "failed");
                            }
                        }
                    }
                    Err(_) => {
                        status = "failed".to_string();
                        bump(&mut counts, "failed");
                    }
                }
            } else if bank.codec == FSB5_CODEC_VORBIS {
                let outcome = decode_vorbis_subsound(
                    &mut file,
                    data_start,
                    sub,
                    &decoder,
                    &output_dir,
                    bank.bank_index,
                    &mut row,
                );
                match outcome {
                    DecodeOutcome::Decoded => {
                        spent += sub.data_size;
                        status = "decoded".to_string();
                        bump(&mut counts, "decoded");
                    }
                    DecodeOutcome::SetupUnknown(setup_id) => {
                        status = format!("setup_unknown:{setup_id}");
                        bump(&mut counts, "setup_unknown");
                    }
                    DecodeOutcome::Refused(reason) => {
                        row["failure"] = json!(reason);
                        status = "refused".to_string();
                        bump(&mut counts, "refused");
                    }
                    DecodeOutcome::Failed(reason) => {
                        row["failure"] = json!(reason);
                        status = "failed".to_string();
                        bump(&mut counts, "failed");
                    }
                }
            } else {
                status = format!("not_decoded:{}", bank.codec);
                bump(&mut counts, "not_decoded");
            }
            row["status"] = json!(status);
            rows.push(row);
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
    let count = |class: &str| counts.get(class).copied().unwrap_or(0);
    let manifest = json!({
        "entries": rows,
        "format": "FMOD FSB5 (one or more banks concatenated)",
        "notes": [
            "PCM streams are rewrapped into WAV containers verbatim (status decoded-pcm)",
            "Vorbis streams are reconstructed into standard Ogg Vorbis (status decoded) and decoded to 16-bit PCM WAV through lewton; a setup id the pinned table does not carry is refused by name (setup_unknown:<crc>), never force-fit",
            "all other codec ids are named not_decoded:<codec>; nothing is played, decode is bytes only",
        ],
        "setup_table": {
            "asset": "fsb5_vorbis_setup_headers.bin",
            "entries": table_entries,
            "provenance": "FMOD Vorbis setup packets, community table lineage python-fsb5 / Fmod5Sharp / vgmstream; derived estate-side from the estate-provisioned vgmstream-cli r2168 binary and validated by bit-exact setup parse plus oracle decode comparison (ruling T2-D1)",
            "sha256": table_sha256,
        },
        "source_sha256": sha256,
        "totals": {
            "banks": banks.len(),
            "decoded": count("decoded"),
            "decoded_pcm": count("decoded_pcm"),
            "entries": total_subsounds,
            "failed": count("failed"),
            "not_decoded": count("not_decoded"),
            "refused": count("refused"),
            "setup_unknown": count("setup_unknown"),
            "skipped_budget": count("skipped_budget"),
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "fsb5_decode", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.coverage.examined = total_subsounds;
    evidence.coverage.total = total_subsounds;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "fsb5_decode",
        Confidence::Observed,
        json!({
            "banks": banks.len(),
            "bytes_written": spent,
            "entries": total_subsounds,
            "export_digest": digest,
            "format": "FMOD FSB5",
            "output_dir": output_dir.display().to_string(),
            "setup_table_entries": table_entries,
            "setup_table_sha256": table_sha256,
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

enum DecodeOutcome {
    Decoded,
    SetupUnknown(u32),
    Refused(String),
    Failed(String),
}

/// Decode one Vorbis subsound: reconstruct the Ogg,
/// write it, decode it to PCM, write the WAV. The
/// sample count must land exactly on the bank header's
/// declared count (excess from the final packet is
/// trimmed, as the granule positions prescribe; a
/// shortfall is a named failure).
#[allow(clippy::too_many_arguments)]
fn decode_vorbis_subsound(
    file: &mut File,
    data_start: u64,
    sub: &crate::audio_re::Fsb5Subsound,
    decoder: &dyn VorbisPcmDecoder,
    output_dir: &Path,
    bank_index: usize,
    row: &mut Value,
) -> DecodeOutcome {
    let Some(setup_id) = sub.vorbis_setup_id else {
        return DecodeOutcome::Refused(
            "vorbis sample carries no setup-id chunk (extra chunk 11)".to_string(),
        );
    };
    let setup = match setup_packet(setup_id) {
        Ok(Some(packet)) => packet,
        Ok(None) => return DecodeOutcome::SetupUnknown(setup_id),
        Err(error) => return DecodeOutcome::Failed(error),
    };
    let (Some(channels), Some(sample_rate)) = (sub.channels, sub.sample_rate) else {
        return DecodeOutcome::Refused(
            "vorbis sample header does not establish channels and sample rate".to_string(),
        );
    };
    let stream = match read_at(file, data_start, sub.data_size as usize) {
        Ok(bytes) => bytes,
        Err(error) => return DecodeOutcome::Failed(error.message.clone()),
    };
    let ogg = match reconstruct_vorbis_ogg(setup, channels, sample_rate, sub.num_samples, &stream) {
        Ok(ogg) => ogg,
        Err(error) => return DecodeOutcome::Failed(error),
    };
    let ogg_name = format!("bank{bank_index:02}_sub{:03}.ogg", sub.index);
    match write_atomic(&output_dir.join(&ogg_name), &ogg) {
        Ok(digest) => {
            row["artifact"] = json!({
                "bytes": ogg.len(),
                "kind": "decoded-ogg",
                "path": ogg_name,
                "sha256": digest,
            });
        }
        Err(error) => return DecodeOutcome::Failed(error.message.clone()),
    }
    let pcm = match decoder.decode_ogg_to_pcm(&ogg) {
        Ok(pcm) => pcm,
        Err(error) => return DecodeOutcome::Failed(error),
    };
    let channels_usize = channels as usize;
    let per_channel = pcm.len() / channels_usize.max(1);
    if (per_channel as u64) < sub.num_samples {
        return DecodeOutcome::Failed(format!(
            "decoded PCM is short: {per_channel} of {} declared samples per channel",
            sub.num_samples
        ));
    }
    let keep = (sub.num_samples as usize) * channels_usize;
    let pcm_bytes: Vec<u8> = pcm[..keep]
        .iter()
        .flat_map(|sample| sample.to_le_bytes())
        .collect();
    let wav = wrap_pcm_as_wav(&pcm_bytes, 1, 16, channels, sample_rate);
    let wav_name = format!("bank{bank_index:02}_sub{:03}.wav", sub.index);
    match write_atomic(&output_dir.join(&wav_name), &wav) {
        Ok(digest) => {
            row["decoded_artifact"] = json!({
                "bytes": wav.len(),
                "kind": "decoded-pcm",
                "path": wav_name,
                "sha256": digest,
            });
            DecodeOutcome::Decoded
        }
        Err(error) => DecodeOutcome::Failed(error.message.clone()),
    }
}

// ----------------------------------------------------------------
// Tests
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::{Config, ConfigFile};
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fathom-fsb5-decode-{tag}"));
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

    /// IEEE CRC32 (the setup-id keying), test-local.
    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    // ---- FSB5 fixture builder (mirrors audio_re's) ----

    struct FixtureSub {
        channels_code: u64,
        data: Vec<u8>,
        extras: Vec<(u32, Vec<u8>)>,
        num_samples: u64,
        rate_index: u64,
    }

    fn fixture_sub(num_samples: u64, data: Vec<u8>) -> FixtureSub {
        FixtureSub {
            channels_code: 1,
            data,
            extras: Vec::new(),
            num_samples,
            rate_index: 8,
        }
    }

    fn fsb5_bank_bytes(codec: u32, subs: &[FixtureSub]) -> Vec<u8> {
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
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"FSB5");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(subs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(headers.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&codec.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&[0u8; 8]);
        assert_eq!(out.len(), 60);
        out.extend_from_slice(&headers);
        out.extend_from_slice(&data);
        out
    }

    fn run_decode(tag: &str, bank: &[u8]) -> (Value, PathBuf) {
        let dir = scratch(tag);
        let target = write_temp(&dir, "in.resource", bank);
        let out_dir = dir.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let config = config_with_root(&dir);
        let args = json!({
            "target": target.display().to_string(),
            "output_dir": out_dir.display().to_string(),
        });
        let evidence = decode_fsb5(&Registry::default(), &config, &args).expect("decode run");
        let manifest: Value =
            serde_json::from_slice(&std::fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
        let _ = evidence;
        (manifest, out_dir)
    }

    #[test]
    fn validation_setup_table_asset_is_well_formed_and_exact() {
        let table = setup_table().expect("table parses");
        assert_eq!(table.len(), 161, "the community table carries 161 setups");
        for (setup_id, packet) in table {
            assert_eq!(
                crc32_ieee(packet),
                *setup_id,
                "entry key is the packet CRC32"
            );
            let exact = [1u32, 2, 6, 8].iter().any(|&channels| {
                parse_vorbis_setup(packet, channels).is_ok_and(|info| {
                    info.consumed_bits <= packet.len() * 8
                        && packet.len() * 8 - info.consumed_bits < 8
                })
            });
            assert!(exact, "setup {setup_id} parses bit-exactly");
        }
        // The three setups the banked Maji_Iki smoke
        // banks use, with their derived packet lengths.
        for (setup_id, length) in [
            (3605052372u32, 3771usize),
            (542711418, 4225),
            (1832501054, 3908),
        ] {
            let packet = setup_packet(setup_id)
                .unwrap()
                .expect("smoke setup present");
            assert_eq!(packet.len(), length, "smoke setup {setup_id} length");
        }
    }

    #[test]
    fn validation_pcm16_bank_decodes_to_wav() {
        let samples: [i16; 4] = [0, 1000, -1000, 32767];
        let mut pcm = Vec::new();
        for sample in samples {
            pcm.extend_from_slice(&sample.to_le_bytes());
        }
        let sub = fixture_sub(4, pcm.clone());
        let bank = fsb5_bank_bytes(2, &[sub]);
        let (manifest, out_dir) = run_decode("pcm16", &bank);
        assert_eq!(manifest["totals"]["decoded_pcm"], 1);
        let entry = &manifest["entries"][0];
        assert_eq!(entry["status"], "decoded-pcm");
        let wav = std::fs::read(out_dir.join("bank00_sub000.wav")).unwrap();
        // The subsound's stream span includes the
        // bank's 32-byte alignment padding (genuine
        // FSB5 layout: the stream runs to the next
        // offset / the data-section end).
        let mut padded = pcm.clone();
        padded.resize(32, 0);
        let expected = wrap_pcm_as_wav(&padded, 1, 16, 2, 44100);
        assert_eq!(wav, expected);
        std::fs::remove_dir_all(out_dir.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_unknown_setup_id_is_refused_by_name() {
        const UNKNOWN: u32 = 0x0BAD_F00D;
        assert!(
            setup_packet(UNKNOWN).unwrap().is_none(),
            "the fixture id must really be absent from the table"
        );
        let mut payload = Vec::new();
        payload.extend_from_slice(&UNKNOWN.to_le_bytes());
        payload.extend_from_slice(&[0u8; 8]); // seek-table bytes, unconsumed
        let mut sub = fixture_sub(100, vec![3, 0, 0, 0, 0]);
        sub.extras.push((11, payload));
        let bank = fsb5_bank_bytes(15, &[sub]);
        let (manifest, out_dir) = run_decode("unknown-setup", &bank);
        assert_eq!(manifest["totals"]["setup_unknown"], 1);
        assert_eq!(
            manifest["entries"][0]["status"],
            format!("setup_unknown:{UNKNOWN}")
        );
        std::fs::remove_dir_all(out_dir.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_vorbis_packet_with_header_bit_fails_by_name() {
        // A stream whose first packet opens with the
        // header-packet bit set must fail, not decode.
        let mut payload = Vec::new();
        payload.extend_from_slice(&3605052372u32.to_le_bytes());
        payload.extend_from_slice(&[0u8; 8]);
        let mut stream = Vec::new();
        stream.extend_from_slice(&5u16.to_le_bytes());
        stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        let mut sub = fixture_sub(100, stream);
        sub.extras.push((11, payload));
        let bank = fsb5_bank_bytes(15, &[sub]);
        let (manifest, out_dir) = run_decode("bad-packet", &bank);
        assert_eq!(manifest["totals"]["failed"], 1);
        assert_eq!(manifest["entries"][0]["status"], "failed");
        std::fs::remove_dir_all(out_dir.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_non_fsb5_target_is_refused() {
        let dir = scratch("not-fsb5");
        let target = write_temp(&dir, "in.bin", b"NOPE not a bank");
        let out_dir = dir.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let config = config_with_root(&dir);
        let args = json!({
            "target": target.display().to_string(),
            "output_dir": out_dir.display().to_string(),
        });
        assert!(decode_fsb5(&Registry::default(), &config, &args).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_reconstruction_pages_have_valid_crcs() {
        let setup = setup_packet(3605052372)
            .unwrap()
            .expect("smoke setup present");
        let info = parse_vorbis_setup(setup, 2).expect("setup parses");
        // Ten short packets in mode 0 (first byte 0x00:
        // audio bit clear, mode index 0).
        let mut stream = Vec::new();
        for _ in 0..10 {
            stream.extend_from_slice(&4u16.to_le_bytes());
            stream.extend_from_slice(&[0x00, 0x10, 0x20, 0x30]);
        }
        let ogg = reconstruct_vorbis_ogg(setup, 2, 44100, 0, &stream).expect("reconstruct");
        assert!(ogg.starts_with(b"OggS"));
        // Walk the pages; every CRC must verify.
        let mut cursor = 0usize;
        let mut pages = 0usize;
        let mut last_granule = 0i64;
        while cursor < ogg.len() {
            assert_eq!(&ogg[cursor..cursor + 4], b"OggS");
            let segment_count = usize::from(ogg[cursor + 26]);
            let body_len: usize = ogg[cursor + 27..cursor + 27 + segment_count]
                .iter()
                .map(|&s| usize::from(s))
                .sum();
            let page_len = 27 + segment_count + body_len;
            let stored = u32::from_le_bytes(ogg[cursor + 22..cursor + 26].try_into().unwrap());
            let mut page = ogg[cursor..cursor + page_len].to_vec();
            page[22..26].copy_from_slice(&[0, 0, 0, 0]);
            assert_eq!(ogg_crc(&page), stored, "page {pages} CRC verifies");
            last_granule = i64::from_le_bytes(ogg[cursor + 6..cursor + 14].try_into().unwrap());
            cursor += page_len;
            pages += 1;
        }
        assert!(pages >= 2, "headers and audio take at least two pages");
        // Granule expectation from mode 0's block size.
        let block = if info.mode_blockflags[0] {
            VORBIS_BLOCK_LONG
        } else {
            VORBIS_BLOCK_SHORT
        };
        let expected = i64::from(block) / 2 * 9; // packets 2..10 each add (b+b)/4 = b/2
        assert_eq!(last_granule, expected, "final granule from mode blocksizes");
    }
}
