//! Clean-room Unity Texture2D codec (D-1654 rungs 1-2).
//!
//! Scope: decode Texture2D objects whose TextureFormat is
//! DXT1 (10, BC1) or DXT5 (12, BC3) — rung 1 — or one of
//! the uncompressed formats of rung 2 (Alpha8 1, ARGB4444
//! 2, RGB24 3, RGBA32 4, ARGB32 5, RGB565 7, RGBA4444 13,
//! RGBAHalf 17, RFloat 18, RGBAFloat 20, R8 63), or BC7
//! (25, BPTC) — rung 3 — or the Crunched wrappers of
//! rung 4 (DXT1Crunched 28, DXT5Crunched 29: a Crunch
//! entropy-coded stream that unpacks to the plain DXT1 /
//! DXT5 mip chain, which then decodes by the rung 1 path),
//! or BC6H (24, BPTC float, unsigned form) — rung 5
//! into RGBA pixels, end to end: serialized object bytes
//! -> metadata + image-data placement -> per-mip-level
//! RGBA buffers.
//!
//! Spec provenance (implementation inputs, nothing else):
//! - Microsoft, "Block Compression (Direct3D 10)": the BC1 and
//!   BC3 sections (4x4 blocks; RGB565 endpoints; the four-color
//!   interpolation color_2 = 2/3*c0 + 1/3*c1, color_3 =
//!   1/3*c0 + 2/3*c1; the three-color form color_2 =
//!   1/2*c0 + 1/2*c1 with color_3 transparent; the BC3 alpha
//!   tables with six interpolated values when alpha_0 >
//!   alpha_1 and four plus the 0/255 pair otherwise) and
//!   "Virtual Size versus Physical Size" (levels below 4x4 are
//!   still stored as one padded block).
//! - Microsoft, "Texture Block Compression in Direct3D 11":
//!   BC1 = DXT1 (8 bytes per block), BC3 = DXT5 (16 bytes).
//! - Khronos GL_EXT_texture_compression_s3tc: cross-reference
//!   for the endpoint-ordering rule (color_0 > color_1 selects
//!   the four-color form) and the RGB565 bit layout.
//! - Microsoft, "BC7 Format" and "BC7 Format Mode
//!   Reference", and the Khronos GL_ARB_texture_compression_bptc
//!   appendix (the same BPTC text): the eight BC7 modes and
//!   their bit allocations (mode table M), the partition
//!   tables P2/P3, the anchor-index tables A2/A3a/A3b, the
//!   6-bit interpolation factors for 2/3/4-bit indices, the
//!   interpolation `((64 - w) * e0 + w * e1 + 32) >> 6`, the
//!   endpoint P-bit rule (the P-bit is the new least
//!   significant bit of each component) and the endpoint
//!   unquantization (left-shift to bit 7, replicate the top
//!   bits down), the rotation swaps for modes 4 and 5, and
//!   the reserved all-zero block decoding to (0, 0, 0, 0).
//! - Microsoft, "BC6H Format", and the Khronos
//!   GL_ARB_texture_compression_bptc appendix's float
//!   section (the same BPTC text): the fourteen BC6H modes
//!   and their endpoint precisions and delta widths (table
//!   MF), the per-mode endpoint bit layouts (table F: a
//!   field written `v[a:b]` with a < b takes its bits in
//!   reverse order, the first stream bit landing on bit b),
//!   the two-subset partition table (the first 32 rows of
//!   the BC7 P2 table) and its anchor table (the first 32
//!   entries of A2), the endpoint sign-extension and
//!   delta-transform rules, the unquantize /
//!   finish-unquantize pair, and the reserved modes
//!   (19/23/27/31) decoding to (0, 0, 0, 1). The 5-bit
//!   partition field sits after the endpoint fields and
//!   before the indices — a placement the documents leave
//!   to the layout tables, pinned here by the rung 5
//!   differential (the other placement disagrees on every
//!   two-subset block). Unity's BC6H code names the
//!   unsigned form; the signed form has no TextureFormat
//!   code and is not decoded. The half-to-byte conversion
//!   of the decoded texel (clamp to [0, 1], scale by 255,
//!   round to nearest) is the oracle's, pinned by the
//!   rung 5 differential; it differs from rung 2's
//!   truncating float conversion, which its own
//!   differential pinned for the plain float formats.
//! - Unity's public TextureFormat documentation: the format
//!   codes and the uncompressed channel layouts (byte and
//!   nibble order follow the format name's channel order;
//!   the 16-bit formats are little-endian). IEEE 754 for
//!   the half and float channels.
//! - The Crunch bitstream format as published in the
//!   open-source crunch reference (Binomial LLC, zlib-style
//!   licence): the packed big-endian header (signature,
//!   header and data CRC16s, palette and table segment
//!   directory, per-level offsets), the static-Huffman
//!   data-model wire form (code-length alphabet with its
//!   run codes), the delta-coded endpoint and selector
//!   palettes, and the 2x2-block reference scheme of the
//!   level unpacker. The grammar implemented here is the
//!   pre-chunk "crnd" grammar Unity's encoder emits:
//!   measured on held corpus streams, the chunk-era
//!   grammar of the current reference does not decode
//!   Unity streams (0 of 65,536 first-specimen blocks
//!   agree), while the pre-chunk grammar closes bit-exact
//!   against two independent oracles (the compiled
//!   reference decompressor and texture2ddecoder's
//!   Unity-crunch build) on every specimen — the variant
//!   characterization is recorded in the rung 4 record.
//! - Texture2D serialized layouts: estate measurement only
//!   (D-1654 rung 0 census): one layout is pinned per Unity
//!   generator version and validated by the size-arithmetic
//!   check (expected mip-chain bytes == recorded complete
//!   image size); layouts are never raced per object. The
//!   field block between the mip count and the image-data
//!   length, and the StreamingInfo tail (offset, size, path),
//!   were measured from held titles' object bytes in the
//!   census follow-up probes recorded in the rung record.
//!
//! Conventions the public documents do not state were
//! pinned by the differential against the oracle, never
//! assumed (rung 2 record): the vertical flip (rung 1);
//! Alpha8 decodes as black under the recorded alpha;
//! the plain RGB565 expansion is shift-only, unlike the
//! BC endpoints' bit replication; float channels clamp
//! to [0, 1], scale by 255, and truncate.
//!
//! AssetRipper is a black-box test oracle only (differential
//! fixtures); no decoder implementation was consulted.
//!
//! Boundaries (stated, never silent): the Crunched support
//! of rung 4 covers the DXT1/DXT5 payloads only — a
//! crunched stream whose header names another payload
//! format, a segmented stream (level data held outside
//! the stream), and a stream with faces other than 1 all
//! refuse by name; every still-unsupported format (the
//! BC4 / BC5 pair, ETC, ASTC, and the tail) is
//! rejected by the decoder with a typed error; R8 decodes
//! from the documented layout but carries no differential
//! fixture yet (its only census carriers are
//! bundle-resident or in an unwalked title — rung 2
//! record); streamed image data is resolved by the
//! caller supplying the resource (.resS) bytes — this module
//! never touches the filesystem for image data; the
//! `decode_unity_textures` tool resolves streamed data only
//! against a resource that belongs to the SerializedFile's
//! own container: a `.resS` node of the same UnityFS bundle
//! when the SerializedFile is bundle-resident, or a resource
//! file that is a sibling of the SerializedFile (or of its
//! bundle): a plain sibling name, or a bundle
//! `archive:/<cab>/<name>.resS` path whose final component
//! names that sibling. The recorded path is never followed
//! beyond the SerializedFile's own directory.

use serde_json::{Value, json};
use std::fmt;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{TEXTURE_DIMENSION_MAX, UNITY_EXTRACT_BYTES_MAX, UNITY_OBJECTS_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::unity::parse_serialized_file_capped;

/// TextureFormat code for DXT1 (Unity public enum documentation).
pub const TEXTURE_FORMAT_DXT1: i32 = 10;
/// TextureFormat code for DXT5 (Unity public enum documentation).
pub const TEXTURE_FORMAT_DXT5: i32 = 12;
/// TextureFormat code for BC6H (Unity public enum
/// documentation): the unsigned BPTC float format.
pub const TEXTURE_FORMAT_BC6H: i32 = 24;
/// TextureFormat code for BC7 (Unity public enum documentation).
pub const TEXTURE_FORMAT_BC7: i32 = 25;
/// TextureFormat code for DXT1Crunched (Unity public enum
/// documentation): a Crunch stream unpacking to DXT1.
pub const TEXTURE_FORMAT_DXT1_CRUNCHED: i32 = 28;
/// TextureFormat code for DXT5Crunched (Unity public enum
/// documentation): a Crunch stream unpacking to DXT5.
pub const TEXTURE_FORMAT_DXT5_CRUNCHED: i32 = 29;
/// TextureFormat code for Alpha8 (Unity public enum documentation).
pub const TEXTURE_FORMAT_ALPHA8: i32 = 1;
/// TextureFormat code for ARGB4444 (Unity public enum documentation).
pub const TEXTURE_FORMAT_ARGB4444: i32 = 2;
/// TextureFormat code for RGB24 (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGB24: i32 = 3;
/// TextureFormat code for RGBA32 (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGBA32: i32 = 4;
/// TextureFormat code for ARGB32 (Unity public enum documentation).
pub const TEXTURE_FORMAT_ARGB32: i32 = 5;
/// TextureFormat code for RGB565 (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGB565: i32 = 7;
/// TextureFormat code for RGBA4444 (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGBA4444: i32 = 13;
/// TextureFormat code for RGBAHalf (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGBAHALF: i32 = 17;
/// TextureFormat code for RFloat (Unity public enum documentation).
pub const TEXTURE_FORMAT_RFLOAT: i32 = 18;
/// TextureFormat code for RGBAFloat (Unity public enum documentation).
pub const TEXTURE_FORMAT_RGBAFLOAT: i32 = 20;
/// TextureFormat code for R8 (Unity public enum documentation).
pub const TEXTURE_FORMAT_R8: i32 = 63;
/// Class id of Texture2D in a SerializedFile.
const CLASS_TEXTURE_2D: i64 = 28;
/// Largest decoded RGBA output one decode may produce.
pub const DECODED_BYTES_MAX: usize = 268_435_456;
/// Largest image-data payload one texture may carry here
/// (the estate extract budget bounds files end to end).
pub const IMAGE_DATA_BYTES_MAX: usize = 536_870_912;
/// Trailing zero padding tolerated after the StreamingInfo
/// path (measured maximum on held titles: 28 bytes).
const TRAILING_PAD_BYTES_MAX: usize = 64;
/// SerializedFiles the decode tool visits in one run
/// (loose files plus bundle-resident SerializedFiles;
/// the directory walk itself is the census walk's,
/// bounded by its own file and depth caps).
const TOOL_FILES_MAX: usize = 512;

/// A typed codec failure. Expected bad input lands here,
/// never in a panic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TextureError {
    /// The payload ends before a required field or block.
    Truncated { context: &'static str },
    /// A dimension is zero or above the texture bound.
    InvalidDimensions { width: i32, height: i32 },
    /// The mip count cannot belong to the dimensions.
    InvalidMipCount { mip_count: i32 },
    /// The format code is outside the documented enum window.
    InvalidFormatCode { code: i32 },
    /// Recorded complete image size disagrees with the
    /// size arithmetic for the format and dimensions.
    ImageSizeMismatch { recorded: i64, expected: u64 },
    /// The image-data length is neither zero (streamed) nor
    /// the recorded complete image size (inline).
    InvalidImageDataLength {
        length: i64,
        complete_image_size: i32,
    },
    /// The StreamingInfo tail disagrees with the metadata
    /// (wrong size, missing path, nonzero inline stream...).
    InvalidStreamingInfo { context: &'static str },
    /// Non-zero or oversized trailing bytes after the object.
    InvalidTrailingBytes { count: usize },
    /// The format is not one this codec decodes.
    UnsupportedFormat { code: i32 },
    /// No layout is pinned for this Unity generator version.
    UnsupportedLayout { version: String },
    /// A decode would exceed a named bound.
    LimitExceeded { context: &'static str },
    /// Streamed data was required but not supplied, or the
    /// supplied resource does not cover the recorded range.
    ResourceUnavailable { context: &'static str },
    /// A Crunched stream disagrees with its own header, its
    /// CRC16s, the Texture2D record it was stored under, or
    /// the Crunch grammar (rung 4). The context names the
    /// exact check that refused it.
    InvalidCrunchStream { context: &'static str },
}

impl fmt::Display for TextureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TextureError::Truncated { context } => write!(f, "truncated: {context}"),
            TextureError::InvalidDimensions { width, height } => {
                write!(f, "invalid dimensions {width}x{height}")
            }
            TextureError::InvalidMipCount { mip_count } => {
                write!(f, "invalid mip count {mip_count}")
            }
            TextureError::InvalidFormatCode { code } => {
                write!(f, "invalid TextureFormat code {code}")
            }
            TextureError::ImageSizeMismatch { recorded, expected } => write!(
                f,
                "complete image size {recorded} != expected mip-chain size {expected}"
            ),
            TextureError::InvalidImageDataLength {
                length,
                complete_image_size,
            } => write!(
                f,
                "image data length {length} is neither 0 nor {complete_image_size}"
            ),
            TextureError::InvalidStreamingInfo { context } => {
                write!(f, "invalid streaming info: {context}")
            }
            TextureError::InvalidTrailingBytes { count } => {
                write!(f, "invalid trailing bytes: {count}")
            }
            TextureError::UnsupportedFormat { code } => {
                write!(
                    f,
                    "unsupported TextureFormat code {code} (supported: DXT1/DXT5, \
                     BC6H, BC7, DXT1Crunched/DXT5Crunched, and the rung 2 \
                     uncompressed family)"
                )
            }
            TextureError::UnsupportedLayout { version } => {
                write!(f, "no pinned Texture2D layout for Unity version {version}")
            }
            TextureError::LimitExceeded { context } => {
                write!(f, "limit exceeded: {context}")
            }
            TextureError::ResourceUnavailable { context } => {
                write!(f, "resource unavailable: {context}")
            }
            TextureError::InvalidCrunchStream { context } => {
                write!(f, "invalid crunched stream: {context}")
            }
        }
    }
}

impl std::error::Error for TextureError {}

/// The pixel formats this codec decodes: the block
/// formats of rung 1 (DXT1/DXT5) and the uncompressed
/// family of rung 2. Channel layouts are Unity's public
/// TextureFormat documentation: byte and nibble order
/// follow the format name's channel order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PixelFormat {
    /// DXT1 (TextureFormat 10): 8 bytes per 4x4 block.
    Bc1,
    /// DXT5 (TextureFormat 12): 16 bytes per 4x4 block.
    Bc3,
    /// BC6H (TextureFormat 24): 16 bytes per 4x4 block,
    /// HDR RGB endpoints in the unsigned half-float form.
    Bc6h,
    /// BC7 (TextureFormat 25): 16 bytes per 4x4 block,
    /// eight modes (BPTC).
    Bc7,
    /// DXT1Crunched (TextureFormat 28): a Crunch stream
    /// that unpacks to the DXT1 mip chain. The size views
    /// (`block_bytes`, `expected_image_size`) describe the
    /// unpacked chain; the stored stream is self-describing
    /// and carries its own length.
    Bc1Crunched,
    /// DXT5Crunched (TextureFormat 29): a Crunch stream
    /// that unpacks to the DXT5 mip chain.
    Bc3Crunched,
    /// Alpha8 (TextureFormat 1): one alpha byte per pixel.
    Alpha8,
    /// ARGB4444 (TextureFormat 2): little-endian 16-bit,
    /// nibbles A, R, G, B from the high nibble down.
    Argb4444,
    /// RGB24 (TextureFormat 3): bytes R, G, B per pixel.
    Rgb24,
    /// RGBA32 (TextureFormat 4): bytes R, G, B, A per pixel.
    Rgba32,
    /// ARGB32 (TextureFormat 5): bytes A, R, G, B per pixel.
    Argb32,
    /// RGB565 (TextureFormat 7): little-endian 16-bit
    /// R5 G6 B5 (the BC endpoint layout).
    Rgb565,
    /// RGBA4444 (TextureFormat 13): little-endian 16-bit,
    /// nibbles R, G, B, A from the high nibble down.
    Rgba4444,
    /// RGBAHalf (TextureFormat 17): four IEEE 754 half
    /// floats (R, G, B, A) per pixel, 8 bytes.
    RgbaHalf,
    /// RFloat (TextureFormat 18): one IEEE 754 float
    /// (red) per pixel.
    RFloat,
    /// RGBAFloat (TextureFormat 20): four IEEE 754 floats
    /// (R, G, B, A) per pixel, 16 bytes.
    RgbaFloat,
    /// R8 (TextureFormat 63): one red byte per pixel.
    R8,
}

impl PixelFormat {
    /// Map a TextureFormat code to a decodable format.
    pub fn from_format_code(code: i32) -> Result<PixelFormat, TextureError> {
        match code {
            TEXTURE_FORMAT_DXT1 => Ok(PixelFormat::Bc1),
            TEXTURE_FORMAT_DXT5 => Ok(PixelFormat::Bc3),
            TEXTURE_FORMAT_BC6H => Ok(PixelFormat::Bc6h),
            TEXTURE_FORMAT_BC7 => Ok(PixelFormat::Bc7),
            TEXTURE_FORMAT_DXT1_CRUNCHED => Ok(PixelFormat::Bc1Crunched),
            TEXTURE_FORMAT_DXT5_CRUNCHED => Ok(PixelFormat::Bc3Crunched),
            TEXTURE_FORMAT_ALPHA8 => Ok(PixelFormat::Alpha8),
            TEXTURE_FORMAT_ARGB4444 => Ok(PixelFormat::Argb4444),
            TEXTURE_FORMAT_RGB24 => Ok(PixelFormat::Rgb24),
            TEXTURE_FORMAT_RGBA32 => Ok(PixelFormat::Rgba32),
            TEXTURE_FORMAT_ARGB32 => Ok(PixelFormat::Argb32),
            TEXTURE_FORMAT_RGB565 => Ok(PixelFormat::Rgb565),
            TEXTURE_FORMAT_RGBA4444 => Ok(PixelFormat::Rgba4444),
            TEXTURE_FORMAT_RGBAHALF => Ok(PixelFormat::RgbaHalf),
            TEXTURE_FORMAT_RFLOAT => Ok(PixelFormat::RFloat),
            TEXTURE_FORMAT_RGBAFLOAT => Ok(PixelFormat::RgbaFloat),
            TEXTURE_FORMAT_R8 => Ok(PixelFormat::R8),
            _ => Err(TextureError::UnsupportedFormat { code }),
        }
    }

    /// The TextureFormat code of this format.
    pub fn format_code(self) -> i32 {
        match self {
            PixelFormat::Bc1 => TEXTURE_FORMAT_DXT1,
            PixelFormat::Bc3 => TEXTURE_FORMAT_DXT5,
            PixelFormat::Bc6h => TEXTURE_FORMAT_BC6H,
            PixelFormat::Bc7 => TEXTURE_FORMAT_BC7,
            PixelFormat::Bc1Crunched => TEXTURE_FORMAT_DXT1_CRUNCHED,
            PixelFormat::Bc3Crunched => TEXTURE_FORMAT_DXT5_CRUNCHED,
            PixelFormat::Alpha8 => TEXTURE_FORMAT_ALPHA8,
            PixelFormat::Argb4444 => TEXTURE_FORMAT_ARGB4444,
            PixelFormat::Rgb24 => TEXTURE_FORMAT_RGB24,
            PixelFormat::Rgba32 => TEXTURE_FORMAT_RGBA32,
            PixelFormat::Argb32 => TEXTURE_FORMAT_ARGB32,
            PixelFormat::Rgb565 => TEXTURE_FORMAT_RGB565,
            PixelFormat::Rgba4444 => TEXTURE_FORMAT_RGBA4444,
            PixelFormat::RgbaHalf => TEXTURE_FORMAT_RGBAHALF,
            PixelFormat::RFloat => TEXTURE_FORMAT_RFLOAT,
            PixelFormat::RgbaFloat => TEXTURE_FORMAT_RGBAFLOAT,
            PixelFormat::R8 => TEXTURE_FORMAT_R8,
        }
    }

    /// Bytes per pixel for the uncompressed formats;
    /// `None` for the block-compressed formats, whose
    /// storage unit is the 4x4 block.
    pub fn bytes_per_pixel(self) -> Option<usize> {
        match self {
            PixelFormat::Bc1
            | PixelFormat::Bc3
            | PixelFormat::Bc6h
            | PixelFormat::Bc7
            | PixelFormat::Bc1Crunched
            | PixelFormat::Bc3Crunched => None,
            PixelFormat::Alpha8 | PixelFormat::R8 => Some(1),
            PixelFormat::Argb4444 | PixelFormat::Rgb565 | PixelFormat::Rgba4444 => Some(2),
            PixelFormat::Rgb24 => Some(3),
            PixelFormat::Rgba32 | PixelFormat::Argb32 | PixelFormat::RFloat => Some(4),
            PixelFormat::RgbaHalf => Some(8),
            PixelFormat::RgbaFloat => Some(16),
        }
    }

    /// Bytes per 4x4 block for the block-compressed
    /// formats; `None` for the uncompressed formats.
    pub fn block_bytes(self) -> Option<usize> {
        match self {
            PixelFormat::Bc1 => Some(8),
            PixelFormat::Bc3 => Some(16),
            PixelFormat::Bc6h => Some(16),
            PixelFormat::Bc7 => Some(16),
            // The Crunched variants size by the block of
            // the chain they unpack to (see the variant
            // docs): the stored stream's own length is in
            // its header, never in this arithmetic.
            PixelFormat::Bc1Crunched => Some(8),
            PixelFormat::Bc3Crunched => Some(16),
            _ => None,
        }
    }

    /// The plain block format a Crunched stream unpacks
    /// to, or `None` for the non-Crunched formats.
    pub fn crunched_underlying(self) -> Option<PixelFormat> {
        match self {
            PixelFormat::Bc1Crunched => Some(PixelFormat::Bc1),
            PixelFormat::Bc3Crunched => Some(PixelFormat::Bc3),
            _ => None,
        }
    }

    /// Short name for records.
    pub fn name(self) -> &'static str {
        match self {
            PixelFormat::Bc1 => "DXT1",
            PixelFormat::Bc3 => "DXT5",
            PixelFormat::Bc6h => "BC6H",
            PixelFormat::Bc7 => "BC7",
            PixelFormat::Bc1Crunched => "DXT1Crunched",
            PixelFormat::Bc3Crunched => "DXT5Crunched",
            PixelFormat::Alpha8 => "Alpha8",
            PixelFormat::Argb4444 => "ARGB4444",
            PixelFormat::Rgb24 => "RGB24",
            PixelFormat::Rgba32 => "RGBA32",
            PixelFormat::Argb32 => "ARGB32",
            PixelFormat::Rgb565 => "RGB565",
            PixelFormat::Rgba4444 => "RGBA4444",
            PixelFormat::RgbaHalf => "RGBAHalf",
            PixelFormat::RFloat => "RFloat",
            PixelFormat::RgbaFloat => "RGBAFloat",
            PixelFormat::R8 => "R8",
        }
    }
}

/// One serialized Texture2D layout, pinned per Unity era by
/// the rung 0 census (never raced per object).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextureLayout {
    /// Unity 5.x - 2017.1: fields directly after the name.
    Legacy,
    /// Unity 2017.4 - 2019.x: 8 prefix bytes, no mips-stripped.
    Legacy8,
    /// Unity 2020.x - 2021.x: 8 prefix bytes + mips-stripped.
    Modern,
    /// Unity 2022.0 - 2022.1: 8 prefix bytes +
    /// mips-stripped, structural tail WITHOUT the
    /// mipmap-limit group string — that field does not
    /// exist in this era's Texture2D serialization
    /// (measured on a 2022.1.23f1 holding: the typetree
    /// carries no such field and a hand-walk of a real
    /// payload closes exact-consumption without it;
    /// TEX-2022 cure record). Walking the group string
    /// here shifts the whole tail and every texture
    /// fails at the platform blob.
    Modern21,
    /// Unity 2022.2+: 8 prefix bytes + mips-stripped, and a
    /// tail that carries the mipmap-limit group string
    /// (absent in the 2021 form), so the tail is walked
    /// structurally, never as a fixed word count — the
    /// group string and the platform blob are
    /// variable-length fields.
    Modern22,
    /// Unity 2022.3.62f3: modern prefix and a 15-word settings tail.
    /// The exact-version pin in `pinned_for_generator_version`
    /// keeps this measured fixed-tail form for that version
    /// alongside the structural 2022.2+ walk (Modern22).
    ModernExtended,
    /// Unity 6000.x: 4 prefix bytes + mips-stripped.
    Unity6,
}

impl TextureLayout {
    /// Pin the layout for a SerializedFile generator version
    /// (the census era map). `None` = unmeasured era, a typed
    /// boundary for the caller, never a guess.
    pub fn pinned_for_generator_version(version: &str) -> Option<TextureLayout> {
        if version == "2022.3.62f3" {
            return Some(TextureLayout::ModernExtended);
        }
        if version == "0.0.0" {
            // Measured in the census: files reporting 0.0.0
            // size-check as modern (296/296 exact).
            return Some(TextureLayout::Modern);
        }
        let mut parts = version.split('.');
        let major: i64 = parts.next()?.parse().ok()?;
        let minor: i64 = parts.next().unwrap_or("0").parse().ok()?;
        match (major, minor) {
            (5, _) | (2017, 0..=1) => Some(TextureLayout::Legacy),
            (2017, _) | (2018, _) | (2019, _) => Some(TextureLayout::Legacy8),
            (2020, _) | (2021, _) => Some(TextureLayout::Modern),
            (2022, 0..=1) => Some(TextureLayout::Modern21),
            (2022, _) => Some(TextureLayout::Modern22),
            (6000, _) => Some(TextureLayout::Unity6),
            _ => None,
        }
    }

    /// Record name for manifests and the rung record.
    pub fn name(self) -> &'static str {
        match self {
            TextureLayout::Legacy => "legacy",
            TextureLayout::Legacy8 => "legacy8",
            TextureLayout::Modern => "modern",
            TextureLayout::Modern21 => "modern21",
            TextureLayout::Modern22 => "modern22",
            TextureLayout::ModernExtended => "modern_extended",
            TextureLayout::Unity6 => "unity6",
        }
    }

    /// Bytes between the name and the width field.
    fn prefix_skip_bytes(self) -> usize {
        match self {
            TextureLayout::Legacy => 0,
            TextureLayout::Legacy8
            | TextureLayout::Modern
            | TextureLayout::Modern21
            | TextureLayout::Modern22
            | TextureLayout::ModernExtended => 8,
            TextureLayout::Unity6 => 4,
        }
    }

    /// Whether an m_MipsStripped field sits between the
    /// complete image size and the format code.
    fn has_mips_stripped(self) -> bool {
        matches!(
            self,
            TextureLayout::Modern
                | TextureLayout::Modern21
                | TextureLayout::Modern22
                | TextureLayout::ModernExtended
                | TextureLayout::Unity6
        )
    }

    /// I32 words between the mip count and the image-data
    /// length (texture settings + state fields; measured per
    /// era from held titles' object bytes, rung record).
    /// Only the fixed-tail layouts use this; the structural
    /// layouts walk their tail field by field instead (see
    /// `skip_tail`), and for them this is the all-empty
    /// tail's word count, which the synthetic fixture
    /// builder writes.
    fn tail_settings_words(self) -> usize {
        match self {
            TextureLayout::Legacy => 9,
            TextureLayout::Legacy8 => 12,
            TextureLayout::Modern => 13,
            TextureLayout::Modern21 => 13,
            TextureLayout::Modern22 => 15,
            TextureLayout::ModernExtended => 15,
            TextureLayout::Unity6 => 15,
        }
    }

    /// Whether the era's tail carries the mipmap-limit
    /// group string after the flag bools (the 2022.2+ form;
    /// the media census's tail walk tries it as its first
    /// variant and closes exact-consumption on it).
    fn has_mip_limit_group(self) -> bool {
        matches!(self, TextureLayout::Modern22 | TextureLayout::Unity6)
    }

    /// Whether the tail is walked structurally (flag
    /// bools, the optional group string, streaming fields,
    /// texture settings, platform blob, in the media
    /// census's order) rather than skipped as a fixed word
    /// count. The structural walk is exact for the
    /// fixed-tail eras it replaces when their variable
    /// fields are empty, and stays exact when the group
    /// string or platform blob carry bytes — the case the
    /// fixed count misparses (measured on 2022-era bundle
    /// textures, gap-1 record).
    fn has_structural_tail(self) -> bool {
        matches!(
            self,
            TextureLayout::Modern
                | TextureLayout::Modern21
                | TextureLayout::Modern22
                | TextureLayout::Unity6
        )
    }

    /// Advance `cursor` past the tail between the mip
    /// count and the image-data length, under this layout.
    fn skip_tail(self, cursor: &mut Cursor<'_>) -> Result<(), TextureError> {
        if !self.has_structural_tail() {
            return cursor.skip(self.tail_settings_words() * 4, "texture settings tail");
        }
        cursor.skip(3, "texture flag bools")?;
        if self.has_mip_limit_group() {
            cursor.align();
            let _group = cursor.read_string("mip limit group")?;
        }
        cursor.skip(1, "streaming mipmaps bool")?;
        cursor.skip(12, "streaming priority / image count / dimension")?;
        cursor.skip(24, "GL texture settings")?;
        cursor.skip(4, "lightmap format")?;
        cursor.skip(4, "color space")?;
        cursor.align();
        let blob_len = cursor.read_i32("platform blob length")?;
        if blob_len < 0 {
            return Err(TextureError::Truncated {
                context: "platform blob length",
            });
        }
        let blob_len = usize::try_from(blob_len).map_err(|_| TextureError::LimitExceeded {
            context: "platform blob length",
        })?;
        cursor.skip(blob_len, "platform blob")?;
        cursor.align();
        Ok(())
    }

    /// Byte width of the StreamingInfo offset field.
    fn stream_offset_bytes(self) -> usize {
        match self {
            TextureLayout::Legacy | TextureLayout::Legacy8 => 4,
            TextureLayout::Modern
            | TextureLayout::Modern21
            | TextureLayout::Modern22
            | TextureLayout::ModernExtended
            | TextureLayout::Unity6 => 8,
        }
    }
}

/// Where a texture's image data lives.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImagePlacement {
    /// Inline in the object payload (`m_ImageData`).
    Inline(Vec<u8>),
    /// In an external resource file (`.resS`), at a byte
    /// offset, with the resource path as recorded.
    Streamed {
        /// Byte offset inside the resource file.
        offset: u64,
        /// Byte count (== the complete image size).
        size: u32,
        /// The recorded resource path (e.g.
        /// `resources.assets.resS`, or an `archive:/` path
        /// for bundle-resident files).
        path: String,
    },
}

/// A parsed Texture2D object: metadata plus image-data
/// placement. Pixel decode is a separate step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Texture2dObject {
    /// The object's `m_Name`.
    pub name: String,
    /// Base-level width in pixels.
    pub width: u32,
    /// Base-level height in pixels.
    pub height: u32,
    /// The recorded `m_CompleteImageSize` (full mip chain).
    pub complete_image_size: u32,
    /// The raw TextureFormat code.
    pub format_code: i32,
    /// Number of mip levels in the chain.
    pub mip_count: u32,
    /// The pinned layout this object was parsed under.
    pub layout: TextureLayout,
    /// Inline bytes or the streaming location.
    pub placement: ImagePlacement,
}

/// A bounded cursor over one object payload.
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
    little: bool,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], little: bool) -> Cursor<'a> {
        Cursor {
            bytes,
            position: 0,
            little,
        }
    }

    fn read_i32(&mut self, context: &'static str) -> Result<i32, TextureError> {
        let raw = self
            .bytes
            .get(
                self.position
                    ..self
                        .position
                        .checked_add(4)
                        .ok_or(TextureError::LimitExceeded {
                            context: "offset arithmetic",
                        })?,
            )
            .ok_or(TextureError::Truncated { context })?;
        self.position += 4;
        Ok(if self.little {
            i32::from_le_bytes(raw.try_into().unwrap())
        } else {
            i32::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_u32(&mut self, context: &'static str) -> Result<u32, TextureError> {
        Ok(self.read_i32(context)? as u32)
    }

    /// Advance to the next 4-byte boundary (the
    /// SerializedFile alignment rule for array/string
    /// fields, the same rule the census walk applies).
    fn align(&mut self) {
        self.position = self.position.div_ceil(4) * 4;
    }

    fn skip(&mut self, count: usize, context: &'static str) -> Result<(), TextureError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(TextureError::LimitExceeded {
                context: "offset arithmetic",
            })?;
        if end > self.bytes.len() {
            return Err(TextureError::Truncated { context });
        }
        self.position = end;
        Ok(())
    }

    fn read_bytes(
        &mut self,
        count: usize,
        context: &'static str,
    ) -> Result<&'a [u8], TextureError> {
        let end = self
            .position
            .checked_add(count)
            .ok_or(TextureError::LimitExceeded {
                context: "offset arithmetic",
            })?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(TextureError::Truncated { context })?;
        self.position = end;
        Ok(slice)
    }

    /// Read a length-prefixed, 4-aligned serialized string
    /// (the SerializedFile string rule the census walk uses).
    fn read_string(&mut self, context: &'static str) -> Result<String, TextureError> {
        let field_start = self.position;
        let length = self.read_i32(context)?;
        if length < 0 {
            return Err(TextureError::Truncated { context });
        }
        let length = usize::try_from(length).map_err(|_| TextureError::LimitExceeded {
            context: "string length",
        })?;
        if length > self.bytes.len() {
            return Err(TextureError::Truncated { context });
        }
        let content = self.read_bytes(length, context)?;
        let text = String::from_utf8(content.to_vec()).map_err(|_| TextureError::Truncated {
            context: "string is not UTF-8",
        })?;
        // Strings are padded to a 4-byte boundary.
        let field_len = 4usize
            .checked_add(length)
            .ok_or(TextureError::LimitExceeded {
                context: "offset arithmetic",
            })?;
        let aligned_len = field_len
            .checked_add(3)
            .ok_or(TextureError::LimitExceeded {
                context: "offset arithmetic",
            })?
            / 4
            * 4;
        let target = field_start
            .checked_add(aligned_len)
            .ok_or(TextureError::LimitExceeded {
                context: "offset arithmetic",
            })?
            .min(self.bytes.len());
        self.position = target;
        Ok(text)
    }
}

/// Expected byte size of one mip level: whole 4x4
/// blocks for the block formats, an exact pixel count
/// times the bytes per pixel for the uncompressed
/// formats (no row padding in either family).
pub fn level_byte_size(format: PixelFormat, width: u32, height: u32) -> u64 {
    if let Some(bytes_per_pixel) = format.bytes_per_pixel() {
        return u64::from(width) * u64::from(height) * bytes_per_pixel as u64;
    }
    // Block formats: exactly one of the two size views is
    // `Some` per format by construction; a format with
    // neither would size to 0 and fail the caller's
    // size-arithmetic check as a typed mismatch.
    let block_bytes = format.block_bytes().unwrap_or(0) as u64;
    let blocks_x = u64::from(width.div_ceil(4));
    let blocks_y = u64::from(height.div_ceil(4));
    blocks_x * blocks_y * block_bytes
}

/// Dimensions of one mip level (halved, floored at 1).
pub fn level_dimensions(width: u32, height: u32, level: u32) -> (u32, u32) {
    ((width >> level).max(1), (height >> level).max(1))
}

/// Expected byte size of a full mip chain — the census
/// size-arithmetic check, reused as a parse-time invariant.
pub fn expected_image_size(format: PixelFormat, width: u32, height: u32, mip_count: u32) -> u64 {
    let mut total: u64 = 0;
    for level in 0..mip_count {
        let (w, h) = level_dimensions(width, height, level);
        total += level_byte_size(format, w, h);
    }
    total
}

/// Parse one Texture2D object payload under its era's
/// pinned layout. Validates dimensions, format window, mip
/// count, the size-arithmetic identity for supported formats, the
/// image-data length, and the StreamingInfo tail. Any
/// disagreement is a typed error — layouts are never raced.
pub fn parse_texture2d_object(
    payload: &[u8],
    little: bool,
    layout: TextureLayout,
) -> Result<Texture2dObject, TextureError> {
    let mut cursor = Cursor::new(payload, little);
    let name = cursor.read_string("texture name")?;
    cursor.skip(layout.prefix_skip_bytes(), "layout prefix")?;
    let width = cursor.read_i32("width")?;
    let height = cursor.read_i32("height")?;
    let complete_image_size = cursor.read_i32("complete image size")?;
    if layout.has_mips_stripped() {
        let _mips_stripped = cursor.read_i32("mips stripped")?;
    }
    let format_code = cursor.read_i32("format")?;
    let mip_count = cursor.read_i32("mip count")?;
    if !(0..=128).contains(&format_code) {
        return Err(TextureError::InvalidFormatCode { code: format_code });
    }
    if complete_image_size < 0 {
        return Err(TextureError::ImageSizeMismatch {
            recorded: i64::from(complete_image_size),
            expected: 0,
        });
    }
    if !(1..=TEXTURE_DIMENSION_MAX).contains(&width)
        || !(1..=TEXTURE_DIMENSION_MAX).contains(&height)
    {
        return Err(TextureError::InvalidDimensions { width, height });
    }
    let max_mips = 32 - (width.max(height) as u32).leading_zeros();
    if mip_count < 1 || mip_count as u32 > max_mips {
        return Err(TextureError::InvalidMipCount { mip_count });
    }
    let width_u = width as u32;
    let height_u = height as u32;
    let mip_count_u = mip_count as u32;
    if let Ok(format) = PixelFormat::from_format_code(format_code) {
        // The Crunched formats are the one exception to
        // the size-arithmetic identity: the recorded
        // complete image size is the entropy-coded stream
        // size, not the unpacked chain size. The stream
        // validates itself at decode time instead (header
        // fields against this record, both CRC16s, and
        // closure of the unpacked length).
        if format.crunched_underlying().is_none() {
            let expected = expected_image_size(format, width_u, height_u, mip_count_u);
            if expected != complete_image_size as u64 {
                return Err(TextureError::ImageSizeMismatch {
                    recorded: i64::from(complete_image_size),
                    expected,
                });
            }
        }
    }
    layout.skip_tail(&mut cursor)?;
    let image_length = cursor.read_i32("image data length")?;
    let placement = if image_length == complete_image_size && image_length > 0 {
        let count = usize::try_from(image_length).map_err(|_| TextureError::LimitExceeded {
            context: "image data length",
        })?;
        if count > IMAGE_DATA_BYTES_MAX {
            return Err(TextureError::LimitExceeded {
                context: "image data bytes",
            });
        }
        let data = cursor.read_bytes(count, "inline image data")?.to_vec();
        let (offset, size, path) = read_streaming_info(&mut cursor, layout)?;
        if offset != 0 || size != 0 {
            return Err(TextureError::InvalidStreamingInfo {
                context: "inline texture carries a non-empty stream",
            });
        }
        let _ = path;
        ImagePlacement::Inline(data)
    } else if image_length == 0 {
        let (offset, size, path) = read_streaming_info(&mut cursor, layout)?;
        if size != complete_image_size as u32 {
            return Err(TextureError::InvalidStreamingInfo {
                context: "stream size != complete image size",
            });
        }
        if path.is_empty() {
            return Err(TextureError::InvalidStreamingInfo {
                context: "streamed texture names no resource path",
            });
        }
        ImagePlacement::Streamed { offset, size, path }
    } else {
        return Err(TextureError::InvalidImageDataLength {
            length: i64::from(image_length),
            complete_image_size,
        });
    };
    // Object payloads may carry zero padding after the
    // StreamingInfo (measured); anything else is a misparse.
    let trailing = payload.len() - cursor.position;
    if trailing > TRAILING_PAD_BYTES_MAX || payload[cursor.position..].iter().any(|byte| *byte != 0)
    {
        return Err(TextureError::InvalidTrailingBytes { count: trailing });
    }
    Ok(Texture2dObject {
        name,
        width: width_u,
        height: height_u,
        complete_image_size: complete_image_size as u32,
        format_code,
        mip_count: mip_count_u,
        layout,
        placement,
    })
}

/// Read the StreamingInfo tail: offset (era width), size,
/// then the resource path string.
fn read_streaming_info(
    cursor: &mut Cursor<'_>,
    layout: TextureLayout,
) -> Result<(u64, u32, String), TextureError> {
    let offset = if layout.stream_offset_bytes() == 8 {
        let low = u64::from(cursor.read_u32("stream offset")?);
        let high = u64::from(cursor.read_u32("stream offset")?);
        low | (high << 32)
    } else {
        u64::from(cursor.read_u32("stream offset")?)
    };
    let size = cursor.read_u32("stream size")?;
    let path = cursor.read_string("stream path")?;
    Ok((offset, size, path))
}

impl Texture2dObject {
    /// The full image-data bytes (the whole mip chain):
    /// inline bytes directly, streamed bytes sliced out of
    /// the caller-supplied resource file contents.
    pub fn image_data<'a>(&'a self, resource: Option<&'a [u8]>) -> Result<&'a [u8], TextureError> {
        match &self.placement {
            ImagePlacement::Inline(data) => Ok(data),
            ImagePlacement::Streamed { offset, size, .. } => {
                let resource = resource.ok_or(TextureError::ResourceUnavailable {
                    context: "streamed texture needs its resource bytes",
                })?;
                let start = usize::try_from(*offset).map_err(|_| TextureError::LimitExceeded {
                    context: "stream offset",
                })?;
                let end = start
                    .checked_add(*size as usize)
                    .ok_or(TextureError::LimitExceeded {
                        context: "stream range",
                    })?;
                resource
                    .get(start..end)
                    .ok_or(TextureError::ResourceUnavailable {
                        context: "stream range lies outside the resource",
                    })
            }
        }
    }

    /// Decode every mip level to RGBA, in chain order.
    /// `resource` is required iff the texture is streamed.
    pub fn decode_rgba(&self, resource: Option<&[u8]>) -> Result<Vec<DecodedLevel>, TextureError> {
        let format = PixelFormat::from_format_code(self.format_code)?;
        let data = self.image_data(resource)?;
        decode_mip_chain(format, data, self.width, self.height, self.mip_count)
    }
}

/// One decoded mip level: RGBA pixels in stored row order
/// (row 0 is the first row in the image data; orientation
/// against display order is a container convention the
/// differential harness pins, not a codec choice).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedLevel {
    /// Level width in pixels.
    pub width: u32,
    /// Level height in pixels.
    pub height: u32,
    /// RGBA bytes, `width * height * 4`, stored row order.
    pub rgba: Vec<u8>,
}

/// Decode a full mip chain of image data. The data length
/// must equal the expected chain size exactly — except
/// for the Crunched formats, whose data is the stream
/// itself (its header states its own length, checked
/// against the payload before any unpacking).
pub fn decode_mip_chain(
    format: PixelFormat,
    data: &[u8],
    width: u32,
    height: u32,
    mip_count: u32,
) -> Result<Vec<DecodedLevel>, TextureError> {
    if width == 0
        || height == 0
        || width > TEXTURE_DIMENSION_MAX as u32
        || height > TEXTURE_DIMENSION_MAX as u32
    {
        return Err(TextureError::InvalidDimensions {
            width: width as i32,
            height: height as i32,
        });
    }
    // A Crunched stream is a whole-chain object: unpack it
    // to the plain DXT chain (the unpacker validates the
    // header against this call's dimensions, level count,
    // and format, checks both CRC16s, and closes on the
    // unpacked length), then decode by the rung 1 path.
    if let Some(underlying) = format.crunched_underlying() {
        let unpacked = unpack_crunched_chain(data, format, width, height, mip_count)?;
        return decode_mip_chain(underlying, &unpacked, width, height, mip_count);
    }
    let expected = expected_image_size(format, width, height, mip_count);
    if data.len() as u64 != expected {
        return Err(TextureError::ImageSizeMismatch {
            recorded: data.len() as i64,
            expected,
        });
    }
    let mut levels = Vec::with_capacity(mip_count as usize);
    let mut offset: usize = 0;
    for level in 0..mip_count {
        let (level_w, level_h) = level_dimensions(width, height, level);
        let size = usize::try_from(level_byte_size(format, level_w, level_h)).map_err(|_| {
            TextureError::LimitExceeded {
                context: "level size",
            }
        })?;
        let slice = data
            .get(offset..offset + size)
            .ok_or(TextureError::Truncated {
                context: "mip level data",
            })?;
        levels.push(decode_level(format, slice, level_w, level_h)?);
        offset += size;
    }
    Ok(levels)
}

/// Decode one mip level's image data to RGBA. The data
/// length must equal the level's expected byte size.
pub fn decode_level(
    format: PixelFormat,
    data: &[u8],
    width: u32,
    height: u32,
) -> Result<DecodedLevel, TextureError> {
    // A single level's slice of a Crunched stream is not
    // independently decodable: the palettes and Huffman
    // models live in the stream header, shared by every
    // level. Decode the whole chain instead.
    if format.crunched_underlying().is_some() {
        return Err(TextureError::InvalidCrunchStream {
            context: "a crunched stream decodes as a whole mip chain, never per level",
        });
    }
    let expected = level_byte_size(format, width, height);
    if data.len() as u64 != expected {
        return Err(TextureError::ImageSizeMismatch {
            recorded: data.len() as i64,
            expected,
        });
    }
    let pixel_count =
        (width as usize)
            .checked_mul(height as usize)
            .ok_or(TextureError::LimitExceeded {
                context: "pixel count",
            })?;
    let output_bytes = pixel_count
        .checked_mul(4)
        .ok_or(TextureError::LimitExceeded {
            context: "output size",
        })?;
    if output_bytes > DECODED_BYTES_MAX {
        return Err(TextureError::LimitExceeded {
            context: "decoded bytes",
        });
    }
    let mut rgba = vec![0_u8; output_bytes];
    match format {
        PixelFormat::Bc1 | PixelFormat::Bc3 | PixelFormat::Bc6h | PixelFormat::Bc7 => {
            decode_block_level(format, data, width, height, &mut rgba);
        }
        _ => decode_plain_level(format, data, &mut rgba),
    }
    Ok(DecodedLevel {
        width,
        height,
        rgba,
    })
}

// ----------------------------------------------------------------
// Rung 4: Crunched (Crunch entropy-coded DXT).
//
// A Crunched stream is self-describing: a packed
// big-endian header (signature "Hx", header size, header
// and data CRC16s, dimensions, level count, payload
// format, four palette segment descriptors, the Huffman
// tables segment, and the per-level offset table), then
// the palette segments, the tables segment, and one
// entropy-coded segment per mip level. Unpacking yields
// the plain DXT1 / DXT5 mip chain. The grammar is the
// pre-chunk crnd grammar of the published crunch format
// (see the module docs for the variant characterization);
// every disagreement with the header, the CRC16s, the
// caller's Texture2D record, or the grammar refuses with
// `InvalidCrunchStream` naming the check, and no path
// panics on hostile input: where the reference decoder
// reads out of bounds or returns a dummy symbol on a
// corrupt stream, this port refuses instead (those paths
// are unreachable on any stream that passes the CRC16s
// and the differential).
// ----------------------------------------------------------------

/// crn_format byte naming a DXT1 payload.
const CRUNCH_FORMAT_DXT1: u8 = 0;
/// crn_format byte naming a DXT5 payload.
const CRUNCH_FORMAT_DXT5: u8 = 2;
/// Header bytes before the level-offset table (the fixed
/// packed header through the first offset slot).
const CRUNCH_HEADER_FIXED_BYTES: usize = 70;
/// The header flag for a segmented stream, whose level
/// data is held outside the stream.
const CRUNCH_FLAG_SEGMENTED: u16 = 1;
/// Largest symbol count of one static Huffman model
/// (cMaxSupportedSyms in the reference format).
const CRUNCH_MODEL_SYMBOLS_MAX: u32 = 8192;
/// Largest Huffman code size (cMaxExpectedCodeSize).
const CRUNCH_CODE_SIZE_MAX: u32 = 16;
/// Largest fast-lookup table width (cMaxTableBits).
const CRUNCH_TABLE_BITS_MAX: u32 = 11;
/// Code-length alphabet size (cMaxCodelengthCodes).
const CRUNCH_CODELENGTH_CODES: usize = 21;
/// Code-length code order on the wire (the
/// most-probable-first order of the reference format).
const CRUNCH_CODELENGTH_ORDER: [usize; CRUNCH_CODELENGTH_CODES] = [
    17, 18, 19, 20, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15, 16,
];
/// The DXT5 selector linearization table of the reference
/// format (g_dxt5_from_linear).
const CRUNCH_DXT5_FROM_LINEAR: [u32; 8] = [0, 2, 3, 4, 5, 6, 7, 1];

/// The Crunch CRC16 (the reference format's nibble
/// algorithm, init 0, reflected through the complement on
/// entry and exit).
fn crunch_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = !0;
    for &byte in data {
        let q = u16::from(byte) ^ (crc >> 8);
        crc <<= 8;
        let mut r = (q >> 4) ^ q;
        crc ^= r;
        r <<= 5;
        crc ^= r;
        r <<= 7;
        crc ^= r;
    }
    !crc
}

/// Bits needed to write `v` in binary (the reference
/// format's total_bits).
fn crunch_total_bits(mut v: u32) -> u32 {
    let mut bits = 0;
    while v > 0 {
        v >>= 1;
        bits += 1;
    }
    bits
}

/// Ceiling of log2 (the reference format's ceil_log2i).
fn crunch_ceil_log2(v: u32) -> u32 {
    let mut l = 0;
    let mut t = v;
    while t > 1 {
        t >>= 1;
        l += 1;
    }
    if v > (1 << l) { l + 1 } else { l }
}

/// The MSB-first bit reader of the reference format's
/// symbol codec. Reads past the end of a segment yield
/// zero bytes, exactly as the reference reads them; the
/// stream-level checks (CRC16s, segment bounds, palette
/// index range checks) are what refuse corrupt streams.
struct CrunchBitReader<'a> {
    data: &'a [u8],
    position: usize,
    bit_buf: u32,
    bit_count: i32,
}

impl<'a> CrunchBitReader<'a> {
    fn new(data: &'a [u8]) -> CrunchBitReader<'a> {
        CrunchBitReader {
            data,
            position: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// The next byte of the segment, or 0 past its end
    /// (the position does not advance past the end).
    fn take_byte(&mut self) -> u32 {
        let byte = self.data.get(self.position).copied().unwrap_or(0);
        if self.position < self.data.len() {
            self.position += 1;
        }
        u32::from(byte)
    }

    /// Shift amount for a buffer holding `bit_count` bits.
    /// On every reachable path the count is within
    /// [0, 32]; the clamp only keeps a corrupt stream's
    /// arithmetic from panicking before its named refusal.
    fn shift(bit_count: i32) -> u32 {
        (32 - bit_count).clamp(0, 31) as u32
    }

    fn get_bits(&mut self, num_bits: u32) -> u32 {
        if num_bits == 0 {
            return 0;
        }
        while self.bit_count < num_bits as i32 {
            let c = self.take_byte();
            self.bit_count += 8;
            self.bit_buf |= c << Self::shift(self.bit_count);
        }
        let result = self.bit_buf >> Self::shift(num_bits as i32);
        self.bit_buf <<= num_bits;
        self.bit_count -= num_bits as i32;
        result
    }

    fn decode_bits(&mut self, num_bits: u32) -> u32 {
        if num_bits <= 16 {
            self.get_bits(num_bits)
        } else {
            (self.get_bits(num_bits - 16) << 16) | self.get_bits(16)
        }
    }

    /// Decode one symbol through a static Huffman model:
    /// the fast lookup when the code falls in the table's
    /// range, the canonical walk otherwise — the reference
    /// codec's two paths, in its order.
    fn decode(&mut self, model: &CrunchDataModel) -> Result<u32, TextureError> {
        let tables = model
            .tables
            .as_ref()
            .ok_or(TextureError::InvalidCrunchStream {
                context: "decode against an empty huffman model",
            })?;
        if self.bit_count < 24 {
            if self.bit_count < 16 {
                let c0 = self.take_byte();
                let c1 = self.take_byte();
                self.bit_count += 16;
                let c = (c0 << 8) | c1;
                self.bit_buf |= c << Self::shift(self.bit_count);
            } else {
                let c = self.take_byte();
                self.bit_count += 8;
                self.bit_buf |= c << Self::shift(self.bit_count);
            }
        }
        let k = (self.bit_buf >> 16) + 1;
        let (sym, len) = if tables.table_bits > 0 && k <= tables.table_max_code {
            let entry = tables.lookup[(self.bit_buf >> (32 - tables.table_bits)) as usize];
            if entry == u32::MAX {
                return Err(TextureError::InvalidCrunchStream {
                    context: "huffman lookup names no symbol",
                });
            }
            let sym = entry & 0xFFFF;
            let len = entry >> 16;
            if len == 0
                || len > CRUNCH_CODE_SIZE_MAX
                || model.code_sizes.get(sym as usize) != Some(&(len as u8))
            {
                return Err(TextureError::InvalidCrunchStream {
                    context: "huffman lookup entry disagrees with the model",
                });
            }
            (sym, len)
        } else {
            let mut len = tables.decode_start_code_size;
            loop {
                if len > CRUNCH_CODE_SIZE_MAX + 1 {
                    return Err(TextureError::InvalidCrunchStream {
                        context: "huffman code walk overruns the code sizes",
                    });
                }
                if k <= tables.max_codes[(len - 1) as usize] {
                    break;
                }
                len += 1;
            }
            let val_ptr =
                tables.val_ptrs[(len - 1) as usize].wrapping_add(self.bit_buf >> (32 - len));
            let sym = tables.sorted_symbol_order.get(val_ptr as usize).ok_or(
                TextureError::InvalidCrunchStream {
                    context: "huffman symbol out of range",
                },
            )?;
            (u32::from(*sym), len)
        };
        self.bit_buf <<= len;
        self.bit_count -= len as i32;
        Ok(sym)
    }
}

/// Canonical Huffman decode tables (the reference
/// format's prefix_coding::decoder_tables): per-length
/// max codes in the shifted comparison form, symbol-order
/// positions adjusted by each length's minimum code, the
/// fast lookup table, and the walk's start length. Slots
/// for unused code lengths are zero (the reference leaves
/// them uninitialized; its decode never consults them —
/// a zero max code never matches, and the lookup covers
/// only used lengths).
struct CrunchDecoderTables {
    /// Index `len - 1` for code lengths 1..=16, plus the
    /// sentinel slot 16.
    max_codes: [u32; 17],
    /// Index `len - 1`, plus the sentinel slot 16.
    val_ptrs: [u32; 17],
    /// Symbols ordered by (code length, code).
    sorted_symbol_order: Vec<u16>,
    /// Fast lookup, `1 << table_bits` entries of
    /// `sym | code_size << 16`; empty when table_bits is 0.
    lookup: Vec<u32>,
    table_bits: u32,
    table_max_code: u32,
    decode_start_code_size: u32,
}

impl CrunchDecoderTables {
    fn empty() -> CrunchDecoderTables {
        CrunchDecoderTables {
            max_codes: [0; 17],
            val_ptrs: [0; 17],
            sorted_symbol_order: Vec::new(),
            lookup: Vec::new(),
            table_bits: 0,
            table_max_code: 0,
            decode_start_code_size: 0,
        }
    }
}

/// Build the decode tables for one model's code sizes,
/// in the reference init's exact order: canonical code
/// assignment, the shifted max-code transform, the
/// symbol order, the lookup fill, the value-pointer
/// adjustment, and the walk parameters.
fn crunch_decoder_tables(code_sizes: &[u8]) -> Result<CrunchDecoderTables, TextureError> {
    if code_sizes.is_empty() {
        return Err(TextureError::InvalidCrunchStream {
            context: "huffman model carries no symbols",
        });
    }
    let mut num_codes = [0_u32; 17];
    for &size in code_sizes {
        if size > CRUNCH_CODE_SIZE_MAX as u8 {
            return Err(TextureError::InvalidCrunchStream {
                context: "huffman code size above the 16-bit ceiling",
            });
        }
        if size != 0 {
            num_codes[size as usize] += 1;
        }
    }
    let mut min_codes = [0_u32; 17];
    let mut sorted_positions = [0_u32; 17];
    let mut tables = CrunchDecoderTables::empty();
    let mut cur_code = 0_u32;
    let mut total_used_syms = 0_u32;
    let mut min_code_size = u32::MAX;
    let mut max_code_size = 0_u32;
    for i in 1..=CRUNCH_CODE_SIZE_MAX {
        let n = num_codes[i as usize];
        if n == 0 {
            tables.max_codes[(i - 1) as usize] = 0;
        } else {
            min_code_size = min_code_size.min(i);
            max_code_size = max_code_size.max(i);
            min_codes[(i - 1) as usize] = cur_code;
            let top = cur_code + n - 1;
            tables.max_codes[(i - 1) as usize] =
                1_u32.wrapping_add((top << (16 - i)) | ((1 << (16 - i)) - 1));
            tables.val_ptrs[(i - 1) as usize] = total_used_syms;
            sorted_positions[i as usize] = total_used_syms;
            cur_code += n;
            total_used_syms += n;
        }
        cur_code <<= 1;
    }
    if total_used_syms == 0 {
        return Err(TextureError::InvalidCrunchStream {
            context: "huffman model carries no coded symbols",
        });
    }
    tables.sorted_symbol_order = vec![0_u16; total_used_syms as usize];
    for (sym, &size) in code_sizes.iter().enumerate() {
        if size != 0 {
            let position = sorted_positions[size as usize];
            sorted_positions[size as usize] += 1;
            tables.sorted_symbol_order[position as usize] = sym as u16;
        }
    }
    let mut table_bits = if code_sizes.len() > 16 {
        (1 + crunch_ceil_log2(code_sizes.len() as u32)).min(CRUNCH_TABLE_BITS_MAX)
    } else {
        0
    };
    if table_bits <= min_code_size {
        table_bits = 0;
    }
    tables.table_bits = table_bits;
    if table_bits != 0 {
        tables.lookup = vec![u32::MAX; 1_usize << table_bits];
        for codesize in 1..=table_bits {
            if num_codes[codesize as usize] == 0 {
                continue;
            }
            let fill_size = table_bits - codesize;
            let fill_num = 1_u32 << fill_size;
            let min_code = min_codes[(codesize - 1) as usize];
            let max_code = (tables.max_codes[(codesize - 1) as usize] - 1) >> (16 - codesize);
            let val_ptr = tables.val_ptrs[(codesize - 1) as usize];
            for code in min_code..=max_code {
                let sym_index = tables.sorted_symbol_order[(val_ptr + code - min_code) as usize];
                for j in 0..fill_num {
                    let t = j + (code << fill_size);
                    tables.lookup[t as usize] = u32::from(sym_index) | (codesize << 16);
                }
            }
        }
    }
    for i in 0..CRUNCH_CODE_SIZE_MAX as usize {
        tables.val_ptrs[i] = tables.val_ptrs[i].wrapping_sub(min_codes[i]);
    }
    tables.max_codes[CRUNCH_CODE_SIZE_MAX as usize] = u32::MAX;
    tables.val_ptrs[CRUNCH_CODE_SIZE_MAX as usize] = 0xFFFFF;
    tables.decode_start_code_size = min_code_size;
    if table_bits != 0 {
        let mut found = false;
        for i in (1..=table_bits).rev() {
            if num_codes[i as usize] != 0 {
                tables.table_max_code = tables.max_codes[(i - 1) as usize];
                found = true;
                break;
            }
        }
        if found {
            tables.decode_start_code_size = table_bits + 1;
            for j in (table_bits + 1)..=max_code_size {
                if num_codes[j as usize] != 0 {
                    tables.decode_start_code_size = j;
                    break;
                }
            }
        }
    }
    Ok(tables)
}

/// One static Huffman data model: the code size of every
/// symbol, and its decode tables. An empty model (zero
/// symbols on the wire) carries no tables; decoding
/// against it refuses.
struct CrunchDataModel {
    code_sizes: Vec<u8>,
    tables: Option<CrunchDecoderTables>,
}

impl CrunchDataModel {
    fn empty() -> CrunchDataModel {
        CrunchDataModel {
            code_sizes: Vec::new(),
            tables: None,
        }
    }
}

/// Receive one static Huffman data model from the bit
/// stream (the reference codec's wire form: the symbol
/// count, the code-length alphabet's own code sizes in
/// the most-probable-first order, then the code sizes
/// under the run codes 17-20).
fn crunch_receive_model(reader: &mut CrunchBitReader) -> Result<CrunchDataModel, TextureError> {
    let total_used_syms = reader.decode_bits(crunch_total_bits(CRUNCH_MODEL_SYMBOLS_MAX));
    if total_used_syms == 0 {
        return Ok(CrunchDataModel::empty());
    }
    if total_used_syms > CRUNCH_MODEL_SYMBOLS_MAX {
        return Err(TextureError::InvalidCrunchStream {
            context: "huffman model symbol count out of range",
        });
    }
    let num_codelength_codes = reader.decode_bits(5);
    if num_codelength_codes < 1 || num_codelength_codes as usize > CRUNCH_CODELENGTH_CODES {
        return Err(TextureError::InvalidCrunchStream {
            context: "huffman code-length code count out of range",
        });
    }
    let mut codelength_sizes = [0_u8; CRUNCH_CODELENGTH_CODES];
    for i in 0..num_codelength_codes as usize {
        codelength_sizes[CRUNCH_CODELENGTH_ORDER[i]] = reader.decode_bits(3) as u8;
    }
    let codelength_model = CrunchDataModel {
        code_sizes: codelength_sizes.to_vec(),
        tables: Some(crunch_decoder_tables(&codelength_sizes)?),
    };
    let total = total_used_syms as usize;
    let mut code_sizes = vec![0_u8; total];
    let mut ofs = 0_usize;
    while ofs < total {
        let remaining = total - ofs;
        let code = reader.decode(&codelength_model)?;
        match code {
            0..=16 => {
                code_sizes[ofs] = code as u8;
                ofs += 1;
            }
            17 => {
                let len = (reader.decode_bits(3) + 3) as usize;
                if len > remaining {
                    return Err(TextureError::InvalidCrunchStream {
                        context: "huffman zero run overruns the model",
                    });
                }
                ofs += len;
            }
            18 => {
                let len = (reader.decode_bits(7) + 11) as usize;
                if len > remaining {
                    return Err(TextureError::InvalidCrunchStream {
                        context: "huffman zero run overruns the model",
                    });
                }
                ofs += len;
            }
            19 | 20 => {
                let len = if code == 19 {
                    (reader.decode_bits(2) + 3) as usize
                } else {
                    (reader.decode_bits(6) + 7) as usize
                };
                if ofs == 0 || len > remaining {
                    return Err(TextureError::InvalidCrunchStream {
                        context: "huffman repeat run overruns the model",
                    });
                }
                let previous = code_sizes[ofs - 1];
                if previous == 0 {
                    return Err(TextureError::InvalidCrunchStream {
                        context: "huffman repeat run has no previous code size",
                    });
                }
                for _ in 0..len {
                    code_sizes[ofs] = previous;
                    ofs += 1;
                }
            }
            _ => {
                return Err(TextureError::InvalidCrunchStream {
                    context: "huffman code-length symbol out of range",
                });
            }
        }
    }
    Ok(CrunchDataModel {
        tables: Some(crunch_decoder_tables(&code_sizes)?),
        code_sizes,
    })
}

/// One palette segment descriptor from the header:
/// byte offset and size (24-bit each), entry count.
#[derive(Clone, Copy)]
struct CrunchSegment {
    ofs: usize,
    size: usize,
    num: u32,
}

/// The validated Crunched header.
struct CrunchHeader {
    width: u32,
    height: u32,
    levels: u32,
    color_endpoints: CrunchSegment,
    color_selectors: CrunchSegment,
    alpha_endpoints: CrunchSegment,
    alpha_selectors: CrunchSegment,
    tables_ofs: usize,
    tables_size: usize,
    level_ofs: Vec<usize>,
}

fn crunch_be_u16(data: &[u8], ofs: usize) -> u16 {
    u16::from_be_bytes([data[ofs], data[ofs + 1]])
}

fn crunch_be_u24(data: &[u8], ofs: usize) -> usize {
    (usize::from(data[ofs]) << 16) | (usize::from(data[ofs + 1]) << 8) | usize::from(data[ofs + 2])
}

fn crunch_be_u32(data: &[u8], ofs: usize) -> u32 {
    u32::from_be_bytes([data[ofs], data[ofs + 1], data[ofs + 2], data[ofs + 3]])
}

/// Parse and validate a Crunched header against the
/// Texture2D record the caller decoded it under. Every
/// check is named: signature, header size against the
/// level table, both CRC16s, the payload length, the
/// record agreement (dimensions, level count, payload
/// format), the single-face surface, the segmented flag,
/// and every segment and level range inside the stream.
fn parse_crunch_header(
    data: &[u8],
    format: PixelFormat,
    width: u32,
    height: u32,
    mip_count: u32,
) -> Result<CrunchHeader, TextureError> {
    if data.len() < CRUNCH_HEADER_FIXED_BYTES + 4 {
        return Err(TextureError::InvalidCrunchStream {
            context: "stream shorter than the fixed crunched header",
        });
    }
    if data[0] != 0x48 || data[1] != 0x78 {
        return Err(TextureError::InvalidCrunchStream {
            context: "bad crunched signature",
        });
    }
    let header_size = usize::from(crunch_be_u16(data, 2));
    if header_size < CRUNCH_HEADER_FIXED_BYTES + 4
        || !(header_size - CRUNCH_HEADER_FIXED_BYTES).is_multiple_of(4)
    {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched header size does not fit the level table",
        });
    }
    if data.len() < header_size {
        return Err(TextureError::InvalidCrunchStream {
            context: "stream shorter than its crunched header",
        });
    }
    let levels = ((header_size - CRUNCH_HEADER_FIXED_BYTES) / 4) as u32;
    if u32::from(data[16]) != levels {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched level count byte disagrees with the header size",
        });
    }
    if crunch_crc16(&data[6..header_size]) != crunch_be_u16(data, 4) {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched header crc16 mismatch",
        });
    }
    let data_size = crunch_be_u32(data, 6) as usize;
    if data_size != data.len() {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched data size disagrees with the payload length",
        });
    }
    if crunch_crc16(&data[header_size..data_size]) != crunch_be_u16(data, 10) {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched data crc16 mismatch",
        });
    }
    if u32::from(crunch_be_u16(data, 12)) != width || u32::from(crunch_be_u16(data, 14)) != height {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched dimensions disagree with the texture record",
        });
    }
    if levels != mip_count {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched level count disagrees with the texture record",
        });
    }
    if data[17] != 1 {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched stream carries faces other than 1",
        });
    }
    let expected_format = match format {
        PixelFormat::Bc1Crunched => CRUNCH_FORMAT_DXT1,
        _ => CRUNCH_FORMAT_DXT5,
    };
    if data[18] != expected_format {
        return Err(TextureError::InvalidCrunchStream {
            context: "crunched payload format disagrees with the texture record",
        });
    }
    if crunch_be_u16(data, 19) & CRUNCH_FLAG_SEGMENTED != 0 {
        return Err(TextureError::InvalidCrunchStream {
            context: "segmented crunched stream: level data is held outside the stream",
        });
    }
    let segment = |ofs: usize| CrunchSegment {
        ofs: crunch_be_u24(data, ofs),
        size: crunch_be_u24(data, ofs + 3),
        num: u32::from(crunch_be_u16(data, ofs + 6)),
    };
    let header = CrunchHeader {
        width,
        height,
        levels,
        color_endpoints: segment(33),
        color_selectors: segment(41),
        alpha_endpoints: segment(49),
        alpha_selectors: segment(57),
        tables_size: usize::from(crunch_be_u16(data, 65)),
        tables_ofs: crunch_be_u24(data, 67),
        level_ofs: (0..levels as usize)
            .map(|i| crunch_be_u32(data, CRUNCH_HEADER_FIXED_BYTES + 4 * i) as usize)
            .collect(),
    };
    let check_range = |ofs: usize, size: usize| -> Result<(), TextureError> {
        if size > 0 && (ofs < header_size || ofs + size > data_size) {
            return Err(TextureError::InvalidCrunchStream {
                context: "crunched segment range lies outside the stream",
            });
        }
        Ok(())
    };
    for seg in [
        header.color_endpoints,
        header.color_selectors,
        header.alpha_endpoints,
        header.alpha_selectors,
    ] {
        check_range(seg.ofs, seg.size)?;
    }
    check_range(header.tables_ofs, header.tables_size)?;
    let mut previous = header_size;
    for &ofs in &header.level_ofs {
        if ofs <= previous || ofs >= data_size {
            return Err(TextureError::InvalidCrunchStream {
                context: "crunched level offsets do not form a rising chain inside the stream",
            });
        }
        previous = ofs;
    }
    Ok(header)
}

/// The bytes of one segment, refusing an empty segment
/// (the reference codec refuses to start decoding on
/// one) and any range the header check let through.
fn crunch_segment_slice<'a>(
    data: &'a [u8],
    seg: &CrunchSegment,
    empty_context: &'static str,
) -> Result<&'a [u8], TextureError> {
    if seg.size == 0 {
        return Err(TextureError::InvalidCrunchStream {
            context: empty_context,
        });
    }
    data.get(seg.ofs..seg.ofs + seg.size)
        .ok_or(TextureError::InvalidCrunchStream {
            context: "crunched segment range lies outside the stream",
        })
}

/// The unpacker state: the tables segment's models and
/// the four decoded palettes.
struct CrunchUnpacker {
    reference_dm: CrunchDataModel,
    endpoint_delta_dm: [CrunchDataModel; 2],
    selector_delta_dm: [CrunchDataModel; 2],
    color_endpoints: Vec<u32>,
    color_selectors: Vec<u32>,
    alpha_endpoints: Vec<u16>,
    alpha_selectors: Vec<u16>,
    /// Per-column block state (endpoint reference, color
    /// endpoint index, alpha endpoint index). This buffer
    /// PERSISTS across levels, exactly as the reference's
    /// does: a level's first row can reference (via a
    /// 2/3 endpoint reference) the index the previous
    /// level's last row left in its column. It only ever
    /// grows, and fresh columns start zeroed.
    block_buffer: Vec<(u32, u32, u32)>,
}

impl CrunchUnpacker {
    /// Read the tables segment's models and decode the
    /// palettes, in the reference order.
    fn build(data: &[u8], header: &CrunchHeader) -> Result<CrunchUnpacker, TextureError> {
        let tables = CrunchSegment {
            ofs: header.tables_ofs,
            size: header.tables_size,
            num: 0,
        };
        let mut reader = CrunchBitReader::new(crunch_segment_slice(
            data,
            &tables,
            "crunched tables segment is empty",
        )?);
        let reference_dm = crunch_receive_model(&mut reader)?;
        if header.color_endpoints.num == 0 && header.alpha_endpoints.num == 0 {
            return Err(TextureError::InvalidCrunchStream {
                context: "crunched stream carries no endpoint palettes",
            });
        }
        let mut endpoint_delta_dm = [CrunchDataModel::empty(), CrunchDataModel::empty()];
        let mut selector_delta_dm = [CrunchDataModel::empty(), CrunchDataModel::empty()];
        if header.color_endpoints.num > 0 {
            endpoint_delta_dm[0] = crunch_receive_model(&mut reader)?;
            selector_delta_dm[0] = crunch_receive_model(&mut reader)?;
        }
        if header.alpha_endpoints.num > 0 {
            endpoint_delta_dm[1] = crunch_receive_model(&mut reader)?;
            selector_delta_dm[1] = crunch_receive_model(&mut reader)?;
        }
        let mut unpacker = CrunchUnpacker {
            reference_dm,
            endpoint_delta_dm,
            selector_delta_dm,
            color_endpoints: Vec::new(),
            color_selectors: Vec::new(),
            alpha_endpoints: Vec::new(),
            alpha_selectors: Vec::new(),
            block_buffer: Vec::new(),
        };
        if header.color_endpoints.num > 0 {
            unpacker.decode_color_endpoints(data, &header.color_endpoints)?;
            unpacker.decode_color_selectors(data, &header.color_selectors)?;
        }
        if header.alpha_endpoints.num > 0 {
            unpacker.decode_alpha_endpoints(data, &header.alpha_endpoints)?;
            unpacker.decode_alpha_selectors(data, &header.alpha_selectors)?;
        }
        Ok(unpacker)
    }

    /// The color endpoint palette: six running delta
    /// accumulators (two Huffman models) packed into the
    /// two RGB565 endpoint words of a DXT color block.
    fn decode_color_endpoints(
        &mut self,
        data: &[u8],
        seg: &CrunchSegment,
    ) -> Result<(), TextureError> {
        let mut reader = CrunchBitReader::new(crunch_segment_slice(
            data,
            seg,
            "crunched color endpoint segment is empty",
        )?);
        let dm = [
            crunch_receive_model(&mut reader)?,
            crunch_receive_model(&mut reader)?,
        ];
        self.color_endpoints = vec![0; seg.num as usize];
        let (mut a, mut b, mut c, mut d, mut e, mut f) = (0_u32, 0_u32, 0_u32, 0_u32, 0_u32, 0_u32);
        for entry in self.color_endpoints.iter_mut() {
            a = (a + reader.decode(&dm[0])?) & 31;
            b = (b + reader.decode(&dm[1])?) & 63;
            c = (c + reader.decode(&dm[0])?) & 31;
            d = (d + reader.decode(&dm[0])?) & 31;
            e = (e + reader.decode(&dm[1])?) & 63;
            f = (f + reader.decode(&dm[0])?) & 31;
            *entry = c | (b << 5) | (a << 11) | (f << 16) | (e << 21) | (d << 27);
        }
        Ok(())
    }

    /// The color selector palette: one running XOR
    /// accumulator across the whole palette (it is NOT
    /// reset per entry), remapped from the linear order
    /// into the DXT bit order.
    fn decode_color_selectors(
        &mut self,
        data: &[u8],
        seg: &CrunchSegment,
    ) -> Result<(), TextureError> {
        let mut reader = CrunchBitReader::new(crunch_segment_slice(
            data,
            seg,
            "crunched color selector segment is empty",
        )?);
        let dm = crunch_receive_model(&mut reader)?;
        self.color_selectors = vec![0; seg.num as usize];
        let mut s = 0_u32;
        for entry in self.color_selectors.iter_mut() {
            for j in (0..32).step_by(4) {
                s ^= reader.decode(&dm)? << j;
            }
            *entry = ((s ^ (s << 1)) & 0xAAAA_AAAA) | ((s >> 1) & 0x5555_5555);
        }
        Ok(())
    }

    /// The alpha endpoint palette: two running delta
    /// accumulators packed as the two alpha bytes of a
    /// DXT5 alpha block header.
    fn decode_alpha_endpoints(
        &mut self,
        data: &[u8],
        seg: &CrunchSegment,
    ) -> Result<(), TextureError> {
        let mut reader = CrunchBitReader::new(crunch_segment_slice(
            data,
            seg,
            "crunched alpha endpoint segment is empty",
        )?);
        let dm = crunch_receive_model(&mut reader)?;
        self.alpha_endpoints = vec![0; seg.num as usize];
        let (mut a, mut b) = (0_u32, 0_u32);
        for entry in self.alpha_endpoints.iter_mut() {
            a = (a + reader.decode(&dm)?) & 255;
            b = (b + reader.decode(&dm)?) & 255;
            *entry = (a | (b << 8)) as u16;
        }
        Ok(())
    }

    /// The alpha selector palette: two running XOR
    /// accumulators (linearized 3-bit indices, four 6-bit
    /// groups each), stored as the three 16-bit words of
    /// a DXT5 alpha block's selector field per entry.
    fn decode_alpha_selectors(
        &mut self,
        data: &[u8],
        seg: &CrunchSegment,
    ) -> Result<(), TextureError> {
        let mut reader = CrunchBitReader::new(crunch_segment_slice(
            data,
            seg,
            "crunched alpha selector segment is empty",
        )?);
        let dm = crunch_receive_model(&mut reader)?;
        let mut from_linear = [0_u32; 64];
        for (i, entry) in from_linear.iter_mut().enumerate() {
            *entry = CRUNCH_DXT5_FROM_LINEAR[i & 7] | (CRUNCH_DXT5_FROM_LINEAR[i >> 3] << 3);
        }
        self.alpha_selectors = vec![0; seg.num as usize * 3];
        let (mut s0_linear, mut s1_linear) = (0_u32, 0_u32);
        let mut i = 0_usize;
        while i < self.alpha_selectors.len() {
            let (mut s0, mut s1) = (0_u32, 0_u32);
            for j in (0..24).step_by(6) {
                s0_linear ^= reader.decode(&dm)? << j;
                s0 |= from_linear[((s0_linear >> j) & 0x3F) as usize] << j;
            }
            for j in (0..24).step_by(6) {
                s1_linear ^= reader.decode(&dm)? << j;
                s1 |= from_linear[((s1_linear >> j) & 0x3F) as usize] << j;
            }
            self.alpha_selectors[i] = s0 as u16;
            self.alpha_selectors[i + 1] = ((s0 >> 16) | (s1 << 8)) as u16;
            self.alpha_selectors[i + 2] = (s1 >> 8) as u16;
            i += 3;
        }
        Ok(())
    }

    /// Unpack one level of a DXT1 payload. Blocks are
    /// visited in the reference's order — the 2x2-block
    /// reference groups, the per-column block buffer, the
    /// endpoint delta accumulation with its single
    /// conditional wrap — and only visible blocks (the
    /// level's real block extent) are written out; the
    /// stream is consumed identically for the padded
    /// margin blocks.
    fn unpack_level_dxt1(
        &mut self,
        segment: &[u8],
        out: &mut [u8],
        blocks_x: u32,
        blocks_y: u32,
    ) -> Result<(), TextureError> {
        let width = (blocks_x + 1) & !1;
        let height = (blocks_y + 1) & !1;
        if self.block_buffer.len() < width as usize {
            self.block_buffer.resize(width as usize, (0, 0, 0));
        }
        let mut color_endpoint_index = 0_u32;
        let mut reference_group = 0_u32;
        let mut reader = CrunchBitReader::new(segment);
        for y in 0..height {
            for x in 0..width {
                if y % 2 == 0 && x % 2 == 0 {
                    reference_group = reader.decode(&self.reference_dm)? & 0xFF;
                }
                let endpoint_reference = if y % 2 == 1 {
                    self.block_buffer[x as usize].0
                } else {
                    let reference = reference_group & 3;
                    reference_group >>= 2;
                    self.block_buffer[x as usize].0 = reference_group & 3;
                    reference_group >>= 2;
                    reference
                };
                if endpoint_reference == 0 {
                    color_endpoint_index += reader.decode(&self.endpoint_delta_dm[0])?;
                    if color_endpoint_index >= self.color_endpoints.len() as u32 {
                        color_endpoint_index -= self.color_endpoints.len() as u32;
                    }
                    self.block_buffer[x as usize].1 = color_endpoint_index;
                } else if endpoint_reference == 1 {
                    self.block_buffer[x as usize].1 = color_endpoint_index;
                } else {
                    color_endpoint_index = self.block_buffer[x as usize].1;
                }
                let color_selector_index = reader.decode(&self.selector_delta_dm[0])? as usize;
                if y < blocks_y && x < blocks_x {
                    let endpoints = self
                        .color_endpoints
                        .get(color_endpoint_index as usize)
                        .ok_or(TextureError::InvalidCrunchStream {
                            context: "crunched color endpoint index out of range",
                        })?;
                    let selectors = self.color_selectors.get(color_selector_index).ok_or(
                        TextureError::InvalidCrunchStream {
                            context: "crunched color selector index out of range",
                        },
                    )?;
                    let at = ((y * blocks_x + x) * 8) as usize;
                    out[at..at + 4].copy_from_slice(&endpoints.to_le_bytes());
                    out[at + 4..at + 8].copy_from_slice(&selectors.to_le_bytes());
                }
            }
        }
        Ok(())
    }

    /// Unpack one level of a DXT5 payload: the DXT1
    /// scheme with the alpha endpoint and selector
    /// indices carried alongside the color ones.
    fn unpack_level_dxt5(
        &mut self,
        segment: &[u8],
        out: &mut [u8],
        blocks_x: u32,
        blocks_y: u32,
    ) -> Result<(), TextureError> {
        let width = (blocks_x + 1) & !1;
        let height = (blocks_y + 1) & !1;
        if self.block_buffer.len() < width as usize {
            self.block_buffer.resize(width as usize, (0, 0, 0));
        }
        let mut color_endpoint_index = 0_u32;
        let mut alpha_endpoint_index = 0_u32;
        let mut reference_group = 0_u32;
        let mut reader = CrunchBitReader::new(segment);
        for y in 0..height {
            for x in 0..width {
                if y % 2 == 0 && x % 2 == 0 {
                    reference_group = reader.decode(&self.reference_dm)? & 0xFF;
                }
                let endpoint_reference = if y % 2 == 1 {
                    self.block_buffer[x as usize].0
                } else {
                    let reference = reference_group & 3;
                    reference_group >>= 2;
                    self.block_buffer[x as usize].0 = reference_group & 3;
                    reference_group >>= 2;
                    reference
                };
                if endpoint_reference == 0 {
                    color_endpoint_index += reader.decode(&self.endpoint_delta_dm[0])?;
                    if color_endpoint_index >= self.color_endpoints.len() as u32 {
                        color_endpoint_index -= self.color_endpoints.len() as u32;
                    }
                    self.block_buffer[x as usize].1 = color_endpoint_index;
                    alpha_endpoint_index += reader.decode(&self.endpoint_delta_dm[1])?;
                    if alpha_endpoint_index >= self.alpha_endpoints.len() as u32 {
                        alpha_endpoint_index -= self.alpha_endpoints.len() as u32;
                    }
                    self.block_buffer[x as usize].2 = alpha_endpoint_index;
                } else if endpoint_reference == 1 {
                    self.block_buffer[x as usize].1 = color_endpoint_index;
                    self.block_buffer[x as usize].2 = alpha_endpoint_index;
                } else {
                    color_endpoint_index = self.block_buffer[x as usize].1;
                    alpha_endpoint_index = self.block_buffer[x as usize].2;
                }
                let color_selector_index = reader.decode(&self.selector_delta_dm[0])? as usize;
                let alpha_selector_index = reader.decode(&self.selector_delta_dm[1])? as usize;
                if y < blocks_y && x < blocks_x {
                    let alpha_endpoints = self
                        .alpha_endpoints
                        .get(alpha_endpoint_index as usize)
                        .ok_or(TextureError::InvalidCrunchStream {
                        context: "crunched alpha endpoint index out of range",
                    })?;
                    let alpha_base = alpha_selector_index * 3;
                    let alpha_selectors = self
                        .alpha_selectors
                        .get(alpha_base..alpha_base + 3)
                        .ok_or(TextureError::InvalidCrunchStream {
                            context: "crunched alpha selector index out of range",
                        })?;
                    let color_endpoints = self
                        .color_endpoints
                        .get(color_endpoint_index as usize)
                        .ok_or(TextureError::InvalidCrunchStream {
                        context: "crunched color endpoint index out of range",
                    })?;
                    let color_selectors = self.color_selectors.get(color_selector_index).ok_or(
                        TextureError::InvalidCrunchStream {
                            context: "crunched color selector index out of range",
                        },
                    )?;
                    let at = ((y * blocks_x + x) * 16) as usize;
                    out[at..at + 2].copy_from_slice(&alpha_endpoints.to_le_bytes());
                    out[at + 2..at + 4].copy_from_slice(&alpha_selectors[0].to_le_bytes());
                    out[at + 4..at + 6].copy_from_slice(&alpha_selectors[1].to_le_bytes());
                    out[at + 6..at + 8].copy_from_slice(&alpha_selectors[2].to_le_bytes());
                    out[at + 8..at + 12].copy_from_slice(&color_endpoints.to_le_bytes());
                    out[at + 12..at + 16].copy_from_slice(&color_selectors.to_le_bytes());
                }
            }
        }
        Ok(())
    }
}

/// Unpack a whole Crunched stream to its plain DXT mip
/// chain. The header is validated against the caller's
/// record first; the unpack then closes on the chain
/// size the record's arithmetic expects.
fn unpack_crunched_chain(
    data: &[u8],
    format: PixelFormat,
    width: u32,
    height: u32,
    mip_count: u32,
) -> Result<Vec<u8>, TextureError> {
    let underlying = format
        .crunched_underlying()
        .ok_or(TextureError::InvalidCrunchStream {
            context: "not a crunched format",
        })?;
    let header = parse_crunch_header(data, format, width, height, mip_count)?;
    let mut unpacker = CrunchUnpacker::build(data, &header)?;
    let expected = expected_image_size(underlying, width, height, mip_count);
    let mut out = vec![
        0_u8;
        usize::try_from(expected).map_err(|_| TextureError::LimitExceeded {
            context: "unpacked chain size",
        })?
    ];
    let mut offset = 0_usize;
    for level in 0..header.levels {
        let (level_w, level_h) = level_dimensions(header.width, header.height, level);
        let size = level_byte_size(underlying, level_w, level_h) as usize;
        let start = header.level_ofs[level as usize];
        let end = if (level as usize) + 1 < header.level_ofs.len() {
            header.level_ofs[level as usize + 1]
        } else {
            data.len()
        };
        let segment = &data[start..end];
        let target = &mut out[offset..offset + size];
        match underlying {
            PixelFormat::Bc1 => unpacker.unpack_level_dxt1(
                segment,
                target,
                level_w.div_ceil(4),
                level_h.div_ceil(4),
            )?,
            _ => unpacker.unpack_level_dxt5(
                segment,
                target,
                level_w.div_ceil(4),
                level_h.div_ceil(4),
            )?,
        }
        offset += size;
    }
    Ok(out)
}

/// Decode one mip level of a block format into `rgba`
/// (the rung 1 path: per-block decode, then copy out the
/// visible texels of each padded 4x4 block).
fn decode_block_level(format: PixelFormat, data: &[u8], width: u32, height: u32, rgba: &mut [u8]) {
    let block_bytes = match format {
        PixelFormat::Bc1 => 8,
        PixelFormat::Bc3 | PixelFormat::Bc6h | PixelFormat::Bc7 => 16,
        _ => return,
    };
    let blocks_x = width.div_ceil(4) as usize;
    for block_y in 0..height.div_ceil(4) as usize {
        for block_x in 0..blocks_x {
            let block_index = block_y * blocks_x + block_x;
            let start = block_index * block_bytes;
            let block = &data[start..start + block_bytes];
            let mut pixels = [0_u8; 64];
            if format == PixelFormat::Bc1 {
                decode_color_block(block, false, &mut pixels);
            } else if format == PixelFormat::Bc3 {
                decode_bc3_block(block, &mut pixels);
            } else if format == PixelFormat::Bc6h {
                decode_bc6h_block(block, &mut pixels);
            } else {
                decode_bc7_block(block, &mut pixels);
            }
            // Copy the block's visible texels (levels whose
            // dimensions are not multiples of 4 are padded;
            // the padding texels are not part of the level).
            for texel_y in 0..4_usize {
                let y = block_y * 4 + texel_y;
                if y >= height as usize {
                    break;
                }
                for texel_x in 0..4_usize {
                    let x = block_x * 4 + texel_x;
                    if x >= width as usize {
                        break;
                    }
                    let source = (texel_y * 4 + texel_x) * 4;
                    let target = (y * width as usize + x) * 4;
                    rgba[target..target + 4].copy_from_slice(&pixels[source..source + 4]);
                }
            }
        }
    }
}

/// Decode one mip level of an uncompressed format into
/// `rgba`. The caller has checked `data.len()` equals
/// `width * height * bytes_per_pixel`, so the exact-size
/// chunk iterators below cover every pixel exactly.
/// Channel conventions the differential pins are stated
/// per format in the rung 2 record: single-channel
/// formats carry their value in the named channel with
/// the remaining color channels 0 (R8 in red, Alpha8 in
/// alpha over black), and float channels convert by
/// clamping to [0, 1], scaling by 255, and truncating.
fn decode_plain_level(format: PixelFormat, data: &[u8], rgba: &mut [u8]) {
    match format {
        PixelFormat::Rgba32 => rgba.copy_from_slice(data),
        PixelFormat::Argb32 => {
            for (source, target) in data
                .as_chunks::<4>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                target[0] = source[1];
                target[1] = source[2];
                target[2] = source[3];
                target[3] = source[0];
            }
        }
        PixelFormat::Rgb24 => {
            for (source, target) in data
                .as_chunks::<3>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                target[0] = source[0];
                target[1] = source[1];
                target[2] = source[2];
                target[3] = 255;
            }
        }
        PixelFormat::Alpha8 => {
            for (source, target) in data.iter().zip(rgba.as_chunks_mut::<4>().0.iter_mut()) {
                target[0] = 0;
                target[1] = 0;
                target[2] = 0;
                target[3] = *source;
            }
        }
        PixelFormat::Rgb565 => {
            for (source, target) in data
                .as_chunks::<2>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let [red, green, blue] =
                    expand_565_plain(u16::from_le_bytes([source[0], source[1]]));
                target[0] = red;
                target[1] = green;
                target[2] = blue;
                target[3] = 255;
            }
        }
        PixelFormat::Argb4444 => {
            for (source, target) in data
                .as_chunks::<2>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let value = u16::from_le_bytes([source[0], source[1]]);
                target[0] = expand_4444(value >> 8);
                target[1] = expand_4444(value >> 4);
                target[2] = expand_4444(value);
                target[3] = expand_4444(value >> 12);
            }
        }
        PixelFormat::Rgba4444 => {
            for (source, target) in data
                .as_chunks::<2>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let value = u16::from_le_bytes([source[0], source[1]]);
                target[0] = expand_4444(value >> 12);
                target[1] = expand_4444(value >> 8);
                target[2] = expand_4444(value >> 4);
                target[3] = expand_4444(value);
            }
        }
        PixelFormat::R8 => {
            for (source, target) in data.iter().zip(rgba.as_chunks_mut::<4>().0.iter_mut()) {
                target[0] = *source;
                target[1] = 0;
                target[2] = 0;
                target[3] = 255;
            }
        }
        PixelFormat::RgbaHalf => {
            for (source, target) in data
                .as_chunks::<8>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let pixel: [u8; 4] = std::array::from_fn(|channel| {
                    let bits = u16::from_le_bytes([source[channel * 2], source[channel * 2 + 1]]);
                    float_to_byte(half_to_f32(bits))
                });
                target.copy_from_slice(&pixel);
            }
        }
        PixelFormat::RFloat => {
            for (source, target) in data
                .as_chunks::<4>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let value = f32::from_le_bytes([source[0], source[1], source[2], source[3]]);
                target[0] = float_to_byte(value);
                target[1] = 0;
                target[2] = 0;
                target[3] = 255;
            }
        }
        PixelFormat::RgbaFloat => {
            for (source, target) in data
                .as_chunks::<16>()
                .0
                .iter()
                .zip(rgba.as_chunks_mut::<4>().0.iter_mut())
            {
                let pixel: [u8; 4] = std::array::from_fn(|channel| {
                    let start = channel * 4;
                    float_to_byte(f32::from_le_bytes([
                        source[start],
                        source[start + 1],
                        source[start + 2],
                        source[start + 3],
                    ]))
                });
                target.copy_from_slice(&pixel);
            }
        }
        // The block formats decode in decode_block_level,
        // and the Crunched formats never reach this path
        // (decode_level refuses them: a crunched stream
        // decodes as a whole chain in decode_mip_chain).
        PixelFormat::Bc1
        | PixelFormat::Bc3
        | PixelFormat::Bc6h
        | PixelFormat::Bc7
        | PixelFormat::Bc1Crunched
        | PixelFormat::Bc3Crunched => {}
    }
}

/// Expand one RGB565 value on the *plain* RGB565 path:
/// shift-only expansion (red/blue << 3, green << 2, no
/// bit replication). The rung 2 differential pinned
/// this against the oracle for the plain format; the
/// BC endpoint path keeps bit replication
/// (`expand_565`), which rung 1 pinned on its own
/// fixtures. The two conversions genuinely differ —
/// at the maximum value, shift gives (248, 252, 248)
/// where replication gives (255, 255, 255).
fn expand_565_plain(value: u16) -> [u8; 3] {
    let red5 = (value >> 11) & 0x1f;
    let green6 = (value >> 5) & 0x3f;
    let blue5 = value & 0x1f;
    [(red5 << 3) as u8, (green6 << 2) as u8, (blue5 << 3) as u8]
}

/// Expand one 4-bit channel to 8 bits (bit replication:
/// `n -> (n << 4) | n`).
fn expand_4444(nibble: u16) -> u8 {
    let nibble = nibble & 0x0f;
    ((nibble << 4) | nibble) as u8
}

/// Widen one IEEE 754 half-precision float to f32. The
/// widening is exact: every half value (subnormals,
/// infinities, NaNs included) is representable in f32.
fn half_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15) << 31;
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = u32::from(bits & 0x03ff);
    if exponent == 0 {
        if fraction == 0 {
            return f32::from_bits(sign);
        }
        // Subnormal half: shift the fraction until its
        // leading bit reaches the implicit position.
        let mut shift = 0_u32;
        let mut significand = fraction;
        while significand & 0x0400 == 0 {
            significand <<= 1;
            shift += 1;
        }
        significand &= 0x03ff;
        // Value exponent is -14 - shift; the f32 field
        // adds the 127 bias.
        return f32::from_bits(sign | ((113 - shift) << 23) | (significand << 13));
    }
    if exponent == 31 {
        // Infinity or NaN; the fraction rides along so a
        // NaN stays a NaN through the widening.
        return f32::from_bits(sign | (0xff << 23) | (fraction << 13));
    }
    // Normal: rebias the exponent (-15 half bias, +127
    // f32 bias) and widen the fraction field.
    f32::from_bits(sign | (((exponent + 112) as u32) << 23) | (fraction << 13))
}

/// Convert one float channel to a byte: NaN reads as 0,
/// the value clamps to [0, 1], scales by 255, and
/// truncates (the conversion the rung 2 differential
/// pinned against the oracle on 144 RGBAHalf lightmaps:
/// the rounding variant missed on essentially every
/// non-extreme texel, the truncating variant is exact).
fn float_to_byte(value: f32) -> u8 {
    if value.is_nan() {
        return 0;
    }
    (value.clamp(0.0, 1.0) * 255.0) as u8
}

/// Expand one RGB565 endpoint to 8-bit channels (bit
/// replication, the S3TC cross-reference rule).
fn expand_565(value: u16) -> [u8; 3] {
    let red5 = (value >> 11) & 0x1f;
    let green6 = (value >> 5) & 0x3f;
    let blue5 = value & 0x1f;
    [
        ((red5 << 3) | (red5 >> 2)) as u8,
        ((green6 << 2) | (green6 >> 4)) as u8,
        ((blue5 << 3) | (blue5 >> 2)) as u8,
    ]
}

/// Build the four-color palette for one color block.
/// `force_four_color` is the BC3 rule: its color block is
/// always decoded in the four-color form, whatever the
/// endpoint order (Microsoft BC3 section: the color data
/// uses the BC1 layout with the four-color form).
fn color_palette(color_0: u16, color_1: u16, force_four_color: bool) -> [[u8; 4]; 4] {
    let first = expand_565(color_0);
    let second = expand_565(color_1);
    let mut palette = [[0_u8; 4]; 4];
    palette[0] = [first[0], first[1], first[2], 255];
    palette[1] = [second[0], second[1], second[2], 255];
    if force_four_color || color_0 > color_1 {
        for channel in 0..3 {
            palette[2][channel] =
                ((2 * u16::from(first[channel]) + u16::from(second[channel])) / 3) as u8;
            palette[3][channel] =
                ((u16::from(first[channel]) + 2 * u16::from(second[channel])) / 3) as u8;
        }
        palette[2][3] = 255;
        palette[3][3] = 255;
    } else {
        for channel in 0..3 {
            palette[2][channel] =
                ((u16::from(first[channel]) + u16::from(second[channel])) / 2) as u8;
        }
        palette[2][3] = 255;
        palette[3] = [0, 0, 0, 0];
    }
    palette
}

/// Decode one 8-byte color block (BC1 form) into 16 RGBA
/// pixels (row-major, 64 bytes).
fn decode_color_block(block: &[u8], force_four_color: bool, out: &mut [u8; 64]) {
    debug_assert!(block.len() >= 8);
    let color_0 = u16::from_le_bytes([block[0], block[1]]);
    let color_1 = u16::from_le_bytes([block[2], block[3]]);
    let palette = color_palette(color_0, color_1, force_four_color);
    let indices = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    for pixel in 0..16_usize {
        let index = ((indices >> (pixel * 2)) & 0x3) as usize;
        out[pixel * 4..pixel * 4 + 4].copy_from_slice(&palette[index]);
    }
}

/// Decode one 16-byte BC3 block: the 8-byte interpolated
/// alpha block, then the 8-byte color block (four-color
/// form always).
fn decode_bc3_block(block: &[u8], out: &mut [u8; 64]) {
    debug_assert!(block.len() >= 16);
    let alpha_0 = block[0];
    let alpha_1 = block[1];
    let mut alphas = [0_u8; 8];
    alphas[0] = alpha_0;
    alphas[1] = alpha_1;
    if alpha_0 > alpha_1 {
        for (index, slot) in alphas.iter_mut().enumerate().skip(2) {
            *slot = (((8 - index) * usize::from(alpha_0) + (index - 1) * usize::from(alpha_1)) / 7)
                as u8;
        }
    } else {
        for (index, slot) in alphas.iter_mut().enumerate().skip(2).take(4) {
            *slot = (((6 - index) * usize::from(alpha_0) + (index - 1) * usize::from(alpha_1)) / 5)
                as u8;
        }
        alphas[6] = 0;
        alphas[7] = 255;
    }
    let mut alpha_bits: u64 = 0;
    for (position, byte) in block[2..8].iter().enumerate() {
        alpha_bits |= u64::from(*byte) << (position * 8);
    }
    decode_color_block(&block[8..16], true, out);
    for pixel in 0..16_usize {
        let index = ((alpha_bits >> (pixel * 3)) & 0x7) as usize;
        out[pixel * 4 + 3] = alphas[index];
    }
}

/// One BC6H endpoint-field run of the spec's table F:
/// the next `|first - last| + 1` stream bits land in the
/// endpoint component `field` (`endpoint * 3 + channel`,
/// endpoints in the order e0, e1, e2, e3 and channels R,
/// G, B). Written `v[first:last]` in the table: when
/// `first >= last` the bits land in ascending positions
/// from `last`; when `first < last` they land reversed,
/// the first stream bit on bit `last`, descending.
#[derive(Clone, Copy)]
struct Bc6hRun {
    /// Endpoint component id (`endpoint * 3 + channel`).
    field: usize,
    /// The table's `a` in `v[a:b]`.
    first: u32,
    /// The table's `b` in `v[a:b]`.
    last: u32,
}

/// One BC6H mode's parameters (the spec's table MF).
#[derive(Clone, Copy)]
struct Bc6hMode {
    /// The mode number as stored in the block's low bits.
    number: u32,
    /// Whether endpoints e1..e3 are deltas from e0.
    transformed: bool,
    /// Whether the block carries a 5-bit partition (two
    /// subsets); otherwise one subset.
    two_subsets: bool,
    /// Bits per endpoint channel (EPB).
    endpoint_bits: u32,
    /// Delta bits per channel (R, G, B) when transformed.
    delta_bits: [u32; 3],
    /// The endpoint field layout (the spec's table F).
    layout: &'static [Bc6hRun],
}

const fn bc6h_run(field: usize, first: u32, last: u32) -> Bc6hRun {
    Bc6hRun { field, first, last }
}

// Endpoint component ids for the table F runs:
// endpoint e (0..4), channel c (0..3) -> e * 3 + c.
const BC6H_R0: usize = 0;
const BC6H_G0: usize = 1;
const BC6H_B0: usize = 2;
const BC6H_R1: usize = 3;
const BC6H_G1: usize = 4;
const BC6H_B1: usize = 5;
const BC6H_R2: usize = 6;
const BC6H_G2: usize = 7;
const BC6H_B2: usize = 8;
const BC6H_R3: usize = 9;
const BC6H_G3: usize = 10;
const BC6H_B3: usize = 11;

/// The fourteen BC6H modes with their table F layouts,
/// in mode-number order of the spec's table MF listing
/// (0, 1, 2, 6, 10, 14, 18, 22, 26, 30, 3, 7, 11, 15).
#[rustfmt::skip]
const BC6H_MODES: [Bc6hMode; 14] = [
    Bc6hMode { number: 0, transformed: true, two_subsets: true, endpoint_bits: 10, delta_bits: [5, 5, 5], layout: &[
        bc6h_run(BC6H_G2, 4, 4), bc6h_run(BC6H_B2, 4, 4), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 4, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_G2, 3, 0),
        bc6h_run(BC6H_G1, 4, 0), bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_G3, 3, 0),
        bc6h_run(BC6H_B1, 4, 0), bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0),
        bc6h_run(BC6H_R2, 4, 0), bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 4, 0),
        bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 1, transformed: true, two_subsets: true, endpoint_bits: 7, delta_bits: [6, 6, 6], layout: &[
        bc6h_run(BC6H_G2, 5, 5), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_G3, 5, 5),
        bc6h_run(BC6H_R0, 6, 0), bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_B3, 1, 1),
        bc6h_run(BC6H_B2, 4, 4), bc6h_run(BC6H_G0, 6, 0), bc6h_run(BC6H_B2, 5, 5),
        bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_G2, 4, 4), bc6h_run(BC6H_B0, 6, 0),
        bc6h_run(BC6H_B3, 3, 3), bc6h_run(BC6H_B3, 5, 5), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 5, 0), bc6h_run(BC6H_G2, 3, 0), bc6h_run(BC6H_G1, 5, 0),
        bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 5, 0), bc6h_run(BC6H_B2, 3, 0),
        bc6h_run(BC6H_R2, 5, 0), bc6h_run(BC6H_R3, 5, 0),
    ] },
    Bc6hMode { number: 2, transformed: true, two_subsets: true, endpoint_bits: 11, delta_bits: [5, 4, 4], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 4, 0), bc6h_run(BC6H_R0, 10, 10), bc6h_run(BC6H_G2, 3, 0),
        bc6h_run(BC6H_G1, 3, 0), bc6h_run(BC6H_G0, 10, 10), bc6h_run(BC6H_B3, 0, 0),
        bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 3, 0), bc6h_run(BC6H_B0, 10, 10),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 4, 0),
        bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 4, 0), bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 6, transformed: true, two_subsets: true, endpoint_bits: 11, delta_bits: [4, 5, 4], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 3, 0), bc6h_run(BC6H_R0, 10, 10), bc6h_run(BC6H_G3, 4, 4),
        bc6h_run(BC6H_G2, 3, 0), bc6h_run(BC6H_G1, 4, 0), bc6h_run(BC6H_G0, 10, 10),
        bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 3, 0), bc6h_run(BC6H_B0, 10, 10),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 3, 0),
        bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 3, 0),
        bc6h_run(BC6H_G2, 4, 4), bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 10, transformed: true, two_subsets: true, endpoint_bits: 11, delta_bits: [4, 4, 5], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 3, 0), bc6h_run(BC6H_R0, 10, 10), bc6h_run(BC6H_B2, 4, 4),
        bc6h_run(BC6H_G2, 3, 0), bc6h_run(BC6H_G1, 3, 0), bc6h_run(BC6H_G0, 10, 10),
        bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 4, 0),
        bc6h_run(BC6H_B0, 10, 10), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 3, 0),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 3, 0),
        bc6h_run(BC6H_B3, 4, 4), bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 14, transformed: true, two_subsets: true, endpoint_bits: 9, delta_bits: [5, 5, 5], layout: &[
        bc6h_run(BC6H_R0, 8, 0), bc6h_run(BC6H_B2, 4, 4), bc6h_run(BC6H_G0, 8, 0),
        bc6h_run(BC6H_G2, 4, 4), bc6h_run(BC6H_B0, 8, 0), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 4, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_G2, 3, 0),
        bc6h_run(BC6H_G1, 4, 0), bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_G3, 3, 0),
        bc6h_run(BC6H_B1, 4, 0), bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0),
        bc6h_run(BC6H_R2, 4, 0), bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 4, 0),
        bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 18, transformed: true, two_subsets: true, endpoint_bits: 8, delta_bits: [6, 5, 5], layout: &[
        bc6h_run(BC6H_R0, 7, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_B2, 4, 4),
        bc6h_run(BC6H_G0, 7, 0), bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_G2, 4, 4),
        bc6h_run(BC6H_B0, 7, 0), bc6h_run(BC6H_B3, 3, 3), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 5, 0), bc6h_run(BC6H_G2, 3, 0), bc6h_run(BC6H_G1, 4, 0),
        bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 4, 0),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 5, 0),
        bc6h_run(BC6H_R3, 5, 0),
    ] },
    Bc6hMode { number: 22, transformed: true, two_subsets: true, endpoint_bits: 8, delta_bits: [5, 6, 5], layout: &[
        bc6h_run(BC6H_R0, 7, 0), bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_B2, 4, 4),
        bc6h_run(BC6H_G0, 7, 0), bc6h_run(BC6H_G2, 5, 5), bc6h_run(BC6H_G2, 4, 4),
        bc6h_run(BC6H_B0, 7, 0), bc6h_run(BC6H_G3, 5, 5), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 4, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_G2, 3, 0),
        bc6h_run(BC6H_G1, 5, 0), bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 4, 0),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 4, 0),
        bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 4, 0), bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 26, transformed: true, two_subsets: true, endpoint_bits: 8, delta_bits: [5, 5, 6], layout: &[
        bc6h_run(BC6H_R0, 7, 0), bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 4, 4),
        bc6h_run(BC6H_G0, 7, 0), bc6h_run(BC6H_B2, 5, 5), bc6h_run(BC6H_G2, 4, 4),
        bc6h_run(BC6H_B0, 7, 0), bc6h_run(BC6H_B3, 5, 5), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 4, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_G2, 3, 0),
        bc6h_run(BC6H_G1, 4, 0), bc6h_run(BC6H_B3, 0, 0), bc6h_run(BC6H_G3, 3, 0),
        bc6h_run(BC6H_B1, 5, 0), bc6h_run(BC6H_B2, 3, 0), bc6h_run(BC6H_R2, 4, 0),
        bc6h_run(BC6H_B3, 2, 2), bc6h_run(BC6H_R3, 4, 0), bc6h_run(BC6H_B3, 3, 3),
    ] },
    Bc6hMode { number: 30, transformed: false, two_subsets: true, endpoint_bits: 6, delta_bits: [6, 6, 6], layout: &[
        bc6h_run(BC6H_R0, 5, 0), bc6h_run(BC6H_G3, 4, 4), bc6h_run(BC6H_B3, 0, 0),
        bc6h_run(BC6H_B3, 1, 1), bc6h_run(BC6H_B2, 4, 4), bc6h_run(BC6H_G0, 5, 0),
        bc6h_run(BC6H_G2, 5, 5), bc6h_run(BC6H_B2, 5, 5), bc6h_run(BC6H_B3, 2, 2),
        bc6h_run(BC6H_G2, 4, 4), bc6h_run(BC6H_B0, 5, 0), bc6h_run(BC6H_G3, 5, 5),
        bc6h_run(BC6H_B3, 3, 3), bc6h_run(BC6H_B3, 5, 5), bc6h_run(BC6H_B3, 4, 4),
        bc6h_run(BC6H_R1, 5, 0), bc6h_run(BC6H_G2, 3, 0), bc6h_run(BC6H_G1, 5, 0),
        bc6h_run(BC6H_G3, 3, 0), bc6h_run(BC6H_B1, 5, 0), bc6h_run(BC6H_B2, 3, 0),
        bc6h_run(BC6H_R2, 5, 0), bc6h_run(BC6H_R3, 5, 0),
    ] },
    Bc6hMode { number: 3, transformed: false, two_subsets: false, endpoint_bits: 10, delta_bits: [10, 10, 10], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 9, 0), bc6h_run(BC6H_G1, 9, 0), bc6h_run(BC6H_B1, 9, 0),
    ] },
    Bc6hMode { number: 7, transformed: true, two_subsets: false, endpoint_bits: 11, delta_bits: [9, 9, 9], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 8, 0), bc6h_run(BC6H_R0, 10, 10), bc6h_run(BC6H_G1, 8, 0),
        bc6h_run(BC6H_G0, 10, 10), bc6h_run(BC6H_B1, 8, 0), bc6h_run(BC6H_B0, 10, 10),
    ] },
    Bc6hMode { number: 11, transformed: true, two_subsets: false, endpoint_bits: 12, delta_bits: [8, 8, 8], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 7, 0), bc6h_run(BC6H_R0, 10, 11), bc6h_run(BC6H_G1, 7, 0),
        bc6h_run(BC6H_G0, 10, 11), bc6h_run(BC6H_B1, 7, 0), bc6h_run(BC6H_B0, 10, 11),
    ] },
    Bc6hMode { number: 15, transformed: true, two_subsets: false, endpoint_bits: 16, delta_bits: [4, 4, 4], layout: &[
        bc6h_run(BC6H_R0, 9, 0), bc6h_run(BC6H_G0, 9, 0), bc6h_run(BC6H_B0, 9, 0),
        bc6h_run(BC6H_R1, 3, 0), bc6h_run(BC6H_R0, 10, 15), bc6h_run(BC6H_G1, 3, 0),
        bc6h_run(BC6H_G0, 10, 15), bc6h_run(BC6H_B1, 3, 0), bc6h_run(BC6H_B0, 10, 15),
    ] },
];

/// Sign-extend a `bits`-wide two's-complement value.
fn bc6h_sign_extend(value: u32, bits: u32) -> i32 {
    if bits == 0 || bits >= 32 {
        return value as i32;
    }
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

/// The unsigned BC6H endpoint unquantization (the spec's
/// `unquantize`): expand an `endpoint_bits`-wide value to
/// the 16-bit working range, with the all-ones value
/// mapping to 0xFFFF exactly.
fn bc6h_unquantize(value: i32, endpoint_bits: u32) -> i32 {
    if endpoint_bits >= 15 {
        return value;
    }
    if value == 0 {
        return 0;
    }
    if value == (1_i32 << endpoint_bits) - 1 {
        return 0xFFFF;
    }
    ((value << 16) + 0x8000) >> endpoint_bits
}

/// Convert one finished BC6H channel (a half-float bit
/// pattern in the 16-bit working range) to a byte: the
/// value widens to f32, clamps to [0, 1], scales by 255
/// and rounds to nearest — the conversion the rung 5
/// differential pinned against the oracle (rung 2's
/// plain-float conversion truncates instead; each rung
/// keeps the conversion its own differential measured).
fn bc6h_half_bits_to_byte(bits: i32) -> u8 {
    let value = half_to_f32(bits as u16);
    if value.is_nan() {
        return 0;
    }
    (value.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

/// Decode one 16-byte BC6H block (unsigned form) into 16
/// RGBA pixels (row-major, 64 bytes). Reserved mode
/// numbers (19, 23, 27, 31) decode to (0, 0, 0, 255),
/// the spec's stated result; alpha is always 255.
fn decode_bc6h_block(block: &[u8], out: &mut [u8; 64]) {
    debug_assert!(block.len() >= 16);
    let mut reader = Bc7Reader {
        value: u128::from_le_bytes(block[..16].try_into().unwrap()),
        position: 0,
    };
    let low = reader.read(2);
    let number = if low < 2 {
        low
    } else {
        low | (reader.read(3) << 2)
    };
    let Some(mode) = BC6H_MODES.iter().find(|m| m.number == number) else {
        // Reserved mode: the spec's result is all zeroes
        // in every channel except alpha.
        for pixel in out.as_chunks_mut::<4>().0 {
            pixel.copy_from_slice(&[0, 0, 0, 255]);
        }
        return;
    };
    // Endpoint fields, in table F stream order.
    let mut raw = [[0_u32; 3]; 4];
    for run in mode.layout {
        let count = run.first.abs_diff(run.last) + 1;
        let bits = reader.read(count);
        let slot = &mut raw[run.field / 3][run.field % 3];
        if run.first >= run.last {
            *slot |= bits << run.last;
        } else {
            for i in 0..count {
                if (bits >> i) & 1 == 1 {
                    *slot |= 1 << (run.last - i);
                }
            }
        }
    }
    // The partition field follows the endpoint fields
    // (the placement the rung 5 differential pinned).
    let partition = if mode.two_subsets {
        reader.read(5) as usize
    } else {
        0
    };
    // Sign extension and the delta transform: in the
    // unsigned form e0 is never sign-extended; e1..e3 are
    // sign-extended at their delta widths when the mode
    // is transformed, then wrapped-added onto e0 at the
    // endpoint precision.
    let endpoint_count = if mode.two_subsets { 4 } else { 2 };
    let mut endpoints = [[0_i32; 3]; 4];
    for (slot, raw_slot) in endpoints.iter_mut().zip(raw.iter()) {
        *slot = raw_slot.map(|v| v as i32);
    }
    if mode.transformed {
        let mask = (1_i32 << mode.endpoint_bits) - 1;
        for endpoint in 1..endpoint_count {
            for channel in 0..3 {
                let delta = bc6h_sign_extend(raw[endpoint][channel], mode.delta_bits[channel]);
                endpoints[endpoint][channel] = (endpoints[0][channel] + delta) & mask;
            }
        }
    }
    // Indices: 3 bits per texel in two-subset modes, 4 in
    // one-subset modes; each subset's anchor texel (texel
    // 0, and the partition's A2 anchor for subset 1) is
    // stored one bit short. Partitions and anchors are
    // the first 32 rows / entries of the BC7 tables.
    let index_bits = if mode.two_subsets { 3 } else { 4 };
    let subsets = BC7_PARTITIONS_2[partition];
    let anchor_second = BC7_ANCHORS_2[partition] as usize;
    let mut indices = [0_u32; 16];
    for (texel, slot) in indices.iter_mut().enumerate() {
        let anchor =
            texel == 0 || (mode.two_subsets && subsets[texel] == 1 && texel == anchor_second);
        *slot = reader.read(if anchor { index_bits - 1 } else { index_bits });
    }
    for texel in 0..16_usize {
        let subset = if mode.two_subsets {
            usize::from(subsets[texel])
        } else {
            0
        };
        let (first, second) = if subset == 0 {
            (endpoints[0], endpoints[1])
        } else {
            (endpoints[2], endpoints[3])
        };
        let weight = bc7_weights(index_bits, indices[texel]);
        let mut pixel = [0_u8; 4];
        for channel in 0..3 {
            let a = bc6h_unquantize(first[channel], mode.endpoint_bits);
            let b = bc6h_unquantize(second[channel], mode.endpoint_bits);
            let interpolated =
                (((a * (64 - weight as i32) + b * weight as i32 + 32) >> 6) * 31) >> 6;
            pixel[channel] = bc6h_half_bits_to_byte(interpolated);
        }
        pixel[3] = 255;
        out[texel * 4..texel * 4 + 4].copy_from_slice(&pixel);
    }
}

/// One BC7 mode's parameters (the public spec's mode
/// table: GL_ARB_texture_compression_bptc appendix,
/// Table M). All counts are bits.
#[derive(Clone, Copy)]
struct Bc7Mode {
    /// Number of subsets (NS).
    subsets: usize,
    /// Partition bits (PB).
    partition_bits: u32,
    /// Rotation bits (RB).
    rotation_bits: u32,
    /// Index selection bits (ISB).
    index_selection_bits: u32,
    /// Color bits per channel per endpoint (CB).
    color_bits: u32,
    /// Alpha bits per endpoint (AB; 0 = no alpha endpoints).
    alpha_bits: u32,
    /// Per-endpoint P-bit present (EPB).
    endpoint_p_bit: bool,
    /// Shared P-bit per subset present (SPB).
    shared_p_bit: bool,
    /// Primary index bits per texel (IB).
    index_bits: u32,
    /// Secondary index bits per texel (IB2; 0 = none).
    index_bits_2: u32,
}

/// The eight BC7 modes, in mode order 0..=7.
const BC7_MODES: [Bc7Mode; 8] = [
    Bc7Mode {
        subsets: 3,
        partition_bits: 4,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 4,
        alpha_bits: 0,
        endpoint_p_bit: true,
        shared_p_bit: false,
        index_bits: 3,
        index_bits_2: 0,
    },
    Bc7Mode {
        subsets: 2,
        partition_bits: 6,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 6,
        alpha_bits: 0,
        endpoint_p_bit: false,
        shared_p_bit: true,
        index_bits: 3,
        index_bits_2: 0,
    },
    Bc7Mode {
        subsets: 3,
        partition_bits: 6,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 5,
        alpha_bits: 0,
        endpoint_p_bit: false,
        shared_p_bit: false,
        index_bits: 2,
        index_bits_2: 0,
    },
    Bc7Mode {
        subsets: 2,
        partition_bits: 6,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 7,
        alpha_bits: 0,
        endpoint_p_bit: true,
        shared_p_bit: false,
        index_bits: 2,
        index_bits_2: 0,
    },
    Bc7Mode {
        subsets: 1,
        partition_bits: 0,
        rotation_bits: 2,
        index_selection_bits: 1,
        color_bits: 5,
        alpha_bits: 6,
        endpoint_p_bit: false,
        shared_p_bit: false,
        index_bits: 2,
        index_bits_2: 3,
    },
    Bc7Mode {
        subsets: 1,
        partition_bits: 0,
        rotation_bits: 2,
        index_selection_bits: 0,
        color_bits: 7,
        alpha_bits: 8,
        endpoint_p_bit: false,
        shared_p_bit: false,
        index_bits: 2,
        index_bits_2: 2,
    },
    Bc7Mode {
        subsets: 1,
        partition_bits: 0,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 7,
        alpha_bits: 7,
        endpoint_p_bit: true,
        shared_p_bit: false,
        index_bits: 4,
        index_bits_2: 0,
    },
    Bc7Mode {
        subsets: 2,
        partition_bits: 6,
        rotation_bits: 0,
        index_selection_bits: 0,
        color_bits: 5,
        alpha_bits: 5,
        endpoint_p_bit: true,
        shared_p_bit: false,
        index_bits: 2,
        index_bits_2: 0,
    },
];

/// Interpolation weights by index precision (the spec's
/// 6-bit interpolation factors, shared by every BC format
/// in the BPTC appendix; the interpolation itself is
/// `((64 - w) * e0 + w * e1 + 32) >> 6` per the Microsoft
/// BC7 decoding pseudocode).
fn bc7_weights(index_bits: u32, index: u32) -> u32 {
    match index_bits {
        2 => [0, 21, 43, 64][index as usize],
        3 => [0, 9, 18, 27, 37, 46, 55, 64][index as usize],
        _ => [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64][index as usize],
    }
}

/// Unquantize one endpoint component of `precision` bits
/// to 8 bits: left-shift so the MSB sits in bit 7, then
/// replicate the top bits into the revealed low bits (the
/// Microsoft BC7 endpoint pseudocode; precision >= 5 in
/// every mode, so one replication step fills the byte).
fn bc7_unquantize(value: u32, precision: u32) -> u8 {
    let shifted = value << (8 - precision);
    (shifted | (shifted >> precision)) as u8
}

/// A least-significant-bit-first reader over one 128-bit
/// BC7 block (the spec's field order is LSB-first in byte
/// stream order).
struct Bc7Reader {
    value: u128,
    position: u32,
}

impl Bc7Reader {
    fn read(&mut self, bits: u32) -> u32 {
        if bits == 0 {
            return 0;
        }
        let mask = (1_u128 << bits) - 1;
        let out = ((self.value >> self.position) & mask) as u32;
        self.position += bits;
        out
    }
}

/// Decode one 16-byte BC7 block into 16 RGBA pixels
/// (row-major, 64 bytes). A block whose low byte is zero
/// is the reserved encoding and decodes to transparent
/// black (the spec's stated hardware result); every other
/// 16-byte block is decodable by construction, so this
/// path has no failure case — size discipline lives in
/// the caller's level-size check, as with BC1/BC3.
fn decode_bc7_block(block: &[u8], out: &mut [u8; 64]) {
    debug_assert!(block.len() >= 16);
    if block[0] == 0 {
        out.fill(0);
        return;
    }
    let mut reader = Bc7Reader {
        value: u128::from_le_bytes(block[..16].try_into().unwrap()),
        position: 0,
    };
    // The mode is encoded as zero or more 0 bits followed
    // by a 1 bit, least-significant bit first.
    let mut mode = 0_usize;
    while reader.read(1) == 0 {
        mode += 1;
    }
    let spec = BC7_MODES[mode];
    let partition = reader.read(spec.partition_bits) as usize;
    let rotation = reader.read(spec.rotation_bits);
    let index_selection = reader.read(spec.index_selection_bits);
    // Endpoints, raw: color channels first (channel-major,
    // then subset, then endpoint — the spec's stated
    // order), then alpha with the same organization. The
    // planes are [channel][subset][endpoint] for color and
    // [subset][endpoint] for alpha.
    let mut color_planes = [[[0_u32; 2]; 3]; 3];
    for plane in color_planes.iter_mut() {
        for subset_values in plane.iter_mut().take(spec.subsets) {
            for slot in subset_values.iter_mut() {
                *slot = reader.read(spec.color_bits);
            }
        }
    }
    let mut alpha_plane = [[0_u32; 2]; 3];
    if spec.alpha_bits > 0 {
        for subset_values in alpha_plane.iter_mut().take(spec.subsets) {
            for slot in subset_values.iter_mut() {
                *slot = reader.read(spec.alpha_bits);
            }
        }
    }
    let mut p_bits_endpoint = [0_u32; 6];
    let mut p_bits_shared = [0_u32; 3];
    if spec.endpoint_p_bit {
        for slot in p_bits_endpoint.iter_mut().take(spec.subsets * 2) {
            *slot = reader.read(1);
        }
    }
    if spec.shared_p_bit {
        for slot in p_bits_shared.iter_mut().take(spec.subsets) {
            *slot = reader.read(1);
        }
    }
    // Fully decode the endpoints: apply the P-bit (it is
    // the new least-significant bit of every component of
    // the endpoint, or of its subset for a shared P-bit),
    // then unquantize at the precision including the
    // P-bit. Modes without alpha endpoints decode alpha
    // as 255.
    let has_p = spec.endpoint_p_bit || spec.shared_p_bit;
    let color_precision = spec.color_bits + u32::from(has_p);
    let alpha_precision = spec.alpha_bits + u32::from(spec.endpoint_p_bit);
    let mut endpoints = [[[0_u8; 4]; 2]; 3];
    for subset in 0..spec.subsets {
        for endpoint in 0..2 {
            for channel in 0..4 {
                if channel == 3 && spec.alpha_bits == 0 {
                    endpoints[subset][endpoint][3] = 255;
                    continue;
                }
                let mut value = if channel == 3 {
                    alpha_plane[subset][endpoint]
                } else {
                    color_planes[channel][subset][endpoint]
                };
                if has_p {
                    let p = if spec.endpoint_p_bit {
                        p_bits_endpoint[subset * 2 + endpoint]
                    } else {
                        p_bits_shared[subset]
                    };
                    value = (value << 1) | p;
                }
                let precision = if channel == 3 {
                    alpha_precision
                } else {
                    color_precision
                };
                endpoints[subset][endpoint][channel] = bc7_unquantize(value, precision);
            }
        }
    }
    // Subset of each texel, and each subset's anchor texel
    // (the texel whose index is stored one bit short).
    let mut subsets = [0_usize; 16];
    let mut anchors = [0_usize; 3];
    if spec.subsets == 2 {
        subsets = BC7_PARTITIONS_2[partition].map(usize::from);
        anchors[1] = usize::from(BC7_ANCHORS_2[partition]);
    } else if spec.subsets == 3 {
        subsets = BC7_PARTITIONS_3[partition].map(usize::from);
        anchors[1] = usize::from(BC7_ANCHORS_3_SECOND[partition]);
        anchors[2] = usize::from(BC7_ANCHORS_3_THIRD[partition]);
    }
    let read_indices = |reader: &mut Bc7Reader, bits: u32| -> [u32; 16] {
        let mut indices = [0_u32; 16];
        for (texel, slot) in indices.iter_mut().enumerate() {
            let width = if texel == anchors[subsets[texel]] {
                bits - 1
            } else {
                bits
            };
            *slot = reader.read(width);
        }
        indices
    };
    let primary = read_indices(&mut reader, spec.index_bits);
    let secondary = if spec.index_bits_2 > 0 {
        read_indices(&mut reader, spec.index_bits_2)
    } else {
        [0_u32; 16]
    };
    for texel in 0..16_usize {
        let subset = subsets[texel];
        let (start, end) = (endpoints[subset][0], endpoints[subset][1]);
        // Color/alpha index selection: combined modes use
        // the primary set for both; mode 5 uses the
        // primary set for color and the secondary for
        // alpha; mode 4's selection bit swaps which set
        // carries color (the other carries alpha).
        let (color_index, color_bits, alpha_index, alpha_bits) = match mode {
            5 => (
                primary[texel],
                spec.index_bits,
                secondary[texel],
                spec.index_bits_2,
            ),
            4 if index_selection == 1 => (
                secondary[texel],
                spec.index_bits_2,
                primary[texel],
                spec.index_bits,
            ),
            4 => (
                primary[texel],
                spec.index_bits,
                secondary[texel],
                spec.index_bits_2,
            ),
            _ => (
                primary[texel],
                spec.index_bits,
                primary[texel],
                spec.index_bits,
            ),
        };
        let mut pixel = [0_u8; 4];
        for channel in 0..3 {
            let weight = bc7_weights(color_bits, color_index);
            pixel[channel] = (((64 - weight) * u32::from(start[channel])
                + weight * u32::from(end[channel])
                + 32)
                >> 6) as u8;
        }
        let weight = bc7_weights(alpha_bits, alpha_index);
        pixel[3] =
            (((64 - weight) * u32::from(start[3]) + weight * u32::from(end[3]) + 32) >> 6) as u8;
        // Rotation (modes 4 and 5): swap alpha with the
        // named color channel.
        match rotation {
            1 => pixel.swap(0, 3),
            2 => pixel.swap(1, 3),
            3 => pixel.swap(2, 3),
            _ => {}
        }
        out[texel * 4..texel * 4 + 4].copy_from_slice(&pixel);
    }
}

const BC7_PARTITIONS_2: [[u8; 16]; 64] = [
    [0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1],
    [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1],
    [0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1],
    [0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1],
    [0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1],
    [0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1],
    [0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1],
    [0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1],
    [0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0],
    [0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0],
    [0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0],
    [0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1],
    [0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0],
    [0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0],
    [0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0],
    [0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0],
    [0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0],
    [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    [0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0],
    [0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0],
    [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1],
    [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1],
    [0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0],
    [0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0],
    [0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0],
    [0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1],
    [0, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1],
    [0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0],
    [0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 0],
    [0, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0],
    [0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0],
    [0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 1],
    [0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1],
    [0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0],
    [0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
    [0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0],
    [0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0],
    [0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1],
    [0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 1],
    [0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0],
    [0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0],
    [0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1],
    [0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1],
    [0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1],
    [0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1],
    [0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1],
    [0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0],
    [0, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0],
    [0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1],
];
const BC7_PARTITIONS_3: [[u8; 16]; 64] = [
    [0, 0, 1, 1, 0, 0, 1, 1, 0, 2, 2, 1, 2, 2, 2, 2],
    [0, 0, 0, 1, 0, 0, 1, 1, 2, 2, 1, 1, 2, 2, 2, 1],
    [0, 0, 0, 0, 2, 0, 0, 1, 2, 2, 1, 1, 2, 2, 1, 1],
    [0, 2, 2, 2, 0, 0, 2, 2, 0, 0, 1, 1, 0, 1, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 1, 1, 2, 2],
    [0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 2, 2, 0, 0, 2, 2],
    [0, 0, 2, 2, 0, 0, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1],
    [0, 0, 1, 1, 0, 0, 1, 1, 2, 2, 1, 1, 2, 2, 1, 1],
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2],
    [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2],
    [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2],
    [0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2],
    [0, 1, 1, 2, 0, 1, 1, 2, 0, 1, 1, 2, 0, 1, 1, 2],
    [0, 1, 2, 2, 0, 1, 2, 2, 0, 1, 2, 2, 0, 1, 2, 2],
    [0, 0, 1, 1, 0, 1, 1, 2, 1, 1, 2, 2, 1, 2, 2, 2],
    [0, 0, 1, 1, 2, 0, 0, 1, 2, 2, 0, 0, 2, 2, 2, 0],
    [0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 2, 1, 1, 2, 2],
    [0, 1, 1, 1, 0, 0, 1, 1, 2, 0, 0, 1, 2, 2, 0, 0],
    [0, 0, 0, 0, 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2],
    [0, 0, 2, 2, 0, 0, 2, 2, 0, 0, 2, 2, 1, 1, 1, 1],
    [0, 1, 1, 1, 0, 1, 1, 1, 0, 2, 2, 2, 0, 2, 2, 2],
    [0, 0, 0, 1, 0, 0, 0, 1, 2, 2, 2, 1, 2, 2, 2, 1],
    [0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 2, 2, 0, 1, 2, 2],
    [0, 0, 0, 0, 1, 1, 0, 0, 2, 2, 1, 0, 2, 2, 1, 0],
    [0, 1, 2, 2, 0, 1, 2, 2, 0, 0, 1, 1, 0, 0, 0, 0],
    [0, 0, 1, 2, 0, 0, 1, 2, 1, 1, 2, 2, 2, 2, 2, 2],
    [0, 1, 1, 0, 1, 2, 2, 1, 1, 2, 2, 1, 0, 1, 1, 0],
    [0, 0, 0, 0, 0, 1, 1, 0, 1, 2, 2, 1, 1, 2, 2, 1],
    [0, 0, 2, 2, 1, 1, 0, 2, 1, 1, 0, 2, 0, 0, 2, 2],
    [0, 1, 1, 0, 0, 1, 1, 0, 2, 0, 0, 2, 2, 2, 2, 2],
    [0, 0, 1, 1, 0, 1, 2, 2, 0, 1, 2, 2, 0, 0, 1, 1],
    [0, 0, 0, 0, 2, 0, 0, 0, 2, 2, 1, 1, 2, 2, 2, 1],
    [0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 2, 2, 1, 2, 2, 2],
    [0, 2, 2, 2, 0, 0, 2, 2, 0, 0, 1, 2, 0, 0, 1, 1],
    [0, 0, 1, 1, 0, 0, 1, 2, 0, 0, 2, 2, 0, 2, 2, 2],
    [0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2, 0],
    [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 0, 0],
    [0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0],
    [0, 1, 2, 0, 2, 0, 1, 2, 1, 2, 0, 1, 0, 1, 2, 0],
    [0, 0, 1, 1, 2, 2, 0, 0, 1, 1, 2, 2, 0, 0, 1, 1],
    [0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 0, 0, 1, 1],
    [0, 1, 0, 1, 0, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2],
    [0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 1, 2, 1, 2, 1],
    [0, 0, 2, 2, 1, 1, 2, 2, 0, 0, 2, 2, 1, 1, 2, 2],
    [0, 0, 2, 2, 0, 0, 1, 1, 0, 0, 2, 2, 0, 0, 1, 1],
    [0, 2, 2, 0, 1, 2, 2, 1, 0, 2, 2, 0, 1, 2, 2, 1],
    [0, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 0, 1, 0, 1],
    [0, 0, 0, 0, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1],
    [0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 2, 2, 2, 2],
    [0, 2, 2, 2, 0, 1, 1, 1, 0, 2, 2, 2, 0, 1, 1, 1],
    [0, 0, 0, 2, 1, 1, 1, 2, 0, 0, 0, 2, 1, 1, 1, 2],
    [0, 0, 0, 0, 2, 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2],
    [0, 2, 2, 2, 0, 1, 1, 1, 0, 1, 1, 1, 0, 2, 2, 2],
    [0, 0, 0, 2, 1, 1, 1, 2, 1, 1, 1, 2, 0, 0, 0, 2],
    [0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 2, 2, 2, 2],
    [0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 2, 2, 1, 1, 2],
    [0, 1, 1, 0, 0, 1, 1, 0, 2, 2, 2, 2, 2, 2, 2, 2],
    [0, 0, 2, 2, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 2, 2],
    [0, 0, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2, 0, 0, 2, 2],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 2],
    [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1],
    [0, 2, 2, 2, 1, 2, 2, 2, 0, 2, 2, 2, 1, 2, 2, 2],
    [0, 1, 0, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2],
    [0, 1, 1, 1, 2, 0, 1, 1, 2, 2, 0, 1, 2, 2, 2, 0],
];
const BC7_ANCHORS_2: [u8; 64] = [
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 2, 8, 2, 2, 8, 8, 15, 2, 8,
    2, 2, 8, 8, 2, 2, 15, 15, 6, 8, 2, 8, 15, 15, 2, 8, 2, 2, 2, 15, 15, 6, 6, 2, 6, 8, 15, 15, 2,
    2, 15, 15, 15, 15, 15, 2, 2, 15,
];
const BC7_ANCHORS_3_SECOND: [u8; 64] = [
    3, 3, 15, 15, 8, 3, 15, 15, 8, 8, 6, 6, 6, 5, 3, 3, 3, 3, 8, 15, 3, 3, 6, 10, 5, 8, 8, 6, 8, 5,
    15, 15, 8, 15, 3, 5, 6, 10, 8, 15, 15, 3, 15, 5, 15, 15, 15, 15, 3, 15, 5, 5, 5, 8, 5, 10, 5,
    10, 8, 13, 15, 12, 3, 3,
];
const BC7_ANCHORS_3_THIRD: [u8; 64] = [
    15, 8, 8, 3, 15, 15, 3, 8, 15, 15, 15, 15, 15, 15, 15, 8, 15, 8, 15, 3, 15, 8, 15, 8, 3, 15, 6,
    10, 15, 15, 10, 8, 15, 3, 15, 10, 10, 8, 9, 10, 6, 15, 8, 15, 3, 6, 6, 8, 15, 3, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 3, 15, 15, 8,
];

/// Decode every supported-format Texture2D in the
/// SerializedFiles under a target directory (or a single
/// SerializedFile / UnityFS bundle target) into per-level
/// `.rgba` files plus a JSON manifest. The descent mirrors
/// the media census's source walk: loose SerializedFiles
/// under every name the census admits (`*.assets`,
/// `level<N>`, `globalgamemanagers`, …) plus the serialized
/// nodes of every UnityFS bundle. Observe-class:
/// default-deny, named in allow_tools. Streamed textures
/// resolve only against their own container's resources:
/// a `.resS` node of the same bundle for bundle-resident
/// files, else a sibling resource file; `archive:/` stream
/// paths resolve by their final component against that
/// same rule, never by following the recorded path itself.
pub fn decode_unity_textures(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    std::fs::create_dir_all(&out_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot create output dir: {error}"),
        )
    })?;
    let sources = collect_decode_sources(&target)?;
    let mut entries: Vec<Value> = Vec::new();
    let mut written_bytes: u64 = 0;
    let mut decoded: u64 = 0;
    let mut unsupported: u64 = 0;
    for source in &sources {
        let bytes = &source.bytes;
        let summary = match parse_serialized_file_capped(bytes, UNITY_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(_) => continue,
        };
        let version = summary.unity_version.clone().unwrap_or_default();
        let layout = TextureLayout::pinned_for_generator_version(&version);
        // Resource bytes are loaded lazily, once per source,
        // only if a streamed texture names a resource.
        let mut resource_cache: Vec<(String, Vec<u8>)> = Vec::new();
        for payload in &summary.payloads {
            if payload.class_id != CLASS_TEXTURE_2D {
                continue;
            }
            let Some(slice) = object_slice(&summary, bytes, payload.byte_start, payload.byte_size)
            else {
                continue;
            };
            let mut entry = json!({
                "file": source.display.clone(),
                "path_id": payload.path_id,
                "unity_version": version,
            });
            let Some(layout) = layout else {
                entry["status"] = json!("unsupported_layout");
                unsupported += 1;
                entries.push(entry);
                continue;
            };
            entry["layout"] = json!(layout.name());
            match parse_texture2d_object(slice, summary.little, layout) {
                Ok(object) => {
                    entry["name"] = json!(object.name);
                    entry["format"] = json!(object.format_code);
                    entry["width"] = json!(object.width);
                    entry["height"] = json!(object.height);
                    entry["mip_count"] = json!(object.mip_count);
                    let resource = match resolve_resource(
                        &object,
                        &source.sibling_anchor,
                        &source.bundle_resources,
                        &mut resource_cache,
                    ) {
                        Ok(resource) => resource,
                        Err(note) => {
                            entry["status"] = json!("resource_unavailable");
                            entry["note"] = json!(note);
                            unsupported += 1;
                            entries.push(entry);
                            continue;
                        }
                    };
                    match object.decode_rgba(resource.as_deref()) {
                        Ok(levels) => {
                            let mut level_entries = Vec::new();
                            for (index, level) in levels.iter().enumerate() {
                                let file_name = format!(
                                    "{}_{}_l{}.rgba",
                                    safe_component(&object.name, payload.path_id),
                                    payload.path_id,
                                    index
                                );
                                let size = level.rgba.len() as u64;
                                if written_bytes + size > UNITY_EXTRACT_BYTES_MAX {
                                    return Err(FathomError::new(
                                        ErrorCode::ResourceConstraint,
                                        "decode output budget exhausted",
                                    ));
                                }
                                std::fs::write(out_dir.join(&file_name), &level.rgba).map_err(
                                    |error| {
                                        FathomError::new(
                                            ErrorCode::TargetUnavailable,
                                            format!("cannot write {file_name}: {error}"),
                                        )
                                    },
                                )?;
                                written_bytes += size;
                                level_entries.push(json!({
                                    "file": file_name,
                                    "width": level.width,
                                    "height": level.height,
                                    "sha256": sha256_hex(&level.rgba),
                                }));
                            }
                            entry["levels"] = json!(level_entries);
                            entry["status"] = json!("decoded");
                            decoded += 1;
                        }
                        Err(error) => {
                            entry["status"] = json!("unsupported_format");
                            entry["note"] = json!(error.to_string());
                            unsupported += 1;
                        }
                    }
                }
                Err(error) => {
                    entry["status"] = json!("parse_failed");
                    entry["note"] = json!(error.to_string());
                    unsupported += 1;
                }
            }
            entries.push(entry);
        }
    }
    Ok(json!({
        "target": target.display().to_string(),
        "files": sources.len(),
        "textures_decoded": decoded,
        "textures_unsupported": unsupported,
        "bytes_written": written_bytes,
        "entries": entries,
    }))
}

/// Slice one object's payload out of its SerializedFile
/// bytes (the same range arithmetic the extract lane uses).
fn object_slice<'a>(
    summary: &crate::unity::SfSummary,
    bytes: &'a [u8],
    byte_start: u64,
    byte_size: u32,
) -> Option<&'a [u8]> {
    let start = usize::try_from(summary.data_offset.checked_add(byte_start)?).ok()?;
    let end = start.checked_add(byte_size as usize)?;
    bytes.get(start..end)
}

/// One SerializedFile the decode tool descends into: a
/// loose file, or one serialized node of a UnityFS bundle.
struct DecodeSource {
    /// Human-facing source name: the loose file's path, or
    /// `bundle!node` for a bundle member (the census's
    /// display convention).
    display: String,
    /// The SerializedFile's bytes.
    bytes: Vec<u8>,
    /// A path in the directory sibling resources resolve
    /// against: the loose file itself, or its bundle.
    sibling_anchor: PathBuf,
    /// The non-serialized nodes of the source's bundle
    /// (final component, bytes) — the `.resS` streams a
    /// bundle-resident SerializedFile's textures resolve
    /// against. Empty for loose sources.
    bundle_resources: Vec<(String, Vec<u8>)>,
}

/// Whether a file opens with the UnityFS bundle signature.
fn is_unityfs_file(path: &Path) -> bool {
    std::fs::File::open(path)
        .and_then(|mut file| {
            use std::io::Read;
            let mut sig = [0_u8; 8];
            file.read_exact(&mut sig).map(|()| sig)
        })
        .map(|sig| &sig == b"UnityFS\0")
        .unwrap_or(false)
}

/// Expand a decode target into its SerializedFile sources,
/// mirroring the media census's source walk
/// (`walk_mb_candidates` + bundle node descent): a single
/// target file is taken as-is (a bundle expands to its
/// serialized nodes), and a directory contributes every
/// candidate the census admits. A bundle that does not
/// decode contributes no sources — its failure is the
/// census's surface to name; the decode records nothing
/// for it, exactly as an unparseable loose file records
/// nothing. Bounded by TOOL_FILES_MAX sources.
fn collect_decode_sources(target: &Path) -> Result<Vec<DecodeSource>, FathomError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if target.is_file() {
        candidates.push(target.to_path_buf());
    } else {
        let (walked, _capped, _unreadable) = crate::unity::walk_mb_candidates(target);
        candidates = walked;
    }
    candidates.sort();
    let mut sources: Vec<DecodeSource> = Vec::new();
    for candidate in &candidates {
        if sources.len() >= TOOL_FILES_MAX {
            break;
        }
        if is_unityfs_file(candidate) {
            let Ok(nodes) = crate::unity::bundle_all_nodes(candidate) else {
                continue;
            };
            let bundle_resources: Vec<(String, Vec<u8>)> = nodes
                .iter()
                .filter(|(_, _, is_serialized)| !is_serialized)
                .map(|(node_path, bytes, _)| {
                    let base = node_path
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(node_path)
                        .to_string();
                    (base, bytes.clone())
                })
                .collect();
            for (node_path, bytes, is_serialized) in nodes {
                if !is_serialized || sources.len() >= TOOL_FILES_MAX {
                    continue;
                }
                sources.push(DecodeSource {
                    display: format!("{}!{node_path}", candidate.display()),
                    bytes,
                    sibling_anchor: candidate.clone(),
                    bundle_resources: bundle_resources.clone(),
                });
            }
        } else {
            let bytes = std::fs::read(candidate).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read {}: {error}", candidate.display()),
                )
            })?;
            sources.push(DecodeSource {
                display: candidate.display().to_string(),
                bytes,
                sibling_anchor: candidate.clone(),
                bundle_resources: Vec::new(),
            });
        }
    }
    Ok(sources)
}

/// Reduce a recorded stream path to the plain file name of
/// a sibling resource, or refuse it. Two forms are admitted:
/// a plain sibling name (optionally under plain relative
/// components, as loose SerializedFiles record it), and the
/// Unity bundle form `archive:/<cab>/<name>.resS` that
/// Addressables-era CABs record — in both cases only the
/// final component is ever used, as a file name inside the
/// SerializedFile's own directory. Anything that could point
/// elsewhere is refused: `..` or `.` components, absolute
/// paths, backslashes, drive or scheme colons other than the
/// exact `archive:/` prefix, deeper `archive:/` nesting, and
/// names that are not a `.resS` file. (The guard's original
/// purpose is not stated beyond "sibling resource, never
/// guessed" in the surrounding docs; this preserves the
/// confinement the original shape enforced — a single plain
/// file name next to the SerializedFile — while admitting
/// the bundle-internal scheme.)
fn sibling_resource_name(path: &str) -> Result<&str, String> {
    let refuse = || format!("stream path {path} is not a sibling resource");
    let name = if let Some(rest) = path.strip_prefix("archive:/") {
        let mut components = rest.split('/');
        let cab = components.next().unwrap_or("");
        let name = components.next().ok_or_else(refuse)?;
        if components.next().is_some()
            || cab.is_empty()
            || cab == "."
            || cab == ".."
            || cab.contains('\\')
            || cab.contains(':')
        {
            return Err(refuse());
        }
        name
    } else {
        if path.contains(':') || path.contains('\\') || path.starts_with('/') {
            return Err(refuse());
        }
        for component in path.split('/') {
            if component.is_empty() || component == "." || component == ".." {
                return Err(refuse());
            }
        }
        path.rsplit('/').next().unwrap_or(path)
    };
    if name.len() <= ".resS".len()
        || !name.ends_with(".resS")
        || name.contains(':')
        || name.contains('\\')
    {
        return Err(refuse());
    }
    Ok(name)
}

/// Resolve a streamed texture's resource bytes: from a
/// `.resS` node of the SerializedFile's own bundle when it
/// is bundle-resident, else from the sibling file next to
/// its SerializedFile (or next to its bundle). Inline
/// textures need nothing. The recorded stream path is
/// reduced by `sibling_resource_name`; it is never
/// followed itself, and a bundle node is matched only by
/// that same reduced final component.
fn resolve_resource(
    object: &Texture2dObject,
    sf_file: &Path,
    bundle_resources: &[(String, Vec<u8>)],
    cache: &mut Vec<(String, Vec<u8>)>,
) -> Result<Option<Vec<u8>>, String> {
    let ImagePlacement::Streamed { path, .. } = &object.placement else {
        return Ok(None);
    };
    let base = sibling_resource_name(path)?;
    if let Some((_, bytes)) = cache.iter().find(|(name, _)| name == base) {
        return Ok(Some(bytes.clone()));
    }
    if let Some((_, bytes)) = bundle_resources.iter().find(|(name, _)| name == base) {
        cache.push((base.to_string(), bytes.clone()));
        return Ok(Some(bytes.clone()));
    }
    let resource_path = sf_file.with_file_name(base);
    let bytes = std::fs::read(&resource_path)
        .map_err(|error| format!("cannot read resource {base}: {error}"))?;
    cache.push((base.to_string(), bytes.clone()));
    Ok(Some(bytes))
}

/// Reduce a texture name to one safe file-name component
/// (mirrors the extract lane's rule).
fn safe_component(name: &str, path_id: i64) -> String {
    let out: String = name
        .chars()
        .take(96)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.chars().all(|c| c == '.') {
        return format!("texture2d_{path_id}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- validation: block decode against the spec ----

    fn block_with_palette_indices(color_0: u16, color_1: u16, indices: u32) -> [u8; 8] {
        let mut block = [0_u8; 8];
        block[0..2].copy_from_slice(&color_0.to_le_bytes());
        block[2..4].copy_from_slice(&color_1.to_le_bytes());
        block[4..8].copy_from_slice(&indices.to_le_bytes());
        block
    }

    #[test]
    fn validation_bc1_four_color_interpolation() {
        // color_0 = pure red (0xF800), color_1 = pure blue
        // (0x001F); color_0 > color_1 selects four colors.
        // Indices: pixel0 -> 0, pixel1 -> 1, pixel2 -> 2,
        // pixel3 -> 3, the rest -> 0.
        let block = block_with_palette_indices(0xF800, 0x001F, 0b11_10_01_00);
        let level = decode_level(PixelFormat::Bc1, &block, 4, 4).unwrap();
        assert_eq!(&level.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&level.rgba[4..8], &[0, 0, 255, 255]);
        // (2*255 + 0)/3 = 170, (2*0 + 255)/3 = 85.
        assert_eq!(&level.rgba[8..12], &[170, 0, 85, 255]);
        // (255 + 2*0)/3 = 85, (0 + 2*255)/3 = 170.
        assert_eq!(&level.rgba[12..16], &[85, 0, 170, 255]);
    }

    #[test]
    fn validation_bc1_three_color_and_transparent() {
        // color_0 (black, 0x0000) <= color_1 (white,
        // 0xFFFF): three colors + transparent.
        let block = block_with_palette_indices(0x0000, 0xFFFF, 0b11_10_01_00);
        let level = decode_level(PixelFormat::Bc1, &block, 4, 4).unwrap();
        assert_eq!(&level.rgba[0..4], &[0, 0, 0, 255]);
        assert_eq!(&level.rgba[4..8], &[255, 255, 255, 255]);
        // (0 + 255)/2 = 127 per channel (integer division).
        assert_eq!(&level.rgba[8..12], &[127, 127, 127, 255]);
        assert_eq!(&level.rgba[12..16], &[0, 0, 0, 0]);
    }

    #[test]
    fn validation_bc3_alpha_tables_both_orders() {
        // Alpha endpoints 255 > 0: six interpolated values
        // (6*255)/7 = 218, (5*255)/7 = 182, (4*255)/7 = 145,
        // (3*255)/7 = 109, (2*255)/7 = 72, (255)/7 = 36.
        let mut block = [0_u8; 16];
        block[0] = 255;
        block[1] = 0;
        // Alpha indices for pixels 0..8: 0,1,2,3,4,5,6,7
        // packed 3 bits each, little-endian.
        let mut bits: u64 = 0;
        for pixel in 0..8_u64 {
            bits |= pixel << (pixel * 3);
        }
        block[2..8].copy_from_slice(&bits.to_le_bytes()[0..6]);
        // Color block: solid endpoints so RGB is uniform.
        block[8..10].copy_from_slice(&0xF800_u16.to_le_bytes());
        block[10..12].copy_from_slice(&0xF800_u16.to_le_bytes());
        let level = decode_level(PixelFormat::Bc3, &block, 4, 4).unwrap();
        let alphas: Vec<u8> = (0..8).map(|i| level.rgba[i * 4 + 3]).collect();
        assert_eq!(alphas, vec![255, 0, 218, 182, 145, 109, 72, 36]);
        // Reversed endpoints (0 <= 255): four interpolated
        // values plus the 0 / 255 pair at indices 6 / 7.
        block[0] = 0;
        block[1] = 255;
        let level = decode_level(PixelFormat::Bc3, &block, 4, 4).unwrap();
        let alphas: Vec<u8> = (0..8).map(|i| level.rgba[i * 4 + 3]).collect();
        assert_eq!(alphas, vec![0, 255, 51, 102, 153, 204, 0, 255]);
    }

    #[test]
    fn validation_bc6h_format_code_maps() {
        assert_eq!(
            PixelFormat::from_format_code(TEXTURE_FORMAT_BC6H).unwrap(),
            PixelFormat::Bc6h
        );
        assert_eq!(PixelFormat::Bc6h.format_code(), TEXTURE_FORMAT_BC6H);
        assert_eq!(PixelFormat::Bc6h.name(), "BC6H");
        assert_eq!(PixelFormat::Bc6h.block_bytes(), Some(16));
    }

    #[test]
    fn validation_bc6h_mode3_solid_endpoint() {
        // Mode 3 (00011): one subset, untransformed, 10-bit
        // endpoints. e0 = (1023, 0, 0) is the maximum red;
        // every index is 0, so every texel is e0 exactly:
        // unquantize(1023, 10) = 0xFFFF, finish = 0x7BFF
        // (the maximum half), which converts to 255.
        let mut bits: u128 = 0;
        let mut position = 0_u32;
        let mut put = |value: u128, count: u32| {
            bits |= value << position;
            position += count;
        };
        put(0b00011, 5);
        put(1023, 10);
        put(0, 10);
        put(0, 10);
        put(0, 10);
        put(0, 10);
        put(0, 10);
        put(0, 3);
        for _ in 0..15 {
            put(0, 4);
        }
        assert_eq!(position, 128);
        let block = bits.to_le_bytes();
        let level = decode_level(PixelFormat::Bc6h, &block, 4, 4).unwrap();
        for pixel in level.rgba.as_chunks::<4>().0 {
            assert_eq!(pixel, &[255, 0, 0, 255]);
        }
    }

    #[test]
    fn validation_bc6h_reserved_mode_is_black() {
        // Mode 19 is reserved: the spec's result is all
        // zeroes except alpha, whatever the other bits say.
        let mut block = [0xFF_u8; 16];
        block[0] = 0b0001_0011; // low five bits: 19
        let level = decode_level(PixelFormat::Bc6h, &block, 4, 4).unwrap();
        for pixel in level.rgba.as_chunks::<4>().0 {
            assert_eq!(pixel, &[0, 0, 0, 255]);
        }
    }

    #[test]
    fn validation_bc3_color_ignores_endpoint_order() {
        // In BC3 the color block always uses the four-color
        // form, even with color_0 <= color_1.
        let mut block = [0_u8; 16];
        block[0] = 255; // alpha endpoints: opaque everywhere
        block[1] = 255;
        block[8..10].copy_from_slice(&0x0000_u16.to_le_bytes());
        block[10..12].copy_from_slice(&0xFFFF_u16.to_le_bytes());
        // Pixel 0 uses index 3 -> (0 + 2*255)/3 = 170.
        block[12..16].copy_from_slice(&0b11_u32.to_le_bytes());
        let level = decode_level(PixelFormat::Bc3, &block, 4, 4).unwrap();
        assert_eq!(&level.rgba[0..4], &[170, 170, 170, 255]);
    }

    #[test]
    fn validation_non_multiple_of_four_dimensions_clip() {
        // A 5x3 BC1 texture is stored as 2x1 blocks; only
        // the 15 visible texels land in the output.
        let block = block_with_palette_indices(0xF800, 0xF800, 0);
        let mut data = Vec::new();
        data.extend_from_slice(&block);
        data.extend_from_slice(&block);
        let level = decode_level(PixelFormat::Bc1, &data, 5, 3).unwrap();
        assert_eq!(level.rgba.len(), 5 * 3 * 4);
        assert!(
            level
                .rgba
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| *px == [255, 0, 0, 255])
        );
    }

    #[test]
    fn validation_mip_chain_sizes_and_levels() {
        // 8x8 DXT1, 4 levels: 32 + 8 + 8 + 8 = 56 bytes.
        assert_eq!(expected_image_size(PixelFormat::Bc1, 8, 8, 4), 56);
        let data = vec![0_u8; 56];
        let levels = decode_mip_chain(PixelFormat::Bc1, &data, 8, 8, 4).unwrap();
        assert_eq!(levels.len(), 4);
        assert_eq!((levels[3].width, levels[3].height), (1, 1));
    }

    #[test]
    fn validation_layout_pinning_era_map() {
        assert_eq!(
            TextureLayout::pinned_for_generator_version("5.6.5f1"),
            Some(TextureLayout::Legacy)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("2017.1.1f1"),
            Some(TextureLayout::Legacy)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("2019.4.40f1c1"),
            Some(TextureLayout::Legacy8)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("2021.3.13f1c1"),
            Some(TextureLayout::Modern)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("2022.1.23f1"),
            Some(TextureLayout::Modern21)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("2022.3.62f3c1"),
            Some(TextureLayout::Modern22)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("6000.3.5f2"),
            Some(TextureLayout::Unity6)
        );
        assert_eq!(
            TextureLayout::pinned_for_generator_version("0.0.0"),
            Some(TextureLayout::Modern)
        );
        assert_eq!(TextureLayout::pinned_for_generator_version("4.6.0f1"), None);
        assert_eq!(TextureLayout::pinned_for_generator_version("garbage"), None);
    }

    // ---- validation: object parse (synthetic payloads) ----

    /// Build a synthetic Texture2D object payload under one
    /// layout: name, prefix, fields, settings tail, image
    /// data (inline) or a stream tail.
    fn synthetic_object(
        layout: TextureLayout,
        format: i32,
        width: i32,
        height: i32,
        mip_count: i32,
        image: &[u8],
        streamed: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let name = b"Synth";
        out.extend_from_slice(&(name.len() as i32).to_le_bytes());
        out.extend_from_slice(name);
        out.push(0); // align 5+4=9 -> 12
        out.extend_from_slice(&[0_u8; 2]);
        assert_eq!(out.len(), 12);
        out.extend_from_slice(&vec![0_u8; layout.prefix_skip_bytes()]);
        let pixel_format = PixelFormat::from_format_code(format).unwrap();
        let complete =
            expected_image_size(pixel_format, width as u32, height as u32, mip_count as u32) as i32;
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&complete.to_le_bytes());
        if layout.has_mips_stripped() {
            out.extend_from_slice(&0_i32.to_le_bytes());
        }
        out.extend_from_slice(&format.to_le_bytes());
        out.extend_from_slice(&mip_count.to_le_bytes());
        out.extend_from_slice(&vec![0_u8; layout.tail_settings_words() * 4]);
        if streamed {
            out.extend_from_slice(&0_i32.to_le_bytes());
            match layout.stream_offset_bytes() {
                8 => out.extend_from_slice(&64_u64.to_le_bytes()),
                _ => out.extend_from_slice(&64_u32.to_le_bytes()),
            }
            out.extend_from_slice(&complete.to_le_bytes());
            let path = b"resources.assets.resS";
            out.extend_from_slice(&(path.len() as i32).to_le_bytes());
            out.extend_from_slice(path);
            out.extend_from_slice(&[0_u8; 3]); // align 21 -> 24
        } else {
            out.extend_from_slice(&(image.len() as i32).to_le_bytes());
            out.extend_from_slice(image);
            match layout.stream_offset_bytes() {
                8 => out.extend_from_slice(&0_u64.to_le_bytes()),
                _ => out.extend_from_slice(&0_u32.to_le_bytes()),
            }
            out.extend_from_slice(&0_i32.to_le_bytes());
            out.extend_from_slice(&0_i32.to_le_bytes());
        }
        out
    }

    #[test]
    fn adversarial_extended_texture_cannot_use_short_tail() {
        let version = "2022.3.62f3";
        let layout = TextureLayout::pinned_for_generator_version(version).unwrap();
        assert_eq!(layout, TextureLayout::ModernExtended);
        let mut payload = synthetic_object(layout, 12, 8, 8, 1, &[], true);
        let short_tail_image_length = 12 + 8 + 6 * 4 + 13 * 4;
        payload[short_tail_image_length..short_tail_image_length + 4]
            .copy_from_slice(&1_i32.to_le_bytes());
        assert!(parse_texture2d_object(&payload, true, TextureLayout::Modern).is_err());
        assert!(parse_texture2d_object(&payload, true, layout).is_ok());
    }

    #[test]
    fn validation_parse_inline_and_streamed_objects() {
        for layout in [
            TextureLayout::Legacy,
            TextureLayout::Legacy8,
            TextureLayout::Modern,
            TextureLayout::ModernExtended,
            TextureLayout::Unity6,
        ] {
            let image = vec![0_u8; 32]; // 8x8 DXT1, 1 mip
            let payload = synthetic_object(layout, 10, 8, 8, 1, &image, false);
            let object = parse_texture2d_object(&payload, true, layout).unwrap();
            assert_eq!(object.name, "Synth");
            assert_eq!(object.placement, ImagePlacement::Inline(image.clone()));
            let levels = object.decode_rgba(None).unwrap();
            assert_eq!(levels.len(), 1);

            let payload = synthetic_object(layout, 10, 8, 8, 1, &[], true);
            let object = parse_texture2d_object(&payload, true, layout).unwrap();
            match &object.placement {
                ImagePlacement::Streamed { offset, size, path } => {
                    assert_eq!(*offset, 64);
                    assert_eq!(*size, 32);
                    assert_eq!(path, "resources.assets.resS");
                }
                other => panic!("expected streamed placement, got {other:?}"),
            }
            let mut resource = vec![0_u8; 64];
            resource.extend_from_slice(&image);
            let data = object.image_data(Some(&resource)).unwrap();
            assert_eq!(data, &image[..]);
        }
    }

    // ---- validation + adversarial: stream-path resolution ----

    fn streamed_object(path: &str) -> Texture2dObject {
        Texture2dObject {
            name: "Synth".to_string(),
            width: 8,
            height: 8,
            complete_image_size: 32,
            format_code: 10,
            mip_count: 1,
            layout: TextureLayout::Unity6,
            placement: ImagePlacement::Streamed {
                offset: 0,
                size: 32,
                path: path.to_string(),
            },
        }
    }

    #[test]
    fn validation_sibling_resource_name_forms() {
        assert_eq!(
            sibling_resource_name("resources.assets.resS").unwrap(),
            "resources.assets.resS"
        );
        assert_eq!(
            sibling_resource_name("archive:/CAB-abc/CAB-abc.resS").unwrap(),
            "CAB-abc.resS"
        );
        // The sharedAssets sibling form Pure Onyx records.
        assert_eq!(
            sibling_resource_name("archive:/CAB-abc/CAB-def.sharedAssets.resS").unwrap(),
            "CAB-def.sharedAssets.resS"
        );
    }

    #[test]
    fn validation_resolve_resource_archive_reads_sibling() {
        let root =
            std::env::temp_dir().join(format!("fathom-texture-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sf_file = root.join("CAB-abc.assets");
        std::fs::write(&sf_file, b"sf").unwrap();
        std::fs::write(root.join("CAB-abc.resS"), vec![7_u8; 32]).unwrap();
        let object = streamed_object("archive:/CAB-abc/CAB-abc.resS");
        let mut cache: Vec<(String, Vec<u8>)> = Vec::new();
        let bytes = resolve_resource(&object, &sf_file, &[], &mut cache)
            .unwrap()
            .unwrap();
        assert_eq!(bytes, vec![7_u8; 32]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_sibling_resource_name_refusals() {
        for path in [
            "../outside.resS",
            "sub/../../outside.resS",
            "/tmp/outside.resS",
            "C:/outside.resS",
            "C:\\outside.resS",
            "file:/tmp/outside.resS",
            "https://example.invalid/outside.resS",
            "archive:/../outside.resS",
            "archive:/CAB-abc/../../outside.resS",
            "archive:/CAB-abc/sub/outside.resS",
            "archive:/CAB-abc/not-a-resource.txt",
            "archive:CAB-abc/CAB-abc.resS",
            "plain.txt",
            "",
        ] {
            assert!(
                sibling_resource_name(path).is_err(),
                "path {path} must be refused"
            );
        }
    }

    #[test]
    fn adversarial_resolve_resource_escaping_path_is_refused() {
        // Positive control: a planted resource OUTSIDE the
        // SerializedFile's directory must not be read, by a
        // traversal path or by an absolute path.
        let root =
            std::env::temp_dir().join(format!("fathom-texture-escape-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let inside = root.join("inside");
        let outside = root.join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let sf_file = inside.join("CAB-abc.assets");
        std::fs::write(&sf_file, b"sf").unwrap();
        std::fs::write(outside.join("planted.resS"), vec![9_u8; 32]).unwrap();
        let mut cache: Vec<(String, Vec<u8>)> = Vec::new();
        for path in [
            "../outside/planted.resS",
            outside.join("planted.resS").to_str().unwrap(),
        ] {
            let object = streamed_object(path);
            assert!(
                resolve_resource(&object, &sf_file, &[], &mut cache).is_err(),
                "escaping path {path} must be refused"
            );
        }
        assert!(cache.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- validation + adversarial: .resS descent ----
    // (gap-1, 2026-12-06: the decode tool's source walk
    // stopped at `.assets` files, so SerializedFiles named
    // `level<N>` / `globalgamemanagers` and every
    // bundle-resident SerializedFile — with its textures'
    // `.resS` streams held as bundle nodes — were never
    // descended into. The builders below are the minimal
    // SerializedFile v22 and uncompressed UnityFS shapes
    // those descents consume.)

    /// Build a SerializedFile version 22 (little-endian)
    /// holding one Texture2D type and one object whose
    /// payload is `payload`.
    fn build_sf22_with_texture(payload: &[u8]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.1f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.push(1); // enableTypeTree
        body.extend_from_slice(&1_u32.to_le_bytes()); // type count
        body.extend_from_slice(&28_i32.to_le_bytes()); // Texture2D
        body.push(0); // is_stripped
        body.extend_from_slice(&(-1_i16).to_le_bytes()); // script index
        body.extend_from_slice(&[0x55; 16]); // type hash
        body.extend_from_slice(&0_u32.to_le_bytes()); // tree nodes: 0
        body.extend_from_slice(&0_u32.to_le_bytes()); // tree blob: 0
        body.extend_from_slice(&0_i32.to_le_bytes()); // type dependencies
        body.extend_from_slice(&1_u32.to_le_bytes()); // object count
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        body.extend_from_slice(&1_i64.to_le_bytes()); // path_id
        body.extend_from_slice(&0_u64.to_le_bytes()); // byte_start
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&0_i32.to_le_bytes()); // type_index
        let data_offset = 48 + body.len();
        let total = data_offset + payload.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&(data_offset as i64).to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(payload);
        assert_eq!(out.len(), total);
        out
    }

    /// Build an uncompressed UnityFS bundle (format 8,
    /// blocks-info compression 0, one uncompressed data
    /// block) holding `nodes` as (path, flags, bytes).
    fn build_bundle_uncompressed(nodes: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut plain_data: Vec<u8> = Vec::new();
        let mut offsets: Vec<i64> = Vec::new();
        for (_, _, bytes) in nodes {
            offsets.push(plain_data.len() as i64);
            plain_data.extend_from_slice(bytes);
        }
        let mut info: Vec<u8> = Vec::new();
        info.extend_from_slice(&[0xAB; 16]); // data hash
        info.extend_from_slice(&1_u32.to_be_bytes()); // block count
        info.extend_from_slice(&(plain_data.len() as u32).to_be_bytes());
        info.extend_from_slice(&(plain_data.len() as u32).to_be_bytes());
        info.extend_from_slice(&0_u16.to_be_bytes()); // compression: none
        info.extend_from_slice(&(nodes.len() as u32).to_be_bytes());
        for (index, (path, flags, bytes)) in nodes.iter().enumerate() {
            info.extend_from_slice(&offsets[index].to_be_bytes());
            info.extend_from_slice(&(bytes.len() as i64).to_be_bytes());
            info.extend_from_slice(&flags.to_be_bytes());
            info.extend_from_slice(path.as_bytes());
            info.push(0);
        }
        let mut header: Vec<u8> = Vec::new();
        header.extend_from_slice(b"UnityFS\0");
        header.extend_from_slice(&8_u32.to_be_bytes());
        header.extend_from_slice(b"5.x.x\0");
        header.extend_from_slice(b"2022.3.1f1\0");
        let header_len = header.len() + 8 + 4 + 4 + 4;
        let data_start = header_len.div_ceil(16) * 16;
        let total = data_start + info.len() + plain_data.len();
        header.extend_from_slice(&(total as i64).to_be_bytes());
        header.extend_from_slice(&(info.len() as u32).to_be_bytes());
        header.extend_from_slice(&(info.len() as u32).to_be_bytes());
        header.extend_from_slice(&0x40_u32.to_be_bytes()); // blocks+info combined
        header.resize(data_start, 0);
        let mut out = header;
        out.extend_from_slice(&info);
        out.extend_from_slice(&plain_data);
        out
    }

    /// Run the decode tool over `target`, with `root` as
    /// the configured target root (the target and the
    /// output directory both live under it).
    fn run_decode_tool(root: &Path, target: &Path) -> Value {
        let out_dir = root.join("out");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out_dir.display().to_string(),
            "target": target.display().to_string(),
        });
        decode_unity_textures(&Registry::new(), &config, &args).unwrap()
    }

    /// A streamed DXT1 texture object (8x8, 1 mip, image
    /// data at offset 64 of `resources.assets.resS`) under
    /// the modern layout, plus its resource bytes.
    fn streamed_fixture() -> (Vec<u8>, Vec<u8>) {
        let image = vec![0_u8; 32];
        let payload =
            synthetic_object(TextureLayout::Modern22, 10, 8, 8, 1, &[], true);
        let mut resource = vec![0_u8; 64];
        resource.extend_from_slice(&image);
        (payload, resource)
    }

    #[test]
    fn validation_modern22_nonempty_mip_limit_group() {
        // The variable-length case the fixed word-count
        // tail cannot express: a Modern22 object whose
        // mipmap-limit group string is "abc" (4 stored
        // bytes with its alignment pad). The structural
        // tail walk must land on the same stream fields.
        let (payload, _resource) = streamed_fixture();
        // Tail starts after name(12) + prefix(8) + the six
        // field words(24) = 44; the group length sits
        // after the 3 flag bools and their alignment pad,
        // at 48.
        let mut grouped = payload.clone();
        grouped[48..52].copy_from_slice(&3_i32.to_le_bytes());
        grouped.splice(52..52, b"abc\0".iter().copied());
        let object =
            parse_texture2d_object(&grouped, true, TextureLayout::Modern22).unwrap();
        match &object.placement {
            ImagePlacement::Streamed { offset, size, path } => {
                assert_eq!(*offset, 64);
                assert_eq!(*size, 32);
                assert_eq!(path, "resources.assets.resS");
            }
            other => panic!("expected streamed placement, got {other:?}"),
        }
    }

    #[test]
    fn adversarial_modern_layout_rejects_grouped_tail() {
        // Positive control for era pinning: the same
        // grouped-tail bytes offered under the 2021 Modern
        // layout (whose tail has no group string) must NOT
        // parse — layouts are pinned per era, never raced
        // until one fits.
        let (payload, _resource) = streamed_fixture();
        let mut grouped = payload.clone();
        grouped[48..52].copy_from_slice(&3_i32.to_le_bytes());
        grouped.splice(52..52, b"abc\0".iter().copied());
        assert!(parse_texture2d_object(&grouped, true, TextureLayout::Modern).is_err());
    }

    #[test]
    fn validation_modern21_streamed_object_parses() {
        // The 2022.1 form: same streamed DXT1 shape as the
        // Modern22 fixture but under the no-group-string
        // tail. The structural walk must land on the same
        // stream fields (offset 64, size 32, the .resS path).
        let payload =
            synthetic_object(TextureLayout::Modern21, 10, 8, 8, 1, &[], true);
        let object =
            parse_texture2d_object(&payload, true, TextureLayout::Modern21).unwrap();
        assert_eq!(object.layout, TextureLayout::Modern21);
        match &object.placement {
            ImagePlacement::Streamed { offset, size, path } => {
                assert_eq!(*offset, 64);
                assert_eq!(*size, 32);
                assert_eq!(path, "resources.assets.resS");
            }
            other => panic!("expected streamed placement, got {other:?}"),
        }
    }

    #[test]
    fn validation_modern21_inline_object_parses() {
        // An inline (non-streamed) 2022.1 texture: the
        // image bytes ride in the payload itself.
        let image = vec![0_u8; 32];
        let payload =
            synthetic_object(TextureLayout::Modern21, 10, 8, 8, 1, &image, false);
        let object =
            parse_texture2d_object(&payload, true, TextureLayout::Modern21).unwrap();
        match &object.placement {
            ImagePlacement::Inline(bytes) => assert_eq!(bytes, &image),
            other => panic!("expected inline placement, got {other:?}"),
        }
    }

    #[test]
    fn adversarial_modern22_pin_rejects_modern21_tail() {
        // The TEX-2022 failure shape, as a control: a
        // genuine 2022.1 (no-group) payload offered under
        // the 2022.2+ Modern22 pin — which walks a group
        // string this era does not carry — must NOT parse.
        // This is the exact misparse that decoded 0/326 on
        // the 2022.1.23f1 holding before the era split.
        let payload =
            synthetic_object(TextureLayout::Modern21, 10, 8, 8, 1, &[], true);
        assert!(parse_texture2d_object(&payload, true, TextureLayout::Modern22).is_err());
    }

    #[test]
    fn adversarial_modern21_pin_rejects_grouped_tail() {
        // The mirror control: grouped 2022.2+ bytes under
        // the 2022.1 pin must NOT parse either — the split
        // is an era pin, never a race in both directions.
        let (payload, _resource) = streamed_fixture();
        let mut grouped = payload.clone();
        grouped[48..52].copy_from_slice(&3_i32.to_le_bytes());
        grouped.splice(52..52, b"abc\0".iter().copied());
        assert!(parse_texture2d_object(&grouped, true, TextureLayout::Modern21).is_err());
    }

    #[test]
    fn adversarial_modern21_truncated_platform_blob_refused_by_name() {
        // Planted control: the platform-blob length word
        // (tail offset 44 + 48 = byte 92 of the fixture:
        // 3 flag bools + streaming bool + 12 streaming
        // words + 24 GL words + lightmap + colour space)
        // claims 4096 bytes the payload does not carry.
        // The refusal must name the platform blob, never
        // decode garbage or panic.
        let mut payload =
            synthetic_object(TextureLayout::Modern21, 10, 8, 8, 1, &[], true);
        payload[92..96].copy_from_slice(&4096_i32.to_le_bytes());
        let err = parse_texture2d_object(&payload, true, TextureLayout::Modern21)
            .unwrap_err();
        assert_eq!(err.to_string(), "truncated: platform blob");
    }

    #[test]
    fn validation_decode_descends_bundle_and_resolves_ress_node() {
        // Positive control for the whole descent: the
        // SerializedFile and its .resS stream exist ONLY
        // as nodes of this bundle — there is no sibling
        // .resS file on disk to fall back to — so a decode
        // can only succeed by descending the bundle and
        // resolving the stream against its .resS node.
        let (payload, resource) = streamed_fixture();
        let sf = build_sf22_with_texture(&payload);
        let bundle = build_bundle_uncompressed(&[
            ("CAB-test", 4, &sf),
            ("resources.assets.resS", 0, &resource),
        ]);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-bundle-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("textures.bundle");
        std::fs::write(&target, &bundle).unwrap();
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["files"], 1);
        assert_eq!(value["textures_decoded"], 1);
        assert_eq!(value["entries"][0]["status"], "decoded");
        assert!(
            value["entries"][0]["file"]
                .as_str()
                .unwrap()
                .ends_with("textures.bundle!CAB-test")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_decode_visits_level_and_globalgamemanagers_files() {
        // Loose SerializedFiles the census admits but the
        // old `.assets`-only walk skipped: an inline
        // texture under each name must decode.
        let image = vec![0_u8; 32];
        let payload =
            synthetic_object(TextureLayout::Modern22, 10, 8, 8, 1, &image, false);
        let sf = build_sf22_with_texture(&payload);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-level-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("level0"), &sf).unwrap();
        std::fs::write(root.join("globalgamemanagers"), &sf).unwrap();
        let target = root.clone();
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["files"], 2);
        assert_eq!(value["textures_decoded"], 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_decode_bundle_texture_resolves_sibling_ress_fallback() {
        // A bundle-resident texture whose stream names a
        // .resS that is NOT a bundle node still resolves
        // against the sibling file next to the bundle.
        let (payload, resource) = streamed_fixture();
        let sf = build_sf22_with_texture(&payload);
        let bundle = build_bundle_uncompressed(&[("CAB-test", 4, &sf)]);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-sibling-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("textures.bundle"), &bundle).unwrap();
        std::fs::write(root.join("resources.assets.resS"), &resource).unwrap();
        let target = root.join("textures.bundle");
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["textures_decoded"], 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_decode_bundle_without_ress_node_is_unavailable() {
        // The same bundle as the validation control but
        // with the .resS node removed and no sibling file:
        // the texture must land as resource_unavailable,
        // never decoded from invented bytes.
        let (payload, _resource) = streamed_fixture();
        let sf = build_sf22_with_texture(&payload);
        let bundle = build_bundle_uncompressed(&[("CAB-test", 4, &sf)]);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-noress-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("textures.bundle");
        std::fs::write(&target, &bundle).unwrap();
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["textures_decoded"], 0);
        assert_eq!(value["entries"][0]["status"], "resource_unavailable");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_decode_bundle_truncated_ress_node_never_decodes() {
        // A .resS node too short for the recorded stream
        // range (offset 64, size 32): the decode must fail
        // closed, not read past the node or panic.
        let (payload, _resource) = streamed_fixture();
        let sf = build_sf22_with_texture(&payload);
        let bundle = build_bundle_uncompressed(&[
            ("CAB-test", 4, &sf),
            ("resources.assets.resS", 0, &[9_u8; 10]),
        ]);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-trunc-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("textures.bundle");
        std::fs::write(&target, &bundle).unwrap();
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["textures_decoded"], 0);
        assert_eq!(value["entries"][0]["status"], "unsupported_format");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_decode_ignores_nonserialized_bundle_nodes() {
        // A non-serialized node carrying SerializedFile-
        // shaped bytes is a resource stream, not a source:
        // it must not be parsed as a SerializedFile.
        let image = vec![0_u8; 32];
        let payload =
            synthetic_object(TextureLayout::Modern22, 10, 8, 8, 1, &image, false);
        let sf = build_sf22_with_texture(&payload);
        let bundle = build_bundle_uncompressed(&[("CAB-test", 0, &sf)]);
        let root = std::env::temp_dir().join(format!(
            "fathom-texture-descent-{}-nonser-src",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("textures.bundle");
        std::fs::write(&target, &bundle).unwrap();
        let value = run_decode_tool(&root, &target);
        assert_eq!(value["files"], 0);
        assert_eq!(value["textures_decoded"], 0);
        assert!(value["entries"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- validation: the rung 2 uncompressed family ----

    #[test]
    fn validation_rgba32_identity_and_argb32_swizzle() {
        // Two pixels whose channel values are all distinct,
        // so any byte-order error shows.
        let level =
            decode_level(PixelFormat::Rgba32, &[10, 20, 30, 40, 50, 60, 70, 80], 2, 1).unwrap();
        assert_eq!(level.rgba, vec![10, 20, 30, 40, 50, 60, 70, 80]);
        // ARGB32 stores A first: [40, 10, 20, 30] decodes to
        // R=10, G=20, B=30, A=40.
        let level =
            decode_level(PixelFormat::Argb32, &[40, 10, 20, 30, 80, 50, 60, 70], 2, 1).unwrap();
        assert_eq!(level.rgba, vec![10, 20, 30, 40, 50, 60, 70, 80]);
    }

    #[test]
    fn validation_rgb24_alpha_fill() {
        let level = decode_level(PixelFormat::Rgb24, &[1, 2, 3, 4, 5, 6], 2, 1).unwrap();
        assert_eq!(level.rgba, vec![1, 2, 3, 255, 4, 5, 6, 255]);
    }

    #[test]
    fn validation_alpha8_and_r8_channel_conventions() {
        // Alpha8: black under the recorded alpha (the
        // convention the rung 2 differential pinned on
        // 323 real textures).
        let level = decode_level(PixelFormat::Alpha8, &[7, 200], 2, 1).unwrap();
        assert_eq!(level.rgba, vec![0, 0, 0, 7, 0, 0, 0, 200]);
        // R8: the value rides in red; green/blue are 0.
        let level = decode_level(PixelFormat::R8, &[7, 200], 2, 1).unwrap();
        assert_eq!(level.rgba, vec![7, 0, 0, 255, 200, 0, 0, 255]);
    }

    #[test]
    fn validation_rgb565_expansion() {
        // The plain-format expansion is shift-only (the
        // rung 2 differential pin): pure red 0xF800 ->
        // 31<<3 = 248, pure green 0x07E0 -> 63<<2 = 252,
        // and the mid value 0x8410 (R5=16, G6=32, B5=16)
        // -> (128, 128, 128).
        let mut data = Vec::new();
        for value in [0xF800_u16, 0x07E0, 0x8410] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        let level = decode_level(PixelFormat::Rgb565, &data, 3, 1).unwrap();
        assert_eq!(
            level.rgba,
            vec![248, 0, 0, 255, 0, 252, 0, 255, 128, 128, 128, 255]
        );
    }

    #[test]
    fn validation_4444_nibble_orders() {
        // Nibble expansion is bit replication: 0x1 -> 0x11
        // (17), 0x2 -> 0x22 (34), 0x3 -> 0x33 (51),
        // 0xF -> 0xFF (255).
        // ARGB4444 0xF123: A=F, R=1, G=2, B=3.
        let level = decode_level(PixelFormat::Argb4444, &0xF123_u16.to_le_bytes(), 1, 1).unwrap();
        assert_eq!(level.rgba, vec![17, 34, 51, 255]);
        // RGBA4444 0x123F: R=1, G=2, B=3, A=F.
        let level = decode_level(PixelFormat::Rgba4444, &0x123F_u16.to_le_bytes(), 1, 1).unwrap();
        assert_eq!(level.rgba, vec![17, 34, 51, 255]);
        // The two orders disagree on a value like 0x1234:
        // ARGB reads A=1,R=2,G=3,B=4; RGBA reads R=1,G=2,
        // B=3,A=4 (0x4 -> 0x44 = 68).
        let argb = decode_level(PixelFormat::Argb4444, &0x1234_u16.to_le_bytes(), 1, 1).unwrap();
        let rgba = decode_level(PixelFormat::Rgba4444, &0x1234_u16.to_le_bytes(), 1, 1).unwrap();
        assert_eq!(argb.rgba, vec![34, 51, 68, 17]);
        assert_eq!(rgba.rgba, vec![17, 34, 51, 68]);
    }

    #[test]
    fn validation_float_channel_conversion() {
        // RGBAHalf pixel: R=1.0 (0x3C00), G=0.5 (0x3800),
        // B=0.0, A=1.0. 0.5 * 255 = 127.5 truncates to
        // 127 (the rung 2 differential pin).
        let mut data = Vec::new();
        for half in [0x3C00_u16, 0x3800, 0x0000, 0x3C00] {
            data.extend_from_slice(&half.to_le_bytes());
        }
        let level = decode_level(PixelFormat::RgbaHalf, &data, 1, 1).unwrap();
        assert_eq!(level.rgba, vec![255, 127, 0, 255]);
        // RFloat clamps out-of-range values: 2.5 -> 255,
        // -1.0 -> 0.
        let mut data = Vec::new();
        data.extend_from_slice(&2.5_f32.to_le_bytes());
        data.extend_from_slice(&(-1.0_f32).to_le_bytes());
        let level = decode_level(PixelFormat::RFloat, &data, 2, 1).unwrap();
        assert_eq!(level.rgba, vec![255, 0, 0, 255, 0, 0, 0, 255]);
        // RGBAFloat under the truncation rule: 0.25*255
        // = 63.75 -> 63, 0.5*255 = 127.5 -> 127,
        // 0.75*255 = 191.25 -> 191.
        let mut data = Vec::new();
        for value in [0.25_f32, 0.5, 0.75, 1.0] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        let level = decode_level(PixelFormat::RgbaFloat, &data, 1, 1).unwrap();
        assert_eq!(level.rgba, vec![63, 127, 191, 255]);
    }

    #[test]
    fn validation_half_widening_exact_values() {
        assert_eq!(half_to_f32(0x3C00), 1.0);
        assert_eq!(half_to_f32(0x3800), 0.5);
        assert_eq!(half_to_f32(0xC000), -2.0);
        assert_eq!(half_to_f32(0x0000), 0.0);
        assert_eq!(half_to_f32(0x7C00), f32::INFINITY);
        // Largest subnormal half: (1023/1024) * 2^-14.
        assert_eq!(half_to_f32(0x03FF), 1023.0 / 1024.0 * 2.0_f32.powi(-14));
        // Smallest subnormal half: 2^-24.
        assert_eq!(half_to_f32(0x0001), 2.0_f32.powi(-24));
        assert!(half_to_f32(0x7E00).is_nan());
    }

    #[test]
    fn validation_plain_mip_chain_sizes() {
        // RGBA32 8x8, 4 levels: 256 + 64 + 16 + 4 = 340.
        assert_eq!(expected_image_size(PixelFormat::Rgba32, 8, 8, 4), 340);
        // RGB565 5x3, 2 levels: 30 + (2*1*2) = 34 (odd
        // dimensions halve by the shared level rule).
        assert_eq!(expected_image_size(PixelFormat::Rgb565, 5, 3, 2), 34);
        let data = vec![0_u8; 340];
        let levels = decode_mip_chain(PixelFormat::Rgba32, &data, 8, 8, 4).unwrap();
        assert_eq!(levels.len(), 4);
        assert_eq!(levels[3].rgba.len(), 4);
    }

    #[test]
    fn validation_parse_plain_format_objects() {
        // RGBA32 inline under the modern layout; the
        // parse-time size identity now covers plain
        // formats too.
        let image = vec![9_u8; 8 * 8 * 4];
        let payload = synthetic_object(TextureLayout::Modern, 4, 8, 8, 1, &image, false);
        let object = parse_texture2d_object(&payload, true, TextureLayout::Modern).unwrap();
        assert_eq!(object.format_code, 4);
        let levels = object.decode_rgba(None).unwrap();
        assert_eq!(levels[0].rgba.len(), 256);
        // RGB565 streamed under legacy8.
        let image = vec![0_u8; 8 * 8 * 2];
        let payload = synthetic_object(TextureLayout::Legacy8, 7, 8, 8, 1, &[], true);
        let object = parse_texture2d_object(&payload, true, TextureLayout::Legacy8).unwrap();
        let mut resource = vec![0_u8; 64];
        resource.extend_from_slice(&image);
        let levels = object.decode_rgba(Some(&resource)).unwrap();
        assert_eq!(levels[0].rgba.len(), 256);
    }

    // ---- adversarial: typed errors, never panics ----

    #[test]
    fn adversarial_truncated_block_data() {
        assert!(matches!(
            decode_level(PixelFormat::Bc1, &[0_u8; 7], 4, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        assert!(matches!(
            decode_level(PixelFormat::Bc3, &[0_u8; 15], 4, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        assert!(matches!(
            decode_level(PixelFormat::Bc1, &[0_u8; 9], 4, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
    }

    #[test]
    fn adversarial_format_and_dimension_mismatch() {
        // BC1-sized buffer offered as BC3.
        assert!(decode_level(PixelFormat::Bc3, &[0_u8; 8], 4, 4).is_err());
        assert!(matches!(
            decode_level(PixelFormat::Bc1, &[0_u8; 64], 0, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        assert_eq!(
            PixelFormat::from_format_code(28).unwrap(),
            PixelFormat::Bc1Crunched
        ); // DXT1Crunched: rung 4
        assert_eq!(
            PixelFormat::from_format_code(29).unwrap(),
            PixelFormat::Bc3Crunched
        ); // DXT5Crunched: rung 4
        assert_eq!(PixelFormat::from_format_code(25).unwrap(), PixelFormat::Bc7); // BC7: rung 3
        assert!(PixelFormat::from_format_code(47).is_err()); // ETC2_RGBA8: later rung
    }

    #[test]
    fn adversarial_plain_format_wrong_lengths() {
        // Every uncompressed format rejects a level buffer
        // one byte short and one byte long: the size
        // arithmetic is exact, never padded or truncated.
        for format in [
            PixelFormat::Alpha8,
            PixelFormat::Argb4444,
            PixelFormat::Rgb24,
            PixelFormat::Rgba32,
            PixelFormat::Argb32,
            PixelFormat::Rgb565,
            PixelFormat::Rgba4444,
            PixelFormat::RgbaHalf,
            PixelFormat::RFloat,
            PixelFormat::RgbaFloat,
            PixelFormat::R8,
        ] {
            let exact = level_byte_size(format, 4, 4) as usize;
            assert!(matches!(
                decode_level(format, &vec![0_u8; exact - 1], 4, 4),
                Err(TextureError::ImageSizeMismatch { .. })
            ));
            assert!(matches!(
                decode_level(format, &vec![0_u8; exact + 1], 4, 4),
                Err(TextureError::ImageSizeMismatch { .. })
            ));
            // A chain one byte short fails the same way.
            assert!(decode_mip_chain(format, &vec![0_u8; exact - 1], 4, 4, 1).is_err());
        }
    }

    #[test]
    fn adversarial_plain_object_size_lie() {
        // A recorded complete image size that disagrees
        // with the format arithmetic is a typed mismatch
        // for plain formats now (rung 1 checked BC only).
        let image = vec![0_u8; 8 * 8 * 4];
        let mut payload = synthetic_object(TextureLayout::Modern, 4, 8, 8, 1, &image, false);
        // Complete-size field offset: name(12) + prefix(8)
        // + width(4) + height(4) under the modern layout.
        let size_offset = 12 + 8 + 8;
        payload[size_offset..size_offset + 4].copy_from_slice(&999_i32.to_le_bytes());
        assert!(matches!(
            parse_texture2d_object(&payload, true, TextureLayout::Modern),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
    }

    #[test]
    fn adversarial_float_specials_never_panic() {
        // NaN, infinities, and negative floats decode to
        // defined bytes (NaN -> 0, +inf -> 255, -inf -> 0)
        // rather than panicking or saturating arbitrarily.
        let mut data = Vec::new();
        for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.5] {
            data.extend_from_slice(&value.to_le_bytes());
        }
        let level = decode_level(PixelFormat::RFloat, &data, 4, 1).unwrap();
        let reds: Vec<u8> = (0..4).map(|i| level.rgba[i * 4]).collect();
        assert_eq!(reds, vec![0, 255, 0, 0]);
        // Half NaN (0x7E00), +infinity (0x7C00),
        // -infinity (0xFC00), and zero as the four
        // channels of one RGBAHalf pixel ride the same
        // rule.
        let mut data = Vec::new();
        for half in [0x7E00_u16, 0x7C00, 0xFC00, 0x0000] {
            data.extend_from_slice(&half.to_le_bytes());
        }
        let level = decode_level(PixelFormat::RgbaHalf, &data, 1, 1).unwrap();
        assert_eq!(level.rgba, vec![0, 255, 0, 0]);
    }

    // ---- validation: BC7 (rung 3) ----

    /// LSB-first bit writer for constructing synthetic
    /// BC7 blocks field by field (the spec's field order).
    struct Bc7BitWriter {
        bits: Vec<bool>,
    }

    impl Bc7BitWriter {
        fn new() -> Bc7BitWriter {
            Bc7BitWriter { bits: Vec::new() }
        }

        fn push(&mut self, value: u32, count: u32) {
            for i in 0..count {
                self.bits.push((value >> i) & 1 == 1);
            }
        }

        /// The mode marker: `mode` zero bits, then a 1.
        fn mode(&mut self, mode: u32) {
            self.push(0, mode);
            self.push(1, 1);
        }

        fn block(&self) -> [u8; 16] {
            assert!(self.bits.len() <= 128);
            let mut out = [0_u8; 16];
            for (i, bit) in self.bits.iter().enumerate() {
                if *bit {
                    out[i / 8] |= 1 << (i % 8);
                }
            }
            out
        }
    }

    #[test]
    fn validation_bc7_mode6_interpolation() {
        // Mode 6: one subset, RGBA endpoints 7 bits plus a
        // per-endpoint P-bit, 4-bit indices. Endpoint 0 raw
        // (127, 0, 0, 127) with P=1 -> (255, 1, 1, 255)
        // after the <<1 | P step at precision 8 (the P-bit
        // lands in every channel, so a raw 0 becomes 1);
        // endpoint 1 raw (0, 0, 127, 127) with P=1 ->
        // (1, 1, 255, 255).
        let mut w = Bc7BitWriter::new();
        w.mode(6);
        for value in [127, 0, 0, 0, 0, 127] {
            // R: e0, e1; G: e0, e1; B: e0, e1 (channel-major).
            w.push(value, 7);
        }
        for value in [127, 127] {
            w.push(value, 7); // alpha e0, e1
        }
        w.push(1, 1); // P-bit endpoint 0
        w.push(1, 1); // P-bit endpoint 1
        w.push(0, 3); // texel 0: anchor, 3 bits, index 0
        w.push(15, 4); // texel 1: index 15
        w.push(8, 4); // texel 2: index 8
        for _ in 0..13 {
            w.push(0, 4);
        }
        let level = decode_level(PixelFormat::Bc7, &w.block(), 4, 4).unwrap();
        assert_eq!(&level.rgba[0..4], &[255, 1, 1, 255]);
        assert_eq!(&level.rgba[4..8], &[1, 1, 255, 255]);
        // Index 8 has weight 34: R = (30*255 + 34*1 + 32)>>6
        // = 120, G = (30*1 + 34*1 + 32)>>6 = 1,
        // B = (30*1 + 34*255 + 32)>>6 = 136.
        assert_eq!(&level.rgba[8..12], &[120, 1, 136, 255]);
    }

    #[test]
    fn validation_bc7_mode5_rotation_swaps_alpha() {
        // Mode 5: color endpoints 7 bits (no P-bit), alpha
        // endpoints 8 bits, separate 2-bit index sets,
        // rotation 1 swaps alpha and red. Color endpoint 0
        // is pure red (127 -> 255), alpha endpoint 0 is 0,
        // all indices 0: unrotated texel (255, 0, 0, 0),
        // rotated -> (0, 0, 0, 255).
        let mut w = Bc7BitWriter::new();
        w.mode(5);
        w.push(1, 2); // rotation = 1
        for value in [127, 0, 0, 0, 0, 0] {
            w.push(value, 7);
        }
        for value in [0, 0] {
            w.push(value, 8); // alpha e0, e1
        }
        w.push(0, 1); // texel 0 color index: anchor, 1 bit
        for _ in 0..15 {
            w.push(0, 2);
        }
        w.push(0, 1); // texel 0 alpha index: anchor, 1 bit
        for _ in 0..15 {
            w.push(0, 2);
        }
        let level = decode_level(PixelFormat::Bc7, &w.block(), 4, 4).unwrap();
        assert!(
            level
                .rgba
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| *px == [0, 0, 0, 255])
        );
    }

    #[test]
    fn validation_bc7_mode0_partitions() {
        // Mode 0: three subsets, partition 0 (Table P3 row
        // 0: rows 0011 / 0011 / 0221 / 2222), color
        // endpoints 4 bits plus a per-endpoint P-bit.
        // Endpoint 0 of each subset has P=1, so a raw
        // channel of 15 unquantizes to 255 and a raw 0 to
        // (0<<1 | 1) = 1 -> 8 at precision 5. Subset
        // endpoint 0s are therefore (255, 8, 8), (8, 255,
        // 8), (8, 8, 255); all indices are 0.
        let mut w = Bc7BitWriter::new();
        w.mode(0);
        w.push(0, 4); // partition 0
        // Channel-major: R subsets (e0, e1) x3, then G, B.
        for value in [15, 0, 0, 0, 0, 0] {
            w.push(value, 4); // R: s0 = 15, s1 = 0, s2 = 0
        }
        for value in [0, 0, 15, 0, 0, 0] {
            w.push(value, 4); // G: s1 = 15
        }
        for value in [0, 0, 0, 0, 15, 0] {
            w.push(value, 4); // B: s2 = 15
        }
        for subset in 0..3 {
            w.push(1, 1); // P-bit, endpoint 0 of the subset
            w.push(0, 1); // P-bit, endpoint 1
            let _ = subset;
        }
        // Indices: 3 bits each; anchors (texel 0 for subset
        // 0, texel 3 for subset 1 per Table A3a row 0, texel
        // 15 for subset 2 per Table A3b row 0) take 2 bits.
        for texel in 0..16 {
            let anchor = matches!(texel, 0 | 3 | 15);
            w.push(0, if anchor { 2 } else { 3 });
        }
        let level = decode_level(PixelFormat::Bc7, &w.block(), 4, 4).unwrap();
        let px = |x: usize, y: usize| &level.rgba[(y * 4 + x) * 4..(y * 4 + x) * 4 + 4];
        assert_eq!(px(0, 0), &[255, 8, 8, 255]);
        assert_eq!(px(2, 0), &[8, 255, 8, 255]);
        assert_eq!(px(1, 2), &[8, 8, 255, 255]);
        assert_eq!(px(3, 2), &[8, 255, 8, 255]);
        assert_eq!(px(0, 3), &[8, 8, 255, 255]);
    }

    #[test]
    fn validation_bc7_mode4_dual_index_sets() {
        // Mode 4, index selector 0: color reads the 2-bit
        // primary indices, alpha the 3-bit secondary set.
        // Color endpoint 0 is red (31 at 5 bits -> 255),
        // endpoint 1 blue; alpha endpoints 63 (-> 255) and
        // 0 at 6 bits. Primary indices all 0 (red); the
        // secondary index of texel 1 is 7 (weight 64 -> the
        // alpha endpoint 1, 0).
        let mut w = Bc7BitWriter::new();
        w.mode(4);
        w.push(0, 2); // rotation 0
        w.push(0, 1); // index selector 0
        for value in [31, 0, 0, 0, 0, 31] {
            w.push(value, 5); // R e0/e1, G, B
        }
        for value in [63, 0] {
            w.push(value, 6); // alpha e0, e1
        }
        w.push(0, 1); // texel 0 primary: anchor, 1 bit
        for _ in 0..15 {
            w.push(0, 2);
        }
        w.push(0, 2); // texel 0 secondary: anchor, 2 bits
        w.push(7, 3); // texel 1 secondary: index 7
        for _ in 0..14 {
            w.push(0, 3);
        }
        let level = decode_level(PixelFormat::Bc7, &w.block(), 4, 4).unwrap();
        assert_eq!(&level.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&level.rgba[4..8], &[255, 0, 0, 0]);
    }

    #[test]
    fn validation_bc7_reserved_block_is_transparent_black() {
        // The all-zero block is the reserved encoding; the
        // spec's stated result is (0, 0, 0, 0) per texel.
        let level = decode_level(PixelFormat::Bc7, &[0_u8; 16], 4, 4).unwrap();
        assert!(level.rgba.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn validation_bc7_mip_chain_sizes() {
        // 8x8 BC7, 4 levels: 64 + 16 + 16 + 16 = 112 bytes.
        assert_eq!(expected_image_size(PixelFormat::Bc7, 8, 8, 4), 112);
        let levels = decode_mip_chain(PixelFormat::Bc7, &[0_u8; 112], 8, 8, 4).unwrap();
        assert_eq!(levels.len(), 4);
    }

    #[test]
    fn adversarial_bc7_truncated_and_garbage_blocks() {
        // Truncated or oversized level data is a typed
        // size mismatch, never a partial decode.
        assert!(matches!(
            decode_level(PixelFormat::Bc7, &[0_u8; 15], 4, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        assert!(matches!(
            decode_level(PixelFormat::Bc7, &[0_u8; 17], 4, 4),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        assert!(decode_mip_chain(PixelFormat::Bc7, &[0_u8; 15], 4, 4, 1).is_err());
        // Garbage bytes are decodable by construction in
        // every non-reserved mode (all field widths are
        // bounded by the mode table): the result is some
        // defined pixels, never a panic.
        let garbage: [u8; 16] = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC,
            0xBA, 0x98,
        ];
        assert!(decode_level(PixelFormat::Bc7, &garbage, 4, 4).is_ok());
        for first in [1_u8, 2, 4, 8, 16, 32, 64, 128, 255] {
            let mut block = [0xA5_u8; 16];
            block[0] = first;
            assert!(
                decode_level(PixelFormat::Bc7, &block, 4, 4).is_ok(),
                "mode byte {first:#04x}"
            );
        }
    }

    #[test]
    fn adversarial_object_parse_truncation_sweep() {
        // DXT5 8x8 is 64 bytes of image data.
        let image = vec![0_u8; 64];
        let payload = synthetic_object(TextureLayout::Modern, 12, 8, 8, 1, &image, false);
        for cut in 0..payload.len() {
            // Every strict prefix must error, never panic.
            assert!(
                parse_texture2d_object(&payload[..cut], true, TextureLayout::Modern).is_err(),
                "cut {cut} parsed"
            );
        }
    }

    #[test]
    fn adversarial_object_rejects_size_lie_and_bad_length() {
        let image = vec![0_u8; 32];
        let mut payload = synthetic_object(TextureLayout::Legacy8, 10, 8, 8, 1, &image, false);
        // Corrupt the recorded complete image size (the
        // field sits after name(12) + prefix(8) + w + h).
        let size_offset = 12 + 8 + 8;
        payload[size_offset..size_offset + 4].copy_from_slice(&999_i32.to_le_bytes());
        assert!(matches!(
            parse_texture2d_object(&payload, true, TextureLayout::Legacy8),
            Err(TextureError::ImageSizeMismatch { .. })
        ));
        // Wrong pinned layout for the same bytes: a typed
        // failure, not a phantom decode.
        let payload = synthetic_object(TextureLayout::Legacy8, 10, 8, 8, 1, &image, false);
        assert!(parse_texture2d_object(&payload, true, TextureLayout::Modern).is_err());
    }

    #[test]
    fn adversarial_stream_range_outside_resource() {
        let payload = synthetic_object(TextureLayout::Legacy8, 10, 8, 8, 1, &[], true);
        let object = parse_texture2d_object(&payload, true, TextureLayout::Legacy8).unwrap();
        assert!(matches!(
            object.image_data(Some(&[0_u8; 16])),
            Err(TextureError::ResourceUnavailable { .. })
        ));
        assert!(matches!(
            object.image_data(None),
            Err(TextureError::ResourceUnavailable { .. })
        ));
    }

    #[test]
    fn crunch_crc16_known_answers() {
        // The reference format's CRC16, pinned against the
        // implementation that produced every corpus
        // specimen's header fields (all 67 specimens'
        // stored CRC16s verify under this function).
        assert_eq!(crunch_crc16(&[]), 0x0000);
        assert_eq!(crunch_crc16(&[0]), 0x1E0F);
        assert_eq!(crunch_crc16(b"123456789"), 0xD64E);
        assert_eq!(crunch_crc16(b"Hx"), 0x990A);
    }

    #[test]
    fn crunched_decode_level_refuses() {
        // A crunched level slice is not independently
        // decodable (the palettes live in the stream
        // header): the refusal is typed, not a size error.
        assert!(matches!(
            decode_level(PixelFormat::Bc1Crunched, &[0_u8; 8], 4, 4),
            Err(TextureError::InvalidCrunchStream { .. })
        ));
        assert!(matches!(
            decode_level(PixelFormat::Bc3Crunched, &[0_u8; 16], 4, 4),
            Err(TextureError::InvalidCrunchStream { .. })
        ));
    }

    #[test]
    fn crunched_garbage_streams_refuse_without_panic() {
        // Deterministic pseudo-random bytes (a fixed LCG):
        // every length and both variants must refuse with
        // a typed error — never panic, never decode.
        let mut state = 0x2545_u32;
        let mut next_byte = move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        };
        for len in [0_usize, 1, 16, 73, 74, 128, 600] {
            let data: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            for format in [PixelFormat::Bc1Crunched, PixelFormat::Bc3Crunched] {
                assert!(
                    decode_mip_chain(format, &data, 64, 64, 7).is_err(),
                    "garbage stream of {len} bytes decoded as {format:?}"
                );
            }
        }
        // Structured garbage: a real signature and header
        // size over zeroed fields still refuses (the level
        // count byte and the header CRC16 speak first).
        let mut data = vec![0_u8; 200];
        data[0] = 0x48;
        data[1] = 0x78;
        data[2..4].copy_from_slice(&74_u16.to_be_bytes());
        assert!(decode_mip_chain(PixelFormat::Bc1Crunched, &data, 64, 64, 1).is_err());
    }
}
#[cfg(test)]
mod corpus_tests {
    use super::*;
    use std::path::PathBuf;

    /// The differential harness (D-1654 rungs 1-2): every
    /// fixture in `tests/fixtures/texture_codec/` is a real
    /// Texture2D extracted from a held title (provenance in
    /// the manifest), decoded by this codec and compared
    /// byte-for-byte against the AssetRipper-exported oracle
    /// RGBA buffer under the pinned orientation convention:
    /// the oracle equals the codec's base level flipped
    /// vertically (Unity's stored row 0 is the bottom row).
    /// The bar is bit-exact on every fixture. Rung 2's
    /// channel conventions were pinned by its scratch
    /// differential (1,381 textures, zero mismatches)
    /// before these fixtures were selected: Alpha8 is
    /// black under the alpha, plain RGB565 expands
    /// shift-only (the BC endpoints keep bit replication),
    /// and float channels convert by truncation. The two
    /// RFloat fixtures are also the unity6 layout's first
    /// differential validation. R8 has no fixture: its
    /// only census carriers are bundle-resident or in a
    /// title whose walk was not completed (rung record).
    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("texture_codec")
    }

    fn flip_vertical(rgba: &[u8], width: u32, height: u32) -> Vec<u8> {
        let row = width as usize * 4;
        let mut out = Vec::with_capacity(rgba.len());
        for y in (0..height as usize).rev() {
            out.extend_from_slice(&rgba[y * row..(y + 1) * row]);
        }
        out
    }

    #[test]
    fn corpus_differential_bit_exact() {
        let dir = fixtures_dir();
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap())
                .unwrap();
        let fixtures = manifest["fixtures"].as_array().unwrap();
        assert!(
            fixtures.len() >= 24,
            "fixture set shrank: {}",
            fixtures.len()
        );
        let mut per_format: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for fixture in fixtures {
            let id = fixture["id"].as_str().unwrap();
            let format =
                PixelFormat::from_format_code(fixture["format"].as_i64().unwrap() as i32).unwrap();
            let width = fixture["width"].as_u64().unwrap() as u32;
            let height = fixture["height"].as_u64().unwrap() as u32;
            let mip_count = fixture["mip_count"].as_u64().unwrap() as u32;
            let data = std::fs::read(dir.join(format!("{id}.data"))).unwrap();
            let oracle = std::fs::read(dir.join(format!("{id}.rgba"))).unwrap();
            assert_eq!(
                sha256_hex(&data),
                fixture["data_sha256"].as_str().unwrap(),
                "{id}: raw data hash drifted from the manifest"
            );
            assert_eq!(
                sha256_hex(&oracle),
                fixture["oracle_sha256"].as_str().unwrap(),
                "{id}: oracle hash drifted from the manifest"
            );
            let levels = decode_mip_chain(format, &data, width, height, mip_count)
                .unwrap_or_else(|error| panic!("{id}: chain decode failed: {error}"));
            assert_eq!(levels.len() as u32, mip_count, "{id}: level count");
            let flipped = flip_vertical(&levels[0].rgba, width, height);
            assert_eq!(
                flipped, oracle,
                "{id}: base level is not bit-exact against the oracle under the pinned flip"
            );
            *per_format.entry(format.name().to_string()).or_default() += 1;
        }
        assert!(
            per_format["DXT1"] >= 12,
            "DXT1 fixtures: {}",
            per_format["DXT1"]
        );
        assert!(
            per_format["DXT5"] >= 12,
            "DXT5 fixtures: {}",
            per_format["DXT5"]
        );
        // Rung 2 floors, at the committed counts.
        for (name, floor) in [
            ("RGBA32", 8),
            ("ARGB32", 6),
            ("RGB24", 6),
            ("Alpha8", 6),
            ("ARGB4444", 2),
            ("RGB565", 6),
            ("RGBAHalf", 1),
            ("RGBAFloat", 2),
            ("RFloat", 2),
        ] {
            let count = per_format.get(name).copied().unwrap_or(0);
            assert!(count >= floor, "{name} fixtures: {count} < {floor}");
        }
    }

    /// The BC7 differential (rung 3): real BC7 Texture2Ds
    /// from Nisekaiju — the title whose census carries 25
    /// BC7 textures — decoded by this codec and compared
    /// byte-for-byte against the oracle RGBA buffer under
    /// the same pinned flip as the rung 1-2 corpus. The
    /// four fixtures' base levels jointly exercise all
    /// eight BC7 modes (the per-fixture mode sets are
    /// recorded in `manifest_bc7.json` and asserted here).
    /// Kept as its own manifest and test so this gate is
    /// independent of the rung 1-2 corpus test.
    #[test]
    fn corpus_bc7_differential_bit_exact() {
        let dir = fixtures_dir();
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("manifest_bc7.json")).unwrap())
                .unwrap();
        let fixtures = manifest["fixtures"].as_array().unwrap();
        assert!(
            fixtures.len() >= 4,
            "BC7 fixture set shrank: {}",
            fixtures.len()
        );
        let mut modes_seen = std::collections::BTreeSet::new();
        for fixture in fixtures {
            let id = fixture["id"].as_str().unwrap();
            assert_eq!(fixture["format"].as_i64().unwrap(), 25, "{id}: not BC7");
            let width = fixture["width"].as_u64().unwrap() as u32;
            let height = fixture["height"].as_u64().unwrap() as u32;
            let mip_count = fixture["mip_count"].as_u64().unwrap() as u32;
            for mode in fixture["modes_base_level"].as_array().unwrap() {
                modes_seen.insert(mode.as_u64().unwrap());
            }
            let data = std::fs::read(dir.join(format!("{id}.data"))).unwrap();
            let oracle = std::fs::read(dir.join(format!("{id}.rgba"))).unwrap();
            assert_eq!(
                sha256_hex(&data),
                fixture["data_sha256"].as_str().unwrap(),
                "{id}: raw data hash drifted from the manifest"
            );
            assert_eq!(
                sha256_hex(&oracle),
                fixture["oracle_sha256"].as_str().unwrap(),
                "{id}: oracle hash drifted from the manifest"
            );
            let levels = decode_mip_chain(PixelFormat::Bc7, &data, width, height, mip_count)
                .unwrap_or_else(|error| panic!("{id}: chain decode failed: {error}"));
            assert_eq!(levels.len() as u32, mip_count, "{id}: level count");
            let flipped = flip_vertical(&levels[0].rgba, width, height);
            assert_eq!(
                flipped, oracle,
                "{id}: base level is not bit-exact against the oracle under the pinned flip"
            );
        }
        assert_eq!(
            modes_seen.len(),
            8,
            "BC7 fixtures must jointly exercise all eight modes, saw {modes_seen:?}"
        );
    }

    /// The BC6H differential (rung 5): real BC6H blocks
    /// from two Pure Onyx character-material textures
    /// (provenance in `manifest_bc6h.json`), assembled
    /// into synthetic strips so all fourteen modes are
    /// exercised, decoded by this codec and compared
    /// byte-for-byte against the oracle RGBA buffer under
    /// the same pinned flip as the rung 1-3 corpora. The
    /// oracle is texture2ddecoder's BC6H decode (the
    /// UnityPy route; its PIL wrapping rejects the
    /// format, so the decoder was called directly and its
    /// BGRA output channel-swapped — see the manifest).
    /// The bar is bit-exact on every texel of every strip,
    /// and the strips jointly cover all fourteen modes.
    #[test]
    fn corpus_bc6h_differential_bit_exact() {
        let dir = fixtures_dir();
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("manifest_bc6h.json")).unwrap())
                .unwrap();
        let fixtures = manifest["fixtures"].as_array().unwrap();
        assert!(
            fixtures.len() >= 2,
            "BC6H fixture set shrank: {}",
            fixtures.len()
        );
        let mut modes_seen = std::collections::BTreeSet::new();
        for fixture in fixtures {
            let id = fixture["id"].as_str().unwrap();
            assert_eq!(fixture["format"].as_i64().unwrap(), 24, "{id}: not BC6H");
            let width = fixture["width"].as_u64().unwrap() as u32;
            let height = fixture["height"].as_u64().unwrap() as u32;
            let mip_count = fixture["mip_count"].as_u64().unwrap() as u32;
            for mode in fixture["modes_base_level"].as_array().unwrap() {
                modes_seen.insert(mode.as_u64().unwrap());
            }
            let data = std::fs::read(dir.join(format!("{id}.data"))).unwrap();
            let oracle = std::fs::read(dir.join(format!("{id}.rgba"))).unwrap();
            assert_eq!(
                sha256_hex(&data),
                fixture["data_sha256"].as_str().unwrap(),
                "{id}: raw data hash drifted from the manifest"
            );
            assert_eq!(
                sha256_hex(&oracle),
                fixture["oracle_sha256"].as_str().unwrap(),
                "{id}: oracle hash drifted from the manifest"
            );
            let levels = decode_mip_chain(PixelFormat::Bc6h, &data, width, height, mip_count)
                .unwrap_or_else(|error| panic!("{id}: chain decode failed: {error}"));
            assert_eq!(levels.len() as u32, mip_count, "{id}: level count");
            let flipped = flip_vertical(&levels[0].rgba, width, height);
            assert_eq!(
                flipped, oracle,
                "{id}: base level is not bit-exact against the oracle under the pinned flip"
            );
        }
        assert_eq!(
            modes_seen.len(),
            14,
            "BC6H fixtures must jointly exercise all fourteen modes, saw {modes_seen:?}"
        );
    }

    /// The Crunched differential (rung 4): real
    /// DXT1Crunched / DXT5Crunched Texture2Ds from both
    /// held titles (Nisekaiju and HypnosisApp2), decoded
    /// by this codec and compared byte-for-byte against
    /// the oracle RGBA chain on EVERY mip level. The
    /// oracle is the compiled pre-chunk crnd reference
    /// decompressor's DXT chain decoded by
    /// texture2ddecoder (provenance in
    /// `manifest_crunched.json`); unlike the AssetRipper
    /// exports of rungs 1-3 it emits stored row order, so
    /// no vertical flip applies here. The bar is bit-exact
    /// on every level of every fixture.
    #[test]
    fn corpus_crunched_differential_bit_exact() {
        let dir = fixtures_dir();
        let manifest: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("manifest_crunched.json")).unwrap(),
        )
        .unwrap();
        let fixtures = manifest["fixtures"].as_array().unwrap();
        assert!(
            fixtures.len() >= 6,
            "crunched fixture set shrank: {}",
            fixtures.len()
        );
        let mut per_format: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut sources: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for fixture in fixtures {
            let id = fixture["id"].as_str().unwrap();
            let format =
                PixelFormat::from_format_code(fixture["format"].as_i64().unwrap() as i32).unwrap();
            let width = fixture["width"].as_u64().unwrap() as u32;
            let height = fixture["height"].as_u64().unwrap() as u32;
            let mip_count = fixture["mip_count"].as_u64().unwrap() as u32;
            let data = std::fs::read(dir.join(format!("{id}.data"))).unwrap();
            let oracle = std::fs::read(dir.join(format!("{id}.rgba"))).unwrap();
            assert_eq!(
                sha256_hex(&data),
                fixture["data_sha256"].as_str().unwrap(),
                "{id}: raw data hash drifted from the manifest"
            );
            assert_eq!(
                sha256_hex(&oracle),
                fixture["oracle_sha256"].as_str().unwrap(),
                "{id}: oracle hash drifted from the manifest"
            );
            let levels = decode_mip_chain(format, &data, width, height, mip_count)
                .unwrap_or_else(|error| panic!("{id}: chain decode failed: {error}"));
            assert_eq!(levels.len() as u32, mip_count, "{id}: level count");
            let mut chain = Vec::with_capacity(oracle.len());
            for level in &levels {
                chain.extend_from_slice(&level.rgba);
            }
            assert_eq!(
                chain, oracle,
                "{id}: full mip chain is not bit-exact against the oracle"
            );
            *per_format.entry(format.name().to_string()).or_default() += 1;
            sources.insert(fixture["source"].as_str().unwrap().to_string());
        }
        assert!(
            per_format["DXT1Crunched"] >= 3,
            "DXT1Crunched fixtures: {}",
            per_format["DXT1Crunched"]
        );
        assert!(
            per_format["DXT5Crunched"] >= 3,
            "DXT5Crunched fixtures: {}",
            per_format["DXT5Crunched"]
        );
        assert!(
            sources.iter().any(|s| s.starts_with("nsk")),
            "no Nisekaiju crunched fixture: {sources:?}"
        );
        assert!(
            sources.iter().any(|s| s.starts_with("ha2")),
            "no HypnosisApp2 crunched fixture: {sources:?}"
        );
    }

    /// Planted-corruption controls for rung 4: each
    /// mutation of a real stream refuses with the named
    /// check in its error text, and the unmutated stream
    /// is the positive control that decodes.
    #[test]
    fn corpus_crunched_planted_corruption_refuses_by_name() {
        let dir = fixtures_dir();
        let data = std::fs::read(dir.join("ha2_shared_000_bootLoading.data")).unwrap();
        let (format, width, height, mips) = (PixelFormat::Bc1Crunched, 128, 32, 8);
        assert!(
            decode_mip_chain(format, &data, width, height, mips).is_ok(),
            "positive control: the unmutated stream must decode"
        );
        let refuse = |data: &[u8], format: PixelFormat, width: u32, height: u32, mips: u32| {
            decode_mip_chain(format, data, width, height, mips)
                .unwrap_err()
                .to_string()
        };
        // Truncated payload: the header's stated data size
        // no longer matches the payload length.
        let msg = refuse(&data[..data.len() - 1], format, width, height, mips);
        assert!(
            msg.contains("data size disagrees with the payload length"),
            "{msg}"
        );
        // One flipped byte in the level data: the data
        // CRC16 refuses it.
        let mut bad = data.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let msg = refuse(&bad, format, width, height, mips);
        assert!(msg.contains("data crc16 mismatch"), "{msg}");
        // A flipped signature byte.
        let mut bad = data.clone();
        bad[0] = 0;
        let msg = refuse(&bad, format, width, height, mips);
        assert!(msg.contains("bad crunched signature"), "{msg}");
        // A flipped header field (the low width byte): the
        // header CRC16 refuses it before any field is
        // trusted.
        let mut bad = data.clone();
        bad[13] ^= 1;
        let msg = refuse(&bad, format, width, height, mips);
        assert!(msg.contains("header crc16 mismatch"), "{msg}");
        // The record disagrees with the header: dimensions
        // and payload format are checked against the
        // caller's record, not taken from the stream.
        let msg = refuse(&data, format, 256, height, mips);
        assert!(
            msg.contains("dimensions disagree with the texture record"),
            "{msg}"
        );
        let msg = refuse(&data, PixelFormat::Bc3Crunched, width, height, mips);
        assert!(
            msg.contains("payload format disagrees with the texture record"),
            "{msg}"
        );
        // Empty and zeroed inputs refuse by name too.
        let msg = refuse(&[], format, width, height, mips);
        assert!(
            msg.contains("shorter than the fixed crunched header"),
            "{msg}"
        );
        let msg = refuse(&[0_u8; 200], format, width, height, mips);
        assert!(msg.contains("bad crunched signature"), "{msg}");
    }

    /// The object path for rung 4: a serialized Texture2D
    /// whose recorded complete image size is the crunched
    /// stream size parses (the size-arithmetic identity
    /// does not apply to entropy-coded payloads) and
    /// decodes end to end through `Texture2dObject`.
    #[test]
    fn corpus_crunched_object_path_decodes() {
        let dir = fixtures_dir();
        let stream = std::fs::read(dir.join("ha2_shared_000_bootLoading.data")).unwrap();
        let oracle = std::fs::read(dir.join("ha2_shared_000_bootLoading.rgba")).unwrap();
        // A Legacy-layout object payload carrying the
        // stream inline, its complete image size recorded
        // as the stream size (1,250 bytes — not the 2,760
        // bytes of the DXT chain it unpacks to).
        let mut payload = Vec::new();
        let name = b"Synth";
        payload.extend_from_slice(&(name.len() as i32).to_le_bytes());
        payload.extend_from_slice(name);
        payload.extend_from_slice(&[0_u8; 3]); // align 9 -> 12
        payload.extend_from_slice(&128_i32.to_le_bytes());
        payload.extend_from_slice(&32_i32.to_le_bytes());
        payload.extend_from_slice(&(stream.len() as i32).to_le_bytes());
        payload.extend_from_slice(&28_i32.to_le_bytes());
        payload.extend_from_slice(&8_i32.to_le_bytes());
        payload.extend_from_slice(&[0_u8; 9 * 4]); // Legacy tail words
        payload.extend_from_slice(&(stream.len() as i32).to_le_bytes());
        payload.extend_from_slice(&stream);
        payload.extend_from_slice(&0_u32.to_le_bytes()); // stream offset
        payload.extend_from_slice(&0_u32.to_le_bytes()); // stream size
        payload.extend_from_slice(&0_i32.to_le_bytes()); // empty stream path
        let object = parse_texture2d_object(&payload, true, TextureLayout::Legacy)
            .expect("a crunched object must parse on its stream size");
        assert_eq!(object.format_code, 28);
        assert_eq!(object.complete_image_size as usize, stream.len());
        let levels = object.decode_rgba(None).expect("the object must decode");
        let mut chain = Vec::with_capacity(oracle.len());
        for level in &levels {
            chain.extend_from_slice(&level.rgba);
        }
        assert_eq!(chain, oracle, "object-path chain is not bit-exact");
    }
}
