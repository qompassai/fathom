//! Bounded Godot PCK header + directory census for
//! APK-embedded packs (F3a, the Android-wing side of the Godot
//! `.pck` rung).
//!
//! The standalone rung already lives in fathom-native
//! (`inspect_godot_pck`, `godot.rs`: full parse, extraction,
//! script-key decryption). What the wing adds is the
//! APK-side surface: a Godot APK carries its pack as an
//! archive entry, and `inspect_android_apk` censuses that
//! entry in place — header facts and the directory (entry
//! paths, sizes, flags), nothing extracted, nothing executed.
//! The directory grammar here is the same format the native
//! rung parses (GDPC header, format versions 0–4, directory
//! of path/offset/size/md5[/flags] records), re-implemented
//! bounded for the wing's self-contained provider: entry
//! count capped, listed entries capped, and an encrypted
//! directory reported as encrypted with the header facts
//! only — inventing entries would fake coverage.

use fathom_core::error::{ErrorCode, FathomError};

/// Directory entries accepted from one pack.
const PCK_ENTRIES_MAX: u32 = 1_000_000;
/// Newest PCK format version this reader implements
/// (matching the native rung's supported range).
const FORMAT_VERSION_SUPPORTED_MAX: u32 = 4;

/// Pack flag: the directory itself is encrypted.
const PACK_FLAG_DIRECTORY_ENCRYPTED: u32 = 1 << 0;

/// One directory entry.
#[derive(Debug)]
pub(crate) struct PckEntry {
    pub path: String,
    pub size: u64,
    pub flags: u32,
    pub encrypted: bool,
}

/// The census of one pack's header + directory.
#[derive(Debug)]
pub(crate) struct PckCensus {
    pub format_version: u32,
    pub engine_version: String,
    pub pack_flags: u32,
    pub directory_encrypted: bool,
    pub entries: Vec<PckEntry>,
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into())
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into())
}

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Cursor<'a> {
        Cursor { data, position: 0 }
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        let end = self
            .position
            .checked_add(count)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| truncated("PCK read past end of data"))?;
        let slice = &self.data[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, FathomError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, FathomError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn skip(&mut self, count: usize) -> Result<(), FathomError> {
        self.read_bytes(count).map(|_| ())
    }
}

/// Census one pack's bytes: header + directory. An encrypted
/// directory yields the header facts with an empty entry list
/// and `directory_encrypted` set — the native rung owns
/// key-bearing decryption; the wing reports, never invents.
pub(crate) fn census_pck(bytes: &[u8]) -> Result<PckCensus, FathomError> {
    if bytes.len() < 20 {
        return Err(unsupported("file too small to be a Godot PCK archive"));
    }
    let mut header = Cursor::new(bytes);
    if header.read_bytes(4)? != b"GDPC" {
        return Err(unsupported("missing GDPC magic"));
    }
    let format_version = header.read_u32()?;
    let engine_major = header.read_u32()?;
    let engine_minor = header.read_u32()?;
    let engine_patch = header.read_u32()?;
    let (directory_start, pack_flags) = match format_version {
        0 | 1 => {
            header.skip(64)?;
            (header.position, 0)
        }
        2 => {
            let pack_flags = header.read_u32()?;
            header.read_u64()?; // file base
            header.skip(64)?;
            (header.position, pack_flags)
        }
        3 | 4 => {
            let pack_flags = header.read_u32()?;
            header.read_u64()?; // file base
            let offset = header.read_u64()?;
            // Format 4 salt layout (native rung's module doc):
            // an encrypted + sparse pack carries a 32-byte
            // directory salt after the directory offset.
            if format_version == 4
                && pack_flags & PACK_FLAG_DIRECTORY_ENCRYPTED != 0
                && pack_flags & (1 << 2) != 0
            {
                header.read_bytes(32)?;
            }
            header.skip(64)?;
            let start = usize::try_from(offset)
                .map_err(|_| unsupported("PCK directory offset does not fit this platform"))?;
            (start, pack_flags)
        }
        other => {
            return Err(unsupported(format!(
                "PCK format version {other} is not implemented (supported: 0..={FORMAT_VERSION_SUPPORTED_MAX})"
            )));
        }
    };
    let mut census = PckCensus {
        format_version,
        engine_version: format!("{engine_major}.{engine_minor}.{engine_patch}"),
        pack_flags,
        directory_encrypted: pack_flags & PACK_FLAG_DIRECTORY_ENCRYPTED != 0,
        entries: Vec::new(),
    };
    if census.directory_encrypted {
        return Ok(census);
    }
    let directory_bytes = bytes
        .get(directory_start..)
        .ok_or_else(|| truncated("PCK directory starts past end of data"))?;
    let mut directory = Cursor::new(directory_bytes);
    let file_count = directory.read_u32()?;
    if file_count > PCK_ENTRIES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("PCK directory entry count exceeds the bound of {PCK_ENTRIES_MAX}"),
        ));
    }
    for _ in 0..file_count {
        let path_len = usize::try_from(directory.read_u32()?)
            .map_err(|_| unsupported("PCK entry path length does not fit this platform"))?;
        let path_bytes = directory.read_bytes(path_len)?;
        // Paths are NUL-padded to a 4-byte boundary; the path
        // is the bytes up to the first NUL.
        let path_end = path_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(path_bytes.len());
        let path = std::str::from_utf8(&path_bytes[..path_end])
            .map_err(|_| unsupported("PCK entry path is not valid UTF-8"))?
            .to_string();
        directory.read_u64()?; // stored offset — the native rung owns extraction
        let size = directory.read_u64()?;
        directory.read_bytes(16)?; // md5
        let flags = if format_version >= 2 {
            directory.read_u32()?
        } else {
            0
        };
        census.entries.push(PckEntry {
            path,
            size,
            flags,
            encrypted: flags & 1 != 0,
        });
    }
    Ok(census)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal format-2 pack: header + directory with
    /// the given (path, size) entries, no file data.
    fn build_pck(entries: &[(&str, u64)]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(b"GDPC");
        data.extend_from_slice(&2_u32.to_le_bytes()); // format
        data.extend_from_slice(&4_u32.to_le_bytes()); // engine 4.3.0
        data.extend_from_slice(&3_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes());
        data.extend_from_slice(&0_u32.to_le_bytes()); // pack flags
        data.extend_from_slice(&0_u64.to_le_bytes()); // file base
        data.extend_from_slice(&[0_u8; 64]); // reserved
        data.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (path, size) in entries {
            let mut padded = path.as_bytes().to_vec();
            while padded.len() % 4 != 0 {
                padded.push(0);
            }
            data.extend_from_slice(&(padded.len() as u32).to_le_bytes());
            data.extend_from_slice(&padded);
            data.extend_from_slice(&0_u64.to_le_bytes()); // offset
            data.extend_from_slice(&size.to_le_bytes());
            data.extend_from_slice(&[0_u8; 16]); // md5
            data.extend_from_slice(&0_u32.to_le_bytes()); // flags
        }
        data
    }

    #[test]
    fn validation_directory_census() {
        let pck = build_pck(&[("res://main.tscn", 128), ("res://icon.svg", 64)]);
        let census = census_pck(&pck).unwrap();
        assert_eq!(census.format_version, 2);
        assert_eq!(census.engine_version, "4.3.0");
        assert!(!census.directory_encrypted);
        assert_eq!(census.entries.len(), 2);
        assert_eq!(census.entries[0].path, "res://main.tscn");
        assert_eq!(census.entries[0].size, 128);
    }

    #[test]
    fn adversarial_not_a_pck_is_unsupported() {
        assert_eq!(
            census_pck(b"this is not a pack at all").unwrap_err().code,
            ErrorCode::UnsupportedTarget
        );
    }

    #[test]
    fn adversarial_truncated_directory_is_typed() {
        let mut pck = build_pck(&[("res://main.tscn", 128)]);
        pck.truncate(pck.len() - 8);
        assert!(census_pck(&pck).is_err());
    }

    #[test]
    fn validation_encrypted_directory_reports_header_only() {
        let mut pck = build_pck(&[]);
        // Set the directory-encrypted pack flag (offset 20).
        pck[20] = 1;
        let census = census_pck(&pck).unwrap();
        assert!(census.directory_encrypted);
        assert!(census.entries.is_empty());
    }
}
