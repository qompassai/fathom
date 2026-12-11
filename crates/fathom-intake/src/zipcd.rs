//! ZIP central-directory parser.
//!
//! The archive leg's listing-level verdicts for ZIP (encrypted
//! members refused *by name*, expansion ratios, symlink members,
//! path-escape names) come from the central directory — parsed
//! in-process, bounded, with checked arithmetic throughout. Parsing
//! a directory is not executing the archive; the bytes are read,
//! never run, and every length is validated before it is used.
//!
//! ZIP64 is supported (sentinel values resolved through the ZIP64
//! end record and per-entry extra fields). Multi-disk archives are
//! refused as malformed for screening purposes.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

/// Parser bounds. A directory beyond these is refused whole, never
/// partially parsed into a misleading subset (intake doctrine 5).
pub const CD_BYTES_MAX: u64 = 256 * 1024 * 1024;
pub const ENTRIES_MAX: u64 = 1_000_000;
pub const NAME_BYTES_MAX: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipMember {
    /// Raw member name bytes (filenames are data; may not be UTF-8).
    pub name: Vec<u8>,
    /// General-purpose flag bit 0: traditional encryption.
    pub encrypted: bool,
    /// General-purpose flag bit 11: name is UTF-8.
    pub name_utf8: bool,
    pub method: u16,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    /// Mode bits from the external attributes' high half, read
    /// regardless of the recorded creator system (see the parser).
    pub unix_mode: Option<u32>,
}

impl ZipMember {
    pub fn name_lossy(&self) -> String {
        crate::json::lossy_bytes_string(&self.name)
    }

    pub fn is_dir(&self) -> bool {
        self.name.ends_with(b"/")
    }

    pub fn is_symlink(&self) -> bool {
        // File-type bits against the true Unix constants
        // (S_IFMT 0o170000, S_IFLNK 0o120000). An earlier spelling
        // carried one zero too many (0o1700000 / 0o1200000), which
        // no genuine mode can ever match — the refusal was dead
        // code for real-world archives.
        match self.unix_mode {
            Some(mode) => (mode & 0o170_000) == 0o120_000,
            None => false,
        }
    }
}

#[derive(Debug)]
pub enum ZipError {
    Io(std::io::Error),
    Malformed(&'static str),
}

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZipError::Io(e) => write!(f, "zip read error: {e}"),
            ZipError::Malformed(why) => write!(f, "malformed zip: {why}"),
        }
    }
}

impl From<std::io::Error> for ZipError {
    fn from(e: std::io::Error) -> Self {
        ZipError::Io(e)
    }
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), ZipError> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn u64le(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

/// Parse the central directory of the ZIP open in `file` (length
/// `file_bytes`). Returns the member facts in directory order.
pub fn parse_central_directory(
    file: &mut File,
    file_bytes: u64,
) -> Result<Vec<ZipMember>, ZipError> {
    if file_bytes < 22 {
        return Err(ZipError::Malformed(
            "file shorter than an end-of-central-directory record",
        ));
    }
    // Locate the EOCD by scanning the tail window backwards for its
    // signature; the comment length must land exactly on EOF.
    let window = file_bytes.min(65_558 + 22);
    let window_start = file_bytes - window;
    let mut tail = vec![0u8; window as usize];
    read_exact_at(file, window_start, &mut tail)?;
    let mut eocd_at: Option<usize> = None;
    if tail.len() >= 22 {
        for i in (0..=tail.len() - 22).rev() {
            if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
                let comment_len = u16le(&tail[i + 20..i + 22]) as usize;
                if i + 22 + comment_len == tail.len() {
                    eocd_at = Some(i);
                    break;
                }
            }
        }
    }
    let eocd_at = eocd_at.ok_or(ZipError::Malformed("no end-of-central-directory record"))?;
    let eocd = &tail[eocd_at..eocd_at + 22];
    let disk = u16le(&eocd[4..6]);
    let cd_disk = u16le(&eocd[6..8]);
    if disk != 0 || cd_disk != 0 {
        return Err(ZipError::Malformed("multi-disk archive refused"));
    }
    let mut entries_total = u16le(&eocd[10..12]) as u64;
    let mut cd_bytes = u32le(&eocd[12..16]) as u64;
    let mut cd_offset = u32le(&eocd[16..20]) as u64;

    // ZIP64: sentinel values mean the real figures live in the
    // ZIP64 EOCD, located via the locator just before the EOCD.
    if entries_total == 0xffff || cd_bytes == 0xffff_ffff || cd_offset == 0xffff_ffff {
        let eocd_abs = window_start + eocd_at as u64;
        if eocd_abs < 20 {
            return Err(ZipError::Malformed("zip64 locator missing"));
        }
        let mut locator = [0u8; 20];
        read_exact_at(file, eocd_abs - 20, &mut locator)?;
        if locator[0..4] != [0x50, 0x4b, 0x06, 0x07] {
            return Err(ZipError::Malformed("zip64 locator signature mismatch"));
        }
        let zip64_at = u64le(&locator[8..16]);
        let mut record = [0u8; 56];
        read_exact_at(file, zip64_at, &mut record)?;
        if record[0..4] != [0x50, 0x4b, 0x06, 0x06] {
            return Err(ZipError::Malformed("zip64 end record signature mismatch"));
        }
        entries_total = u64le(&record[32..40]);
        cd_bytes = u64le(&record[40..48]);
        cd_offset = u64le(&record[48..56]);
    }

    if entries_total > ENTRIES_MAX {
        return Err(ZipError::Malformed(
            "central directory entry count over parser bound",
        ));
    }
    if cd_bytes > CD_BYTES_MAX {
        return Err(ZipError::Malformed(
            "central directory size over parser bound",
        ));
    }
    let cd_end = cd_offset
        .checked_add(cd_bytes)
        .ok_or(ZipError::Malformed("central directory range overflows"))?;
    if cd_end > file_bytes {
        return Err(ZipError::Malformed(
            "central directory extends past end of file",
        ));
    }
    let mut cd = vec![0u8; cd_bytes as usize];
    read_exact_at(file, cd_offset, &mut cd)?;

    let mut members = Vec::with_capacity(entries_total as usize);
    let mut pos = 0usize;
    for _ in 0..entries_total {
        if pos + 46 > cd.len() || cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(ZipError::Malformed(
                "central directory entry signature mismatch",
            ));
        }
        let entry = &cd[pos..];
        let flags = u16le(&entry[8..10]);
        let method = u16le(&entry[10..12]);
        let mut compressed = u32le(&entry[20..24]) as u64;
        let mut uncompressed = u32le(&entry[24..28]) as u64;
        let name_len = u16le(&entry[28..30]) as usize;
        let extra_len = u16le(&entry[30..32]) as usize;
        let comment_len = u16le(&entry[32..34]) as usize;
        let external_attrs = u32le(&entry[38..42]);
        if name_len > NAME_BYTES_MAX {
            return Err(ZipError::Malformed("member name over parser bound"));
        }
        let fixed_end = 46usize
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
            .ok_or(ZipError::Malformed(
                "central directory entry length overflows",
            ))?;
        if pos + fixed_end > cd.len() {
            return Err(ZipError::Malformed(
                "central directory entry overruns directory",
            ));
        }
        let name = entry[46..46 + name_len].to_vec();
        // ZIP64 extra field (0x0001) carries real sizes where the
        // fixed fields hold sentinels, in field order.
        if compressed == 0xffff_ffff || uncompressed == 0xffff_ffff {
            let extra = &entry[46 + name_len..46 + name_len + extra_len];
            let mut epos = 0usize;
            let mut resolved = false;
            while epos + 4 <= extra.len() {
                let tag = u16le(&extra[epos..epos + 2]);
                let size = u16le(&extra[epos + 2..epos + 4]) as usize;
                if epos + 4 + size > extra.len() {
                    return Err(ZipError::Malformed("zip64 extra field overruns entry"));
                }
                if tag == 0x0001 {
                    let mut vpos = epos + 4;
                    if uncompressed == 0xffff_ffff {
                        if vpos + 8 > epos + 4 + size {
                            return Err(ZipError::Malformed("zip64 extra field truncated"));
                        }
                        uncompressed = u64le(&extra[vpos..vpos + 8]);
                        vpos += 8;
                    }
                    if compressed == 0xffff_ffff {
                        if vpos + 8 > epos + 4 + size {
                            return Err(ZipError::Malformed("zip64 extra field truncated"));
                        }
                        compressed = u64le(&extra[vpos..vpos + 8]);
                    }
                    resolved = true;
                    break;
                }
                epos += 4 + size;
            }
            if !resolved {
                return Err(ZipError::Malformed(
                    "zip64 sentinel without zip64 extra field",
                ));
            }
        }
        // The mode lives in the external attributes' high half,
        // and it is honoured whatever the creator system claims.
        // Some writers stamp a non-Unix creator while still
        // recording a Unix mode there — a symlink member written
        // that way is exactly the escape vehicle the listing-level
        // symlink refusal exists to stop — and creators that write
        // no mode leave the high half zero, whose file-type bits
        // are 0, not a symlink. Screening is fail-closed: the bits
        // are believed; the creator stamp is not required to vouch
        // for them.
        let unix_mode = Some(external_attrs >> 16);
        members.push(ZipMember {
            name,
            encrypted: flags & 0x0001 != 0,
            name_utf8: flags & 0x0800 != 0,
            method,
            compressed_bytes: compressed,
            uncompressed_bytes: uncompressed,
            unix_mode,
        });
        pos += fixed_end;
    }
    Ok(members)
}

/// Path-escape classification for one member name (raw bytes, as
/// the archive stores them). Returns a static reason when the name
/// would escape an extraction root.
///
/// The check runs on the raw bytes, never on a decoded or lossy
/// rendering: the lossy rendering escapes non-ASCII bytes as
/// literal `\uXX` text, so a CP932 name's rendering *starts* with
/// a backslash and every non-UTF-8 member was misread as an
/// absolute path (the goblin-master false positive, 2026-12-11).
pub fn path_escape_reason(name: &[u8]) -> Option<&'static str> {
    if name.is_empty() {
        return Some("empty member name");
    }
    if name[0] == b'/' || name[0] == b'\\' {
        return Some("absolute member path");
    }
    if name.len() >= 2 && name[1] == b':' && name[0].is_ascii_alphabetic() {
        return Some("drive-absolute member path");
    }
    // Component-wise `..` check over both separator spellings.
    for component in split_components(name) {
        if component == b".." {
            return Some("parent-directory component in member path");
        }
    }
    None
}

/// Split a member name into path components on '/' and '\\'.
///
/// The split is encoding-aware. A name that is not valid UTF-8 is
/// scanned as CP932 (the encoding of the estate's non-UTF-8 ZIP
/// population) when it is well-formed CP932: there, byte 0x5C can
/// be the trail byte of a two-byte character (U+30BD is
/// 0x83 0x5C) and must not be read as a separator — reading it as
/// one manufactures phantom `..` components out of ordinary
/// Japanese names. Bytes 0x2F ('/') and 0x2E ('.') can never be
/// CP932 trail bytes (trails are 0x40..=0x7E and 0x80..=0xFC), so
/// the '/'-separated checks — the separators that can actually
/// escape an extraction root on this platform — are exact under
/// either reading. A name that does not scan as well-formed
/// CP932 falls back to the plain byte split (fail-closed).
fn split_components(name: &[u8]) -> Vec<&[u8]> {
    if std::str::from_utf8(name).is_ok() || !scans_as_cp932(name) {
        return name.split(|&b| b == b'/' || b == b'\\').collect();
    }
    let mut components = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if is_cp932_lead(b) && i + 1 < name.len() {
            i += 2; // lead + trail: both are component content
            continue;
        }
        if b == b'/' || b == b'\\' {
            components.push(&name[start..i]);
            i += 1;
            start = i;
            continue;
        }
        i += 1;
    }
    components.push(&name[start..]);
    components
}

fn is_cp932_lead(b: u8) -> bool {
    (0x81..=0x9F).contains(&b) || (0xE0..=0xFC).contains(&b)
}

fn is_cp932_trail(b: u8) -> bool {
    (0x40..=0x7E).contains(&b) || (0x80..=0xFC).contains(&b)
}

/// Whether the whole name scans as well-formed CP932: every lead
/// byte is followed by a trail byte, and every other byte is in
/// the single-byte ranges (ASCII 0x00..=0x7F, halfwidth katakana
/// 0xA1..=0xDF).
fn scans_as_cp932(name: &[u8]) -> bool {
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if is_cp932_lead(b) {
            if i + 1 >= name.len() || !is_cp932_trail(name[i + 1]) {
                return false;
            }
            i += 2;
        } else if b <= 0x7F || (0xA1..=0xDF).contains(&b) {
            i += 1;
        } else {
            return false; // 0x80, 0xA0, 0xFD..=0xFF are unassigned
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Build a minimal stored ZIP with the given (name, data) members
    /// entirely in memory, then parse it back from a temp file.
    fn build_zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut cd: Vec<u8> = Vec::new();
        for (name, data, encrypted) in members {
            let offset = out.len() as u32;
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&if *encrypted { 1u16 } else { 0u16 }.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked by parser)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&0x031eu16.to_le_bytes()); // made by unix, v3.0
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&if *encrypted { 1u16 } else { 0u16 }.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&(0o100_644u32 << 16).to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_len = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn parse_bytes(bytes: &[u8]) -> Result<Vec<ZipMember>, ZipError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "zipcd-test-{}-{}.zip",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let mut f = File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        drop(f);
        let mut f = File::open(&path).unwrap();
        let len = f.metadata().unwrap().len();
        let result = parse_central_directory(&mut f, len);
        let _ = std::fs::remove_file(&path);
        result
    }

    #[test]
    fn parses_members_and_encryption_flag() {
        let zip = build_zip(&[("a.txt", b"hello", false), ("secret.bin", b"x", true)]);
        let members = parse_bytes(&zip).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].name_lossy(), "a.txt");
        assert!(!members[0].encrypted);
        assert!(members[1].encrypted);
        assert_eq!(members[0].uncompressed_bytes, 5);
    }

    #[test]
    fn escape_classification() {
        assert!(path_escape_reason(b"../evil").is_some());
        assert!(path_escape_reason(b"/abs/path").is_some());
        assert!(path_escape_reason(b"a/../../b").is_some());
        assert!(path_escape_reason(b"C:\\evil").is_some());
        assert!(path_escape_reason(b"a/b/c.txt").is_none());
        assert!(path_escape_reason(b"..hidden/file").is_none());
    }

    #[test]
    fn cp932_names_are_not_escapes() {
        // The goblin-master specimen's shape: a CP932 root
        // directory (first bytes 96 DA 8E 97 ...) over ordinary
        // members. The pre-cure check ran on the lossy rendering,
        // whose leading `\u96` escape read as an absolute path.
        let mut root_file: Vec<u8> = vec![
            0x96, 0xDA, 0x8E, 0x97, 0x82, 0xB9, 0x82, 0xBD, 0x96, 0xDA, 0x96, 0x40,
        ];
        root_file.extend_from_slice(b"/data/file.bin");
        assert!(path_escape_reason(&root_file).is_none());
        // A pure-CP932 name with no ASCII at all.
        assert!(path_escape_reason(&[0x96, 0xDA, 0x8E, 0x97, 0x82, 0xB9]).is_none());
    }

    #[test]
    fn cp932_trail_byte_backslash_is_not_a_separator() {
        // U+30BD in CP932 is 0x83 0x5C: the 0x5C is a trail byte,
        // not a separator, so the component it belongs to is one
        // component even with ".." appended to it.
        let mut name: Vec<u8> = vec![0x83, 0x5C];
        name.extend_from_slice(b"../x");
        // name is <U+30BD>../x as bytes: components are
        // "<U+30BD>.." and "x" under the CP932-aware split.
        assert!(path_escape_reason(&name).is_none());
        // But a genuine `..` component after that character, over
        // a real '/' separator, still refuses.
        let mut evil: Vec<u8> = vec![0x83, 0x5C];
        evil.extend_from_slice(b"/../evil");
        assert!(path_escape_reason(&evil).is_some());
    }

    #[test]
    fn cp932_genuine_escapes_still_refuse() {
        // CP932 directory, then genuine '/'-separated parents.
        let mut slash: Vec<u8> = vec![0x96, 0xDA];
        slash.extend_from_slice(b"/../../evil");
        assert!(path_escape_reason(&slash).is_some());
        // CP932 character, then genuine single-byte backslash
        // separators (the scanner is not inside a pair there).
        let mut backslash: Vec<u8> = vec![0x96, 0xDA];
        backslash.extend_from_slice(b"\\..\\evil");
        assert!(path_escape_reason(&backslash).is_some());
    }

    #[test]
    fn non_cp932_non_utf8_falls_back_fail_closed() {
        // A dangling CP932 lead byte at the end: not well-formed
        // CP932, so the plain byte split applies and the `..`
        // component refuses.
        assert!(path_escape_reason(b"a\\..\\b\x82").is_some());
        // 0xE9 followed by '/' is not a CP932 pair either.
        assert!(path_escape_reason(b"\xE9/../evil").is_some());
    }

    #[test]
    fn truncated_zip_is_malformed_not_panic() {
        let zip = build_zip(&[("a.txt", b"hello", false)]);
        let cut = &zip[..zip.len() - 10];
        assert!(parse_bytes(cut).is_err());
    }

    /// Build a stored ZIP whose central-directory entries carry a
    /// caller-chosen "version made by" and external attributes, so
    /// a test can stamp a member with any creator system and any
    /// mode bits. Members are (name, data, made_by, external_attrs).
    fn build_zip_styled(members: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut cd: Vec<u8> = Vec::new();
        for (name, data, made_by, external_attrs) in members {
            let offset = out.len() as u32;
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked)
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&made_by.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // stored
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&external_attrs.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_len = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn symlink_detected_under_unix_creator() {
        // Regression pin: the classic shape — Unix creator, symlink
        // mode in the external attributes' high half.
        let zip = build_zip_styled(&[("link", b"/etc/passwd", 0x031e, 0o120_777 << 16)]);
        let members = parse_bytes(&zip).unwrap();
        assert!(members[0].is_symlink());
    }

    #[test]
    fn symlink_detected_under_non_unix_creator() {
        // The cure's case: the writer stamped creator system 0
        // (MS-DOS/FAT) in "version made by" but still recorded the
        // symlink mode in the external attributes. The mode bits
        // are believed; the creator stamp does not gate them.
        let zip = build_zip_styled(&[("link", b"/etc/passwd", 0x0014, 0o120_777 << 16)]);
        let members = parse_bytes(&zip).unwrap();
        assert!(members[0].is_symlink());
    }

    #[test]
    fn non_symlink_modes_do_not_fire_under_any_creator() {
        // A regular-file mode under a non-Unix creator is not a
        // symlink, and a member with no mode recorded (high half
        // zero, the DOS/FAT convention) is not a symlink either.
        let zip = build_zip_styled(&[
            ("plain.txt", b"data", 0x0014, 0o100_644 << 16),
            ("bare.txt", b"data", 0x0014, 0),
        ]);
        let members = parse_bytes(&zip).unwrap();
        assert!(!members[0].is_symlink());
        assert!(!members[1].is_symlink());
    }
}
