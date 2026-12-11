//! Archive listing facts: the common member table the verdict
//! logic consumes, whatever produced the listing (the in-process
//! ZIP central-directory parser, or `7zz l -slt` run inside the
//! sandbox for the other container classes).

use crate::zipcd::ZipMember;

/// One member of one archive level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFact {
    /// Member name as recorded (lossy UTF-8; the raw bytes are in
    /// the level evidence where the producer has them).
    pub name: String,
    /// The member name's raw bytes, exactly as the archive stores
    /// them. Security checks (the path-escape screen) run on these
    /// bytes, never on the lossy rendering: the rendering escapes
    /// non-ASCII bytes as literal `\uXX` text, which manufactured
    /// phantom leading backslashes — and so phantom escapes — for
    /// every non-UTF-8 name (CP932 ZIP members, 2026-12-11).
    pub name_bytes: Vec<u8>,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: Option<u64>,
    pub encrypted: bool,
    pub is_symlink: bool,
    pub is_dir: bool,
}

impl From<&ZipMember> for MemberFact {
    fn from(member: &ZipMember) -> Self {
        MemberFact {
            name: member.name_lossy(),
            name_bytes: member.name.clone(),
            uncompressed_bytes: member.uncompressed_bytes,
            compressed_bytes: Some(member.compressed_bytes),
            encrypted: member.encrypted,
            is_symlink: member.is_symlink(),
            is_dir: member.is_dir(),
        }
    }
}

/// Parse `7zz l -slt` output into member facts.
///
/// The `-slt` form is a sequence of key = value blocks separated by
/// blank lines; archive-level blocks (Path = the archive itself)
/// are distinguished from member blocks by the `Type`/`Folder`
/// fields 7z emits. Parsing is tolerant of unknown keys and strict
/// about the ones the verdicts use: a block with a Path but no
/// parseable Size counts as a member with size 0 and is flagged by
/// the caller's census cross-check if extraction disagrees.
pub fn parse_7z_slt(text: &str) -> Vec<MemberFact> {
    let mut members = Vec::new();
    let mut current: Vec<(&str, &str)> = Vec::new();
    let flush = |block: &Vec<(&str, &str)>, members: &mut Vec<MemberFact>| {
        if block.is_empty() {
            return;
        }
        let get = |key: &str| block.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        let Some(path) = get("Path") else { return };
        // The archive's own block carries no Folder/Encrypted pair
        // in member position; member blocks always carry `Size`.
        if get("Size").is_none() {
            return;
        }
        let size: u64 = get("Size").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
        let packed: Option<u64> = get("Packed Size").and_then(|v| v.trim().parse().ok());
        let encrypted = matches!(get("Encrypted"), Some("+"));
        let attributes = get("Attributes").unwrap_or("");
        // Directory members under 7zz: the 'D' bit of the
        // Windows-style `Attributes` string (files carry e.g.
        // "A"), or a leading 'd' in the unix-mode rendering -
        // the same rendering whose leading 'l' marks symlinks
        // below. (The `Folder` key above is the p7zip dialect;
        // 7zz 26.x omits it, which is how the ihsa-remake
        // specimen's 62 directory entries parsed as files.)
        let folder = matches!(get("Folder"), Some("+"))
            || attributes.contains('D')
            || attributes.starts_with('d');
        // 7z reports tar symlink members with Attributes starting
        // 'l' in the unix-mode rendering, and zip symlinks via the
        // external-attributes high bits rendered as a mode string;
        // both surface as a leading 'l' in the attribute string
        // when 7z has unix attributes. The extraction census
        // cross-check catches any the listing missed.
        let is_symlink = attributes.starts_with('l');
        members.push(MemberFact {
            name: path.to_string(),
            name_bytes: path.as_bytes().to_vec(),
            uncompressed_bytes: size,
            compressed_bytes: packed,
            encrypted,
            is_symlink,
            is_dir: folder,
        });
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&current, &mut members);
            current.clear();
            continue;
        }
        if let Some((key, value)) = line.split_once(" = ") {
            current.push((key.trim(), value));
        }
    }
    flush(&current, &mut members);
    members
}

/// Parse the in-sandbox `members.sha256` file (sha256sum output
/// over a NUL-delimited find). sha256sum escapes names containing
/// newlines or backslashes by prefixing the line with `\` and
/// escaping the name; that form is unescaped here.
pub fn parse_members_sha256(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        // sha256sum prefixes the whole line with `\` when the name
        // needed escaping.
        let (escaped, line) = match line.strip_prefix('\\') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        if line.len() < 66 {
            continue;
        }
        let (hash, rest) = line.split_at(64);
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let name_field = rest.trim_start_matches([' ', '*']);
        let name = if escaped {
            unescape_sha256sum_name(name_field)
        } else {
            name_field.to_string()
        };
        // find runs inside the quarantine root with `.` as its
        // root; strip the leading `./`.
        let name = name.strip_prefix("./").unwrap_or(&name).to_string();
        out.push((hash.to_ascii_lowercase(), name));
    }
    out
}

fn unescape_sha256sum_name(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                other => {
                    out.push('\\');
                    if let Some(c) = other {
                        out.push(c);
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_slt_blocks() {
        let text = "\
Path = pack.7z
Type = 7z

Path = dir/file.txt
Folder = -
Size = 123
Packed Size = 100
Encrypted = -
Attributes = A

Path = secret.bin
Folder = -
Size = 5
Packed Size = 5
Encrypted = +
Attributes = A
";
        let members = parse_7z_slt(text);
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].name, "dir/file.txt");
        assert_eq!(members[0].uncompressed_bytes, 123);
        assert!(!members[0].encrypted);
        assert!(members[1].encrypted);
    }

    #[test]
    fn parses_slt_7zz_dir_attributes() {
        // 7zz 26.x omits the `Folder` key entirely in -slt
        // output; directory members carry only `Attributes = D`.
        // Regression fixture from the ihsa-remake specimen: with
        // the p7zip-era Folder-only test, all 62 directory
        // entries parsed as files and the census cross-check
        // fired CENSUS_MISMATCH (535 listed vs 473 extracted).
        let text = "\
Path = pack.7z
Type = 7z

Path = dir
Size = 0
Packed Size = 0
Attributes = D
Encrypted = -

Path = dir/file.txt
Size = 123
Packed Size = 100
Attributes = A
Encrypted = -
";
        let members = parse_7z_slt(text);
        assert_eq!(members.len(), 2);
        assert!(members[0].is_dir);
        assert!(!members[1].is_dir);
    }

    #[test]
    fn parses_members_sha256_escapes() {
        let text = "\\beefcace1234567890abcdef1234567890abcdef1234567890abcdef12345678  ./weird\\nname.bin\n";
        // hash above is 64 hex chars after the leading backslash marker
        let parsed = parse_members_sha256(text);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].1, "weird\nname.bin");
    }
}
