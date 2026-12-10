//! Content typing — the real type of an item, from its bytes, never
//! from its name (intake doctrine 2; design stage 1).
//!
//! Routing is by content alone: a ZIP renamed `.gguf` is an archive,
//! a GGUF renamed `.zip` is a model. Extensions are recorded as
//! evidence (a mismatch is a finding) and never consulted for the
//! route.

/// The content classes tranche 1 routes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    /// GGUF model file (magic `GGUF`).
    Gguf,
    /// safetensors model file (u64 header length + JSON header whose
    /// size accounting matches the file size).
    Safetensors,
    /// Python pickle stream (protocol marker 0x80) — the model-gate
    /// class that carries pickle-global risk.
    Pickle,
    /// ZIP container (also covers ZIP-based formats; members are
    /// censused by the archive leg).
    Zip,
    /// POSIX tar (ustar magic at offset 257), possibly inside a
    /// compression wrapper the sniffer does not unwrap.
    Tar,
    /// gzip stream (a compressed tar is routed to the archive leg;
    /// the sandbox listing tool resolves the layering).
    Gzip,
    /// 7z container.
    SevenZip,
    /// RAR container (v4 or v5 signature).
    Rar,
    /// Anything else: not routable by tranche 1. The honest verdict
    /// for an unknown type is HELD, never a guess.
    Unknown,
}

impl ContentType {
    pub fn label(self) -> &'static str {
        match self {
            ContentType::Gguf => "gguf",
            ContentType::Safetensors => "safetensors",
            ContentType::Pickle => "pickle",
            ContentType::Zip => "zip",
            ContentType::Tar => "tar",
            ContentType::Gzip => "gzip",
            ContentType::SevenZip => "7z",
            ContentType::Rar => "rar",
            ContentType::Unknown => "unknown",
        }
    }

    /// Model-artefact classes route to the gates of record.
    pub fn is_model(self) -> bool {
        matches!(
            self,
            ContentType::Gguf | ContentType::Safetensors | ContentType::Pickle
        )
    }

    /// Container classes route to the archive front door.
    pub fn is_archive(self) -> bool {
        matches!(
            self,
            ContentType::Zip
                | ContentType::Tar
                | ContentType::Gzip
                | ContentType::SevenZip
                | ContentType::Rar
        )
    }
}

/// How many head bytes the sniffer inspects. Enough for every magic
/// above plus the safetensors header-length cross-check.
pub const SNIFF_BYTES_MAX: usize = 512;

/// Identify the content type from the head of the file and the total
/// file size. `head` may be shorter than the file (or the whole file
/// for small items).
pub fn sniff(head: &[u8], file_bytes: u64) -> ContentType {
    if head.starts_with(b"GGUF") {
        return ContentType::Gguf;
    }
    if head.starts_with(&[0x50, 0x4b, 0x03, 0x04])
        || head.starts_with(&[0x50, 0x4b, 0x05, 0x06])
        || head.starts_with(&[0x50, 0x4b, 0x07, 0x08])
    {
        return ContentType::Zip;
    }
    if head.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return ContentType::SevenZip;
    }
    if head.starts_with(b"Rar!\x1a\x07\x00") || head.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return ContentType::Rar;
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return ContentType::Gzip;
    }
    if head.len() >= 265 && &head[257..262] == b"ustar" {
        return ContentType::Tar;
    }
    if is_safetensors(head, file_bytes) {
        return ContentType::Safetensors;
    }
    // Pickle protocol 2+ streams begin 0x80 <proto>. Protocol 0/1
    // pickles are text-shaped and deliberately not claimed here:
    // an unrecognised stream is Unknown (HELD), never misrouted.
    if head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1]) {
        return ContentType::Pickle;
    }
    ContentType::Unknown
}

/// safetensors: first 8 bytes are the little-endian header length N;
/// the header is JSON; the file is exactly 8 + N + tensor bytes.
/// The check here is structural (length accounting + JSON opens with
/// `{` after optional whitespace) — full header validation is the
/// model gate's job, not the router's.
fn is_safetensors(head: &[u8], file_bytes: u64) -> bool {
    if head.len() < 10 || file_bytes < 10 {
        return false;
    }
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&head[..8]);
    let header_len = u64::from_le_bytes(len_bytes);
    // Header must be non-empty, JSON-plausible (bounded at 100 MB by
    // the format's own tooling), and fit inside the file.
    if header_len == 0 || header_len > 100_000_000 || 8 + header_len > file_bytes {
        return false;
    }
    let first = head[8];
    first == b'{' || first == b' ' || first == b'\n' || first == b'\t'
}

/// The extension a filename claims, lowercased, without the dot.
/// Recorded as evidence only.
pub fn claimed_extension(path: &str) -> Option<String> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let dot = base.rfind('.')?;
    if dot == 0 || dot + 1 >= base.len() {
        return None;
    }
    Some(base[dot + 1..].to_ascii_lowercase())
}

/// Does the claimed extension agree with the sniffed type? A
/// disagreement is the type-liar finding (design T1 gate fixture).
pub fn extension_agrees(path: &str, sniffed: ContentType) -> bool {
    let Some(ext) = claimed_extension(path) else {
        return true; // No claim made; nothing to disagree with.
    };
    let expected: &[&str] = match sniffed {
        ContentType::Gguf => &["gguf"],
        ContentType::Safetensors => &["safetensors"],
        ContentType::Pickle => &["pkl", "pickle", "pt", "bin", "ckpt", "pth"],
        ContentType::Zip => &[
            "zip", "apk", "jar", "whl", "nupkg", "epub", "docx", "xlsx", "pptx",
        ],
        ContentType::Tar => &["tar"],
        ContentType::Gzip => &["gz", "tgz"],
        ContentType::SevenZip => &["7z"],
        ContentType::Rar => &["rar"],
        ContentType::Unknown => return true,
    };
    expected.contains(&ext.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_content_not_name() {
        assert_eq!(sniff(b"GGUF\x03\x00", 100), ContentType::Gguf);
        assert_eq!(
            sniff(&[0x50, 0x4b, 0x03, 0x04, 0, 0], 100),
            ContentType::Zip
        );
        assert!(!extension_agrees("model.gguf", ContentType::Zip));
        assert!(!extension_agrees("pack.zip", ContentType::Gguf));
        assert!(extension_agrees("model.gguf", ContentType::Gguf));
    }

    #[test]
    fn safetensors_accounting() {
        let mut head = Vec::new();
        head.extend_from_slice(&5u64.to_le_bytes());
        head.extend_from_slice(b"{\"a\":1}   ");
        assert_eq!(sniff(&head, 8 + 5 + 10), ContentType::Safetensors);
        // Header length overrunning the file is not safetensors.
        assert_eq!(sniff(&head, 12), ContentType::Unknown);
    }

    #[test]
    fn tar_magic_at_257() {
        let mut head = vec![0u8; 300];
        head[257..262].copy_from_slice(b"ustar");
        assert_eq!(sniff(&head, 1024), ContentType::Tar);
    }
}
