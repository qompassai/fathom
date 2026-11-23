//! Loose and archived model sets (work item W8): a directory
//! tree holding `*.model3.json`, or a zip archive. Only the
//! files a model3.json references are read (BRIEF: model files
//! only); every reference is normalized and confined before it
//! is looked up.
//!
//! The zip reader is written from PKWARE APPNOTE.TXT (end of
//! central directory, central file headers, local file headers;
//! methods 0 stored and 8 deflate; CRC-32 verified on every
//! entry read). Zip64, encrypted entries, and other methods are
//! refused by name.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fathom_core::limits::{
    CUBISM_RECOVER_JSON_BYTES_MAX, CUBISM_RECOVER_WALK_DEPTH_MAX, CUBISM_RECOVER_ZIP_ENTRIES_MAX,
    TARGET_BYTES_MAX,
};

use super::model3::{normalize, references};

/// A readable set of files addressed by '/'-joined relative paths.
pub(super) trait FileSet {
    fn paths(&self) -> &BTreeSet<String>;
    fn read(&mut self, path: &str, limit: u64) -> Result<Vec<u8>, String>;
}

/// A directory tree.
pub(super) struct DirSet {
    paths: BTreeSet<String>,
    root: PathBuf,
}

impl DirSet {
    pub(super) fn open(root: &Path) -> (DirSet, Vec<String>) {
        let mut paths = BTreeSet::new();
        let mut problems = Vec::new();
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                problems.push(format!("unreadable directory {}", dir.display()));
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_symlink() {
                    problems.push(format!("symlink skipped: {}", path.display()));
                } else if kind.is_dir() {
                    if depth < CUBISM_RECOVER_WALK_DEPTH_MAX {
                        stack.push((path, depth + 1));
                    }
                } else if kind.is_file()
                    && let Ok(rel) = path.strip_prefix(root)
                {
                    let rel: Vec<String> = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect();
                    paths.insert(rel.join("/"));
                }
            }
        }
        (
            DirSet {
                paths,
                root: root.to_path_buf(),
            },
            problems,
        )
    }
}

impl FileSet for DirSet {
    fn paths(&self) -> &BTreeSet<String> {
        &self.paths
    }
    fn read(&mut self, path: &str, limit: u64) -> Result<Vec<u8>, String> {
        if !self.paths.contains(path) {
            return Err(format!("{path} is not in the set"));
        }
        let full = self.root.join(path);
        let size = std::fs::metadata(&full).map_err(|e| e.to_string())?.len();
        if size > limit {
            return Err(format!(
                "{path} is {size} bytes, over the {limit}-byte bound"
            ));
        }
        std::fs::read(&full).map_err(|e| e.to_string())
    }
}

struct ZipEntry {
    compressed: u64,
    crc: u32,
    method: u16,
    offset: u64,
    size: u64,
}

/// A zip archive.
pub(super) struct ZipSet {
    entries: BTreeMap<String, ZipEntry>,
    file: File,
    paths: BTreeSet<String>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_range(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut out = vec![0u8; len];
    file.read_exact(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

impl ZipSet {
    pub(super) fn open(path: &Path) -> Result<(ZipSet, Vec<String>), String> {
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        let tail_len = len.min(65_557) as usize;
        let tail = read_range(&mut file, len - tail_len as u64, tail_len)?;
        let eocd = (0..tail_len.saturating_sub(21))
            .rev()
            .find(|&i| u32_at(&tail, i) == Some(0x0605_4b50))
            .ok_or("no end-of-central-directory record")?;
        let count = u16_at(&tail, eocd + 10).ok_or("EOCD truncated")?;
        let cd_size = u32_at(&tail, eocd + 12).ok_or("EOCD truncated")?;
        let cd_offset = u32_at(&tail, eocd + 16).ok_or("EOCD truncated")?;
        if count == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
            return Err("zip64 archive is not implemented".to_string());
        }
        if u64::from(cd_offset) + u64::from(cd_size) > len {
            return Err("central directory lies outside the file".to_string());
        }
        let cd = read_range(&mut file, u64::from(cd_offset), cd_size as usize)?;
        let mut entries = BTreeMap::new();
        let mut problems = Vec::new();
        let mut at = 0usize;
        for _ in 0..count {
            if entries.len() >= CUBISM_RECOVER_ZIP_ENTRIES_MAX {
                problems.push("zip entry bound reached".to_string());
                break;
            }
            if u32_at(&cd, at) != Some(0x0201_4b50) {
                return Err(format!("central header signature missing at {at}"));
            }
            let flags = u16_at(&cd, at + 8).ok_or("central header truncated")?;
            let method = u16_at(&cd, at + 10).ok_or("central header truncated")?;
            let crc = u32_at(&cd, at + 16).ok_or("central header truncated")?;
            let compressed = u32_at(&cd, at + 20).ok_or("central header truncated")?;
            let size = u32_at(&cd, at + 24).ok_or("central header truncated")?;
            let name_len = usize::from(u16_at(&cd, at + 28).ok_or("central header truncated")?);
            let extra_len = usize::from(u16_at(&cd, at + 30).ok_or("central header truncated")?);
            let comment_len = usize::from(u16_at(&cd, at + 32).ok_or("central header truncated")?);
            let offset = u32_at(&cd, at + 42).ok_or("central header truncated")?;
            let raw = cd
                .get(at + 46..at + 46 + name_len)
                .ok_or("entry name truncated")?;
            at += 46 + name_len + extra_len + comment_len;
            let Ok(name) = String::from_utf8(raw.to_vec()) else {
                problems.push("entry name is not UTF-8; skipped".to_string());
                continue;
            };
            if name.ends_with('/') {
                continue;
            }
            let Some(norm) = normalize(&name) else {
                problems.push(format!("unconfined entry name refused: {name}"));
                continue;
            };
            if flags & 1 != 0 {
                problems.push(format!("encrypted entry refused: {norm}"));
                continue;
            }
            entries.insert(
                norm,
                ZipEntry {
                    compressed: u64::from(compressed),
                    crc,
                    method,
                    offset: u64::from(offset),
                    size: u64::from(size),
                },
            );
        }
        let paths = entries.keys().cloned().collect();
        Ok((
            ZipSet {
                entries,
                file,
                paths,
            },
            problems,
        ))
    }
}

impl FileSet for ZipSet {
    fn paths(&self) -> &BTreeSet<String> {
        &self.paths
    }
    fn read(&mut self, path: &str, limit: u64) -> Result<Vec<u8>, String> {
        let entry = self
            .entries
            .get(path)
            .ok_or_else(|| format!("{path} is not in the archive"))?;
        if entry.size > limit {
            return Err(format!(
                "{path} is {} bytes, over the {limit}-byte bound",
                entry.size
            ));
        }
        let header = read_range(&mut self.file, entry.offset, 30)?;
        if u32_at(&header, 0) != Some(0x0403_4b50) {
            return Err(format!("{path}: local header signature missing"));
        }
        let name_len = u64::from(u16_at(&header, 26).ok_or("local header truncated")?);
        let extra_len = u64::from(u16_at(&header, 28).ok_or("local header truncated")?);
        let stored = read_range(
            &mut self.file,
            entry.offset + 30 + name_len + extra_len,
            usize::try_from(entry.compressed).map_err(|_| "entry too large")?,
        )?;
        let data = match entry.method {
            0 => stored,
            8 => {
                let mut out = Vec::with_capacity(entry.size as usize);
                flate2::read::DeflateDecoder::new(stored.as_slice())
                    .take(entry.size + 1)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("{path}: inflate failed: {e}"))?;
                out
            }
            other => {
                return Err(format!(
                    "{path}: compression method {other} is not implemented"
                ));
            }
        };
        if data.len() as u64 != entry.size {
            return Err(format!(
                "{path}: inflated {} bytes, header declares {}",
                data.len(),
                entry.size
            ));
        }
        let mut crc = flate2::Crc::new();
        crc.update(&data);
        if crc.sum() != entry.crc {
            return Err(format!("{path}: CRC-32 mismatch"));
        }
        Ok(data)
    }
}

/// One loose model set read out of a FileSet.
pub(super) struct LooseModel {
    /// (path relative to the model3.json's directory, bytes)
    pub(super) files: Vec<(String, Vec<u8>)>,
    pub(super) model3: Vec<u8>,
    pub(super) model3_name: String,
    pub(super) problems: Vec<String>,
    pub(super) source_path: String,
    pub(super) stem: String,
}

/// Read every model3.json in the set and the files it names.
pub(super) fn read_models(set: &mut dyn FileSet) -> Vec<LooseModel> {
    let model3s: Vec<String> = set
        .paths()
        .iter()
        .filter(|p| p.to_ascii_lowercase().ends_with(".model3.json"))
        .cloned()
        .collect();
    let mut out = Vec::new();
    for model3_path in model3s {
        let (dir, file_name) = match model3_path.rsplit_once('/') {
            Some((dir, name)) => (dir.to_string(), name.to_string()),
            None => (String::new(), model3_path.clone()),
        };
        let stem = file_name[..file_name.len() - ".model3.json".len()].to_string();
        let mut model = LooseModel {
            files: Vec::new(),
            model3: Vec::new(),
            model3_name: file_name,
            problems: Vec::new(),
            source_path: model3_path.clone(),
            stem,
        };
        match set.read(&model3_path, CUBISM_RECOVER_JSON_BYTES_MAX) {
            Ok(bytes) => model.model3 = bytes,
            Err(error) => {
                model.problems.push(error);
                out.push(model);
                continue;
            }
        }
        let doc = super::parse_json(&model.model3);
        let refs = match doc.as_ref().map_err(String::clone).and_then(references) {
            Ok(refs) => refs,
            Err(error) => {
                model.problems.push(format!("model3.json: {error}"));
                out.push(model);
                continue;
            }
        };
        let mut seen = BTreeSet::new();
        for reference in refs {
            let Some(rel) = normalize(&reference.path) else {
                model
                    .problems
                    .push(format!("unconfined reference {}", reference.path));
                continue;
            };
            if !seen.insert(rel.clone()) {
                continue;
            }
            let full = if dir.is_empty() {
                rel.clone()
            } else {
                format!("{dir}/{rel}")
            };
            if !set.paths().contains(&full) {
                continue; // the closure gate reports it as missing
            }
            match set.read(&full, TARGET_BYTES_MAX) {
                Ok(bytes) => model.files.push((rel, bytes)),
                Err(error) => model.problems.push(error),
            }
        }
        out.push(model);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-cubism-loose-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a zip with the given (name, data, deflate) entries.
    fn write_zip(path: &Path, entries: &[(&str, &[u8], bool)]) {
        let mut body = Vec::new();
        let mut central = Vec::new();
        for (name, data, deflate) in entries {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let stored = if *deflate {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let offset = body.len() as u32;
            let method: u16 = if *deflate { 8 } else { 0 };
            body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            body.extend_from_slice(&[20, 0, 0, 0]);
            body.extend_from_slice(&method.to_le_bytes());
            body.extend_from_slice(&[0; 4]);
            body.extend_from_slice(&crc.sum().to_le_bytes());
            body.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(&(name.len() as u16).to_le_bytes());
            body.extend_from_slice(&0u16.to_le_bytes());
            body.extend_from_slice(name.as_bytes());
            body.extend_from_slice(&stored);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 4]);
            central.extend_from_slice(&crc.sum().to_le_bytes());
            central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let mut out = body.clone();
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        std::fs::write(path, out).unwrap();
    }

    const MODEL3: &[u8] =
        br#"{"Version":3,"FileReferences":{"Moc":"m.moc3","Textures":["m.1024/texture_00.png"]}}"#;

    #[test]
    fn validation_zip_models_read_with_referenced_files_only() {
        let dir = scratch("zip");
        let zip = dir.join("a.zip");
        write_zip(
            &zip,
            &[
                ("game/live2d/m.model3.json", MODEL3, true),
                ("game/live2d/m.moc3", b"MOC3\x05\x00\x00\x00rest", false),
                ("game/live2d/m.1024/texture_00.png", b"png", true),
                ("game/other/save.dat", b"unrelated", true),
            ],
        );
        let (mut set, problems) = ZipSet::open(&zip).unwrap();
        assert!(problems.is_empty());
        let models = read_models(&mut set);
        assert_eq!(models.len(), 1);
        let names: Vec<&str> = models[0].files.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(names, vec!["m.moc3", "m.1024/texture_00.png"]);
        assert_eq!(models[0].stem, "m");
    }

    #[test]
    fn validation_dir_models_read() {
        let dir = scratch("dir");
        std::fs::create_dir_all(dir.join("x/m.1024")).unwrap();
        std::fs::write(dir.join("x/m.model3.json"), MODEL3).unwrap();
        std::fs::write(dir.join("x/m.moc3"), b"MOC3\x05").unwrap();
        let (mut set, _) = DirSet::open(&dir);
        let models = read_models(&mut set);
        assert_eq!(models[0].files.len(), 1); // texture absent: closure reports it
    }

    #[test]
    fn adversarial_zip_slip_and_crc_mismatch_refused() {
        let dir = scratch("slip");
        let zip = dir.join("b.zip");
        write_zip(
            &zip,
            &[
                ("../../etc/evil.model3.json", MODEL3, false),
                ("ok.moc3", b"MOC3", false),
            ],
        );
        let (set, problems) = ZipSet::open(&zip).unwrap();
        assert_eq!(problems.len(), 1);
        assert!(!set.paths().iter().any(|p| p.contains("evil")));
        // Corrupt the stored byte of ok.moc3: CRC must fail.
        let mut bytes = std::fs::read(&zip).unwrap();
        let at = bytes.windows(4).position(|w| w == b"MOC3").unwrap();
        bytes[at] = b'X';
        std::fs::write(&zip, &bytes).unwrap();
        let (mut set, _) = ZipSet::open(&zip).unwrap();
        assert!(set.read("ok.moc3", 1024).unwrap_err().contains("CRC"));
    }

    #[test]
    fn adversarial_zip64_and_garbage_refused() {
        let dir = scratch("z64");
        let path = dir.join("c.zip");
        let mut eocd = 0x0605_4b50u32.to_le_bytes().to_vec();
        eocd.extend_from_slice(&[0; 4]);
        eocd.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        eocd.extend_from_slice(&[0xFF; 8]);
        eocd.extend_from_slice(&[0; 2]);
        std::fs::write(&path, &eocd).unwrap();
        assert!(
            ZipSet::open(&path)
                .err()
                .is_some_and(|e| e.contains("zip64"))
        );
        std::fs::write(&path, b"not a zip at all").unwrap();
        assert!(ZipSet::open(&path).is_err());
    }

    #[test]
    fn adversarial_unconfined_model3_reference_recorded() {
        let dir = scratch("esc");
        std::fs::write(
            dir.join("m.model3.json"),
            br#"{"Version":3,"FileReferences":{"Moc":"../../m.moc3","Textures":[]}}"#,
        )
        .unwrap();
        let (mut set, _) = DirSet::open(&dir);
        let models = read_models(&mut set);
        assert!(models[0].problems.iter().any(|p| p.contains("unconfined")));
        assert!(models[0].files.is_empty());
    }
}
