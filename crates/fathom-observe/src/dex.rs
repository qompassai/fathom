//! Bounded DEX string-pool census (F2 Layer B, G0-RECORD §5).
//!
//! The zip surface cannot separate the shell stacks: Tauri,
//! Godot, Compose/Kotlin, and the framework shims all present
//! as "one dex + one app .so". This reader parses only the
//! DEX header and the string_ids table — the same
//! bounded-reader class as the AXML parser in `android.rs`;
//! no class, method, or code decoding — and censuses the
//! string pool against a table of framework class-prefix
//! markers. Strings are read as data, never executed.

use fathom_core::error::{ErrorCode, FathomError};

/// Strings accepted from one DEX file's pool.
const STRINGS_PER_FILE_MAX: u32 = 200_000;
/// Strings accepted across all DEX files in one APK.
const STRINGS_TOTAL_MAX: usize = 400_000;
/// Bytes of one string scanned for marker substrings. Class
/// descriptors carrying the markers are short; the cap keeps
/// a hostile pool from turning the census into a full read of
/// every string's bytes.
const STRING_SCAN_BYTES_MAX: usize = 1_024;
/// Example strings retained per marker.
const EXAMPLES_PER_MARKER_MAX: usize = 4;

/// (marker id, substrings that evidence it). A string counts
/// once per marker however many of its substrings match.
const MARKERS: &[(&str, &[&str])] = &[
    ("compose", &["androidx/compose/"]),
    ("cordova", &["org/apache/cordova"]),
    ("dotnet", &["mono/android", "xamarin"]),
    ("flutter", &["io/flutter/"]),
    ("godot", &["org/godotengine/godot"]),
    ("kotlin", &["Lkotlin/", "kotlin/"]),
    ("react_native", &["com/facebook/react"]),
    ("tauri", &["app/tauri", "TauriActivity", "WryActivity"]),
    ("unity", &["com/unity3d/player"]),
];

/// One marker's census row.
#[derive(Debug, Default)]
pub(crate) struct DexMarkerHit {
    pub marker: &'static str,
    pub count: usize,
    pub examples: Vec<String>,
}

/// The accumulated string-pool census over an APK's DEX files.
#[derive(Debug, Default)]
pub(crate) struct DexCensus {
    pub files_examined: usize,
    pub strings_examined: usize,
    pub hits: Vec<DexMarkerHit>,
    pub truncated: bool,
}

impl DexCensus {
    /// The hit row for one marker id, if it matched at all.
    pub(crate) fn hit(&self, marker: &str) -> Option<&DexMarkerHit> {
        self.hits.iter().find(|hit| hit.marker == marker)
    }
}

fn malformed(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into())
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, FathomError> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| malformed(format!("DEX read past end of data at {offset}")))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read one DEX file's string pool into `census`. A malformed
/// header or string table is a typed error; the caller records
/// it as an unknown rather than letting one bad DEX void the
/// whole APK census.
pub(crate) fn census_dex(bytes: &[u8], census: &mut DexCensus) -> Result<(), FathomError> {
    if bytes.len() < 112 || &bytes[0..4] != b"dex\n" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "not a DEX file (missing dex\\n magic)",
        ));
    }
    let string_count = u32_at(bytes, 56)?;
    if string_count > STRINGS_PER_FILE_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("DEX string pool count exceeds the bound of {STRINGS_PER_FILE_MAX}"),
        ));
    }
    let ids_offset = u32_at(bytes, 60)? as usize;
    census.files_examined += 1;
    for index in 0..string_count as usize {
        if census.strings_examined >= STRINGS_TOTAL_MAX {
            census.truncated = true;
            return Ok(());
        }
        let string_offset = u32_at(bytes, ids_offset + index * 4)? as usize;
        let value = read_dex_string(bytes, string_offset)?;
        census.strings_examined += 1;
        for &(marker, substrings) in MARKERS {
            if substrings.iter().any(|needle| value.contains(*needle)) {
                let hit = match census.hits.iter_mut().find(|hit| hit.marker == marker) {
                    Some(hit) => hit,
                    None => {
                        census.hits.push(DexMarkerHit {
                            marker,
                            count: 0,
                            examples: Vec::new(),
                        });
                        census.hits.last_mut().expect("just pushed")
                    }
                };
                hit.count += 1;
                if hit.examples.len() < EXAMPLES_PER_MARKER_MAX && !hit.examples.contains(&value) {
                    hit.examples.push(value.clone());
                }
            }
        }
    }
    Ok(())
}

/// Read one MUTF-8 string at `offset`: a uleb128 UTF-16 length
/// (skipped — the byte scan is NUL-driven), then bytes to the
/// NUL terminator, scanned only up to the marker cap.
fn read_dex_string(data: &[u8], offset: usize) -> Result<String, FathomError> {
    let mut probe = offset;
    loop {
        let byte = *data
            .get(probe)
            .ok_or_else(|| malformed("DEX string length runs past end of data"))?;
        probe += 1;
        if byte & 0x80 == 0 {
            break;
        }
        if probe - offset > 5 {
            return Err(malformed("DEX string uleb128 length exceeds 5 bytes"));
        }
    }
    let end_limit = (probe + STRING_SCAN_BYTES_MAX).min(data.len());
    let mut end = probe;
    while end < end_limit && data[end] != 0 {
        end += 1;
    }
    Ok(String::from_utf8_lossy(&data[probe..end]).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal DEX: 112-byte header + string_ids table
    /// + string data (uleb128 length + bytes + NUL).
    fn build_dex(strings: &[&str]) -> Vec<u8> {
        let mut data = vec![0_u8; 112];
        data[0..4].copy_from_slice(b"dex\n");
        let ids_offset = 112_usize;
        let data_start = ids_offset + 4 * strings.len();
        let mut ids = Vec::new();
        let mut body = Vec::new();
        for string in strings {
            ids.extend_from_slice(&((data_start + body.len()) as u32).to_le_bytes());
            // uleb128 char count (fixture strings are ASCII, < 128).
            body.push(string.len() as u8);
            body.extend_from_slice(string.as_bytes());
            body.push(0);
        }
        data.extend_from_slice(&ids);
        data.extend_from_slice(&body);
        data[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        data[60..64].copy_from_slice(&(ids_offset as u32).to_le_bytes());
        data
    }

    #[test]
    fn validation_dex_markers_census() {
        let dex = build_dex(&[
            "Lorg/godotengine/godot/Godot;",
            "Lorg/godotengine/godot/plugin/GodotPlugin;",
            "Landroid/app/Activity;",
            "Lkotlin/Unit;",
        ]);
        let mut census = DexCensus::default();
        census_dex(&dex, &mut census).unwrap();
        assert_eq!(census.files_examined, 1);
        assert_eq!(census.strings_examined, 4);
        assert_eq!(census.hit("godot").unwrap().count, 2);
        assert_eq!(census.hit("kotlin").unwrap().count, 1);
        assert!(census.hit("tauri").is_none());
        assert!(!census.truncated);
    }

    #[test]
    fn validation_tauri_wry_marker() {
        let dex = build_dex(&["Lapp/tauri/plugin/Plugin;", "WryActivity"]);
        let mut census = DexCensus::default();
        census_dex(&dex, &mut census).unwrap();
        assert_eq!(census.hit("tauri").unwrap().count, 2);
    }

    #[test]
    fn adversarial_not_a_dex_is_unsupported() {
        let mut census = DexCensus::default();
        assert_eq!(
            census_dex(b"PK\x03\x04 not a dex", &mut census)
                .unwrap_err()
                .code,
            ErrorCode::UnsupportedTarget
        );
    }

    #[test]
    fn adversarial_truncated_string_table_is_typed() {
        let mut dex = build_dex(&["Lkotlin/Unit;"]);
        dex.truncate(114);
        let mut census = DexCensus::default();
        assert!(census_dex(&dex, &mut census).is_err());
    }
}
