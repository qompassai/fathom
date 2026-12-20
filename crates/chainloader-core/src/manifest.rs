//! Estate plugin manifest: the clean-room replacement for BepInEx's
//! attribute-carried metadata (`[BepInPlugin]` GUID/Name/Version,
//! `[BepInDependency]`, `[BepInIncompatibility]` — SPEC.md §4).
//!
//! A plugin is a directory under `plugins/` carrying `plugin.manifest`:
//!
//! ```ini
//! [plugin]
//! guid = com.example.foo
//! name = Foo
//! version = 1.2.0
//!
//! [dependencies]
//! com.example.bar = 1.0.0        # hard dependency, minimum version
//! com.example.baz =              # hard dependency, any version
//!
//! [soft-dependencies]
//! com.example.maybe =            # orders load if present, never required
//!
//! [incompatibilities]
//! com.example.bad =
//! ```

use crate::ini::{Ini, IniError};
use crate::version::Version;
use std::fmt;
use std::path::{Path, PathBuf};

pub const MANIFEST_FILE: &str = "plugin.manifest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub guid: String,
    pub minimum_version: Option<Version>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub guid: String,
    pub name: String,
    pub version: Version,
    pub hard_dependencies: Vec<Dependency>,
    pub soft_dependencies: Vec<Dependency>,
    pub incompatibilities: Vec<String>,
    /// Directory the manifest was discovered in.
    pub location: PathBuf,
}

#[derive(Debug)]
pub enum ManifestError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Parse {
        path: PathBuf,
        source: IniError,
    },
    MissingField {
        path: PathBuf,
        field: &'static str,
    },
    BadVersion {
        path: PathBuf,
        value: String,
    },
    BadGuid {
        path: PathBuf,
        guid: String,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Io { path, source } => {
                write!(f, "manifest io error at {}: {source}", path.display())
            }
            ManifestError::Parse { path, source } => {
                write!(f, "manifest {}: {source}", path.display())
            }
            ManifestError::MissingField { path, field } => write!(
                f,
                "manifest {}: [plugin] field {field} is missing or empty",
                path.display()
            ),
            ManifestError::BadVersion { path, value } => write!(
                f,
                "manifest {}: version {value:?} is not a dotted-numeric version",
                path.display()
            ),
            ManifestError::BadGuid { path, guid } => write!(
                f,
                "manifest {}: guid {guid:?} is illegal (allowed: ASCII letters, digits, '.', '_', '-')",
                path.display()
            ),
        }
    }
}
impl std::error::Error for ManifestError {}

/// The chainloader's GUID rule, from the decompiled `allowedGuidRegex`:
/// `^[a-zA-Z0-9\._\-]+$`.
pub fn guid_is_legal(guid: &str) -> bool {
    !guid.is_empty()
        && guid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
}

fn dep_list(ini: &Ini, section: &str, path: &Path) -> Result<Vec<Dependency>, ManifestError> {
    let mut out = Vec::new();
    if let Some(entries) = ini.section(section) {
        for (guid, min) in entries {
            if !guid_is_legal(guid) {
                return Err(ManifestError::BadGuid {
                    path: path.to_path_buf(),
                    guid: guid.clone(),
                });
            }
            let minimum_version = if min.trim().is_empty() {
                None
            } else {
                Some(
                    Version::parse(min).ok_or_else(|| ManifestError::BadVersion {
                        path: path.to_path_buf(),
                        value: min.clone(),
                    })?,
                )
            };
            out.push(Dependency {
                guid: guid.clone(),
                minimum_version,
            });
        }
    }
    Ok(out)
}

impl PluginManifest {
    pub fn load(manifest_path: &Path) -> Result<PluginManifest, ManifestError> {
        let text = std::fs::read_to_string(manifest_path).map_err(|e| ManifestError::Io {
            path: manifest_path.to_path_buf(),
            source: e,
        })?;
        let ini = Ini::parse(&text).map_err(|e| ManifestError::Parse {
            path: manifest_path.to_path_buf(),
            source: e,
        })?;
        let field = |name: &'static str| -> Result<String, ManifestError> {
            match ini.get("plugin", name) {
                Some(v) if !v.is_empty() => Ok(v.to_string()),
                _ => Err(ManifestError::MissingField {
                    path: manifest_path.to_path_buf(),
                    field: name,
                }),
            }
        };
        let guid = field("guid")?;
        if !guid_is_legal(&guid) {
            return Err(ManifestError::BadGuid {
                path: manifest_path.to_path_buf(),
                guid,
            });
        }
        let version_raw = field("version")?;
        let version = Version::parse(&version_raw).ok_or_else(|| ManifestError::BadVersion {
            path: manifest_path.to_path_buf(),
            value: version_raw,
        })?;
        let incompatibilities = match ini.section("incompatibilities") {
            None => Vec::new(),
            Some(entries) => entries.keys().cloned().collect(),
        };
        Ok(PluginManifest {
            guid,
            name: field("name")?,
            version,
            hard_dependencies: dep_list(&ini, "dependencies", manifest_path)?,
            soft_dependencies: dep_list(&ini, "soft-dependencies", manifest_path)?,
            incompatibilities,
            location: manifest_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default(),
        })
    }
}

/// Discover every plugin under `plugins_dir`: any directory at any depth
/// carrying a `plugin.manifest`. Bounded walk (max 64 directory entries
/// per level, depth 8) — a study tool must not chase a hostile tree.
pub fn discover(plugins_dir: &Path) -> Result<Vec<PluginManifest>, ManifestError> {
    let mut found = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(plugins_dir.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 8 {
            continue;
        }
        let manifest = dir.join(MANIFEST_FILE);
        if manifest.is_file() {
            found.push(PluginManifest::load(&manifest)?);
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if dir == plugins_dir => {
                return Err(ManifestError::Io {
                    path: dir,
                    source: e,
                });
            }
            Err(_) => continue,
        };
        let mut count = 0usize;
        for entry in entries.flatten() {
            count += 1;
            if count > 64 {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                stack.push((path, depth + 1));
            }
        }
    }
    found.sort_by(|a, b| a.guid.cmp(&b.guid).then(a.version.cmp(&b.version)));
    Ok(found)
}
