//! BepInEx-style configuration binding.
//!
//! Semantics mirrored from the decompiled `ConfigFile.Bind` (SPEC.md §5):
//! a binding is (section, key, default). If the file carries a parseable
//! value for the definition it wins; a missing or unparseable value falls
//! back to the default. Entries present in the file but never bound are
//! "orphaned" and reported, mirroring `ConfigFile.OrphanedEntries`.

use crate::ini::{Ini, IniError, parse_bool, parse_list};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConfigDefinition {
    pub section: String,
    pub key: String,
}

impl ConfigDefinition {
    pub fn new(section: &str, key: &str) -> ConfigDefinition {
        ConfigDefinition {
            section: section.to_string(),
            key: key.to_string(),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    Parse(IniError),
    BadValue {
        definition: ConfigDefinition,
        value: String,
        expected: &'static str,
    },
    NotAcceptable {
        definition: ConfigDefinition,
        value: String,
        acceptable: Vec<String>,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "config io error: {e}"),
            ConfigError::Parse(e) => write!(f, "config {e}"),
            ConfigError::BadValue {
                definition,
                value,
                expected,
            } => write!(
                f,
                "config [{}/{}]: value {value:?} is not a valid {expected}",
                definition.section, definition.key
            ),
            ConfigError::NotAcceptable {
                definition,
                value,
                acceptable,
            } => write!(
                f,
                "config [{}/{}]: value {value:?} not in acceptable values {acceptable:?}",
                definition.section, definition.key
            ),
        }
    }
}
impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Default)]
pub struct ConfigFile {
    ini: Ini,
    bound: BTreeMap<ConfigDefinition, String>,
}

impl ConfigFile {
    pub fn from_ini(ini: Ini) -> ConfigFile {
        ConfigFile {
            ini,
            bound: BTreeMap::new(),
        }
    }

    pub fn load(path: &Path) -> Result<ConfigFile, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(ConfigError::Io)?;
        let ini = Ini::parse(&text).map_err(ConfigError::Parse)?;
        Ok(ConfigFile::from_ini(ini))
    }

    fn raw(&self, def: &ConfigDefinition) -> Option<String> {
        self.ini.get(&def.section, &def.key).map(str::to_string)
    }

    fn mark_bound(&mut self, def: &ConfigDefinition, value: &str) {
        self.bound.insert(def.clone(), value.to_string());
    }

    /// Bind a string setting; file value or default.
    pub fn bind_string(
        &mut self,
        section: &str,
        key: &str,
        default: &str,
    ) -> Result<String, ConfigError> {
        let def = ConfigDefinition::new(section, key);
        match self.raw(&def) {
            Some(v) => {
                self.mark_bound(&def, &v);
                Ok(v)
            }
            None => Ok(default.to_string()),
        }
    }

    /// Bind a string setting constrained to an acceptable-value list
    /// (the `Acceptable values:` lines in BepInEx.cfg).
    pub fn bind_enum(
        &mut self,
        section: &str,
        key: &str,
        default: &str,
        acceptable: &[&str],
    ) -> Result<String, ConfigError> {
        let def = ConfigDefinition::new(section, key);
        match self.raw(&def) {
            None => Ok(default.to_string()),
            Some(v) if acceptable.iter().any(|a| a.eq_ignore_ascii_case(&v)) => {
                self.mark_bound(&def, &v);
                Ok(v)
            }
            Some(v) => Err(ConfigError::NotAcceptable {
                definition: def,
                value: v,
                acceptable: acceptable.iter().map(|s| s.to_string()).collect(),
            }),
        }
    }

    pub fn bind_bool(
        &mut self,
        section: &str,
        key: &str,
        default: bool,
    ) -> Result<bool, ConfigError> {
        let def = ConfigDefinition::new(section, key);
        match self.raw(&def) {
            None => Ok(default),
            Some(v) => {
                let parsed = parse_bool(&v).ok_or_else(|| ConfigError::BadValue {
                    definition: def.clone(),
                    value: v.clone(),
                    expected: "Boolean",
                })?;
                self.mark_bound(&def, &v);
                Ok(parsed)
            }
        }
    }

    pub fn bind_i64(&mut self, section: &str, key: &str, default: i64) -> Result<i64, ConfigError> {
        let def = ConfigDefinition::new(section, key);
        match self.raw(&def) {
            None => Ok(default),
            Some(v) => {
                let parsed = v.trim().parse::<i64>().map_err(|_| ConfigError::BadValue {
                    definition: def.clone(),
                    value: v.clone(),
                    expected: "integer",
                })?;
                self.mark_bound(&def, &v);
                Ok(parsed)
            }
        }
    }

    /// Bind a comma-separated list setting (e.g. `LogLevels`, `LogChannels`).
    pub fn bind_list(
        &mut self,
        section: &str,
        key: &str,
        default: &[&str],
    ) -> Result<Vec<String>, ConfigError> {
        let def = ConfigDefinition::new(section, key);
        match self.raw(&def) {
            None => Ok(default.iter().map(|s| s.to_string()).collect()),
            Some(v) => {
                self.mark_bound(&def, &v);
                Ok(parse_list(&v))
            }
        }
    }

    /// Entries present in the file that no binding has claimed, in file
    /// order by (section, key). Mirrors `OrphanedEntries`.
    pub fn orphaned_entries(&self) -> Vec<ConfigDefinition> {
        let mut out = Vec::new();
        for section in self.ini.section_names() {
            if let Some(entries) = self.ini.section(section) {
                for key in entries.keys() {
                    let def = ConfigDefinition::new(section, key);
                    if !self.bound.contains_key(&def) {
                        out.push(def);
                    }
                }
            }
        }
        out
    }
}
