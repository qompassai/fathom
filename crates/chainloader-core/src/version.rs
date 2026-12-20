//! Dotted-numeric version, mirroring System.Version comparison semantics
//! closely enough for plugin minimum-version checks: missing components
//! compare as 0 (`1.2` == `1.2.0`).

use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, Eq)]
pub struct Version {
    parts: Vec<u64>,
}

impl Version {
    pub fn parse(raw: &str) -> Option<Version> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for piece in raw.split('.') {
            parts.push(piece.parse::<u64>().ok()?);
            if parts.len() > 4 {
                return None;
            }
        }
        Some(Version { parts })
    }

    pub fn zero() -> Version {
        Version { parts: vec![0] }
    }

    fn normalized(&self) -> [u64; 4] {
        let mut out = [0u64; 4];
        for (i, p) in self.parts.iter().enumerate() {
            out[i] = *p;
        }
        out
    }
}

impl std::hash::Hash for Version {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Hash the normalized form, matching `eq`/`cmp`:
        // `1.2` == `1.2.0` must hash alike (the derived
        // Hash over raw `parts` contradicted the manual
        // PartialEq — clippy::derived_hash_with_manual_eq,
        // cured at the fathom fold, 2026-12-19).
        self.normalized().hash(state);
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.normalized() == other.normalized()
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.normalized().cmp(&other.normalized())
    }
}
impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined: Vec<String> = self.parts.iter().map(u64::to_string).collect();
        write!(f, "{}", joined.join("."))
    }
}
