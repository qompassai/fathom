//! Dependency-ordered load planning, mirroring the decompiled chainloader:
//! deduplicate by GUID keeping the highest version, drop plugins whose
//! declared incompatibility is present, then a depth-first topological
//! sort (dependencies before dependents, as in `Utility.TopologicalSort`).
//! A cycle is a named refusal, never a partial plan.

use crate::manifest::PluginManifest;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// Mirrors the reference `Exception("Cyclic Dependency:\n - a\n - b")`.
    CyclicDependency {
        cycle: Vec<String>,
    },
    MissingDependency {
        plugin: String,
        dependency: String,
    },
    DependencyVersionTooLow {
        plugin: String,
        dependency: String,
        required: String,
        found: String,
    },
    Incompatible {
        plugin: String,
        conflicts_with: String,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::CyclicDependency { cycle } => {
                write!(f, "CyclicDependency: {}", cycle.join(" -> "))
            }
            PlanError::MissingDependency { plugin, dependency } => write!(
                f,
                "MissingDependency: plugin {plugin} requires {dependency}, which is not present"
            ),
            PlanError::DependencyVersionTooLow {
                plugin,
                dependency,
                required,
                found,
            } => write!(
                f,
                "DependencyVersionTooLow: plugin {plugin} requires {dependency} >= {required}, found {found}"
            ),
            PlanError::Incompatible {
                plugin,
                conflicts_with,
            } => write!(
                f,
                "Incompatible: plugin {plugin} declares an incompatibility with present plugin {conflicts_with}"
            ),
        }
    }
}
impl std::error::Error for PlanError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    /// Plugins in load order: every dependency precedes its dependents.
    pub order: Vec<PluginManifest>,
    /// GUIDs skipped because a newer version of the same GUID won.
    pub superseded: Vec<String>,
}

/// Build the load plan for a discovered plugin set.
pub fn plan(manifests: Vec<PluginManifest>) -> Result<LoadPlan, PlanError> {
    // Deduplicate by GUID, highest version wins (chainloader behaviour).
    let mut by_guid: BTreeMap<String, PluginManifest> = BTreeMap::new();
    let mut superseded = Vec::new();
    for m in manifests {
        match by_guid.get(&m.guid) {
            Some(existing) if existing.version >= m.version => {
                superseded.push(format!("{} {}", m.guid, m.version));
            }
            _ => {
                if let Some(old) = by_guid.insert(m.guid.clone(), m) {
                    superseded.push(format!("{} {}", old.guid, old.version));
                }
            }
        }
    }

    // Incompatibility: a plugin naming a present plugin is refused.
    for m in by_guid.values() {
        for bad in &m.incompatibilities {
            if by_guid.contains_key(bad) {
                return Err(PlanError::Incompatible {
                    plugin: m.guid.clone(),
                    conflicts_with: bad.clone(),
                });
            }
        }
    }

    // Hard dependency presence + minimum-version checks.
    for m in by_guid.values() {
        for dep in &m.hard_dependencies {
            match by_guid.get(&dep.guid) {
                None => {
                    return Err(PlanError::MissingDependency {
                        plugin: m.guid.clone(),
                        dependency: dep.guid.clone(),
                    });
                }
                Some(found) => {
                    if let Some(min) = &dep.minimum_version
                        && found.version < *min
                    {
                        return Err(PlanError::DependencyVersionTooLow {
                            plugin: m.guid.clone(),
                            dependency: dep.guid.clone(),
                            required: min.to_string(),
                            found: found.version.to_string(),
                        });
                    }
                }
            }
        }
    }

    // Depth-first topological sort; dependencies (hard, plus soft when
    // present) are emitted before the dependent. `state`: 1 = on the
    // current DFS stack (a revisit is a cycle), 2 = emitted.
    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    let mut order: Vec<PluginManifest> = Vec::new();
    let guids: Vec<String> = by_guid.keys().cloned().collect();
    for guid in &guids {
        visit(guid, &by_guid, &mut state, &mut order, &mut Vec::new())?;
    }
    Ok(LoadPlan { order, superseded })
}

fn visit(
    guid: &str,
    by_guid: &BTreeMap<String, PluginManifest>,
    state: &mut BTreeMap<String, u8>,
    order: &mut Vec<PluginManifest>,
    stack: &mut Vec<String>,
) -> Result<(), PlanError> {
    match state.get(guid).copied().unwrap_or(0) {
        2 => return Ok(()),
        1 => {
            let start = stack.iter().position(|g| g == guid).unwrap_or(0);
            let mut cycle: Vec<String> = stack[start..].to_vec();
            cycle.push(guid.to_string());
            return Err(PlanError::CyclicDependency { cycle });
        }
        _ => {}
    }
    let Some(manifest) = by_guid.get(guid) else {
        return Ok(()); // soft dependency on an absent plugin: no edge
    };
    state.insert(guid.to_string(), 1);
    stack.push(guid.to_string());
    let mut edges: Vec<String> = manifest
        .hard_dependencies
        .iter()
        .map(|d| d.guid.clone())
        .collect();
    for dep in &manifest.soft_dependencies {
        if by_guid.contains_key(&dep.guid) {
            edges.push(dep.guid.clone());
        }
    }
    for edge in edges {
        visit(&edge, by_guid, state, order, stack)?;
    }
    stack.pop();
    state.insert(guid.to_string(), 2);
    order.push(manifest.clone());
    Ok(())
}
