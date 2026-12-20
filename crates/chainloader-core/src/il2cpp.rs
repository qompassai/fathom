//! BepInEx 6 IL2CPP package census (SPEC addendum §10, reopened Leg 1).
//!
//! Reads a BepInEx-Unity.IL2CPP package tree (the layout shipped in
//! be.733, hash-verified against the census of record) and reports the
//! bridging surface the package carries: the Doorstop proxy, the
//! CoreCLR corlib directory, the interop assemblies in `BepInEx/core`,
//! and the state of the generated `BepInEx/interop` directory.
//!
//! Like the rest of this crate it is a study/planning tool: it reads
//! files and reports. It never loads, patches or executes any assembly,
//! and it does not run the interop generator — it reports whether the
//! real bootstrap *would* generate, per the decompiled staleness rule
//! (Il2CppInteropManager.CheckIfGenerationRequired, SPEC §10.4).

use crate::doorstop::{DoorstopConfig, DoorstopError};
use std::fmt;
use std::path::{Path, PathBuf};

/// Assemblies in `BepInEx/core` that carry the IL2CPP bridging
/// mechanism (SPEC §10.3–§10.5). A package missing any of them cannot
/// run the bridging pipeline; the census names the missing ones.
pub const REQUIRED_CORE_ASSEMBLIES: &[&str] = &[
    "BepInEx.Core.dll",
    "BepInEx.Preloader.Core.dll",
    "BepInEx.Unity.Common.dll",
    "BepInEx.Unity.IL2CPP.dll",
    "Il2CppInterop.Common.dll",
    "Il2CppInterop.Generator.dll",
    "Il2CppInterop.HarmonySupport.dll",
    "Il2CppInterop.Runtime.dll",
    "Cpp2IL.Core.dll",
    "LibCpp2IL.dll",
    "AsmResolver.DotNet.dll",
    "Mono.Cecil.dll",
    "MonoMod.RuntimeDetour.dll",
    "0Harmony.dll",
];

/// Native detour backend shipped beside the core assemblies
/// (SPEC §10.6).
pub const REQUIRED_NATIVE_BACKEND: &str = "dobby.dll";

/// State of the generated interop directory, mirroring the decompiled
/// staleness rule's inputs (the hash comparison itself needs the game
/// binary, which a package census does not have).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteropState {
    /// No `BepInEx/interop` directory: generation runs on first boot.
    Absent,
    /// Interop assemblies exist but `assembly-hash.txt` does not: the
    /// bootstrap warns and regenerates unless updates are disabled.
    PresentNoHash,
    /// Interop assemblies and `assembly-hash.txt` both exist: the
    /// bootstrap regenerates only if the recomputed hash differs.
    PresentWithHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Il2cppPackage {
    /// `.doorstop_version` contents (be.733 ships `4.3.0`).
    pub doorstop_version: String,
    pub doorstop: DoorstopConfig,
    /// CoreCLR corlib directory, from the `[Il2Cpp] corlib_dir` key
    /// resolved against the package root.
    pub corlib_dir: PathBuf,
    /// Runtime version from `dotnet/.version` (be.733: `6.0.7`).
    pub corlib_version: String,
    /// Required core assemblies found present.
    pub core_present: Vec<String>,
    /// Required core assemblies missing (named refusal when non-empty
    /// for a bridging use; the census itself reports them).
    pub core_missing: Vec<String>,
    pub native_backend_present: bool,
    pub interop_state: InteropState,
}

#[derive(Debug)]
pub enum Il2cppError {
    Io(std::io::Error),
    Doorstop(DoorstopError),
    MissingProxy,
    MissingDoorstopVersion,
    NotIl2cppTarget { target: String },
    MissingIl2cppSection,
    MissingCorlib { dir: PathBuf },
    MissingCorlibVersion { dir: PathBuf },
}

impl fmt::Display for Il2cppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Il2cppError::Io(e) => write!(f, "il2cpp package io error: {e}"),
            Il2cppError::Doorstop(e) => write!(f, "il2cpp package {e}"),
            Il2cppError::MissingProxy => {
                write!(f, "il2cpp package: winhttp.dll (Doorstop proxy) is missing")
            }
            Il2cppError::MissingDoorstopVersion => {
                write!(f, "il2cpp package: .doorstop_version is missing")
            }
            Il2cppError::NotIl2cppTarget { target } => write!(
                f,
                "il2cpp package: target_assembly is {target:?}, not the IL2CPP preloader"
            ),
            Il2cppError::MissingIl2cppSection => {
                write!(
                    f,
                    "il2cpp package: doorstop_config.ini has no [Il2Cpp] coreclr_path"
                )
            }
            Il2cppError::MissingCorlib { dir } => {
                write!(
                    f,
                    "il2cpp package: corlib directory {} is missing",
                    dir.display()
                )
            }
            Il2cppError::MissingCorlibVersion { dir } => write!(
                f,
                "il2cpp package: {} has no readable .version file",
                dir.display()
            ),
        }
    }
}
impl std::error::Error for Il2cppError {}

/// Resolve a Windows-style relative path from the config dialect
/// (`dotnet\coreclr.dll`) against the package root.
fn resolve_win_path(root: &Path, value: &str) -> PathBuf {
    root.join(value.replace('\\', "/"))
}

impl Il2cppPackage {
    pub fn census(root: &Path) -> Result<Il2cppPackage, Il2cppError> {
        if !root.join("winhttp.dll").is_file() {
            return Err(Il2cppError::MissingProxy);
        }
        let version_path = root.join(".doorstop_version");
        if !version_path.is_file() {
            return Err(Il2cppError::MissingDoorstopVersion);
        }
        let doorstop_version = std::fs::read_to_string(&version_path)
            .map_err(Il2cppError::Io)?
            .trim()
            .to_string();

        let doorstop = DoorstopConfig::load(&root.join("doorstop_config.ini"))
            .map_err(Il2cppError::Doorstop)?;
        if !doorstop
            .target_assembly
            .replace('/', "\\")
            .ends_with("BepInEx.Unity.IL2CPP.dll")
        {
            return Err(Il2cppError::NotIl2cppTarget {
                target: doorstop.target_assembly.clone(),
            });
        }
        if doorstop.coreclr_path.is_empty() {
            return Err(Il2cppError::MissingIl2cppSection);
        }

        let corlib_dir = resolve_win_path(root, &doorstop.corlib_dir);
        if !corlib_dir.is_dir() || !corlib_dir.join("coreclr.dll").is_file() {
            return Err(Il2cppError::MissingCorlib { dir: corlib_dir });
        }
        let version_text = std::fs::read_to_string(corlib_dir.join(".version")).map_err(|_| {
            Il2cppError::MissingCorlibVersion {
                dir: corlib_dir.clone(),
            }
        })?;
        // `.version` is two lines: the runtime build commit, then the
        // runtime version (be.733: `6.0.7`).
        let corlib_version = version_text.lines().nth(1).unwrap_or("").trim().to_string();
        if corlib_version.is_empty() {
            return Err(Il2cppError::MissingCorlibVersion { dir: corlib_dir });
        }

        let core_dir = root.join("BepInEx").join("core");
        let mut core_present = Vec::new();
        let mut core_missing = Vec::new();
        for name in REQUIRED_CORE_ASSEMBLIES {
            if core_dir.join(name).is_file() {
                core_present.push((*name).to_string());
            } else {
                core_missing.push((*name).to_string());
            }
        }
        let native_backend_present = core_dir.join(REQUIRED_NATIVE_BACKEND).is_file();

        let interop_dir = root.join("BepInEx").join("interop");
        let interop_state = if !interop_dir.is_dir() {
            InteropState::Absent
        } else if interop_dir.join("assembly-hash.txt").is_file() {
            InteropState::PresentWithHash
        } else {
            InteropState::PresentNoHash
        };

        Ok(Il2cppPackage {
            doorstop_version,
            doorstop,
            corlib_dir,
            corlib_version,
            core_present,
            core_missing,
            native_backend_present,
            interop_state,
        })
    }

    /// Whether the bridging surface is complete: every required core
    /// assembly and the native detour backend present.
    pub fn bridging_complete(&self) -> bool {
        self.core_missing.is_empty() && self.native_backend_present
    }
}
