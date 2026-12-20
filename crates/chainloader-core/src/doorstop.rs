//! Doorstop configuration (`doorstop_config.ini` at the game root).
//! Field set and defaults are the ones evidenced by the surviving
//! Doorstop 4.4.0 config file (see SPEC.md §1).

use crate::ini::{Ini, IniError, parse_bool};
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorstopConfig {
    pub enabled: bool,
    /// Assembly Doorstop loads and whose `Doorstop.Entrypoint.Start()`
    /// it invokes. In the reference install: `BepInEx\core\BepInEx.Preloader.dll`.
    pub target_assembly: String,
    pub redirect_output_log: bool,
    pub boot_config_override: String,
    pub ignore_disable_switch: bool,
    // [UnityMono]
    pub dll_search_path_override: String,
    pub debug_enabled: bool,
    pub debug_address: String,
    pub debug_suspend: bool,
    /// be.733 dialect addition in [UnityMono] (SPEC addendum §10.1):
    /// whether the Mono debug server starts with the runtime. The
    /// IL2CPP package ships it (unused on the CoreCLR path) as `true`.
    pub debug_start_server: bool,
    // [Il2Cpp] — BepInEx 6 / Doorstop for IL2CPP (SPEC addendum §10.1).
    /// Path to the CoreCLR runtime library Doorstop hosts in the game
    /// process (be.733: `dotnet\coreclr.dll`). Empty when the config
    /// carries no [Il2Cpp] section (a Mono package).
    pub coreclr_path: String,
    /// Directory holding the managed core libraries for CoreCLR
    /// (be.733: `dotnet`).
    pub corlib_dir: String,
}

#[derive(Debug)]
pub enum DoorstopError {
    Io(std::io::Error),
    Parse(IniError),
    MissingTargetAssembly,
    BadBool { key: &'static str, value: String },
}

impl fmt::Display for DoorstopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DoorstopError::Io(e) => write!(f, "doorstop config io error: {e}"),
            DoorstopError::Parse(e) => write!(f, "doorstop config {e}"),
            DoorstopError::MissingTargetAssembly => {
                write!(
                    f,
                    "doorstop config: [General] target_assembly is missing or empty"
                )
            }
            DoorstopError::BadBool { key, value } => {
                write!(
                    f,
                    "doorstop config: key {key} has non-boolean value {value:?}"
                )
            }
        }
    }
}
impl std::error::Error for DoorstopError {}

fn bool_or(
    ini: &Ini,
    section: &str,
    key: &'static str,
    default: bool,
) -> Result<bool, DoorstopError> {
    match ini.get(section, key) {
        None => Ok(default),
        Some(v) => parse_bool(v).ok_or_else(|| DoorstopError::BadBool {
            key,
            value: v.to_string(),
        }),
    }
}

impl DoorstopConfig {
    pub fn from_ini(ini: &Ini) -> Result<DoorstopConfig, DoorstopError> {
        let target = ini
            .get("General", "target_assembly")
            .unwrap_or("")
            .to_string();
        if target.is_empty() {
            return Err(DoorstopError::MissingTargetAssembly);
        }
        Ok(DoorstopConfig {
            enabled: bool_or(ini, "General", "enabled", true)?,
            target_assembly: target,
            redirect_output_log: bool_or(ini, "General", "redirect_output_log", false)?,
            boot_config_override: ini
                .get("General", "boot_config_override")
                .unwrap_or("")
                .to_string(),
            ignore_disable_switch: bool_or(ini, "General", "ignore_disable_switch", false)?,
            dll_search_path_override: ini
                .get("UnityMono", "dll_search_path_override")
                .unwrap_or("")
                .to_string(),
            debug_enabled: bool_or(ini, "UnityMono", "debug_enabled", false)?,
            debug_address: ini
                .get("UnityMono", "debug_address")
                .unwrap_or("127.0.0.1:10000")
                .to_string(),
            debug_suspend: bool_or(ini, "UnityMono", "debug_suspend", false)?,
            debug_start_server: bool_or(ini, "UnityMono", "debug_start_server", false)?,
            coreclr_path: ini.get("Il2Cpp", "coreclr_path").unwrap_or("").to_string(),
            corlib_dir: ini
                .get("Il2Cpp", "corlib_dir")
                .unwrap_or("dotnet")
                .to_string(),
        })
    }

    pub fn load(path: &Path) -> Result<DoorstopConfig, DoorstopError> {
        let text = std::fs::read_to_string(path).map_err(DoorstopError::Io)?;
        let ini = Ini::parse(&text).map_err(DoorstopError::Parse)?;
        DoorstopConfig::from_ini(&ini)
    }
}
