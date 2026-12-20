//! Configuration: budgets, tool paths, state locations.
//!
//! Resolution order: explicit flags > environment
//! (`FATHOM_INTAKE_*`) > config file > built-in defaults. The
//! config file is a flat `key = value` text file at
//! `$XDG_CONFIG_HOME/fathom-intake/config.toml` (the `.toml`
//! extension is the estate convention; the parser is deliberately
//! a flat subset — a screening tool's config is a handful of
//! scalars, not a document tree).
//!
//! XDG by default, rootless: state (run records, quarantine) lives
//! under `$XDG_DATA_HOME/fathom-intake/`, falling back to
//! `~/.local/share/corpus-screen/`.

use std::path::PathBuf;

/// Default memory bound per sandbox invocation, bytes (4 GiB).
pub const SANDBOX_MEMORY_BYTES_DEFAULT: u64 = 4 * 1024 * 1024 * 1024;

/// Hard ceiling on the sandbox memory bound, bytes (16 GiB). A
/// declared `sandbox_memory_bytes` above this is refused at config
/// load and again at run start: the parameter widens the envelope,
/// it does not remove it. Sizing: the reference host carries
/// 62 GiB of RAM, so one invocation at the ceiling holds about a
/// quarter of the host (MemorySwapMax=0 makes the bound a hard RSS
/// cap); the archive-level byte budgets refuse pathological
/// containers on their own axes before memory binds. A single
/// opener invocation legitimately needing more than this is a
/// different tool shape (streaming or split extraction), not a
/// bigger cgroup (extract-memory cure, 2026-12-11).
pub const SANDBOX_MEMORY_BYTES_MAX: u64 = 16 * 1024 * 1024 * 1024;

/// Hard bounds for one screening run. Every bound is whole-item:
/// crossing one refuses the item whole with a verdict, never a
/// truncation (design §4.4, intake doctrine 5).
#[derive(Debug, Clone)]
pub struct Budgets {
    /// Max items in one declaration.
    pub items_max: u64,
    /// Max bytes for one item file.
    pub item_bytes_max: u64,
    /// Max members in one archive (per level).
    pub members_max: u64,
    /// Max total uncompressed bytes an archive claims (per level).
    pub archive_uncompressed_bytes_max: u64,
    /// Max expansion ratio (uncompressed / compressed) per archive.
    pub expansion_ratio_max: u64,
    /// Max total extracted bytes per item across all levels.
    pub extracted_bytes_max: u64,
    /// Max archive nesting depth (the item itself is level 0).
    pub depth_max: u32,
    /// Wall-clock bound per sandbox invocation, seconds.
    pub sandbox_wall_seconds: u64,
    /// Memory bound per sandbox invocation, bytes.
    pub sandbox_memory_bytes: u64,
    /// Whether `sandbox_memory_bytes` was explicitly declared
    /// (config file or environment) rather than left at the
    /// default. Named in the run record as the value's source.
    pub sandbox_memory_declared: bool,
    /// CPU quota per sandbox invocation, percent (100 = one core).
    pub sandbox_cpu_percent: u32,
    /// Max tasks (processes/threads) per sandbox invocation.
    pub sandbox_tasks_max: u32,
}

impl Default for Budgets {
    fn default() -> Self {
        Budgets {
            items_max: 10_000,
            item_bytes_max: 16 * 1024 * 1024 * 1024,
            members_max: 200_000,
            archive_uncompressed_bytes_max: 64 * 1024 * 1024 * 1024,
            expansion_ratio_max: 100,
            extracted_bytes_max: 32 * 1024 * 1024 * 1024,
            depth_max: 3,
            sandbox_wall_seconds: 600,
            sandbox_memory_bytes: SANDBOX_MEMORY_BYTES_DEFAULT,
            sandbox_memory_declared: false,
            sandbox_cpu_percent: 200,
            sandbox_tasks_max: 256,
        }
    }
}

impl Budgets {
    /// The sandbox-memory control, enforced whole: a bound of zero
    /// is malformed, and a bound above the ceiling is refused.
    /// Checked at config load (via `apply_pair`) and again at run
    /// start, so no construction path runs an unbounded envelope.
    pub fn validate_sandbox_memory(&self) -> Result<(), String> {
        if self.sandbox_memory_bytes == 0 {
            return Err("sandbox_memory_bytes: 0 is not a usable bound".to_string());
        }
        if self.sandbox_memory_bytes > SANDBOX_MEMORY_BYTES_MAX {
            return Err(format!(
                "sandbox_memory_bytes: {} exceeds the ceiling of {} bytes; \
                 the parameter widens the envelope, it does not remove it",
                self.sandbox_memory_bytes, SANDBOX_MEMORY_BYTES_MAX
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub budgets: Budgets,
    /// Gate of record for GGUF: `/opt/gguf-radar/bin/gguf-radar`.
    pub gguf_radar_path: PathBuf,
    /// Gate of record for other model artefacts:
    /// `/opt/model-gate/bin/model_gate.py`.
    pub model_gate_path: PathBuf,
    /// Directory holding the tool-closure flake (`flake.nix` +
    /// `flake.lock`). Realised with nix, offline, pinned options.
    pub closure_flake_dir: PathBuf,
    /// Host primitives the runner drives (probed on primo; design
    /// §4.3 preflight).
    pub bwrap_path: PathBuf,
    pub systemd_run_path: PathBuf,
    pub nix_path: PathBuf,
    /// The password-store reader for sealed-archive supply
    /// (`pass show <entry>`; sealed-archive design, 2026-12-19).
    /// Only entry names ever reach it from a caller — values are
    /// resolved host-side, held in memory, and staged on tmpfs.
    pub pass_path: PathBuf,
    /// State root: run records + quarantine live under here.
    pub state_dir: PathBuf,
    /// The extraction manifest of record the translation cue
    /// gates on (`fathom-translation-cue/1`): default
    /// `$XDG_DATA_HOME/ntranch-game-re/manifest.jsonl`.
    pub cue_manifest_path: PathBuf,
    /// The ardor translation-cue spool the cue writes into:
    /// default `$XDG_DATA_HOME/ardor/translation-cues/`.
    pub cue_spool_dir: PathBuf,
}

impl Config {
    pub fn default_with_xdg() -> Config {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
            .unwrap_or_else(|| PathBuf::from(".local/share"));
        Config {
            budgets: Budgets::default(),
            gguf_radar_path: PathBuf::from("/opt/gguf-radar/bin/gguf-radar"),
            model_gate_path: PathBuf::from("/opt/model-gate/bin/model_gate.py"),
            closure_flake_dir: PathBuf::from("/opt/fathom/config/closure"),
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            systemd_run_path: PathBuf::from("/usr/bin/systemd-run"),
            nix_path: PathBuf::from("/usr/bin/nix"),
            pass_path: PathBuf::from("/usr/bin/pass"),
            state_dir: data_home.join("fathom-intake"),
            cue_manifest_path: data_home.join("ntranch-game-re").join("manifest.jsonl"),
            cue_spool_dir: data_home.join("ardor").join("translation-cues"),
        }
    }

    /// The default config-file location.
    pub fn config_file_path() -> PathBuf {
        let config_home = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .unwrap_or_else(|| PathBuf::from(".config"));
        config_home.join("fathom-intake").join("config.toml")
    }

    /// Apply `key = value` lines from a config file. Unknown keys
    /// are errors — config drift must be loud, not absorbed.
    pub fn apply_file(&mut self, text: &str) -> Result<(), String> {
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("config line {}: expected key = value", index + 1))?;
            self.apply_pair(key.trim(), value.trim())
                .map_err(|e| format!("config line {}: {e}", index + 1))?;
        }
        Ok(())
    }

    /// Apply environment overrides (`FATHOM_INTAKE_<KEY>`).
    pub fn apply_env(&mut self) -> Result<(), String> {
        for (key, value) in std::env::vars() {
            if let Some(rest) = key.strip_prefix("FATHOM_INTAKE_") {
                let normalised = rest.to_ascii_lowercase();
                self.apply_pair(&normalised, &value)?;
            }
        }
        Ok(())
    }

    fn apply_pair(&mut self, key: &str, value: &str) -> Result<(), String> {
        let parse_u64 = |v: &str| {
            v.parse::<u64>()
                .map_err(|_| format!("{key}: not a number: {v:?}"))
        };
        let parse_u32 = |v: &str| {
            v.parse::<u32>()
                .map_err(|_| format!("{key}: not a number: {v:?}"))
        };
        match key {
            "items_max" => self.budgets.items_max = parse_u64(value)?,
            "item_bytes_max" => self.budgets.item_bytes_max = parse_u64(value)?,
            "members_max" => self.budgets.members_max = parse_u64(value)?,
            "archive_uncompressed_bytes_max" => {
                self.budgets.archive_uncompressed_bytes_max = parse_u64(value)?
            }
            "expansion_ratio_max" => self.budgets.expansion_ratio_max = parse_u64(value)?,
            "extracted_bytes_max" => self.budgets.extracted_bytes_max = parse_u64(value)?,
            "depth_max" => self.budgets.depth_max = parse_u32(value)?,
            "sandbox_wall_seconds" => self.budgets.sandbox_wall_seconds = parse_u64(value)?,
            "sandbox_memory_bytes" => {
                self.budgets.sandbox_memory_bytes = parse_u64(value)?;
                self.budgets.validate_sandbox_memory()?;
                self.budgets.sandbox_memory_declared = true;
            }
            "sandbox_cpu_percent" => self.budgets.sandbox_cpu_percent = parse_u32(value)?,
            "sandbox_tasks_max" => self.budgets.sandbox_tasks_max = parse_u32(value)?,
            "gguf_radar_path" => self.gguf_radar_path = PathBuf::from(value),
            "model_gate_path" => self.model_gate_path = PathBuf::from(value),
            "closure_flake_dir" => self.closure_flake_dir = PathBuf::from(value),
            "bwrap_path" => self.bwrap_path = PathBuf::from(value),
            "systemd_run_path" => self.systemd_run_path = PathBuf::from(value),
            "nix_path" => self.nix_path = PathBuf::from(value),
            "pass_path" => self.pass_path = PathBuf::from(value),
            "state_dir" => self.state_dir = PathBuf::from(value),
            "cue_manifest_path" => self.cue_manifest_path = PathBuf::from(value),
            "cue_spool_dir" => self.cue_spool_dir = PathBuf::from(value),
            other => return Err(format!("unknown config key: {other}")),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_memory_is_four_gib_undeclared() {
        let budgets = Budgets::default();
        assert_eq!(budgets.sandbox_memory_bytes, 4 * 1024 * 1024 * 1024);
        assert!(!budgets.sandbox_memory_declared);
        assert!(budgets.validate_sandbox_memory().is_ok());
    }

    #[test]
    fn declared_memory_applies_and_marks_declared() {
        let mut config = Config::default_with_xdg();
        config
            .apply_file("sandbox_memory_bytes = 8589934592\n")
            .unwrap();
        assert_eq!(config.budgets.sandbox_memory_bytes, 8 * 1024 * 1024 * 1024);
        assert!(config.budgets.sandbox_memory_declared);
    }

    // The env route (apply_env) normalises FATHOM_INTAKE_* keys and
    // funnels into the same apply_pair arm the file-route tests
    // above prove; it is exercised end-to-end by the cure's
    // specimen gate through the real binary (this crate forbids
    // unsafe code, so a unit test cannot set the process env in
    // edition 2024).

    #[test]
    fn memory_at_ceiling_accepted() {
        let mut config = Config::default_with_xdg();
        config
            .apply_file("sandbox_memory_bytes = 17179869184\n")
            .unwrap();
        assert_eq!(
            config.budgets.sandbox_memory_bytes,
            SANDBOX_MEMORY_BYTES_MAX
        );
        assert!(config.budgets.sandbox_memory_declared);
    }

    #[test]
    fn memory_above_ceiling_refused() {
        let mut config = Config::default_with_xdg();
        let err = config
            .apply_file("sandbox_memory_bytes = 17179869185\n")
            .unwrap_err();
        assert!(err.contains("sandbox_memory_bytes"), "{err}");
        assert!(err.contains("ceiling"), "{err}");
    }

    #[test]
    fn memory_zero_refused() {
        let mut config = Config::default_with_xdg();
        let err = config.apply_file("sandbox_memory_bytes = 0\n").unwrap_err();
        assert!(err.contains("sandbox_memory_bytes"), "{err}");
    }

    #[test]
    fn memory_non_numeric_refused() {
        let mut config = Config::default_with_xdg();
        let err = config
            .apply_file("sandbox_memory_bytes = lots\n")
            .unwrap_err();
        assert!(err.contains("not a number"), "{err}");
    }
}
