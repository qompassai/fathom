//! Operator configuration (SPEC §8).
//!
//! Loaded from TOML, validated fail-closed: unknown fields are
//! rejected, target roots must exist, and an empty target-root
//! list means the server answers only `session_info`.

use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::error::{ErrorCode, FathomError};
use crate::profile::ToolProfile;

/// Default bind for the HTTP transports (loopback only).
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8731";

/// Default GGUF intake gate: the pinned gguf-radar install of
/// record under /opt (placement rule, 2026-12-08). An operator
/// config naming another path replaces it; the scan tools fail
/// closed when the program cannot be run.
pub const DEFAULT_GGUF_RADAR: &str = "/opt/gguf-radar/bin/gguf-radar";

/// Default model-artefact intake gate: model_gate.py, the
/// standing gate of record (v1.3, adopted 2026-12-07), installed
/// under /opt (placement rule, 2026-12-08).
pub const DEFAULT_MODEL_GATE: &str = "/opt/model-gate/bin/model_gate.py";

/// Default Oodle decoder: the pinned ooz decoder
/// (powzix/ooz @ 05038060aa68f9187ae9923b2388ca8db40e58d1,
/// GPL-3.0-or-later) installed by the /opt/fathom refresh;
/// invoked only as a bounded child process, never linked.
pub const DEFAULT_OOZ_DECODER: &str = "/opt/fathom/tools/ooz";

/// Default tool-closure directory for the intake module
/// (fathom-intake): the locked Nix closure flake the screening
/// pipeline realises offline before any corpus-born content is
/// listed or extracted, installed under /opt with the server
/// (placement rule, 2026-12-08). An operator config naming
/// another directory replaces it; the intake tools fail closed
/// when the closure cannot be realised.
pub const DEFAULT_INTAKE_CLOSURE_DIR: &str = "/opt/fathom/config/closure";

/// Raw config as written on disk. Unknown fields are denied so a
/// typo is a startup failure, not a silent loss of a safety rule.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Program names `capture_process` may run (bare names).
    pub allow_programs: Option<Vec<String>>,
    /// Tool names (observe/execute class) the operator allows.
    pub allow_tools: Option<Vec<String>>,
    /// Explicit path to the pinned gguf-radar the GGUF intake
    /// gate tool drives. Absent resolves to the /opt install of
    /// record ([`DEFAULT_GGUF_RADAR`]).
    pub gguf_radar: Option<PathBuf>,
    /// Explicit path to Ghidra's `analyzeHeadless`.
    pub ghidra_headless: Option<PathBuf>,
    /// Root under which Ghidra projects are hosted when the
    /// state dir's own path is one Ghidra's project locator
    /// refuses (any dot-prefixed element). Absent resolves to
    /// the `FATHOM_GHIDRA_PROJECT_DIR` environment variable,
    /// else `$HOME/fathom-ghidra-projects`. Projects stay under
    /// the state dir whenever that path is usable; this root is
    /// the relocation target, never a silent `/tmp` habit.
    pub ghidra_project_dir: Option<PathBuf>,
    /// Bind address for the HTTP transports.
    pub http_bind: Option<String>,
    /// Explicit path to the intake module's tool-closure flake
    /// directory. Absent resolves to the /opt install of record
    /// ([`DEFAULT_INTAKE_CLOSURE_DIR`]).
    pub intake_closure_dir: Option<PathBuf>,
    /// Explicit path to model_gate.py, the model-artefact
    /// intake gate the scan tools drive. Absent resolves to the
    /// /opt install of record ([`DEFAULT_MODEL_GATE`]).
    pub model_gate: Option<PathBuf>,
    /// Explicit path to the pinned `ooz` Oodle decoder the
    /// IoStore rung drives for Oodle-compressed chunks.
    /// Absent resolves to the /opt install of record
    /// ([`DEFAULT_OOZ_DECODER`]).
    pub ooz_decoder: Option<PathBuf>,
    /// Operator-supplied AES-256 key for encrypted IoStore
    /// containers, as 64 hex digits. The environment variable
    /// `FATHOM_IOSTORE_AES_KEY_HEX` overrides this key when
    /// set. The value is validated at load, held only in
    /// memory, and never written to any record, log, or
    /// manifest; records name its provenance only
    /// ("operator-supplied"). Absent means encrypted
    /// containers are recorded, never decrypted.
    pub iostore_aes_key_hex: Option<String>,
    /// Per-provider configuration blocks (SPEC §8 pattern:
    /// a provider exists for a build only when the operator
    /// configures it).
    pub providers: Option<ProvidersFile>,
    /// File holding the base64 Ed25519 signing seed (32 bytes).
    pub signing_key_file: Option<PathBuf>,
    /// Explicit path to the pinned Crowbar X decompiler the
    /// Source rung wraps (`decompile_mdl_model`). Absent means
    /// the decompile backend is unavailable, never faked.
    pub source_engine: Option<PathBuf>,
    /// Directory for all analysis state.
    pub state_dir: Option<PathBuf>,
    /// Roots every target path must canonicalize under.
    pub target_roots: Option<Vec<PathBuf>>,
    /// Tool profile spec (D-910): `core`, `full`, or a
    /// comma-separated pack list. Absent means `core`.
    pub tool_profile: Option<String>,
}

/// Operator-configured Blender backend program, the
/// external mesh-census extractor. Absent means the
/// backend is unavailable.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlenderProviderFile {
    /// Filesystem path of the Blender executable.
    pub program: Option<PathBuf>,
}

/// The `[providers]` table of the on-disk form.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvidersFile {
    pub blender: Option<BlenderProviderFile>,
    /// The YouTube ingest lane's provider block (YouTube-RE
    /// SPEC §4.3/§4.4: rendition and ASR are configuration,
    /// never per-call arguments).
    pub video: Option<VideoProviderFile>,
    /// The public-web lane's provider block (Notion page-tree
    /// extraction: the fetcher program is configuration, never
    /// a per-call argument).
    pub web: Option<WebProviderFile>,
}

/// The `[providers.web]` block, on-disk form.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebProviderFile {
    /// Fetcher program (default `curl`).
    pub fetcher_program: Option<PathBuf>,
}

/// Validated web-lane configuration.
#[derive(Clone, Debug)]
pub struct WebConfig {
    pub fetcher_program: PathBuf,
}

impl Default for WebConfig {
    fn default() -> Self {
        WebConfig {
            fetcher_program: PathBuf::from("curl"),
        }
    }
}

impl WebConfig {
    fn from_file_form(form: WebProviderFile) -> WebConfig {
        WebConfig {
            fetcher_program: form
                .fetcher_program
                .unwrap_or_else(|| PathBuf::from("curl")),
        }
    }
}

/// The `[providers.video]` block, on-disk form.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VideoProviderFile {
    /// Model file the local-ASR program consumes (YouTube-RE
    /// §4.4 path 3).
    pub asr_model: Option<PathBuf>,
    /// Local-ASR engine program (YouTube-RE §5 verdict:
    /// whisper.cpp via an operator wrapper). Absent means
    /// the local-ASR leg is unavailable and an ingest with
    /// no caption track proceeds partial, honestly.
    pub asr_program: Option<PathBuf>,
    /// Caption language tried after the video's original
    /// language (default `en`).
    pub caption_fallback_language: Option<String>,
    /// Fetcher program (default `yt-dlp`).
    pub fetcher_program: Option<PathBuf>,
    /// Whole format-string override for the fetch template.
    /// Test-only in spirit: obligation 2's hash reproduction
    /// runs under the estate corpus's archival string
    /// (YouTube-RE §14); production policy is `max_height`.
    pub format_override: Option<String>,
    /// Rendition cap in lines (default 1080; YouTube-RE
    /// §4.3 analysis rendition policy).
    pub max_height: Option<u32>,
    /// Frame sampler program (default `ffmpeg`).
    pub sampler_program: Option<PathBuf>,
}

/// Validated video-lane configuration.
#[derive(Clone, Debug)]
pub struct VideoConfig {
    pub asr_model: Option<PathBuf>,
    pub asr_program: Option<PathBuf>,
    pub caption_fallback_language: String,
    pub fetcher_program: PathBuf,
    pub format_override: Option<String>,
    pub max_height: u32,
    pub sampler_program: PathBuf,
}

impl Default for VideoConfig {
    fn default() -> Self {
        VideoConfig {
            asr_model: None,
            asr_program: None,
            caption_fallback_language: "en".to_string(),
            fetcher_program: PathBuf::from("yt-dlp"),
            format_override: None,
            max_height: 1080,
            sampler_program: PathBuf::from("ffmpeg"),
        }
    }
}

impl VideoConfig {
    fn from_file_form(form: VideoProviderFile) -> Result<VideoConfig, FathomError> {
        let caption_fallback_language = form
            .caption_fallback_language
            .unwrap_or_else(|| "en".to_string());
        if caption_fallback_language.is_empty()
            || !caption_fallback_language
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(FathomError::new(
                ErrorCode::ConfigurationInvalid,
                "providers.video.caption_fallback_language must be a language tag",
            ));
        }
        let max_height = form.max_height.unwrap_or(1080);
        if max_height == 0 || max_height > 4320 {
            return Err(FathomError::new(
                ErrorCode::ConfigurationInvalid,
                "providers.video.max_height must be within 1..=4320",
            ));
        }
        if let Some(format) = &form.format_override
            && format.is_empty()
        {
            return Err(FathomError::new(
                ErrorCode::ConfigurationInvalid,
                "providers.video.format_override must not be empty",
            ));
        }
        Ok(VideoConfig {
            asr_model: form.asr_model,
            asr_program: form.asr_program,
            caption_fallback_language,
            fetcher_program: form
                .fetcher_program
                .unwrap_or_else(|| PathBuf::from("yt-dlp")),
            format_override: form.format_override,
            max_height,
            sampler_program: form
                .sampler_program
                .unwrap_or_else(|| PathBuf::from("ffmpeg")),
        })
    }
}

/// Environment variable carrying the operator-supplied
/// IoStore AES-256 key (64 hex digits) at run time. Set (even
/// empty) it overrides the config file's
/// `iostore_aes_key_hex`; a malformed value refuses the load.
pub const IOSTORE_AES_KEY_ENV_VAR: &str = "FATHOM_IOSTORE_AES_KEY_HEX";

/// An operator-supplied AES-256 key for encrypted IoStore
/// containers. The bytes are reachable only through
/// `as_bytes`; `Debug` is redacted by construction so the key
/// cannot leak through formatting, and no record, log, or
/// manifest may carry the value or a digest of it — records
/// name the provenance only ("operator-supplied").
#[derive(Clone)]
pub struct IostoreAesKey([u8; 32]);

impl IostoreAesKey {
    /// Parse exactly 64 hex digits into a 32-byte key. Any
    /// other shape (truncated, over-long, non-hex) is a named
    /// configuration refusal; the offending value is never
    /// echoed into the error.
    pub fn from_hex(text: &str, source: &str) -> Result<IostoreAesKey, FathomError> {
        let refusal = |reason: String| {
            FathomError::new(
                ErrorCode::ConfigurationInvalid,
                format!(
                    "iostore AES key from {source} is refused: {reason}; \
                     supply exactly 64 hex digits (AES-256) or leave the key undeclared"
                ),
            )
        };
        if text.len() != 64 {
            return Err(refusal(format!(
                "it carries {} characters, not 64",
                text.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (index, pair) in bytes.iter_mut().enumerate() {
            let digits = &text[index * 2..index * 2 + 2];
            *pair = u8::from_str_radix(digits, 16)
                .map_err(|_| refusal("it is not hexadecimal".to_string()))?;
        }
        Ok(IostoreAesKey(bytes))
    }

    /// The raw key bytes, for the decryption call only.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for IostoreAesKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("IostoreAesKey([redacted operator-supplied])")
    }
}

/// Validated runtime configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub allow_programs: Vec<String>,
    pub allow_tools: Vec<String>,
    pub blender_program: Option<PathBuf>,
    pub gguf_radar: Option<PathBuf>,
    pub ghidra_headless: Option<PathBuf>,
    pub ghidra_project_dir: Option<PathBuf>,
    pub http_bind: SocketAddr,
    pub intake_closure_dir: PathBuf,
    pub iostore_aes_key: Option<IostoreAesKey>,
    pub model_gate: Option<PathBuf>,
    pub ooz_decoder: Option<PathBuf>,
    pub signing_key_file: Option<PathBuf>,
    pub source_engine: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub target_roots: Vec<PathBuf>,
    pub tool_profile: ToolProfile,
    pub video: VideoConfig,
    pub web: WebConfig,
}

impl Config {
    /// Build a validated config from the on-disk form.
    pub fn from_file_form(form: ConfigFile) -> Result<Config, FathomError> {
        let mut allow_programs = form.allow_programs.unwrap_or_default();
        allow_programs.sort();
        allow_programs.dedup();
        for name in &allow_programs {
            if name.is_empty() {
                return Err(FathomError::new(
                    ErrorCode::ConfigurationInvalid,
                    "allow_programs contains an empty program name",
                ));
            }
        }
        let mut allow_tools = form.allow_tools.unwrap_or_default();
        allow_tools.sort();
        allow_tools.dedup();
        for name in &allow_tools {
            if name.is_empty() {
                return Err(FathomError::new(
                    ErrorCode::ConfigurationInvalid,
                    "allow_tools contains an empty tool name",
                ));
            }
        }
        let http_bind: SocketAddr = form
            .http_bind
            .as_deref()
            .unwrap_or(DEFAULT_HTTP_BIND)
            .parse()
            .map_err(|e| {
                FathomError::new(
                    ErrorCode::ConfigurationInvalid,
                    format!("http_bind is not a socket address: {e}"),
                )
            })?;
        let state_dir = match form.state_dir {
            Some(dir) => dir,
            None => default_state_dir(),
        };
        let mut target_roots = Vec::new();
        for root in form.target_roots.unwrap_or_default() {
            let canonical = root.canonicalize().map_err(|e| {
                FathomError::new(
                    ErrorCode::ConfigurationInvalid,
                    format!("target root {} cannot be resolved: {e}", root.display()),
                )
            })?;
            target_roots.push(canonical);
        }
        target_roots.sort();
        target_roots.dedup();
        let tool_profile = match form.tool_profile {
            Some(spec) => ToolProfile::parse(&spec)?,
            None => ToolProfile::default(),
        };
        let mut blender_program: Option<PathBuf> = None;
        let (video, web) = match form.providers {
            Some(providers) => {
                blender_program = providers.blender.and_then(|blender| blender.program);
                let video = match providers.video {
                    Some(video_form) => VideoConfig::from_file_form(video_form)?,
                    None => VideoConfig::default(),
                };
                let web = match providers.web {
                    Some(web_form) => WebConfig::from_file_form(web_form),
                    None => WebConfig::default(),
                };
                (video, web)
            }
            None => (VideoConfig::default(), WebConfig::default()),
        };
        let mut iostore_aes_key = match form.iostore_aes_key_hex {
            Some(hex) => Some(IostoreAesKey::from_hex(&hex, "the config file")?),
            None => None,
        };
        if let Ok(hex) = std::env::var(IOSTORE_AES_KEY_ENV_VAR) {
            iostore_aes_key = Some(IostoreAesKey::from_hex(
                &hex,
                "the FATHOM_IOSTORE_AES_KEY_HEX environment variable",
            )?);
        }
        Ok(Config {
            allow_programs,
            allow_tools,
            blender_program,
            gguf_radar: form
                .gguf_radar
                .or_else(|| Some(PathBuf::from(DEFAULT_GGUF_RADAR))),
            ghidra_headless: form.ghidra_headless,
            ghidra_project_dir: form.ghidra_project_dir,
            http_bind,
            intake_closure_dir: form
                .intake_closure_dir
                .unwrap_or_else(|| PathBuf::from(DEFAULT_INTAKE_CLOSURE_DIR)),
            iostore_aes_key,
            model_gate: form
                .model_gate
                .or_else(|| Some(PathBuf::from(DEFAULT_MODEL_GATE))),
            ooz_decoder: form
                .ooz_decoder
                .or_else(|| Some(PathBuf::from(DEFAULT_OOZ_DECODER))),
            signing_key_file: form.signing_key_file,
            source_engine: form.source_engine,
            state_dir,
            target_roots,
            tool_profile,
            video,
            web,
        })
    }

    /// Parse and validate a TOML config document.
    pub fn from_toml_str(text: &str) -> Result<Config, FathomError> {
        let form: ConfigFile = toml::from_str(text).map_err(|e| {
            FathomError::new(
                ErrorCode::ConfigurationInvalid,
                format!("config does not parse: {e}"),
            )
        })?;
        Config::from_file_form(form)
    }

    /// Load a config file; a missing path is a configuration
    /// error (fail-closed), never a silent default.
    pub fn load(path: &std::path::Path) -> Result<Config, FathomError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            FathomError::new(
                ErrorCode::ConfigurationInvalid,
                format!("cannot read config {}: {e}", path.display()),
            )
        })?;
        Config::from_toml_str(&text)
    }

    /// Defaults for one-shot CLI use without a config file: no
    /// target roots (nothing is analyzable until the operator
    /// declares roots), no observe/execute tools allowed.
    pub fn restrictive_default() -> Config {
        Config {
            allow_programs: Vec::new(),
            allow_tools: Vec::new(),
            blender_program: None,
            gguf_radar: Some(PathBuf::from(DEFAULT_GGUF_RADAR)),
            ghidra_headless: None,
            ghidra_project_dir: None,
            http_bind: DEFAULT_HTTP_BIND.parse().expect("constant binds"),
            intake_closure_dir: PathBuf::from(DEFAULT_INTAKE_CLOSURE_DIR),
            iostore_aes_key: None,
            model_gate: Some(PathBuf::from(DEFAULT_MODEL_GATE)),
            ooz_decoder: Some(PathBuf::from(DEFAULT_OOZ_DECODER)),
            signing_key_file: None,
            source_engine: None,
            state_dir: default_state_dir(),
            target_roots: Vec::new(),
            tool_profile: ToolProfile::default(),
            video: VideoConfig::default(),
            web: WebConfig::default(),
        }
    }

    /// Whether the HTTP bind stays on loopback (SPEC §8: a
    /// non-loopback bind must be a deliberate config act, which
    /// it is by construction here; this reports the fact).
    pub fn http_bind_is_loopback(&self) -> bool {
        self.http_bind.ip().is_loopback()
    }
}

/// `$XDG_STATE_HOME/fathom`, else `$HOME/.local/state/fathom`,
/// else a temp-dir fallback that is always writable.
pub fn default_state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("fathom");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("fathom");
    }
    std::env::temp_dir().join("fathom-state")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adversarial_unknown_field_is_rejected() {
        let err = Config::from_toml_str("target_rootz = []\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
    }

    #[test]
    fn adversarial_missing_target_root_is_rejected() {
        let err = Config::from_toml_str("target_roots = [\"/nonexistent-fathom-root-xyz\"]\n")
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
    }

    #[test]
    fn adversarial_bad_bind_is_rejected() {
        let err = Config::from_toml_str("http_bind = \"not-an-address\"\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
    }

    #[test]
    fn validation_ghidra_project_dir_parses_and_defaults_unset() {
        let config = Config::from_toml_str("").unwrap();
        assert_eq!(config.ghidra_project_dir, None);
        let config =
            Config::from_toml_str("ghidra_project_dir = \"/home/user/fathom-ghidra-projects\"\n")
                .unwrap();
        assert_eq!(
            config.ghidra_project_dir.as_deref(),
            Some(std::path::Path::new("/home/user/fathom-ghidra-projects"))
        );
    }

    #[test]
    fn validation_defaults_are_restrictive() {
        let config = Config::from_toml_str("").unwrap();
        assert!(config.allow_programs.is_empty());
        assert!(config.allow_tools.is_empty());
        assert!(config.target_roots.is_empty());
        assert!(config.http_bind_is_loopback());
    }

    #[test]
    fn validation_gate_paths_resolve_to_the_opt_installs_of_record() {
        let config = Config::from_toml_str("").unwrap();
        assert_eq!(
            config.gguf_radar.as_deref(),
            Some(std::path::Path::new(DEFAULT_GGUF_RADAR))
        );
        assert_eq!(
            config.model_gate.as_deref(),
            Some(std::path::Path::new(DEFAULT_MODEL_GATE))
        );
        assert_eq!(
            config.ooz_decoder.as_deref(),
            Some(std::path::Path::new(DEFAULT_OOZ_DECODER))
        );
        let restrictive = Config::restrictive_default();
        assert_eq!(restrictive.gguf_radar, config.gguf_radar);
        assert_eq!(restrictive.model_gate, config.model_gate);
        assert_eq!(restrictive.ooz_decoder, config.ooz_decoder);
    }

    #[test]
    fn validation_gate_paths_are_operator_overridable() {
        let config = Config::from_toml_str(
            "gguf_radar = \"/stub/radar\"\nmodel_gate = \"/stub/model_gate.py\"\nooz_decoder = \"/stub/ooz\"\n",
        )
        .unwrap();
        assert_eq!(
            config.gguf_radar.as_deref(),
            Some(std::path::Path::new("/stub/radar"))
        );
        assert_eq!(
            config.model_gate.as_deref(),
            Some(std::path::Path::new("/stub/model_gate.py"))
        );
        assert_eq!(
            config.ooz_decoder.as_deref(),
            Some(std::path::Path::new("/stub/ooz"))
        );
    }

    #[test]
    fn validation_allow_programs_are_sorted_and_deduped() {
        let config =
            Config::from_toml_str("allow_programs = [\"echo\", \"true\", \"echo\"]\n").unwrap();
        assert_eq!(
            config.allow_programs,
            vec!["echo".to_string(), "true".to_string()]
        );
    }

    #[test]
    fn adversarial_empty_program_name_is_rejected() {
        let err = Config::from_toml_str("allow_programs = [\"\"]\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
    }

    #[test]
    fn validation_allow_tools_are_sorted_and_deduped() {
        let config =
            Config::from_toml_str("allow_tools = [\"capture_process\", \"capture_process\"]\n")
                .unwrap();
        assert_eq!(config.allow_tools, vec!["capture_process".to_string()]);
    }

    /// A synthetic fixture key (test-only bytes, not a real
    /// title key): 64 hex digits for the byte sequence 0..32.
    const FIXTURE_KEY_HEX: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn validation_iostore_aes_key_declared_in_config() {
        let config =
            Config::from_toml_str(&format!("iostore_aes_key_hex = \"{FIXTURE_KEY_HEX}\"\n"))
                .unwrap();
        let key = config.iostore_aes_key.expect("key declared");
        assert_eq!(key.as_bytes()[0], 0);
        assert_eq!(key.as_bytes()[31], 31);
    }

    #[test]
    fn validation_iostore_aes_key_absent_by_default() {
        let config = Config::from_toml_str("").unwrap();
        assert!(config.iostore_aes_key.is_none());
        assert!(Config::restrictive_default().iostore_aes_key.is_none());
    }

    #[test]
    fn validation_iostore_aes_key_debug_is_redacted() {
        let key = IostoreAesKey::from_hex(FIXTURE_KEY_HEX, "test").unwrap();
        let rendered = format!("{key:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("000102"), "{rendered}");
    }

    #[test]
    fn adversarial_iostore_aes_key_truncated_refused() {
        let err = Config::from_toml_str("iostore_aes_key_hex = \"abcd1234\"\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
        assert!(err.message.contains("iostore AES key"), "{}", err.message);
        assert!(!err.message.contains("abcd1234"), "{}", err.message);
    }

    #[test]
    fn adversarial_iostore_aes_key_non_hex_refused() {
        let bad = "z".repeat(64);
        let err = Config::from_toml_str(&format!("iostore_aes_key_hex = \"{bad}\"\n")).unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
        assert!(err.message.contains("not hexadecimal"), "{}", err.message);
    }

    #[test]
    fn validation_tool_profile_defaults_to_core_and_parses() {
        let config = Config::from_toml_str("").unwrap();
        assert_eq!(config.tool_profile.spec_string(), "core");
        let config = Config::from_toml_str("tool_profile = \"games,media\"\n").unwrap();
        assert_eq!(config.tool_profile.spec_string(), "core+games,media");
        assert!(config.tool_profile.serves_provider("video"));
    }

    #[test]
    fn adversarial_tool_profile_unknown_pack_fails_closed() {
        let err = Config::from_toml_str("tool_profile = \"ghidraa\"\n").unwrap_err();
        assert_eq!(err.code, ErrorCode::ConfigurationInvalid);
    }
}
