//! fathom: clean-room reverse-engineering MCP (SPEC.md) — Tiger
//! Style, Ghidra/NSA RE discipline. REA (morluto) was a loose
//! pragmatic reference only; this is not a port.
//!
//! Surfaces: `serve` (MCP over stdio, or HTTP with the A2A card
//! when `--http` is given), `card`, `doctor`, and `tool` for
//! one-shot calls. Every failure prints the canonical error
//! envelope to stderr and exits non-zero.
#![forbid(unsafe_code)]

mod combined_tools;
mod composition;
mod core_tools;
mod intake_tools;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::registry::Registry;

#[derive(Parser)]
#[command(
    name = "fathom",
    version,
    about = "Reverse engineer anything — evidence-first MCP/A2A server (clean-room Rust)"
)]
struct Cli {
    /// Config file (default: $XDG_CONFIG_HOME/fathom/fathom.toml if present, else restrictive defaults)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Tool profile to serve (D-910): core (default), full, or a
    /// comma-separated pack list (apple, art, games, ghidra, js, managed,
    /// media, observe, web). Overrides FATHOM_TOOL_PROFILE and the
    /// config file's tool_profile.
    #[arg(long, global = true)]
    profile: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum SeatAction {
    /// Issue a seat-session handle for a live seat-launched
    /// process: validates the binary under the seat root,
    /// binds the process instance (PID + start ticks) and
    /// the binary hash, and stores the record under the
    /// configured state dir
    Issue {
        /// Process id of the seat-launched target
        #[arg(long)]
        pid: u32,
        /// Seat root the target binary must live under
        #[arg(long)]
        seat_root: PathBuf,
        /// The named gap / purpose this session serves
        #[arg(long)]
        purpose: String,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Print the signed A2A agent card as JSON
    Card {
        /// Public URL the card advertises
        #[arg(long)]
        url: Option<String>,
    },
    /// Report host facts: engines, config, catalog (facts, not fixes)
    Doctor,
    /// Serve MCP (stdio by default; --http for streamable HTTP + agent card)
    Serve {
        /// Serve HTTP on the configured bind instead of stdio
        #[arg(long)]
        http: bool,
    },
    /// Operate the seat-session spine (CE programme design
    /// §5): the handle every runtime tool attaches through
    Seat {
        #[command(subcommand)]
        action: SeatAction,
    },
    /// Call one tool once and print its evidence envelope
    Tool {
        /// Tool name (see the catalog via the session_info tool)
        name: String,
        /// JSON arguments object
        #[arg(default_value = "{}")]
        args: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.to_envelope());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), FathomError> {
    let mut config = load_config(cli.config.as_deref())?;
    let profile_spec = cli
        .profile
        .clone()
        .or_else(|| std::env::var(fathom_core::profile::PROFILE_ENV_VAR).ok());
    if let Some(spec) = profile_spec {
        config.tool_profile = fathom_core::profile::ToolProfile::parse(&spec)?;
    }
    let registry = composition::build_registry(&config.tool_profile);
    match cli.command {
        Command::Card { url } => {
            let card = build_card(&config, &registry, url.as_deref(), None)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&card).unwrap_or_default()
            );
            Ok(())
        }
        Command::Doctor => {
            println!(
                "{}",
                serde_json::to_string_pretty(&doctor(&config, &registry)).unwrap_or_default()
            );
            Ok(())
        }
        Command::Serve { http } => {
            if http {
                serve_http(config, registry)
            } else {
                fathom_mcp_server::stdio::run_stdio(registry, config)
            }
        }
        Command::Seat { action } => {
            match action {
                SeatAction::Issue {
                    pid,
                    seat_root,
                    purpose,
                } => {
                    let record =
                        fathom_core::seat::issue_seat_session(&config, pid, &seat_root, &purpose)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::to_value(&record).unwrap_or_default()
                        )
                        .unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        Command::Tool { name, args } => {
            let args: Value = serde_json::from_str(&args).map_err(|e| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!("tool arguments are not JSON: {e}"),
                )
            })?;
            let value = registry.call(&config, &name, &args)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&value).unwrap_or_default()
            );
            Ok(())
        }
    }
}

/// Config resolution: explicit `--config`, else
/// `$XDG_CONFIG_HOME/fathom/fathom.toml` when present, else
/// restrictive defaults (SPEC §8). No config is ever read from
/// the current working directory.
fn load_config(explicit: Option<&std::path::Path>) -> Result<Config, FathomError> {
    if let Some(path) = explicit {
        return Config::load(path);
    }
    let xdg = xdg_config_path();
    if xdg.exists() {
        return Config::load(&xdg);
    }
    Ok(Config::restrictive_default())
}

/// The default config-file location:
/// `$XDG_CONFIG_HOME/fathom/fathom.toml`, with the XDG fallback
/// to `~/.config` when `XDG_CONFIG_HOME` is unset or empty.
fn xdg_config_path() -> PathBuf {
    config_home(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
    .join("fathom")
    .join("fathom.toml")
}

fn config_home(
    xdg_config_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(value) = xdg_config_home {
        if !value.is_empty() {
            return PathBuf::from(value);
        }
    }
    if let Some(value) = home {
        if !value.is_empty() {
            return PathBuf::from(value).join(".config");
        }
    }
    PathBuf::from(".config")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_home_prefers_xdg_env() {
        let got = config_home(
            Some(std::ffi::OsString::from("/xdg")),
            Some(std::ffi::OsString::from("/home/op")),
        );
        assert_eq!(got, PathBuf::from("/xdg"));
    }

    #[test]
    fn config_home_falls_back_to_home_dot_config() {
        let got = config_home(None, Some(std::ffi::OsString::from("/home/op")));
        assert_eq!(got, PathBuf::from("/home/op/.config"));
    }

    #[test]
    fn config_home_empty_xdg_falls_back_to_home() {
        let got = config_home(
            Some(std::ffi::OsString::new()),
            Some(std::ffi::OsString::from("/home/op")),
        );
        assert_eq!(got, PathBuf::from("/home/op/.config"));
    }

    #[test]
    fn config_home_without_env_is_relative_dot_config() {
        assert_eq!(config_home(None, None), PathBuf::from(".config"));
    }

    #[test]
    fn xdg_config_path_shape_is_fathom_toml_under_config_home() {
        let path = config_home(Some(std::ffi::OsString::from("/xdg")), None)
            .join("fathom")
            .join("fathom.toml");
        assert_eq!(path, PathBuf::from("/xdg/fathom/fathom.toml"));
    }
}

fn build_card(
    config: &Config,
    registry: &Registry,
    url: Option<&str>,
    a2a_interface_url: Option<String>,
) -> Result<Value, FathomError> {
    let signing = match &config.signing_key_file {
        Some(path) => Some(fathom_a2a::load_signing_key(path)?),
        None => None,
    };
    let params = fathom_a2a::CardParams {
        description: "Evidence-first reverse-engineering tools: native binaries, JavaScript/Electron, .NET, web captures, EVM, process behavior".to_string(),
        name: fathom_core::PRODUCT_NAME.to_string(),
        organization: "Qompass AI".to_string(),
        url: url
            .map(str::to_string)
            .unwrap_or_else(|| format!("http://{}", config.http_bind)),
        version: fathom_core::VERSION.to_string(),
        a2a_interface_url,
    };
    fathom_a2a::build_card(&params, &registry.descriptors(), signing.as_ref())
}

fn doctor(config: &Config, registry: &Registry) -> Value {
    let descriptors = registry.descriptors();
    let available = descriptors
        .iter()
        .filter(|d| d.availability == fathom_core::registry::Availability::Available)
        .count();
    let headless = fathom_native::locate_headless(config);
    json!({
        "product": fathom_core::PRODUCT_NAME,
        "version": fathom_core::VERSION,
        "catalog_digest": registry.catalog_digest(),
        "tool_profile": config.tool_profile.spec_string(),
        "config": {
            "allow_tools": config.allow_tools,
            "http_bind": config.http_bind.to_string(),
            "http_bind_is_loopback": config.http_bind_is_loopback(),
            "signing_key_configured": config.signing_key_file.is_some(),
            "state_dir": config.state_dir.display().to_string(),
            "ghidra_project_root": fathom_native::ghidra_project_root(config).display().to_string(),
            "target_roots": config.target_roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        },
        "engines": {
            "ghidra_headless": headless.map(|p| p.display().to_string()),
        },
        "tools": {
            "total": descriptors.len(),
            "available": available,
            "not_implemented": descriptors.len() - available,
        },
    })
}

fn serve_http(config: Config, registry: Registry) -> Result<(), FathomError> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot start async runtime: {e}"),
        )
    })?;
    runtime.block_on(async move {
        let a2a_url = format!("http://{}/a2a/v1", config.http_bind);
        let card = build_card(&config, &registry, None, Some(a2a_url))?;
        let config = Arc::new(config);
        let state = Arc::new(fathom_mcp_server::http::HttpState {
            config: Arc::clone(&config),
            registry: Arc::new(registry),
        });
        let address = state.config.http_bind;
        let listener = tokio::net::TcpListener::bind(address).await.map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot bind {address}: {e}"),
            )
        })?;
        let app = fathom_mcp_server::http::router(state)
            .merge(fathom_a2a::card::card_router(card))
            .merge(fathom_a2a::verdict_router(config));
        axum::serve(listener, app).await.map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("http server failed: {e}"),
            )
        })
    })
}
