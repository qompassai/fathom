//! The model leg: hard excludes + the gates of record.
//!
//! Order of operations is the design's precedence law (§1.7,
//! adopted as test law): the hard-exclude check runs FIRST and a
//! name/origin match blocks even if the content would scan CLEAN.
//! Only then does the gate of record scan the file.
//!
//! Gate contract (intake skill, GGUF gate §1): exit 0 = CLEAN
//! passes; exit 2 = SUSPICIOUS or MALICIOUS blocks; exit 1 =
//! ERROR blocks (unreadable is fail-closed). Any other outcome —
//! timeout, spawn failure, unexpected code — is treated as ERROR:
//! a gate that cannot answer never waves a model through.

use std::path::Path;
use std::time::Duration;

use crate::config::Config;
use crate::envelope::{Envelope, Verdict};
use crate::json::Json;
use crate::proc::run_bounded;
use crate::sniff::ContentType;

/// The five poisoned repositories of 2026-11 (intake skill GGUF
/// gate §3) — blocked regardless of scan result.
pub const HARD_EXCLUDED_REPOS: &[&str] = &[
    "Mir2k/Huihui-Qwen3.5-9B-abliterated-GGUF",
    "Mir2k/Inkling-2-Mini-Uncensored-GGUF",
    "timdedid/qwen3.8-cyber-uncensored",
    "timdedid/qwen3-cyber-UNCENSORED-2",
    "timdedid/qwen3-cyber-UNCENSORED",
];

/// The hard-excluded Ollama mirror (intake skill GGUF gate §4).
pub const HARD_EXCLUDED_OLLAMA: &[&str] = &["timdedid/qwen3-1.7b-cyber"];

/// Gate scan deadline per file. The gates are parsers, not loaders;
/// two minutes is generous for any single artefact.
pub const GATE_DEADLINE: Duration = Duration::from_secs(120);

/// Does an item's declared origin name or path identify it with a
/// hard-excluded repository? Matching is component-wise so a
/// longer, innocent name that merely contains the string inside a
/// component does not match, while the HF cache layout
/// (`models--<owner>--<name>`) does.
pub fn hard_exclude_match(origin_name: &str, path: &str) -> Option<String> {
    let haystacks: Vec<String> = vec![origin_name.to_ascii_lowercase(), path.to_ascii_lowercase()];
    for repo in HARD_EXCLUDED_REPOS
        .iter()
        .chain(HARD_EXCLUDED_OLLAMA.iter())
    {
        let repo_lower = repo.to_ascii_lowercase();
        let (owner, name) = repo_lower.split_once('/').unwrap();
        let cache_form = format!("models--{owner}--{name}");
        for haystack in &haystacks {
            if haystack == &repo_lower || haystack.contains(&cache_form) {
                return Some(repo.to_string());
            }
            // Component-pair match: ".../owner/name/..." or a path
            // ending in the pair.
            let components: Vec<&str> = haystack
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .collect();
            for pair in components.windows(2) {
                if pair[0] == owner && pair[1] == name {
                    return Some(repo.to_string());
                }
            }
        }
    }
    None
}

/// The mapped outcome of a gate scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    Clean,
    Suspicious,
    Malicious,
    /// ERROR blocks exactly like a scan failure (fail-closed).
    Error,
}

impl GateOutcome {
    pub fn verdict(self) -> Verdict {
        match self {
            GateOutcome::Clean => Verdict::Cleared,
            GateOutcome::Suspicious | GateOutcome::Malicious | GateOutcome::Error => {
                Verdict::Blocked
            }
        }
    }
}

/// Run the gate of record for a model file and map its exit code.
/// Returns the outcome plus the evidence envelope citing the gate,
/// its exit code, and a bounded excerpt of its output (scanner
/// binding, design §1.3: a verdict cites the named scanner).
pub fn scan_model(
    config: &Config,
    content_type: ContentType,
    file: &Path,
) -> (GateOutcome, Envelope) {
    let (program, args, gate_name): (std::path::PathBuf, Vec<String>, &'static str) =
        match content_type {
            ContentType::Gguf => (
                config.gguf_radar_path.clone(),
                vec!["scan".to_string(), file.to_string_lossy().into_owned()],
                "gguf-radar",
            ),
            _ => (
                config.model_gate_path.clone(),
                vec![file.to_string_lossy().into_owned()],
                "model-gate",
            ),
        };
    let outcome = run_bounded(&program, &args, GATE_DEADLINE);
    let stdout_text = String::from_utf8_lossy(&outcome.stdout).into_owned();
    let upper = stdout_text.to_ascii_uppercase();
    let mapped = if outcome.timed_out {
        GateOutcome::Error
    } else {
        match outcome.exit_code {
            Some(0) => GateOutcome::Clean,
            Some(2) => {
                if upper.contains("MALICIOUS") {
                    GateOutcome::Malicious
                } else {
                    GateOutcome::Suspicious
                }
            }
            _ => GateOutcome::Error,
        }
    };
    let excerpt: String = stdout_text.chars().take(2000).collect();
    let mut details = Json::obj();
    details.put("gate", Json::from(gate_name));
    details.put(
        "gate_exit_code",
        outcome
            .exit_code
            .map(|code| Json::I64(code as i64))
            .unwrap_or(Json::Null),
    );
    details.put("gate_timed_out", Json::from(outcome.timed_out));
    details.put("outcome", Json::from(format!("{mapped:?}")));
    details.put("gate_output_excerpt", Json::from(excerpt));
    let (code, message, remediation) = match mapped {
        GateOutcome::Clean => (
            "MODEL_GATE_CLEAN",
            format!("{gate_name} verdict: CLEAN"),
            "None.",
        ),
        GateOutcome::Suspicious => (
            "MODEL_GATE_SUSPICIOUS",
            format!("{gate_name} verdict: SUSPICIOUS — loading blocked"),
            "Quarantine the file and route to Owner review; a heuristic-only SUSPICIOUS may be allowlisted by exact template sha256 in the gate report, never by filename.",
        ),
        GateOutcome::Malicious => (
            "MODEL_GATE_MALICIOUS",
            format!("{gate_name} verdict: MALICIOUS — loading blocked"),
            "Quarantine the file; do not load, serve, or hand to an agent. The sanitize-then-rescan cure path is a separate, reviewed act.",
        ),
        GateOutcome::Error => (
            "MODEL_GATE_ERROR",
            format!("{gate_name} could not produce a verdict — fail-closed, loading blocked"),
            "Investigate the gate failure (unreadable file, gate error, timeout) and re-run; an ERROR never clears a model.",
        ),
    };
    (
        mapped,
        Envelope::new(code, "screening.model_gate", message, remediation, details),
    )
}

/// The hard-exclude envelope for a matched item.
pub fn hard_exclude_envelope(matched_repo: &str) -> Envelope {
    let mut details = Json::obj();
    details.put("matched_repository", Json::from(matched_repo.to_string()));
    details.put(
        "rule",
        Json::from(
            "intake skill GGUF gate §3/§4: name/origin match blocks regardless of scan result",
        ),
    );
    Envelope::new(
        "MODEL_HARD_EXCLUDED",
        "screening.hard_exclude",
        format!(
            "item identifies with hard-excluded repository {matched_repo} — blocked regardless of scan result"
        ),
        "Do not load, serve, or hand to an agent. Removal from the hard-exclude list is an Owner act recorded in the gate report.",
        details,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_matches_repo_path_and_cache_form() {
        assert!(
            hard_exclude_match("", "/models/timdedid/qwen3-cyber-UNCENSORED/model.gguf").is_some()
        );
        assert!(hard_exclude_match("Mir2k/Inkling-2-Mini-Uncensored-GGUF", "/x/y.gguf").is_some());
        assert!(
            hard_exclude_match(
                "",
                "/cache/models--timdedid--qwen3-1.7b-cyber/blobs/sha256-abc"
            )
            .is_some()
        );
    }

    #[test]
    fn exclude_does_not_match_innocent_names() {
        assert!(hard_exclude_match("someone/qwen3-cyber-uncensored-fan", "/x/y.gguf").is_none());
        assert!(
            hard_exclude_match("", "/models/timdedid/qwen3-1.7b-cyber-backup/x.gguf").is_none()
        );
        assert!(hard_exclude_match("qwen/qwen3-8b", "/models/qwen/qwen3-8b/model.gguf").is_none());
    }

    #[test]
    fn error_is_fail_closed() {
        assert_eq!(GateOutcome::Error.verdict(), Verdict::Blocked);
        assert_eq!(GateOutcome::Clean.verdict(), Verdict::Cleared);
    }
}
