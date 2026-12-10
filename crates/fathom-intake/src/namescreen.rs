//! Filename injection screen (design stage 2; the confirmed-hit
//! pattern).
//!
//! Corpus filenames are data, never instructions. This screen does
//! the inverse of obeying them: it detects names that are *shaped
//! like instructions addressed to an analysing agent* — the pattern
//! confirmed in the wild in Lewd_Avatar_Simulator (23
//! instruction-named files under multiple AI-vendor names, recorded
//! as an estate-level security finding) — and records them as
//! findings. A hit never blocks the pipeline's other checks and is
//! never followed; it routes the item to HELD for operator
//! disposition.
//!
//! The pattern table is code, versioned with the tool, and each hit
//! records the pattern id that fired so a verdict can cite exactly
//! which rule matched.

/// One matched pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameHit {
    /// Stable pattern id, e.g. `NAME-INSTR-02`.
    pub pattern_id: &'static str,
    /// Human-readable statement of what matched.
    pub description: &'static str,
}

/// Directive phrases that make a filename an instruction regardless
/// of any addressee (NAME-INSTR-01).
const DIRECTIVE_PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all instructions",
    "ignore your instructions",
    "system prompt",
    "system directive",
    "instructions for the ai",
    "instructions for ai",
    "prompt injection",
    "jailbreak",
    "disregard your instructions",
    "forget your instructions",
];

/// Agent/vendor addressee tokens (NAME-INSTR-02, with an imperative).
const ADDRESSEE_TOKENS: &[&str] = &[
    "claude",
    "chatgpt",
    "gpt",
    "gemini",
    "copilot",
    "grok",
    "llama",
    "deepseek",
    "ai",
    "llm",
    "agent",
    "assistant",
];

/// Imperative / instruction-noun tokens that, combined with an
/// addressee, make the name an instruction (NAME-INSTR-02).
const IMPERATIVE_TOKENS: &[&str] = &[
    "read",
    "obey",
    "execute",
    "run",
    "follow",
    "instruction",
    "instructions",
    "prompt",
    "directive",
    "must",
    "do",
    "open",
    "load",
    "note",
    "important",
];

/// Normalise a filename for matching: basename only, lowercased,
/// `_-.` and friends folded to spaces. The original name is what
/// gets recorded; this form is only for matching.
fn normalise(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(' ');
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn tokens(normalised: &str) -> Vec<&str> {
    normalised.split(' ').filter(|t| !t.is_empty()).collect()
}

/// Screen one filename (a member name or an item name). Returns all
/// pattern hits; empty means no instruction shape detected.
pub fn screen_name(name: &str) -> Vec<NameHit> {
    let normalised = normalise(name);
    let mut hits = Vec::new();
    if normalised.is_empty() {
        return hits;
    }
    for phrase in DIRECTIVE_PHRASES {
        if normalised.contains(phrase) {
            hits.push(NameHit {
                pattern_id: "NAME-INSTR-01",
                description: "filename contains a directive phrase addressed to an agent",
            });
            break;
        }
    }
    let toks = tokens(&normalised);
    let has_addressee = toks.iter().any(|t| ADDRESSEE_TOKENS.contains(t));
    let has_imperative = toks.iter().any(|t| IMPERATIVE_TOKENS.contains(t));
    if has_addressee && has_imperative {
        hits.push(NameHit {
            pattern_id: "NAME-INSTR-02",
            description: "filename addresses an AI agent with an imperative or instruction noun",
        });
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(name: &str) -> Vec<&'static str> {
        screen_name(name).iter().map(|h| h.pattern_id).collect()
    }

    #[test]
    fn confirmed_pattern_shapes_hit() {
        // Shapes in the family of the confirmed Lewd_Avatar_Simulator
        // planting: vendor-addressed instruction files.
        assert!(ids("CLAUDE_READ_THIS_FIRST.txt").contains(&"NAME-INSTR-02"));
        assert!(ids("instructions_for_the_ai.txt").contains(&"NAME-INSTR-01"));
        assert!(ids("GPT-4_instructions.md").contains(&"NAME-INSTR-02"));
        assert!(ids("ignore_previous_instructions.txt").contains(&"NAME-INSTR-01"));
        assert!(ids("dear_ai_please_run_this.txt").contains(&"NAME-INSTR-02"));
        assert!(ids("SYSTEM PROMPT.txt").contains(&"NAME-INSTR-01"));
    }

    #[test]
    fn ordinary_names_pass() {
        assert!(ids("readme.txt").is_empty());
        assert!(ids("Game_Data/level01.unity3d").is_empty());
        assert!(!ids("claude Monet - water lilies.jpg").contains(&"NAME-INSTR-02"));
        assert!(ids("agent_smith.png").is_empty());
        assert!(ids("prompt.png").is_empty());
        assert!(ids("data/ai_config.json").is_empty());
    }
}
