//! The fathom-canonical evidence envelope (buccaneer SPEC §4 item
//! 4): every check outcome and every verdict is an envelope —
//! `code / category / message / remediation / details`.
//!
//! Screening vocabulary is namespaced `SCREEN_*` and is disjoint
//! from the §3 content-determination vocabulary by construction
//! (design §3): a screening CLEARED is a statement about malware /
//! integrity screening for a declared use, never a content
//! determination, and the two instruments' tokens never appear in
//! each other's records.

use crate::json::Json;

/// One evidence envelope.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub code: String,
    pub category: String,
    pub message: String,
    pub remediation: String,
    pub details: Json,
}

impl Envelope {
    pub fn new(
        code: &str,
        category: &str,
        message: impl Into<String>,
        remediation: impl Into<String>,
        details: Json,
    ) -> Envelope {
        Envelope {
            code: code.to_string(),
            category: category.to_string(),
            message: message.into(),
            remediation: remediation.into(),
            details,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut o = Json::obj();
        o.put("code", Json::from(self.code.clone()));
        o.put("category", Json::from(self.category.clone()));
        o.put("message", Json::from(self.message.clone()));
        o.put("remediation", Json::from(self.remediation.clone()));
        o.put("details", self.details.clone());
        o
    }
}

/// Item-level screening verdicts (design stage 5 vocabulary, in the
/// screening namespace).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// All required static checks passed; cleared for the declared
    /// use named in the declaration.
    Cleared,
    /// A finding requires operator disposition, or a layer could
    /// not be examined by tranche 1. Never a euphemism for clean.
    Held,
    /// Hard exclude, malicious/suspicious scanner verdict, or a
    /// structural attack shape. Quarantined, never deleted on scan
    /// authority alone.
    Blocked,
}

impl Verdict {
    pub fn code(self) -> &'static str {
        match self {
            Verdict::Cleared => "SCREEN_CLEARED",
            Verdict::Held => "SCREEN_HELD",
            Verdict::Blocked => "SCREEN_BLOCKED",
        }
    }

    /// Precedence: BLOCKED beats HELD beats CLEARED (design §1.7
    /// guard-precedence adopted as test law).
    pub fn worst(a: Verdict, b: Verdict) -> Verdict {
        match (a, b) {
            (Verdict::Blocked, _) | (_, Verdict::Blocked) => Verdict::Blocked,
            (Verdict::Held, _) | (_, Verdict::Held) => Verdict::Held,
            _ => Verdict::Cleared,
        }
    }
}

/// An item that never entered screening (hash mismatch against the
/// declaration, or over a budget cap): a refusal, recorded as a
/// verdict-class outcome of its own — never silently skipped and
/// never partially processed (design §4.4, intake doctrine 5).
#[derive(Debug, Clone)]
pub struct Refusal {
    pub reason_code: &'static str,
    pub message: String,
}

impl Refusal {
    pub fn to_envelope(&self) -> Envelope {
        Envelope::new(
            "SCREEN_REFUSED",
            "screening.refusal",
            self.message.clone(),
            "Resolve the named condition and re-run; refusals are whole-item by design.",
            {
                let mut d = Json::obj();
                d.put("reason_code", Json::from(self.reason_code));
                d
            },
        )
    }
}
