//! The tool registry and dispatch (SPEC §4, §8).
//!
//! One registry holds every tool: its descriptor (name, class,
//! provider, schema, availability) and its handler. Dispatch is
//! policy-first: the policy engine decides before any handler
//! runs, and a scaffolded tool answers with an explicit
//! `not_implemented` error — never a fabricated success.

use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::Config;
use crate::error::{ErrorCode, FathomError};
use crate::evidence::sha256_hex;
use crate::policy::{self, PolicyDecision, ToolClass};
use crate::profile::ToolProfile;

/// Whether a tool can run in this build right now.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Availability {
    Available,
    NotImplemented { spec: String },
    Unavailable { reason: String },
}

/// A tool's public contract.
#[derive(Clone, Debug, Serialize)]
pub struct ToolDescriptor {
    pub name: String,
    #[serde(rename = "class")]
    pub tool_class: ToolClass,
    pub provider: String,
    pub description: String,
    pub input_schema: Value,
    /// Declared output schema (conventions audit §2, adopted
    /// per-consumer 2026-12-12): carried only where a machine
    /// consumer is named for the tool's payload, and omitted from
    /// the serialized descriptor while `None`, so descriptor
    /// consumers (session_info, the A2A card) are byte-unchanged
    /// for every tool that has not declared one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    pub availability: Availability,
}

impl ToolDescriptor {
    /// Attach a declared output schema (see the field's note).
    pub fn with_output_schema(mut self, output_schema: Value) -> Self {
        self.output_schema = Some(output_schema);
        self
    }
}

/// A tool handler: registry + config + JSON arguments → evidence
/// JSON. The registry is passed so discovery tools (`session_info`)
/// can describe the catalog they live in.
pub type ToolHandler =
    Arc<dyn Fn(&Registry, &Config, &Value) -> Result<Value, FathomError> + Send + Sync>;

struct RegisteredTool {
    descriptor: ToolDescriptor,
    handler: Option<ToolHandler>,
}

/// The complete tool inventory, alphabetical by construction.
#[derive(Default)]
pub struct Registry {
    tools: BTreeMap<String, RegisteredTool>,
}

impl Registry {
    pub fn new() -> Self {
        Registry {
            tools: BTreeMap::new(),
        }
    }

    /// Register an implemented tool.
    pub fn register(&mut self, mut descriptor: ToolDescriptor, handler: ToolHandler) {
        augment_census_schema(&mut descriptor);
        let name = descriptor.name.clone();
        let previous = self.tools.insert(
            name.clone(),
            RegisteredTool {
                descriptor,
                handler: Some(handler),
            },
        );
        assert!(previous.is_none(), "duplicate tool registration: {name}");
    }

    /// Register a scaffolded tool: listed in the catalog, answers
    /// `not_implemented`, runs no handler.
    pub fn register_not_implemented(&mut self, mut descriptor: ToolDescriptor, spec: &str) {
        augment_census_schema(&mut descriptor);
        descriptor.availability = Availability::NotImplemented {
            spec: spec.to_string(),
        };
        let name = descriptor.name.clone();
        let previous = self.tools.insert(
            name.clone(),
            RegisteredTool {
                descriptor,
                handler: None,
            },
        );
        assert!(previous.is_none(), "duplicate tool registration: {name}");
    }

    /// Every descriptor, alphabetical by tool name.
    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        self.tools
            .values()
            .map(|tool| tool.descriptor.clone())
            .collect()
    }

    /// Scope the registry to a launch profile (D-910): drop
    /// every tool whose provider the profile does not serve. The
    /// full profile is a no-op, so a full launch's registry is
    /// the unmodified build. Applied once, at composition, before
    /// any surface sees the registry.
    pub fn retain_profile(&mut self, profile: &ToolProfile) {
        if profile.is_full() {
            return;
        }
        let dropped: Vec<String> = self
            .tools
            .iter()
            .filter(|(_, tool)| !profile.serves_provider(&tool.descriptor.provider))
            .map(|(name, _)| name.clone())
            .collect();
        for name in dropped {
            self.tools.remove(&name);
        }
    }

    /// A digest of the catalog (identity for `session_info`).
    pub fn catalog_digest(&self) -> String {
        let serialized = serde_json::to_string(&self.descriptors()).unwrap_or_default();
        sha256_hex(serialized.as_bytes())
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// The refusal stages of dispatch, without execution: the
    /// unknown-tool, policy, and availability decisions, plus
    /// census-view argument validation — every way [`Registry::call`]
    /// can refuse a call before its handler runs, in the same
    /// order and with the same errors. The MCP Tasks surface
    /// (fathom-mcp) runs this before creating a task, so a call
    /// the registry would refuse synchronously is refused
    /// synchronously there too and never becomes a task
    /// (refusal parity). `call` itself runs it first, so the two
    /// can never drift.
    pub fn preflight(&self, config: &Config, name: &str, args: &Value) -> Result<(), FathomError> {
        let tool = self.tools.get(name).ok_or_else(|| {
            FathomError::new(ErrorCode::InvalidRequest, format!("unknown tool: {name}"))
                .with_remediation("Call tools/list for the complete catalog.")
        })?;
        if let PolicyDecision::Deny { reason } =
            policy::decide(config, tool.descriptor.tool_class, name)
        {
            return Err(FathomError::new(ErrorCode::AccessDenied, reason).with_target(name));
        }
        match &tool.descriptor.availability {
            Availability::NotImplemented { spec } => Err(FathomError::not_implemented(name, spec)),
            Availability::Unavailable { reason } => Err(FathomError::new(
                ErrorCode::CapabilityUnavailable,
                format!("tool '{name}' is unavailable: {reason}"),
            )),
            Availability::Available => {
                // Census view arguments are validated before the
                // handler runs, so a malformed view request fails
                // fast and never spends a census.
                CensusView::parse(name, args)?;
                Ok(())
            }
        }
    }

    /// Dispatch one call: policy first, availability second,
    /// handler last. Missing coverage is never fabricated.
    pub fn call(&self, config: &Config, name: &str, args: &Value) -> Result<Value, FathomError> {
        self.preflight(config, name, args)?;
        let tool = self.tools.get(name).expect("preflight passed");
        let handler = tool
            .handler
            .as_ref()
            .expect("available tools always carry a handler");
        let view = CensusView::parse(name, args)?;
        let value = handler(self, config, args)?;
        Ok(match view {
            Some(view) => view.apply(value),
            None => value,
        })
    }
}

/// The census summary/paging view (craft-anything adoption
/// item 3, plan row 1 residual; charter fence opened by Owner
/// ruling 2026-12-05). Census tools (`census_*`) accept three
/// optional arguments, following the proof tools'
/// `detail: summary | complete` precedent (SPEC §6.1 shape):
///
/// - `detail`: `"complete"` (default) returns the handler's
///   evidence unchanged; `"summary"` replaces each finding's
///   `facts` with the SHA-256 digest of their canonical form
///   (`facts_digest`), keeping `kind`, `confidence`, and
///   `location` — enough to browse a large census and to cite
///   a finding, without paying its payload.
/// - `page` / `page_size`: page the findings array (page is
///   zero-based; page_size defaults to 50, bound 500).
///
/// The view is applied centrally here, at dispatch, so every
/// census tool gains the arguments with one implementation and
/// no per-handler drift. With no view arguments present the
/// handler's result is returned byte-identical — the
/// compatibility contract for existing consumers (phlow's
/// 40,000-char tool-result cap discipline, SPEC §4.1.3, is
/// served by callers opting into `summary`; nothing about the
/// default payload changes). A `view` block naming the applied
/// view and the findings totals is added whenever a view is
/// applied. Non-census tools are untouched: the proof tools'
/// own `detail` handling is theirs.
struct CensusView {
    detail_summary: bool,
    page: u64,
    page_size: u64,
}

const CENSUS_PAGE_SIZE_DEFAULT: u64 = 50;
const CENSUS_PAGE_SIZE_MAX: u64 = 500;

impl CensusView {
    fn parse(name: &str, args: &Value) -> Result<Option<Self>, FathomError> {
        if !name.starts_with("census_") {
            return Ok(None);
        }
        let detail = args.get("detail");
        let page = args.get("page");
        let page_size = args.get("page_size");
        if detail.is_none() && page.is_none() && page_size.is_none() {
            return Ok(None);
        }
        let detail_summary = match detail.and_then(Value::as_str) {
            None | Some("complete") => false,
            Some("summary") => true,
            Some(other) => {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "tool '{name}': argument 'detail' must be \"summary\" or \"complete\", got \"{other}\""
                    ),
                ));
            }
        };
        let page = match page {
            None => 0,
            Some(v) => v.as_u64().ok_or_else(|| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!("tool '{name}': argument 'page' must be a non-negative integer"),
                )
            })?,
        };
        let page_size = match page_size {
            None => CENSUS_PAGE_SIZE_DEFAULT,
            Some(v) => {
                let n = v.as_u64().ok_or_else(|| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("tool '{name}': argument 'page_size' must be a positive integer"),
                    )
                })?;
                if n == 0 || n > CENSUS_PAGE_SIZE_MAX {
                    return Err(FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "tool '{name}': argument 'page_size' must be within 1..={CENSUS_PAGE_SIZE_MAX}"
                        ),
                    ));
                }
                n
            }
        };
        Ok(Some(CensusView {
            detail_summary,
            page,
            page_size,
        }))
    }

    fn apply(self, mut result: Value) -> Value {
        let Some(object) = result.as_object_mut() else {
            return result;
        };
        let Some(findings) = object.get_mut("findings").and_then(Value::as_array_mut) else {
            return result;
        };
        let total = findings.len() as u64;
        if self.detail_summary {
            for finding in findings.iter_mut() {
                let Some(f) = finding.as_object() else {
                    continue;
                };
                let mut summary = serde_json::Map::new();
                if let Some(kind) = f.get("kind") {
                    summary.insert("kind".to_string(), kind.clone());
                }
                if let Some(confidence) = f.get("confidence") {
                    summary.insert("confidence".to_string(), confidence.clone());
                }
                if let Some(location) = f.get("location") {
                    summary.insert("location".to_string(), location.clone());
                }
                if let Some(facts) = f.get("facts") {
                    summary.insert(
                        "facts_digest".to_string(),
                        Value::String(crate::proof::value_digest(facts)),
                    );
                }
                *finding = Value::Object(summary);
            }
        }
        let start = (self.page.saturating_mul(self.page_size)).min(total) as usize;
        let end = (start as u64).saturating_add(self.page_size).min(total) as usize;
        let returned = (end - start) as u64;
        findings.drain(..start);
        findings.truncate(returned as usize);
        object.insert(
            "view".to_string(),
            json!({
                "detail": if self.detail_summary { "summary" } else { "complete" },
                "findings_returned": returned,
                "findings_total": total,
                "page": self.page,
                "page_size": self.page_size,
            }),
        );
        result
    }
}

/// Add the census view arguments to one descriptor's input
/// schema, in place, when the tool is a census tool. Existing
/// properties are never overwritten.
fn augment_census_schema(descriptor: &mut ToolDescriptor) {
    if !descriptor.name.starts_with("census_") {
        return;
    }
    let Some(schema) = descriptor.input_schema.as_object_mut() else {
        return;
    };
    let properties = schema
        .entry("properties")
        .or_insert_with(|| json!({}))
        .as_object_mut();
    let Some(properties) = properties else {
        return;
    };
    properties.entry("detail".to_string()).or_insert_with(|| {
        json!({
            "type": "string",
            "enum": ["summary", "complete"],
            "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
        })
    });
    properties.entry("page".to_string()).or_insert_with(|| {
        json!({
            "type": "integer",
            "minimum": 0,
            "description": "Zero-based page of the findings array to return, with 'page_size'.",
        })
    });
    properties.entry("page_size".to_string()).or_insert_with(|| {
        json!({
            "type": "integer",
            "minimum": 1,
            "maximum": 500,
            "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
        })
    });
}

/// The `session_info` result: identity and discovery (SPEC §4).
pub fn session_info(config: &Config, registry: &Registry) -> Value {
    let descriptors = registry.descriptors();
    let available = descriptors
        .iter()
        .filter(|d| d.availability == Availability::Available)
        .count();
    json!({
        "product": crate::PRODUCT_NAME,
        "version": crate::VERSION,
        "source_revision": crate::SOURCE_REVISION,
        "catalog_digest": registry.catalog_digest(),
        "tools_total": descriptors.len(),
        "tools_available": available,
        "tools": descriptors,
        "tool_profile": config.tool_profile.spec_string(),
        "target_roots": config.target_roots.len(),
        "allow_tools": config.allow_tools,
        "state_dir": config.state_dir.display().to_string(),
    })
}

/// A descriptor with `Available` availability; providers flip
/// scaffolded entries by registering a handler instead of a
/// scaffold (see [`Registry::register_not_implemented`]).
pub fn descriptor(
    name: &str,
    tool_class: ToolClass,
    provider: &str,
    description: &str,
    input_schema: Value,
) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_string(),
        tool_class,
        provider: provider.to_string(),
        description: description.to_string(),
        input_schema,
        output_schema: None,
        availability: Availability::Available,
    }
}

/// The shared `{target}` input schema most read tools use.
pub fn target_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "Path under a configured target root"},
        },
        "required": ["target"],
        "additionalProperties": false,
    })
}

/// The empty input schema (discovery tools).
pub fn empty_schema() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

/// Extract a required string argument from tool arguments.
pub fn require_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, FathomError> {
    args.get(field).and_then(Value::as_str).ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("argument '{field}' is required and must be a string"),
        )
    })
}

/// Extract an optional string argument from tool arguments.
pub fn optional_str<'a>(args: &'a Value, field: &str) -> Option<&'a str> {
    args.get(field).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigFile;
    use serde_json::json;

    fn descriptor(name: &str, class: ToolClass) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_string(),
            tool_class: class,
            provider: "test".to_string(),
            description: "test tool".to_string(),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            availability: Availability::Available,
        }
    }

    fn config(allow: &[&str]) -> Config {
        Config::from_file_form(ConfigFile {
            allow_tools: Some(allow.iter().map(|s| s.to_string()).collect()),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    #[test]
    fn adversarial_unknown_tool_is_invalid_request() {
        let registry = Registry::new();
        let err = registry.call(&config(&[]), "nope", &json!({})).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn adversarial_policy_denies_before_handler_runs() {
        let mut registry = Registry::new();
        registry.register(
            descriptor("capture_process", ToolClass::Execute),
            Arc::new(|_, _, _| panic!("handler must not run when policy denies")),
        );
        let err = registry
            .call(&config(&[]), "capture_process", &json!({}))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
    }

    #[test]
    fn adversarial_scaffold_answers_not_implemented_not_success() {
        let mut registry = Registry::new();
        registry
            .register_not_implemented(descriptor("observe_browser", ToolClass::Observe), "§9.4");
        let err = registry
            .call(&config(&["observe_browser"]), "observe_browser", &json!({}))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
        assert_eq!(err.details.unwrap()["status"], "not_implemented");
    }

    #[test]
    fn validation_registered_read_tool_runs() {
        let mut registry = Registry::new();
        registry.register(
            descriptor("session_info", ToolClass::Read),
            Arc::new(|_, _, _| Ok(json!({"ok": true}))),
        );
        let value = registry
            .call(&config(&[]), "session_info", &json!({}))
            .unwrap();
        assert_eq!(value["ok"], true);
    }

    #[test]
    fn validation_session_info_reports_the_embedded_source_revision() {
        // Q3 (D-092): the build-time source revision is part of
        // the producer identity session_info reports.
        let registry = Registry::new();
        let info = session_info(&config(&[]), &registry);
        assert_eq!(info["source_revision"], crate::SOURCE_REVISION);
        assert!(!crate::SOURCE_REVISION.is_empty());
    }

    #[test]
    fn validation_descriptors_are_alphabetical() {
        let mut registry = Registry::new();
        for name in ["zebra_tool", "alpha_tool", "middle_tool"] {
            registry.register(
                descriptor(name, ToolClass::Read),
                Arc::new(|_, _, _| Ok(json!({}))),
            );
        }
        let names: Vec<String> = registry
            .descriptors()
            .iter()
            .map(|d| d.name.clone())
            .collect();
        assert_eq!(names, vec!["alpha_tool", "middle_tool", "zebra_tool"]);
    }

    fn registry_with_providers() -> Registry {
        let mut registry = Registry::new();
        for (name, provider) in [
            ("session_info", "core"),
            ("spec_record", "spec"),
            ("analyze_function", "ghidra"),
            ("build_video_guide", "video"),
        ] {
            let mut tool = descriptor(name, ToolClass::Read);
            tool.provider = provider.to_string();
            registry.register(tool, Arc::new(|_, _, _| Ok(json!({}))));
        }
        registry
    }

    #[test]
    fn validation_retain_profile_keeps_core_and_spec_only() {
        let mut registry = registry_with_providers();
        registry.retain_profile(&ToolProfile::default());
        let names: Vec<String> = registry
            .descriptors()
            .iter()
            .map(|d| d.name.clone())
            .collect();
        assert_eq!(names, vec!["session_info", "spec_record"]);
    }

    #[test]
    fn validation_retain_profile_full_is_a_noop() {
        let mut registry = registry_with_providers();
        let before = registry.catalog_digest();
        registry.retain_profile(&ToolProfile::full());
        assert_eq!(registry.len(), 4);
        assert_eq!(registry.catalog_digest(), before);
    }

    #[test]
    fn validation_retain_profile_pack_keeps_its_lane() {
        let mut registry = registry_with_providers();
        registry.retain_profile(&ToolProfile::parse("media").unwrap());
        let names: Vec<String> = registry
            .descriptors()
            .iter()
            .map(|d| d.name.clone())
            .collect();
        assert_eq!(
            names,
            vec!["build_video_guide", "session_info", "spec_record"]
        );
    }
}

#[cfg(test)]
mod census_view_tests {
    use super::*;
    use crate::config::ConfigFile;
    use serde_json::json;

    fn config(allow: &[&str]) -> Config {
        Config::from_file_form(ConfigFile {
            allow_tools: Some(allow.iter().map(|s| s.to_string()).collect()),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn census_registry() -> Registry {
        let mut registry = Registry::new();
        registry.register(
            ToolDescriptor {
                name: "census_fake".to_string(),
                tool_class: ToolClass::Observe,
                provider: "test".to_string(),
                description: "fake census".to_string(),
                input_schema: target_schema(),
                output_schema: None,
                availability: Availability::Available,
            },
            Arc::new(|_, _, _| {
                let findings: Vec<Value> = (0..5)
                    .map(|i| {
                        json!({
                            "kind": "item",
                            "confidence": "observed",
                            "location": format!("row {i}"),
                            "facts": {"index": i, "payload": "x".repeat(512)},
                        })
                    })
                    .collect();
                Ok(json!({"tool": "census_fake", "findings": findings}))
            }),
        );
        registry
    }

    #[test]
    fn census_schema_gains_view_arguments_non_census_does_not() {
        let registry = census_registry();
        let d = &registry.descriptors()[0];
        let props = &d.input_schema["properties"];
        assert!(props.get("detail").is_some());
        assert!(props.get("page").is_some());
        assert!(props.get("page_size").is_some());
        // The pre-existing target property is untouched.
        assert!(props.get("target").is_some());
    }

    #[test]
    fn census_default_result_is_byte_identical() {
        // Consumer compatibility: no view arguments, no change —
        // the phlow-facing default payload is exactly the
        // handler's evidence.
        let registry = census_registry();
        let plain = registry
            .call(
                &config(&["census_fake"]),
                "census_fake",
                &json!({"target": "x"}),
            )
            .unwrap();
        assert!(plain.get("view").is_none());
        assert_eq!(plain["findings"].as_array().unwrap().len(), 5);
        assert!(plain["findings"][0].get("facts").is_some());
    }

    #[test]
    fn census_summary_view_replaces_facts_with_digest_and_shrinks() {
        let registry = census_registry();
        let cfg = config(&["census_fake"]);
        let plain = registry
            .call(&cfg, "census_fake", &json!({"target": "x"}))
            .unwrap();
        let summary = registry
            .call(
                &cfg,
                "census_fake",
                &json!({"target": "x", "detail": "summary"}),
            )
            .unwrap();
        assert_eq!(summary["view"]["detail"], "summary");
        assert_eq!(summary["view"]["findings_total"], 5);
        let f0 = &summary["findings"][0];
        assert!(f0.get("facts").is_none());
        assert_eq!(f0["kind"], "item");
        assert_eq!(f0["facts_digest"].as_str().unwrap().len(), 64);
        assert!(
            serde_json::to_string(&summary).unwrap().len()
                < serde_json::to_string(&plain).unwrap().len()
        );
    }

    #[test]
    fn census_paging_slices_findings_and_reports_totals() {
        let registry = census_registry();
        let page = registry
            .call(
                &config(&["census_fake"]),
                "census_fake",
                &json!({"target": "x", "page": 1, "page_size": 2}),
            )
            .unwrap();
        assert_eq!(page["view"]["findings_total"], 5);
        assert_eq!(page["view"]["findings_returned"], 2);
        let locs: Vec<&str> = page["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["location"].as_str().unwrap())
            .collect();
        assert_eq!(locs, vec!["row 2", "row 3"]);
    }

    #[test]
    fn census_bad_view_arguments_are_refused() {
        let registry = census_registry();
        let cfg = config(&["census_fake"]);
        for args in [
            json!({"target": "x", "detail": "partial"}),
            json!({"target": "x", "page": -1}),
            json!({"target": "x", "page_size": 0}),
            json!({"target": "x", "page_size": 501}),
        ] {
            let err = registry.call(&cfg, "census_fake", &args).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidRequest, "{args}");
        }
    }

    #[test]
    fn descriptor_without_output_schema_serializes_without_the_key() {
        // Byte-stability for the descriptor consumers (session_info,
        // the A2A card): an undeclared tool's serialized descriptor
        // must not gain the field.
        let plain = descriptor(
            "plain",
            ToolClass::Read,
            "test",
            "test tool",
            json!({"type": "object"}),
        );
        let value = serde_json::to_value(&plain).unwrap();
        assert!(
            value.get("output_schema").is_none(),
            "no output_schema key while undeclared: {value}"
        );
    }

    #[test]
    fn descriptor_with_output_schema_carries_it_through_the_registry() {
        let schema = json!({"type": "object", "required": ["tool"]});
        let declared = descriptor(
            "declared",
            ToolClass::Read,
            "test",
            "test tool",
            json!({"type": "object"}),
        )
        .with_output_schema(schema.clone());
        let value = serde_json::to_value(&declared).unwrap();
        assert_eq!(value["output_schema"], schema);

        let mut registry = Registry::new();
        registry.register(declared, Arc::new(|_, _, _| Ok(json!({}))));
        let listed = registry.descriptors();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].output_schema.as_ref(), Some(&schema));
    }
}
