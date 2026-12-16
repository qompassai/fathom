//! JavaScript/Electron provider (SPEC §9.2).
//!
//! oxc parses each module; facts are imports, exports, the
//! module graph, and the Electron boundary (IPC channels,
//! `contextBridge` exposures, window preferences). ASAR archives
//! are read by a hand-implemented reader for the pickle-framed
//! format, cross-validated against archives produced by the real
//! `@electron/asar` tool (fixture test).

#![forbid(unsafe_code)]

pub mod analyzer;
pub mod app;
pub mod asar;
pub mod bundle;
pub mod runtime_match;
pub mod sourcemap;

use std::sync::Arc;

use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, target_schema};
use serde_json::json;

/// Register the JavaScript provider's tools, all implemented.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "analyze_javascript_application",
            ToolClass::Read,
            "javascript",
            "Static analysis of a JS/Electron application: modules, graph, IPC boundaries",
            target_schema(),
        ),
        Arc::new(app::analyze_javascript_application),
    );
    registry.register(
        descriptor(
            "census_js_bundle",
            ToolClass::Read,
            "javascript",
            "Built-web-app bundle census: file inventory, entry points (HTML references,              vite/webpack/esbuild manifests), the chunk graph, source-map pairing, the              recovered-source census per map, and a structural string census for              generated files without maps",
            target_schema(),
        ),
        Arc::new(bundle::census_js_bundle),
    );
    registry.register(
        descriptor(
            "inspect_asar",
            ToolClass::Read,
            "asar",
            "ASAR archive inventory: entries, sizes, offsets, unpacked flags",
            target_schema(),
        ),
        Arc::new(asar::inspect_asar),
    );
    registry.register(
        descriptor(
            "extract_asar",
            ToolClass::Observe,
            "asar",
            "Extract the packed entries of an ASAR archive into an output directory under a target root, with a sha256 manifest; unpacked entries and paths that would escape the output directory are reported in the manifest, never written",
            json!({
                "type": "object",
                "properties": {
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "target": {"type": "string", "description": "Path under a configured target root"},
                },
                "required": ["output_dir", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(asar::extract_asar),
    );
    registry.register(
        descriptor(
            "inspect_source_map",
            ToolClass::Read,
            "javascript",
            "Source-map v3 parsing: sources, sourcesContent presence, segments, and generated-to-original position mapping",
            json!({
                "type": "object",
                "properties": {
                    "generated_column": {"type": "integer", "minimum": 0},
                    "generated_line": {"type": "integer", "minimum": 0},
                    "target": {"type": "string", "description": "Path to a .map file under a configured target root"},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(sourcemap::inspect_source_map),
    );
    registry.register(
        descriptor(
            "match_js_runtime_code",
            ToolClass::Read,
            "javascript",
            "Runtime code match: line a static JS file up with what actually executed, from a V8 coverage document (Node/Electron/Chromium), reporting executed and not-executed lines and per-function call counts",
            json!({
                "type": "object",
                "properties": {
                    "coverage": {"type": "string", "description": "Path to a V8 coverage JSON document under a configured target root"},
                    "target": {"type": "string", "description": "Path to the static JS file under a configured target root"},
                },
                "required": ["coverage", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(runtime_match::match_js_runtime_code),
    );
    registry.register(
        descriptor(
            "recover_source_map_sources",
            ToolClass::Read,
            "javascript",
            "Source-map source recovery: return each source's embedded sourcesContent with its sha256, byte and line counts; sources without embedded content are reported not-recoverable, never invented",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Path to a .map file under a configured target root"},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(sourcemap::recover_source_map_sources),
    );
}
