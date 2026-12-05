//! fathom-web: the public Notion page-tree lane.
//!
//! One tool, `web_notion_tree`: given the URL of a public
//! Notion page, walk its complete block tree — the root page
//! and every child page, however deep — and return it as
//! deterministic markdown plus a block census.
//!
//! Why this exists: a public Notion page is a JavaScript
//! shell whose text is served in per-page chunks through
//! `loadCachedPageChunkV2`; a flat text fetch sees only the
//! root page's first chunk and misses every subsection that
//! lives on a child page. This lane reads the chunk API the
//! page itself uses, under the estate's fetch discipline:
//! public pages only, Notion hosts only, an owned `curl`
//! child under a fixed flag template with no credential
//! slot, named caps everywhere, and cap hits reported as
//! truncation flags rather than absorbed silently.
//!
//! The crate also carries the stand-in backend (see
//! [`standin`]): record a site's network answers into a
//! versioned `standin.json`, verify the recording, and
//! replay it as a local loopback mock server so behaviour
//! checks for web-backed targets can run offline.
//!
//! The tool is Observe-class: the operator names it in
//! `allow_tools` before it may run (policy-first dispatch,
//! SPEC §8), because it causes network egress.
#![forbid(unsafe_code)]

mod render;
pub mod standin;
mod transport;
mod tree;
mod url;

use std::sync::Arc;

use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{WEB_DEPTH_MAX, WEB_MARKDOWN_BYTES_MAX, WEB_PAGES_MAX};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, require_str};
use transport::{CurlTransport, NotionTransport};
use url::{page_id_from_html, validate_page_url};

/// Register this provider's tools with the registry.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "web_notion_tree",
            ToolClass::Observe,
            "web",
            "Extract one public Notion page's complete block tree: the root page and every child page recursively, returned as deterministic markdown plus a per-page block census with a SHA-256 digest. Public pages on Notion hosts only; bounded by named caps, with truncation reported, never silent",
            json!({
                "type": "object",
                "properties": {
                    "include_raw": {"type": "boolean",
                        "description": "Also return the merged block map under `blocks` (default false)"},
                    "max_depth": {"type": "integer", "minimum": 0,
                        "description": "Child-page depth to walk (default and hard cap: WEB_DEPTH_MAX)"},
                    "max_pages": {"type": "integer", "minimum": 1,
                        "description": "Pages to fetch at most (default and hard cap: WEB_PAGES_MAX)"},
                    "url": {"type": "string",
                        "description": "A public Notion page URL (notion.so, notion.site, or a *.notion.site workspace)"},
                },
                "required": ["url"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(web_notion_tree),
    );
    registry.register(
        descriptor(
            "web_standin_record",
            ToolClass::Observe,
            "web",
            "Record a site's network answers into a versioned standin.json under the web state dir: fetch a bounded list of requests from one base URL (HTTPS, or HTTP on loopback only) with an owned curl child, store status, kept headers and exact body bytes with SHA-256 digests, and drop credential-shaped response headers at record time",
            json!({
                "type": "object",
                "properties": {
                    "base_url": {"type": "string",
                        "description": "Base URL the requests are made against (https, or http on a loopback host)"},
                    "name": {"type": "string",
                        "description": "Recording file name inside the stand-in dir (plain *.json name; default standin.json)"},
                    "requests": {"type": "array", "minItems": 1,
                        "description": "Requests to record, in order: {method, path (path-and-query starting with '/'), body (optional text)}",
                        "items": {"type": "object",
                            "properties": {
                                "body": {"type": "string"},
                                "method": {"type": "string"},
                                "path": {"type": "string"},
                            },
                            "required": ["method", "path"],
                            "additionalProperties": false}},
                },
                "required": ["base_url", "requests"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(web_standin_record),
    );
    registry.register(
        descriptor(
            "web_standin_verify",
            ToolClass::Read,
            "web",
            "Verify one recorded standin.json in the stand-in dir: format and version, every body digest, and the file digest. A mutated recording fails with a typed refusal and is never replayed",
            json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string",
                        "description": "Recording file name inside the stand-in dir (plain *.json name)"},
                },
                "required": ["name"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(web_standin_verify),
    );
    registry.register(
        descriptor(
            "web_standin_start",
            ToolClass::Execute,
            "web",
            "Start replaying one verified standin.json as a local mock server bound to 127.0.0.1 on an ephemeral port; recorded answers are served byte-for-byte, unknown paths get a 404 naming the nearest recorded paths. Refuses a mutated recording and refuses if a replay server is already running",
            json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string",
                        "description": "Recording file name inside the stand-in dir (plain *.json name)"},
                },
                "required": ["name"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(web_standin_start),
    );
    registry.register(
        descriptor(
            "web_standin_stop",
            ToolClass::Execute,
            "web",
            "Stop the running stand-in replay server and report how many answers it served and how many requests it refused",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ),
        Arc::new(web_standin_stop),
    );
}

/// An optional integer cap argument: absent means the hard
/// cap; a value outside `min..=hard` is a typed refusal (the
/// caller may only ever narrow a bound, never widen it).
fn optional_cap(args: &Value, field: &str, min: u64, hard: usize) -> Result<usize, FathomError> {
    match args.get(field) {
        None => Ok(hard),
        Some(value) => {
            let n = value.as_u64().ok_or_else(|| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!("argument '{field}' must be an integer"),
                )
            })?;
            if n < min || n > hard as u64 {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!("argument '{field}' must be within {min}..={hard} (got {n})"),
                ));
            }
            Ok(n as usize)
        }
    }
}

fn web_notion_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let url = validate_page_url(require_str(args, "url")?)?;
    let max_pages = optional_cap(args, "max_pages", 1, WEB_PAGES_MAX)?;
    let max_depth = optional_cap(args, "max_depth", 0, WEB_DEPTH_MAX)?;
    let include_raw = args
        .get("include_raw")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let scratch = config.state_dir.join("web");
    std::fs::create_dir_all(&scratch).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!(
                "cannot create the web scratch dir {}: {e}",
                scratch.display()
            ),
        )
    })?;
    let transport = CurlTransport {
        program: config.web.fetcher_program.clone(),
        scratch,
    };
    let html = transport.fetch_page_html(&url)?;
    let root_page_id = page_id_from_html(&html)?;
    let assembled = tree::assemble(&transport, &root_page_id, max_pages, max_depth)?;
    let rendered = render::render(&assembled);
    let markdown_sha256 = sha256_hex(rendered.markdown.as_bytes());
    let (markdown, markdown_truncated) = if rendered.markdown.len() > WEB_MARKDOWN_BYTES_MAX {
        let mut cut = WEB_MARKDOWN_BYTES_MAX;
        while !rendered.markdown.is_char_boundary(cut) {
            cut -= 1;
        }
        (rendered.markdown[..cut].to_string(), true)
    } else {
        (rendered.markdown.clone(), false)
    };
    let mut redacted_block_ids: Vec<&String> = assembled.redacted_ids.iter().collect();
    redacted_block_ids.sort();
    let missing_block_ids: Vec<&String> = rendered.missing_block_ids.iter().collect();
    let pages: Vec<Value> = assembled
        .pages
        .iter()
        .map(|page| {
            let mut record = json!({
                "block_count": page.block_count,
                "chunk_truncated": page.chunk_truncated,
                "depth": page.depth,
                "id": page.id,
                "title": page.title,
            });
            if let Some(error) = &page.error {
                record["error"] = json!(error);
            }
            record
        })
        .collect();
    let mut result = json!({
        "block_type_counts": assembled.block_type_counts,
        "blocks_truncated": assembled.blocks_truncated,
        "depth_truncated": assembled.depth_truncated,
        "fetcher": config.web.fetcher_program.display().to_string(),
        "markdown": markdown,
        "markdown_sha256": markdown_sha256,
        "markdown_truncated": markdown_truncated,
        "missing_blocks": rendered.missing_block_ids.len(),
        "missing_block_ids": missing_block_ids,
        "pages": pages,
        "pages_truncated": assembled.pages_truncated,
        "redacted_block_ids": redacted_block_ids,
        "redacted_records": assembled.redacted_ids.len(),
        "root_page_id": root_page_id,
        "root_url": url,
        "total_blocks": assembled.blocks.len(),
    });
    if include_raw {
        result["blocks"] = Value::Object(
            assembled
                .blocks
                .iter()
                .map(|(id, block)| (id.clone(), block.clone()))
                .collect(),
        );
    }
    Ok(result)
}

/// The directory recordings live in, under the web state dir.
fn standin_dir(config: &Config) -> Result<std::path::PathBuf, FathomError> {
    let dir = config.state_dir.join("web").join("standins");
    std::fs::create_dir_all(&dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot create the stand-in dir {}: {e}", dir.display()),
        )
    })?;
    Ok(dir)
}

fn web_standin_record(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let base_url = require_str(args, "base_url")?;
    let raw_requests = args.get("requests").cloned().unwrap_or(Value::Null);
    let requests: Vec<standin::RecordRequest> =
        serde_json::from_value(raw_requests).map_err(|e| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                format!("argument 'requests' must be an array of {{method, path, body?}}: {e}"),
            )
        })?;
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("standin.json");
    let dir = standin_dir(config)?;
    let path = standin::standin_file(&dir, name)?;
    let scratch = config.state_dir.join("web");
    let fetcher = standin::CurlFetcher {
        program: config.web.fetcher_program.clone(),
        scratch,
    };
    let recorded = standin::record(&fetcher, base_url, &requests)?;
    let bytes = recorded.to_bytes()?;
    std::fs::write(&path, &bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot write the stand-in file {}: {e}", path.display()),
        )
    })?;
    let routes: Vec<Value> = recorded
        .entries
        .iter()
        .map(|entry| {
            json!({
                "body_bytes": standin::entry_body(entry).map(|b| b.len()).unwrap_or(0),
                "body_sha256": entry.body_sha256,
                "method": entry.method,
                "path": entry.path,
                "status": entry.status,
            })
        })
        .collect();
    Ok(json!({
        "base_url": recorded.base_url,
        "digest": recorded.digest,
        "dropped_headers": recorded.dropped_headers,
        "entries": recorded.entries.len(),
        "file": name,
        "format": standin::STANDIN_FORMAT,
        "path": path.display().to_string(),
        "routes": routes,
        "version": recorded.version,
    }))
}

fn web_standin_verify(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let name = require_str(args, "name")?;
    let dir = standin_dir(config)?;
    let path = standin::standin_file(&dir, name)?;
    let recorded = standin::StandIn::load(&path)?;
    Ok(json!({
        "base_url": recorded.base_url,
        "digest": recorded.digest,
        "dropped_headers": recorded.dropped_headers,
        "entries": recorded.entries.len(),
        "file": name,
        "format": recorded.format,
        "valid": true,
        "version": recorded.version,
    }))
}

fn web_standin_start(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let name = require_str(args, "name")?;
    let dir = standin_dir(config)?;
    let path = standin::standin_file(&dir, name)?;
    // Load verifies: a mutated recording is refused here and
    // never reaches the replay server.
    let recorded = standin::StandIn::load(&path)?;
    let (url, port, entries) = standin::start_running(recorded)?;
    Ok(json!({
        "entries": entries,
        "file": name,
        "port": port,
        "url": url,
    }))
}

fn web_standin_stop(
    _registry: &Registry,
    _config: &Config,
    _args: &Value,
) -> Result<Value, FathomError> {
    let (served, refused) = standin::stop_running()?;
    Ok(json!({
        "refused": refused,
        "served": served,
        "stopped": true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::{ConfigFile, ProvidersFile, WebProviderFile};
    use fathom_core::registry::Registry as Reg;

    fn registry() -> Reg {
        let mut registry = Reg::new();
        register(&mut registry);
        registry
    }

    fn config(allow: &[&str]) -> Config {
        Config::from_file_form(ConfigFile {
            allow_tools: Some(allow.iter().map(|s| s.to_string()).collect()),
            providers: Some(ProvidersFile {
                web: Some(WebProviderFile {
                    fetcher_program: None,
                }),
                ..ProvidersFile::default()
            }),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    #[test]
    fn adversarial_observe_tool_is_denied_without_allow_tools() {
        let registry = registry();
        let err = registry
            .call(
                &config(&[]),
                "web_notion_tree",
                &json!({"url": "https://noggi3d.notion.site/x"}),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
    }

    #[test]
    fn adversarial_non_notion_url_is_refused_before_any_fetch() {
        let registry = registry();
        let err = registry
            .call(
                &config(&["web_notion_tree"]),
                "web_notion_tree",
                &json!({"url": "https://example.com/page"}),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn adversarial_cap_above_hard_max_is_refused() {
        let registry = registry();
        let err = registry
            .call(
                &config(&["web_notion_tree"]),
                "web_notion_tree",
                &json!({"url": "https://noggi3d.notion.site/x", "max_pages": 100000}),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn validation_catalog_carries_the_tool_as_observe() {
        let registry = registry();
        let descriptors = registry.descriptors();
        assert_eq!(descriptors.len(), 5);
        assert_eq!(descriptors[0].name, "web_notion_tree");
        assert_eq!(descriptors[1].name, "web_standin_record");
        assert_eq!(descriptors[1].tool_class.as_str(), "observe");
        assert_eq!(descriptors[2].name, "web_standin_start");
        assert_eq!(descriptors[2].tool_class.as_str(), "execute");
        assert_eq!(descriptors[3].name, "web_standin_stop");
        assert_eq!(descriptors[4].name, "web_standin_verify");
        assert_eq!(descriptors[4].tool_class.as_str(), "read");
        assert_eq!(descriptors[0].tool_class.as_str(), "observe");
        assert_eq!(descriptors[0].provider, "web");
    }
}
