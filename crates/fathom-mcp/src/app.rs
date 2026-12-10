//! The MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`).
//!
//! One read-only App: the surface index + verdict-pack census.
//! The server advertises the Apps extension in its capabilities,
//! declares the index as an ordinary `ui://` resource carrying
//! the Apps MIME type, and links it from `session_info` via the
//! tool definition's `_meta.ui.resourceUri`. The HTML is a single
//! self-contained file (no external origins — the resource's
//! `_meta.ui.csp` allows none) rendered at read time from the
//! launched profile's live catalog: per-provider availability
//! (`tools_total` / `tools_available` / `catalog_digest`, the
//! same facts `session_info` reports) plus the serve-verdict
//! census (available / not-implemented / unavailable counts).
//!
//! Render bound: the read computes over the in-memory registry
//! only — no tool handler runs, no engine or member session is
//! spawned, no file is read. That is this surface's equivalent
//! of the gunsmith pilot's `live: false` bound.
//!
//! Graceful degradation is structural, not a fallback path:
//! `session_info` keeps returning the complete catalog facts as
//! its ordinary text result whether or not the client declared
//! the extension. The App is an enhancement for hosts that
//! render it, never the only path to the data.

use std::collections::BTreeMap;

use rmcp::model::{MetaObject, Resource};
use serde_json::{Map, Value, json};

use fathom_core::config::Config;
use fathom_core::registry::{Availability, Registry, session_info};

/// The Apps extension identifier (SEP-1865).
pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

/// The one Apps resource this server serves.
pub const INDEX_URI: &str = "ui://fathom/surface-index";

/// The Apps profile MIME type the index is served as.
pub const APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// The settings object advertised for the extension: the MIME
/// types this server can serve as Apps.
pub fn extension_settings() -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert("mimeTypes".to_string(), json!([APP_MIME_TYPE]));
    settings
}

/// The resource-level `_meta` for the index: the Apps `ui`
/// object. The page is fully self-contained, so the CSP allows
/// no external origins of any kind and no host permissions are
/// requested.
pub fn resource_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": [],
            },
            "permissions": {},
        }),
    );
    meta
}

/// The tool-level `_meta.ui` link value pointing a tool
/// definition at its App resource.
pub fn tool_ui_value() -> Value {
    json!({"resourceUri": INDEX_URI})
}

/// The surface index as a listable resource.
pub fn index_resource() -> Resource {
    let mut resource = Resource::new(INDEX_URI, "surface-index");
    resource.title = Some("Fathom surface index + verdict-pack census".to_string());
    resource.description = Some(
        "Fathom's launched-profile catalog rendered as an MCP App: tools by \
         provider with availability, catalog totals and digest, and the \
         serve-verdict census (available / not-implemented / unavailable). \
         The same facts are available as ordinary text from the \
         session_info tool."
            .to_string(),
    );
    resource.mime_type = Some(APP_MIME_TYPE.to_string());
    resource.meta = Some(resource_ui_meta());
    resource
}

/// The index payload, computed fresh from the live registry at
/// read time: the `session_info` identity facts plus the
/// per-provider census and the serve-verdict census.
pub fn index_payload(config: &Config, registry: &Registry) -> Value {
    let info = session_info(config, registry);
    struct ProviderAgg {
        total: u64,
        available: u64,
        tools: Vec<Value>,
    }
    let mut providers: BTreeMap<String, ProviderAgg> = BTreeMap::new();
    let (mut n_available, mut n_not_implemented, mut n_unavailable) = (0u64, 0u64, 0u64);
    for descriptor in registry.descriptors() {
        let label = match &descriptor.availability {
            Availability::Available => {
                n_available += 1;
                "available"
            }
            Availability::NotImplemented { .. } => {
                n_not_implemented += 1;
                "not_implemented"
            }
            Availability::Unavailable { .. } => {
                n_unavailable += 1;
                "unavailable"
            }
        };
        let entry = providers
            .entry(descriptor.provider.clone())
            .or_insert_with(|| ProviderAgg {
                total: 0,
                available: 0,
                tools: Vec::new(),
            });
        entry.total += 1;
        if label == "available" {
            entry.available += 1;
        }
        entry.tools.push(json!({
            "name": descriptor.name,
            "class": descriptor.tool_class.as_str(),
            "availability": label,
        }));
    }
    let providers: Vec<Value> = providers
        .into_iter()
        .map(|(provider, agg)| {
            json!({
                "provider": provider,
                "tools_total": agg.total,
                "tools_available": agg.available,
                "tools": agg.tools,
            })
        })
        .collect();
    json!({
        "product": info["product"],
        "version": info["version"],
        "source_revision": info["source_revision"],
        "tool_profile": info["tool_profile"],
        "tools_total": info["tools_total"],
        "tools_available": info["tools_available"],
        "catalog_digest": info["catalog_digest"],
        "providers": providers,
        "verdict_census": {
            "available": n_available,
            "not_implemented": n_not_implemented,
            "unavailable": n_unavailable,
        },
        "generated_by": "fathom surface-index (MCP Apps)",
    })
}

/// Render the surface-index HTML from a live registry snapshot.
pub fn render_index(config: &Config, registry: &Registry) -> String {
    embed_payload(&index_payload(config, registry))
}

/// Embed a JSON payload in the page. The payload rides in an
/// `application/json` script block; `<` is escaped so a tool or
/// provider name can never close the block early.
fn embed_payload(payload: &Value) -> String {
    let raw = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let safe = raw.replace('<', "\\u003c");
    PAGE.replace("__INDEX_PAYLOAD__", &safe)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Fathom — surface index</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
  h1 { font-size: 1.15rem; margin: 0 0 .25rem; }
  .sub { color: #555; font-size: .85rem; margin-bottom: .75rem; word-break: break-all; }
  .chips { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .9rem; }
  .chip { border: 1px solid #bbb; border-radius: 999px; padding: .15rem .6rem; font-size: .8rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #ddd; text-align: left; padding: .3rem .45rem; vertical-align: top; }
  .state-available { color: #146c2e; }
  .state-not_implemented { color: #9a6a00; }
  .state-unavailable { color: #b3261e; }
  h2 { font-size: 1rem; margin: 1.1rem 0 .4rem; }
</style>
</head>
<body>
<h1>Surface index</h1>
<div class="sub" id="sub">Loading catalog…</div>
<div class="chips" id="chips"></div>
<div id="providers"></div>
<script type="application/json" id="index-data">__INDEX_PAYLOAD__</script>
<script>
"use strict";
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
  });
}
function render(payload) {
  document.getElementById("sub").textContent =
    payload.product + " " + payload.version + " · profile " + payload.tool_profile +
    " · " + payload.tools_available + "/" + payload.tools_total +
    " tools available · catalog " + payload.catalog_digest;
  var chips = document.getElementById("chips");
  chips.innerHTML = "";
  var verdict = payload.verdict_census || {};
  Object.keys(verdict).sort().forEach(function (k) {
    var span = document.createElement("span");
    span.className = "chip";
    span.textContent = k + ": " + verdict[k];
    chips.appendChild(span);
  });
  var box = document.getElementById("providers");
  box.innerHTML = "";
  (payload.providers || []).forEach(function (p) {
    var h = document.createElement("h2");
    h.textContent = p.provider + " — " + p.tools_available + "/" + p.tools_total + " available";
    box.appendChild(h);
    var table = document.createElement("table");
    var tbody = document.createElement("tbody");
    (p.tools || []).forEach(function (t) {
      var tr = document.createElement("tr");
      tr.innerHTML =
        "<td>" + esc(t.name) + "</td><td>" + esc(t.class) + "</td>" +
        '<td class="state-' + esc(t.availability) + '">' + esc(t.availability) + "</td>";
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    box.appendChild(table);
  });
}
var initial = JSON.parse(document.getElementById("index-data").textContent);
render(initial);
// MCP Apps bridge (SEP-1865): when a host renders this page, it
// answers ui/initialize over postMessage; the app may then ask
// the host to call session_info and push the fresh result back
// as ui/notifications/tool-result. If no host answers, the
// embedded snapshot above stands — degradation is the default.
(function () {
  if (window.parent === window) return;
  var nextId = 1;
  var pending = {};
  window.addEventListener("message", function (ev) {
    var msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id != null && pending[msg.id]) {
      var done = pending[msg.id];
      delete pending[msg.id];
      done(msg.result);
    } else if (msg.method === "ui/notifications/tool-result") {
      var content = (msg.params && msg.params.content) || [];
      for (var i = 0; i < content.length; i++) {
        if (content[i].type === "text") {
          try {
            var fresh = JSON.parse(content[i].text);
            if (fresh.catalog_digest) { initial.catalog_digest = fresh.catalog_digest; }
            render(initial);
          } catch (e) { /* keep the embedded snapshot */ }
        }
      }
    }
  });
  function send(method, params) {
    return new Promise(function (resolve) {
      var id = nextId++;
      pending[id] = resolve;
      window.parent.postMessage({jsonrpc: "2.0", id: id, method: method, params: params}, "*");
    });
  }
  send("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "fathom-surface-index", version: "1"},
    appCapabilities: {}
  }).then(function () {
    return send("tools/call", {name: "session_info", arguments: {}});
  }).catch(function () { /* embedded snapshot stands */ });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::policy::ToolClass;
    use fathom_core::registry::ToolDescriptor;
    use std::sync::Arc;

    fn registry_with(names: &[(&str, &str)]) -> Registry {
        let mut registry = Registry::new();
        for (name, provider) in names {
            registry.register(
                ToolDescriptor {
                    name: name.to_string(),
                    tool_class: ToolClass::Read,
                    provider: provider.to_string(),
                    description: "fixture".to_string(),
                    input_schema: json!({"type": "object"}),
                    availability: Availability::Available,
                },
                Arc::new(|_, _, _| Ok(json!({}))),
            );
        }
        registry
    }

    #[test]
    fn payload_cannot_close_the_script_block() {
        let payload = json!({"x": "</script><script>alert(1)</script>"});
        let page = embed_payload(&payload);
        // The only literal closing script tags are the template's own two.
        assert_eq!(page.matches("</script>").count(), 2);
        assert!(page.contains("\\u003c/script>"));
    }

    #[test]
    fn index_resource_carries_the_apps_shape() {
        let resource = index_resource();
        assert_eq!(resource.uri, INDEX_URI);
        assert_eq!(resource.mime_type.as_deref(), Some(APP_MIME_TYPE));
        let meta = resource.meta.expect("resource _meta");
        let ui = meta.get("ui").expect("ui object");
        assert_eq!(ui["csp"]["connectDomains"], json!([]));
        assert_eq!(ui["csp"]["resourceDomains"], json!([]));
        assert_eq!(ui["csp"]["frameDomains"], json!([]));
        assert_eq!(ui["csp"]["baseUriDomains"], json!([]));
        assert_eq!(ui["permissions"], json!({}));
    }

    #[test]
    fn extension_settings_name_the_apps_mime_type() {
        let settings = extension_settings();
        assert_eq!(settings["mimeTypes"], json!([APP_MIME_TYPE]));
    }

    #[test]
    fn payload_renders_the_live_catalog_by_provider() {
        let config = Config::restrictive_default();
        let registry = registry_with(&[("alpha_tool", "core"), ("beta_tool", "native")]);
        let payload = index_payload(&config, &registry);
        assert_eq!(payload["tools_total"], json!(2));
        assert_eq!(payload["tools_available"], json!(2));
        assert_eq!(payload["verdict_census"]["available"], json!(2));
        let providers = payload["providers"].as_array().expect("providers");
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0]["provider"], json!("core"));
        assert_eq!(providers[0]["tools"][0]["name"], json!("alpha_tool"));
        let page = render_index(&config, &registry);
        assert!(page.contains("\"name\":\"alpha_tool\""), "page: {page}");
        assert!(page.contains("id=\"index-data\""));
    }
}
