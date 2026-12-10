//! The MCP Apps surface's protocol proof (SEP-1865).
//!
//! A scripted client drives the real `fathom` binary over stdio
//! through two sessions:
//! - Session A declares `io.modelcontextprotocol/ui` in its
//!   client capabilities: discover must advertise the extension
//!   back, the surface index must be listable and readable as a
//!   `ui://` resource with the Apps MIME type, and the
//!   `session_info` definition must carry the
//!   `_meta.ui.resourceUri` link.
//! - Session B withholds the extension: `session_info` must
//!   still return the complete catalog facts as ordinary text,
//!   byte-identical to session A's — the App is an enhancement,
//!   never the only path.
//!
//! Plus adversarial reads: an unknown `ui://` URI is a typed
//! refusal, and a URI-less read is refused at the era guard.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use rmcp::ServerHandler;
use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::registry::Registry;
use fathom_mcp_server::app;
use fathom_mcp_server::server::FathomServer;

const TIMEOUT: Duration = Duration::from_secs(60);

fn fixture_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fathom-apps-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

// ---------- scripted client ----------

struct Session {
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    next_id: i64,
    _child: Child,
}

fn spawn_server(root: &PathBuf) -> Session {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fathom"))
        .arg("serve")
        .current_dir(root)
        .env("HOME", root)
        .env_remove("FATHOM_TOOL_PROFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fathom");
    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Session {
        stdin,
        lines: rx,
        next_id: 0,
        _child: child,
    }
}

fn meta(client_capabilities: Value) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": client_capabilities,
    })
}

impl Session {
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let mut line = serde_json::to_string(&frame).unwrap();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        loop {
            let line = self
                .lines
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|_| panic!("no response to {method} within {TIMEOUT:?}"));
            let frame: Value = serde_json::from_str(&line).expect("response is JSON");
            if frame.get("id").and_then(Value::as_i64) == Some(id) {
                return frame;
            }
        }
    }

    fn discover(&mut self, client_capabilities: Value) -> Value {
        let frame = self.rpc(
            "server/discover",
            json!({"_meta": meta(client_capabilities)}),
        );
        assert!(frame.get("result").is_some(), "discover failed: {frame}");
        frame["result"].clone()
    }

    /// The raw text of one `session_info` result — the exact
    /// bytes the degradation comparison is made over.
    fn call_session_info_text(&mut self, client_capabilities: &Value) -> String {
        let frame = self.rpc(
            "tools/call",
            json!({
                "name": "session_info",
                "arguments": {},
                "_meta": meta(client_capabilities.clone()),
            }),
        );
        let result = frame
            .get("result")
            .unwrap_or_else(|| panic!("no result: {frame}"));
        assert_ne!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "session_info errored: {frame}"
        );
        result["content"][0]["text"]
            .as_str()
            .expect("text content")
            .to_string()
    }
}

// ---------- validation half ----------

#[test]
fn capabilities_advertise_the_apps_extension() {
    let server = FathomServer::new(
        std::sync::Arc::new(Registry::new()),
        std::sync::Arc::new(Config::restrictive_default()),
    );
    let info = server.get_info();
    let caps = &info.capabilities;
    assert!(caps.tools.is_some(), "tools capability kept");
    assert!(caps.resources.is_some(), "resources capability added");
    let extensions = caps.extensions.as_ref().expect("extensions advertised");
    let ui = extensions
        .get(app::UI_EXTENSION_ID)
        .expect("Apps extension advertised");
    assert_eq!(ui["mimeTypes"], json!([app::APP_MIME_TYPE]));
}

#[test]
fn apps_session_negotiates_fetches_and_falls_back() {
    let root = fixture_root("proto");
    let ui_caps = json!({
        "io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}
    });

    // Session A — the client declares the Apps extension.
    let mut a = spawn_server(&root);
    let discovered = a.discover(ui_caps.clone());
    let extensions = &discovered["capabilities"]["extensions"];
    assert_eq!(
        extensions["io.modelcontextprotocol/ui"]["mimeTypes"],
        json!(["text/html;profile=mcp-app"]),
        "discover advertises the Apps extension: {discovered}"
    );
    assert!(
        discovered["capabilities"]["resources"].is_object(),
        "resources capability advertised"
    );

    let frame = a.rpc("resources/list", json!({"_meta": meta(ui_caps.clone())}));
    let resources = frame["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert_eq!(resources.len(), 1, "exactly the surface-index resource");
    let resource = &resources[0];
    assert_eq!(resource["uri"], app::INDEX_URI);
    assert_eq!(resource["mimeType"], app::APP_MIME_TYPE);
    assert_eq!(
        resource["_meta"]["ui"]["csp"]["connectDomains"],
        json!([]),
        "resource _meta.ui carries the no-external-origins CSP"
    );
    assert_eq!(resource["_meta"]["ui"]["permissions"], json!({}));

    let frame = a.rpc(
        "resources/read",
        json!({"uri": app::INDEX_URI, "_meta": meta(ui_caps.clone())}),
    );
    let contents = frame["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["mimeType"], app::APP_MIME_TYPE);
    let html = contents[0]["text"].as_str().expect("html text");
    assert!(
        html.contains("\"tools_total\""),
        "index renders live catalog facts"
    );
    assert!(
        html.contains("\"name\":\"session_info\""),
        "index is live data: {html}"
    );
    assert!(html.contains("id=\"index-data\""), "payload block present");

    let frame = a.rpc("tools/list", json!({"_meta": meta(ui_caps.clone())}));
    let tools = frame["result"]["tools"].as_array().expect("tools array");
    let info_tool = tools
        .iter()
        .find(|t| t["name"] == "session_info")
        .expect("session_info served");
    assert_eq!(
        info_tool["_meta"]["ui"]["resourceUri"],
        app::INDEX_URI,
        "the backing tool links its App resource"
    );
    // The estate fields ride alongside, unchanged.
    assert_eq!(info_tool["_meta"]["fathom"]["provider"], json!("core"));

    let text_a = a.call_session_info_text(&ui_caps);
    let parsed: Value = serde_json::from_str(&text_a).expect("session_info text is JSON");
    assert!(parsed["tools_total"].as_u64().expect("tools_total") > 0);
    assert!(parsed["catalog_digest"].is_string());
    drop(a);

    // Session B — the client withholds the extension entirely.
    let mut b = spawn_server(&root);
    b.discover(json!({}));
    let text_b = b.call_session_info_text(&json!({}));
    assert_eq!(
        text_a, text_b,
        "session_info text is byte-identical with and without the extension"
    );
    drop(b);
    let _ = std::fs::remove_dir_all(&root);
}

// ---------- adversarial half ----------

#[test]
fn unknown_resource_read_is_a_typed_refusal() {
    let root = fixture_root("refusal");
    let mut s = spawn_server(&root);
    s.discover(json!({}));
    let frame = s.rpc(
        "resources/read",
        json!({"uri": "ui://fathom/nope", "_meta": meta(json!({}))}),
    );
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "invalid params: {frame}");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or("")
            .contains("ui://fathom/nope"),
        "message names the unknown URI: {frame}"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn read_without_uri_is_refused_at_the_guard() {
    let root = fixture_root("guard");
    let mut s = spawn_server(&root);
    s.discover(json!({}));
    let frame = s.rpc("resources/read", json!({"_meta": meta(json!({}))}));
    let error = frame.get("error").expect("error frame");
    assert_eq!(error["code"], -32602, "guard params error: {frame}");
    assert_eq!(error["message"], "resources/read requires a uri");
    drop(s);
    let _ = std::fs::remove_dir_all(&root);
}
