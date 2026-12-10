//! The A2A verdict exchange: an A2A v1.0 HTTP+JSON face over
//! the serve-verdict census (PREVENTION P-11, pulled forward by
//! the Owner's MCP×A2A integration ruling, 2026-12-09).
//!
//! Shape: a requesting agent sends one message whose data part
//! carries a serve-verdict request (`verdict_path`, optional
//! `max_age_s`); the task completes synchronously with one
//! artifact — the verdict census record produced by
//! `fathom_core::serve_verdict`, the same core logic the MCP
//! tool `scan_serve_verdict` serves. A2A here is a transport
//! face only: no verdict logic lives in this module, and no
//! second classification path exists.
//!
//! Divergence from phlow's A2A face, deliberate and recorded:
//! phlow's tasks execute workflows, so they wait on an operator
//! approval gate. A verdict census executes nothing — it reads
//! one bounded artefact under the configured target roots — so
//! its tasks complete immediately. The shared estate contract
//! is the Task/Artifact payload shape, not the gate.
//!
//! Absence is data, not a protocol error (P-5): a well-formed
//! request for a missing or stale verdict returns a COMPLETED
//! task whose census classifies INVALID. Only a malformed
//! request (no message, no request part, bad field shapes) is
//! refused, as a FAILED task naming the defect.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use fathom_core::config::Config;
use fathom_core::serve_verdict::{VerdictCensus, census_serve_verdict_contained};

/// Tasks retained for `tasks/get` retrieval. Bounded: the store
/// evicts oldest-first past this count.
pub const MAX_TASKS: usize = 128;

static TASK_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Shared state for the verdict-exchange routes.
#[derive(Clone)]
pub struct VerdictExchange {
    config: Arc<Config>,
    tasks: Arc<Mutex<Vec<(String, Value)>>>,
}

impl VerdictExchange {
    pub fn new(config: Arc<Config>) -> Self {
        VerdictExchange {
            config,
            tasks: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn store(&self, task: Value) {
        let id = task
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if let Ok(mut tasks) = self.tasks.lock() {
            tasks.push((id, task));
            while tasks.len() > MAX_TASKS {
                tasks.remove(0);
            }
        }
    }

    fn fetch(&self, id: &str) -> Option<Value> {
        self.tasks
            .lock()
            .ok()?
            .iter()
            .rev()
            .find(|(task_id, _)| task_id == id)
            .map(|(_, task)| task.clone())
    }
}

/// The verdict-exchange routes, merged into the HTTP serve
/// alongside the card router by the composition root.
pub fn verdict_router(config: Arc<Config>) -> Router {
    let state = VerdictExchange::new(config);
    Router::new()
        .route("/a2a/v1/message:send", post(send_message))
        .route("/a2a/v1/tasks/{id}", get(get_task))
        .with_state(state)
}

/// One parsed serve-verdict request.
#[derive(Clone, Debug, PartialEq)]
pub struct VerdictRequest {
    pub verdict_path: String,
    pub max_age_s: Option<i64>,
}

/// Extract the verdict request from an A2A SendMessageRequest
/// body: the first part carrying a `data` object with a
/// `verdict_path`, or a `text` part that parses as such an
/// object. Returns the defect name when no usable request is
/// present — the caller turns that into a FAILED task.
pub fn extract_request(body: &Value) -> Result<VerdictRequest, String> {
    let parts = body
        .get("message")
        .and_then(|message| message.get("parts"))
        .and_then(Value::as_array)
        .ok_or_else(|| "request carries no message.parts array".to_string())?;
    for part in parts {
        if let Some(data) = part.get("data")
            && let Some(request) = parse_request_object(data)
        {
            return request;
        }
        if let Some(text) = part.get("text").and_then(Value::as_str)
            && let Ok(value) = serde_json::from_str::<Value>(text)
            && let Some(request) = parse_request_object(&value)
        {
            return request;
        }
    }
    Err("no part carries a serve-verdict request (a data object with verdict_path)".to_string())
}

fn parse_request_object(value: &Value) -> Option<Result<VerdictRequest, String>> {
    let path = value.get("verdict_path")?;
    let path = match path.as_str() {
        Some(path) if !path.is_empty() => path.to_string(),
        _ => {
            return Some(Err("verdict_path must be a non-empty string".to_string()));
        }
    };
    let max_age_s = match value.get("max_age_s") {
        None | Some(Value::Null) => None,
        Some(number) => match number.as_i64() {
            Some(age) if age >= 0 => Some(age),
            _ => {
                return Some(Err("max_age_s must be a non-negative integer".to_string()));
            }
        },
    };
    Some(Ok(VerdictRequest {
        verdict_path: path,
        max_age_s,
    }))
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn new_id(prefix: &str) -> String {
    let n = TASK_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("{prefix}-{}-{n}", now_unix())
}

/// Run one request through the shared census core and shape
/// the completed task. Pure over (config roots, request, now):
/// the HTTP handler is a thin shell around this.
pub fn run_request(
    roots: &[PathBuf],
    request: &VerdictRequest,
    context_id: Option<&str>,
    now: i64,
) -> Value {
    let census: VerdictCensus = census_serve_verdict_contained(
        roots,
        std::path::Path::new(&request.verdict_path),
        request.max_age_s,
        now,
    );
    let census_value = serde_json::to_value(&census)
        .unwrap_or_else(|_| json!({"classification": "INVALID", "reason_class": "malformed"}));
    json!({
        "id": new_id("task"),
        "contextId": context_id.map(str::to_string).unwrap_or_else(|| new_id("ctx")),
        "status": {"state": "TASK_STATE_COMPLETED"},
        "artifacts": [{
            "artifactId": new_id("verdict"),
            "name": "serve-verdict",
            "description": "Serve-verdict census (serve-gate/1): the artefact by reference plus its sha256, classified VALID or INVALID under P-5",
            "parts": [{"data": census_value, "mediaType": "application/json"}],
        }],
    })
}

fn failed_task(message: &str, context_id: Option<&str>) -> Value {
    json!({
        "id": new_id("task"),
        "contextId": context_id.map(str::to_string).unwrap_or_else(|| new_id("ctx")),
        "status": {
            "state": "TASK_STATE_FAILED",
            "message": {
                "role": "ROLE_AGENT",
                "parts": [{"text": message.to_string()}],
            },
        },
        "artifacts": [],
    })
}

async fn send_message(
    State(exchange): State<VerdictExchange>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let context_id = body
        .get("message")
        .and_then(|message| message.get("contextId"))
        .and_then(Value::as_str);
    let task = match extract_request(&body) {
        Ok(request) => run_request(
            &exchange.config.target_roots,
            &request,
            context_id,
            now_unix(),
        ),
        Err(defect) => failed_task(&defect, context_id),
    };
    exchange.store(task.clone());
    (StatusCode::OK, Json(json!({"task": task})))
}

async fn get_task(
    State(exchange): State<VerdictExchange>,
    AxumPath(id): AxumPath<String>,
) -> (StatusCode, Json<Value>) {
    match exchange.fetch(&id) {
        Some(task) => (StatusCode::OK, Json(json!({"task": task}))),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": {
                    "code": "task-not-found",
                    "message": format!("no task with id {id} in this server's bounded store"),
                }
            })),
        ),
    }
}

/// The card fragment declaring this face: merged into the
/// served agent card by `build_card` when the HTTP surface is
/// the launch (a stdio launch declares no A2A interface — the
/// card must not advertise an endpoint that does not exist).
pub fn supported_interface(a2a_url: &str) -> Value {
    json!({
        "protocolBinding": "HTTP+JSON",
        "protocolVersion": "1.0",
        "url": a2a_url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::serve_verdict::SERVE_VERDICT_SCHEMA;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);
    const NOW: i64 = 1_800_000_000;
    const SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn temp_dir() -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("fathom-a2a-verdict-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn send_body(data: Value) -> Value {
        json!({
            "message": {
                "role": "ROLE_USER",
                "messageId": "m1",
                "parts": [{"data": data, "mediaType": "application/json"}],
            }
        })
    }

    #[test]
    fn validation_request_extracts_from_data_part() {
        let body = send_body(json!({"verdict_path": "/runs/a/verdict.json", "max_age_s": 600}));
        let request = extract_request(&body).unwrap();
        assert_eq!(request.verdict_path, "/runs/a/verdict.json");
        assert_eq!(request.max_age_s, Some(600));
    }

    #[test]
    fn validation_request_extracts_from_text_part_json() {
        let body = json!({
            "message": {"role": "ROLE_USER", "parts": [
                {"text": "{\"verdict_path\": \"/runs/b/verdict.json\"}"}
            ]}
        });
        let request = extract_request(&body).unwrap();
        assert_eq!(request.verdict_path, "/runs/b/verdict.json");
        assert_eq!(request.max_age_s, None);
    }

    #[test]
    fn adversarial_request_without_verdict_path_is_a_named_defect() {
        let body = send_body(json!({"something_else": true}));
        assert!(extract_request(&body).is_err());
        let body = json!({"message": {"role": "ROLE_USER", "parts": []}});
        assert!(extract_request(&body).is_err());
        let body = send_body(json!({"verdict_path": ""}));
        assert!(extract_request(&body).is_err());
        let body = send_body(json!({"verdict_path": "/x", "max_age_s": -1}));
        assert!(extract_request(&body).is_err());
    }

    #[test]
    fn validation_completed_task_carries_census_artifact() {
        let dir = temp_dir();
        let verdict_path = dir.join("verdict.json");
        let artefact = json!({
            "schema": SERVE_VERDICT_SCHEMA,
            "run_id": "smoke-a2a-1",
            "verdict": "VALID",
            "arm": "sglang",
            "binary": {"path": "/opt/rose/llama-server", "sha256": SHA},
            "device": {"name": "RTX A6000", "uuid": "GPU-test"},
            "results_sha256": SHA,
            "finished_at_unix": NOW - 30,
        });
        std::fs::write(&verdict_path, serde_json::to_vec(&artefact).unwrap()).unwrap();
        let request = VerdictRequest {
            verdict_path: verdict_path.display().to_string(),
            max_age_s: Some(3600),
        };
        let task = run_request(std::slice::from_ref(&dir), &request, Some("ctx-1"), NOW);
        assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED");
        assert_eq!(task["contextId"], "ctx-1");
        let census = &task["artifacts"][0]["parts"][0]["data"];
        assert_eq!(census["classification"], "VALID");
        assert_eq!(census["run_id"], "smoke-a2a-1");
        assert!(census["artefact_sha256"].as_str().unwrap().len() == 64);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_absent_verdict_completes_as_invalid_not_failed() {
        let dir = temp_dir();
        let request = VerdictRequest {
            verdict_path: dir.join("never-written.json").display().to_string(),
            max_age_s: Some(3600),
        };
        let task = run_request(std::slice::from_ref(&dir), &request, None, NOW);
        assert_eq!(task["status"]["state"], "TASK_STATE_COMPLETED");
        let census = &task["artifacts"][0]["parts"][0]["data"];
        assert_eq!(census["classification"], "INVALID");
        assert_eq!(census["reason_class"], "absent");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_task_store_round_trips_and_bounds() {
        let exchange = VerdictExchange::new(Arc::new(Config::restrictive_default()));
        let task = json!({"id": "task-x", "status": {"state": "TASK_STATE_COMPLETED"}});
        exchange.store(task.clone());
        assert_eq!(exchange.fetch("task-x"), Some(task));
        assert_eq!(exchange.fetch("task-absent"), None);
    }
}
