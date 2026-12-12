//! Wire proofs for the MCP Tasks extension (SEP-2663), driven
//! as raw JSON-RPC frames over an in-process duplex against the
//! real [`FathomServer`] — the same handler `serve_stdio` serves,
//! minus the era guard (whose treatment of `tasks/*` frames is
//! the guard's own unit-test surface: they forward verbatim).
//!
//! Proven here:
//! * `server/discover` advertises the extension;
//! * a Tasks-negotiating client's task-capable call becomes a
//!   task (`resultType: "task"`), polls `working`, and lands
//!   `completed` carrying the run's real result;
//! * refusal parity: a call the registry refuses (policy deny,
//!   scaffolded tool) is refused synchronously on the task
//!   surface too, as the same `isError` result the synchronous
//!   path returns — no task is created for a refused call;
//! * a client that does not negotiate the extension keeps the
//!   synchronous behaviour exactly, and non-task-capable tools
//!   stay synchronous even for negotiating clients;
//! * cancellation is cooperative: a cancel that lands while the
//!   handler executes does not rewrite its outcome;
//! * an unknown task id is a `-32602` refusal, and
//!   `tasks/update` refuses a task that is not awaiting input
//!   (no fathom task ever is — the policy layer is the gate);
//! * the trial-and-compare executable half: the same workload
//!   driven synchronously and through the Tasks surface, with
//!   the outcomes compared (see `comparison_sync_vs_task_same_workload`).

use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Availability, Registry, ToolDescriptor};
use fathom_mcp_server::server::FathomServer;
use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadHalf, WriteHalf,
};

/// The scripted client: raw frames, per-request `_meta` in the
/// modern shape, responses matched by id (notifications and any
/// other frames are skipped).
struct Wire {
    writer: WriteHalf<DuplexStream>,
    lines: Lines<BufReader<ReadHalf<DuplexStream>>>,
    next_id: u64,
    capabilities: Value,
}

impl Wire {
    fn meta(&self) -> Value {
        json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "tasks-wire-probe", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": self.capabilities,
        })
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let mut params = params;
        params
            .as_object_mut()
            .expect("params are an object")
            .insert("_meta".to_owned(), self.meta());
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.writer
            .write_all(frame.to_string().as_bytes())
            .await
            .expect("write frame");
        self.writer.write_all(b"\n").await.expect("write newline");
        self.writer.flush().await.expect("flush");
        loop {
            let line = tokio::time::timeout(Duration::from_secs(15), self.lines.next_line())
                .await
                .expect("response within 15s")
                .expect("read line")
                .expect("the server closed the stream");
            let value: Value = serde_json::from_str(&line).expect("response frame is JSON");
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                return value;
            }
        }
    }

    /// Poll `tasks/get` until the task reaches a terminal state.
    async fn poll_until_terminal(&mut self, task_id: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let resp = self.request("tasks/get", json!({"taskId": task_id})).await;
            let status = resp["result"]["status"].as_str().unwrap_or_default();
            if matches!(status, "completed" | "failed" | "cancelled") {
                return resp;
            }
            assert!(
                Instant::now() < deadline,
                "task {task_id} never terminated; last response: {resp}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

fn tasks_capabilities() -> Value {
    json!({"extensions": {"io.modelcontextprotocol/tasks": {}}})
}

async fn serve(server: FathomServer, capabilities: Value) -> (Wire, tokio::task::JoinHandle<()>) {
    let (client_side, server_side) = tokio::io::duplex(1024 * 1024);
    let (server_read, server_write) = tokio::io::split(server_side);
    let serve = tokio::spawn(async move {
        let transport = AsyncRwTransport::new_server(server_read, server_write);
        if let Ok(running) = server.serve(transport).await {
            let _ = running.waiting().await;
        }
    });
    let (read, write) = tokio::io::split(client_side);
    let wire = Wire {
        writer: write,
        lines: BufReader::new(read).lines(),
        next_id: 0,
        capabilities,
    };
    (wire, serve)
}

fn descriptor(name: &str, class: ToolClass, provider: &str) -> ToolDescriptor {
    ToolDescriptor {
        name: name.to_string(),
        tool_class: class,
        provider: provider.to_string(),
        description: format!("{name} (wire-test double)"),
        input_schema: json!({"type": "object"}),
        output_schema: None,
        availability: Availability::Available,
    }
}

/// A registry with the wire-test doubles: a gated
/// `extract_zip_archive` (a real task-capable name, observe
/// class) whose handler echoes its arguments once released, a
/// scaffolded `extract_rar_archive`, and the read-class
/// `session_info`.
struct Fixture {
    registry: Registry,
    /// Release the gated handler's run.
    release: mpsc::Sender<()>,
    /// Fires when the gated handler has been entered.
    started: mpsc::Receiver<()>,
}

fn fixture(gated: bool) -> Fixture {
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let started_tx = Arc::new(Mutex::new(started_tx));
    let mut registry = Registry::new();
    registry.register(
        descriptor("extract_zip_archive", ToolClass::Observe, "archive"),
        Arc::new(move |_, _, args| {
            let _ = started_tx.lock().expect("started lock").send(());
            if gated {
                let _ = release_rx.lock().expect("gate lock").recv();
            }
            Ok(json!({"echo": args}))
        }),
    );
    registry.register_not_implemented(
        descriptor("extract_rar_archive", ToolClass::Observe, "archive"),
        "TOOLING-GAP-MSD-1 (wire-test double)",
    );
    registry.register(
        descriptor("session_info", ToolClass::Read, "core"),
        Arc::new(|_, _, _| Ok(json!({"product": "fathom"}))),
    );
    Fixture {
        registry,
        release: release_tx,
        started: started_rx,
    }
}

fn allow_config(names: &[&str]) -> Config {
    Config::from_file_form(ConfigFile {
        allow_tools: Some(names.iter().map(|s| s.to_string()).collect()),
        ..ConfigFile::default()
    })
    .expect("config")
}

fn server(registry: Registry, config: Config) -> FathomServer {
    FathomServer::new(Arc::new(registry), Arc::new(config))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discover_advertises_the_tasks_extension() {
    let fix = fixture(false);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        tasks_capabilities(),
    )
    .await;
    let resp = wire.request("server/discover", json!({})).await;
    let extensions = &resp["result"]["capabilities"]["extensions"];
    assert!(
        extensions["io.modelcontextprotocol/tasks"].is_object(),
        "discover must advertise the tasks extension: {resp}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn task_lifecycle_end_to_end() {
    let fix = fixture(true);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        tasks_capabilities(),
    )
    .await;

    let resp = wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {"path": "game.zip"}}),
        )
        .await;
    assert_eq!(resp["result"]["resultType"], "task", "{resp}");
    assert_eq!(resp["result"]["status"], "working", "{resp}");
    let task_id = resp["result"]["taskId"]
        .as_str()
        .expect("a task id")
        .to_owned();

    // The handler is entered and gated: the task is durably
    // `working`.
    fix.started
        .recv_timeout(Duration::from_secs(15))
        .expect("the worker entered the handler");
    let resp = wire.request("tasks/get", json!({"taskId": task_id})).await;
    assert_eq!(resp["result"]["status"], "working", "{resp}");

    fix.release.send(()).expect("release the run");
    let resp = wire.poll_until_terminal(&task_id).await;
    assert_eq!(resp["result"]["status"], "completed", "{resp}");
    let result = &resp["result"]["result"];
    assert_eq!(result["isError"], false, "{resp}");
    assert_eq!(
        result["structuredContent"]["echo"]["path"], "game.zip",
        "{resp}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusal_parity_no_task_for_refused_calls() {
    // Policy deny: extract_zip_archive is observe-class and the
    // restrictive default does not allow it. On the task surface
    // the refusal is the synchronous one — an isError result
    // carrying the canonical envelope — and no task is created
    // (a created task would answer with a task handle instead).
    let fix = fixture(false);
    let (mut wire, _serve) = serve(
        server(fix.registry, Config::restrictive_default()),
        tasks_capabilities(),
    )
    .await;
    let resp = wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {}}),
        )
        .await;
    assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.contains("access_denied"), "envelope was: {text}");

    // Scaffolded tool: policy allows it, availability refuses
    // it — same parity, the not_implemented envelope.
    let fix = fixture(false);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_rar_archive"])),
        tasks_capabilities(),
    )
    .await;
    let resp = wire
        .request(
            "tools/call",
            json!({"name": "extract_rar_archive", "arguments": {}}),
        )
        .await;
    assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.contains("not_implemented"), "envelope was: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unnegotiated_and_non_capable_calls_stay_synchronous() {
    // No extension negotiated: even a task-capable tool answers
    // synchronously, exactly as before the extension existed.
    let fix = fixture(false);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        json!({}),
    )
    .await;
    let resp = wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {"path": "a.zip"}}),
        )
        .await;
    assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
    assert_eq!(
        resp["result"]["structuredContent"]["echo"]["path"], "a.zip",
        "{resp}"
    );

    // Extension negotiated, tool not task-capable: synchronous.
    let fix = fixture(false);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&[])),
        tasks_capabilities(),
    )
    .await;
    let resp = wire
        .request(
            "tools/call",
            json!({"name": "session_info", "arguments": {}}),
        )
        .await;
    assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
    assert_eq!(
        resp["result"]["structuredContent"]["product"], "fathom",
        "{resp}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_is_cooperative_and_unknown_ids_refuse() {
    let fix = fixture(true);
    let (mut wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        tasks_capabilities(),
    )
    .await;
    let resp = wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {}}),
        )
        .await;
    let task_id = resp["result"]["taskId"]
        .as_str()
        .expect("a task id")
        .to_owned();

    // Cancel lands while the handler is executing: the cancel
    // is acknowledged, and the executing run keeps its outcome
    // (cooperative cancellation; the pre-dispatch branch is the
    // store's own unit-test surface).
    fix.started
        .recv_timeout(Duration::from_secs(15))
        .expect("the worker entered the handler");
    let resp = wire
        .request("tasks/cancel", json!({"taskId": task_id}))
        .await;
    assert!(resp.get("error").is_none(), "cancel must ack: {resp}");
    fix.release.send(()).expect("release the run");
    let resp = wire.poll_until_terminal(&task_id).await;
    assert_eq!(resp["result"]["status"], "completed", "{resp}");

    // tasks/update on a real task: no fathom task awaits input.
    let resp = wire
        .request(
            "tasks/update",
            json!({"taskId": task_id, "inputResponses": {}}),
        )
        .await;
    assert_eq!(resp["error"]["code"], -32602, "{resp}");
    assert!(
        resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("is not awaiting input"),
        "{resp}"
    );

    // Unknown ids refuse as invalid params on every task method.
    for (method, params) in [
        ("tasks/get", json!({"taskId": "task-999-999"})),
        (
            "tasks/update",
            json!({"taskId": "task-999-999", "inputResponses": {}}),
        ),
        ("tasks/cancel", json!({"taskId": "task-999-999"})),
    ] {
        let resp = wire.request(method, params).await;
        assert_eq!(resp["error"]["code"], -32602, "{method}: {resp}");
    }
}

/// The Owner's trial-and-compare discipline (2026-12-09 21:07
/// PT): the same workload driven both ways — synchronous
/// `tools/call` and the Tasks surface — with the outcomes
/// compared on correctness, round-trips, and failure modes. The
/// comparison is recorded in the lane's completion record; this
/// test is its executable half.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn comparison_sync_vs_task_same_workload() {
    // Synchronous leg: one request, the complete result.
    let fix = fixture(false);
    let (mut sync_wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        json!({}),
    )
    .await;
    let sync_resp = sync_wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {"path": "same.zip"}}),
        )
        .await;
    let sync_requests = sync_wire.next_id;
    assert_eq!(sync_resp["result"]["resultType"], "complete", "{sync_resp}");

    // Task leg: one create plus polls until terminal.
    let fix = fixture(false);
    let (mut task_wire, _serve) = serve(
        server(fix.registry, allow_config(&["extract_zip_archive"])),
        tasks_capabilities(),
    )
    .await;
    let created = task_wire
        .request(
            "tools/call",
            json!({"name": "extract_zip_archive", "arguments": {"path": "same.zip"}}),
        )
        .await;
    assert_eq!(created["result"]["resultType"], "task", "{created}");
    let task_id = created["result"]["taskId"]
        .as_str()
        .expect("a task id")
        .to_owned();
    let task_resp = task_wire.poll_until_terminal(&task_id).await;
    let task_requests = task_wire.next_id;

    // Correctness: the terminal task payload is the synchronous
    // result, byte-for-byte at the JSON level.
    assert_eq!(task_resp["result"]["status"], "completed", "{task_resp}");
    assert_eq!(
        task_resp["result"]["result"], sync_resp["result"],
        "task and sync results must be identical for the same workload"
    );
    // Round-trips: the task shape costs strictly more requests
    // (create + at least one poll) for the same result — the
    // price of the durable handle, paid only by clients that
    // negotiated the extension.
    assert!(
        task_requests > sync_requests,
        "task leg used {task_requests} requests vs sync {sync_requests}"
    );

    // Failure modes: a policy refusal is identical on both
    // surfaces and creates no task on either.
    let mut refusal_results = Vec::new();
    for capabilities in [json!({}), tasks_capabilities()] {
        let fix = fixture(false);
        let (mut wire, _serve) = serve(
            server(fix.registry, Config::restrictive_default()),
            capabilities,
        )
        .await;
        let resp = wire
            .request(
                "tools/call",
                json!({"name": "extract_zip_archive", "arguments": {}}),
            )
            .await;
        assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        refusal_results.push(resp["result"].clone());
    }
    assert_eq!(
        refusal_results[0], refusal_results[1],
        "the refusal must be identical on both surfaces"
    );
}
