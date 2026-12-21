#!/usr/bin/env python3
"""Fathom tool-eval runner (fathom-evals/1). Stdlib only.

Modes:
  run_evals.py run --fathom <path> --suite <name|all> [--only <id>...]
                   [--repeat N] [--transport stdio|http] [--report <path>]
                   [--timeout SECONDS]
  run_evals.py census --fathom <path>
  run_evals.py fixtures verify
  run_evals.py fixtures setup

Wire protocol: modern stateless era (2026-07-28). No initialize handshake.
Every request carries _meta both at top level and inside params, exactly as
the census driver (primo /tmp/fathom_census.py) constructs it. Server
identity / liveness comes from server/discover.
"""
import argparse, copy, hashlib, json, os, re, shutil, socket, subprocess
import sys, tempfile, time, urllib.request, urllib.error
from datetime import date

PROTOCOL = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "fathom-eval-runner", "version": "1.0"}}
EVALS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKS = ["core", "games", "media", "managed", "ghidra", "observe", "web", "js", "apple", "art"]


TASKS_CAPS = {"extensions": {"io.modelcontextprotocol/tasks": {}}}


def make_meta(tasks=False, client_name=None):
    """The request _meta. tasks=True declares the SEP-2663 Tasks
    extension in clientCapabilities (the only route to a
    CreateTaskResult: clients that do not declare it get the
    synchronous result, byte for byte). client_name distinguishes
    logical sessions in clientInfo."""
    if not tasks and client_name is None:
        return META
    m = dict(META)
    if tasks:
        m["io.modelcontextprotocol/clientCapabilities"] = TASKS_CAPS
    if client_name is not None:
        m["io.modelcontextprotocol/clientInfo"] = {"name": client_name, "version": "1.0"}
    return m


def make_request(rid, method, params=None, tasks=False, client_name=None):
    meta = make_meta(tasks, client_name)
    p = dict(params or {})
    p["_meta"] = meta
    return {"jsonrpc": "2.0", "id": rid, "method": method, "params": p, "_meta": meta}


class CallTimeout(Exception):
    pass


class ServerDied(Exception):
    pass


# ---------------------------------------------------------------- stdio client
class StdioClient:
    def __init__(self, argv, env, cwd):
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, cwd=cwd)
        self.buf = b""
        self.rid = 0
        self.session = 1
        import select
        self._select = select

    def client_name(self):
        return "fathom-eval-runner/s%d" % self.session

    def new_session(self):
        """Begin a fresh logical session on the same server process:
        new client identity, request ids restart. The collecting
        session of a task-flow leg starts here and must NOT re-run
        server/discover before tasks/get (the seed battery's
        no-re-discover protocol, RECORD S7.2)."""
        self.session += 1
        self.rid = 0

    def _readline(self, deadline):
        while b"\n" not in self.buf:
            if self.proc.poll() is not None:
                raise ServerDied("server exited rc=%s" % self.proc.returncode)
            remain = deadline - time.time()
            if remain <= 0:
                raise CallTimeout("read deadline exceeded")
            r, _, _ = self._select.select([self.proc.stdout], [], [], min(remain, 0.5))
            if r:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
                if not chunk:
                    raise ServerDied("server closed stdout")
                self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace")

    def request(self, method, params=None, timeout=60, tasks=False):
        self.rid += 1
        rid = self.rid
        try:
            self.proc.stdin.write((json.dumps(make_request(rid, method, params, tasks, self.client_name())) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise ServerDied("write failed: %s" % e)
        deadline = time.time() + timeout
        while True:
            line = self._readline(deadline)
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                return msg

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass


# ----------------------------------------------------------------- http client
class HttpClient:
    def __init__(self, argv, env, cwd, port, timeout=60):
        self.proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env, cwd=cwd)
        self.base = "http://127.0.0.1:%d" % port
        self.rid = 0
        self.session = 1
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise ServerDied("http server exited rc=%s" % self.proc.returncode)
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=2) as r:
                    if r.status == 200:
                        return
            except Exception:
                time.sleep(0.2)
        raise ServerDied("http server did not become healthy on %s" % self.base)

    def client_name(self):
        return "fathom-eval-runner/s%d" % self.session

    def new_session(self):
        self.session += 1
        self.rid = 0

    def request(self, method, params=None, timeout=60, tasks=False):
        self.rid += 1
        body = json.dumps(make_request(self.rid, method, params, tasks, self.client_name())).encode()
        headers = {"Content-Type": "application/json",
                   "MCP-Protocol-Version": PROTOCOL,
                   "Mcp-Method": method,
                   "Accept": "application/json, text/event-stream"}
        if method == "tools/call" and params and params.get("name"):
            headers["Mcp-Name"] = params["name"]
        if method in ("tasks/get", "tasks/update", "tasks/cancel") and params and params.get("taskId"):
            headers["Mcp-Name"] = params["taskId"]
        req = urllib.request.Request(self.base + "/mcp", data=body, method="POST",
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                ctype = r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            ctype = e.headers.get("Content-Type", "") if e.headers else ""
        except Exception as e:
            if self.proc.poll() is not None:
                raise ServerDied("http request failed and server exited: %s" % e)
            raise CallTimeout("http request failed: %s" % e)
        if "text/event-stream" in ctype:
            for line in raw.splitlines():
                if line.startswith("data:"):
                    try:
                        msg = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    if msg.get("id") == self.rid:
                        return msg
            raise ServerDied("no matching response in SSE stream")
        try:
            return json.loads(raw)
        except ValueError:
            raise ServerDied("non-JSON http response: %s" % raw[:200])

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=5)
            except Exception:
                pass


# -------------------------------------------------------------------- sandbox
def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Sandbox:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="fathom-eval-")
        self.config = os.path.join(self.root, "config")
        self.data = os.path.join(self.root, "data")
        self.state = os.path.join(self.root, "state")
        self.cache = os.path.join(self.root, "cache")
        self.work = os.path.join(self.root, "work")
        self.refs = os.path.join(self.root, "refs")
        for d in (self.config, self.data, self.state, self.cache, self.work, self.refs):
            os.makedirs(d, exist_ok=True)

    def env(self):
        env = dict(os.environ)
        env["XDG_CONFIG_HOME"] = self.config
        env["XDG_DATA_HOME"] = self.data
        env["XDG_STATE_HOME"] = self.state
        env["XDG_CACHE_HOME"] = self.cache
        return env

    def write_config(self, port=None, allow_tools=None):
        cfgdir = os.path.join(self.config, "fathom")
        os.makedirs(cfgdir, exist_ok=True)
        lines = ['target_roots = [%s]' % json.dumps(self.root),
                 'state_dir = %s' % json.dumps(os.path.join(self.state, "fathom"))]
        if allow_tools:
            lines.append('allow_tools = [%s]' % ", ".join(json.dumps(t) for t in allow_tools))
        if port is not None:
            lines.append('http_bind = "127.0.0.1:%d"' % port)
        with open(os.path.join(cfgdir, "fathom.toml"), "w") as f:
            f.write("\n".join(lines) + "\n")

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


# ------------------------------------------------------- templating / capture
def substitute(value, sb, manifest):
    """Recursively substitute @ref:/@state:/@work: placeholders in strings."""
    if isinstance(value, dict):
        return {k: substitute(v, sb, manifest) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, sb, manifest) for v in value]
    if not isinstance(value, str):
        return value

    def repl(m):
        kind, rest = m.group(1), m.group(2) or ""
        rest = rest.lstrip("/")
        if kind == "ref":
            parts = rest.split("/", 1)
            fid = parts[0]
            entry = manifest.get(fid)
            if entry is None:
                raise KeyError("unknown fixture id %r" % fid)
            base = os.path.join(sb.refs, fid)
            return os.path.join(base, parts[1]) if len(parts) > 1 and parts[1] else base
        if kind == "state":
            return os.path.join(sb.state, rest)
        return os.path.join(sb.work, rest)

    return re.sub(r"@(ref|state|work):([^\s\"']*)", repl, value)


def capture(resp):
    """Normalize one tools/call JSON-RPC response into the graded envelope.
    Envelope shape pinned live on session_info (fathom 0.9.9, core profile):
    result = {resultType, content: [{type: text, text: <json string>}],
              structuredContent: <object>, isError: bool}."""
    if "error" in resp and resp.get("error") is not None:
        err = resp["error"]
        text = err.get("message", "") if isinstance(err, dict) else str(err)
        return {"isError": True, "structured": None, "content_text": "", "error": text,
                "protocol_error": err}
    result = resp.get("result") or {}
    texts = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            texts.append(item.get("text", ""))
    content_text = "\n".join(texts)
    structured = result.get("structuredContent")
    if structured is None and content_text:
        try:
            structured = json.loads(content_text)
        except ValueError:
            structured = None
    return {"isError": bool(result.get("isError", False)), "structured": structured,
            "content_text": content_text, "error": None}


def resolve_path(root, path):
    """Resolve $calls[i].a.b / $files.a.b style paths. Returns (found, value)."""
    m = re.match(r"^\$(calls|files)(.*)$", path)
    if not m:
        return False, None
    cur = root[m.group(1)]
    rest = m.group(2)
    if m.group(1) == "files" and isinstance(cur, str):
        # $files.<a>.<b>... names a path under the sandbox root
        parts = [t.group(2) for t in re.finditer(r"\.([A-Za-z0-9_]+)", rest)]
        if not parts:
            return True, cur
        return True, os.path.join(cur, *parts)
    tokens = re.findall(r"\[(-?\d+)\]|\.([A-Za-z0-9_]+)", rest)
    # re-walk in order using a manual scan to preserve sequence
    pos = 0
    for tm in re.finditer(r"\[(-?\d+)\]|\.([A-Za-z0-9_]+)", rest):
        if tm.group(1) is not None:
            idx = int(tm.group(1))
            try:
                cur = cur[idx]
            except Exception:
                return False, None
        else:
            key = tm.group(2)
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            else:
                return False, None
    return True, cur


def set_or_delete(root, path, delete=False, replacement=None):
    m = re.match(r"^\$(calls|files)(.*)$", path)
    if not m:
        return
    container = root[m.group(1)]
    rest = m.group(2)
    steps = []
    for tm in re.finditer(r"\[(-?\d+)\]|\.([A-Za-z0-9_]+)", rest):
        steps.append(int(tm.group(1)) if tm.group(1) is not None else tm.group(2))
    if not steps:
        return
    cur = container
    for step in steps[:-1]:
        try:
            cur = cur[step]
        except Exception:
            return
    last = steps[-1]
    if delete:
        if isinstance(cur, dict):
            cur.pop(last, None)
        elif isinstance(cur, list) and isinstance(last, int):
            try:
                cur.pop(last)
            except Exception:
                pass
    else:
        try:
            cur[last] = replacement
        except Exception:
            pass


def apply_normalize(calls, files_root, rules):
    root = {"calls": copy.deepcopy(calls), "files": files_root}
    for rule in rules or []:
        path = rule.get("path", "")
        if rule.get("scrub"):
            set_or_delete(root, path, delete=True)
        elif "replace" in rule:
            set_or_delete(root, path, replacement=rule["replace"])
    return root["calls"]


# -------------------------------------------------------------------- grading
def check_assertion(root, a):
    path, op = a.get("path", ""), a.get("op", "")
    want = a.get("value")
    if op == "file_exists":
        found, val = resolve_path(root, path)
        target = val if found else None
        return isinstance(target, str) and os.path.exists(target), "file_exists %s -> %r" % (path, target)
    if op == "file_sha256":
        found, val = resolve_path(root, path)
        if not (found and isinstance(val, str) and os.path.isfile(val)):
            return False, "file_sha256 %s: not a file (%r)" % (path, val)
        h = hashlib.sha256()
        with open(val, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest() == want, "file_sha256 %s = %s" % (path, h.hexdigest())
    found, val = resolve_path(root, path)
    if op == "exists":
        return found and val is not None, "exists %s" % path
    if op == "absent":
        return not found or val is None, "absent %s" % path
    if not found:
        return False, "%s %s: path not found" % (path, op)
    if op == "eq":
        ok = val == want
    elif op == "ne":
        ok = val != want
    elif op == "contains":
        ok = (want in val) if isinstance(val, (str, list, dict)) else False
    elif op == "matches":
        ok = isinstance(val, str) and re.search(str(want), val) is not None
    elif op == "gte":
        ok = isinstance(val, (int, float)) and val >= want
    elif op == "lte":
        ok = isinstance(val, (int, float)) and val <= want
    elif op == "len_eq":
        ok = hasattr(val, "__len__") and len(val) == want
    else:
        return False, "unknown op %r" % op
    return ok, "%s %s %r (got %r)" % (path, op, want, val if not isinstance(val, (dict, list)) else "<%s len=%d>" % (type(val).__name__, len(val)))


class TaskFlowError(Exception):
    """A task-flow call did not produce/collect a task as the eval
    declared. A FAIL of the eval, not a runner ERROR: the runner
    worked, the wire did not do what the eval's contract says."""
    pass


def run_task_flow(client, cc, args, timeout):
    """Drive one task-augmented call end to end (SEP-2663):
    submit with the Tasks extension declared -> CreateTaskResult
    handle -> fresh logical session (new client identity, NO
    server/discover) -> poll tasks/get -> terminal state's inner
    CallToolResult, captured with the ordinary capture() envelope
    so assertions address it exactly like a synchronous result.

    Stdio only, probed on fathom 0.9.9 (2026-12-19): the HTTP
    service constructs a fresh server (hence a fresh, empty task
    store) per request, so a tasks/get over HTTP can never find
    the submitted handle ('unknown task' on every poll, with the
    SEP-2243 Mcp-Name header correctly set to the taskId). The
    task store lives in the stdio server process; sequential
    logical sessions over its one pipe pair are the battery-proven
    cross-session form (seed battery S7.2)."""
    if not isinstance(client, StdioClient):
        raise TaskFlowError("task_flow requires stdio transport on fathom 0.9.9: "
                            "the HTTP service serves each request from a fresh server "
                            "instance with an empty task store (probed 2026-12-19)")
    resp = client.request("tools/call", {"name": cc["tool"], "arguments": args},
                          timeout=timeout, tasks=True)
    if "error" in resp and resp.get("error") is not None:
        raise TaskFlowError("task submit refused at protocol level: %s" % (resp["error"],))
    result = resp.get("result") or {}
    task_id = result.get("taskId")
    if result.get("resultType") != "task" or not task_id:
        raise TaskFlowError("expected CreateTaskResult (resultType 'task' + taskId), got "
                            "resultType=%r taskId=%r" % (result.get("resultType"), task_id))
    interval = (result.get("pollIntervalMs") or 250) / 1000.0
    client.new_session()
    deadline = time.time() + timeout
    while True:
        g = client.request("tasks/get", {"taskId": task_id}, timeout=timeout, tasks=True)
        if "error" in g and g.get("error") is not None:
            err = g["error"]
            msg = err.get("message", "") if isinstance(err, dict) else str(err)
            raise TaskFlowError("tasks/get for %s refused: %s" % (task_id, msg))
        gres = g.get("result") or {}
        status = gres.get("status")
        if status == "completed":
            inner = gres.get("result")
            if not isinstance(inner, dict):
                raise TaskFlowError("task %s completed without an inner result" % task_id)
            return capture({"result": inner})
        if status in ("failed", "cancelled"):
            err = gres.get("error") or {}
            msg = err.get("message", status) if isinstance(err, dict) else str(err)
            return {"isError": True, "structured": None, "content_text": msg,
                    "error": msg, "task_status": status}
        if time.time() >= deadline:
            raise CallTimeout("task %s never reached a terminal state" % task_id)
        time.sleep(interval)


# ------------------------------------------------------------------ eval exec
def load_manifest():
    path = os.path.join(EVALS_DIR, "references", "MANIFEST.json")
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        doc = json.load(f)
    if isinstance(doc, dict) and "fixtures" in doc:
        fx = doc["fixtures"]
        if isinstance(fx, list):
            return {e["id"]: e for e in fx if isinstance(e, dict) and "id" in e}
        return fx
    return doc if isinstance(doc, dict) else {}


def stage_fixtures(sb, ev, manifest):
    for fid in ev.get("fixtures") or []:
        entry = manifest.get(fid)
        if entry is None:
            raise KeyError("eval %s references unknown fixture %r" % (ev["id"], fid))
        src = os.path.join(EVALS_DIR, "references", entry["path"])
        dst = os.path.join(sb.refs, fid)
        empty_dirs = entry.get("empty_dirs") or []
        if os.path.isdir(src):
            shutil.copytree(src, dst)
        elif os.path.isfile(src):
            os.makedirs(dst, exist_ok=True)
            shutil.copy2(src, os.path.join(dst, os.path.basename(src)))
        elif "." in empty_dirs:
            # The fixture's payload is an empty directory (MANIFEST
            # empty_dirs entry "."): git cannot carry empty directories,
            # so a fresh checkout has no src at all. Stage the empty dir.
            os.makedirs(dst, exist_ok=True)
        else:
            raise FileNotFoundError("fixture %s payload missing at %s" % (fid, src))
        # Declared empty subdirectories (MANIFEST empty_dirs) are part of
        # the fixture's shape but invisible to git; materialise them in
        # the staged copy so the tree under test is the specified one.
        for d in empty_dirs:
            if d != ".":
                os.makedirs(os.path.join(dst, d), exist_ok=True)

        # Declared content substitution (MANIFEST substitute_files):
        # the fixture's text files named here carry @ref:/@state:/@work:
        # placeholders in their CONTENTS, written for the runner to
        # substitute at staging time - the same substitution applied to
        # call arguments (cue-fixture's manifest.jsonl names its
        # game_dir as "@ref:cue-fixture/game"). Only declared files are
        # rewritten: fixture payloads otherwise stage byte-identical,
        # even when their contents are placeholder-shaped data. A
        # declared file that is missing or not UTF-8 text is a fixture
        # defect and fails the staging loudly.
        for rel in entry.get("substitute_files") or []:
            target = os.path.join(dst, rel)
            with open(target, encoding="utf-8") as f:
                text = f.read()
            with open(target, "w", encoding="utf-8") as f:
                f.write(substitute(text, sb, manifest))


def run_eval_once(fathom, ev, transport, timeout):
    """One full eval execution in a fresh sandbox. Returns a result dict."""
    manifest = load_manifest()
    sb = Sandbox()
    # R5: the standards results contract (ADDENDUM-standards-20261219.md)
    # names the record key "eval_id"; emit it alongside the runner's "id"
    # so gen_benchmark.py can match records to suite evals.
    res = {"id": ev["id"], "eval_id": ev["id"], "tool": ev.get("tool"), "verdict": "ERROR", "details": [],
           "calls": [], "liveness": None}
    client = None
    try:
        stage_fixtures(sb, ev, manifest)
        for sf in ev.get("setup_files") or []:
            src = substitute(sf["from"], sb, manifest)
            dst = substitute(sf["to"], sb, manifest)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.isdir(src):
                shutil.copytree(src, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(src, dst)
        use_http = (transport or ev.get("transport", "stdio")) == "http"
        port = free_port() if use_http else None
        sb.write_config(port=port, allow_tools=ev.get("allow_tools"))
        argv = [fathom, "serve", "--profile", ev.get("profile", "core")]
        if use_http:
            argv.append("--http")
            client = HttpClient(argv, sb.env(), sb.work, port, timeout)
        else:
            client = StdioClient(argv, sb.env(), sb.work)
        # server/discover first (modern-era identity / liveness baseline)
        disc = client.request("server/discover", timeout=timeout)
        if "error" in disc:
            res["details"].append("server/discover failed: %s" % disc["error"])
            res["verdict"] = "FAIL-CRASH"
            return res
        res["discover"] = disc.get("result")
        # setup calls (ungraded; failure = ERROR)
        for sc in ev.get("setup") or []:
            args = substitute(sc.get("arguments") or {}, sb, manifest)
            resp = client.request("tools/call", {"name": sc["tool"], "arguments": args}, timeout=timeout)
            cap = capture(resp)
            if cap["isError"]:
                res["details"].append("setup call %s failed: %s" % (sc["tool"], cap["error"] or cap["content_text"][:300]))
                res["verdict"] = "ERROR"
                return res
        # graded calls
        raw_calls = []
        for cc in ev.get("calls") or []:
            args = substitute(cc.get("arguments") or {}, sb, manifest)
            if cc.get("task_flow"):
                try:
                    raw_calls.append(run_task_flow(client, cc, args, timeout))
                except TaskFlowError as e:
                    res["verdict"] = "FAIL"
                    res["details"].append("task-flow: %s" % e)
                    res["calls"] = raw_calls
                    return res
            else:
                resp = client.request("tools/call", {"name": cc["tool"], "arguments": args}, timeout=timeout)
                raw_calls.append(capture(resp))
        # liveness probe on the same connection
        try:
            live = client.request("server/discover", timeout=min(timeout, 15))
            res["liveness"] = "error" not in live
        except Exception as e:
            res["liveness"] = False
            res["details"].append("liveness probe failed: %s" % e)
        grading = ev.get("grading") or {}
        norm_calls = apply_normalize(raw_calls, sb.root, grading.get("normalize"))
        res["calls"] = norm_calls
        res["files_root"] = sb.root
        grade(ev, res, norm_calls, sb)
        return res
    except CallTimeout as e:
        res["verdict"] = "FAIL"
        res["details"].append("call timed out (hung tool): %s" % e)
        return res
    except ServerDied as e:
        res["verdict"] = "FAIL-CRASH"
        res["details"].append("server died: %s" % e)
        return res
    except Exception as e:
        res["verdict"] = "ERROR"
        res["details"].append("runner/setup failure: %s: %s" % (type(e).__name__, e))
        return res
    finally:
        if client is not None:
            client.close()
        # keep sandbox root path for $files grading already done; then clean
        sb.cleanup()


def grade(ev, res, norm_calls, sb):
    grading = ev.get("grading") or {}
    gclass = grading.get("class", "fields")
    root = {"calls": norm_calls, "files": sb.root}
    if res["liveness"] is False and res["verdict"] not in ("FAIL-CRASH",):
        # a dead server after graded calls is a crash finding for every class
        res["verdict"] = "FAIL-CRASH"
        res["details"].append("server failed liveness probe after graded calls")
        return
    if gclass == "judgement":
        res["verdict"] = "UNGRADED"
        res["details"].append("judgement class: raw output carried in report for human grade")
        return
    if gclass == "exact":
        exp_path = os.path.join(EVALS_DIR, "expected", ev["id"] + ".json")
        if not os.path.exists(exp_path):
            res["verdict"] = "ERROR"
            res["details"].append("expected file missing: %s" % exp_path)
            return
        with open(exp_path) as f:
            expected = json.load(f)
        got = norm_calls[-1]["structured"] if norm_calls else None
        if json.dumps(got, sort_keys=True) == json.dumps(expected, sort_keys=True):
            res["verdict"] = "PASS"
        else:
            res["verdict"] = "FAIL"
            res["details"].append("exact mismatch: got %s" % json.dumps(got, sort_keys=True)[:500])
        return
    if gclass == "error":
        last = norm_calls[-1] if norm_calls else {"isError": False, "error": None, "content_text": ""}
        failed = last["isError"] or last.get("protocol_error") is not None
        err_text = " ".join(x for x in [last.get("error") or "",
                                        last.get("content_text") or "",
                                        json.dumps(last["structured"]) if last.get("structured") else ""] if x)
        pat = grading.get("error_matches")
        match_ok = True
        if pat:
            match_ok = re.search(pat, err_text) is not None
        if not failed:
            res["verdict"] = "FAIL"
            res["details"].append("error class: graded call did not fail")
        elif not match_ok:
            res["verdict"] = "FAIL"
            res["details"].append("error class: error text did not match %r (got %.300s)" % (pat, err_text))
        elif res["liveness"] is not True:
            res["verdict"] = "FAIL-CRASH"
            res["details"].append("error class: server did not pass liveness probe")
        else:
            res["verdict"] = "PASS"
        return
    # fields (default)
    failures = []
    for a in grading.get("assertions") or []:
        ok, msg = check_assertion(root, a)
        if not ok:
            failures.append(msg)
    if failures:
        res["verdict"] = "FAIL"
        res["details"].extend("assertion failed: %s" % m for m in failures)
    else:
        res["verdict"] = "PASS"


# ------------------------------------------------------------------ suite/run
def load_suites(names):
    suites = []
    sdir = os.path.join(EVALS_DIR, "suites")
    if names == ["all"]:
        names = sorted(fn[:-5] for fn in os.listdir(sdir) if fn.endswith(".json"))
    for name in names:
        path = os.path.join(sdir, name + ".json")
        if not os.path.exists(path):
            raise SystemExit("suite not found: %s" % path)
        with open(path) as f:
            suites.append(json.load(f))
    return suites


def fathom_version(fathom):
    out = subprocess.run([fathom, "--version"], capture_output=True, text=True, timeout=30)
    m = re.search(r"(\d+\.\d+\.\d+)", out.stdout or "")
    return m.group(1) if m else "unknown"


def cmd_run(args):
    suites = load_suites([args.suite])
    version = fathom_version(args.fathom)
    only = set(args.only or [])
    all_results = []
    exit_ok = True
    for suite in suites:
        results = []
        for ev in suite.get("evals") or []:
            if only and ev["id"] not in only:
                continue
            runs = []
            for _ in range(max(1, args.repeat)):
                runs.append(run_eval_once(args.fathom, ev, args.transport, args.timeout))
            first = runs[0]
            if len(runs) > 1 and first["verdict"] == "PASS":
                def _canon(r):
                    # R4: scrub the per-run sandbox root (runner-generated
                    # volatility) before twin comparison; without this every
                    # eval whose payload embeds an absolute path or an error
                    # message naming the target diverges spuriously.
                    s = json.dumps([{ "isError": c["isError"], "structured": c["structured"],
                                      "error": c["error"]} for c in r["calls"]], sort_keys=True)
                    root = r.get("files_root")
                    if root:
                        s = s.replace(root, "<SB>")
                    return s
                canon = [_canon(r) for r in runs]
                if len(set(canon)) != 1:
                    first = dict(first)
                    first["verdict"] = "UNSTABLE"
                    first["details"] = list(first["details"]) + ["twin-run divergence across %d runs" % len(runs)]
            first.pop("files_root", None)
            results.append(first)
            print("%-40s %-10s %s" % (first["id"], first["verdict"],
                                      ("; ".join(first["details"]))[:160]))
            if first["verdict"] != "PASS":
                exit_ok = False
        report = {"format": "fathom-evals/1", "suite": suite.get("suite"),
                  "fathom": version, "date": date.today().isoformat(),
                  "transport": args.transport or "per-eval",
                  "results": results,
                  "summary": {v: sum(1 for r in results if r["verdict"] == v)
                              for v in ("PASS", "FAIL", "FAIL-CRASH", "UNSTABLE", "ERROR", "UNGRADED")}}
        if args.report:
            report_path = args.report if len(suites) == 1 else None
        else:
            report_path = None
        default_name = "%s-%s-%s.json" % (date.today().isoformat(), version, suite.get("suite"))
        path = report_path or os.path.join(EVALS_DIR, "results", default_name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(report, f, indent=1, sort_keys=True)
        print("report: %s  summary: %s" % (path, report["summary"]))
        all_results.extend(results)
    return 0 if exit_ok else 1


# --------------------------------------------------------------------- census
def list_tools(fathom, profile, timeout=60):
    sb = Sandbox()
    client = None
    try:
        sb.write_config()
        client = StdioClient([fathom, "serve", "--profile", profile], sb.env(), sb.work)
        disc = client.request("server/discover", timeout=timeout)
        if "error" in disc:
            raise RuntimeError("discover failed on profile %s: %s" % (profile, disc["error"]))
        tools, cursor = [], None
        rid_guard = 0
        while True:
            params = {}
            if cursor:
                params["cursor"] = cursor
            resp = client.request("tools/list", params, timeout=timeout)
            if "error" in resp:
                raise RuntimeError("tools/list failed on profile %s: %s" % (profile, resp["error"]))
            result = resp.get("result") or {}
            tools.extend(result.get("tools") or [])
            cursor = result.get("nextCursor")
            rid_guard += 1
            if not cursor or rid_guard > 100:
                break
        return tools
    finally:
        if client is not None:
            client.close()
        sb.cleanup()


def cmd_census(args):
    version = fathom_version(args.fathom)
    profiles = ["core"] + ["core,%s" % p for p in PACKS[1:]] + ["full"]
    tools = {}
    for profile in profiles:
        # pack = the pack union that first introduces the tool (provider in
        # _meta.fathom is a fine-grained engine name, NOT the pack)
        pack = profile.split(",", 1)[1] if "," in profile else profile
        for t in list_tools(args.fathom, profile, timeout=args.timeout):
            name = t.get("name")
            if not name or name in tools:
                continue
            fm = ((t.get("_meta") or {}).get("fathom")) or {}
            avail = fm.get("availability")
            if isinstance(avail, dict):
                avail = avail.get("status")
            tools[name] = {"pack": pack, "provider": fm.get("provider"),
                           "class": fm.get("class"), "availability": avail,
                           "evals": [], "status": "uncovered"}
    # merge suite eval ids
    try:
        suites = load_suites(["all"])
    except SystemExit:
        suites = []
    eval_tool = {}
    for suite in suites:
        for ev in suite.get("evals") or []:
            eval_tool[ev["id"]] = ev.get("tool")
            if ev.get("tool") in tools:
                tools[ev["tool"]]["evals"].append(ev["id"])
    # merge results per eval, newest file (by name) wins. (R7: the old
    # newest-FILE-per-suite rule let a 1-eval partial re-run whose report
    # declared the same suite name shadow the full suite report, leaving
    # most of the suite's tools verdictless in the index.)
    rdir = os.path.join(EVALS_DIR, "results")
    verdict_by_eval = {}
    if os.path.isdir(rdir):
        for fn in sorted(os.listdir(rdir)):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(rdir, fn)) as f:
                    rep = json.load(f)
            except Exception:
                continue
            for r in rep.get("results") or []:
                verdict_by_eval[r["id"]] = r["verdict"]
    for name, info in tools.items():
        verdicts = [verdict_by_eval.get(eid) for eid in info["evals"]]
        if any(v and v.startswith("FAIL") for v in verdicts):
            info["status"] = "failing"
        elif verdicts and all(v == "PASS" for v in verdicts):
            info["status"] = "passing"
        elif info["evals"]:
            info["status"] = "uncovered"
    index = {"format": "fathom-evals/1", "fathom": version,
             "generated": date.today().isoformat(), "tools": tools,
             "summary": {"total": len(tools),
                         "covered": sum(1 for t in tools.values() if t["evals"]),
                         "uncovered": sum(1 for t in tools.values() if t["status"] == "uncovered"),
                         "passing": sum(1 for t in tools.values() if t["status"] == "passing"),
                         "failing": sum(1 for t in tools.values() if t["status"] == "failing")}}
    path = os.path.join(EVALS_DIR, "INDEX.json")
    with open(path, "w") as f:
        json.dump(index, f, indent=1, sort_keys=True)
    print("census: %s" % json.dumps(index["summary"], sort_keys=True))
    print("index: %s" % path)
    return 0


# ------------------------------------------------------------------- fixtures
def hash_tree(root):
    """sha256 over the sorted per-file hash list + per-file map."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            h = hashlib.sha256()
            with open(full, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            files[rel] = h.hexdigest()
    listing = "".join("%s %s\n" % (rel, files[rel]) for rel in sorted(files))
    return hashlib.sha256(listing.encode()).hexdigest(), files


def manifest_digest(files):
    """The MANIFEST rollup law (FIXTURES.md): a single-file fixture carries
    the file's own hash; a multi-file fixture carries SHA-256 over the
    sorted lines '<relpath> <per-file-sha256>\\n'; an empty fixture
    carries the empty-string hash."""
    if len(files) == 1:
        return next(iter(files.values()))
    listing = "".join("%s %s\n" % (rel, files[rel]) for rel in sorted(files))
    return hashlib.sha256(listing.encode()).hexdigest()


def fixture_hash(entry, base):
    """Recompute a fixture's per-file map + manifest-law digest from disk."""
    path = os.path.join(base, entry["path"])
    if not os.path.exists(path) and "." in (entry.get("empty_dirs") or []):
        # Declared empty-directory fixture (see stage_fixtures): absent
        # from a fresh checkout by construction; its digest is the
        # manifest-law digest of the empty per-file map.
        return manifest_digest({}), {}
    if os.path.isdir(path):
        _, files = hash_tree(path)
        return manifest_digest(files), files
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest(), None


def cmd_fixtures_verify(args):
    manifest = load_manifest()
    if not manifest:
        print("fixtures verify: MANIFEST.json has no fixtures yet; nothing to verify.")
        return 0
    gen_dir = os.path.join(EVALS_DIR, "references", "gen")
    failures = 0
    # 1. pinned payloads: per-file hashes must match the manifest map, and
    #    the manifest digest must be the manifest-law digest of that map.
    for fid, entry in sorted(manifest.items()):
        try:
            digest, files = fixture_hash(entry, os.path.join(EVALS_DIR, "references"))
        except FileNotFoundError:
            print("FAIL %s: payload missing (%s)" % (fid, entry.get("path")))
            failures += 1
            continue
        if files is not None and entry.get("files") is not None and files != entry["files"]:
            print("FAIL %s: per-file hashes differ from manifest map" % fid)
            failures += 1
            continue
        if digest != entry.get("sha256"):
            print("FAIL %s: payload hash %s != manifest %s" % (fid, digest, entry.get("sha256")))
            failures += 1
    # 2. regeneration: every distinct generator runs ONCE into a shared
    #    temp files-root (generators take the files root and write their
    #    whole family under it), then each fixture it owns is re-hashed
    #    from <root>/<fixture-id> and compared to the manifest digest.
    tmp = tempfile.mkdtemp(prefix="fathom-fixtures-")
    try:
        by_gen = {}
        for fid, entry in sorted(manifest.items()):
            gen = entry.get("generator") or ""
            if gen and not gen.startswith("harvested:"):
                by_gen.setdefault(gen, []).append(fid)
        for gen, fids in sorted(by_gen.items()):
            script = None
            for cand in (gen, os.path.join("gen", gen)):
                p = os.path.join(EVALS_DIR, "references", cand)
                if os.path.isfile(p):
                    script = p
                    break
            if script is None:
                for fid in fids:
                    print("FAIL %s: generator %r not found" % (fid, gen))
                    failures += 1
                continue
            r = subprocess.run([sys.executable, script, tmp], capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                for fid in fids:
                    print("FAIL %s: generator exited %d: %s" % (fid, r.returncode, r.stderr[:300]))
                    failures += 1
                continue
            for fid in fids:
                entry = manifest[fid]
                try:
                    digest2, _ = fixture_hash({"path": fid}, tmp)
                except FileNotFoundError:
                    print("FAIL %s: generator did not produce %s" % (fid, fid))
                    failures += 1
                    continue
                if digest2 != entry.get("sha256"):
                    print("FAIL %s: regenerated hash %s != manifest %s" % (fid, digest2, entry.get("sha256")))
                    failures += 1
                else:
                    print("OK   %s" % fid)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("fixtures verify: %s" % ("FAIL (%d)" % failures if failures else "clean"))
    return 1 if failures else 0


def declared_empty_dirs(manifest):
    """(fixture id, entry, relpath) for every MANIFEST empty_dirs entry."""
    for fid, entry in sorted(manifest.items()):
        for d in entry.get("empty_dirs") or []:
            yield fid, entry, d


def cmd_fixtures_setup(args):
    """Materialise MANIFEST-declared empty dirs in the checkout tree.

    Git cannot carry empty directories, so the empty parts of a fixture's
    shape (corpus-empty itself, cue-fixture's spool, renpy-tree's audio/
    and images/) exist in a fresh checkout only after this step. `run`
    does not need it - staging materialises the declared dirs in the
    sandbox copy - but direct consumers of references/files do.
    Idempotent; creates nothing else.
    """
    manifest = load_manifest()
    base = os.path.join(EVALS_DIR, "references")
    made = 0
    for fid, entry, d in declared_empty_dirs(manifest):
        p = os.path.join(base, entry["path"])
        if d != ".":
            p = os.path.join(p, d)
        if not os.path.isdir(p):
            os.makedirs(p, exist_ok=True)
            made += 1
            print("made %s (%s)" % (os.path.relpath(p, EVALS_DIR), fid))
    print("fixtures setup: %d director%s created" % (made, "y" if made == 1 else "ies"))
    return 0


# ----------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(prog="run_evals.py")
    sub = ap.add_subparsers(dest="mode", required=True)
    pr = sub.add_parser("run")
    pr.add_argument("--fathom", required=True)
    pr.add_argument("--suite", default="all")
    pr.add_argument("--only", action="append", default=[])
    pr.add_argument("--repeat", type=int, default=1)
    pr.add_argument("--transport", choices=["stdio", "http"], default=None)
    pr.add_argument("--report", default=None)
    pr.add_argument("--timeout", type=int, default=60)
    pc = sub.add_parser("census")
    pc.add_argument("--fathom", required=True)
    pc.add_argument("--timeout", type=int, default=60)
    pf = sub.add_parser("fixtures")
    pfsub = pf.add_subparsers(dest="fixtures_mode", required=True)
    pfv = pfsub.add_parser("verify")
    pfsub.add_parser("setup")
    args = ap.parse_args()
    if args.mode == "run":
        return cmd_run(args)
    if args.mode == "census":
        return cmd_census(args)
    if args.mode == "fixtures" and args.fixtures_mode == "verify":
        return cmd_fixtures_verify(args)
    if args.mode == "fixtures" and args.fixtures_mode == "setup":
        return cmd_fixtures_setup(args)
    ap.error("unknown mode")


if __name__ == "__main__":
    sys.exit(main())
