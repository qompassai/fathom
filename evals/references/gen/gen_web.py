#!/usr/bin/env python3
"""Web fixtures: HAR captures, standin recordings, loopback origin site.
Deterministic. Usage: gen_web.py <files_root>"""
import base64, hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])

def wj(fid, name, obj):
    d = root / fid; d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(json.dumps(obj, indent=1) + "\n")

def wt(fid, name, text):
    d = root / fid; d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(text)

wj("har-basic", "capture.har", {
    "log": {"version": "1.2", "creator": {"name": "fathom-evals", "version": "1"},
            "entries": [
                {"request": {"method": "GET", "url": "https://example.test/a"},
                 "response": {"status": 200, "content": {"mimeType": "text/html", "text": "<html/>"}}},
                {"request": {"method": "POST", "url": "http://example.test/login?token=abc123",
                             "postData": {"text": "user=x"}},
                 "response": {"status": 404, "content": {"mimeType": "application/json"}}},
            ]}})
wj("har-nonhar", "capture.har", {"hello": True})
wj("har-empty", "capture.har", {"log": {"version": "1.2", "entries": []}})

BASE_URL = "http://127.0.0.1:18741"
ENTRIES = [
    {"method": "GET", "path": "/hello", "status": 200,
     "headers": [["content-type", "text/plain"]], "body": b"hello stand-in"},
    {"method": "GET", "path": "/bin", "status": 201,
     "headers": [["content-type", "application/octet-stream"]], "body": bytes(range(16))},
]

def standin_doc(tamper=False):
    entries = []
    for i, e in enumerate(ENTRIES):
        entries.append({
            "method": e["method"], "path": e["path"], "status": e["status"],
            "headers": e["headers"],
            "body_base64": base64.b64encode(e["body"]).decode(),
            "body_sha256": hashlib.sha256(e["body"]).hexdigest(),
            "order": i})
    material = f"fathom-standin/1\n{BASE_URL}\n"
    for e in entries:
        line = f"{e['method']}\n{e['path']}\n{e['status']}\n{e['body_sha256']}\n"
        for n, v in e["headers"]:
            line += f"{n}:{v}\n"
        line += e["body_base64"]
        material += line + "\n--\n"
    doc = {"format": "fathom-standin", "version": 1, "base_url": BASE_URL,
           "entries": entries, "dropped_headers": 0,
           "digest": hashlib.sha256(material.encode()).hexdigest()}
    if tamper:
        doc["entries"][0]["body_base64"] = base64.b64encode(b"tampered").decode()
    return doc

wj("standin-valid", "standin.json", standin_doc())
wj("standin-tampered", "standin.json", standin_doc(tamper=True))
wt("origin-site", "hello.txt", "hello stand-in\n")
