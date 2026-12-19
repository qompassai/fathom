#!/usr/bin/env python3
"""census_combined_app fixtures, mirroring the handler's own unit fixture.
Usage: gen_combined_app.py <files_root>"""
import json, sys
from pathlib import Path

root = Path(sys.argv[1])

SERVER = '''from flask import Flask, render_template
app = Flask(__name__)

@app.route("/api/items")
def items():
    return []

@app.route("/api/users/<int:user_id>")
def user(user_id):
    return {}

@app.route("/api/python-only")
def python_only():
    return {}
'''

INDEX_HTML = '''<!doctype html>
<html><head><title>fixture</title></head>
<body>
<script src="/static/assets/main.js"></script>
<script src="/static/assets/missing.js"></script>
<link href="{% static 'assets/main.js' %}" rel="stylesheet">
</body></html>
'''

MAIN_JS = '''fetch("/api/items");
fetch("/api/users/42");
fetch("/api/js-only");
'''

SOURCE_MAP = json.dumps({"version": 3, "sources": ["main.ts"], "names": [],
                         "mappings": "AAAA", "file": "main.js"},
                        separators=(",", ":"), sort_keys=True)

app = root / "combined-app"
(app / "templates").mkdir(parents=True, exist_ok=True)
(app / "static" / "assets").mkdir(parents=True, exist_ok=True)
(app / "server.py").write_text(SERVER)
(app / "templates" / "index.html").write_text(INDEX_HTML)
(app / "static" / "assets" / "main.js").write_text(MAIN_JS)
(app / "static" / "assets" / "main.js.map").write_text(SOURCE_MAP)
manifest = {"paths": {"assets/main.js": "assets/main.abc123.js",
                      "assets/gone.js": "assets/gone.def456.js"},
            "version": "1.1", "hash": "abc123"}
(app / "static" / "staticfiles.json").write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n")
# the hashed entry that is "present" resolves to static/assets/main.js path entry;
# gone.js is the missing entry.

pyonly = root / "combined-app-python-only"
pyonly.mkdir(parents=True, exist_ok=True)
(pynonly := pyonly / "server.py").write_text(SERVER)
print("gen_combined_app done")
