#!/usr/bin/env python3
"""JS fixtures for fathom-evals (pack js): Electron app tree, built bundle,
ASAR archives (valid / unpacked / slip / truncated), source maps (valid /
bad-VLQ / wrong-version), V8 runtime coverage pair, plain-text wrong-format.
Deterministic: fixed contents only, no timestamps, no randomness.
Usage: gen_js.py <files_root>"""
import json, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def w(fid, rel, data):
    p = root / fid / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str): data = data.encode()
    p.write_bytes(data)

# ---------- shared source-map document (hand-encoded VLQ, mirrors
# fathom-js sourcemap.rs test map): line0 seg@0 orig 0:0 name greet,
# seg@10 orig 2:4; line1 seg@0 orig 5:1. segments=3.
MAP = {
    "version": 3, "file": "app.js",
    "sources": ["src/orig.ts", "src/other.ts"],
    "sourcesContent": [None, "export const x = 1;"],
    "names": ["greet"],
    "mappings": "AAAAA,UAEI;AAGH",
}
MAP_TEXT = json.dumps(MAP, indent=2, sort_keys=False) + "\n"

# ---------- js-app: Electron app, paired IPC channels
w("js-app", "package.json",
  '{"name":"fixture-app","version":"1.0.0","main":"main.js","dependencies":{"electron":"^31.0.0"}}\n')
w("js-app", "main.js",
  "const { ipcMain } = require('electron');\n"
  "const { greet } = require('./lib/util.js');\n"
  "ipcMain.handle('fixture:greet', () => {});\n"
  "ipcMain.on('fixture:ping', () => {});\n")
w("js-app", "preload.js",
  "const { ipcRenderer } = require('electron');\n"
  "ipcRenderer.invoke('fixture:greet');\n"
  "ipcRenderer.send('fixture:ping');\n")
w("js-app", "lib/util.js",
  "function greet(n) { return 'hi ' + n; }\nmodule.exports = { greet };\n")

# ---------- js-bundle: built web app
w("js-bundle", "index.html",
  '<!doctype html><html><head><script type="module" src="./assets/app.js"></script></head><body></body></html>\n')
w("js-bundle", "assets/app.js",
  "import './chunk.js';\nconsole.log(\"hello bundle\");\n//# sourceMappingURL=app.js.map\n")
w("js-bundle", "assets/chunk.js",
  'export const chunk = 1;\nconsole.log("chunk");\n')
w("js-bundle", "assets/app.js.map", MAP_TEXT)

# ---------- ASAR builder (mirrors fathom-js asar.rs build_archive:
# size pickle u32 4 + header-pickle len; header pickle = payload len,
# JSON len, JSON padded to 4; entry offsets relative to data start)
def build_asar(header_files, data_blobs):
    header = json.dumps({"files": header_files}, separators=(",", ":"), sort_keys=True)
    hb = header.encode()
    payload_len = 4 + len(hb)
    padded = (payload_len + 3) // 4 * 4
    pickle = struct.pack("<I", padded) + struct.pack("<I", len(hb)) + hb
    pickle = pickle.ljust(4 + padded, b"\x00")
    out = struct.pack("<I", 4) + struct.pack("<I", len(pickle)) + pickle
    for b in data_blobs: out += b
    return out

MAIN_JS = b"console.log('main');\n"
PKG = b'{"name":"fixture-app","version":"1.0.0"}\n'
UTIL_JS = b"function greet(n) { return 'hi ' + n; }\n"
# traversal order (sorted, dirs first as encountered): lib(dir),
# lib/util.js, main.js, package.json -> offsets in that data order
off = 0; offs = {}
for name, blob in [("util", UTIL_JS), ("main", MAIN_JS), ("pkg", PKG)]:
    offs[name] = off; off += len(blob)
header = {
    "lib": {"files": {"util.js": {"size": len(UTIL_JS), "offset": str(offs["util"])}}},
    "main.js": {"size": len(MAIN_JS), "offset": str(offs["main"])},
    "package.json": {"size": len(PKG), "offset": str(offs["pkg"])},
}
asar = build_asar(header, [UTIL_JS, MAIN_JS, PKG])
w("js-asar", "app.asar", asar)

# unpacked variant: packed.txt packed, loose.txt unpacked
PACKED = b"packed bytes\n"
header2 = {
    "loose.txt": {"size": 5, "unpacked": True},
    "packed.txt": {"size": len(PACKED), "offset": "0"},
}
w("js-asar-unpacked", "app.asar", build_asar(header2, [PACKED]))

# slip variant: ../evil.txt + ok.txt
EVIL = b"evil\n"; OK = b"good\n"
header3 = {
    "..": {"files": {"evil.txt": {"size": len(EVIL), "offset": "0"}}},
    "ok.txt": {"size": len(OK), "offset": str(len(EVIL))},
}
# NOTE: header JSON nesting ".." as a dir name yields entry path "../evil.txt"
w("js-asar-slip", "app.asar", build_asar(header3, [EVIL, OK]))

# truncated: first 12 bytes of the valid archive (<16 -> too small)
w("js-asar-truncated", "app.asar", asar[:12])

# ---------- source maps standalone
w("js-source-map", "app.js.map", MAP_TEXT)
w("js-source-map-bad-vlq", "bad.js.map",
  json.dumps({"version": 3, "sources": ["a.ts"], "mappings": "A!A"}) + "\n")
w("js-source-map-wrong-version", "v2.js.map",
  json.dumps({"version": 2, "sources": [], "mappings": ""}) + "\n")

# ---------- runtime coverage pair (mirrors runtime_match.rs test)
APP_JS = ("function add(a, b) { return a + b; }\n"
          "function neverUsed(a) { return a * 99; }\n"
          "const x = add(2, 3);\n"
          "console.log(x);\n")
total = len(APP_JS)
cov = {"result": [{"scriptId": "1", "url": "file:///fixture/app.js", "functions": [
    {"functionName": "", "isBlockCoverage": True,
     "ranges": [{"startOffset": 0, "endOffset": total, "count": 1}]},
    {"functionName": "add", "isBlockCoverage": True,
     "ranges": [{"startOffset": 0, "endOffset": 36, "count": 1}]},
    {"functionName": "neverUsed", "isBlockCoverage": False,
     "ranges": [{"startOffset": 37, "endOffset": 77, "count": 0}]},
]}]}
w("js-runtime", "app.js", APP_JS)
w("js-runtime", "coverage.json", json.dumps(cov, indent=1) + "\n")
cov_other = {"result": [{"scriptId": "9", "url": "file:///other/thing.js", "functions": []}]}
w("js-runtime-nomatch", "coverage.json", json.dumps(cov_other, indent=1) + "\n")

# ---------- wrong-format plain text
w("js-text", "notes.txt", "not an archive, not a source map\n")

print("gen_js done")
