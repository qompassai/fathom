# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## scan_gguf_artifact

```json
{
 "name": "scan_gguf_artifact",
 "description": "Run the GGUF intake gate (the pinned gguf-radar) over one artefact: a fail-closed PASS / SUSPICIOUS / FAIL / ERROR verdict with the gate's per-file report; static analysis only, the artefact is never loaded",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "core"
  }
 }
}
```

## scan_model_artifact

```json
{
 "name": "scan_model_artifact",
 "description": "Run the model-artefact intake gate (model_gate.py, the standing gate of record) over one artefact: static analysis only, GGUF inputs deferred to gguf-radar; a fail-closed PASS / SUSPICIOUS / FAIL / ERROR verdict with the gate's findings",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "expected_sha256": {
    "description": "Expected SHA-256 of the artefact; the gate refuses a mismatch",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "core"
  }
 }
}
```

## scan_serve_verdict

```json
{
 "name": "scan_serve_verdict",
 "description": "Census one serve-verdict artefact (serve-gate/1, PREVENTION P-11):              classify the run VALID or INVALID under P-5 (absent, stale, malformed,              or declared-INVALID artefacts all classify INVALID, each with its              reason class), returning the artefact by reference plus its sha256.              The same census core serves the A2A verdict exchange.",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "max_age_s": {
    "description": "Freshness bound in seconds: a verdict older than this classifies INVALID (stale)",
    "minimum": 0,
    "type": "integer"
   },
   "path": {
    "description": "Path to the verdict artefact, under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "path"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "core"
  }
 }
}
```
