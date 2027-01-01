# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## export_evidence_bundle

```json
{
 "name": "export_evidence_bundle",
 "description": "Package evidence envelopes into a digest-sealed bundle",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "results": {
    "items": {
     "type": "object"
    },
    "type": "array"
   }
  },
  "required": [
   "results"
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

## verify_evidence_bundle

```json
{
 "name": "verify_evidence_bundle",
 "description": "Verify a bundle's digest and re-hash its subjects",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "bundle": {
    "type": "object"
   }
  },
  "required": [
   "bundle"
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

## build_reconstruction_obligation_ledger

```json
{
 "name": "build_reconstruction_obligation_ledger",
 "description": "Bind caller-authored reconstruction claims to the subject's retained export: server-computed record digests, subject/export/producer bindings, stored as a verifiable proof",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "claims": {
    "description": "Claims to bind: {claim_id, class, statement, evidence: [{inventory, key}]}; record digests are computed by the server, never supplied",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "detail": {
    "description": "Summary is the default; complete adds the stored proof body",
    "enum": [
     "complete",
     "summary"
    ],
    "type": "string"
   },
   "export_mode": {
    "description": "Bind the subject's retained video ingest document (YouTube-RE lane) instead of a Ghidra export; 'function' does not apply",
    "enum": [
     "video-ingest"
    ],
    "type": "string"
   },
   "function": {
    "description": "Bind the per-function dossier export for this function instead of the overview export",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "claims",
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

## verify_reconstruction_proof

```json
{
 "name": "verify_reconstruction_proof",
 "description": "Re-check a stored or inline reconstruction proof against the subject and the retained export: per-claim outcomes and an aggregate verdict, computed fresh on every call",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "claim_ids": {
    "description": "Verify only these claims of the proof",
    "items": {
     "type": "string"
    },
    "type": "array"
   },
   "detail": {
    "description": "Summary is the default; complete adds the proof body",
    "enum": [
     "complete",
     "summary"
    ],
    "type": "string"
   },
   "proof": {
    "description": "An inline proof object (supply this or proof_id)",
    "type": "object"
   },
   "proof_id": {
    "description": "A stored proof's id (supply this or proof)",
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

## delete_reconstruction_proof

```json
{
 "name": "delete_reconstruction_proof",
 "description": "Delete one stored reconstruction proof for a subject (operator verb)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "proof_id": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "proof_id",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "core"
  }
 }
}
```

## spec_record

```json
{
 "name": "spec_record",
 "description": "Write, validate, or diff a fathom-spec/1 spec record (rebuild lane R11). operation \"write\" turns a census_cubism_model evidence envelope into a spec document under output_dir (requires title, fingerprint, author, origin_lane, content_label); \"validate\" checks a spec against the fathom-spec/1 contract and resolves evidence pointers when census is given; \"diff\" compares a spec against one model of a ground-truth census (requires reference, census, model). Specs carry statements and evidence pointers only — no copied code, text, or assets",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "author": {
    "description": "write: RE-side author for the separation record",
    "type": "string"
   },
   "both_sides": {
    "description": "write: honesty note when one agent worked both sides of the title",
    "type": "string"
   },
   "census": {
    "description": "validate/diff: census envelope path under a configured target root",
    "type": "string"
   },
   "content_label": {
    "description": "write: Bloch content label",
    "enum": [
     "restricted",
     "general"
    ],
    "type": "string"
   },
   "fingerprint": {
    "description": "write: title build fingerprint (SHA-256 hex)",
    "type": "string"
   },
   "model": {
    "description": "diff: model name inside the reference census",
    "type": "string"
   },
   "operation": {
    "enum": [
     "diff",
     "validate",
     "write"
    ],
    "type": "string"
   },
   "origin_lane": {
    "description": "write: Bloch origin lane",
    "type": "string"
   },
   "output_dir": {
    "description": "write: output directory under a configured target root",
    "type": "string"
   },
   "reference": {
    "description": "diff: ground-truth census path under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root (census envelope for write; spec for validate/diff)",
    "type": "string"
   },
   "title": {
    "description": "write: title id",
    "type": "string"
   }
  },
  "required": [
   "operation",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "spec"
  }
 }
}
```
