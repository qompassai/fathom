# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## intake_preflight

```json
{
 "name": "intake_preflight",
 "description": "Provision and verify the intake sandbox: host primitives, user namespaces, and the locked tool closure realised offline with sandbox-fallback pinned false; any failure is a named refusal and nothing runs",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {},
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

## intake_declare

```json
{
 "name": "intake_declare",
 "description": "Build a corpus declaration (corpus-declaration/1: path + sha256 per item, provenance, named consumer) over a directory under a target root; the declaration is the scope every intake run answers to, and is written to `out` or to the server state's content-addressed declaration store",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "consumer": {
    "description": "The named consumer the declaration is authored for",
    "type": "string"
   },
   "declared_by": {
    "type": "string"
   },
   "origin_class": {
    "type": "string"
   },
   "origin_name": {
    "type": "string"
   },
   "out": {
    "description": "Declaration file to write, under a configured target root; absent writes the content-addressed store under the server state dir",
    "type": "string"
   },
   "target": {
    "description": "Directory under a configured target root",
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

## intake_screen

```json
{
 "name": "intake_screen",
 "description": "Run the screening pipeline over a declaration: hash-verified intake, the model gates of record, and sandboxed listing plus budgeted extraction into quarantine; per-item SCREEN_* verdicts, fail-closed, with the run record retained under the server state dir",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "declaration": {
    "description": "Declaration file under a configured target root",
    "type": "string"
   },
   "detail": {
    "description": "Summary is the default; complete adds the full run record",
    "enum": [
     "complete",
     "summary"
    ],
    "type": "string"
   }
  },
  "required": [
   "declaration"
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

## intake_verify_declaration

```json
{
 "name": "intake_verify_declaration",
 "description": "Verify a declaration against the filesystem without screening: per item present / hash-ok / mismatch / missing",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "declaration": {
    "description": "Declaration file under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "declaration"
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

## intake_cue_translation

```json
{
 "name": "intake_cue_translation",
 "description": "Emit the fathom -> ardor translation cue (fathom-translation-cue/1) for a completed extraction: re-reads the extraction manifest, gates the named line (status OK + extract_rc 0, the §3 sentence CLEARED of record, the placed tree present), fingerprints the placed tree, and writes the cue into the ardor cue spool; idempotent, and a differing cue at the same spool name is a CUE_CONFLICT refusal, never an overwrite",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "manifest": {
    "description": "Manifest file override, under a configured target root; absent uses the intake config's cue_manifest_path",
    "type": "string"
   },
   "manifest_line": {
    "description": "1-based manifest line number",
    "minimum": 1,
    "type": "integer"
   },
   "slug": {
    "description": "The extracted game's slug; with manifest_line, both must agree",
    "type": "string"
   },
   "spool_dir": {
    "description": "Cue spool directory override, under a configured target root; absent uses the intake config's cue_spool_dir",
    "type": "string"
   }
  },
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
