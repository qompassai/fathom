# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## decompile_rpyc

```json
{
 "name": "decompile_rpyc",
 "description": "Decompile Ren'Py .rpyc scripts (RPC2 containers, Ren'Py 8.2 node set) into readable .rpy reconstructions with a per-file structural census and a manifest: the pickle layer is a restricted interpreter that constructs only the rung's own AST mirror types — arbitrary pickle execution is forbidden by design; slot 2 (the translation mirror) is censused, never decompiled; reconstructions are structural, since formatting and comments are not recoverable from the compiled form",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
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
   "class": "observe",
   "provider": "renpy"
  }
 }
}
```

## extract_renpy_archive

```json
{
 "name": "extract_renpy_archive",
 "description": "Extract the files of a Ren'Py RPA archive (2.0 and 3.0) into an output directory under a target root, with a manifest: entry content is each segment's stored prefix followed by its stored range; entry paths are confined to the output directory",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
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
   "class": "observe",
   "provider": "renpy"
  }
 }
}
```

## extract_xp3_archive

```json
{
 "name": "extract_xp3_archive",
 "description": "Extract a KiriKiri .xp3 archive's entries into an output directory under a target root, with a manifest: entry content is the concatenation of its segments in index order, inflated where flagged, written only at exactly the declared size; protected entries are recorded, never written",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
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
   "class": "observe",
   "provider": "kirikiri"
  }
 }
}
```

## inspect_renpy_archive

```json
{
 "name": "inspect_renpy_archive",
 "description": "Ren'Py RPA archive census (RPA-3.0 and RPA-2.0): header and key facts, a restricted data-only pickle interpreter for the index (never a real unpickler), and SHA-256 of every segment's stored bytes; the format carries no content anchor and the census says so",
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
   "provider": "renpy"
  }
 }
}
```

## inspect_xp3_archive

```json
{
 "name": "inspect_xp3_archive",
 "description": "Census one KiriKiri .xp3 archive: index form (plain or zlib-compressed), per-entry names, original/stored sizes, segment counts and compression, protection flags",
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
   "provider": "kirikiri"
  }
 }
}
```
