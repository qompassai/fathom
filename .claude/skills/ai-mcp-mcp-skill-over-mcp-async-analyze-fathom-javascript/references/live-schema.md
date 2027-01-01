# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## analyze_javascript_application

```json
{
 "name": "analyze_javascript_application",
 "description": "Static analysis of a JS/Electron application: modules, graph, IPC boundaries",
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
   "provider": "javascript"
  }
 }
}
```

## census_js_bundle

```json
{
 "name": "census_js_bundle",
 "description": "Built-web-app bundle census: file inventory, entry points (HTML references,              vite/webpack/esbuild manifests), the chunk graph, source-map pairing, the              recovered-source census per map, and a structural string census for              generated files without maps",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "page": {
    "description": "Zero-based page of the findings array to return, with 'page_size'.",
    "minimum": 0,
    "type": "integer"
   },
   "page_size": {
    "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
    "maximum": 500,
    "minimum": 1,
    "type": "integer"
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
   "provider": "javascript"
  }
 }
}
```

## extract_asar

```json
{
 "name": "extract_asar",
 "description": "Extract the packed entries of an ASAR archive into an output directory under a target root, with a sha256 manifest; unpacked entries and paths that would escape the output directory are reported in the manifest, never written",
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
   "provider": "asar"
  }
 }
}
```

## inspect_asar

```json
{
 "name": "inspect_asar",
 "description": "ASAR archive inventory: entries, sizes, offsets, unpacked flags",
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
   "provider": "asar"
  }
 }
}
```

## inspect_source_map

```json
{
 "name": "inspect_source_map",
 "description": "Source-map v3 parsing: sources, sourcesContent presence, segments, and generated-to-original position mapping",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "generated_column": {
    "minimum": 0,
    "type": "integer"
   },
   "generated_line": {
    "minimum": 0,
    "type": "integer"
   },
   "target": {
    "description": "Path to a .map file under a configured target root",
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
   "provider": "javascript"
  }
 }
}
```

## match_js_runtime_code

```json
{
 "name": "match_js_runtime_code",
 "description": "Runtime code match: line a static JS file up with what actually executed, from a V8 coverage document (Node/Electron/Chromium), reporting executed and not-executed lines and per-function call counts",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "coverage": {
    "description": "Path to a V8 coverage JSON document under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path to the static JS file under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "coverage",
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
   "provider": "javascript"
  }
 }
}
```

## recover_source_map_sources

```json
{
 "name": "recover_source_map_sources",
 "description": "Source-map source recovery: return each source's embedded sourcesContent with its sha256, byte and line counts; sources without embedded content are reported not-recoverable, never invented",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "target": {
    "description": "Path to a .map file under a configured target root",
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
   "provider": "javascript"
  }
 }
}
```
