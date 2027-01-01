# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_pe_exception_directory

```json
{
 "name": "census_pe_exception_directory",
 "description": "PE exception-directory census: the section table (names, sizes, entropy class), all sixteen data directories, a validity parse of the RUNTIME_FUNCTION table at the exception directory's declared location and at the .pdata section's raw bytes, and the divergence verdict — agree, relocated (the genuine table lives under another section name: the protection-marker signal), or invalid — with the violation counts behind it",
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
   "provider": "pe"
  }
 }
}
```

## convert_number

```json
{
 "name": "convert_number",
 "description": "Hex/decimal/octal/binary/byte views of one integer at a width (no target)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "bits": {
    "enum": [
     8,
     16,
     32,
     64
    ],
    "type": "integer"
   },
   "value": {
    "type": [
     "string",
     "integer"
    ]
   }
  },
  "required": [
   "value"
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
   "provider": "local"
  }
 }
}
```

## inspect_binary_layout

```json
{
 "name": "inspect_binary_layout",
 "description": "Container layout and mitigation candidates, read directly (no engine)",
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
   "provider": "native-layout"
  }
 }
}
```

## inspect_pe_resources

```json
{
 "name": "inspect_pe_resources",
 "description": "PE resource census: the .rsrc directory walked to its leaves — RT_DIALOG templates decoded (classic and DLGTEMPLATEEX), RT_GROUP_ICON reassembled into .ico form and hashed, RT_BITMAP reassembled into .bmp form, RT_MANIFEST inlined, RCDATA fingerprinted; header facts carry architecture, subsystem, DLL characteristics, sections, and .NET presence",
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
   "provider": "pe"
  }
 }
}
```

## match_functions_across_builds

```json
{
 "name": "match_functions_across_builds",
 "description": "Line the functions of two builds of a program up (source = older build, target = newer build): staged matching by exact name, Rust name without its compiler hash, identical body bytes, address-masked body bytes, then structural similarity. Pairs flag renames and carry the body comparison; ambiguous candidates are reported, never guessed; functions only one build has are listed as removed (source) and added (target). Read directly from the artifacts with goblin — no Ghidra run needed",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "source": {
    "description": "Documented binary: path under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "source",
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
   "provider": "native-layout"
  }
 }
}
```
