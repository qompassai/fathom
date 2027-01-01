# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## apply_function_documentation

```json
{
 "name": "apply_function_documentation",
 "description": "Transfer one documented function's documentation set onto its hash-matched counterpart in the target (Execute; G2 transactional path, G3)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "source": {
    "description": "Documented binary: path under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "target_function": {
    "type": "string"
   }
  },
  "required": [
   "function",
   "source",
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
   "provider": "ghidra"
  }
 }
}
```

## compare_programs_documentation

```json
{
 "name": "compare_programs_documentation",
 "description": "Compare two binaries' documentation: hash-match plan plus measured completeness for both sides (G3)",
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
   "provider": "ghidra"
  }
 }
}
```

## get_function_documentation

```json
{
 "name": "get_function_documentation",
 "description": "One function's full documentation set: name, prototype, comments, bookmarks, tags, variables (G3)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "function",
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
   "provider": "ghidra"
  }
 }
}
```

## merge_program_documentation

```json
{
 "name": "merge_program_documentation",
 "description": "Transfer documentation from a documented binary onto every hash-matched function of the target in one transaction; unmatched and ambiguous functions are reported, never guessed (Execute; G3)",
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
   "provider": "ghidra"
  }
 }
}
```
