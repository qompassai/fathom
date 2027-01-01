# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## analyze_function

```json
{
 "name": "analyze_function",
 "description": "Function dossier: identity, counts, and call-graph size by default; detail \"complete\" adds the listing, bounded decompile, callers, and callees",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "View over the retained export; summary is the default",
    "enum": [
     "complete",
     "summary"
    ],
    "type": "string"
   },
   "function": {
    "type": "string"
   },
   "target": {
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

## diff_functions

```json
{
 "name": "diff_functions",
 "description": "Diff one function in each of two binaries: hashes and the documentation fields that differ (G3)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "source": {
    "description": "Documented binary: path under a configured target root",
    "type": "string"
   },
   "source_function": {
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
   "source",
   "source_function",
   "target",
   "target_function"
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

## find_similar_functions

```json
{
 "name": "find_similar_functions",
 "description": "Find target functions sharing a source function's hash (exact match; ambiguity is flagged, never guessed) (G3)",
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

## get_bulk_function_hashes

```json
{
 "name": "get_bulk_function_hashes",
 "description": "Every function's SHA-256 hash (instruction bytes, address order) for cross-binary matching (G3)",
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
   "provider": "ghidra"
  }
 }
}
```

## get_bulk_xrefs

```json
{
 "name": "get_bulk_xrefs",
 "description": "References to and from up to 32 addresses in one engine run",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "addresses": {
    "items": {
     "type": "string"
    },
    "maxItems": 32,
    "minItems": 1,
    "type": "array"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "addresses",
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

## get_entry_points

```json
{
 "name": "get_entry_points",
 "description": "External entry points (exports and the program entry; paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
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
   "provider": "ghidra"
  }
 }
}
```

## get_function_call_graph

```json
{
 "name": "get_function_call_graph",
 "description": "Call-graph neighborhood of one function to a bounded depth",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "depth": {
    "maximum": 8,
    "minimum": 1,
    "type": "integer"
   },
   "direction": {
    "enum": [
     "both",
     "callees",
     "callers"
    ],
    "type": "string"
   },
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

## get_function_hash

```json
{
 "name": "get_function_hash",
 "description": "One function's SHA-256 hash (instruction bytes, address order) (G3)",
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

## get_function_jump_targets

```json
{
 "name": "get_function_jump_targets",
 "description": "Jump instructions in a function and their resolved targets",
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

## get_function_labels

```json
{
 "name": "get_function_labels",
 "description": "Label symbols stored inside a function body",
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

## get_function_pcode

```json
{
 "name": "get_function_pcode",
 "description": "Raw p-code per instruction, or the decompiler's high p-code (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "high": {
    "type": "boolean"
   },
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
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

## get_function_signature

```json
{
 "name": "get_function_signature",
 "description": "One function's signature: prototype string, return type, and parameters (G3)",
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

## get_function_variables

```json
{
 "name": "get_function_variables",
 "description": "Listing parameters and locals, plus the decompiler's variables",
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

## get_function_xrefs

```json
{
 "name": "get_function_xrefs",
 "description": "References into a function's entry and out of its instructions",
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

## get_full_call_graph

```json
{
 "name": "get_full_call_graph",
 "description": "Every resolved call edge in the program (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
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
   "provider": "ghidra"
  }
 }
}
```

## list_functions

```json
{
 "name": "list_functions",
 "description": "Function inventory with classifications and signatures; offset/limit page the retained rows",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "description": "Rows in this page; capped at the inventory's count bound",
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "description": "Retained rows to skip before this page",
    "minimum": 0,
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
   "provider": "ghidra"
  }
 }
}
```
