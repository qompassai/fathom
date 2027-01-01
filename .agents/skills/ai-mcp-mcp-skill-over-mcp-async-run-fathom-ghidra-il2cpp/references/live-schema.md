# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## il2cpp_apply

```json
{
 "name": "il2cpp_apply",
 "description": "Apply a script.json method/string map to a Ghidra project (headless, idempotent)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "map": {
    "type": "string"
   },
   "program": {
    "type": "string"
   },
   "project": {
    "type": "string"
   },
   "project_name": {
    "type": "string"
   }
  },
  "required": [
   "map",
   "project",
   "project_name"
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
   "provider": "ghidra-il2cpp"
  }
 }
}
```

## il2cpp_decompile

```json
{
 "name": "il2cpp_decompile",
 "description": "Decompile one IL2CPP method (by name or 0x RVA) with depth-1 callees",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "game_namespaces": {
    "items": {
     "type": "string"
    },
    "type": "array"
   },
   "map": {
    "type": "string"
   },
   "method": {
    "type": "string"
   },
   "program": {
    "type": "string"
   },
   "project": {
    "type": "string"
   },
   "project_name": {
    "type": "string"
   }
  },
  "required": [
   "method",
   "project",
   "project_name"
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
   "provider": "ghidra-il2cpp"
  }
 }
}
```

## il2cpp_xrefs

```json
{
 "name": "il2cpp_xrefs",
 "description": "Reference census for IL2CPP addresses, callers grouped and namespace-classified",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "game_namespaces": {
    "items": {
     "type": "string"
    },
    "type": "array"
   },
   "map": {
    "type": "string"
   },
   "program": {
    "type": "string"
   },
   "project": {
    "type": "string"
   },
   "project_name": {
    "type": "string"
   },
   "targets": {
    "items": {
     "type": "string"
    },
    "type": "array"
   }
  },
  "required": [
   "project",
   "project_name",
   "targets"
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
   "provider": "ghidra-il2cpp"
  }
 }
}
```
