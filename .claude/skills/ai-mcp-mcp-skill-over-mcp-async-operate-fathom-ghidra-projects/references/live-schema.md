# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## analysis_status

```json
{
 "name": "analysis_status",
 "description": "Whether the cached program is auto-analyzed, and analyzer enablement counts",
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

## binary_overview

```json
{
 "name": "binary_overview",
 "description": "Program identity, memory map, and inventory counts",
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

## get_program_options

```json
{
 "name": "get_program_options",
 "description": "Program options with types and values, optionally one group (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "group": {
    "type": "string"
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

## get_project_info

```json
{
 "name": "get_project_info",
 "description": "Fathom's cached Ghidra project for the target, read from the state dir",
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

## list_analyzers

```json
{
 "name": "list_analyzers",
 "description": "Auto-analysis analyzers recorded in the program, with enablement (paged)",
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

## list_open_programs

```json
{
 "name": "list_open_programs",
 "description": "Open programs — not implemented: fathom is stateless per call and holds no open-program session (SPEC §4); see list_projects",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {},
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
    "spec": "§4 (stateless per-call tools; session binding not implemented)",
    "status": "not_implemented"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## list_option_groups

```json
{
 "name": "list_option_groups",
 "description": "Program option groups with option counts (paged)",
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

## list_project_files

```json
{
 "name": "list_project_files",
 "description": "Domain files in the target's cached Ghidra project (paged)",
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

## list_projects

```json
{
 "name": "list_projects",
 "description": "Fathom's per-subject Ghidra project caches in the state dir (paged)",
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
   }
  },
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

## project_info

```json
{
 "name": "project_info",
 "description": "The target's cached Ghidra project as Ghidra reports it",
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
