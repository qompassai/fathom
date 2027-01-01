# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## add_memory_reference

```json
{
 "name": "add_memory_reference",
 "description": "Add a memory reference between two addresses (Execute; transactional G2 mutation path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "from": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "to": {
    "type": "string"
   },
   "type": {
    "type": "string"
   }
  },
  "required": [
   "from",
   "target",
   "to"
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

## get_xrefs_from

```json
{
 "name": "get_xrefs_from",
 "description": "References recorded from one address (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## get_xrefs_to

```json
{
 "name": "get_xrefs_to",
 "description": "References to one address, with referencing functions (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## list_data_items

```json
{
 "name": "list_data_items",
 "description": "Defined data items with types, values, and reference counts (paged)",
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

## list_data_items_by_xrefs

```json
{
 "name": "list_data_items_by_xrefs",
 "description": "Defined data items ranked by references to them (paged)",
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

## remove_reference

```json
{
 "name": "remove_reference",
 "description": "Remove the references between two addresses (Execute; transactional G2 mutation path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "from": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "to": {
    "type": "string"
   }
  },
  "required": [
   "from",
   "target",
   "to"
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
