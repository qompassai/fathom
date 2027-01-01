# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## scan_aob

```json
{
 "name": "scan_aob",
 "description": "Scan a seat target for a wildcard byte pattern (hex tokens, ? per nibble), optionally confined to one module or one address region; with unique=true the call errors unless exactly one hit exists",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "module": {
    "description": "Only scan regions backed by this module file name",
    "type": "string"
   },
   "pattern": {
    "description": "Hex byte tokens separated by spaces, ? as a nibble wildcard (e.g. '48 8B ?? ?? 05'), or one contiguous even-length hex string",
    "type": "string"
   },
   "region": {
    "description": "Only scan regions intersecting this range, as 0xSTART-0xEND",
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   },
   "unique": {
    "description": "Error unless exactly one hit exists; default false",
    "type": "boolean"
   }
  },
  "required": [
   "target",
   "pattern"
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
   "provider": "process"
  }
 }
}
```

## scan_new

```json
{
 "name": "scan_new",
 "description": "Open a memory scan session over a seat target: first scan (exact, between, bigger_than, smaller_than, unknown_initial) over the target's mapped regions, persisted as a deterministic session artefact; returns the session id and hit count",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "protection_filter": {
    "description": "Region filter by protection; default writable",
    "enum": [
     "writable",
     "executable",
     "copy_on_write",
     "all_readable"
    ],
    "type": "string"
   },
   "range": {
    "description": "Inclusive bounds for the between option",
    "properties": {
     "max": {},
     "min": {}
    },
    "required": [
     "min",
     "max"
    ],
    "type": "object"
   },
   "scan_option": {
    "enum": [
     "exact",
     "between",
     "bigger_than",
     "smaller_than",
     "unknown_initial"
    ],
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   },
   "value": {
    "description": "The value to match (exact / bigger_than / smaller_than); a number, or a decimal string for 64-bit magnitudes"
   },
   "value_type": {
    "description": "Value width/type to scan for (aliases byte, word, dword, qword, float, double accepted)",
    "enum": [
     "u8",
     "i8",
     "u16",
     "i16",
     "u32",
     "i32",
     "u64",
     "i64",
     "f32",
     "f64"
    ],
    "type": "string"
   }
  },
  "required": [
   "target",
   "value_type",
   "scan_option"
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
   "provider": "process"
  }
 }
}
```

## scan_next

```json
{
 "name": "scan_next",
 "description": "Filter a scan session's hits by re-reading them live: differential options (increased, decreased, increased_by, decreased_by, changed, unchanged) or a fresh value filter (exact, between, bigger_than, smaller_than); returns the surviving hit count",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "range": {
    "description": "Inclusive bounds for the between option",
    "properties": {
     "max": {},
     "min": {}
    },
    "required": [
     "min",
     "max"
    ],
    "type": "object"
   },
   "scan_option": {
    "enum": [
     "exact",
     "between",
     "bigger_than",
     "smaller_than",
     "increased",
     "increased_by",
     "decreased",
     "decreased_by",
     "changed",
     "unchanged"
    ],
    "type": "string"
   },
   "session": {
    "description": "Scan-session id from scan_new (scan-<16 hex>)",
    "type": "string"
   },
   "value": {
    "description": "Match value (exact / bigger_than / smaller_than) or the delta (increased_by / decreased_by)"
   }
  },
  "required": [
   "session",
   "scan_option"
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
   "provider": "process"
  }
 }
}
```

## scan_results

```json
{
 "name": "scan_results",
 "description": "Page (address, current value) pairs from a scan session; values are re-read live from the seat target (null when an address no longer reads)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "count": {
    "description": "Page size; capped by the results-page bound",
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "description": "First hit index to return; default 0",
    "minimum": 0,
    "type": "integer"
   },
   "session": {
    "description": "Scan-session id from scan_new (scan-<16 hex>)",
    "type": "string"
   }
  },
  "required": [
   "session"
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
   "provider": "process"
  }
 }
}
```

## session_table

```json
{
 "name": "session_table",
 "description": "Write, read, or diff the estate session-table artefact (target identity + scan sessions + pointer chains + structures + watchpoints + patch records in one deterministic file). Write binds a seat target and stays under the state dir; diff of two runs over identical target state is empty",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "op": {
    "enum": [
     "write",
     "read",
     "diff"
    ],
    "type": "string"
   },
   "other_path": {
    "description": "The second table file (diff only)",
    "type": "string"
   },
   "patch_records": {
    "description": "Patch records to record (write only)",
    "items": {},
    "type": "array"
   },
   "path": {
    "description": "The table file: for write, a name under the state dir's session-tables/ or an absolute path under the state dir; for read/diff, the path to read",
    "type": "string"
   },
   "pointer_chains": {
    "description": "Pointer chains to record (write only)",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "scan_sessions": {
    "description": "Scan-session ids to embed in full (write only); each must bind the same target binary",
    "items": {
     "type": "string"
    },
    "type": "array"
   },
   "structures": {
    "description": "Dissected-structure entries to record (write only); each a typed structure {name, size, fields} as returned by dissect_structure / dissect_compare",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "target": {
    "description": "Seat-session handle whose target identity the table binds (write only)",
    "type": "string"
   },
   "watchpoints": {
    "description": "Watchpoint-census entries to record (write only)",
    "items": {},
    "type": "array"
   }
  },
  "required": [
   "op",
   "path"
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
   "provider": "process"
  }
 }
}
```
