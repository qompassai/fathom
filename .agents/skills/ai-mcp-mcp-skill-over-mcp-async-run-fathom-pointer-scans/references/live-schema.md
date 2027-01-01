# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## pointer_rescan

```json
{
 "name": "pointer_rescan",
 "description": "Re-resolve pointer chains against a live seat target or a second pointermap: reports per chain whether it survives and the address it resolves to now",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "chains": {
    "description": "A pointer chain {module, base_offset, offsets} as returned by pointer_scan",
    "items": {
     "type": "object"
    },
    "minItems": 1,
    "type": "array"
   },
   "target": {
    "description": "A seat-session handle (live resolution) or a pointermap id (resolution through the recorded edges)",
    "type": "string"
   }
  },
  "required": [
   "chains",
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
   "provider": "process"
  }
 }
}
```

## pointer_scan

```json
{
 "name": "pointer_scan",
 "description": "Find pointer chains to a target address by walking one or more pointermaps backwards; chains root in a module as module + base_offset + offsets (the restart-surviving form); with several pointermaps the result is the intersect — a chain must appear in every map",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "max_depth": {
    "description": "Maximum chain length in offsets; default 5",
    "maximum": 16,
    "minimum": 1,
    "type": "integer"
   },
   "max_offset": {
    "description": "Maximum per-hop offset from a pointed-to value; a number or 0x… string; default 4096"
   },
   "pointermaps": {
    "description": "Pointermap ids from pointermap_snapshot; all must bind the same target binary",
    "items": {
     "type": "string"
    },
    "maxItems": 8,
    "minItems": 1,
    "type": "array"
   },
   "target_address": {
    "description": "The address to find chains to: a number, or a 0x… / decimal string"
   }
  },
  "required": [
   "target_address",
   "pointermaps"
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

## pointermap_snapshot

```json
{
 "name": "pointermap_snapshot",
 "description": "Snapshot a seat target's pointer graph as a deterministic pointermap artefact: every aligned pointer-sized slot whose value lands inside a mapped region, plus the target's module spans; returns the pointermap id and edge/module counts",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "protection_filter": {
    "description": "Region filter by protection; default all_readable (a pointer graph spans read-only data too)",
    "enum": [
     "writable",
     "executable",
     "copy_on_write",
     "all_readable"
    ],
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   }
  },
  "required": [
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
   "provider": "process"
  }
 }
}
```

## watch_clear

```json
{
 "name": "watch_clear",
 "description": "Disarm one watchpoint, detach the target when its last watch clears, and persist the final census artefact",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "watch_id": {
    "description": "Watch id from watch_set (watch-<16 hex>)",
    "type": "string"
   }
  },
  "required": [
   "watch_id"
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

## watch_hits

```json
{
 "name": "watch_hits",
 "description": "Return one watchpoint's hit census: per accessing instruction (address + disassembly) exact hit counts with register/stack snapshots per hit; persists the census artefact and returns its hash",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "watch_id": {
    "description": "Watch id from watch_set (watch-<16 hex>)",
    "type": "string"
   }
  },
  "required": [
   "watch_id"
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

## watch_set

```json
{
 "name": "watch_set",
 "description": "Arm a hardware data watchpoint (kind write|access, size 1/2/4/8, size-aligned address) on a seat target via ptrace debug registers; returns the watch id, the slot, and the mechanism in force (hardware; no software fallback is armed — slot exhaustion refuses by name)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "description": "Watched address: a JSON number or a 0x-prefixed hex string; must be aligned to size"
   },
   "kind": {
    "enum": [
     "write",
     "access"
    ],
    "type": "string"
   },
   "size": {
    "enum": [
     1,
     2,
     4,
     8
    ],
    "type": "integer"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   }
  },
  "required": [
   "target",
   "address",
   "kind",
   "size"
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
