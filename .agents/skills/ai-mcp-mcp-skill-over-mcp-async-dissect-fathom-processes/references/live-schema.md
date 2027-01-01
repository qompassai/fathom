# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## capture_process

```json
{
 "name": "capture_process",
 "description": "Run an allowlisted command confined, capturing output, exit, timing, and hashes",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "command": {
    "description": "argv; the program must be allowlisted by name in config",
    "items": {
     "type": "string"
    },
    "minItems": 1,
    "type": "array"
   }
  },
  "required": [
   "command"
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
   "provider": "process"
  }
 }
}
```

## dissect_compare

```json
{
 "name": "dissect_compare",
 "description": "Dissect two or more instances of one structure in a seat target: the shared typed layout, the fields whose bytes vary across instances, and the exact differing byte ranges — the comparison that isolates the one field that changed",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "addresses": {
    "description": "The instance addresses, each a number or a 0x… / decimal string",
    "maxItems": 16,
    "minItems": 2,
    "type": "array"
   },
   "guess": {
    "description": "Caller field hints that outrank the heuristics: [{offset, type, size?, name?}] with type one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "name": {
    "description": "Name for the structure; default is its content-derived struct-<16 hex> id",
    "type": "string"
   },
   "size": {
    "description": "Window size in bytes",
    "maximum": 1048576,
    "minimum": 1,
    "type": "integer"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   }
  },
  "required": [
   "target",
   "addresses",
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

## dissect_structure

```json
{
 "name": "dissect_structure",
 "description": "Dissect one structure window in a seat target into a typed field layout (offset, width, guessed type, evidence) from value-pattern heuristics, sharpened by a second instance when compare_address is given; returns a session-table-ready dissected structure whose default name is its content id",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "description": "An address in the target: a number, or a 0x… / decimal string"
   },
   "compare_address": {
    "description": "A second instance of the same structure; its evidence sharpens the guesses (multi-instance comparison)"
   },
   "guess": {
    "description": "Caller field hints that outrank the heuristics: [{offset, type, size?, name?}] with type one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "name": {
    "description": "Name for the structure; default is its content-derived struct-<16 hex> id",
    "type": "string"
   },
   "size": {
    "description": "Window size in bytes",
    "maximum": 1048576,
    "minimum": 1,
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

## patch_apply

```json
{
 "name": "patch_apply",
 "description": "Apply one symmetric half of a patch script to a seat target (mode=enable writes the script's bytes after asserting the originals, all-or-nothing; mode=disable restores the enable record's captured originals byte-exactly); every apply appends a patch record carrying the seat session's named-gap authorisation to the session table at 'path'",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "mode": {
    "description": "Which symmetric half to execute",
    "enum": [
     "enable",
     "disable"
    ],
    "type": "string"
   },
   "path": {
    "description": "Session-table path the patch records land in (a bare name lands under the state dir's session-tables/); created bound to the target when absent",
    "type": "string"
   },
   "script": {
    "description": "A patch script (fathom-patch-script/1) as JSON text or a JSON object: {format, name, patches: [{name, site, expect, write}]} — data, never code"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   }
  },
  "required": [
   "target",
   "script",
   "mode",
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
   "class": "execute",
   "provider": "process"
  }
 }
}
```

## patch_check

```json
{
 "name": "patch_check",
 "description": "Dry-run a patch script against a seat target: parse it, resolve every site (AOB / module_offset / pointer_chain), and verify the original-byte asserts; writes nothing — failures are reported per patch with named reasons",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "script": {
    "description": "A patch script (fathom-patch-script/1) as JSON text or a JSON object: {format, name, patches: [{name, site, expect, write}]} — data, never code"
   },
   "target": {
    "description": "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted",
    "type": "string"
   }
  },
  "required": [
   "target",
   "script"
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
