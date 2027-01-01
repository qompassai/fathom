# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## mono_attach

```json
{
 "name": "mono_attach",
 "description": "Attach to the managed runtime (Mono or IL2CPP) inside a seat target through the seat-only collector the target was launched with: returns the runtime kind, its embedding surface, and the loaded-assembly count; refuses targets the seat did not launch with the collector",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "target": {
    "description": "Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID",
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

## mono_enum

```json
{
 "name": "mono_enum",
 "description": "Runtime metadata census of a seat target's managed runtime: assemblies, classes, fields, or methods as the runtime itself reports them, with an optional substring filter and a content-derived census id (identical runtime state reproduces the identical id)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "filter": {
    "description": "Substring filter over the entry's name (classes match full name and assembly; fields and methods match Class.Name)",
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID",
    "type": "string"
   },
   "what": {
    "description": "The census subject",
    "enum": [
     "assemblies",
     "classes",
     "fields",
     "methods"
    ],
    "type": "string"
   }
  },
  "required": [
   "target",
   "what"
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

## mono_instances

```json
{
 "name": "mono_instances",
 "description": "Find the live instances of one class on a seat target's managed heap; the answer names its search mechanism and bound (IL2CPP liveness calculation driven from the live static roots of every image, or the Mono static-root walk rooted in the class's own image)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "class": {
    "description": "Full class name as the runtime census reports it (Namespace.Name)",
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID",
    "type": "string"
   }
  },
  "required": [
   "target",
   "class"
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

## mono_resolve

```json
{
 "name": "mono_resolve",
 "description": "Resolve one member of one class in a seat target's managed runtime: a method to its native code address (the FINDMONOMETHOD step), an instance field to its byte offset from the object base, or a static field to its value read through the runtime's own accessor",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "class": {
    "description": "Full class name as the runtime census reports it (Namespace.Name)",
    "type": "string"
   },
   "field": {
    "description": "Field name; exactly one of field or method",
    "type": "string"
   },
   "method": {
    "description": "Method name; exactly one of field or method",
    "type": "string"
   },
   "target": {
    "description": "Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID",
    "type": "string"
   }
  },
  "required": [
   "target",
   "class"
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
