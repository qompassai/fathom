# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## aotopsy_analyze

```json
{
 "name": "aotopsy_analyze",
 "description": "Flutter/Dart AOT call-graph analysis with the pinned aotopsy tool (Observe; default-deny until allowlist-named): validates the arm64-v8a libapp.so/libflutter.so pair as ELF data through the blutter rung's fail-closed validation, runs aotopsy as a bounded child process, and ingests its JSONL streams (functions, classes, string refs, dispatch table) plus the call graph as a first-class record, with endpoint and behavioural signals flagged as findings candidates. The Dart version derives from engine-banner and snapshot-hash evidence, never from aotopsy's profile label",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root; defaults to the state dir",
    "type": "string"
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
   "provider": "aotopsy"
  }
 }
}
```

## blutter_analyze

```json
{
 "name": "blutter_analyze",
 "description": "Flutter/Dart AOT analysis with the pinned blutter tool (Observe; default-deny until allowlist-named): validates the arm64-v8a libapp.so/libflutter.so pair as ELF data, runs blutter as a bounded child process, and ingests the asm census (libraries, classes, functions, symbols), the pp.txt object pool (strings and constants, with URL-like and credential-like entries flagged as findings candidates), and the objs.txt summary. blutter_frida.js is recorded as a referenced artifact only: never executed, never sent to a device",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root; defaults to the state dir",
    "type": "string"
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
   "provider": "blutter"
  }
 }
}
```

## inspect_artifact

```json
{
 "name": "inspect_artifact",
 "description": "File identity and classification, or a bounded directory inventory",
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
   "provider": "artifact"
  }
 }
}
```

## inspect_beam_module

```json
{
 "name": "inspect_beam_module",
 "description": "BEAM module census: IFF chunk inventory, atom table, imports, exports, locals, and lambdas resolved through the atom table, Code header cross-checked against the function tables, literal table walked as external terms; the opcode stream is inventoried, never decoded",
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
   "provider": "beam"
  }
 }
}
```

## inspect_gpu_code_object

```json
{
 "name": "inspect_gpu_code_object",
 "description": "GPU code-object census: a standalone AMDGPU ELF (target from e_flags, kernel symbols with descriptor presence, NT_AMDGPU_METADATA note decoded from MessagePack or YAML), a Clang offload bundle, or a host binary with bundles embedded; instruction streams are inventoried, never disassembled",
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
   "provider": "gpu"
  }
 }
}
```

## inspect_rgs_scene

```json
{
 "name": "inspect_rgs_scene",
 "description": "Static Fyrox .rgs scene census: FTAX Visitor text form (node/field-type census, scene-graph pool cross-check, TypeUuid inventory); the binary Visitor form is reported cannot-establish, never guessed",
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
   "provider": "fyrox"
  }
 }
}
```

## jadart_decompile

```json
{
 "name": "jadart_decompile",
 "description": "Flutter/Dart AOT pseudo-Dart decompilation with the pinned jadart tool (Observe; default-deny until allowlist-named): validates the target (APK/IPA zip, bare libapp.so, iOS App Mach-O binary, or a directory holding one) as container data through fail-closed ELF, Mach-O, and zip validation, runs jadart as a bounded child process in JSON mode, and ingests the snapshot header, the class tree, the function census, the string pool, and the constants table, plus jadart's byte-exact verify gates and the exported per-library pseudo-Dart preserved verbatim as evidence. Jadart's typed JSON errors map one-for-one onto fathom typed errors with their type and offset detail intact",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root; defaults to the state dir",
    "type": "string"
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
   "provider": "jadart"
  }
 }
}
```
