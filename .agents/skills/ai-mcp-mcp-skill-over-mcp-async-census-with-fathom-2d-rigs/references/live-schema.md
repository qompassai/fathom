# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_cubism_model

```json
{
 "name": "census_cubism_model",
 "description": "Live2D Cubism model census over a loose model directory: model3.json file references and EyeBlink/LipSync groups (empty Id lists reported honestly), cdi3 parameters/groups/parts, and the moc3 binary's own census (version, canvas, parts, drawables, parameters)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "page": {
    "description": "Zero-based page of the findings array to return, with 'page_size'.",
    "minimum": 0,
    "type": "integer"
   },
   "page_size": {
    "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
    "maximum": 500,
    "minimum": 1,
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
   "provider": "cubism"
  }
 }
}
```

## census_dragonbones

```json
{
 "name": "census_dragonbones",
 "description": "Census one DragonBones skeleton JSON export (*_ske.json; export versions 4.5 / 5.0 / 5.5 / 5.6), or every *_ske.json rig under a directory in one aggregate: per-armature bone, slot, skin, and skin-display counts, per-animation names with durations in authored frames, corpus totals, and the animation-kind vocabulary (rigs carrying each animation name). Fail-closed: a non-DragonBones payload is refused_format, an unsupported version is refused_version by name, and a parse counts only when the JSON consumes the payload exactly",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "page": {
    "description": "Zero-based page of the findings array to return, with 'page_size'.",
    "minimum": 0,
    "type": "integer"
   },
   "page_size": {
    "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
    "maximum": 500,
    "minimum": 1,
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
   "provider": "game"
  }
 }
}
```

## census_spine_interaction_grammar

```json
{
 "name": "census_spine_interaction_grammar",
 "description": "Interaction-grammar census over Spine skeleton JSON (one file, or every .json skeleton under a directory): the pose-vs-timed split (a held pose is an animation whose duration is exactly 0.00 s) and the timeline vocabulary — how many animations carry each timeline section (slots, bones, attachments, drawOrder, deform, ik, transform, path, events), deform counted like every other section, never assumed. Extends census_spine_json over its fail-closed parser: refused or failed files are named in the report, never counted",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "page": {
    "description": "Zero-based page of the findings array to return, with 'page_size'.",
    "minimum": 0,
    "type": "integer"
   },
   "page_size": {
    "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
    "maximum": 500,
    "minimum": 1,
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
   "provider": "game"
  }
 }
}
```

## census_spine_json

```json
{
 "name": "census_spine_json",
 "description": "Census one Spine skeleton JSON export (Spine 4.1 only): skeleton hash and dimensions, bone/slot/IK/transform/path counts, skins with attachment counts, and per-animation duration, timeline, and key counts. Fail-closed: a non-Spine payload is refused_format, a non-4.1 version is refused_version, and a parse counts only when the JSON consumes the payload exactly",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "page": {
    "description": "Zero-based page of the findings array to return, with 'page_size'.",
    "minimum": 0,
    "type": "integer"
   },
   "page_size": {
    "description": "Findings per page when 'page' or 'page_size' is given (default 50).",
    "maximum": 500,
    "minimum": 1,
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
   "provider": "game"
  }
 }
}
```

## read_spine_skel

```json
{
 "name": "read_spine_skel",
 "description": "Read one Spine binary skeleton (.skel) file's structure: header (version, hash, bounds, reference scale), bones with parents and setup pose, slots with their bones and setup attachments, constraints with their bones and targets, skins with every attachment's slot, name and type, event names, and animation headers (name, duration, timeline and key counts). Versions pinned by corpus evidence: 3.8.75, 4.1.x, 4.2.x. Fail-closed: a JSON payload is refused_format, an unsupported version is refused_version by name, and a read counts only when the walk consumes the payload exactly",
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
   "provider": "game"
  }
 }
}
```

## recover_cubism_models

```json
{
 "name": "recover_cubism_models",
 "description": "Recover Live2D Cubism model sets from a Unity install (its *_Data directory: CubismMoc byte arrays, prefab hierarchy, renderer textures decoded to PNG, physics rig, display info, user data, CubismParameter-bound AnimationClips converted to motion3), a loose model directory, or a zip archive, into an empty output_dir: one directory per model with a synthesized or copied model3.json, plus manifest.json carrying per-model gates (moc3 opaque-blob integrity, two-directional reference closure, graph completeness, companion schema checks) and the per-title census reconciliation. The moc3 is never parsed; nothing from the target is executed",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Empty output directory under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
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
   "provider": "cubism"
  }
 }
}
```
