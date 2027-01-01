# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_game_tree

```json
{
 "name": "census_game_tree",
 "description": "Game-tree census and unified extraction manifest: engine fingerprint with its evidence (Unity, Unreal, Ren'Py, RPG Maker, KiriKiri/Tyrano, GameMaker, Flutter/Dart AOT, Electron/NW.js, hand-written HTML/JS), container inventory with SHA-256 and the reader that censuses each, and per-class asset counts",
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

## census_asset_tree

```json
{
 "name": "census_asset_tree",
 "description": "Pre-flight asset census over a whole title asset tree: every file walked and classed mechanically as plain_unityfs (UnityFS magic at offset 0, declared bundle size reconciles exactly), prefixed_unityfs (magic within the 4096-byte scan window, declared size reconciles from that offset, offset recorded), encrypted_looking (no magic in the window, sample Shannon entropy at or above 7.5 bits/byte, supporting signals recorded), or unknown (reason named, including declared-size mismatches). The summary's not_attempted section names the classes a standard bundle load silently skips, with counts and bytes; unreadable files are errors by name, never skipped",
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

## census_unity_media_objects

```json
{
 "name": "census_unity_media_objects",
 "description": "Census the media objects (AudioClip, AnimationClip, Texture2D, VideoClip) inside the SerializedFiles of a Unity *_Data directory: per-object format facts parsed from the raw payloads (audio channels / frequency / length and its streamed-resource locator, animation curve counts / keyframe totals / muscle-clip timing and dense-clip facts, texture dimensions / format and its stream locator, video dimensions / frame rate / frame count / duration and its stream locator), per-file and total its stream locator), per-file and total counts by class, payloads that do not parse named as unparsed, and an FSB5 magic census of the directory's .resource / .resS stream files. Typetree-independent, like the MonoBehaviour census",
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
   "provider": "unity"
  }
 }
}
```

## inspect_unity_bundle

```json
{
 "name": "inspect_unity_bundle",
 "description": "Unity UnityFS bundle (formats 6-8) or standalone SerializedFile (versions 9-22) census: blocks-info directory (LZ4; LZMA reported, never decoded), per-file type/object summaries with type trees skipped, and the data hash recorded as an unverified fact",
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
   "provider": "unity"
  }
 }
}
```

## route_intake_artifact

```json
{
 "name": "route_intake_artifact",
 "description": "Route one unknown container or artefact by its bytes, never by extension: the signature table (Wwise AKPK, CRI Sofdec USM, miHoYo mhy1, UnityFS, Godot PCK and ctex, protected Unity bundles, PE, IL2CPP metadata standard and protected variants) is matched against the file head, every claim carries its signature, offset, structural checks and a declared confidence, ambiguity is a named outcome with the candidate set rather than a silent pick, the identified family's landed reader is invoked through the registry, and a custody manifest (intake-custody/1) is retained for the artefact. One file per call; trees go to census_game_tree",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "invoke": {
    "description": "Invoke the identified reader (default true); false stops at identification",
    "type": "boolean"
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
   "provider": "intake"
  }
 }
}
```
