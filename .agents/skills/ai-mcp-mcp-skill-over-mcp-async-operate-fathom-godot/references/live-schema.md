# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_godot_project

```json
{
 "name": "census_godot_project",
 "description": "Census one extracted Godot project tree (the directory form extract_godot_pck produces): the project configuration surface (project.godot parsed; project.binary walked with a bounded ECFG Variant reader that stops named at the first unsized value), every .tscn/.tres text resource parsed to its node tree with script attachments and its ext_resource table resolved within the project, the script inventory (decompiled .gd sources from the optional scripts_dir overlay or in-tree, .gdc bytecode paired or unpaired), and every scene emitted in the estate-scene-spec/1 form for the torogao/lumen scene model. Every file is accounted in the coverage ledger; nothing is executed",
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
   "scene_spec_version": {
    "description": "estate-scene-spec version to emit: 1 (default) or 2 (parentage by path with stated detachment, per-document script measures)",
    "type": "integer"
   },
   "scripts_dir": {
    "description": "Optional decompiled-source tree whose .gd files pair against the project's .gdc bytecode by project-relative path",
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
   "provider": "godot"
  }
 }
}
```

## decode_godot_save

```json
{
 "name": "decode_godot_save",
 "description": "Read Godot save/state files to typed JSON documents: JSON-lines saves (user://globals.save and user://<name>.save, plus the hex-encoded JSON export form), game-data JSON, ConfigFile text (.cfg and project.godot), .tres text resources (Variant text values typed: scalars native, constructors and non-string-keyed dictionaries as $t/$v), and .res/.scn binary resources (RSRC plain or RSCC compressed: header, string table, external and internal resource tables, every internal resource's properties in the binary parse_variant dialect; objects decode structurally as resource references, never instantiated). A directory target walks the whole tree and accounts every file: parsed, failed with the reason named, or inventoried as not save-shaped. Encrypted saves and binary Variant (store_var) streams are refused by name -- the vanguard census found zero of either",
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
   "provider": "godot"
  }
 }
}
```

## decode_godot_textures

```json
{
 "name": "decode_godot_textures",
 "description": "Decode Godot GST2 texture containers (.ctex CompressedTexture2D and the custom .scaledtex ScaledCompressedTexture2D layout) from one file or a directory tree to PNG files under an output directory, with a manifest accounting for every texture found: source and decoded SHA-256, dimensions, payload format, or the named refusal (truncated, lying dimensions, unknown or unimplemented format, raw or Basis payload). Per-file byte and pixel bounds and a total output byte bound apply",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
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
   "provider": "godot"
  }
 }
}
```

## extract_godot_pck

```json
{
 "name": "extract_godot_pck",
 "description": "Extract the files of a Godot PCK archive (formats 1-4) into an output directory under a target root, with a manifest: every entry's content is verified against the directory MD5 before it is written and a mismatch is refused; entry paths are confined to the output directory. With the optional entry argument, only that one entry is extracted. Encrypted entries extract only with the optional encryption_key; removal, delta, and sparse-bundle entries carry no content in the pack",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "encryption_key": {
    "description": "Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted)",
    "type": "string"
   },
   "entry": {
    "description": "Optional single entry path to extract, exactly as named in the archive directory",
    "type": "string"
   },
   "output_dir": {
    "description": "Output directory under a configured target root",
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
   "provider": "godot"
  }
 }
}
```

## inspect_godot_pck

```json
{
 "name": "inspect_godot_pck",
 "description": "Godot PCK archive inventory: header, directory entries with content hashes and MD5 cross-checks; encrypted, sparse, and unreadable entries are explicit unknowns. With the optional encryption_key (the 64-hex script encryption key), encrypted directories and entries are decrypted and verified; texture entries (.ctex/.stex) carry their PNG/WebP payload facts",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "encryption_key": {
    "description": "Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted)",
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
   "provider": "godot"
  }
 }
}
```

## transcode_godot_audio

```json
{
 "name": "transcode_godot_audio",
 "description": "Transcode Godot audio wrapper resources (.oggvorbisstr AudioStreamOggVorbis and .sample AudioStreamWAV, the RSRC binary resources the Godot importer writes) from one file or a directory tree to Ogg Vorbis and WAV files under an output directory, with a manifest accounting for every audio file found: source and transcoded SHA-256, format facts, or the named refusal. Ogg payloads are the source Vorbis packets re-framed with the packet sequence's own granule positions (no re-encode); WAV payloads are 16-bit PCM (QOA decoded with the reference LMS decoder, PCM carried directly, IMA-ADPCM refused by name)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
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
   "provider": "godot"
  }
 }
}
```
