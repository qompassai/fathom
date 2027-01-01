# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## convert_unreal_cooked_spec

```json
{
 "name": "convert_unreal_cooked_spec",
 "description": "Convert one Unreal IoStore container's decoded cooked assets into frozen estate spec documents (torogao-motion-clip/2) under an output directory, plus a manifest.json censusing every export it did not convert and why. The schema-free leg converts CurveFloat exports from their FRichCurve keys (quantised onto a 1000/1 frame grid, the run's maximum quantisation error measured into the manifest; a frame collision refuses the curve). With an operator-supplied .usmap schema (optional `schema` path, optional `class_overrides` map of export name to schema class), MovieScene exports assemble into sequence clips at their own TickResolution: float channels, nine-axis 3D transform sections sampled into joint TRS channels with Rotator components composed to quaternions, skeletal-animation / audio / camera-cut tracks as exposure columns, and event sections whose shape is recognised. Every document is canonical JSON frozen by SHA-256 over its canonical bytes, so converting the same container twice yields byte- identical output; truncated or corrupt exports refuse by name, never a partial silent spec. Native-serialised payloads (meshes, AnimSequence data, textures, sounds, morph targets, bytecode) are censused in the manifest as not-in-tranche, not converted",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "class_overrides": {
    "additionalProperties": {
     "type": "string"
    },
    "description": "Optional map of export name to schema class name, taking precedence over export-map and name-prefix class resolution",
    "type": "object"
   },
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "schema": {
    "description": "Optional .usmap schema path under a configured target root; enables MovieScene sequence conversion",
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
   "provider": "unreal"
  }
 }
}
```

## extract_iostore_chunks

```json
{
 "name": "extract_iostore_chunks",
 "description": "Extract chunk payloads from one Unreal IoStore container (TOC version 8; the .utoc target's paired .ucas) into an output directory under a target root, with a manifest: every chunk is BLAKE3-verified against its TOC meta hash before it is written; stored, Zlib, Gzip, and LZ4 blocks decode natively; Oodle blocks decode through the operator-configured ooz decoder (ooz_decoder) and are recorded decoder_unavailable without one; encrypted containers are recorded, never decrypted, unless the operator supplies the AES-256 key at run time (iostore_aes_key_hex config key or the FATHOM_IOSTORE_AES_KEY_HEX env var; the key is never recorded, only its operator-supplied provenance). chunk_ids optionally restricts the run to the named chunks",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "chunk_ids": {
    "description": "Optional chunk ids (24 hex digits) to extract; absent extracts every chunk",
    "items": {
     "type": "string"
    },
    "type": "array"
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
   "provider": "unreal"
  }
 }
}
```

## extract_unreal_cooked_values

```json
{
 "name": "extract_unreal_cooked_values",
 "description": "Extract cooked values from one Unreal IoStore container's ExportBundleData chunks (Zen packages) into an output directory under a target root, as one deterministic cooked-values.json: package names and name batches, import maps and export maps with class / super / template indices resolved against the sibling global container's ScriptObjects chunk, and FRichCurve keys for CurveFloat exports. Every value is claimed only when its layout closes exactly; chunks that cannot be decoded (Oodle without a configured ooz decoder, encrypted containers, hash mismatches) are recorded unavailable and headers that do not close are recorded parse_refused — never guessed. Property-level CDO defaults are not decoded: the unversioned property schema (.usmap) is not shipped in the container. With an optional `schema` .usmap path (such as one recovered by recover_zen_schema) and optional `class_overrides`, each export's unversioned property stream is additionally decoded against the schema and attached to its row; a payload that disagrees is a named decode_refusal, and the schema-less run is byte-identical",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "class_overrides": {
    "additionalProperties": {
     "type": "string"
    },
    "description": "Optional map of export name to schema class name, taking precedence over ScriptObjects and name-prefix class resolution",
    "type": "object"
   },
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "schema": {
    "description": "Optional .usmap schema path under a configured target root; enables unversioned-stream decoding of export payloads",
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
   "provider": "unreal"
  }
 }
}
```

## extract_unreal_pak

```json
{
 "name": "extract_unreal_pak",
 "description": "Extract a pak's verified payloads (versions 11 and 12) into an output directory under a target root, with a manifest: entries are written only after their stored bytes SHA-1-verify against the data-area header; Zlib entries are inflated; encrypted entries are written only when the optional encryption_key (hex or base64) decrypts them through the same SHA-1 gate; other compression methods (for example Oodle) are recorded, never written",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "encryption_key": {
    "description": "Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes",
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
   "provider": "unreal"
  }
 }
}
```

## scan_key_candidates

```json
{
 "name": "scan_key_candidates",
 "description": "Hunt AES-256 key candidates in a binary: sliding-window entropy candidates with false-positive filters, ranked with AES S-box proximity; with pak_target, candidates are verified against the pak and only a candidate that actually decrypts it is reported VERIFIED. Rows carry SHA-256 fingerprints, never key bytes",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "description": "Maximum candidate rows returned (default 32); verified rows always return",
    "minimum": 1,
    "type": "integer"
   },
   "pak_target": {
    "description": "Optional pak under a configured target root to verify candidates against",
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
   "provider": "unreal"
  }
 }
}
```
