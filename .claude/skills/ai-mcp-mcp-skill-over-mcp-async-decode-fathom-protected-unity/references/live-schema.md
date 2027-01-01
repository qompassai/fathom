# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## decode_mhy1_container

```json
{
 "name": "decode_mhy1_container",
 "description": "Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end:              every sub-container's payload blocks are descrambled and decompressed              (Oodle family via the configured ooz decoder), entries are reassembled              from the uncompressed space, verified against their index sizes and              SHA-256 hashed; blocks that cannot decode are reported by name with              their reason",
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

## decode_mhy1_payload

```json
{
 "name": "decode_mhy1_payload",
 "description": "Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end with the estate Kraken decoder: every sub-container's payload blocks are descrambled and decompressed in-process (Oodle Kraken; no external decoder is configured or consulted), entries are reassembled from the uncompressed space, verified against their index sizes and SHA-256 hashed; every block is accounted in the document — decoded with its hash, or failed with its named reason",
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

## decode_protected_metadata

```json
{
 "name": "decode_protected_metadata",
 "description": "Invert the vendor-protected IL2CPP metadata repack characterised by the Hypnosis2 metadata rung: fits the repack's head size and counter-XOR phases from in-file anchors (the string-literal chain, the heap anchor strings, the ECMA token series), derives every section count from the plaintext typedef table, undoes the 36-byte method repack, and writes the reconstructed standard v29 global-metadata.dat plus a manifest of what was recovered, synthesized and refused. No GameAssembly-side input is needed. A file that fails any stage — including a standard, unprotected metadata file — is refused by name with no partial output",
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
   "provider": "unity"
  }
 }
}
```

## extract_unity_media_objects

```json
{
 "name": "extract_unity_media_objects",
 "description": "Extract the media payloads of a Unity *_Data directory into an output directory under a target root, with a manifest: AudioClip stream bytes written verbatim as files (sniffed container extension; never decoded, never played), AnimationClip curve data written as JSON documents, and Texture2Ds recorded as census-only entries (pixel extraction is decode_unity_textures' surface). Every outcome is a manifest entry",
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
   "provider": "unity"
  }
 }
}
```

## inspect_mhy1_container

```json
{
 "name": "inspect_mhy1_container",
 "description": "Census one miHoYo mhy1 block container (.blk, Zenless Zone Zero): the header facts after the mhynewec header transform, and — when an Oodle decoder is configured — the full bundle index of every sub-container in the file (entry names, flags, payload offsets and sizes, the trailing block records, and the block/entry/payload arithmetic; blocks_match_payload accounts every sub-container's declared blocks against the file's payload bytes, and is null — refused, with the reason in payload_accounting_note — when a sub-container's index cannot be read)",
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

## inspect_protected_bundle

```json
{
 "name": "inspect_protected_bundle",
 "description": "Unity protected-bundle census (MPAB1 .pab, MPSC1 .pscn): header fields, body/payload extents and hashes, encryption indicators (entropy, chi-square, block alignment, repeated-block scan), the MPSC1 embedded UnityFS node directory, and the join against the sidecar manifests. No decryption is attempted; a missing key is stated per file, never guessed",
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
