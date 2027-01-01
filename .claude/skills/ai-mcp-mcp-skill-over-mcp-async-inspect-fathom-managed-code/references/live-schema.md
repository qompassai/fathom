# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## decode_packed_il2cpp_metadata

```json
{
 "name": "decode_packed_il2cpp_metadata",
 "description": "Packed IL2CPP metadata decode (miHoYo packing class): locates the format's descriptor struct in the GameAssembly PE by signature and self-validation - no build-specific offsets are embedded - derives every table's location and size from the descriptor, undoes the per-record-class transforms (seeded-XOR string keystream, per-index image and assembly keystreams, plain method records), and writes decoded.json (image, assembly, and method tables with token-to-name resolution) plus manifest.json (input hashes, the recovered descriptor directory, counts, validation outcomes) under output_dir. Every structural identity the format guarantees is checked before any output is written; a file that violates one - a corrupted descriptor or blob included - is refused by name with no partial output. The 44-byte assembly source's per-field constants are not enumerated in the recovered specification, so its records are emitted at the post-keystream stage and the gap is named in the evidence.",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "global_metadata": {
    "description": "The MHY-headed global metadata blob (global-metadata.dat).",
    "type": "string"
   },
   "output_dir": {
    "description": "Directory under a configured target root that receives decoded.json and manifest.json.",
    "type": "string"
   },
   "startup_metadata": {
    "description": "The startup metadata file (startup-metadata.dat).",
    "type": "string"
   },
   "target": {
    "description": "GameAssembly PE carrying the format's descriptor struct.",
    "type": "string"
   }
  },
  "required": [
   "target",
   "global_metadata",
   "startup_metadata",
   "output_dir"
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
   "provider": "managed"
  }
 }
}
```

## inspect_managed_assembly

```json
{
 "name": "inspect_managed_assembly",
 "description": ".NET metadata inventory: identity, types, methods, P/Invoke, signature digests",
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
   "provider": "managed"
  }
 }
}
```
