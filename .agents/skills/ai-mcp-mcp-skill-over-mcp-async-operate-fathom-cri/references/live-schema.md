# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_cri_acb

```json
{
 "name": "census_cri_acb",
 "description": "Census one CRI Atom ACB cue sheet: the @UTF tables (cue names and per-waveform CRI metadata — channels, loop flag, sample rate, sample count) and the embedded AFS2 wave archive's entries with their stream kinds. Nothing is decoded or played",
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
   "provider": "cri"
  }
 }
}
```

## census_cri_usm

```json
{
 "name": "census_cri_usm",
 "description": "Census one CRI Sofdec USM container (or a tree of them): the chunk walk, per-stream codec, dimensions, frame/sample totals and durations from the stream-header @UTF tables, packet counts and payload sizes, HCA presence, and a first-packet codec-magic check that names encrypted or obfuscated payloads. Nothing is decoded or decrypted",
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
   "provider": "cri"
  }
 }
}
```

## demux_cri_usm

```json
{
 "name": "demux_cri_usm",
 "description": "Demux one CRI Sofdec USM container into its elementary streams under an output directory: each stream's data packets concatenated verbatim, in file order (the packet sequence FFmpeg's USM demuxer emits), with a manifest. Nothing is decoded and no decryption is attempted; Sofdec Prime and HCA streams extract verbatim and remain undecodable here",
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
   "provider": "cri"
  }
 }
}
```

## extract_cri_acb

```json
{
 "name": "extract_cri_acb",
 "description": "Extract the embedded AFS2 wave archive's streams from a CRI Atom ACB into an output directory under a target root, verbatim (.hca/.adx/.bin by magic), with a manifest carrying the cue-name and waveform tables. Streams are not decoded",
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
   "provider": "cri"
  }
 }
}
```

## repair_cri_usm_vp9

```json
{
 "name": "repair_cri_usm_vp9",
 "description": "Repair the VP9 streams of one CRI Sofdec USM container: strip the CRI per-packet framing (the leading DKIF stream header and each packet's 12-byte frame header), restore any missing tile_size f(32) prefixes by deriving each tile's byte size from a full spec symbol decode of the tile itself, and write the repaired streams as IVF under an output directory with a manifest. Frames whose prefixes already verify pass through unchanged; a stream that cannot be repaired is named in the manifest with the failing frame and reason, and writes no artifact",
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
   "provider": "cri"
  }
 }
}
```
