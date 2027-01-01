# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## extract_rgss_archive

```json
{
 "name": "extract_rgss_archive",
 "description": "Extract the decrypted entries of an RPG Maker RGSS archive (RGSSAD version 1 and version 3) into an output directory under a target root, with a manifest; entry paths are confined to the output directory",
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
   "provider": "rpgmaker"
  }
 }
}
```

## extract_rpgmaker_mv_audio

```json
{
 "name": "extract_rpgmaker_mv_audio",
 "description": "Decrypt and extract a RPG Maker MV/MZ game's encrypted audio (.rpgmvo/.rpgmvm) from its www tree into an output directory under a target root, using the encryptionKey in data/System.json (the key itself is never recorded), with a manifest whose rows verify the decrypted container magic",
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
   "provider": "rpgmaker"
  }
 }
}
```

## extract_rpgmaker_mv_data

```json
{
 "name": "extract_rpgmaker_mv_data",
 "description": "Decompress and extract a RPG Maker MV/MZ game's SRD Data Compressor database (data/compressed/*.json, each stored as LZ-string base64) into an output directory under a target root as plain JSON, with a manifest; payloads that do not decompress or do not parse as JSON are recorded, never written. Restores the plain data tree the other MV/MZ lanes locate (data/System.json and the map/database files) for titles that ship compressed-only",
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
   "provider": "rpgmaker"
  }
 }
}
```

## extract_rpgmaker_mv_event_graphs

```json
{
 "name": "extract_rpgmaker_mv_event_graphs",
 "description": "Parse RPG Maker MV/MZ event commands (data/*.json: map event pages, CommonEvents, Troops) into estate scene-spec-shaped event graphs (torogao-scene/1 envelope) with a switch/variable state schema: dialogue, choices, conditionals, loops, movement routes, battle and shop processing are typed nodes; plugin commands (356/357) and script commands (355/655) are preserved verbatim as the explicitly unmapped classes, and every node carries its source commands so flattening reproduces the original lists",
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
   "provider": "rpgmaker"
  }
 }
}
```

## extract_rpgmaker_mv_images

```json
{
 "name": "extract_rpgmaker_mv_images",
 "description": "Decrypt and extract a RPG Maker MV/MZ game's encrypted images (.rpgmvp) from its game tree into an output directory under a target root, using the encryptionKey in data/System.json (the key itself is never recorded), with a manifest whose rows verify the decrypted PNG signature and IHDR; payloads that fail verification are recorded, never written",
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
   "provider": "rpgmaker"
  }
 }
}
```

## inspect_rgss_archive

```json
{
 "name": "inspect_rgss_archive",
 "description": "RPG Maker RGSS archive census (RGSSAD version 1 and version 3): entry names, sizes, and SHA-256 of every entry's decrypted payload",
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
   "provider": "rpgmaker"
  }
 }
}
```
