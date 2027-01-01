# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## inspect_gamemaker_datawin

```json
{
 "name": "inspect_gamemaker_datawin",
 "description": "Census one GameMaker data.win: the FORM chunk table (walked exactly to the FORM end), GEN8 display/file names, the STRG string table, and entry counts for the standard count + offset-table chunks",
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
   "provider": "gamemaker"
  }
 }
}
```

## extract_gamemaker_audio

```json
{
 "name": "extract_gamemaker_audio",
 "description": "Extract the AUDO chunk's embedded audio files from a GameMaker data.win into an output directory under a target root, with a manifest: each entry is [u32 size][audio bytes], written only when its declared size equals its offset-table span",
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
   "provider": "gamemaker"
  }
 }
}
```
