# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## inspect_system4_afa

```json
{
 "name": "inspect_system4_afa",
 "description": "Census one AliceSoft System4 .afa archive (AFAH v3): header, the encrypted index region's size and byte distribution (reported as encrypted-not-decoded; its key is not in the holding), and a signature carve of the plain file data — QNT image headers with dimensions, Ogg page/BOS/EOS counts, EX HEAD/EXTF pairs. No entry extraction: the index is encrypted",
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
   "provider": "system4"
  }
 }
}
```

## inspect_system4_ain

```json
{
 "name": "inspect_system4_ain",
 "description": "Census one AliceSoft System4 .ain scenario: AI2 header, zlib-inflated section table (VERS/CODE by declared size, MSG by record walk, ENUM by name walk, the remaining count sections located by a chain scan that must tile exactly or the file is refused). The MSG string table's transform is recovered: with the operator's seat-held key file (FATHOM_SYSTEM4_MSG_KEY_FILE) the rung reports decoded-distribution statistics under a fail-closed likelihood validation; without one it reports the layer as key-not-provided. String content is never emitted",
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
   "provider": "system4"
  }
 }
}
```

## inspect_system4_ex

```json
{
 "name": "inspect_system4_ex",
 "description": "Census one AliceSoft System4 EX data-table file: the HEAD/DATA chunk walk must tile the file; HEAD declares the EXTF field family and field count, and DATA payloads are decoded (popcount-rotation descramble, bounded inflate to the declared size) and walked under the six-type table grammar — counts and structural validation only, decoded content is never emitted. An AFA v3 container target is carved for its EX HEAD/DATA pairs and each pair is decoded the same way",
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
   "provider": "system4"
  }
 }
}
```
