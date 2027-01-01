# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## extract_rar_archive

```json
{
 "name": "extract_rar_archive",
 "description": "Extract the stored files of a RAR archive (RAR4 and RAR5) into an output directory under a target root, with a manifest: stored entries are verified against their header size and CRC-32 before landing; compressed entries are refused per entry as rar_codec_unsupported (the placeholder for the clean-room RAR codec programme), and encrypted and volume-split entries are refused per entry, by name, in the manifest; entry paths are confined to the output directory",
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
   "provider": "archive"
  }
 }
}
```

## inspect_archive_container

```json
{
 "name": "inspect_archive_container",
 "description": "Archive container census by signature: a ZIP archive is censused in full (see inspect_zip_archive), and a RAR archive's container is censused in full (see inspect_rar_archive; its compressed entries are refused at extraction as rar_codec_unsupported) — a RAR signature past an SFX stub routes to the RAR census too; 7z archives are refused by name with the reason and the cure scope — no decoder for that stack exists in the estate, and a partial census of it would be fabrication",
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
   "provider": "archive"
  }
 }
}
```

## inspect_rar_archive

```json
{
 "name": "inspect_rar_archive",
 "description": "RAR archive census (RAR4 and RAR5, from RARLAB's published container notes): the header walk per entry — name, compression method and dictionary, split/solid/encryption flags, CRC-32, packed and declared sizes — with every header CRC verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Stored entries are verified against the declared CRC-32 at extraction (extract_rar_archive); compressed entries are refused there as rar_codec_unsupported, and archives with encrypted headers are refused by name",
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
   "provider": "archive"
  }
 }
}
```

## inspect_zip_archive

```json
{
 "name": "inspect_zip_archive",
 "description": "ZIP archive census (classic and ZIP64): the central directory per entry — name, compression method, CRC-32, stored and declared sizes, local-header offset — with every local header and data extent verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Declared CRCs are verified at extraction (extract_zip_archive), and the census record says so",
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
   "provider": "archive"
  }
 }
}
```
