# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_uasset

```json
{
 "name": "census_uasset",
 "description": "Census one Unreal .uasset package's export payloads (UE5 layout): per-export tagged property streams in the complete-type-name form with scalar, name, enum, object-index, scalar-array and known-layout struct values decoded, AssetImportData JSON-string payloads validated, native payload tails counted per export, and MetaData maps counted as a named residue",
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
   "provider": "unreal"
  }
 }
}
```

## census_zen_package

```json
{
 "name": "census_zen_package",
 "description": "Census one Unreal Zen (IoStore) package (zen-package/1): the offset-table-first header, the name map (big-endian length table, UTF-16-flagged names), the export map and the export-bundle walk, feeding the shared export-data core — tagged property streams decode through the same payload rung as census_uasset; unversioned property streams are classified and counted when no schema is given, and decoded against an operator-supplied .usmap schema (optional `schema` path, optional `class_overrides` map of export name to schema class) when one is: a schema that does not parse refuses the whole call, and a payload that disagrees with the schema is a named schema_mismatch refusal, never a partial decode",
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
   "schema": {
    "description": "Optional .usmap schema path under a configured target root; enables unversioned-stream decoding",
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

## inspect_iostore_container

```json
{
 "name": "inspect_iostore_container",
 "description": "Census one Unreal IoStore container (.utoc): the header facts for any TOC version, and for version 8 the full chunk directory — chunk and block counts, the compression method table, per-type chunk counts, the directory index mount point, and the retained chunk list export. The directory index entries and the hash-lookup table are recorded, not interpreted",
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
   "provider": "unreal"
  }
 }
}
```

## inspect_uasset_package

```json
{
 "name": "inspect_uasset_package",
 "description": "Census one Unreal .uasset package summary: the name table, import map (class package, class, name), and export map (objects with resolved classes and serial sizes) under the two corpus-proven summary layouts. Property data is out of scope by design",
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
   "provider": "unreal"
  }
 }
}
```

## inspect_unreal_pak

```json
{
 "name": "inspect_unreal_pak",
 "description": "Unreal Engine pak (versions 11 and 12) census: footer and index SHA-1 verification, full-directory paths, encoded-entry decode cross-checked against data-area headers, stored-byte SHA-1 verification for every entry; with the optional encryption_key (hex or base64) an encrypted index and encrypted entries are decrypted and held to the same SHA-1 gates; without one, encrypted entries are reported, never decrypted",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "encryption_key": {
    "description": "Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes",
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

## recover_zen_schema

```json
{
 "name": "recover_zen_schema",
 "description": "Recover the Zen unversioned-property schema (.usmap) of one Unreal Engine Windows shipping executable from its own static reflection registration data (class records, lazy-getter descriptor entries, struct and enum descriptors), written as schema.usmap into an output directory under a target root. Static analysis only: the target is read as bytes and never executed. The lazy-construction helper is discovered from the getter census, never assumed; owners whose super struct or property types cannot be resolved from the binary are excluded from the schema and reported by name, never guessed; the emitted schema is re-parsed whole before it is claimed",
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
   "provider": "unreal"
  }
 }
}
```
