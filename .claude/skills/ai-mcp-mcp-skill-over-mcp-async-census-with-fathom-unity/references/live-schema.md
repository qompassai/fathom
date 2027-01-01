# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_addressables

```json
{
 "name": "census_addressables",
 "description": "Census a Unity Addressables content catalog (catalog.bin BinaryStorageBuffer version 2, or the Addressables 1.x catalog.json): the address map from every key to its resource locations — primary key, internal id, provider, resource type, dependencies, and AssetBundleRequestOptions (bundle name, hash, CRC, size) where the catalog carries them. Only the catalog file is read; no bundle is opened",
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

## census_il2cpp_metadata

```json
{
 "name": "census_il2cpp_metadata",
 "description": "Single-file census of one IL2CPP global-metadata.dat: header magic and version, the 31-section table with offsets and sizes, the string-pool count, and the image / assembly / type-definition counts — the last two proven in-document by cross-checks (image type counts sum to the type-definition count; assembly reference counts sum to the referenced-assemblies table). Header data only, no method-body claims. A transformed metadata or a version outside the proven layouts (29, 30, 31) refuses by name",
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

## census_unity_monobehaviours

```json
{
 "name": "census_unity_monobehaviours",
 "description": "Typetree-independent MonoBehaviour census of a Unity *_Data directory: MonoBehaviour headers and MonoScript identities parsed from raw object payloads (shipped builds disable type trees, so no typetree is consulted), counts by script class (assembly, namespace, class), per-file totals, and unresolved script references, null script references, and header anomalies named, never dropped. UnityFS bundles (data.unity3d) are censused node by node; LZMA blocks-info bundles are decoded by the in-tree LZMA1 decoder. Script field payloads are counted in bytes, not expanded",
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

## census_unityfs_clips

```json
{
 "name": "census_unityfs_clips",
 "description": "Census the AnimationClips of every SerializedFile under a Unity data directory as one pipeline (UnityFS bundle -> SerializedFile -> object table -> AnimationClip curves): a coverage ledger in which every object is retained per class with byte totals and every clip is accounted as measured, no-keyframe, unsupported (compressed-rotation only), failed with a named reason, or excluded by the optional file / path_id selection (a bare path_id held by clips in several files is refused as ambiguous); per-clip curve accounting distinguishes held / stepped / continuous legacy curves from packed muscle lanes (streamed / dense / constant / discrete) with the lane account checked against the binding table, plus the Phase 08 clipstats classes (constant / stepped / two-key / per-frame / sparse), tangent classes, hold segments and moving curves. The envelope's complete flag states coverage only (every source parsed, no object table truncated) and is never claimed over zero examined objects",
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

## expand_unity_monobehaviours

```json
{
 "name": "expand_unity_monobehaviours",
 "description": "Expand the MonoBehaviours of a Unity *_Data directory into named field values: each MonoScript class's serialized layout is reconstructed from the directory's Managed DLLs (ECMA-335 metadata), and every MonoBehaviour payload is decoded against its class layout. Decoding consumes exactly the payload byte count or the object is refused by named construct and counted — never a partial decode, never a silent drop. Per-object value digests, per-class reconstructed trees with skipped fields named, and refusals by construct are reported. Script classes that ship with the title but have no instance in the expanded files are reported not_recovered by name, never silently absent and never given invented values. With the optional layout_variants argument, a named class is decoded under a registered measured layout variant (a stream layout that departs from the class's shipped DLL declaration) instead of the DLL layout; a variant applies only when named here, never by inference",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "layout_variants": {
    "description": "Per-class layout variants to decode under, each \"Namespace.Class=variant-name\"; registered: TMPro.TextMeshProUGUI=2018-count-only-text-info",
    "items": {
     "type": "string"
    },
    "type": "array"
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
