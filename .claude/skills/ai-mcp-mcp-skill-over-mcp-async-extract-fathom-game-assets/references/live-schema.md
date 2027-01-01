# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## extract_unity_bundle

```json
{
 "name": "extract_unity_bundle",
 "description": "Extract payloads from a UnityFS bundle (formats 6-8) or standalone SerializedFile into an output directory under a target root, with a manifest: TextAsset script bytes verbatim, Texture2D metadata plus raw payload (pixels not decoded), MonoBehaviour raw payloads plus carved moc3 spans; LZMA-compressed blocks info and data blocks are decoded",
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

## extract_unity_payloads

```json
{
 "name": "extract_unity_payloads",
 "description": "Extract object-level Unity payloads from a UnityFS bundle, a standalone SerializedFile, or a directory of them, into an output directory under a target root, with a manifest: Texture2D decoded to PNG, Mesh emitted as deterministic OBJ with geometry facts plus a fathom-unity-skin/1 sidecar (bind-pose matrices, per-vertex bone weights/indices, blend-shape names and deltas), TextAsset script bytes verbatim with a content classification (Spine JSON named with its version), GameObject / Transform / RectTransform / SkinnedMeshRenderer / Sprite / SpriteRenderer as native-class JSON documents (SMR bone-binding tables, Transform hierarchies, sprite vertex/ bone-weight data and renderer pairing), AnimationClip as a fathom-animation-clip/1 curve document (legacy curves plus streamed / dense / constant reconstruction), MonoBehaviour as raw bytes plus a type-tree-decoded document where the type tree is present (managed references decoded through the file's referenced-type table; tree-less objects may borrow a sibling file's tree via the optional typetree_cache_dir); unsupported variants are refused by name per object",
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
   },
   "typetree_cache_dir": {
    "description": "Optional sibling type-tree cache directory under a configured target root: type trees are persisted there keyed by (class, type hash), and tree-less objects borrow a hash-matching sibling tree (exact consumption still required)",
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

## extract_unity_audio_clips

```json
{
 "name": "extract_unity_audio_clips",
 "description": "Extract and decode the AudioClips of a Unity *_Data directory into an output directory under a target root, with a manifest: per clip the header facts and streamed bytes written verbatim as the raw artifact, the FSB5 bank census of those bytes, and a decode of every subsound to a WAV artifact (PCM rewrapped in-process; compressed subsounds offered to vgmstream-cli when the operator allowlisted it in allow_programs and it is installed under a decoders root). Every decoded WAV is measured back against the FSB5 header's declared sample count. Decode is byte work only: nothing is played and no audio device is opened. Every outcome is a manifest entry",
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

## decode_unity_textures

```json
{
 "name": "decode_unity_textures",
 "description": "Decode Texture2D objects (BC1/BC3, BC7, BC6H, the rung 2 uncompressed family, and the Crunched DXT1/DXT5 wrappers) from the SerializedFiles under a target directory (or a single SerializedFile / UnityFS bundle target) into per-mip-level .rgba files under an output directory, with a JSON manifest (name, format, dimensions, per-level SHA-256). The descent mirrors the media census: loose SerializedFiles under every census name (*.assets, level<N>, globalgamemanagers, ...) plus the serialized nodes of UnityFS bundles. Layouts are pinned per Unity generator version (D-1654 census era map) and validated by mip-chain size arithmetic; streamed textures resolve only against their own container's .resS resource (a bundle node, or a sibling .resS file); other formats and unresolvable streams are recorded as unsupported, never guessed",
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

## extract_zip_archive

```json
{
 "name": "extract_zip_archive",
 "description": "Extract the files of a ZIP archive into an output directory under a target root, with a manifest: stored and deflated entries are decoded and verified against their central-directory size and CRC-32 before landing; encrypted entries and other compression methods are refused per entry, by name, in the manifest; entry paths are confined to the output directory",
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

## normalize_asset_tree

```json
{
 "name": "normalize_asset_tree",
 "description": "Bundle normalization pre-pass over a whole title asset tree, driven by the census_asset_tree classes: prefixed_unityfs bundles are stripped to offset 0 into the mirrored path of an output tree ONLY IF the declared-size arithmetic re-verifies on the bytes read for writing (declared == filesize - offset, stripped length == declared exactly; any failure is refused by name and excluded), plain_unityfs bundles pass through byte-identical, and encrypted_looking / unknown files are not copied but named in the manifest as not carried (a UnityFS-shaped header that fails verification is refused, not carried). Originals are never modified; the output tree root carries a deterministic normalization-manifest.json (per-file class, action, offset, declared size, output SHA-256; summary counts per action), which is also the verb's evidence finding",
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
   "provider": "game"
  }
 }
}
```
