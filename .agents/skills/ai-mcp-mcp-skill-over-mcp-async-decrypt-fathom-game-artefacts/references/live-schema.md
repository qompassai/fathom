# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_il2cpp_crypto

```json
{
 "name": "census_il2cpp_crypto",
 "description": "IL2CPP crypto-construction census over a title's indexed IL2CPP artefacts (an il2cpp-index JSON target): locates non-framework types holding a cipher object (RijndaelManaged/Aes-class field) together with const string fragments, then, with the GameAssembly binary, global-metadata and a Resources-carrying assets file supplied, evidences the full construction: cipher parameter setters proven by solving the metadata vtable slots against the native virtual-call offsets, key/IV string assembly (Resources.Load + String.Concat over a MonoBehaviour's serialized strings and the consts) closed by length arithmetic and a unique serialized string pair. Emits a fathom-crypto-construction/1 spec; any element it cannot fully evidence is named in the spec's missing list with complete=false, and the spec is then a report, not a decrypt input. Decrypts nothing",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "assets": {
    "description": "Optional loose serialized assets file carrying Resources payloads, under a configured target root",
    "type": "string"
   },
   "binary": {
    "description": "Optional GameAssembly PE under a configured target root, for the bounded native-body scan",
    "type": "string"
   },
   "detail": {
    "description": "Result view (SPEC 6.1 precedent): 'summary' returns each finding's kind, confidence, location, and facts digest instead of its facts; 'complete' (default) returns the full evidence. Absent = complete, byte-identical to the pre-view result.",
    "enum": [
     "summary",
     "complete"
    ],
    "type": "string"
   },
   "metadata": {
    "description": "Optional global-metadata.dat under a configured target root, for vtable slot attribution",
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
   "provider": "game"
  }
 }
}
```

## decrypt_blob_set

```json
{
 "name": "decrypt_blob_set",
 "description": "Decrypt a whole blob set (a tree, or one file) under a CONFIRMED fathom-crypto-construction/1 spec supplied as the spec argument: Rijndael CBC with PKCS7 padding at the spec's key/block sizes, key and IV assembled from the spec's ordered parts. The spec is validated before any file is touched: an incomplete or malformed spec is a whole-call refusal naming the failing element. Every output is verified mechanically (UnityFS magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly, via the census classifier); a file failing decryption or verification is refused by name, written nowhere, and named in the deterministic decryption-manifest.json at the output root (per-file action, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the spec (key material) is never copied into the output tree",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "spec": {
    "description": "A complete fathom-crypto-construction/1 construction spec object",
    "type": "object"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
   "spec",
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

## decrypt_xor_unityfs_set

```json
{
 "name": "decrypt_xor_unityfs_set",
 "description": "Decrypt a whole repeating-XOR UnityFS bundle set (the .je carrier class): the key is recovered per set from the bundles' own known plaintext  --  the UnityFS signature, the format word's zero high bytes and the player-version string anchor every key slot for periods up to 18  --  and every candidate is verified mechanically (revision string printable and NUL-terminated, flags inside the documented ArchiveFlags space, and the decrypted bytes classing plain_unityfs: magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly). An operator-supplied key_hex skips recovery. Files already classing plain_unityfs are carried through byte-identical; a file whose key cannot be recovered or whose decryption fails verification is refused by name, written nowhere, and named in the deterministic xor-decryption-manifest.json at the output root (per-file action, key period, recovered-key SHA-256, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the recovered key itself is never written to the output tree (its SHA-256 and period only). The AssetBundle container map is never consulted for this title family  --  it spins indefinitely on the proving title, and the family's asset paths are censused from the title's FileLogs/DependLogs listings instead",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "key_hex": {
    "description": "Optional explicit repeating-XOR key as hex; skips known-plaintext recovery",
    "type": "string"
   },
   "max_period": {
    "description": "Optional recovery bound for the key period (default 18, the anchor-covered span; longer periods need key_hex)",
    "type": "integer"
   },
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
