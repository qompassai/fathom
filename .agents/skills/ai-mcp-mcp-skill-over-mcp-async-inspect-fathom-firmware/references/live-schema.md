# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## extract_firmware_regions

```json
{
 "name": "extract_firmware_regions",
 "description": "Extract every header-validated region of a firmware image into an output directory under a target root, with a sha256 manifest; rejected and unbounded candidates are named in the manifest as refused, never written",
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
   "provider": "firmware"
  }
 }
}
```

## inspect_evm_bytecode

```json
{
 "name": "inspect_evm_bytecode",
 "description": "Offline EVM bytecode: dispatcher scan and inferred function selectors",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "bytecode": {
    "description": "Hex bytecode, optional 0x prefix",
    "type": "string"
   },
   "target": {
    "description": "Or a file under a target root",
    "type": "string"
   }
  },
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
   "provider": "evm"
  }
 }
}
```

## inspect_firmware

```json
{
 "name": "inspect_firmware",
 "description": "Firmware inspection: header/format detection, embedded-filesystem signature scan, entropy profile (no extraction)",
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
   "provider": "firmware"
  }
 }
}
```

## list_firmware_regions

```json
{
 "name": "list_firmware_regions",
 "description": "Firmware region identification: header-validated regions (uImage, device tree, squashfs, ELF, TRX, tar, cpio, zip) with derived extents, plus rejected and unbounded candidates with reasons (no extraction)",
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
   "provider": "firmware"
  }
 }
}
```
