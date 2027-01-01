# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_apple_target

```json
{
 "name": "census_apple_target",
 "description": "Census an Apple-format target: a Mach-O (fat slices, load-command inventory, code-signature detail, ObjC classes/protocols/methods, Swift 5 types/protocols and demangled Swift symbols), a binary or XML plist, an NSKeyedArchiver archive (object table and projected object graph), a compiled NIB (NIBArchive or keyed-archive encoding), or a compiled asset catalog (.car BOM store: header, key format, facets, appearances, renditions). Mechanism adapted from storytold/craft-anything under the Apache-2.0 election; decoders are fail-closed (ITEM 5)",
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
   "provider": "apple"
  }
 }
}
```

## demangle_swift_symbols

```json
{
 "name": "demangle_swift_symbols",
 "description": "Demangle Swift symbols: turn mangled Swift symbol names into readable declarations, in order, each marked demangled, unchanged (not a Swift name) or invalid with its reason. Built-in demangler imported from storytold/craft-anything (Apache-2.0 election); no target needed",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "symbols": {
    "description": "1-10000 mangled Swift symbol names, one per entry",
    "items": {
     "type": "string"
    },
    "type": "array"
   }
  },
  "required": [
   "symbols"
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
   "provider": "apple"
  }
 }
}
```
