# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## analyze_art_style

```json
{
 "name": "analyze_art_style",
 "description": "Measured style spec of an image or GIF: palette, grade statistics, shading model, animation timing grammar, sheet geometry",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "palette_colors": {
    "description": "Palette clusters to extract (default 8)",
    "maximum": 16,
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
   "provider": "art"
  }
 }
}
```

## apply_style_via_lumen

```json
{
 "name": "apply_style_via_lumen",
 "description": "Grade an image with lumen's style engine (stdio MCP style_apply) and verify the output against an optional reference style spec",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "lumen_program": {
    "description": "Lumen binary name; must be in allow_programs",
    "type": "string"
   },
   "output": {
    "description": "Output file name (.png), written under the state dir",
    "type": "string"
   },
   "preset": {
    "description": "Lumen style preset name (see lumen style_list)",
    "type": "string"
   },
   "reference": {
    "description": "Optional art target whose style spec the output is verified against",
    "type": "string"
   },
   "strength": {
    "description": "Grade strength (default 1.0)",
    "maximum": 1.0,
    "minimum": 0.0,
    "type": "number"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "lumen_program",
   "output",
   "preset",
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
   "class": "execute",
   "provider": "art"
  }
 }
}
```

## census_media_file

```json
{
 "name": "census_media_file",
 "description": "Census one image file (PNG, JPEG, or GIF, identified by its bytes, never its name): real format against the declared extension, dimensions, SHA-256, and the still-media census — unique colours and mean gradient at the standard 256 px downscale, tonal distribution and band steps, palette anchors, shading model, and the colour-zone evidence (blush, specular, hair mass) a hand-animation reading is built from. Deterministic: the same bytes always produce the same census",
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
   "provider": "art"
  }
 }
}
```

## discern_hand_animation

```json
{
 "name": "discern_hand_animation",
 "description": "Discern how to hand-animate one still: the expression-register state it sits in (neutral_warm / flustered / overwhelmed, or undetermined) read from colour-zone evidence under a stated rule, the accent tracks it implies (blink, breath, expression travel, hair strands, specular/tear), the shading depth a drawn reproduction must hold against the family floor, and the named gaps a still cannot determine (timing, phases, travel path). Accepts a target file or the census envelope of census_media_file. Discerns and reports; generates nothing",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "census": {
    "description": "The census_media_file evidence envelope, or a flat object carrying the census fields; mutually exclusive with target",
    "type": "object"
   },
   "target": {
    "description": "Path under a configured target root; mutually exclusive with census",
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
   "provider": "art"
  }
 }
}
```

## remap_palette

```json
{
 "name": "remap_palette",
 "description": "Native deterministic palette remap of an image (nearest or exact) to a supplied palette or another asset's measured palette",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "mode": {
    "description": "Default nearest",
    "enum": [
     "exact",
     "nearest"
    ],
    "type": "string"
   },
   "output": {
    "description": "Output file name (.png), written under the state dir",
    "type": "string"
   },
   "palette": {
    "description": "#RRGGBB entries (1..=256); mutually exclusive with palette_from",
    "items": {
     "type": "string"
    },
    "type": "array"
   },
   "palette_from": {
    "description": "Art target whose measured palette to use",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output",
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
   "class": "execute",
   "provider": "art"
  }
 }
}
```
