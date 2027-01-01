# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## build_animation_original_brief

```json
{
 "name": "build_animation_original_brief",
 "description": "Build the clean-room original brief over a retained animation census: the source's style/content grammar (tempo, phrase structure, channel inventory, shading and camera grammar) abstracted for authoring a unique animation; carries an explicit no-copied-motion-data statement and no source motion data",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "census_id": {
    "description": "The retained census id (ac_…) from census_animation_techniques",
    "type": "string"
   }
  },
  "required": [
   "census_id"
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
   "provider": "video"
  }
 }
}
```

## build_animation_rebuild_brief

```json
{
 "name": "build_animation_rebuild_brief",
 "description": "Build the rebuild brief over a retained animation census: each axis's source technique mapped to the estate replication technique, channels present/missing/unevidenced, rig-extension needs, finishing stages and gates",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "census_id": {
    "description": "The retained census id (ac_…) from census_animation_techniques",
    "type": "string"
   }
  },
  "required": [
   "census_id"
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
   "provider": "video"
  }
 }
}
```

## build_video_guide

```json
{
 "name": "build_video_guide",
 "description": "Compose, revise, or read a procedure guide over a retained video ingest: caller-authored steps with server-resolved locators, or rule-derived steps; gaps and conflicts are records",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "derive": {
    "description": "Also derive steps by the span-cluster rule (§6.2)",
    "type": "boolean"
   },
   "detail": {
    "description": "Summary is the default; complete adds per-step findings",
    "enum": [
     "complete",
     "summary"
    ],
    "type": "string"
   },
   "gaps": {
    "description": "Caller-declared gap records: {step_id?, window, reason}",
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "guide_id": {
    "description": "The guide to revise or read",
    "type": "string"
   },
   "ingest_id": {
    "description": "The retained ingest to compose over",
    "type": "string"
   },
   "operation": {
    "description": "Default compose",
    "enum": [
     "compose",
     "read",
     "revise"
    ],
    "type": "string"
   },
   "research_system": {
    "description": "The research system the guide's loop consults (recorded, Y3)",
    "type": "string"
   },
   "steps": {
    "description": "Caller-authored steps: {step_id, action, window, target, parameters?, evidence: [{inventory, key}], conflict_with?}",
    "items": {
     "type": "object"
    },
    "type": "array"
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
   "provider": "video"
  }
 }
}
```

## census_animation_techniques

```json
{
 "name": "census_animation_techniques",
 "description": "Census one local video's animation techniques: data kind (sparse hand-authored keys vs dense pose estimation vs code-authored clip data), groove channel, secondary-motion coupling, face track, camera grammar and shading class — each axis a verdict with a confidence and the measured evidence for it; retains a digest-bound fathom-anim-census/1 artefact the brief tools read",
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
   "max_seconds": {
    "description": "Bound the analyzed span in seconds (default 90); a longer video is a stated truncation",
    "maximum": 600,
    "minimum": 10,
    "type": "integer"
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
   "pose_track": {
    "description": "Optional path to a fathom-pose-track/1 JSON whose channel inventory is censused alongside the video axes",
    "type": "string"
   },
   "target": {
    "description": "Video file under a configured target root",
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
   "provider": "video"
  }
 }
}
```

## compare_motion_to_bar

```json
{
 "name": "compare_motion_to_bar",
 "description": "Compare a measured motion document (fathom-motion-measure/1 or spina-motion-measure/1) against a motion-bar/1 bar, quantity by quantity: each bar quantity names a JSON pointer into the measure, a target, an abs or rel tolerance, and its provenance; returns pass / fail / missing / non_numeric per quantity with signed deltas, counts, and a digest. A numeric proxy that supports a verdict pack, never a visual verdict; missing or non-numeric values never pass. Reads no files",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "bar": {
    "description": "motion-bar/1: {schema, medium, subject, quantities:[{name, path (JSON pointer), target, tolerance:{abs}|{rel}, provenance:{source, range, method, measure_digest: sha256:..}, derivation?}]}",
    "type": "object"
   },
   "measure": {
    "description": "A fathom-motion-measure/1 or spina-motion-measure/1 document, inline",
    "type": "object"
   }
  },
  "required": [
   "measure",
   "bar"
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
   "provider": "video"
  }
 }
}
```

## measure_reference_motion

```json
{
 "name": "measure_reference_motion",
 "description": "Measure one local video's motion in the regions a fathom-motion-roi/1 document names: true cadence under capture duplication, per-region spacing histogram, holds (run lengths, frozen vs living), oscillation period and damping ratio, drift rate, and driver-to-secondary lag; returns a digest-bound fathom-motion-measure/1 document whose every number states its method. A hard cut inside the range is refused, not averaged across",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "analysis_edge": {
    "description": "Analysis long edge in pixels (default 480)",
    "maximum": 960,
    "minimum": 64,
    "type": "integer"
   },
   "include_track": {
    "description": "Also return each region's per-sample track (t_ms, dx/dy window offsets, axis position, frozen step) and its search-radius saturation diagnostic, for visual verification that the tracked window followed the region (default false)",
    "type": "boolean"
   },
   "roi": {
    "description": "fathom-motion-roi/1: {schema, rois:[{name, role: primary|secondary|face|plane, x, y, w, h (source pixels), axis: x|y, basis: ssd|small_target (optional; small_target = gradient-correlation sub-window grid, for small low-texture parts whose window mixes the part motion with its carrier)}], driver?}",
    "type": "object"
   },
   "seconds": {
    "description": "Range length in seconds (default 20)",
    "maximum": 120,
    "minimum": 0,
    "type": "number"
   },
   "start_s": {
    "description": "Range start in seconds (default 0)",
    "minimum": 0,
    "type": "number"
   },
   "target": {
    "description": "Video file under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target",
   "roi"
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
   "provider": "video"
  }
 }
}
```
