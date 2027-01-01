# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_dialogue_tree

```json
{
 "name": "census_dialogue_tree",
 "description": "Census the dialogue/story layer of a game tree as data: Ren'Py .rpy sources (labels, menus, choice options, say lines, jump/call story graph), compiled .rpyc at strings level (structure named as a gap), Tyrano .ks scenarios (labels, tags, jump graph), Naninovel .nani and Yarn/Ink containers at census level",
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
   "provider": "dialogue"
  }
 }
}
```

## extract_rpgmaker_dialogue

```json
{
 "name": "extract_rpgmaker_dialogue",
 "description": "Extract RPG Maker MV/MZ event dialogue from data/*.json (Show Text 101/401 messages with speaker — MZ name box or face name — and choice sets 102) into a dialogue.jsonl dump (map/event/page, speaker, text) in an output directory, with counts. The story graph is named, not reconstructed: transfer/branch logic is program, not data",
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
   "provider": "dialogue"
  }
 }
}
```

## reconstruct_rpgmaker_story_graph

```json
{
 "name": "reconstruct_rpgmaker_story_graph",
 "description": "Reconstruct the RPG Maker MV/MZ story graph from data/*.json event programs: transfer edges (201 direct designations and script reserveTransfer calls), common-event call edges (117), and per-page branch structure (102 choice arms, 111 conditional branches, 118/119 labels and jumps) in a story-graph.json document, with structural defects flagged as diagnostics rather than dropped",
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
   "provider": "dialogue"
  }
 }
}
```
