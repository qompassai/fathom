# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_html5_shell

```json
{
 "name": "census_html5_shell",
 "description": "Census an NW.js / Electron shell or plain HTML5 game tree: the shell family from runtime name markers (NW.js, Electron, none, unresolved), the package.json manifest read as data with its engine claims recorded as claims (a claim the structure contradicts is reported as a conflict), the payload family by structure alone (Tyrano, RPG Maker MZ or MV, Unity WebGL, Construct, Phaser, Twine, plain HTML5, or unidentified — refused by name, never guessed), the script inventory (size, SHA-256, bundle shape, source-map presence; node_modules counted as dependency code, not inventoried), the asset census in census_game_tree's class taxonomy, RPG Maker encrypted-media counts and System.json encryption flags (key presence only, never its value), delegation to extract_rpgmaker_dialogue when an output directory is supplied with the media extraction legs named, and the licence/readme plus age-evidence surface for the study pipeline (locations only, no verdict). Nothing is executed or rendered",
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
   "output_dir": {
    "description": "Output directory under a configured target root; when supplied for an RPG Maker payload, the delegated dialogue extraction writes its dump there",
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

## census_web_tree

```json
{
 "name": "census_web_tree",
 "description": "Census a hand-written HTML/CSS/JavaScript game tree (or one HTML document): classification as hand-written, a known engine's web export (Phaser, RPG Maker, Construct, Tyrano, Unity WebGL, Twine, a WebAssembly runtime), or unclassified — fail-closed, from name markers and content signatures — plus the entry documents with their script, stylesheet and media references resolved against the tree, the script inventory (size, SHA-256, whether a document references it) with function, string and template-literal structure, ### section content-block headers and [marker] control tokens counted inside string content, and the style inventory with its url() references. Nothing is executed, rendered, or played",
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
   "provider": "game"
  }
 }
}
```
