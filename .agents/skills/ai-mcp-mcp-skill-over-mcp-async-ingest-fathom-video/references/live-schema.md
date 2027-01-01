# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## capture_danbooru_media

```json
{
 "name": "capture_danbooru_media",
 "description": "Capture one screen-cleared Danbooru post's media into the named quarantine (danbooru-re) and write its provenance record; the D-555/D-874 screen verdict is verified before any fetch, excluded or unscreened posts are refused typed, Danbooru requests are spaced >=2s and stop on HTTP 429",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "post_id": {
    "description": "The Danbooru post id to capture",
    "minimum": 1,
    "type": "integer"
   },
   "quarantine_dir": {
    "description": "Path of the quarantine directory (must be named danbooru-re and sit under a configured target root)",
    "type": "string"
   },
   "screen_path": {
    "description": "Path of the screen record (verdicts JSON) inside the quarantine, absolute or relative to it",
    "type": "string"
   },
   "screen_sha256": {
    "description": "Optional expected SHA-256 of the screen record; a mismatch refuses before any fetch",
    "pattern": "^[0-9a-f]{64}$",
    "type": "string"
   }
  },
  "required": [
   "post_id",
   "quarantine_dir",
   "screen_path"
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

## delete_video_ingest

```json
{
 "name": "delete_video_ingest",
 "description": "Delete a retained video ingest by ingest_id, or every ingest of one subject by media target (operator verb)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "ingest_id": {
    "type": "string"
   },
   "target": {
    "description": "Media path under a configured target root",
    "type": "string"
   }
  },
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
   "provider": "video"
  }
 }
}
```

## ingest_youtube_video

```json
{
 "name": "ingest_youtube_video",
 "description": "Ingest one public YouTube video: metadata pre-flight, media fetch, caption/ASR transcripts, frame sampling, retained as a digest-bound ingest document",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "url": {
    "description": "A youtube.com /watch, /shorts, /live, or youtu.be URL",
    "type": "string"
   }
  },
  "required": [
   "url"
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

## observe_captured_media

```json
{
 "name": "observe_captured_media",
 "description": "Observe one captured Danbooru post inside its quarantine and write a media-observation/1 record: motion grammar, character/expression timeline, object candidates, and silent audio descriptors; the media hash is re-verified against the capture record first",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "capture_id": {
    "description": "The capture id returned by capture_danbooru_media",
    "type": "string"
   },
   "quarantine_dir": {
    "description": "Path of the quarantine directory holding the capture",
    "type": "string"
   }
  },
  "required": [
   "capture_id",
   "quarantine_dir"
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

## read_video_ingest

```json
{
 "name": "read_video_ingest",
 "description": "Read a retained video ingest: summary (no payloads), one paged inventory, or one frame payload by frame_key",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "frame_key": {
    "type": "string"
   },
   "ingest_id": {
    "type": "string"
   },
   "inventory": {
    "enum": [
     "chapters",
     "coverage_gaps",
     "demonstration_events",
     "frames",
     "metadata",
     "transcript_disagreements",
     "transcript_spans"
    ],
    "type": "string"
   },
   "limit": {
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
   }
  },
  "required": [
   "ingest_id"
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
