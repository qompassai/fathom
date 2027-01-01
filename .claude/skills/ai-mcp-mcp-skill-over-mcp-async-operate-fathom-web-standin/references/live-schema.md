# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## inspect_web_capture

```json
{
 "name": "inspect_web_capture",
 "description": "HAR capture reading: request/response inventory and payload exposure",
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
   "provider": "web"
  }
 }
}
```

## web_notion_tree

```json
{
 "name": "web_notion_tree",
 "description": "Extract one public Notion page's complete block tree: the root page and every child page recursively, returned as deterministic markdown plus a per-page block census with a SHA-256 digest. Public pages on Notion hosts only; bounded by named caps, with truncation reported, never silent",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "include_raw": {
    "description": "Also return the merged block map under `blocks` (default false)",
    "type": "boolean"
   },
   "max_depth": {
    "description": "Child-page depth to walk (default and hard cap: WEB_DEPTH_MAX)",
    "minimum": 0,
    "type": "integer"
   },
   "max_pages": {
    "description": "Pages to fetch at most (default and hard cap: WEB_PAGES_MAX)",
    "minimum": 1,
    "type": "integer"
   },
   "url": {
    "description": "A public Notion page URL (notion.so, notion.site, or a *.notion.site workspace)",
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
   "provider": "web"
  }
 }
}
```

## web_standin_record

```json
{
 "name": "web_standin_record",
 "description": "Record a site's network answers into a versioned standin.json under the web state dir: fetch a bounded list of requests from one base URL (HTTPS, or HTTP on loopback only) with an owned curl child, store status, kept headers and exact body bytes with SHA-256 digests, and drop credential-shaped response headers at record time",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "base_url": {
    "description": "Base URL the requests are made against (https, or http on a loopback host)",
    "type": "string"
   },
   "name": {
    "description": "Recording file name inside the stand-in dir (plain *.json name; default standin.json)",
    "type": "string"
   },
   "requests": {
    "description": "Requests to record, in order: {method, path (path-and-query starting with '/'), body (optional text)}",
    "items": {
     "additionalProperties": false,
     "properties": {
      "body": {
       "type": "string"
      },
      "method": {
       "type": "string"
      },
      "path": {
       "type": "string"
      }
     },
     "required": [
      "method",
      "path"
     ],
     "type": "object"
    },
    "minItems": 1,
    "type": "array"
   }
  },
  "required": [
   "base_url",
   "requests"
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
   "provider": "web"
  }
 }
}
```

## web_standin_start

```json
{
 "name": "web_standin_start",
 "description": "Start replaying one verified standin.json as a local mock server bound to 127.0.0.1 on an ephemeral port; recorded answers are served byte-for-byte, unknown paths get a 404 naming the nearest recorded paths. Refuses a mutated recording and refuses if a replay server is already running",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "description": "Recording file name inside the stand-in dir (plain *.json name)",
    "type": "string"
   }
  },
  "required": [
   "name"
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
   "provider": "web"
  }
 }
}
```

## web_standin_stop

```json
{
 "name": "web_standin_stop",
 "description": "Stop the running stand-in replay server and report how many answers it served and how many requests it refused",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {},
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
   "provider": "web"
  }
 }
}
```

## web_standin_verify

```json
{
 "name": "web_standin_verify",
 "description": "Verify one recorded standin.json in the stand-in dir: format and version, every body digest, and the file digest. A mutated recording fails with a typed refusal and is never replayed",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "description": "Recording file name inside the stand-in dir (plain *.json name)",
    "type": "string"
   }
  },
  "required": [
   "name"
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
   "provider": "web"
  }
 }
}
```
