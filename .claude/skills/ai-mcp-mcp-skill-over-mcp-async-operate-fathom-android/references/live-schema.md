# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_android_device

```json
{
 "name": "census_android_device",
 "description": "Live Android device census over adb: attached-device facts (release, build id, SDK, ABI, boot state) plus a shell control-echo round-trip; an absent or unready named device fails closed",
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
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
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
   "class": "observe",
   "provider": "android"
  }
 }
}
```

## force_stop_android_app

```json
{
 "name": "force_stop_android_app",
 "description": "Force-stop one package on an attached Android device over adb (execute class, policy-gated)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "package": {
    "type": "string"
   },
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
    "type": "string"
   }
  },
  "required": [
   "package"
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
   "provider": "android"
  }
 }
}
```

## inspect_android_apk

```json
{
 "name": "inspect_android_apk",
 "description": "Static APK inventory: ZIP contents, contents classes, and the binary-XML manifest (package, permissions, components)",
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
   "provider": "android"
  }
 }
}
```

## install_android_apk

```json
{
 "name": "install_android_apk",
 "description": "Install an APK from a validated target path onto an attached Android device over adb (execute class, policy-gated)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
    "type": "string"
   },
   "target": {
    "description": "APK file under a target root",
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
   "class": "execute",
   "provider": "android"
  }
 }
}
```

## launch_android_activity

```json
{
 "name": "launch_android_activity",
 "description": "Launch one activity (package/activity) on an attached Android device over adb (execute class, policy-gated)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "activity": {
    "type": "string"
   },
   "package": {
    "type": "string"
   },
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
    "type": "string"
   }
  },
  "required": [
   "activity",
   "package"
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
   "provider": "android"
  }
 }
}
```

## observe_browser

```json
{
 "name": "observe_browser",
 "description": "Chromium-headless page observation: title, meta, script, link, and form inventory from the serialized DOM",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "url": {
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
   "provider": "browser"
  }
 }
}
```

## pull_android_apk

```json
{
 "name": "pull_android_apk",
 "description": "Pull an installed package's APK(s) off an attached Android device over adb into a validated output directory, hashing the pulled bytes",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "output_dir": {
    "description": "Output directory under a target root",
    "type": "string"
   },
   "package": {
    "type": "string"
   },
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
   "package"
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
   "provider": "android"
  }
 }
}
```

## read_android_logcat

```json
{
 "name": "read_android_logcat",
 "description": "Read an attached Android device's logcat dump over adb, optionally substring-filtered, with bounded scan and return",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "filter": {
    "description": "Substring a returned line must contain",
    "type": "string"
   },
   "max_lines": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "serial": {
    "description": "Device serial; omit only when exactly one device is attached",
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
   "class": "observe",
   "provider": "android"
  }
 }
}
```
