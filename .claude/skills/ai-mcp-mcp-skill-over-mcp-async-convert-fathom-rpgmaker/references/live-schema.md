# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## convert_mv_android

```json
{
 "name": "convert_mv_android",
 "description": "Convert an RPG Maker MV holding to a booting Android build: Cordova wrap with the audio tree transformed (.rpgmvo replaced by the .rpgmvm tree from transcode_mv_audio), debug APK build, install and cold boot on a seat-confined AVD (muted, -no-audio), the title-to-first-screen tap path with foreground checkpoints that fail the run loudly, and logcat swept for 'Failed to load: audio'. android-run-report.json is written into the seat (output_dir); the seat also holds the work tree, logs, screenshots, and AVD home",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "appid": {
    "description": "Optional Cordova application id (default ai.qompass.c12convert)",
    "type": "string"
   },
   "gradle_dist": {
    "description": "Optional Gradle distribution directory (its bin/ leads PATH; primo's system gradle is a broken shim)",
    "type": "string"
   },
   "output_dir": {
    "description": "The seat directory, under a configured target root",
    "type": "string"
   },
   "rpgmvm_dir": {
    "description": "The rpgmvm/ tree from transcode_mv_audio, under a configured target root",
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "output_dir",
   "rpgmvm_dir",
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
   "provider": "rpgmaker"
  }
 }
}
```

## convert_mv_desktop

```json
{
 "name": "convert_mv_desktop",
 "description": "Convert an RPG Maker MV holding (www/ layout) to a runnable Linux build: the NW.js runtime of the holding's own generation (version read from its lib/libnw.so; the tarball is fetched once, cached, and its SHA-256 recorded), the payload copied beside it, and the cure-set applied to the copies only (the exec bit on nw; the PT_GNU_STACK execute flag cleared on libnode.so, which modern glibc otherwise refuses to dlopen). Writes build-manifest.json. The holding is never modified or executed in place; root-layout MZ holdings are refused",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "cache_dir": {
    "description": "Optional runtime-tarball cache directory under a configured target root; default is an mv-convert-cache sibling of output_dir",
    "type": "string"
   },
   "nw_version": {
    "description": "Optional NW.js version override (X.Y.Z); default is the version read from the holding's lib/libnw.so",
    "type": "string"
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
   "class": "execute",
   "provider": "rpgmaker"
  }
 }
}
```

## transcode_mv_audio

```json
{
 "name": "transcode_mv_audio",
 "description": "Transcode an MV holding's encrypted audio tree for the Android route: every audio/**/*.rpgmvo under the target www/ tree is decrypted with the holding's own System.json key (held in memory only, never recorded), verified as OGG, transcoded to M4A/AAC with ffmpeg, and re-encrypted to .rpgmvm. transcode-manifest.json carries per-file SHA-256s and durations; a deterministic sampled audit (round-trip byte-identity, duration drift <= 0.15 s) must pass with every cue transcoded, or the tool fails",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "bitrate": {
    "description": "Optional AAC bitrate (default 128k)",
    "type": "string"
   },
   "output_dir": {
    "description": "Output directory under a configured target root",
    "type": "string"
   },
   "sample_audit": {
    "description": "Optional audit sample size (default 12)",
    "minimum": 0,
    "type": "integer"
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
   "class": "execute",
   "provider": "rpgmaker"
  }
 }
}
```

## verify_mv_desktop

```json
{
 "name": "verify_mv_desktop",
 "description": "Verify a converted MV desktop build against the vendor build: both run under Xvfb, muted, and title and first-map screenshots are captured twice per build and pixel-compared (ImageMagick AE at 5% fuzz, minima over the capture pairs; PASS is title AE <= 0.1% and first-map AE <= 0.5% of pixels). Writes verify-report.json and fails on a FAIL verdict. Executes copies of the holding's payload, under the named-exception discipline of the C-12 probe",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "app_dir": {
    "description": "The converted app directory (the runtime/app tree from convert_mv_desktop), under a configured target root",
    "type": "string"
   },
   "build_dir": {
    "description": "The converted runtime directory (the runtime/ tree from convert_mv_desktop), under a configured target root",
    "type": "string"
   },
   "display": {
    "description": "Optional X display for Xvfb (default :98)",
    "type": "string"
   },
   "newgame_x": {
    "description": "Optional root-coordinate X of the New Game click (default 640, the 816x624 canvas centred in the 1280x800 display)",
    "type": "integer"
   },
   "newgame_y": {
    "description": "Optional root-coordinate Y of the New Game click (default 463)",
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
   "app_dir",
   "build_dir",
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
   "class": "execute",
   "provider": "rpgmaker"
  }
 }
}
```
