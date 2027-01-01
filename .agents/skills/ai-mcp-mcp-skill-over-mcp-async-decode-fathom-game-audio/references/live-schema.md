# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## census_audio_tree

```json
{
 "name": "census_audio_tree",
 "description": "Census the audio files of a game tree (or one file): codec, channels, sample rate, and duration from headers only (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC), with voice/SFX/music categorisation from the game's own path vocabulary. Nothing is decoded or played",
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
   "provider": "audio"
  }
 }
}
```

## analyze_audio_file

```json
{
 "name": "analyze_audio_file",
 "description": "Analyse one audio file: header facts (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC) plus, for WAV PCM, measured peak/RMS/crest/DC offset, a silence map, zero-crossing rate, and a spectral summary from a native FFT — all labelled derived with the method stated. Container magics (FSB5, ACB, HCA) are identified and pointed at their census tools. Nothing is played",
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
   "provider": "audio"
  }
 }
}
```

## census_fsb5_container

```json
{
 "name": "census_fsb5_container",
 "description": "Census one FMOD FSB5 container (a standalone bank or a Unity .resource holding several banks concatenated): per bank and subsound — codec, channels, sample rate, sample count, duration, data offset/size, name-table name, and loop points when the header carries them. Nothing is decoded or played",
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
   "provider": "fmod"
  }
 }
}
```

## decode_fsb5

```json
{
 "name": "decode_fsb5",
 "description": "Decode an FMOD FSB5 container (one or more concatenated              banks) natively into an output directory under a target              root, with a manifest: PCM streams become WAV, Vorbis              streams are reconstructed into standard Ogg Vorbis and              decoded to PCM WAV through the pinned FMOD setup table              (a setup id the table does not carry is refused by              name), and all other codecs are named not_decoded",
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
   "provider": "fmod"
  }
 }
}
```

## extract_fsb5_audio

```json
{
 "name": "extract_fsb5_audio",
 "description": "Extract every subsound stream of an FMOD FSB5 container (one or more concatenated banks) into an output directory under a target root, with a manifest: PCM streams are rewrapped as WAV, other codecs are written raw (FSB Vorbis is not a standalone Ogg), and when vgmstream-cli is allowlisted and installed each raw stream is also offered to it for decode",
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
   "provider": "fmod"
  }
 }
}
```

## census_bink_audio

```json
{
 "name": "census_bink_audio",
 "description": "Census Unreal Engine Bink Audio bulk data (a .ubulk file, a standalone .binka/.ueba, IoStore type-2 chunks, or a tree of them): segment (SEEK) headers, frame-size tables and frame headers give segments, frames, channels, frame sizes and a duration range in samples — in seconds at a caller-supplied sample_rate_hz, since the bulk header carries no sample rate. Nothing is decoded or played",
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
   "sample_rate_hz": {
    "description": "Optional sample rate used only to express the header-derived duration range in seconds",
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
   "provider": "audio"
  }
 }
}
```
