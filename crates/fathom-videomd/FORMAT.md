# VIDEO.md — the estate profile (`videomd/1`)

A VIDEO.md package is the estate's standard breakdown of one reference
video: where the shots are, what each shot shows, and **how each shot
was made** — filmed, generated, or coded — with a confidence, the
runner-up, and who decided. It is the front end of the reference
pipeline: video is reference only, and the animation-grammar atlas,
reference-frame intake and per-clip event mining all consume these
facts instead of re-deriving them per surface.

The format is adapted clean-room from rea-video's VIDEO.md
(Apache-2.0; JuneYaooo/rea-video — the tool that breaks a video down
shot by shot and classifies each shot's provenance). The upstream
format's spec of record lives with the videomd project; this document
defines the **estate profile**: the subset and extensions the fleet
reads and writes. No upstream code is used; the emitter, reader,
validator and classifier in this crate are original. Where the
profile diverges from upstream, the divergence is listed at the end.

## Package layout

```
<package>/
  VIDEO.md            the card (front matter) + overview and map (body)
  video/
    timeline.md       the spine: one line per shot
    scenes.md         optional: scene spans for long videos
    shots/<NN>.md     one file per shot (NN = zero-padded index)
    transcript.vtt    optional: speech track
    ...               topic files (content, cast, sound, rhythm, ...)
```

Layers, cheapest first: **L0** the card (a few hundred tokens);
**L1** the overview + map in the `VIDEO.md` body; **L2** the topic
files, with the timeline as the spine; **L3** one shot file; **L4**
raw data and media (frames, stems, packaging) listed in the map.

Every file opens with YAML front matter carrying `videomd: 1`, a
`part`, and (except the card itself) a `tokens` estimate of the body
(rough by design: ~4 ASCII chars per token). A key ending in `~` in a
timeline line marks an **inferred** value; keys without it are seen
on screen or measured directly. That distinction — seen vs inferred —
is the format's core discipline and must never be blurred.

## The card (L0)

Front matter of `VIDEO.md`, keys in this order:

| Key | Meaning |
|---|---|
| `videomd` | Format id: always `1` in this profile (the key is the format name upstream; the value is the version) |
| `name` | Package slug: lowercase, digits, single hyphens, ≤ 64 chars |
| `description` | One line, ≤ 1000 chars: what the video is, then how it was made |
| `source.file` | Source file name as recorded at breakdown time |
| `source.sha256` | SHA-256 of the source, lowercase hex, when measured |
| `source.duration` | Duration in seconds |
| `source.size` | `<width>x<height>` |
| `source.fps` | Frames per second |
| `source.aspect` | Aspect as written, e.g. `16:9` |
| `shots` | Number of shots |
| `scenes` | Number of scenes, when a scenes file exists |
| `tracks.transcript` | Package-relative transcript path, when present |
| `lang` | Language tag of the breakdown |
| `made_mix` | Map of provenance label → share of total duration; sums to ~1 |
| `confidence` | Overall confidence in the breakdown, `[0, 1]` |
| `readers` | Who has read the video: any of `tools`, `model`, `agent`, `human` |
| `open_questions` | Count of open questions in the overview |
| `generator.name` / `generator.version` | The producing tool |

The body holds the verdict, what the video is about, the narrative
line, the remake summary, real assets to obtain, open questions, and
the **map**: a fenced ` ```videomd-map ` block with one line per
file, `path | ~tokens | what is in it · when to read it` (`-` for an
unmeasured token count). Bodies are carried verbatim by the reader;
the map is parsed out for consumers.

## The timeline (L2 spine)

`video/timeline.md` front matter: `videomd`, `part: timeline`,
`shots`, `tokens`. The body holds a legend and a fenced
` ```videomd-timeline ` block, one line per shot:

```
#07 12.3-15.8 | story hook, the promise | seen hands open a matte-black box | act calm, deliberate | camera push_in | transition dissolve 0.4s | overlay subtitle, styled_text | made~ live_action 92% · runner-up ai_video 5% | material~ photo | remake reshoot | flag to_confirm
```

Grammar: `#<index> <start>-<end>` (seconds, 1 decimal), then
`key value` segments joined by ` | `, keys in this fixed order,
absent keys omitted:

`story` (narrative role) · `seen` (what is on screen) · `act`
(performance) · `camera` (camera move id, always present) ·
`transition` (transition in: an id from the transition taxonomy,
plus ` <d>s` when its duration ≥ 0.1 s; a plain cut is written as
the key's absence) · `overlay` (overlay kind ids, comma-joined) ·
`made~` (inferred: `<label> <pct>%`, optionally
` · runner-up <label> <pct>%`) · `material~` (inferred material
origin) · `remake` (remake route) · `flag` (comma-joined flag ids:
`user_correction`, `low_confidence`, `to_confirm`, `disputed`).

Values never contain `|` or newlines; producers normalise with
`sanitize_timeline_value` (whitespace collapsed, `|` → `/`) and the
emitter refuses anything else by name. Values are capped at 160
chars. Timeline times are the lossy spine (1 decimal, whole
percents); the shot file carries full precision.

## Scenes (optional)

`video/scenes.md` front matter: `videomd`, `part: scenes`, `scenes`,
`tokens`. Body: a fenced ` ```videomd-scenes ` block, one line per
scene: `#S01 0.000-30.500 | shots 1-5 | story ...`. When scenes
exist they must cover every shot exactly once, in order.

## The shot file (L3)

`video/shots/<NN>.md` front matter, keys in this order:

| Key | Meaning |
|---|---|
| `videomd`, `part: shot`, `shot` | Format, part, 1-based index |
| `time` | `[start, end]` in seconds, millisecond precision |
| `camera` | Camera move id |
| `overlays` | Overlay kind ids present |
| `inferred.made` | The decided provenance label |
| `inferred.p` | Confidence, `(0, 1]` |
| `inferred.alternatives` | Map of runner-up label → probability, strictly descending |
| `inferred.decided_by` | `tools` \| `model` \| `agent` \| `human` |
| `inferred.real_material` | The shot embeds real material a remake must obtain |
| `ai_edits` | Estate extension: AI edits over the base picture (see below) |
| `flags` | Any of `uncertain`, `disputed`, `low_confidence` (derived, see below) |
| `scene` | Scene number, when scenes exist |
| `beats` | `[{time: [t, t], what}]` — moments inside the shot |
| `layers` | Composite layers: `[{id, role: base\|pip, region: [x, y, w, h], seen?}]`, region normalised to the unit square |
| `transition_in` | `{type, time?: [a, b], direction?, via?, mode?}` |
| `keyframes` | `[[time, role], ...]` — role ids below |
| `frames` | `{sheet?, first?, last?}` image paths |
| `tokens` | Token estimate of the body |

The body opens with `# Shot <NN> · <a>–<b>s · <verdict>` and then
carries what is visible, the inference and its basis, and remake
prompts, in the producer's words; the reader carries it verbatim.

**Low confidence is derived, never stored as fact:** a shot is
low-confidence when `p < 0.6` and the decider is not a human. The
flag is written for readers' convenience; on read it is accepted and
recomputed, and the validator cross-checks it. The same derivation
produces the timeline flags from the shot's classification.

## Provenance classification

Every shot gets exactly **one base label** — how its moving picture
was produced:

| Label | Headline class | Meaning |
|---|---|---|
| `live_action` | filmed | Camera footage shot for this video |
| `film_footage` | filmed | Film/TV footage cut in |
| `ai_video` | generated | AI-generated video |
| `avatar` | generated | A portrait driven to speak by audio |
| `code_render` | coded | Code/template render (MG, text, UI, charts, cards) |
| `cg_3d` | rendered | 3D render |
| `anim_2d` | rendered | 2D animation (incl. Live2D) |
| `stop_motion` | rendered | Stop-motion |
| `screen_capture` | captured | Screen recording / screenshot |
| `still_motion` | still | One still image with pan/zoom |
| `static_hold` | still | A held frame |

Mixed provenance is expressed **per shot, never per file**, and
without splitting the base label:

- A shot whose base is live action but which carries AI edits lists
  them in `ai_edits`: `face_swap`, `lip_sync`, `restyle`,
  `outfit_change`, `keying`, `object_edit`, `beauty_filter`.
- A composite picture (picture-in-picture over a base) is expressed
  with `layers`; each layer is part of the same shot's record.
- A package is mixed when its shots differ; `made_mix` is the
  duration-weighted aggregate and the validator recomputes it from
  the timeline and refuses disagreement by name.

### The deterministic classifier

`classify::classify_shot` maps measured per-shot signals to a
classification. Rules fire in order (temporal facts first, then
captured/flat content, then texture):

1. Frozen ≥ 98% and near-zero frame diff → `static_hold` (0.97).
2. Screen content detected → `screen_capture` (0.90).
3. Rigid pan/zoom fit of one still, residual ≤ 0.02, with motion →
   `still_motion` (0.93).
4. Flat card area ≥ 60% with rendered texture → `code_render` (0.88).
5. Talking head with audio-driven lips → `avatar` (0.85).
6. Drawn texture ≥ 0.7 → **undecided** (`anim_2d`, `cg_3d`, plus
   `stop_motion` when frames are held): no pixel test exists.
7. Rendered texture ≥ 0.75, clearly above photographic →
   `cg_3d` (0.80).
8. Photographic texture ≥ 0.7: at 24/25 fps → **undecided**
   (`live_action`, `film_footage` — pixels cannot tell who shot
   camera footage); with temporal artifacts ≥ 0.6 → `ai_video`
   (0.62); otherwise `live_action` (0.85).
9. Temporal artifacts ≥ 0.7 with some photographic evidence →
   `ai_video` (0.66).
10. Otherwise **undecided** (`live_action`, `ai_video`, `cg_3d`).

Undecided is a first-class outcome, not a failure: it names the
candidate set and the reason, and an image reader (model, agent,
human) makes the call, recorded with its own `decided_by`. The
validator refuses a package where `tools` decided `anim_2d`,
`stop_motion` or `film_footage` — the deterministic layer may not
claim what it cannot measure.

## Transition and keyframe taxonomies

Transitions: `jump_cut`, `fade_through`, `dissolve`, `wipe`,
`flash`, `slide`, `whip`, `zoom`, `spin`, `glitch`, plus extensions
outside the core taxonomy: `x-blur`, `x-shake`, `x-effect`,
`x-mg_transition`, `x-morph`, `x-match`. A plain cut is absence.

Keyframe roles: `first`, `last`, `move_start`, `move_end`,
`extreme`, `enter`, `exit`, `framing`, `expression`,
`transition_mid`, `light`, `beat`, `missed`, `change`.

## Validation

`validate_package` reports every problem as a named
`ValidationKind`, deterministically ordered, never stopping at the
first: slug and description bounds; probability ranges; sha256
shape; shot-count agreement (card vs timeline vs shot files);
contiguous 1-based indices; contiguous, non-overlapping shot times
within the source duration (0.05 s tolerance); made-mix agreement
with the timeline per label (±0.01) and sum ~1; alternative
arithmetic (strictly descending, no repeats, no self, sum with
confidence ≤ 1); the deterministic-decision rule; timeline ↔
shot-file agreement on time, camera, overlays, label, percent,
flags and transition; beats/keyframes/transition spans inside
their shot; layer regions inside the unit square; scene coverage;
map entries naming files the package contains, with the timeline
always listed.

## Consumer interface

- `read_package` / `write_package` / `read_package_validated` —
  whole packages. Reads are size-bounded per file and refuse
  oversize by name.
- `Package.timeline` — the spine for measurement consumers.
- `ShotDetail.beats` / `keyframes` / `transition_in` / `layers` —
  the event material per-clip event mining consumes.
- `Package::summary_json` — card + per-shot facts as JSON for
  consumers that do not read markdown (grammar atlas ingestion).
- `classify::classify_shot` — the pure signal→classification
  function; signal producers (frame sampling in fathom-video) own
  the measurements.

## Divergences from upstream

- **English ids on the timeline.** Upstream writes localised words
  for transitions, camera and flags; the estate profile writes the
  spec ids (`jump_cut`, `to_confirm`, ...) so the spine is
  machine-readable without a locale table.
- **`ai_edits` in shot front matter.** Upstream describes AI edits
  in prose (report and `look` topic); the estate profile makes them
  structured data, because mixed provenance must be checkable.
- **Percent precision.** The timeline carries whole percents by
  design (a lossy spine); full precision lives in the shot file,
  and the validator allows the 1-point rounding between them.
- **Strictness.** The reader refuses unknown front-matter keys and
  the validator refuses made-mix disagreement: upstream's checker
  is advisory, the estate's gate is not, because downstream
  measurement consumes these files unattended.
