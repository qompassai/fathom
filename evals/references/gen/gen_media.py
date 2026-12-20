#!/usr/bin/env python3
"""Media-pack fixtures (MEDIA lane): a deterministic synthetic motion MP4,
a seeded retained video-ingest store, a seeded retained animation census,
and a seeded Danbooru quarantine (screen records + capture record).

Usage: gen_media.py <files_root>

The MP4 is produced by the host ffmpeg (lavfi geq: a white 24x24 box moving
+60 px/s over a dark field, 128x96, 10 fps, 3 s, no audio). Every other
payload is a pure function of the MP4 bytes: all digests (video-ingest
document_digest, anim-census document_digest, capture record_digest) are
computed here with the servers' own rules:
  - video-ingest: sha256 of canonical JSON (sorted keys, compact) of the
    document with `document_digest` removed (proof::video_ingest_digest);
  - anim-census: sha256 of serde_json::to_string of the document with
    `document_digest` removed (anim::census_digest; serde_json maps are
    key-sorted in this build, compact separators);
  - capture record: sha256 of canonical JSON with `record_digest` removed
    (capture::record_digest).
The seeded ingest's subject.path is the RELATIVE name "media-clip.mp4":
load_ingest hashes that path relative to the server process working
directory, which the eval runner sets to the sandbox work dir; evals stage
the media there via setup_files. The seeded census is a hand-authored
fathom-anim-census/1 artefact in the exact shape census_animation_techniques
retains (its unit-test sample shape), digest-bound as above.
"""
import hashlib, json, struct, subprocess, sys, zlib
from pathlib import Path

root = Path(sys.argv[1])

FFMPEG_FILTER = (
    r"geq=lum_expr=if(between(X\,10+60*T\,34+60*T)*between(Y\,30\,54)\,255\,16)"
    r":cb_expr=128:cr_expr=128,format=yuv420p"
)


def make_clip(path: Path) -> bytes:
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i",
         "nullsrc=s=128x96:r=10:d=3", "-vf", FFMPEG_FILTER,
         "-c:v", "libx264", "-preset", "ultrafast", "-crf", "12", "-an",
         str(path)],
        check=True)
    return path.read_bytes()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def png_2x2() -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    raw = b"\x00" + bytes([255, 0, 0, 0, 255, 0]) + b"\x00" + bytes([0, 0, 255, 255, 255, 255])
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


# ------------------------------------------------------------------ clip
clip_dir = root / "media-motion-mp4"; clip_dir.mkdir(parents=True, exist_ok=True)
clip_bytes = make_clip(clip_dir / "clip.mp4")
clip_sha = sha256_hex(clip_bytes)
clip_size = len(clip_bytes)
frame_png = png_2x2()
frame_sha = sha256_hex(frame_png)

# ------------------------------------------------------- seeded ingest
ingest_id = "vi_" + sha256_hex(f"media-fixture|{clip_sha}".encode())[:16]
subject_key = clip_sha[:32]
doc = {
    "components": {
        "audio": None,
        "captions": [{
            "deduplicated": False, "kind": "manual", "language": "en",
            "of_record": True, "raw_span_count": 2,
            "sha256": sha256_hex(b"media fixture caption track"),
            "track_id": "manual-en",
        }],
        "info_json_sha256": sha256_hex(b"{}"),
        "media": {"sha256": clip_sha, "size_bytes": clip_size},
    },
    "coverage": {"examined": 4, "exhaustive": True, "total": 4},
    "ingest_id": ingest_id,
    "inventories": {
        "chapters": [],
        "chapters_total": 0,
        "chapters_truncated": False,
        "coverage_gaps": [{
            "end_ms": 30000, "gap_key": "gap_0001",
            "reason": "no transcript spans and no scene-change frames in this window",
            "start_ms": 26000,
        }],
        "coverage_gaps_total": 1,
        "demonstration_events": [
            {"end_ms": 1500, "event_key": "de_0001", "frame_keys": ["f_0001"],
             "rule": "span_cluster_frame_change", "span_keys": ["sp_0001"],
             "start_ms": 0},
            {"end_ms": 21500, "event_key": "de_0002", "frame_keys": ["f_0002"],
             "rule": "span_cluster_frame_change", "span_keys": ["sp_0002"],
             "start_ms": 20000},
        ],
        "demonstration_events_total": 2,
        "frames": [
            {"bytes": len(frame_png), "frame_key": "f_0001", "height": 2,
             "sha256": frame_sha, "source": "scene", "timestamp_ms": 100,
             "width": 2},
            {"bytes": len(frame_png), "frame_key": "f_0002", "height": 2,
             "sha256": frame_sha, "source": "scene", "timestamp_ms": 20100,
             "width": 2},
        ],
        "frames_total": 2,
        "frames_truncated": False,
        "metadata": {
            "duration_secs": 30, "title": "Media Fixture Video",
            "video_id": "mediafixture1",
        },
        "transcript_disagreements": [],
        "transcript_disagreements_total": 0,
        "transcript_spans": [
            {"end_ms": 1500, "language": "en", "span_key": "sp_0001",
             "start_ms": 0, "text": "Click the red button now",
             "track_id": "manual-en", "track_kind": "manual"},
            {"end_ms": 21500, "language": "en", "span_key": "sp_0002",
             "start_ms": 20000, "text": "Watch how the lever moves",
             "track_id": "manual-en", "track_kind": "manual"},
        ],
        "transcript_spans_total": 2,
        "transcript_spans_truncated": False,
    },
    "producer": {
        "catalog_digest": "media-fixture", "ffmpeg_version": "fixture",
        "fetcher": "yt-dlp", "fetcher_version": "fixture",
        "server": "fathom", "source_revision": "fixture", "version": "0.9.9",
    },
    "provenance": {
        "estimated_bytes": clip_size, "format_ids": ["fixture"],
        "format_selection": "fixture",
        "retrieved_at": "2026-12-19T00:00:00Z",
        "url": "https://www.youtube.com/watch?v=mediafixture1",
        "video_id": "mediafixture1",
    },
    "status": "complete",
    "subject": {"path": "media-clip.mp4", "sha256": clip_sha,
                "size_bytes": clip_size},
    "unknowns": [],
    "version": 1,
}
doc["document_digest"] = sha256_hex(canonical(doc).encode())

ing_dir = root / "media-video-ingest"; ing_dir.mkdir(parents=True, exist_ok=True)
(ing_dir / "clip.mp4").write_bytes(clip_bytes)
(ing_dir / "frame.png").write_bytes(frame_png)
(ing_dir / "ingest.json").write_text(canonical(doc) + "\n")
(ing_dir / "ids.json").write_text(json.dumps(
    {"ingest_id": ingest_id, "subject_key": subject_key,
     "subject_sha256": clip_sha}, indent=2, sort_keys=True) + "\n")

# ------------------------------------------------------- seeded census
census_id = "ac_" + sha256_hex(f"media-fixture-census|{clip_sha}".encode())[:16]
census = {
    "axes": {
        "cadence": {"confidence": 0.8, "evidence": {}, "verdict": "full_rate"},
        "camera": {"confidence": 0.6, "evidence": {"cuts": 0},
                   "verdict": "authored_move"},
        "data_kind": {"confidence": 0.9, "evidence": {},
                      "verdict": "sparse_authored"},
        "face_track": {"confidence": 0.8, "evidence": {},
                       "verdict": "authored_present"},
        "groove": {"confidence": 0.9, "evidence": {"bpm_at_best": 152.0},
                   "verdict": "present"},
        "secondary_motion": {"confidence": 0.8, "evidence": {},
                             "verdict": "physics_like"},
        "shading": {"confidence": 0.65, "evidence": {},
                    "verdict": "toon_banded"},
    },
    "census_id": census_id,
    "format": "fathom-anim-census/1",
    "media": {"duration_s": 21.6, "fps": 60.0, "height": 1280, "width": 720},
    "producer": {"provider": "video", "tool": "census_animation_techniques",
                 "version": "0.9.9"},
    "route_inference": {"verdict": "mmd_class_authored_pipeline"},
    "subject": {"path": "x.mp4", "sha256": clip_sha, "size_bytes": clip_size},
}
census["document_digest"] = sha256_hex(canonical(census).encode())
cen_dir = root / "media-anim-census"; cen_dir.mkdir(parents=True, exist_ok=True)
(cen_dir / f"{census_id}.json").write_text(
    json.dumps(census, indent=2, sort_keys=True) + "\n")
(cen_dir / "ids.json").write_text(json.dumps(
    {"census_id": census_id}, indent=2, sort_keys=True) + "\n")

# ------------------------------------------- seeded danbooru quarantine
capture_id = "dc_" + sha256_hex(f"media-fixture-capture|{clip_sha}".encode())[:16]
record = {
    "captured_at": "2026-12-19T00:00:00Z",
    "capture_id": capture_id,
    "content_label": "general",
    "lane": "general",
    "origin": {"origin_lane": "danbooru-reference", "post_id": 12345,
               "source": "danbooru"},
    "post": {
        "artist": "fixture_artist", "file_ext": "mp4", "height": 96,
        "md5_stated": None, "rating": "s",
        "source_url": "https://danbooru.donmai.us/posts/12345",
        "tag_string": "visor_cap blush fixture_character",
        "tag_string_artist": "fixture_artist",
        "tag_string_character": "fixture_character",
        "tag_string_copyright": "fixture_copyright",
        "tag_string_general": "visor_cap blush",
        "tag_string_meta": "", "width": 128,
    },
    "producer": {"fetcher_program": "curl", "fathom_version": "0.9.9",
                 "tool": "capture_danbooru_media"},
    "quarantine": {
        "exit": "observation records only; media never leaves the quarantine",
        "fence": "no pipe, game tree, dataset, or training path may read captured media",
    },
    "record_type": "danbooru-capture/1",
    "screen": {"path": "screen/screen.json",
               "sha256": sha256_hex(b'{"12345": "CLEARED"}\n'),
               "verdict": "CLEARED"},
    "subject": {"relative_path": "media/clip.mp4", "sha256": clip_sha,
                "size_bytes": clip_size},
    "version": 1,
}
record["record_digest"] = sha256_hex(canonical(record).encode())

q_dir = root / "media-capture" / "danbooru-re"
(q_dir / "media").mkdir(parents=True, exist_ok=True)
(q_dir / "records").mkdir(parents=True, exist_ok=True)
(q_dir / "screen").mkdir(parents=True, exist_ok=True)
(q_dir / "media" / "clip.mp4").write_bytes(clip_bytes)
(q_dir / "records" / f"{capture_id}.json").write_text(canonical(record) + "\n")
(q_dir / "screen" / "screen.json").write_text('{"12345": "CLEARED"}\n')
(q_dir / "screen" / "excluded.json").write_text('{"12346": "EXCLUDED"}\n')
(q_dir / "screen" / "malformed.json").write_text('{"12347": "MAYBE"}\n')
(root / "media-capture" / "ids.json").write_text(json.dumps(
    {"capture_id": capture_id}, indent=2, sort_keys=True) + "\n")
# --------------------------------- tampered variants (adversarial legs)
# Ingest document whose stored digest no longer recomputes (title changed
# after digesting): load_ingest must refuse evidence_integrity_mismatch.
tam_dir = root / "media-video-ingest-tampered"; tam_dir.mkdir(parents=True, exist_ok=True)
tam_doc = json.loads(canonical(doc))
tam_doc["inventories"]["metadata"]["title"] = "Tampered Title"
(tam_dir / "clip.mp4").write_bytes(clip_bytes)
(tam_dir / "frame.png").write_bytes(frame_png)
(tam_dir / "ingest.json").write_text(canonical(tam_doc) + "\n")
(tam_dir / "ids.json").write_text(json.dumps(
    {"ingest_id": ingest_id, "subject_key": subject_key,
     "subject_sha256": clip_sha}, indent=2, sort_keys=True) + "\n")

# Census artefact whose axis verdict changed after digesting.
tam_cen = json.loads(canonical(census))
tam_cen["axes"]["data_kind"]["verdict"] = "dense_estimation"
tc_dir = root / "media-anim-census-tampered"; tc_dir.mkdir(parents=True, exist_ok=True)
(tc_dir / f"{census_id}.json").write_text(
    json.dumps(tam_cen, indent=2, sort_keys=True) + "\n")
(tc_dir / "ids.json").write_text(json.dumps(
    {"census_id": census_id}, indent=2, sort_keys=True) + "\n")

# Capture record whose media bytes were swapped after capture: the media
# file carries the PNG frame bytes while the record binds the MP4 hash.
tq_dir = root / "media-capture-tampered" / "danbooru-re"
(tq_dir / "media").mkdir(parents=True, exist_ok=True)
(tq_dir / "records").mkdir(parents=True, exist_ok=True)
(tq_dir / "screen").mkdir(parents=True, exist_ok=True)
(tq_dir / "media" / "clip.mp4").write_bytes(frame_png)
(tq_dir / "records" / f"{capture_id}.json").write_text(canonical(record) + "\n")
(tq_dir / "screen" / "screen.json").write_text('{"12345": "CLEARED"}\n')
(root / "media-capture-tampered" / "ids.json").write_text(json.dumps(
    {"capture_id": capture_id}, indent=2, sort_keys=True) + "\n")
print("gen_media done")
