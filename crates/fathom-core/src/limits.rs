//! Named resource bounds (SPEC §8).
//!
//! Every costly operation checks its bound before it starts. A
//! bound hit is a `resource_constraint` error or a reported
//! truncation in the evidence — never an unbounded retry.

/// Addresses answered by one per-address Ghidra query (mirrors the
/// export script's ADDRESS_QUERY_MAX).
pub const ADDRESS_QUERY_COUNT_MAX: usize = 32;

/// Long edge, in pixels, of the animation-technique census's
/// analysis decode (anim-census lane, 2026-12-03): feature stages
/// run on gray8 frames scaled so neither axis exceeds this.
pub const ANIM_ANALYSIS_EDGE: u32 = 224;

/// Default span, in seconds, the animation census analyzes when
/// the caller does not bound it with `max_seconds`.
pub const ANIM_DEFAULT_SECONDS: u64 = 90;

/// Frames the animation census's primary decode pass reads per
/// run; a longer span is a stated truncation in the artefact,
/// never a silent one.
pub const ANIM_FRAMES_MAX: usize = 3_600;

/// Canonical bytes of one retained archive census document
/// (readers SPEC §2.5).
pub const ARCHIVE_EXPORT_BYTES_MAX: usize = 33_554_432;

/// Default bytes in one archive target for the seek-based
/// readers (readers SPEC §2.2): the RPA acceptance fixture
/// is over 1 GiB, past the whole-file bound below. A run
/// may declare a larger bound (see
/// [`resolve_archive_target_bytes_max`]); with no
/// declaration this default applies exactly.
pub const ARCHIVE_TARGET_BYTES_MAX: u64 = 4_294_967_296;

/// Hard ceiling for a declared archive-target bound. The
/// hash behind the bound streams in 64 KiB buffers, so
/// this is a work bound, not a memory bound: 4x the
/// default (the same ratio as the intake sandbox-memory
/// ceiling over its default), admitting the corpus's
/// largest RPA target (5,986,310,493 B) with headroom,
/// and well under the streaming pak reader's 64 GiB
/// precedent (`PAK_TARGET_BYTES_MAX`). A target over the
/// ceiling needs a different reader shape, not a bigger
/// cap.
pub const ARCHIVE_TARGET_BYTES_MAX_CEILING: u64 = 17_179_869_184;

/// Environment variable naming a declared archive-target
/// bound (decimal bytes): the declaration route for the
/// archive readers that honour one.
pub const ARCHIVE_TARGET_BYTES_ENV: &str = "FATHOM_ARCHIVE_TARGET_BYTES_MAX";

/// Validate one declared archive-target bound: zero and
/// over-ceiling declarations are refused, naming the
/// ceiling.
pub fn validate_archive_target_bytes_max(value: u64) -> Result<u64, String> {
    if value == 0 {
        return Err("archive target bytes declaration is zero".to_string());
    }
    if value > ARCHIVE_TARGET_BYTES_MAX_CEILING {
        return Err(format!(
            "archive target bytes declaration {value} exceeds ceiling {ARCHIVE_TARGET_BYTES_MAX_CEILING}"
        ));
    }
    Ok(value)
}

/// Parse a textual archive-target declaration (decimal
/// bytes); non-numeric input fails closed.
pub fn parse_archive_target_bytes_max(raw: &str) -> Result<u64, String> {
    let value: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("archive target bytes declaration {raw:?} is not a byte count"))?;
    validate_archive_target_bytes_max(value)
}

/// Resolve the effective archive-target bound from an
/// optional declared value, as (bound, source) with
/// source "declared" or "default". No declaration yields
/// exactly [`ARCHIVE_TARGET_BYTES_MAX`].
pub fn resolve_archive_target_bytes_max(
    declared: Option<u64>,
) -> Result<(u64, &'static str), String> {
    match declared {
        Some(value) => Ok((validate_archive_target_bytes_max(value)?, "declared")),
        None => Ok((ARCHIVE_TARGET_BYTES_MAX, "default")),
    }
}

/// Resolve the effective archive-target bound from the
/// environment declaration route
/// ([`ARCHIVE_TARGET_BYTES_ENV`]).
pub fn archive_target_bytes_max_from_env() -> Result<(u64, &'static str), String> {
    match std::env::var(ARCHIVE_TARGET_BYTES_ENV) {
        Ok(raw) => Ok((parse_archive_target_bytes_max(&raw)?, "declared")),
        Err(std::env::VarError::NotPresent) => Ok((ARCHIVE_TARGET_BYTES_MAX, "default")),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("archive target bytes declaration is not unicode".to_string())
        }
    }
}

/// Entries retained from one ASAR archive listing.
pub const ASAR_ENTRIES_MAX: usize = 100_000;

/// Atoms retained from one BEAM module's atom table (S6).
pub const BEAM_ATOMS_MAX: usize = 20_000;

/// Function-table rows (exports, locals, imports, lambdas)
/// retained from one BEAM module (S6).
pub const BEAM_FUNCTIONS_MAX: usize = 20_000;

/// Serialized bytes of one behaviour-check ledger document
/// (D-1097 behaviour-check stage).
pub const BEHAVIOUR_BYTES_MAX: usize = 1_048_576;

/// Canonical bytes of one behaviour obligation's claim or
/// observed facts object (D-1097).
pub const BEHAVIOUR_CLAIM_BYTES_MAX: usize = 16_384;

/// Characters of one per-obligation evaluation diagnostic
/// (D-1097).
pub const BEHAVIOUR_DIAGNOSTIC_CHARS_MAX: usize = 512;

/// Obligations in one behaviour-check ledger (D-1097).
pub const BEHAVIOUR_OBLIGATIONS_MAX: usize = 256;

/// Characters of one obligation's open reason (D-1097).
pub const BEHAVIOUR_REASON_CHARS_MAX: usize = 512;

/// Bytes in one byte-search pattern, wildcards included.
pub const BYTE_PATTERN_BYTES_MAX: usize = 64;

/// Patterns in one byte search (mirrors BYTE_PATTERN_MAX).
pub const BYTE_PATTERN_COUNT_MAX: usize = 32;

/// Art-mesh keyforms censused in one Cubism moc3
/// (game-extract lane, G3 geometry extension).
pub const CUBISM_ART_MESH_KEYFORMS_MAX: usize = 1_000_000;

/// Drawables censused in one Cubism moc3 (game-extract lane).
pub const CUBISM_DRAWABLES_MAX: usize = 100_000;

/// Drawable clipping-mask indices censused in one Cubism
/// moc3 (game-extract lane, G3 geometry extension).
pub const CUBISM_DRAWABLE_MASKS_MAX: usize = 33_554_432;

/// Draw-order groups censused in one Cubism moc3
/// (game-extract lane, G3 draw-order extension).
pub const CUBISM_DRAW_ORDER_GROUPS_MAX: usize = 100_000;

/// Draw-order group objects censused in one Cubism moc3
/// (game-extract lane, G3 draw-order extension).
pub const CUBISM_DRAW_ORDER_GROUP_OBJECTS_MAX: usize = 1_000_000;

/// Bytes per ID slot in a moc3 string table (format fact: IDs
/// are NUL-padded 64-byte records).
pub const CUBISM_ID_SLOT_BYTES: usize = 64;

/// Keyform position values (f32) censused in one Cubism
/// moc3 (game-extract lane, G3 geometry extension).
pub const CUBISM_KEYFORM_POSITIONS_MAX: usize = 33_554_432;

/// Parameters censused in one Cubism moc3 (game-extract lane).
pub const CUBISM_PARAMETERS_MAX: usize = 100_000;

/// Parts censused in one Cubism moc3 (game-extract lane).
pub const CUBISM_PARTS_MAX: usize = 100_000;

/// Position indices censused in one Cubism moc3
/// (game-extract lane, G3 geometry extension).
pub const CUBISM_POSITION_INDICES_MAX: usize = 33_554_432;

/// UV values (f32) censused in one Cubism moc3
/// (game-extract lane, G3 geometry extension).
pub const CUBISM_UV_VALUES_MAX: usize = 33_554_432;

/// AnimationClips one `recover_cubism_models` call converts
/// (Cubism-recovery rung); clips past the bound are recorded
/// as REVIEW, never silently dropped.
pub const CUBISM_RECOVER_CLIPS_MAX: usize = 100_000;

/// Bytes of one loose companion JSON (model3 / physics3 /
/// motion3 / cdi3 …) the recovery rung reads.
pub const CUBISM_RECOVER_JSON_BYTES_MAX: u64 = 67_108_864;

/// Models one `recover_cubism_models` call recovers.
pub const CUBISM_RECOVER_MODELS_MAX: usize = 10_000;

/// Total bytes one `recover_cubism_models` call writes.
pub const CUBISM_RECOVER_OUTPUT_BYTES_MAX: u64 = 17_179_869_184;

/// Frames in one AnimationClip's streamed curve data.
pub const CUBISM_RECOVER_STREAM_FRAMES_MAX: usize = 1_000_000;

/// Depth of one model's GameObject hierarchy walk.
pub const CUBISM_RECOVER_TREE_DEPTH_MAX: usize = 64;

/// GameObjects in one model's hierarchy walk.
pub const CUBISM_RECOVER_TREE_NODES_MAX: usize = 200_000;

/// Directory depth the loose-model walk descends.
pub const CUBISM_RECOVER_WALK_DEPTH_MAX: usize = 8;

/// Central-directory entries one zip ingest reads.
pub const CUBISM_RECOVER_ZIP_ENTRIES_MAX: usize = 1_000_000;
/// Hops walked from one function in a call-graph neighborhood or
/// an API call-chain search.
pub const CALL_GRAPH_DEPTH_MAX: usize = 8;

/// Functions decompiled by one batch (mirrors DECOMPILE_BATCH_MAX).
pub const DECOMPILE_BATCH_COUNT_MAX: usize = 8;

/// Bytes of decompiled output retained per function dossier.
pub const DECOMPILE_BYTES_MAX: usize = 1_048_576;

/// Bytes decoded by one read-only disassembly request (mirrors
/// DISASSEMBLE_BYTES_MAX).
pub const DISASSEMBLE_BYTES_MAX: usize = 4_096;

/// Files inventoried under one directory target.
pub const FILE_COUNT_MAX: usize = 100_000;

/// Functions examined by one multi-function field-usage query
/// (each is its own Ghidra run).
pub const FIELD_USAGE_FUNCTION_COUNT_MAX: usize = 4;

/// Functions retained from one program inventory.
pub const FUNCTION_COUNT_MAX: usize = 5_000;

/// Wall-clock bound for one Ghidra provider run that performs a
/// Directory depth descended by one game-tree census.
pub const GAME_WALK_DEPTH_MAX: usize = 24;

/// Files inventoried by one game-tree census.
pub const GAME_WALK_FILES_MAX: usize = 200_000;

/// Files decoded by one Godot texture decode run
/// (`decode_godot_textures`).
pub const GODOT_TEXTURE_FILES_MAX: usize = 100_000;

/// Bytes in one Godot texture container read by the
/// texture decoder. The measured corpus's largest `.ctex`
/// is under 1 MiB; the bound admits large VRAM textures
/// from other titles while keeping one file's read and
/// decode work finite.
pub const GODOT_TEXTURE_BYTES_MAX: u64 = 268_435_456;

/// Pixels in one decoded Godot texture (Godot's own
/// `MAX_PIXELS`, 16384^2). Decode work is proportional
/// to pixels, so this bound is also the per-file time
/// bound.
pub const GODOT_TEXTURE_PIXELS_MAX: u64 = 268_435_456;

/// Files transcoded by one Godot audio transcode run
/// (`transcode_godot_audio`).
pub const GODOT_AUDIO_FILES_MAX: usize = 100_000;

/// Bytes in one Godot audio wrapper read by the audio
/// transcoder; also the bound on one packed payload
/// inside it.
pub const GODOT_AUDIO_BYTES_MAX: u64 = 268_435_456;

/// Samples per channel one QOA stream may declare or
/// decode to in the audio transcoder. Decode work is
/// proportional to samples, so this bound is also the
/// per-file time bound.
pub const GODOT_AUDIO_SAMPLES_MAX: u64 = 1_073_741_824;

/// Total bytes one game-archive extraction may write.
/// Raised from 4 GiB when the corpus produced a pak whose
/// SHA-1-verified index declares 9,866,322,647 B
/// uncompressed (Bitch_Out); per-entry declared-size
/// checks remain the integrity discipline; the constant
/// remains a hard per-run write bound.
pub const GAME_EXTRACT_BYTES_MAX: u64 = 12_884_901_888;

/// Bound on a `.utoc` file read into memory for the IoStore
/// chunk parse: a TOC carries ~114 bytes per chunk across
/// its sections, so this bound still admits millions of
/// chunks while keeping the parse a bounded memory event.
pub const IOSTORE_TOC_BYTES_MAX: u64 = 1_073_741_824;

/// Largest DMX target the Source census will open. DMX
/// model sources and SFM sessions are text or compact
/// binary element graphs; the largest real file in the
/// oracle corpus is under 5 MB, and this bound admits
/// session files two hundred times that size while keeping
/// the parse a bounded memory event.
pub const DMX_TARGET_BYTES_MAX: u64 = 1_073_741_824;

/// Largest pak target the Unreal reader will open. The
/// pak reader streams bounded ranges (footer, SHA-1-
/// verified index, per-entry spans) and never
/// materialises the target, so its bound is set for
/// real shipped titles rather than the shared archive
/// bound: the corpus's largest pak is 7.9 GB.
pub const PAK_TARGET_BYTES_MAX: u64 = 68_719_476_736;

/// Largest string the uasset census accepts in one
/// FString (names in real packages are short paths and
/// identifiers).
pub const UASSET_NAME_BYTES_MAX: u32 = 1_024;

/// Largest name table the uasset census will walk.
pub const UASSET_NAMES_MAX: u64 = 65_536;

/// Largest export map the uasset census will walk.
pub const UASSET_EXPORTS_MAX: u64 = 100_000;

/// Largest import map the uasset census will walk.
pub const UASSET_IMPORTS_MAX: u64 = 100_000;

/// Rows of any one map the uasset census lists in its
/// findings; totals are always reported in full.
pub const UASSET_LISTED_MAX: usize = 4_096;

/// Largest chunk count the GameMaker census will walk.
pub const GM_CHUNKS_MAX: usize = 4_096;

/// Largest entry count accepted from one GameMaker
/// chunk's count + offset table.
pub const GM_ENTRIES_MAX: u64 = 1_000_000;

/// Largest single string the GameMaker census reads.
pub const GM_STRING_BYTES_MAX: u32 = 65_536;

/// Largest STRG table the GameMaker census lists.
pub const GM_STRINGS_MAX: u64 = 100_000;

/// Largest SHDR chunk body the GameMaker shader walker
/// will materialise.
pub const GM_SHDR_BYTES_MAX: u64 = 268_435_456;

/// Largest single shader source text the GameMaker
/// shader walker reads (shader sources run larger than
/// the census string bound).
pub const GM_SHADER_SOURCE_BYTES_MAX: u32 = 4_194_304;

/// Largest compiled-blob count carved from one
/// GameMaker shader entry.
pub const GM_SHADER_BLOBS_MAX: usize = 64;

/// Largest entry count the XP3 census will walk.
pub const XP3_ENTRIES_MAX: usize = 100_000;

/// Largest index (stored or inflated) the XP3 reader
/// will materialise.
pub const XP3_INDEX_BYTES_MAX: u64 = 268_435_456;

/// Largest segment count accepted for one XP3 entry.
pub const XP3_SEGMENTS_MAX: usize = 1_024;

/// Largest VPK directory tree the Source census will
/// materialise.
pub const SOURCE_TREE_BYTES_MAX: u64 = 268_435_456;

/// Largest entry count the Source census will walk in
/// one VPK.
pub const SOURCE_ENTRIES_MAX: usize = 100_000;

/// Largest bone count the MDL census will walk.
pub const SOURCE_BONES_MAX: usize = 4_096;

/// Largest count for any one MDL section array (meshes,
/// flexes, sequences, and peers).
pub const SOURCE_SECTIONS_MAX: usize = 100_000;

/// Seconds one Crowbar X decompile invocation may run
/// before the process group is killed (Lane B wrap,
/// carried at the 2026-12-04 canonical landing).
pub const SOURCE_DECOMPILE_TIMEOUT_SECS: u64 = 300;

/// Files one decompile run may deposit before the set is
/// refused as a runaway (Lane B wrap, carried 2026-12-04).
pub const SOURCE_OUTPUT_FILES_MAX: usize = 4_096;

/// Largest single MDL (or companion) file the Source
/// tools will read whole.
pub const MDL_BYTES_MAX: u64 = 268_435_456;

/// Largest stored AIN scenario the System4 census will
/// read into memory.
pub const SYSTEM4_AIN_BYTES_MAX: u64 = 268_435_456;

/// Largest inflated AIN stream the System4 census will
/// materialise.
pub const SYSTEM4_AIN_INFLATED_MAX: u64 = 536_870_912;

/// Largest AFA index region the System4 census will
/// profile in memory.
pub const SYSTEM4_AFA_INDEX_MAX: u64 = 67_108_864;

/// Largest inflated AFA entry stream the System4 census
/// will materialise from one index.
pub const SYSTEM4_AFA_INFLATED_MAX: u64 = 536_870_912;

/// Largest EX data-table file the System4 census will
/// read into memory.
pub const SYSTEM4_EX_BYTES_MAX: u64 = 268_435_456;

/// Largest inflated EX table the System4 census will
/// materialise from one DATA payload.
pub const SYSTEM4_EX_INFLATED_MAX: u64 = 536_870_912;

/// Largest stored (still-scrambled) EX DATA payload the
/// streaming AFA container path holds in memory at once;
/// a carved pair declaring more is counted failed by name
/// (streaming bundle lane, 2026-12-07).
pub const SYSTEM4_EX_PAYLOAD_BYTES_MAX: usize = 268_435_456;

/// Largest value count the System4 EX grammar walk will
/// follow in one table.
pub const SYSTEM4_EX_VALUES_MAX: usize = 100_000_000;

/// Deepest nesting the System4 EX grammar walk will
/// follow (type-4 tables, type-5 lists, and type-6
/// sub-table groups).
pub const SYSTEM4_EX_DEPTH_MAX: usize = 256;

/// Largest MSG string count the System4 AIN walk will
/// follow.
pub const SYSTEM4_MSG_STRINGS_MAX: usize = 10_000_000;

/// Largest section count the System4 AIN census will
/// report.
pub const SYSTEM4_SECTIONS_MAX: usize = 64;

/// Largest file count the audio census will process in
/// one tree.
pub const AUDIO_FILES_MAX: usize = 100_000;

/// Bytes of file head the audio census reads for header
/// parsing (MP3 frame/Xing search and MP4 box search
/// need the most room).
pub const AUDIO_HEAD_BYTES_MAX: u64 = 1_048_576;

/// Largest single file `analyze_audio_file` will
/// read whole for measurement (audio-RE lane, D-989).
pub const AUDIO_ANALYZE_BYTES_MAX: u64 = 268_435_456;

/// Windowed segments in one `analyze_audio_file`
/// spectral summary.
pub const AUDIO_ANALYZE_SEGMENTS_MAX: usize = 8;

/// Silence runs one `analyze_audio_file` call reports.
pub const AUDIO_SILENCE_RUNS_MAX: usize = 1_024;

/// Largest ACB cue sheet the CRI readers will load
/// whole (ACBs are cue metadata plus, for memory
/// banks, the wave archive; corpus specimens are
/// under 8 MiB).
pub const CRI_ACB_BYTES_MAX: u64 = 536_870_912;

/// Largest USM container the CRI USM readers will
/// load whole (the ZZZ corpus maximum observed is
/// 154,292,224 bytes; the bound is the ACB bound).
pub const CRI_USM_BYTES_MAX: u64 = 536_870_912;

/// Files in one USM tree census (the ZZZ corpus
/// holds 2,221; the bound leaves headroom for
/// larger installs).
pub const CRI_USM_FILES_MAX: usize = 16_384;

/// Entries in one AFS2 wave archive.
pub const CRI_AFS2_ENTRIES_MAX: usize = 100_000;

/// Columns in one @UTF table (the vgmstream cap).
pub const CRI_UTF_COLUMNS_MAX: usize = 256;

/// Rows in one @UTF table (the vgmstream cap).
pub const CRI_UTF_ROWS_MAX: usize = 128_000;

/// Schema bytes in one @UTF table (the vgmstream cap).
pub const CRI_UTF_SCHEMA_BYTES_MAX: usize = 32_768;

/// String-section bytes in one @UTF table (the
/// vgmstream cap).
pub const CRI_UTF_STRINGS_BYTES_MAX: usize = 524_288;

/// Banks in one FSB5 container file (a Unity
/// `.resource` concatenates banks; the corpus maximum
/// observed is in the dozens).
pub const FSB5_BANKS_MAX: usize = 4_096;

/// Bytes in one FSB5 subsound name from the name table.
pub const FSB5_NAME_BYTES_MAX: usize = 1_024;

/// Subsound headers parsed in one FSB5 bank.
pub const FSB5_SUBSOUNDS_MAX: usize = 10_000;

/// Hits one AOB scan returns at most; past the cap the
/// scan stops and reports the truncation in its evidence.
pub const MEMSCAN_AOB_HITS_MAX: usize = 100_000;

/// Bytes per chunk when reading target memory: large enough
/// to amortise the syscall, small enough to bound scratch.
pub const MEMSCAN_CHUNK_BYTES: usize = 1_048_576;

/// Hits one scan session holds at most; past the cap the
/// first scan truncates and reports it, never silently.
pub const MEMSCAN_HITS_MAX: usize = 1_000_000;

/// Bytes in one AOB pattern at most.
pub const MEMSCAN_PATTERN_BYTES_MAX: usize = 256;

/// Bytes in one mapped region a scan will read; a larger
/// region is skipped and counted, not read unbounded.
pub const MEMSCAN_REGION_BYTES_MAX: u64 = 1_073_741_824;

/// Pairs one `scan_results` page returns at most.
pub const MEMSCAN_RESULTS_PAGE_MAX: usize = 10_000;

/// Edges one pointermap snapshot records at most; past
/// the cap the snapshot truncates and reports it, never
/// silently (lane L2).
pub const POINTERMAP_EDGES_MAX: usize = 4_000_000;

/// Offsets one pointer chain carries at most; also the
/// ceiling on the pointer_scan max_depth argument.
pub const POINTER_CHAIN_OFFSETS_MAX: usize = 16;

/// Chains one pointer_scan returns at most; past the
/// cap the result truncates and reports it.
pub const POINTER_SCAN_CHAINS_MAX: usize = 100_000;

/// Ceiling on the pointer_scan max_offset argument.
pub const POINTER_SCAN_OFFSET_LIMIT: u64 = 16_777_216;

/// Grace a seat-harness dispose grants a target between
/// TERM and KILL, milliseconds.
pub const SEAT_DISPOSE_GRACE_MS: u64 = 2_000;

/// Arguments one seat launch carries at most.
pub const SEAT_LAUNCH_ARGS_MAX: usize = 64;

/// Environment pairs one seat launch carries at most.
pub const SEAT_LAUNCH_ENV_PAIRS_MAX: usize = 32;

/// Settle window after a seat launch spawns, milliseconds:
/// a target that exits inside it never receives a handle.
pub const SEAT_LAUNCH_SETTLE_MS: u64 = 150;

/// Harness ledger records one seat_status listing returns
/// at most.
pub const SEAT_SESSIONS_LIST_MAX: usize = 256;

/// Default seat-handle time-to-live, seconds.
pub const SEAT_TTL_SECS_DEFAULT: u64 = 3_600;

/// Longest seat-handle time-to-live a launch may ask
/// for, seconds (one day).
pub const SEAT_TTL_SECS_MAX: u64 = 86_400;

/// Shortest seat-handle time-to-live a launch may ask
/// for, seconds.
pub const SEAT_TTL_SECS_MIN: u64 = 5;

/// Entries one session-table section carries at most.
pub const SESSION_TABLE_ENTRIES_MAX: usize = 10_000;

/// Bytes one session-table artefact occupies at most.
pub const SESSION_TABLE_BYTES_MAX: usize = 67_108_864;

/// Patches one patch script carries at most (lane L6); a
/// larger script is refused at parse, never truncated.
pub const PATCH_SITES_MAX: usize = 256;

/// Bytes one patch site's expect/write pair carries at
/// most (lane L6).
pub const PATCH_BYTES_MAX: usize = 4_096;

/// Bytes of script text one patch_check / patch_apply
/// call accepts at most (lane L6).
pub const PATCH_SCRIPT_BYTES_MAX: usize = 1_048_576;
/// Snapshots one watchpoint census stores at most; past
/// the cap the census keeps counting and reports the
/// truncation, never silently.
pub const WATCH_HITS_STORED_MAX: usize = 4_096;

/// Stack bytes captured per watchpoint hit (from RSP).
pub const WATCH_STACK_SNAPSHOT_BYTES: usize = 64;

/// Threads one watch target may present at attach; a
/// larger thread census refuses rather than attaching
/// unbounded.
pub const WATCH_THREADS_MAX: usize = 512;

/// Bytes one dissection window spans at most; a structure
/// larger than this is dissected in named pieces, never
/// read unbounded (lane L3).
pub const DISSECT_SIZE_MAX: u64 = 1_048_576;

/// Fields one dissected structure carries at most.
pub const DISSECT_FIELDS_MAX: usize = 4_096;

/// Instances one dissect_compare call reads at most.
pub const DISSECT_INSTANCES_MAX: usize = 16;

/// Bytes one collector protocol frame carries at most,
/// either direction; a larger frame is refused, never
/// allocated (lane L5; mirrors the collector's own cap).
pub const MONO_RESPONSE_BYTES_MAX: usize = 67_108_864;

/// Characters one mono class name argument carries at
/// most; longer names are refused before they reach the
/// collector (lane L5).
pub const MONO_CLASS_NAME_MAX: usize = 512;

/// Attempts mono_attach makes to reach the collector
/// before refusing: the runtime inside a fresh target
/// needs a moment to come up after the preload (lane L5).
pub const MONO_ATTACH_ATTEMPTS: usize = 20;

/// Rows read from one protected-bundle manifest.
pub const MPAB_MANIFEST_ROWS_MAX: usize = 10_000;

/// Aligned 16-byte blocks of one MPAB1 body scanned for
/// repeats (the ECB indicator); the scan covers the
/// first blocks and says when it stopped short.
pub const MPAB_REPEAT_SCAN_BLOCKS_MAX: usize = 1_048_576;

/// Largest protected-bundle sidecar (manifest, crypto
/// metadata, scene list) the MPAB reader reads whole.
pub const MPAB_SIDECAR_BYTES_MAX: u64 = 1_048_576;

/// Largest single RPG Maker MV encrypted file the MV
/// audio extractor will read whole.
pub const MV_FILE_BYTES_MAX: u64 = 268_435_456;

/// Encrypted audio files in one RPG Maker MV tree.
pub const MV_FILES_MAX: usize = 100_000;

/// Largest System.json the RPG Maker MV/MZ media lanes
/// will read whole (the encryption flags and the key
/// live there; the key is consumed in memory only).
pub const MV_SYSTEM_JSON_BYTES_MAX: u64 = 16_777_216;

/// Wall-clock bound for one external `vgmstream-cli`
/// decode, seconds.
pub const VGMSTREAM_TIMEOUT_SECS: u64 = 120;

/// Largest node count the FBX census will walk.
pub const FBX_NODES_MAX: usize = 1_000_000;

/// Deepest nesting the FBX census will walk.
pub const FBX_DEPTH_MAX: usize = 64;

/// Largest Detour tile count the navmesh census will walk.
pub const NAVMESH_TILES_MAX: usize = 4_096;

/// Largest glTF file the census will read whole.
pub const GLTF_BYTES_MAX: u64 = 268_435_456;

/// Largest node/mesh count accepted in one glTF
/// census.
pub const GLTF_ITEMS_MAX: usize = 100_000;

/// Largest single dialogue file the census will read.
pub const DIALOGUE_FILE_BYTES_MAX: u64 = 67_108_864;

/// Largest dialogue-file count in one census or dump.
pub const DIALOGUE_FILES_MAX: usize = 4_096;

/// Largest dialogue row count in one dump.
pub const DIALOGUE_ROWS_MAX: usize = 1_000_000;

/// Wall-clock bound for one intake-gate scan (gguf-radar or
/// model_gate.py) over a single artefact, seconds. Both gates
/// are static analysers whose work scales with artefact size;
/// the bound sits far above any measured control run while
/// keeping a wedged gate from holding a call open.
pub const GATE_SCAN_TIMEOUT_SECS: u64 = 300;

/// first import (full auto-analysis of a subject with no imported
/// project yet), seconds. First import of a large debug binary is
/// measured in tens of minutes — a 76 MB Rust debug ELF took
/// 1128 s on primo — far past the repeat-run bound below; the
/// split gives a first import room to finish and populate the
/// cache while repeat runs stay tight. Owner ruling D-241
/// (2026-10-28): "raise the bound, test the heap."
pub const GHIDRA_FIRST_IMPORT_TIMEOUT_SECS: u64 = 1_800;

/// Default wall-clock bound for one Ghidra provider run against
/// an already-imported project (a re-export, not an analysis),
/// seconds.
pub const GHIDRA_TIMEOUT_SECS: u64 = 330;

/// Kernel symbols retained from one GPU code object (S7).
pub const GPU_KERNELS_MAX: usize = 5_000;

/// Listing instructions retained in one function dossier.
pub const INSTRUCTION_COUNT_MAX: usize = 2_000;

/// Rows one paged listing returns at most (`limit` ceiling).
pub const LIST_PAGE_ROWS_MAX: usize = 5_000;

/// Bytes captured from one child-process stream.
pub const OUTPUT_BYTES_MAX: usize = 8_388_608;

/// Ceiling on rows in one paged inventory read. A page is
/// additionally capped by the inventory's own count bound.
pub const PAGE_LIMIT_MAX: usize = 20_000;

/// Declared entries in one Unreal pak index (readers SPEC §2.3).
/// Corpus-sized: the Projekt Melody alpha pak declares 250,024
/// entries (D-695); the bound sits above it with headroom, and a
/// pak past it refuses by name rather than truncating.
pub const PAK_ENTRIES_MAX: usize = 300_000;

/// Entries retained from one Godot PCK archive listing.
pub const PCK_ENTRIES_MAX: usize = 100_000;

/// Bytes captured from one `capture_process` stream.
pub const PROCESS_OUTPUT_BYTES_MAX: usize = 1_048_576;

/// Default wall-clock bound for one `capture_process` run, seconds.
pub const PROCESS_TIMEOUT_SECS: u64 = 60;

/// Serialized bytes of one reconstruction proof, stored or
/// inline (SPEC §4.1.9).
pub const PROOF_BYTES_MAX: usize = 1_048_576;

/// Claims in one reconstruction proof (SPEC §4.1.9).
pub const PROOF_CLAIMS_MAX: usize = 256;

/// Characters of one per-claim verification diagnostic
/// (SPEC §4.1.9).
pub const PROOF_DIAGNOSTIC_CHARS_MAX: usize = 512;

/// Evidence references bound to one claim (SPEC §4.1.9).
pub const PROOF_EVIDENCE_PER_CLAIM_MAX: usize = 32;

/// Proofs stored for one subject; a build past the cap is
/// refused, never a silent eviction (SPEC §4.1.9).
pub const PROOF_PER_SUBJECT_MAX: usize = 64;

/// Canonical bytes of one claim's statement facts (SPEC §4.1.9).
pub const PROOF_STATEMENT_BYTES_MAX: usize = 16_384;

/// Code objects retained from one .pyc code tree (S5).
pub const PYC_CODE_OBJECTS_MAX: usize = 5_000;

/// String constants censused per code object in a .pyc (S5).
pub const PYC_STRING_CONSTS_MAX: usize = 256;

/// Values the bounded .pyc marshal reader may construct (S5).
pub const PYC_VALUES_MAX: usize = 1_000_000;

/// Entries retained from one PyInstaller TOC (S5).
pub const PYINSTALLER_ENTRIES_MAX: usize = 100_000;

/// Module rows retained from one PyInstaller PYZ archive (S5).
pub const PYZ_MODULES_MAX: usize = 100_000;

/// Bytes in one free-text query argument (names, type strings,
/// prototypes, search terms, numbers).
pub const QUERY_TEXT_BYTES_MAX: usize = 512;

/// Decoded segment rows in one Ren'Py RPA index (readers SPEC §2.3).
pub const RPA_ENTRIES_MAX: usize = 100_000;

/// Entries in one RGSS archive.
pub const RGSS_ENTRIES_MAX: usize = 100_000;

/// Bytes in one RGSS entry name.
pub const RGSS_NAME_BYTES_MAX: u32 = 4_096;

/// Decompressed bytes of one Ren'Py RPA pickle index
/// (readers SPEC §2.3).
pub const RPA_INDEX_BYTES_MAX: usize = 33_554_432;

/// Values the restricted RPA pickle reader may construct
/// (readers SPEC §5.4).
pub const RPA_PICKLE_NODES_MAX: usize = 2_000_000;

/// Decompressed bytes of one Ren'Py rpyc slot.
pub const RPYC_SLOT_BYTES_MAX: usize = 33_554_432;

/// Opcodes the restricted rpyc pickle interpreter may
/// execute (and, scaled, values its census may walk).
pub const RPYC_PICKLE_NODES_MAX: usize = 2_000_000;

/// Bytes of one rpyc target file.
pub const RPYC_FILE_BYTES_MAX: u64 = 67_108_864;

/// rpyc files one directory target may hold.
pub const RPYC_FILES_MAX: usize = 10_000;

/// Spec documents (`fathom-spec/1`) are read whole; the
/// cap keeps a hostile or corrupt record from becoming an
/// unbounded allocation.
pub const SPEC_DOCUMENT_BYTES_MAX: u64 = 33_554_432;

/// Evidence pointers one statement may carry. A claim cites
/// a handful of records, never an archive.
pub const SPEC_EVIDENCE_POINTERS_MAX: usize = 16;

/// Statements in one spec document. A behaviour unit is
/// stated in tens of claims; thousands means the unit is
/// not a unit.
pub const SPEC_STATEMENTS_MAX: usize = 4_096;

/// Rows in one spec data table (aligned with the Cubism
/// census bounds the tables derive from).
pub const SPEC_TABLE_ROWS_MAX: usize = 100_000;

/// Unknowns in one spec document. Each names its closing
/// probe; the cap keeps the gap list a list, not a dump.
pub const SPEC_UNKNOWNS_MAX: usize = 256;

/// Violations one validation verdict itemises. Past the
/// cap the spec is invalid either way; the verdict says
/// what it found first.
pub const SPEC_VIOLATIONS_MAX: usize = 256;

/// Checks one spec diff reports (the corpus harness shape
/// is ~113; the cap is headroom, not a target).
pub const SPEC_CHECKS_MAX: usize = 4_096;

/// Strings retained from one program inventory.
pub const STRING_COUNT_MAX: usize = 5_000;

/// Symbols retained from one program inventory.
pub const SYMBOL_COUNT_MAX: usize = 20_000;

/// Bytes in one analysis target (hashed and read by providers).
pub const TARGET_BYTES_MAX: u64 = 536_870_912;

/// Largest Texture2D width or height the extractor
/// accepts from a payload prefix (game-extract lane).
pub const TEXTURE_DIMENSION_MAX: i32 = 65_536;

/// Uncompressed bytes of one UnityFS data block the
/// streaming bundle reader decodes into memory at a time
/// (streaming bundle lane, 2026-12-07); a block declaring
/// more is refused by name. Writer blocks in the corpus
/// run to 128 KiB; the bound is headroom, not a target.
pub const UNITY_BLOCK_BYTES_MAX: u32 = 268_435_456;

/// Decompressed bytes of one UnityFS blocks-info blob
/// (readers SPEC §2.3).
pub const UNITY_BLOCKS_INFO_BYTES_MAX: usize = 16_777_216;

/// Bytes in one UnityFS bundle target for the seek-based
/// bundle readers (streaming bundle lane, 2026-12-07):
/// the subject hash streams in fixed chunks and the parse
/// seeks, so the bound follows the PAK seek-reader
/// precedent instead of the whole-file archive bound that
/// refused every bundle over 4 GiB.
pub const UNITY_BUNDLE_TARGET_BYTES_MAX: u64 = 68_719_476_736;

/// Total payload bytes one `extract_unity_bundle` call writes
/// (game-extract lane); entries past the bound are recorded as
/// skipped, never silently dropped.
pub const UNITY_EXTRACT_BYTES_MAX: u64 = 4_294_967_296;

/// Moc3 payloads carved from one MonoBehaviour's raw bytes
/// (game-extract lane).
pub const UNITY_EXTRACT_CARVES_MAX: usize = 256;

/// File identifiers (externals) retained per SerializedFile
/// by the MonoBehaviour census walk (BQ-2); script-type rows
/// share the bound on the same walk.
pub const UNITY_EXTERNALS_MAX: usize = 100_000;

/// Candidate files one `census_unity_monobehaviours` call
/// examines under its target directory (BQ-2); files past
/// the bound are reported, never silently dropped.
pub const UNITY_MB_FILES_MAX: usize = 4_096;

/// Object payload rows the MonoBehaviour census retains
/// per SerializedFile (BQ-2) — far above the shared
/// UNITY_OBJECTS_MAX record cap, because a census that
/// stops at the record cap is a floor, not a census; the
/// corpus's largest file declares 642,185 objects. Rows
/// past the bound are reported via the truncation flag.
pub const UNITY_MB_OBJECTS_MAX: usize = 4_000_000;

/// Object payload rows the Unity payload extraction walk
/// (`extract_unity_payloads`) retains per SerializedFile
/// (exhibitionist follow-on rung, 2026-12-08) — the payload
/// walk's own bound, lifted from the shared
/// UNITY_OBJECTS_MAX record cap to the MonoBehaviour census
/// walk's existing bound above, because the arm classes
/// (Transform / SkinnedMeshRenderer / MonoBehaviour) sit
/// past the 100,000-row window in real files (the
/// 1,411,424-object resources.assets of record retained
/// zero of them at the old cap). Rows past the bound are
/// reported via the summary's truncation flag and a note
/// in the extraction manifest, never silently dropped; a
/// requested window of zero or past this bound is refused
/// by name (`checked_payload_row_window` in the payload
/// walk), never silently clamped.
pub const UNITY_PAYLOAD_OBJECTS_MAX: usize = 4_000_000;

/// Bytes the payload walk's arm-class documents
/// (GameObject / Transform / RectTransform /
/// SkinnedMeshRenderer documents and Mesh skin sidecars)
/// may write under their own budget, separate from
/// UNITY_EXTRACT_BYTES_MAX (exhibitionist follow-on rung,
/// 2026-12-08). The arm documents are the rig layer the
/// pipeline consumes first; at the shared budget the
/// texture PNG + mesh OBJ legs consumed all 4 GiB before
/// a single arm document emitted (85,013 skipped_budget
/// in the run of record, every GameObject document
/// skipped). Sized from that run's measured arm
/// population: 526 skin sidecars alone wrote
/// 3,084,161,463 bytes of the file's 895-sidecar
/// population, and its GameObject + Transform documents
/// are ~0.5 GiB of small JSON — 16 GiB covers the measured
/// population with headroom while remaining a hard bound;
/// arm writes past it are recorded skipped_budget by
/// class, never silently dropped.
pub const UNITY_ARM_EXTRACT_BYTES_MAX: u64 = 17_179_869_184;

/// Media objects (AudioClip / AnimationClip / Texture2D)
/// retained in one `census_unity_media_objects` record;
/// totals stay exact past the cap and the retained-row
/// count is reported beside them (harvest commission
/// ③, 2026-12-05).
pub const UNITY_MEDIA_OBJECTS_MAX: usize = 100_000;

/// DXBC programs one `resolve_unity_shaders` call
/// decompiles; carved programs past the bound are
/// recorded as skipped_cap with the census facts intact,
/// never silently dropped (shader resolution rung,
/// 2026-12-20). Sized from the first title of record:
/// Maji_Iki 0.551 carries 518 D3D11 programs across 66
/// shaders; the bound leaves an order of magnitude of
/// headroom for larger titles while keeping one call's
/// external-decompiler work bounded.
pub const UNITY_SHADER_PROGRAMS_MAX: usize = 8_192;

/// Shader objects (class 48) one `census_unity_shaders` or
/// `extract_unity_shaders` call retains per SerializedFile
/// (shader census rung, 2026-12-20): totals stay exact
/// past the cap, in the media-census convention.
pub const UNITY_SHADER_OBJECTS_MAX: usize = 100_000;

/// Parsed-form properties one Shader payload's walk
/// retains (shader census rung, 2026-12-20); a payload
/// declaring more is refused by name, never truncated
/// silently.
pub const UNITY_SHADER_PROPS_MAX: usize = 4_096;

/// Bytes of one aligned string in a Shader parsed-form
/// walk (shader census rung, 2026-12-20).
pub const UNITY_SHADER_STRING_BYTES_MAX: usize = 65_536;

/// Program-marker occurrences (bytecode magics and DXBC
/// fourccs) retained per Shader payload (shader census
/// rung, 2026-12-20); counts past the bound are reported
/// via the record's truncation flag.
pub const UNITY_SHADER_MARKERS_MAX: usize = 4_096;

/// Token-stream instructions one DXBC SHEX/SHDR census
/// walk counts (shader bytecode rung, 2026-12-20).
pub const DXBC_TOKENS_MAX: usize = 1_000_000;

/// Instructions one SPIR-V census walk counts (shader
/// bytecode rung, 2026-12-20).
pub const SPIRV_INSTRUCTIONS_MAX: usize = 1_000_000;

/// Files one `disassemble_shader_bytecode` call examines
/// under a directory target (shader bytecode rung,
/// 2026-12-20).
pub const SHADER_BYTECODE_FILES_MAX: usize = 4_096;

/// Directory depth one `census_unity_monobehaviours` call
/// descends under its target directory (BQ-2).
pub const UNITY_MB_WALK_DEPTH_MAX: usize = 6;

/// Bytes of one SerializedFile metadata prefix (the header
/// through the externals table — everything before the
/// data offset) the streaming parse holds in memory
/// (streaming bundle lane, 2026-12-07); a file whose data
/// offset lies past the bound is refused by name.
pub const UNITY_METADATA_BYTES_MAX: u64 = 536_870_912;

/// Bytes of one bundle node the census paths materialise
/// whole (streaming bundle lane, 2026-12-07); a larger
/// node is served by range reads over the streaming
/// reader and only its metadata prefix is held.
pub const UNITY_NODE_BYTES_MAX: u64 = 268_435_456;

/// Directory nodes in one UnityFS bundle (readers SPEC §2.3).
pub const UNITY_NODES_MAX: usize = 100_000;

/// Object rows retained per SerializedFile; counts stay exact
/// past the cap (readers SPEC §2.3).
pub const UNITY_OBJECTS_MAX: usize = 100_000;

/// Type records retained per SerializedFile (readers SPEC §2.3).
pub const UNITY_TYPES_MAX: usize = 100_000;

/// Fetched media bytes for one video ingest (YouTube-RE
/// SPEC §11); checked at pre-flight against format
/// estimates, refused before download.
pub const VIDEO_BYTES_MAX: u64 = 8_589_934_592;

/// Chapter records retained per video ingest (YouTube-RE §11).
pub const VIDEO_CHAPTERS_MAX: usize = 256;

/// Bytes of one crystallization draft document (YouTube-RE
/// §11); named at Y1 though the drafting tool is Y5.
pub const VIDEO_DRAFT_BYTES_MAX: usize = 262_144;

/// Video duration admitted to ingest, seconds (YouTube-RE
/// §11); longer is refused at pre-flight.
pub const VIDEO_DURATION_SECS_MAX: u64 = 3_600;

/// Wall clock for one fetch child — media, captions, and
/// info (YouTube-RE §11).
pub const VIDEO_FETCH_TIMEOUT_SECS: u64 = 900;

/// Bytes of one retained frame PNG (YouTube-RE §11); also
/// the per-frame return bound in reads.
pub const VIDEO_FRAME_BYTES_MAX: usize = 8_388_608;

/// Minimum uniform-grid frame sampling interval, seconds
/// (YouTube-RE §11); the grid leg raises it to fit
/// `VIDEO_FRAMES_MAX`.
pub const VIDEO_FRAME_GRID_SECS: u64 = 2;

/// Frames retained per video ingest, both sampling legs
/// together (YouTube-RE §11).
pub const VIDEO_FRAMES_MAX: usize = 512;

/// Serialized bytes of one video guide document
/// (YouTube-RE §11).
pub const VIDEO_GUIDE_BYTES_MAX: usize = 1_048_576;

/// Steps (including gap and conflict records) in one video
/// guide (YouTube-RE §11).
pub const VIDEO_GUIDE_STEPS_MAX: usize = 256;

/// Total guide/spec revision cycles in one run before the
/// `bound_hit` stop record (YouTube-RE §11).
pub const VIDEO_ITERATIONS_MAX: u64 = 6;

/// Captured bytes of one `--dump-single-json` metadata
/// document (YouTube-RE §11, added at the D-184 corpus run:
/// real metadata for caption-rich videos exceeds the
/// generic OUTPUT_BYTES_MAX capture cap — the document
/// enumerates every caption track in every language).
pub const VIDEO_METADATA_BYTES_MAX: usize = 33_554_432;

/// `consult_phaedrus` rounds per guide/spec document
/// (YouTube-RE §11); named at Y1 though the loop is Y3.
pub const VIDEO_RESEARCH_ROUNDS_MAX: u64 = 3;

/// Unknowns consulted (and candidates filed) in one
/// research round (YouTube-RE §11).
pub const VIDEO_RESEARCH_UNKNOWNS_PER_ROUND_MAX: usize = 8;

/// Serialized bytes of one clean-room spec document
/// (YouTube-RE §11); named at Y1 though the tool is Y4.
pub const VIDEO_SPEC_BYTES_MAX: usize = 1_048_576;

/// Characters of one quoted fragment inside a clean-room
/// spec's requirements (YouTube-RE §11).
pub const VIDEO_SPEC_CODE_SPAN_CHARS_MAX: usize = 512;

/// Sections in one clean-room spec version (YouTube-RE §11).
pub const VIDEO_SPEC_SECTIONS_MAX: usize = 128;

/// Retained versions of one clean-room spec (YouTube-RE
/// §11); compose past it refuses, never evicts.
pub const VIDEO_SPEC_VERSIONS_MAX: usize = 32;

/// Bytes of one retained caption track, raw form
/// (YouTube-RE §11).
pub const VIDEO_TRANSCRIPT_BYTES_MAX: usize = 4_194_304;

/// Spans retained per video ingest (YouTube-RE §11).
pub const VIDEO_TRANSCRIPT_SPANS_MAX: usize = 20_000;

/// Blocks retained in one Notion page tree (web lane).
pub const WEB_BLOCKS_MAX: usize = 20_000;

/// Chunks followed for one page before the page is recorded
/// as chunk-truncated (web lane).
pub const WEB_CHUNKS_PER_PAGE_MAX: usize = 16;

/// Bytes of one `loadCachedPageChunkV2` document (web lane).
pub const WEB_CHUNK_BYTES_MAX: usize = 16_777_216;

/// Child-page depth walked from the root page (web lane).
pub const WEB_DEPTH_MAX: usize = 8;

/// Wall clock for one web fetch child — page HTML or one
/// chunk (web lane).
pub const WEB_FETCH_TIMEOUT_SECS: u64 = 30;

/// Markdown bytes returned inline by one web extraction;
/// longer renderings are truncated at a char boundary and
/// the digest still covers the complete rendering (web lane).
pub const WEB_MARKDOWN_BYTES_MAX: usize = 524_288;

/// Pages fetched for one Notion tree (web lane).
pub const WEB_PAGES_MAX: usize = 64;

/// Bytes of one public page's HTML bootstrap document
/// (web lane).
pub const WEB_PAGE_HTML_BYTES_MAX: usize = 4_194_304;

/// Bytes of one recorded stand-in response body (web lane).
pub const WEB_STANDIN_BODY_BYTES_MAX: usize = 4_194_304;

/// Entries retained in one stand-in recording (web lane).
pub const WEB_STANDIN_ENTRIES_MAX: usize = 256;

/// Bytes of one stand-in recording file (web lane).
pub const WEB_STANDIN_FILE_BYTES_MAX: usize = 33_554_432;

/// Bytes of one request read by the stand-in replay server,
/// header block plus declared body (web lane).
pub const WEB_STANDIN_REQUEST_BYTES_MAX: usize = 1_048_576;

/// Requests recorded in one stand-in recording pass (web lane).
pub const WEB_STANDIN_REQUESTS_MAX: usize = 64;

/// Entries retained from one ZIP archive listing (archive
/// reader rung, TOOLING-GAP-MSD-1).
pub const ZIP_ENTRIES_MAX: usize = 100_000;

/// Largest ZIP target the archive reader will open. The
/// reader is seek-based and streams entry data (it never
/// materialises the target), so the bound is set for real
/// shipped wrappers: the microSD corpus's largest zip is
/// 21.8 GiB, past the shared archive bound.
pub const ZIP_TARGET_BYTES_MAX: u64 = 68_719_476_736;

/// Entries retained from one RAR archive listing (archive
/// reader rung, TOOLING-GAP-MSD-1 RAR container+stored
/// fill, 2026-12-07).
pub const RAR_ENTRIES_MAX: usize = 100_000;

/// Largest RAR target the archive reader will open. The
/// reader is seek-based and streams stored entry data (it
/// never materialises the target), so the bound matches
/// the ZIP rung's: a refusal bound for real shipped
/// wrappers, not a memory bound.
pub const RAR_TARGET_BYTES_MAX: u64 = 68_719_476_736;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_default_bound_is_exactly_four_gib() {
        let (bound, source) = resolve_archive_target_bytes_max(None).unwrap();
        assert_eq!(bound, 4_294_967_296);
        assert_eq!(source, "default");
    }

    #[test]
    fn validation_declared_bound_applies() {
        // chapter9.rpa's size, the specimen of record.
        let (bound, source) = resolve_archive_target_bytes_max(Some(5_986_310_493)).unwrap();
        assert_eq!(bound, 5_986_310_493);
        assert_eq!(source, "declared");
    }

    #[test]
    fn validation_parse_accepts_decimal_bytes() {
        assert_eq!(
            parse_archive_target_bytes_max("8589934592").unwrap(),
            8_589_934_592
        );
        assert_eq!(
            parse_archive_target_bytes_max(" 17179869184 ").unwrap(),
            ARCHIVE_TARGET_BYTES_MAX_CEILING
        );
    }

    #[test]
    fn adversarial_zero_declaration_refused() {
        assert!(resolve_archive_target_bytes_max(Some(0)).is_err());
        assert!(parse_archive_target_bytes_max("0").is_err());
    }

    #[test]
    fn adversarial_over_ceiling_declaration_refused() {
        let error = resolve_archive_target_bytes_max(Some(ARCHIVE_TARGET_BYTES_MAX_CEILING + 1))
            .unwrap_err();
        assert!(error.contains("exceeds ceiling"), "{error}");
    }

    #[test]
    fn adversarial_non_numeric_declaration_refused() {
        assert!(parse_archive_target_bytes_max("six-gib").is_err());
        assert!(parse_archive_target_bytes_max("").is_err());
        assert!(parse_archive_target_bytes_max("-1").is_err());
    }
}
