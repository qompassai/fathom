//! Native-binary provider (SPEC §9.1, §9.4).
//!
//! Ghidra 12 runs headless as the analysis engine (the estate
//! pattern from diver's `security.ghidra`); layout and artifact
//! facts are read directly with goblin. IDA is not ported: no
//! license exists on Matt's machines, so claiming it would fake
//! coverage.

#![forbid(unsafe_code)]

pub mod addressables;
pub mod aes;
pub mod akpk;
pub mod akpk_graph;
pub mod animator;
pub mod animator_state_census;
pub mod aotopsy;
pub mod apple;
pub mod archive;
pub mod artifact;
pub mod asset_normalize;
pub mod asset_tree;
pub mod audio;
pub mod audio_re;
pub mod beam;
pub mod bepinex;
pub mod bink;
pub mod blend;
pub mod blob_decrypt;
pub mod blutter;
pub mod cp932;
pub mod cp932_table;
pub mod crypto_construction;
pub mod cubism;
pub mod cubism_recover;
pub mod cubism_write;
pub mod dialogue;
pub mod dispatch;
pub mod dmx;
pub mod dragonbones;
pub mod engine;
pub mod fmod_strings_bank;
pub mod fsb5_decode;
pub mod function_match;
pub mod game;
pub mod gamemaker;
pub mod ghidra;
pub mod glbpack;
pub mod godot;
pub mod godot_audio;
pub mod godot_project;
pub mod godot_save;
pub mod gpu;
pub mod il2cpp;
pub mod il2cpp_crypto;
pub mod il2cpp_layout;
pub mod il2cpp_metadata;
pub mod iostore;
pub mod jadart;
pub mod keyhunt;
pub mod kirikiri;
pub mod kraken;
pub mod layout;
pub mod lzma1;
pub mod maker_events;
pub mod mesh;
pub mod mhy1;
pub mod mhy1_tables;
pub mod mpab;
pub mod mv_census;
pub mod mvconvert;
pub mod mvmz;
pub mod mz_data;
pub mod nwjs;
pub mod pe_exception;
pub mod pgmmv;
pub mod pgmmv_decrypt;
pub mod pgmmv_enc;
pub mod protected_metadata;
pub mod pycensus;
pub mod python;
pub mod renpy;
pub mod resources;
pub mod rig;
pub mod rijndael;
pub mod rpgmaker;
pub mod rpyc;
pub mod sections;
pub mod shader_bytecode;
pub mod skipdata_census;
pub mod source;
pub mod source_decompile;
pub mod source_wrap;
pub mod spec;
pub mod spine;
pub mod spine_grammar;
pub mod spine_skel;
pub mod srd_data;
pub mod srpg_database;
pub mod srpg_studio;
pub mod structinfer;
pub mod swift_demangle;
pub mod system4;
pub mod tauri;
pub mod texture_codec;
pub mod uasset;
pub mod ue_convert;
pub mod ue_cooked;
pub mod ui;
pub mod unity;
pub mod unity_clip_census;
pub mod unity_expand;
pub mod unity_odin;
pub mod unity_payload;
pub mod unity_shader;
pub mod unity_shader_census;
pub mod unreal;
pub mod usd;
pub mod usmap;
pub mod vp9;
pub mod vp9_tables;
pub mod vrm;
pub mod vrm_census;
pub mod web;
pub mod wolf;
pub mod xor_bundle;
pub mod zen_schema;
pub mod zzz_acl;
pub mod zzz_bonedict;
// zzz_probe is a test-only census probe: its contents are
// #[test] functions and their helpers, so in the non-test
// build it only produced unused-import / dead-code warnings.
#[cfg(test)]
mod zzz_probe;

pub use engine::{ghidra_project_root, locate_headless, project_dir_for};

use serde_json::{Value, json};
use std::sync::Arc;

use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, target_schema};

/// The `{target}` schema plus the paging arguments the retained
/// inventory reads accept (SPEC §9.1 read pattern).
fn inventory_schema() -> serde_json::Value {
    json!({
        "type": "object",
        "properties": {
            "limit": {"type": "integer", "minimum": 1,
                "description": "Rows in this page; capped at the inventory's count bound"},
            "offset": {"type": "integer", "minimum": 0,
                "description": "Retained rows to skip before this page"},
            "target": {"type": "string", "description": "Path under a configured target root"},
        },
        "required": ["target"],
        "additionalProperties": false,
    })
}

/// The `{target, ...}` schema: `properties` plus the target path,
/// `required` plus `target`, no additional properties.
fn target_and(properties: Value, required: &[&str]) -> Value {
    let mut merged = properties.as_object().cloned().unwrap_or_default();
    merged.insert(
        "target".into(),
        json!({"type": "string", "description": "Path under a configured target root"}),
    );
    let mut required: Vec<&str> = required.to_vec();
    required.push("target");
    required.sort_unstable();
    json!({
        "type": "object",
        "properties": merged,
        "required": required,
        "additionalProperties": false,
    })
}

/// `properties` plus the `source`/`target` pair of a
/// cross-binary (G3) tool: both are paths under target roots.
fn source_and(properties: Value, required: &[&str]) -> Value {
    let mut merged = properties.as_object().cloned().unwrap_or_default();
    merged.insert(
        "source".into(),
        json!({"type": "string", "description": "Documented binary: path under a configured target root"}),
    );
    merged.insert(
        "target".into(),
        json!({"type": "string", "description": "Path under a configured target root"}),
    );
    let mut required: Vec<&str> = required.to_vec();
    required.push("source");
    required.push("target");
    required.sort_unstable();
    required.dedup();
    json!({
        "type": "object",
        "properties": merged,
        "required": required,
        "additionalProperties": false,
    })
}

/// `properties` plus the paged-listing `offset`/`limit` pair.
fn with_page(properties: Value) -> Value {
    let mut merged = properties.as_object().cloned().unwrap_or_default();
    if let Some(page) = ghidra::query::page_properties().as_object() {
        merged.extend(page.clone());
    }
    Value::Object(merged)
}

/// Register the native provider's tools. Read-core rows that
/// would write are registered not-implemented with their reason.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "add_function_tag",
            ToolClass::Execute,
            "ghidra",
            "Add a tag to a function (Execute; transactional G2 mutation path)",
            target_and(
                json!({"address": {"type": "string"}, "tag": {"type": "string"}}),
                &["address", "tag"],
            ),
        ),
        Arc::new(ghidra::write::add_function_tag),
    );
    registry.register(
        descriptor(
            "add_memory_reference",
            ToolClass::Execute,
            "ghidra",
            "Add a memory reference between two addresses (Execute; transactional G2 mutation path)",
            target_and(
                json!({"from": {"type": "string"}, "to": {"type": "string"}, "type": {"type": "string"}}),
                &["from", "to"],
            ),
        ),
        Arc::new(ghidra::write::add_memory_reference),
    );
    registry.register(
        descriptor(
            "add_struct_field",
            ToolClass::Execute,
            "ghidra",
            "Add a field to a structure (Execute; transactional G2 mutation path)",
            target_and(
                json!({"field": {"type": "string"}, "struct": {"type": "string"}, "type": {"type": "string"}}),
                &["field", "struct", "type"],
            ),
        ),
        Arc::new(ghidra::write::add_struct_field),
    );
    registry.register(
        descriptor(
            "analysis_status",
            ToolClass::Read,
            "ghidra",
            "Whether the cached program is auto-analyzed, and analyzer enablement counts",
            target_schema(),
        ),
        Arc::new(ghidra::program::analysis_status),
    );
    registry.register(
        descriptor(
            "analyze_audio_file",
            ToolClass::Read,
            "audio",
            "Analyse one audio file: header facts (WAV, Ogg Vorbis/Opus, MP3, \
             M4A, FLAC) plus, for WAV PCM, measured peak/RMS/crest/DC offset, \
             a silence map, zero-crossing rate, and a spectral summary from a \
             native FFT — all labelled derived with the method stated. \
             Container magics (FSB5, ACB, HCA) are identified and pointed \
             at their census tools. Nothing is played",
            target_schema(),
        ),
        Arc::new(audio_re::analyze_audio_file),
    );
    registry.register(
        descriptor(
            "analyze_function",
            ToolClass::Read,
            "ghidra",
            "Function dossier: identity, counts, and call-graph size by default; \
             detail \"complete\" adds the listing, bounded decompile, callers, and callees",
            json!({
                "type": "object",
                "properties": {
                    "detail": {"type": "string", "enum": ["complete", "summary"],
                        "description": "View over the retained export; summary is the default"},
                    "function": {"type": "string"},
                    "target": {"type": "string"},
                },
                "required": ["function", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(ghidra::analyze_function),
    );
    registry.register(
        descriptor(
            "apply_data_type",
            ToolClass::Execute,
            "ghidra",
            "Apply a data type at an address (Execute; transactional G2 mutation path)",
            target_and(
                json!({"address": {"type": "string"}, "type": {"type": "string"}}),
                &["address", "type"],
            ),
        ),
        Arc::new(ghidra::write::apply_data_type),
    );
    registry.register(
        descriptor(
            "apply_function_documentation",
            ToolClass::Execute,
            "ghidra",
            "Transfer one documented function's documentation set onto its hash-matched counterpart in the target (Execute; G2 transactional path, G3)",
            source_and(
                json!({"function": {"type": "string"}, "target_function": {"type": "string"}}),
                &["function"],
            ),
        ),
        Arc::new(ghidra::transfer::apply_function_documentation),
    );
    registry.register(
        descriptor(
            "batch_add_function_tags",
            ToolClass::Execute,
            "ghidra",
            "Add tags to functions in one atomic batch (Execute; G2)",
            target_and(
                json!({"entries": {"type": "array", "items": {"type": "object"}}}),
                &["entries"],
            ),
        ),
        Arc::new(ghidra::write::batch_add_function_tags),
    );
    registry.register(
        descriptor(
            "batch_create_labels",
            ToolClass::Execute,
            "ghidra",
            "Create labels in one atomic batch (Execute; G2)",
            target_and(
                json!({"labels": {"type": "array", "items": {"type": "object"}}}),
                &["labels"],
            ),
        ),
        Arc::new(ghidra::write::batch_create_labels),
    );
    registry.register(
        descriptor(
            "batch_delete_labels",
            ToolClass::Execute,
            "ghidra",
            "Delete labels in one atomic batch (Execute; G2)",
            target_and(
                json!({"labels": {"type": "array", "items": {"type": "object"}}}),
                &["labels"],
            ),
        ),
        Arc::new(ghidra::write::batch_delete_labels),
    );
    registry.register(
        descriptor(
            "batch_remove_function_tags",
            ToolClass::Execute,
            "ghidra",
            "Remove function tags in one atomic batch (Execute; G2)",
            target_and(
                json!({"entries": {"type": "array", "items": {"type": "object"}}}),
                &["entries"],
            ),
        ),
        Arc::new(ghidra::write::batch_remove_function_tags),
    );
    registry.register(
        descriptor(
            "batch_set_comments",
            ToolClass::Execute,
            "ghidra",
            "Set comments in one atomic batch (Execute; G2)",
            target_and(
                json!({"comments": {"type": "array", "items": {"type": "object"}}}),
                &["comments"],
            ),
        ),
        Arc::new(ghidra::write::batch_set_comments),
    );
    registry.register(
        descriptor(
            "binary_overview",
            ToolClass::Read,
            "ghidra",
            "Program identity, memory map, and inventory counts",
            target_schema(),
        ),
        Arc::new(ghidra::binary_overview),
    );
    registry.register(
        descriptor(
            "census_addressables",
            ToolClass::Observe,
            "unity",
            "Census a Unity Addressables content catalog (catalog.bin \
             BinaryStorageBuffer version 2, or the Addressables 1.x \
             catalog.json): the address map from every key to its \
             resource locations \u{2014} primary key, internal id, provider, \
             resource type, dependencies, and AssetBundleRequestOptions \
             (bundle name, hash, CRC, size) where the catalog carries \
             them. Only the catalog file is read; no bundle is opened",
            target_schema(),
        ),
        Arc::new(addressables::census_addressables),
    );
    registry.register(
        descriptor(
            "census_apple_target",
            ToolClass::Read,
            "apple",
            "Census an Apple-format target: a Mach-O (fat slices, load-command \
             inventory, code-signature detail, ObjC classes/protocols/methods, \
             Swift 5 types/protocols and demangled Swift symbols), a binary or \
             XML plist, an NSKeyedArchiver archive (object table and projected \
             object graph), a compiled NIB (NIBArchive or keyed-archive \
             encoding), or a compiled asset catalog (.car BOM store: header, \
             key format, facets, appearances, renditions). Mechanism adapted \
             from storytold/craft-anything under the Apache-2.0 election; \
             decoders are fail-closed (ITEM 5)",
            target_schema(),
        ),
        Arc::new(apple::census_apple_target),
    );
    registry.register(
        descriptor(
            "census_audio_tree",
            ToolClass::Observe,
            "audio",
            "Census the audio files of a game tree (or one file): codec, \
             channels, sample rate, and duration from headers only \
             (WAV, Ogg Vorbis/Opus, MP3, M4A, FLAC), with voice/SFX/music \
             categorisation from the game's own path vocabulary. Nothing \
             is decoded or played",
            target_schema(),
        ),
        Arc::new(audio::census_audio_tree),
    );
    registry.register(
        descriptor(
            "census_bink_audio",
            ToolClass::Read,
            "audio",
            "Census Unreal Engine Bink Audio bulk data (a .ubulk file, a \
             standalone .binka/.ueba, IoStore type-2 chunks, or a tree of \
             them): segment (SEEK) headers, frame-size tables and frame \
             headers give segments, frames, channels, frame sizes and a \
             duration range in samples — in seconds at a caller-supplied \
             sample_rate_hz, since the bulk header carries no sample rate. \
             Nothing is decoded or played",
            target_and(
                json!({
                    "sample_rate_hz": {"type": "integer", "minimum": 1, "description": "Optional sample rate used only to express the header-derived duration range in seconds"}
                }),
                &[],
            ),
        ),
        Arc::new(bink::census_bink_audio),
    );
    registry.register(
        descriptor(
            "census_blend_file",
            ToolClass::Execute,
            "blender",
            "Census one mesh file (.blend/.fbx/.gltf/.glb/.obj) through \
             the operator-configured Blender backend, run headless with \
             factory startup and automatic script execution disabled: \
             objects with parents, mesh vertex/polygon counts and shape \
             keys, armature bones, actions. Optional export_gltf writes \
             a GLB into output_dir for re-census by inspect_gltf_model",
            target_and(
                json!({
                    "export_gltf": {"type": "boolean"},
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root (required when export_gltf is set)"}
                }),
                &[],
            ),
        ),
        Arc::new(blend::census_blend_file),
    );
    registry.register(
        descriptor(
            "census_cubism_model",
            ToolClass::Observe,
            "cubism",
            "Live2D Cubism model census over a loose model directory: model3.json \
             file references and EyeBlink/LipSync groups (empty Id lists reported \
             honestly), cdi3 parameters/groups/parts, and the moc3 binary's own \
             census (version, canvas, parts, drawables, parameters)",
            target_schema(),
        ),
        Arc::new(cubism::census_cubism_model),
    );
    registry.register(
        descriptor(
            "recover_cubism_models",
            ToolClass::Observe,
            "cubism",
            "Recover Live2D Cubism model sets from a Unity install (its *_Data \
             directory: CubismMoc byte arrays, prefab hierarchy, renderer \
             textures decoded to PNG, physics rig, display info, user data, \
             CubismParameter-bound AnimationClips converted to motion3), a \
             loose model directory, or a zip archive, into an empty \
             output_dir: one directory per model with a synthesized or \
             copied model3.json, plus manifest.json carrying per-model gates \
             (moc3 opaque-blob integrity, two-directional reference closure, \
             graph completeness, companion schema checks) and the per-title \
             census reconciliation. The moc3 is never parsed; nothing from the \
             target is executed",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Empty output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(cubism_recover::recover_cubism_models),
    );
    registry.register(
        descriptor(
            "write_cubism_model",
            ToolClass::Execute,
            "cubism",
            "Write one Live2D Cubism model set from an estate-authored flat-rig \
             spec (canvas, parts, parameters, art-mesh drawables with per-keyform \
             geometry, parameter bindings, draw-order groups): a .moc3 version 5 \
             binary, its .model3.json, and any physics3 / motion3 / exp3 companions \
             the spec carries, into an empty output_dir. Deformers are refused by \
             name (their keyform data sections are not covered by fathom's \
             recovered format evidence); .cmo3 is not emitted. The written model \
             round-trips through census_cubism_model",
            json!({
                "type": "object",
                "properties": {
                    "output_dir": {"type": "string", "description": "Empty output directory under a configured target root"},
                    "spec": {"type": "object", "description": "The rig spec: name, canvas, textures, parts, parameters, drawables, bindings, draw_order_groups, groups, and optional physics / motions / expressions companions"},
                },
                "required": ["output_dir", "spec"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(cubism_write::write_cubism_model),
    );
    registry.register(
        descriptor(
            "convert_estate_rig_parameters",
            ToolClass::Observe,
            "rig",
            "Convert a parameter vector between estate-faceparams/1 normalised \
             values and an estate-rig/1 model's own parameter values (scaled \
             from each declared parameter's default toward its min or max, \
             clamped; the two directions are exact inverses on declared ids). \
             Undeclared ids are refused by name",
            target_and(
                json!({
                    "direction": {"type": "string", "enum": ["to_rig", "to_faceparams"], "description": "Conversion direction; default to_rig"},
                    "values": {"type": "object", "description": "Map of parameter id to number"}
                }),
                &["values"],
            ),
        ),
        Arc::new(rig::convert_estate_rig_parameters),
    );
    registry.register(
        descriptor(
            "validate_estate_rig",
            ToolClass::Observe,
            "rig",
            "Validate one estate-rig/1 model file (the estate-owned rig format \
             on the iki v1 contract: parts, meshes, warp keyforms, deformer \
             hierarchies, clipping, occlusion, physics, expressions, motions, \
             loops) with a fail-fast path-qualified validator, and summarise \
             it, including its parameter declarations in the shape the \
             Cubism writer's spec consumes",
            target_schema(),
        ),
        Arc::new(rig::validate_estate_rig),
    );
    registry.register(
        descriptor(
            "census_dialogue_tree",
            ToolClass::Observe,
            "dialogue",
            "Census the dialogue/story layer of a game tree as data: \
             Ren'Py .rpy sources (labels, menus, choice options, say \
             lines, jump/call story graph), compiled .rpyc at strings \
             level (structure named as a gap), Tyrano .ks scenarios \
             (labels, tags, jump graph), Naninovel .nani and Yarn/Ink \
             containers at census level",
            target_schema(),
        ),
        Arc::new(dialogue::census_dialogue_tree),
    );
    registry.register(
        descriptor(
            "census_cri_acb",
            ToolClass::Read,
            "cri",
            "Census one CRI Atom ACB cue sheet: the @UTF tables (cue names \
             and per-waveform CRI metadata — channels, loop flag, sample \
             rate, sample count) and the embedded AFS2 wave archive's \
             entries with their stream kinds. Nothing is decoded or played",
            target_schema(),
        ),
        Arc::new(audio_re::census_cri_acb),
    );
    registry.register(
        descriptor(
            "route_intake_artifact",
            ToolClass::Read,
            "intake",
            "Route one unknown container or artefact by its bytes, never \
             by extension: the signature table (Wwise AKPK, CRI Sofdec \
             USM, miHoYo mhy1, UnityFS, Godot PCK and ctex, protected \
             Unity bundles, PE, IL2CPP metadata standard and protected \
             variants) is matched against the file head, every claim \
             carries its signature, offset, structural checks and a \
             declared confidence, ambiguity is a named outcome with the \
             candidate set rather than a silent pick, the identified \
             family's landed reader is invoked through the registry, \
             and a custody manifest (intake-custody/1) is retained for \
             the artefact. One file per call; trees go to census_game_tree",
            target_and(
                json!({"invoke": {"type": "boolean", "description": "Invoke the identified reader (default true); false stops at identification"}}),
                &[],
            ),
        ),
        Arc::new(dispatch::route_intake_artifact),
    );
    registry.register(
        descriptor(
            "census_akpk_container",
            ToolClass::Read,
            "wwise",
            "Census one Wwise AKPK package (a .pck container of .bnk \
             sound banks and .wem media, identified by its AKPK magic, \
             never by extension): header and table reconciliation, the \
             language table, per-bank chunk inventory (BKHD/DIDX/DATA/ \
             HIRC and sibling sections) with DIDX embedded-wem entries \
             and HIRC event counts, and the loose/external wem table \
             inventory with computed offsets. Nothing is decoded or played",
            target_schema(),
        ),
        Arc::new(akpk::census_akpk_container),
    );
    registry.register(
        descriptor(
            "census_akpk_event_graph",
            ToolClass::Read,
            "wwise",
            "Census one Wwise AKPK package's event->sound graph (the \
             HIRC object graph of every bank, BKHD version 135): every \
             bank accounted parsed / unsupported_version / \
             failed-with-reason, every Event with its Actions (class, \
             scope, target, state/switch/bank parameters), playable \
             targets expanded through containers to the wem file ids, \
             sizes and locations (embedded / loose / external / \
             not_in_container) they resolve to, cross-bank references \
             named as external_refs, and STID bank-name tables. Graph \
             only: no wem or HCA payload is decoded or extracted",
            target_schema(),
        ),
        Arc::new(akpk_graph::census_akpk_event_graph),
    );
    registry.register(
        descriptor(
            "census_cri_usm",
            ToolClass::Read,
            "cri",
            "Census one CRI Sofdec USM container (or a tree of them): \
             the chunk walk, per-stream codec, dimensions, frame/sample \
             totals and durations from the stream-header @UTF tables, \
             packet counts and payload sizes, HCA presence, and a \
             first-packet codec-magic check that names encrypted or \
             obfuscated payloads. Nothing is decoded or decrypted",
            target_schema(),
        ),
        Arc::new(audio_re::census_cri_usm),
    );
    registry.register(
        descriptor(
            "census_fsb5_container",
            ToolClass::Read,
            "fmod",
            "Census one FMOD FSB5 container (a standalone bank, a Unity \
             .resource holding several banks concatenated, or an FMOD \
             .bank RIFF/FEV wrapper whose FSB5 payload is located and \
             carved automatically): per bank and \
             subsound — codec, channels, sample rate, sample count, \
             duration, data offset/size, name-table name, and loop points \
             when the header carries them. Nothing is decoded or played",
            target_schema(),
        ),
        Arc::new(audio_re::census_fsb5_container),
    );
    registry.register(
        descriptor(
            "census_game_tree",
            ToolClass::Observe,
            "game",
            "Game-tree census and unified extraction manifest: engine fingerprint \
             with its evidence (Unity, Unreal, Ren'Py, RPG Maker, KiriKiri/Tyrano, \
             GameMaker, Flutter/Dart AOT, Electron/NW.js, hand-written HTML/JS), container inventory with SHA-256 and the \
             reader that censuses each, and per-class asset counts. A BepInEx mod \
             layer (winhttp.dll + doorstop_config.ini + BepInEx/core at the root) \
             is detected and censused in the same run as the manifest's mod_layer \
             section (census_bepinex_package is the standalone form)",
            target_schema(),
        ),
        Arc::new(game::census_game_tree),
    );
    registry.register(
        descriptor(
            "census_web_tree",
            ToolClass::Read,
            "game",
            "Census a hand-written HTML/CSS/JavaScript game tree (or one HTML \
             document): classification as hand-written, a known engine's web \
             export (Phaser, RPG Maker, Construct, Tyrano, Unity WebGL, Twine, \
             a WebAssembly runtime), or unclassified — fail-closed, from name \
             markers and content signatures — plus the entry documents with \
             their script, stylesheet and media references resolved against \
             the tree, the script inventory (size, SHA-256, whether a document \
             references it) with function, string and template-literal \
             structure, ### section content-block headers and [marker] \
             control tokens counted inside string content, and the style \
             inventory with its url() references. Nothing is executed, \
             rendered, or played",
            target_schema(),
        ),
        Arc::new(web::census_web_tree),
    );
    registry.register(
        descriptor(
            "census_html5_shell",
            ToolClass::Observe,
            "game",
            "Census an NW.js / Electron shell or plain HTML5 game tree: the \
             shell family from runtime name markers (NW.js, Electron, none, \
             unresolved), the package.json manifest read as data with its \
             engine claims recorded as claims (a claim the structure \
             contradicts is reported as a conflict), the payload family by \
             structure alone (Tyrano, RPG Maker MZ or MV, Unity WebGL, \
             Construct, Phaser, Twine, plain HTML5, or unidentified — \
             refused by name, never guessed), the script inventory (size, \
             SHA-256, bundle shape, source-map presence; node_modules \
             counted as dependency code, not inventoried), the asset census \
             in census_game_tree's class taxonomy, RPG Maker encrypted-media \
             counts and System.json encryption flags (key presence only, \
             never its value), delegation to extract_rpgmaker_dialogue when \
             an output directory is supplied with the media extraction legs \
             named, and the licence/readme plus age-evidence surface for \
             the study pipeline (locations only, no verdict). Nothing is \
             executed or rendered",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root; when supplied for an RPG Maker payload, the delegated dialogue extraction writes its dump there"}}),
                &[],
            ),
        ),
        Arc::new(nwjs::census_html5_shell),
    );
    registry.register(
        descriptor(
            "census_spine_json",
            ToolClass::Observe,
            "game",
            "Census one Spine skeleton JSON export (Spine 4.1 only): skeleton \
             hash and dimensions, bone/slot/IK/transform/path counts, skins \
             with attachment counts, and per-animation duration, timeline, \
             and key counts. Fail-closed: a non-Spine payload is \
             refused_format, a non-4.1 version is refused_version, and a \
             parse counts only when the JSON consumes the payload exactly",
            target_schema(),
        ),
        Arc::new(spine::census_spine_json),
    );
    registry.register(
        descriptor(
            "read_spine_skel",
            ToolClass::Observe,
            "game",
            "Read one Spine binary skeleton (.skel) file's structure: header \
             (version, hash, bounds, reference scale), bones with parents and \
             setup pose, slots with their bones and setup attachments, \
             constraints with their bones and targets, skins with every \
             attachment's slot, name and type, event names, and animation \
             headers (name, duration, timeline and key counts). Versions \
             pinned by corpus evidence: 3.8.75, 4.1.x, 4.2.x. Fail-closed: \
             a JSON payload is refused_format, an unsupported version is \
             refused_version by name, and a read counts only when the walk \
             consumes the payload exactly",
            target_schema(),
        ),
        Arc::new(spine_skel::read_spine_skel_handler),
    );
    registry.register(
        descriptor(
            "census_dragonbones",
            ToolClass::Observe,
            "game",
            "Census one DragonBones skeleton JSON export (*_ske.json; \
             export versions 4.5 / 5.0 / 5.5 / 5.6), or every *_ske.json \
             rig under a directory in one aggregate: per-armature bone, \
             slot, skin, and skin-display counts, per-animation names \
             with durations in authored frames, corpus totals, and the \
             animation-kind vocabulary (rigs carrying each animation \
             name). Fail-closed: a non-DragonBones payload is \
             refused_format, an unsupported version is refused_version \
             by name, and a parse counts only when the JSON consumes \
             the payload exactly",
            target_schema(),
        ),
        Arc::new(dragonbones::census_dragonbones),
    );
    registry.register(
        descriptor(
            "census_spine_interaction_grammar",
            ToolClass::Observe,
            "game",
            "Interaction-grammar census over Spine skeleton JSON (one \
             file, or every .json skeleton under a directory): the \
             pose-vs-timed split (a held pose is an animation whose \
             duration is exactly 0.00 s) and the timeline vocabulary — \
             how many animations carry each timeline section (slots, \
             bones, attachments, drawOrder, deform, ik, transform, \
             path, events), deform counted like every other section, \
             never assumed. Extends census_spine_json over its \
             fail-closed parser: refused or failed files are named in \
             the report, never counted",
            target_schema(),
        ),
        Arc::new(spine_grammar::census_spine_interaction_grammar),
    );
    registry.register(
        descriptor(
            "census_asset_tree",
            ToolClass::Observe,
            "game",
            "Pre-flight asset census over a whole title asset tree: every \
             file walked and classed mechanically as plain_unityfs \
             (UnityFS magic at offset 0, declared bundle size reconciles \
             exactly), prefixed_unityfs (magic within the 4096-byte scan \
             window, declared size reconciles from that offset, offset \
             recorded), encrypted_looking (no magic in the window, sample \
             Shannon entropy at or above 7.5 bits/byte, supporting \
             signals recorded), or unknown (reason named, including \
             declared-size mismatches). The summary's not_attempted \
             section names the classes a standard bundle load silently \
             skips, with counts and bytes; unreadable files are errors \
             by name, never skipped",
            target_schema(),
        ),
        Arc::new(asset_tree::census_asset_tree),
    );
    registry.register(
        descriptor(
            "normalize_asset_tree",
            ToolClass::Observe,
            "game",
            "Bundle normalization pre-pass over a whole title asset tree, \
             driven by the census_asset_tree classes: prefixed_unityfs \
             bundles are stripped to offset 0 into the mirrored path of an \
             output tree ONLY IF the declared-size arithmetic re-verifies \
             on the bytes read for writing (declared == filesize - offset, \
             stripped length == declared exactly; any failure is refused \
             by name and excluded), plain_unityfs bundles pass through \
             byte-identical, and encrypted_looking / unknown files are not \
             copied but named in the manifest as not carried (a \
             UnityFS-shaped header that fails verification is refused, \
             not carried). Originals are never modified; the output tree \
             root carries a deterministic normalization-manifest.json \
             (per-file class, action, offset, declared size, output \
             SHA-256; summary counts per action), which is also the \
             verb's evidence finding",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(asset_normalize::normalize_asset_tree),
    );
    registry.register(
        descriptor(
            "census_il2cpp_crypto",
            ToolClass::Observe,
            "game",
            "IL2CPP crypto-construction census over a title's indexed IL2CPP artefacts (an il2cpp-index JSON target): locates non-framework types holding a cipher object (RijndaelManaged/Aes-class field) together with const string fragments, then, with the GameAssembly binary, global-metadata and a Resources-carrying assets file supplied, evidences the full construction: cipher parameter setters proven by solving the metadata vtable slots against the native virtual-call offsets, key/IV string assembly (Resources.Load + String.Concat over a MonoBehaviour's serialized strings and the consts) closed by length arithmetic and a unique serialized string pair. Emits a fathom-crypto-construction/1 spec; any element it cannot fully evidence is named in the spec's missing list with complete=false, and the spec is then a report, not a decrypt input. Decrypts nothing",
            target_and(
                json!({"assets": {"type": "string", "description": "Optional loose serialized assets file carrying Resources payloads, under a configured target root"},
                       "binary": {"type": "string", "description": "Optional GameAssembly PE under a configured target root, for the bounded native-body scan"},
                       "metadata": {"type": "string", "description": "Optional global-metadata.dat under a configured target root, for vtable slot attribution"}}),
                &[],
            ),
        ),
        Arc::new(il2cpp_crypto::census_il2cpp_crypto),
    );
    registry.register(
        descriptor(
            "decrypt_blob_set",
            ToolClass::Observe,
            "game",
            "Decrypt a whole blob set (a tree, or one file) under a CONFIRMED fathom-crypto-construction/1 spec supplied as the spec argument: Rijndael CBC with PKCS7 padding at the spec's key/block sizes, key and IV assembled from the spec's ordered parts. The spec is validated before any file is touched: an incomplete or malformed spec is a whole-call refusal naming the failing element. Every output is verified mechanically (UnityFS magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly, via the census classifier); a file failing decryption or verification is refused by name, written nowhere, and named in the deterministic decryption-manifest.json at the output root (per-file action, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the spec (key material) is never copied into the output tree",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                       "spec": {"type": "object", "description": "A complete fathom-crypto-construction/1 construction spec object"}}),
                &["output_dir", "spec"],
            ),
        ),
        Arc::new(blob_decrypt::decrypt_blob_set),
    );
    registry.register(
        descriptor(
            "decrypt_xor_unityfs_set",
            ToolClass::Observe,
            "game",
            "Decrypt a whole repeating-XOR UnityFS bundle set (the .je carrier class): the key is recovered per set from the bundles' own known plaintext  --  the UnityFS signature, the format word's zero high bytes and the player-version string anchor every key slot for periods up to 18  --  and every candidate is verified mechanically (revision string printable and NUL-terminated, flags inside the documented ArchiveFlags space, and the decrypted bytes classing plain_unityfs: magic at offset 0 and the header's declared bundle size equal to the decrypted length exactly). An operator-supplied key_hex skips recovery. Files already classing plain_unityfs are carried through byte-identical; a file whose key cannot be recovered or whose decryption fails verification is refused by name, written nowhere, and named in the deterministic xor-decryption-manifest.json at the output root (per-file action, key period, recovered-key SHA-256, declared size, output SHA-256), which is also the verb's evidence finding. Outputs are written to the mirrored relative path with a .bundle suffix; originals are never modified; the recovered key itself is never written to the output tree (its SHA-256 and period only). The AssetBundle container map is never consulted for this title family  --  it spins indefinitely on the proving title, and the family's asset paths are censused from the title's FileLogs/DependLogs listings instead",
            target_and(
                json!({"key_hex": {"type": "string", "description": "Optional explicit repeating-XOR key as hex; skips known-plaintext recovery"},
                       "max_period": {"type": "integer", "description": "Optional recovery bound for the key period (default 18, the anchor-covered span; longer periods need key_hex)"},
                       "output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(xor_bundle::decrypt_xor_unityfs_set),
    );
    registry.register(
        descriptor(
            "census_glb_rigpack",
            ToolClass::Observe,
            "game",
            "Pack-level GLB rig census over a directory of glTF 2.0 \
             binary models: per GLB, skin count with per-skin joint \
             counts, mesh and node counts, morph-target total, and \
             per-animation name, channel count, and clip duration \
             from sampler time-accessor min/max. Fail-closed: a \
             truncated or unparseable GLB is refused by name in the \
             pack report, never skipped",
            target_schema(),
        ),
        Arc::new(glbpack::census_glb_rigpack),
    );
    registry.register(
        descriptor(
            "verify_vrm_humanoid",
            ToolClass::Observe,
            "game",
            "Verify one VRM model's humanoid mapping claims against \
             its own node names (VRM 0.x and VRMC_vrm 1.0): \
             mis-mapped bones (a core bone claiming a hair or \
             secondary node, or an eye/jaw bone claiming an \
             unmarked node), unmapped required bones, and dangling \
             or shared node claims are reported by name; \
             non-standard expression presets are findings, not \
             failures. Verify-and-report only: no rig cure",
            target_schema(),
        ),
        Arc::new(vrm::verify_vrm_humanoid),
    );
    registry.register(
        descriptor(
            "census_vrm",
            ToolClass::Observe,
            "game",
            "Full census of one VRM model file (0.x VRM and 1.0 \
             VRMC_vrm extensions over glTF binary): humanoid bone \
             mapping, blendshape / expression groups with their \
             morph binds, spring-bone secondary motion (collider \
             groups and joint chains), MToon / material properties, \
             mesh / primitive / morph counts, first-person and \
             look-at settings, and the embedded meta licence block \
             carried verbatim with a recognised-terms \
             classification — an unrecognised licence claim is \
             refused, never defaulted. Structural inconsistencies \
             are named anomalies, never silently mis-censused",
            target_schema(),
        ),
        Arc::new(vrm_census::census_vrm),
    );
    registry.register(
        descriptor(
            "census_usd",
            ToolClass::Observe,
            "game",
            "Time-sample census of one USD file (.usdz package or \
             .usdc crate layer, crate versions 0.4.0 through \
             0.8.x): package entries and root layer, crate \
             structural counts (specs, paths, tokens, fields), \
             prim counts by typeName, authored stage time \
             metadata (start/end time codes, timeCodesPerSecond, \
             framesPerSecond), and the animation census — \
             SkelAnimation prims and every time-sampled attribute \
             with its sample count and first/last sample times. \
             Read-and-report only: no ingest, playback, or \
             conversion is claimed. Fail-closed: a text (.usda) \
             root layer is refused_format by name, a crate \
             version outside the implemented range is \
             refused_version by name, and a truncated or \
             inconsistent crate fails with the defect named",
            target_schema(),
        ),
        Arc::new(usd::census_usd),
    );
    registry.register(
        descriptor(
            "census_animator_graph",
            ToolClass::Observe,
            "game",
            "Unity AnimatorController topology census over a \
             directory of extracted Unity YAML artefacts: \
             controllers and override controllers, states, state \
             machines, and transitions counted mechanically by \
             serialised class; a transition whose destination \
             state or machine fileID names nothing in its file is \
             reported dangling, by name",
            target_schema(),
        ),
        Arc::new(animator::census_animator_graph),
    );
    registry.register(
        descriptor(
            "census_animator_states",
            ToolClass::Observe,
            "game",
            "Unity AnimatorController state-grain census over a \
             target of bundles / SerializedFiles: per controller, \
             parameters with defaults, layers, state machines with \
             their states, every transition with its conditions, \
             and clip bindings resolved through the controller's \
             clip table to named AnimationClips; override \
             controllers report their base controller and clip \
             override pairs. A controller whose packed form does \
             not decode is refused by name, and every clip pointer \
             that resolves to nothing (or to a non-clip) is named \
             in the reconciliation — never silently emptied. \
             Controllers in typetree-stripped files (type trees \
             disabled) refuse by name unless typetree_source \
             names an external source carrying trees for the \
             same (class, type-hash) types, in which case the \
             decode borrows that tree and the entry is marked \
             typetree_source: external",
            target_and(
                json!({"output_dir": {"type": "string",
                    "description": "Directory the census document is written to as animator-state-census.json; omit to receive the document inline"},
                    "typetree_source": {"type": "string",
                    "description": "External typetree source (a non-stripped sibling build, recovered typetree artefact, file, bundle or directory) whose type trees stripped files borrow by (class_id, type_hash); omit to refuse stripped controllers by name"}}),
                &[],
            ),
        ),
        Arc::new(animator_state_census::census_animator_states),
    );
    registry.register(
        descriptor(
            "blutter_analyze",
            ToolClass::Observe,
            "blutter",
            "Flutter/Dart AOT analysis with the pinned blutter tool (Observe; \
             default-deny until allowlist-named): validates the arm64-v8a \
             libapp.so/libflutter.so pair as ELF data, runs blutter as a \
             bounded child process, and ingests the asm census (libraries, \
             classes, functions, symbols), the pp.txt object pool (strings \
             and constants, with URL-like and credential-like entries \
             flagged as findings candidates), and the objs.txt summary. \
             blutter_frida.js is recorded as a referenced artifact only: \
             never executed, never sent to a device",
            target_and(
                json!({"output_dir": {"type": "string",
                    "description": "Output directory under a configured target root; defaults to the state dir"}}),
                &[],
            ),
        ),
        Arc::new(blutter::blutter_analyze),
    );
    registry.register(
        descriptor(
            "aotopsy_analyze",
            ToolClass::Observe,
            "aotopsy",
            "Flutter/Dart AOT call-graph analysis with the pinned aotopsy tool \
             (Observe; default-deny until allowlist-named): validates the \
             arm64-v8a libapp.so/libflutter.so pair as ELF data through the \
             blutter rung's fail-closed validation, runs aotopsy as a bounded \
             child process, and ingests its JSONL streams (functions, classes, \
             string refs, dispatch table) plus the call graph as a first-class \
             record, with endpoint and behavioural signals flagged as findings \
             candidates. The Dart version derives from engine-banner and \
             snapshot-hash evidence, never from aotopsy's profile label",
            target_and(
                json!({"output_dir": {"type": "string",
                    "description": "Output directory under a configured target root; defaults to the state dir"}}),
                &[],
            ),
        ),
        Arc::new(aotopsy::aotopsy_analyze),
    );
    registry.register(
        descriptor(
            "jadart_decompile",
            ToolClass::Observe,
            "jadart",
            "Flutter/Dart AOT pseudo-Dart decompilation with the pinned jadart tool \
             (Observe; default-deny until allowlist-named): validates the target \
             (APK/IPA zip, bare libapp.so, iOS App Mach-O binary, or a directory \
             holding one) as container data through fail-closed ELF, Mach-O, and \
             zip validation, runs jadart as a bounded child process in JSON mode, \
             and ingests the snapshot header, the class tree, the function census, \
             the string pool, and the constants table, plus jadart's byte-exact \
             verify gates and the exported per-library pseudo-Dart preserved \
             verbatim as evidence. Jadart's typed JSON errors map one-for-one \
             onto fathom typed errors with their type and offset detail intact",
            target_and(
                json!({"output_dir": {"type": "string",
                    "description": "Output directory under a configured target root; defaults to the state dir"}}),
                &[],
            ),
        ),
        Arc::new(jadart::jadart_decompile),
    );
    registry.register(
        descriptor(
            "clear_function_comments",
            ToolClass::Execute,
            "ghidra",
            "Clear every comment inside a function body (Execute; G2)",
            target_and(json!({"address": {"type": "string"}}), &["address"]),
        ),
        Arc::new(ghidra::write::clear_function_comments),
    );
    registry.register(
        descriptor(
            "clone_data_type",
            ToolClass::Execute,
            "ghidra",
            "Clone a data type under a new name (Execute; G2)",
            target_and(
                json!({"new_name": {"type": "string"}, "source": {"type": "string"}}),
                &["new_name", "source"],
            ),
        ),
        Arc::new(ghidra::write::clone_data_type),
    );
    registry.register(
        descriptor(
            "compare_programs_documentation",
            ToolClass::Read,
            "ghidra",
            "Compare two binaries' documentation: hash-match plan plus measured completeness for both sides (G3)",
            source_and(json!({}), &[]),
        ),
        Arc::new(ghidra::transfer::compare_programs_documentation),
    );
    registry.register(
        descriptor(
            "convert_number",
            ToolClass::Read,
            "local",
            "Hex/decimal/octal/binary/byte views of one integer at a width (no target)",
            json!({
                "type": "object",
                "properties": {
                    "bits": {"type": "integer", "enum": [8, 16, 32, 64]},
                    "value": {"type": ["string", "integer"]},
                },
                "required": ["value"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(ghidra::search::convert_number),
    );
    registry.register(
        descriptor(
            "create_array_type",
            ToolClass::Execute,
            "ghidra",
            "Create an array data type (Execute; G2)",
            target_and(
                json!({"base_type": {"type": "string"}, "count": {"type": "integer", "minimum": 1}}),
                &["base_type", "count"],
            ),
        ),
        Arc::new(ghidra::write::create_array_type),
    );
    registry.register(
        descriptor(
            "create_data_type_category",
            ToolClass::Execute,
            "ghidra",
            "Create a data type category path (Execute; G2)",
            target_and(json!({"path": {"type": "string"}}), &["path"]),
        ),
        Arc::new(ghidra::write::create_data_type_category),
    );
    registry.register(
        descriptor(
            "create_enum",
            ToolClass::Execute,
            "ghidra",
            "Create an enum data type from name/value pairs (Execute; G2)",
            target_and(
                json!({"name": {"type": "string"}, "values": {"type": "array", "items": {"type": "object"}}}),
                &["name", "values"],
            ),
        ),
        Arc::new(ghidra::write::create_enum),
    );
    registry.register(
        descriptor(
            "create_function",
            ToolClass::Execute,
            "ghidra",
            "Create a function at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "name": {"type": "string"}}),
                &["address", "name"],
            ),
        ),
        Arc::new(ghidra::write::create_function),
    );
    registry.register(
        descriptor(
            "create_function_signature",
            ToolClass::Execute,
            "ghidra",
            "Create a function-signature data type from a prototype (Execute; G2)",
            target_and(
                json!({"name": {"type": "string"}, "prototype": {"type": "string"}}),
                &["name", "prototype"],
            ),
        ),
        Arc::new(ghidra::write::create_function_signature),
    );
    registry.register(
        descriptor(
            "create_function_tag",
            ToolClass::Execute,
            "ghidra",
            "Create a function tag, optionally with a comment (Execute; G2)",
            target_and(
                json!({"comment": {"type": "string"}, "name": {"type": "string"}}),
                &["name"],
            ),
        ),
        Arc::new(ghidra::write::create_function_tag),
    );
    registry.register(
        descriptor(
            "create_label",
            ToolClass::Execute,
            "ghidra",
            "Create a label at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "name": {"type": "string"}}),
                &["address", "name"],
            ),
        ),
        Arc::new(ghidra::write::create_label),
    );
    registry.register(
        descriptor(
            "create_pointer_type",
            ToolClass::Execute,
            "ghidra",
            "Create a pointer data type (Execute; G2)",
            target_and(json!({"base_type": {"type": "string"}}), &["base_type"]),
        ),
        Arc::new(ghidra::write::create_pointer_type),
    );
    registry.register(
        descriptor(
            "create_struct",
            ToolClass::Execute,
            "ghidra",
            "Create a structure from name/type fields (Execute; G2)",
            target_and(
                json!({"fields": {"type": "array", "items": {"type": "object"}}, "name": {"type": "string"}}),
                &["fields", "name"],
            ),
        ),
        Arc::new(ghidra::write::create_struct),
    );
    registry.register(
        descriptor(
            "create_typedef",
            ToolClass::Execute,
            "ghidra",
            "Create a typedef over a base type (Execute; G2)",
            target_and(
                json!({"base_type": {"type": "string"}, "name": {"type": "string"}}),
                &["base_type", "name"],
            ),
        ),
        Arc::new(ghidra::write::create_typedef),
    );
    registry.register(
        descriptor(
            "create_union",
            ToolClass::Execute,
            "ghidra",
            "Create a union from name/type fields (Execute; G2)",
            target_and(
                json!({"fields": {"type": "array", "items": {"type": "object"}}, "name": {"type": "string"}}),
                &["fields", "name"],
            ),
        ),
        Arc::new(ghidra::write::create_union),
    );
    registry.register(
        descriptor(
            "delete_bookmark",
            ToolClass::Execute,
            "ghidra",
            "Delete a bookmark at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "category": {"type": "string"}, "type": {"type": "string"}}),
                &["address", "category"],
            ),
        ),
        Arc::new(ghidra::write::delete_bookmark),
    );
    registry.register(
        descriptor(
            "delete_data_type",
            ToolClass::Execute,
            "ghidra",
            "Delete a program data type (Execute; G2)",
            target_and(json!({"name": {"type": "string"}}), &["name"]),
        ),
        Arc::new(ghidra::write::delete_data_type),
    );
    registry.register(
        descriptor(
            "delete_function",
            ToolClass::Execute,
            "ghidra",
            "Delete the function at an address (Execute; G2)",
            target_and(json!({"address": {"type": "string"}}), &["address"]),
        ),
        Arc::new(ghidra::write::delete_function),
    );
    registry.register(
        descriptor(
            "delete_label",
            ToolClass::Execute,
            "ghidra",
            "Delete a label at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "name": {"type": "string"}}),
                &["address", "name"],
            ),
        ),
        Arc::new(ghidra::write::delete_label),
    );
    registry.register(
        descriptor(
            "demangle_swift_symbols",
            ToolClass::Read,
            "apple",
            "Demangle Swift symbols: turn mangled Swift symbol names into readable \
             declarations, in order, each marked demangled, unchanged (not a Swift \
             name) or invalid with its reason. Built-in demangler imported from \
             storytold/craft-anything (Apache-2.0 election); no target needed",
            json!({
                "type": "object",
                "properties": {
                    "symbols": {"type": "array", "items": {"type": "string"},
                        "description": "1-10000 mangled Swift symbol names, one per entry"},
                },
                "required": ["symbols"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(swift_demangle::demangle_swift_symbols),
    );
    registry.register(
        descriptor(
            "detect_crypto_constants",
            ToolClass::Read,
            "ghidra",
            "Known cryptographic constant tables in initialized memory (algorithm inferred)",
            target_schema(),
        ),
        Arc::new(ghidra::detection::detect_crypto_constants),
    );
    registry.register(
        descriptor(
            "detect_malware_behaviors",
            ToolClass::Read,
            "ghidra",
            "Capability indicators from imports and strings (inferred; not a verdict)",
            target_schema(),
        ),
        Arc::new(ghidra::detection::detect_malware_behaviors),
    );
    registry.register(
        descriptor(
            "diff_functions",
            ToolClass::Read,
            "ghidra",
            "Diff one function in each of two binaries: hashes and the documentation fields that differ (G3)",
            source_and(
                json!({"source_function": {"type": "string"}, "target_function": {"type": "string"}}),
                &["source_function", "target_function"],
            ),
        ),
        Arc::new(ghidra::transfer::diff_functions),
    );
    registry.register(
        descriptor(
            "disassemble_bytes",
            ToolClass::Read,
            "ghidra",
            "Read-only linear disassembly of up to 4,096 bytes from an address",
            target_and(
                json!({
                    "address": {"type": "string"},
                    "length": {"type": "integer", "minimum": 1,
                        "maximum": fathom_core::limits::DISASSEMBLE_BYTES_MAX},
                }),
                &["address", "length"],
            ),
        ),
        Arc::new(ghidra::search::disassemble_bytes),
    );
    registry.register(
        descriptor(
            "extract_iocs_with_context",
            ToolClass::Read,
            "ghidra",
            "URLs, IPs, domains, emails, registry keys, and paths in strings, with \
             referencing functions",
            target_schema(),
        ),
        Arc::new(ghidra::detection::extract_iocs_with_context),
    );
    registry.register(
        descriptor(
            "census_ui_tree",
            ToolClass::Observe,
            "ui",
            "Census how a game tree builds its UI: Ren'Py screen \
             definitions with widget structure from .rpy sources, the \
             RPG Maker plugin list (js/plugins.js) plus Window_*/ \
             Sprite_* class census, and the Electron/NW.js HTML/CSS/JS \
             census with framework fingerprints. Unity uGUI and Unreal \
             UMG limits are named in the evidence, not papered over",
            target_schema(),
        ),
        Arc::new(ui::census_ui_tree),
    );
    registry.register(
        descriptor(
            "census_unity_monobehaviours",
            ToolClass::Observe,
            "unity",
            "Typetree-independent MonoBehaviour census of a Unity *_Data \
             directory: MonoBehaviour headers and MonoScript identities \
             parsed from raw object payloads (shipped builds disable type \
             trees, so no typetree is consulted), counts by script class \
             (assembly, namespace, class), per-file totals, and unresolved \
             script references, null script references, and header \
             anomalies named, never dropped. UnityFS bundles \
             (data.unity3d) are censused node by node; LZMA blocks-info \
             bundles are decoded by the in-tree LZMA1 decoder. Script field payloads \
             are counted in bytes, not expanded",
            target_schema(),
        ),
        Arc::new(unity::census_unity_monobehaviours),
    );
    registry.register(
        descriptor(
            "extract_unity_serialized_strings",
            ToolClass::Read,
            "unity",
            "Extract the fixed-layout string fields of Unity SerializedFiles \
             — GameObject m_Name and TextMesh m_Text — from one loose \
             SerializedFile or a directory walked for loose SerializedFiles: \
             per-file Unity version and object counts, every decoded string \
             keyed by (file, path_id) with its class and field, payloads that \
             do not fit the fixed layouts named as decode anomalies, and \
             UnityFS bundle members named as not walked by this rung. The \
             standing form of the SerializedFile parser the Maji_Iki data \
             lane built in-lane for its hardcoded-text census (validated \
             byte-for-byte against this crate's own level0 object table), \
             riding the crate's own SerializedFile parser; MonoBehaviour \
             string leaves remain expand_unity_monobehaviours' rung",
            target_schema(),
        ),
        Arc::new(unity::extract_unity_serialized_strings),
    );
    registry.register(
        descriptor(
            "census_unity_media_objects",
            ToolClass::Observe,
            "unity",
            "Census the media objects (AudioClip, AnimationClip, Texture2D, VideoClip) \
             inside the SerializedFiles of a Unity *_Data directory: \
             per-object format facts parsed from the raw payloads \
             (audio channels / frequency / length and its streamed-resource \
             locator, animation curve counts / keyframe totals / muscle-clip \
             timing and dense-clip facts, texture dimensions / format and \
             its stream locator, video dimensions / frame rate / frame \
             count / duration and its stream locator), per-file and total \
             its stream locator), per-file and total counts by class, \
             payloads that do not parse named as unparsed, and an FSB5 \
             magic census of the directory's .resource / .resS stream \
             files. Typetree-independent, like the MonoBehaviour census",
            target_schema(),
        ),
        Arc::new(unity::census_unity_media_objects),
    );
    registry.register(
        descriptor(
            "census_unityfs_clips",
            ToolClass::Observe,
            "unity",
            "Census the AnimationClips of every SerializedFile under a Unity \
             data directory as one pipeline (UnityFS bundle -> SerializedFile \
             -> object table -> AnimationClip curves): a coverage ledger in \
             which every object is retained per class with byte totals and \
             every clip is accounted as measured, no-keyframe, unsupported \
             (compressed-rotation only), failed with a named reason, or \
             excluded by the optional file / path_id selection (a bare \
             path_id held by clips in several files is refused as \
             ambiguous); per-clip curve accounting distinguishes held / \
             stepped / continuous legacy curves from packed muscle lanes \
             (streamed / dense / constant / discrete) with the lane account \
             checked against the binding table, plus the Phase 08 clipstats \
             classes (constant / stepped / two-key / per-frame / sparse), \
             tangent classes, hold segments and moving curves. The \
             envelope's complete flag states coverage only (every source \
             parsed, no object table truncated) and is never claimed over \
             zero examined objects",
            target_schema(),
        ),
        Arc::new(unity::census_unityfs_clips),
    );
    registry.register(
        descriptor(
            "extract_unity_media_objects",
            ToolClass::Observe,
            "unity",
            "Extract the media payloads of a Unity *_Data directory into \
             an output directory under a target root, with a manifest: \
             AudioClip stream bytes written verbatim as files (sniffed \
             container extension; never decoded, never played), \
             AnimationClip curve data written as JSON documents, and \
             Texture2Ds recorded as census-only entries (pixel extraction \
             is decode_unity_textures' surface). Every outcome is a \
             manifest entry",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(unity::extract_unity_media_objects),
    );
    registry.register(
        descriptor(
            "resolve_unity_shaders",
            ToolClass::Observe,
            "unity",
            "Resolve the compiled shader programs of the Shader objects \
             (class 48) inside the SerializedFiles of a Unity *_Data \
             directory: locate each payload's compiled-blob tail by \
             validated scan (compiler-platform table plus LZ4 segments, \
             every segment's decompression proven against its declared \
             length), carve the D3D11 platform's DXBC containers, census \
             every program (stage, shader model, chunk directory, \
             signature semantics, SHA-256), and decompile each program \
             to readable shader mathematics through the system \
             vkd3d-compiler / spirv-cross route (HLSL, then GLSL, then \
             D3D assembly; route and output hash recorded per program). \
             Decompilation recovers the compiled programs' mathematics, \
             NOT the original ShaderLab source text, names, or comments. \
             Shaders whose blob tail does not validate are reported \
             metadata-only, never guessed at; carved programs and \
             decompiled texts land in output_dir when supplied",
            target_and(
                json!({
                    "decompile": {"type": "boolean", "description": "Decompile carved DXBC programs through the system vkd3d-compiler/spirv-cross route (default true; extraction and census proceed without it)"},
                    "output_dir": {"type": "string", "description": "Optional output directory under a configured target root; carved .dxbc programs and decompiled texts are written there"}
                }),
                &[],
            ),
        ),
        Arc::new(unity::resolve_unity_shaders),
    );
    registry.register(
        descriptor(
            "census_unity_shaders",
            ToolClass::Observe,
            "unity",
            "Census the Shader objects (class 48) inside the SerializedFiles \
             of a Unity *_Data directory: per shader, the payload's size and \
             SHA-256, the parsed-form property walk (names, types, defaults, \
             attributes) for the Unity 6000 serialized layout — other \
             generations are reported payload-only with the version named, \
             never guessed — the compiled-program marker census (DXBC / \
             SPIR-V magics, DXBC chunk fourccs, validated standalone \
             containers), a program_format verdict, and the Material -> \
             Shader bindings the same file's Material parse proves. The \
             Unity-wrapped program storage itself is resolved by \
             resolve_unity_shaders; this census never decompiles",
            target_schema(),
        ),
        Arc::new(unity_shader_census::census_unity_shaders),
    );
    registry.register(
        descriptor(
            "extract_unity_shaders",
            ToolClass::Observe,
            "unity",
            "Extract the Shader objects (class 48) inside the SerializedFiles \
             of a Unity *_Data directory into output_dir: each payload \
             verbatim as a .bin, its census record as a .json document (the \
             census_unity_shaders record for that shader), and a .dxbc file \
             for every program region that validates as a standalone DXBC \
             container — wrapped regions are never carved. Writes ride the \
             shared UNITY_EXTRACT_BYTES_MAX budget; entries past it are \
             recorded skipped_budget, never silently dropped",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(unity_shader_census::extract_unity_shaders),
    );
    registry.register(
        descriptor(
            "disassemble_shader_bytecode",
            ToolClass::Observe,
            "unity",
            "Disassembly census of compiled shader bytecode — a target file, \
             or every file under a target directory: standard DXBC \
             containers decode to their chunk directory, RDEF reflection \
             (creator, constant buffers with variables and types, bound \
             resources), ISGN / OSGN signature tables, and the SHEX / SHDR \
             token-stream census (stage, shader model, opcode histogram); \
             SPIR-V modules decode to header, entry points, debug names, \
             and opcode histogram. Files that are neither are refused by \
             name in their own entry — Unity-wrapped program storage (a \
             DXBC magic inside a payload wrapper, not a container) is \
             refused by name, never misread",
            target_schema(),
        ),
        Arc::new(shader_bytecode::disassemble_shader_bytecode),
    );
    registry.register(
        descriptor(
            "extract_unity_audio_clips",
            ToolClass::Observe,
            "unity",
            "Extract and decode the AudioClips of a Unity *_Data directory into \
             an output directory under a target root, with a manifest: per clip \
             the header facts and streamed bytes written verbatim as the raw \
             artifact, the FSB5 bank census of those bytes, and a decode of \
             every subsound to a WAV artifact (PCM rewrapped in-process; \
             compressed subsounds offered to vgmstream-cli when the operator \
             allowlisted it in allow_programs and it is installed under a \
             decoders root). Every decoded WAV is measured back against the \
             FSB5 header's declared sample count. Decode is byte work only: \
             nothing is played and no audio device is opened. Every outcome \
             is a manifest entry",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(unity::extract_unity_audio_clips),
    );
    registry.register(
        descriptor(
            "extract_cri_acb",
            ToolClass::Observe,
            "cri",
            "Extract the embedded AFS2 wave archive's streams from a CRI \
             Atom ACB into an output directory under a target root, \
             verbatim (.hca/.adx/.bin by magic), with a manifest carrying \
             the cue-name and waveform tables. Streams are not decoded",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(audio_re::extract_cri_acb),
    );
    registry.register(
        descriptor(
            "demux_cri_usm",
            ToolClass::Observe,
            "cri",
            "Demux one CRI Sofdec USM container into its elementary \
             streams under an output directory: each stream's data \
             packets concatenated verbatim, in file order (the packet \
             sequence FFmpeg's USM demuxer emits), with a manifest. \
             Nothing is decoded and no decryption is attempted; \
             Sofdec Prime and HCA streams extract verbatim and remain \
             undecodable here",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(audio_re::demux_cri_usm),
    );
    registry.register(
        descriptor(
            "repair_cri_usm_vp9",
            ToolClass::Observe,
            "cri",
            "Repair the VP9 streams of one CRI Sofdec USM container: \
             strip the CRI per-packet framing (the leading DKIF stream \
             header and each packet's 12-byte frame header), restore \
             any missing tile_size f(32) prefixes by deriving each \
             tile's byte size from a full spec symbol decode of the \
             tile itself, and write the repaired streams as IVF under \
             an output directory with a manifest. Frames whose \
             prefixes already verify pass through unchanged; a stream \
             that cannot be repaired is named in the manifest with \
             the failing frame and reason, and writes no artifact",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(audio_re::repair_cri_usm_vp9),
    );
    registry.register(
        descriptor(
            "extract_fsb5_audio",
            ToolClass::Observe,
            "fmod",
            "Extract every subsound stream of an FMOD FSB5 container (one \
             or more concatenated banks) into an output directory under a \
             target root, with a manifest: PCM streams are rewrapped as \
             WAV, other codecs are written raw (FSB Vorbis is not a \
             standalone Ogg), and when vgmstream-cli is allowlisted and \
             installed each raw stream is also offered to it for decode",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(audio_re::extract_fsb5_audio),
    );
    registry.register(
        descriptor(
            "decode_fsb5",
            ToolClass::Observe,
            "fmod",
            "Decode an FMOD FSB5 container (one or more concatenated              banks) natively into an output directory under a target              root, with a manifest: PCM streams become WAV, Vorbis              streams are reconstructed into standard Ogg Vorbis and              decoded to PCM WAV through the pinned FMOD setup table              (a setup id the table does not carry is refused by              name), and all other codecs are named not_decoded",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(fsb5_decode::decode_fsb5),
    );
    registry.register(
        descriptor(
            "decode_fmod_strings_bank",
            ToolClass::Read,
            "fmod",
            "Decode one FMOD Studio strings bank (.strings.bank, \
             RIFF/FEV form) into its full GUID-to-path table: the \
             STDT path tree (radix fragments over a shared string \
             blob), the GUID table, and the bank's own lookup maps \
             are parsed independently and cross-validated exactly \
             — children tiling, the GUID-index permutation, \
             fragment offsets and first characters, and both \
             lookup maps must agree with the tree or the bank is \
             refused by named check, never partially decoded. \
             Entries carry each GUID as the four stored i32 \
             components plus its event, bus, bank, snapshot or \
             parameter path",
            target_schema(),
        ),
        Arc::new(fmod_strings_bank::decode_fmod_strings_bank),
    );
    registry.register(
        descriptor(
            "expand_unity_monobehaviours",
            ToolClass::Observe,
            "unity",
            "Expand the MonoBehaviours of a Unity *_Data directory into \
            named field values: each MonoScript class's serialized \
            layout is reconstructed from the directory's Managed DLLs \
            (ECMA-335 metadata), and every MonoBehaviour payload is \
            decoded against its class layout. Decoding consumes \
            exactly the payload byte count or the object is refused \
            by named construct and counted — never a partial decode, \
            never a silent drop. Per-object value digests, per-class \
            reconstructed trees with skipped fields named, and \
            refusals by construct are reported. Script classes that \
            ship with the title but have no instance in the expanded \
            files are reported not_recovered by name, never silently \
            absent and never given invented values. With the optional \
             layout_variants argument, a named class is decoded under a \
             registered measured layout variant (a stream layout that \
             departs from the class's shipped DLL declaration) instead \
             of the DLL layout; a variant applies only when named here, \
             never by inference. With the optional \
             value_sample_classes argument, value retention is \
             filtered to the named classes and the retention caps \
             apply per class instead of across the run; per-class \
             retained and omitted counts are reported, a selector \
             matching no class is reported unmatched by name, and \
             a class past its cap is reported truncated by class \
             — never a silent drop. value_sample_class_limit \
             raises the per-class cap for a filtered run, up to \
             a named ceiling; it is refused without a filter. \
             value_sample_class_bytes_limit does the same for \
             the per-class byte budget, under its own ceiling",
            target_and(
                json!({"layout_variants": {"type": "array", "items": {"type": "string"},
                    "description": "Per-class layout variants to decode under, each \"Namespace.Class=variant-name\"; registered: TMPro.TextMeshProUGUI=2018-count-only-text-info"},
                "value_sample_classes": {"type": "array", "items": {"type": "string"},
                    "description": "Classes whose decoded values are retained, each \"Assembly:Namespace.Class\", \"Namespace.Class\", or a bare class name; the retention caps apply per named class and per-class retained/omitted counts are reported"},
                "value_sample_class_limit": {"type": "integer", "minimum": 1,
                    "description": "Per-class retained-sample cap for a filtered run (default 4096, ceiling 65536); refused without value_sample_classes, at zero, or past the ceiling"},
                "value_sample_class_bytes_limit": {"type": "integer", "minimum": 1,
                    "description": "Per-class retained-bytes budget for a filtered run (default 67108864, ceiling 268435456); refused without value_sample_classes, at zero, or past the ceiling"}}),
                &[],
            ),
        ),
        Arc::new(unity_expand::expand_unity_monobehaviours),
    );
    registry.register(
        descriptor(
            "extract_gamemaker_audio",
            ToolClass::Observe,
            "gamemaker",
            "Extract the AUDO chunk's embedded audio files from a GameMaker \
             data.win into an output directory under a target root, with a \
             manifest: each entry is [u32 size][audio bytes], written only \
             when its declared size equals its offset-table span",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(gamemaker::extract_gamemaker_audio),
    );
    registry.register(
        descriptor(
            "census_gamemaker_shaders",
            ToolClass::Observe,
            "gamemaker",
            "Census the SHDR shader chunk of a GameMaker data.win: the \
             pointer table walked with its null slots named, and per live \
             shader the name, the type word verbatim, the six per-target \
             source texts dereferenced verbatim from STRG (GLSL ES, GLSL, \
             and HLSL9, vertex and fragment), and the compiled HLSL11 \
             blob inventory — DXBC containers carved from the entry's \
             compiled records and validated by the disassembly rung's \
             header check. Malformed entries are named per entry; a \
             malformed table is refused by name",
            target_schema(),
        ),
        Arc::new(gamemaker::census_gamemaker_shaders),
    );
    registry.register(
        descriptor(
            "extract_gamemaker_shaders",
            ToolClass::Observe,
            "gamemaker",
            "Extract the SHDR shaders of a GameMaker data.win into an \
             output directory under a target root, with a manifest: per \
             live shader, each per-target source text written verbatim \
             and each validated DXBC container carved as a .dxbc file \
             that feeds disassemble_shader_bytecode directly. Empty \
             slots and malformed entries are recorded in the manifest, \
             never written; writes ride the shared \
             GAME_EXTRACT_BYTES_MAX budget",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(gamemaker::extract_gamemaker_shaders),
    );
    registry.register(
        descriptor(
            "extract_iostore_chunks",
            ToolClass::Observe,
            "unreal",
            "Extract chunk payloads from one Unreal IoStore container \
             (TOC version 8; the .utoc target's paired .ucas) into an \
             output directory under a target root, with a manifest: \
             every chunk is BLAKE3-verified against its TOC meta hash \
             before it is written; stored, Zlib, Gzip, and LZ4 blocks \
             decode natively; Oodle blocks decode through the \
             operator-configured ooz decoder (ooz_decoder) and are \
             recorded decoder_unavailable without one; encrypted \
             containers are recorded, never decrypted, unless the \
             operator supplies the AES-256 key at run time \
             (iostore_aes_key_hex config key or the \
             FATHOM_IOSTORE_AES_KEY_HEX env var; the key is never \
             recorded, only its operator-supplied provenance). chunk_ids \
             optionally restricts the run to the named chunks",
            target_and(
                json!({"chunk_ids": {"type": "array", "items": {"type": "string"}, "description": "Optional chunk ids (24 hex digits) to extract; absent extracts every chunk"}, "output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(iostore::extract_iostore_chunks),
    );
    registry.register(
        descriptor(
            "extract_unreal_cooked_values",
            ToolClass::Observe,
            "unreal",
            "Extract cooked values from one Unreal IoStore container's \
             ExportBundleData chunks (Zen packages) into an output \
             directory under a target root, as one deterministic \
             cooked-values.json: package names and name batches, \
             import maps and export maps with class / super / \
             template indices resolved against the sibling global \
             container's ScriptObjects chunk, and FRichCurve keys \
             for CurveFloat exports. Every value is claimed only \
             when its layout closes exactly; chunks that cannot be \
             decoded (Oodle without a configured ooz decoder, \
             encrypted containers, hash mismatches) are recorded \
             unavailable and headers that do not close are recorded \
             parse_refused — never guessed. Property-level CDO \
             defaults are not decoded: the unversioned property \
             schema (.usmap) is not shipped in the container. With an \
             optional `schema` .usmap path (such as one recovered by \
             recover_zen_schema) and optional `class_overrides`, each \
             export's unversioned property stream is additionally \
             decoded against the schema and attached to its row; a \
             payload that disagrees is a named decode_refusal, and \
             the schema-less run is byte-identical",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}, "schema": {"type": "string", "description": "Optional .usmap schema path under a configured target root; enables unversioned-stream decoding of export payloads"}, "class_overrides": {"type": "object", "description": "Optional map of export name to schema class name, taking precedence over ScriptObjects and name-prefix class resolution", "additionalProperties": {"type": "string"}}}),
                &["output_dir"],
            ),
        ),
        Arc::new(ue_cooked::extract_unreal_cooked_values),
    );
    registry.register(
        descriptor(
            "convert_unreal_cooked_spec",
            ToolClass::Observe,
            "unreal",
            "Convert one Unreal IoStore container's decoded cooked assets \
             into frozen estate spec documents (torogao-motion-clip/2) \
             under an output directory, plus a manifest.json censusing \
             every export it did not convert and why. The schema-free \
             leg converts CurveFloat exports from their FRichCurve keys \
             (quantised onto a 1000/1 frame grid, the run's maximum \
             quantisation error measured into the manifest; a frame \
             collision refuses the curve). With an operator-supplied \
             .usmap schema (optional `schema` path, optional \
             `class_overrides` map of export name to schema class), \
             MovieScene exports assemble into sequence clips at their \
             own TickResolution: float channels, nine-axis 3D transform \
             sections sampled into joint TRS channels with Rotator \
             components composed to quaternions, skeletal-animation / \
             audio / camera-cut tracks as exposure columns, and event \
             sections whose shape is recognised. Every document is \
             canonical JSON frozen by SHA-256 over its canonical bytes, \
             so converting the same container twice yields byte- \
             identical output; truncated or corrupt exports refuse by \
             name, never a partial silent spec. Native-serialised \
             payloads (meshes, AnimSequence data, textures, sounds, \
             morph targets, bytecode) are censused in the manifest as \
             not-in-tranche, not converted",
            target_and(
                json!({
                    "class_overrides": {"type": "object", "description": "Optional map of export name to schema class name, taking precedence over export-map and name-prefix class resolution", "additionalProperties": {"type": "string"}},
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "schema": {"type": "string", "description": "Optional .usmap schema path under a configured target root; enables MovieScene sequence conversion"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(ue_convert::convert_unreal_cooked_spec),
    );
    registry.register(
        descriptor(
            "convert_zzz_fork_clip",
            ToolClass::Read,
            "unity",
            "Convert one ZZZ fork AnimationClip payload (the `target` \
             file, a raw little-endian AnimationClip serialised form) \
             plus its optional companion `.resS` (the `ress` file, ACL \
             database bulk data) into the frozen torogao-motion-clip/2 \
             document, returned as the tool result. The clip name and \
             its generic binding table are parsed from the payload \
             itself, and the document is frozen by the substrate's own \
             freeze route (freeze_clip), so converting the same inputs \
             twice yields a byte-identical document. Nothing is \
             written. Every decoder refusal surfaces by name as a \
             structured refusal: an error whose details carry \
             {status: \"refused\", refusal: <the decoder's exact \
             reason>} -- never a partial document, never a silent \
             failure. Bounded: each input file is capped at \
             67,108,864 bytes; the decoder's own track/sample/channel \
             bounds apply inside. Read-class: pure conversion of two \
             input files into a returned document",
            target_and(
                json!({"ress": {"type": "string", "description": "Optional companion .resS file (ACL database bulk data) under a configured target root; required by clips whose payload carries a compressed_database descriptor"}}),
                &[],
            ),
        ),
        Arc::new(zzz_acl::convert_zzz_fork_clip),
    );
    registry.register(
        descriptor(
            "extract_renpy_archive",
            ToolClass::Observe,
            "renpy",
            "Extract the files of a Ren'Py RPA archive (2.0 and 3.0) into an \
             output directory under a target root, with a manifest: entry \
             content is each segment's stored prefix followed by its stored \
             range; entry paths are confined to the output directory",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(renpy::extract_renpy_archive),
    );
    registry.register(
        descriptor(
            "extract_rgss_archive",
            ToolClass::Observe,
            "rpgmaker",
            "Extract the decrypted entries of an RPG Maker RGSS archive \
             (RGSSAD version 1 and version 3) into an output directory under \
             a target root, with a manifest; entry paths are confined to \
             the output directory",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(rpgmaker::extract_rgss_archive),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_dialogue",
            ToolClass::Observe,
            "dialogue",
            "Extract RPG Maker MV/MZ event dialogue from data/*.json \
             (Show Text 101/401 messages with speaker — MZ name box or \
             face name — and choice sets 102) into a dialogue.jsonl \
             dump (map/event/page, speaker, text) in an output \
             directory, with counts. The story graph is named, not \
             reconstructed: transfer/branch logic is program, not data",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(dialogue::extract_rpgmaker_dialogue),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_mv_event_graphs",
            ToolClass::Observe,
            "rpgmaker",
            "Parse RPG Maker MV/MZ event commands (data/*.json: map \
             event pages, CommonEvents, Troops) into estate \
             scene-spec-shaped event graphs (torogao-scene/1 \
             envelope) with a switch/variable state schema: \
             dialogue, choices, conditionals, loops, movement \
             routes, battle and shop processing are typed nodes; \
             plugin commands (356/357) and script commands \
             (355/655) are preserved verbatim as the explicitly \
             unmapped classes, and every node carries its source \
             commands so flattening reproduces the original lists",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(maker_events::extract_rpgmaker_mv_event_graphs),
    );
    registry.register(
        descriptor(
            "reconstruct_rpgmaker_story_graph",
            ToolClass::Observe,
            "dialogue",
            "Reconstruct the RPG Maker MV/MZ story graph from data/*.json \
             event programs: transfer edges (201 direct designations and \
             script reserveTransfer calls), common-event call edges (117), \
             and per-page branch structure (102 choice arms, 111 \
             conditional branches, 118/119 labels and jumps) in a \
             story-graph.json document, with structural defects flagged \
             as diagnostics rather than dropped",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(dialogue::reconstruct_rpgmaker_story_graph),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_mv_audio",
            ToolClass::Observe,
            "rpgmaker",
            "Decrypt and extract a RPG Maker MV/MZ game's encrypted audio \
             (.rpgmvo/.rpgmvm) from its www tree into an output directory \
             under a target root, using the encryptionKey in \
             data/System.json (the key itself is never recorded), with a \
             manifest whose rows verify the decrypted container magic",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(audio_re::extract_rpgmaker_mv_audio),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_mv_images",
            ToolClass::Observe,
            "rpgmaker",
            "Decrypt and extract a RPG Maker MV/MZ game's encrypted images \
             (.rpgmvp) from its game tree into an output directory under a \
             target root, using the encryptionKey in data/System.json (the \
             key itself is never recorded), with a manifest whose rows \
             verify the decrypted PNG signature and IHDR; payloads that \
             fail verification are recorded, never written",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(mvmz::extract_rpgmaker_mv_images),
    );
    registry.register(
        descriptor(
            "convert_mv_desktop",
            ToolClass::Execute,
            "rpgmaker",
            "Convert an RPG Maker MV holding (www/ layout) to a runnable Linux build: the NW.js runtime of the holding's own generation (version read from its lib/libnw.so; the tarball is fetched once, cached, and its SHA-256 recorded), the payload copied beside it, and the cure-set applied to the copies only (the exec bit on nw; the PT_GNU_STACK execute flag cleared on libnode.so, which modern glibc otherwise refuses to dlopen). Writes build-manifest.json. The holding is never modified or executed in place; root-layout MZ holdings are refused",
            target_and(
                json!({
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "nw_version": {"type": "string", "description": "Optional NW.js version override (X.Y.Z); default is the version read from the holding's lib/libnw.so"},
                    "cache_dir": {"type": "string", "description": "Optional runtime-tarball cache directory under a configured target root; default is an mv-convert-cache sibling of output_dir"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(mvconvert::convert_mv_desktop),
    );
    registry.register(
        descriptor(
            "verify_mv_desktop",
            ToolClass::Execute,
            "rpgmaker",
            "Verify a converted MV desktop build against the vendor build: both run under Xvfb, muted, and title and first-map screenshots are captured twice per build and pixel-compared (ImageMagick AE at 5% fuzz, minima over the capture pairs; PASS is title AE <= 0.1% and first-map AE <= 0.5% of pixels). Writes verify-report.json and fails on a FAIL verdict. Executes copies of the holding's payload, under the named-exception discipline of the C-12 probe",
            target_and(
                json!({
                    "build_dir": {"type": "string", "description": "The converted runtime directory (the runtime/ tree from convert_mv_desktop), under a configured target root"},
                    "app_dir": {"type": "string", "description": "The converted app directory (the runtime/app tree from convert_mv_desktop), under a configured target root"},
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "display": {"type": "string", "description": "Optional X display for Xvfb (default :98)"},
                    "newgame_x": {"type": "integer", "description": "Optional root-coordinate X of the New Game click (default 640, the 816x624 canvas centred in the 1280x800 display)"},
                    "newgame_y": {"type": "integer", "description": "Optional root-coordinate Y of the New Game click (default 463)"},
                }),
                &["app_dir", "build_dir", "output_dir"],
            ),
        ),
        Arc::new(mvconvert::verify_mv_desktop),
    );
    registry.register(
        descriptor(
            "transcode_mv_audio",
            ToolClass::Execute,
            "rpgmaker",
            "Transcode an MV holding's encrypted audio tree for the Android route: every audio/**/*.rpgmvo under the target www/ tree is decrypted with the holding's own System.json key (held in memory only, never recorded), verified as OGG, transcoded to M4A/AAC with ffmpeg, and re-encrypted to .rpgmvm. transcode-manifest.json carries per-file SHA-256s and durations; a deterministic sampled audit (round-trip byte-identity, duration drift <= 0.15 s) must pass with every cue transcoded, or the tool fails",
            target_and(
                json!({
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "bitrate": {"type": "string", "description": "Optional AAC bitrate (default 128k)"},
                    "sample_audit": {"type": "integer", "minimum": 0, "description": "Optional audit sample size (default 12)"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(mvconvert::transcode_mv_audio),
    );
    registry.register(
        descriptor(
            "convert_mv_android",
            ToolClass::Execute,
            "rpgmaker",
            "Convert an RPG Maker MV holding to a booting Android build: Cordova wrap with the audio tree transformed (.rpgmvo replaced by the .rpgmvm tree from transcode_mv_audio), debug APK build, install and cold boot on a seat-confined AVD (muted, -no-audio), the title-to-first-screen tap path with foreground checkpoints that fail the run loudly, and logcat swept for 'Failed to load: audio'. android-run-report.json is written into the seat (output_dir); the seat also holds the work tree, logs, screenshots, and AVD home",
            target_and(
                json!({
                    "output_dir": {"type": "string", "description": "The seat directory, under a configured target root"},
                    "rpgmvm_dir": {"type": "string", "description": "The rpgmvm/ tree from transcode_mv_audio, under a configured target root"},
                    "appid": {"type": "string", "description": "Optional Cordova application id (default ai.qompass.c12convert)"},
                    "gradle_dist": {"type": "string", "description": "Optional Gradle distribution directory (its bin/ leads PATH; primo's system gradle is a broken shim)"},
                }),
                &["output_dir", "rpgmvm_dir"],
            ),
        ),
        Arc::new(mvconvert::convert_mv_android),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_mv_data",
            ToolClass::Observe,
            "rpgmaker",
            "Decompress and extract a RPG Maker MV/MZ game's SRD Data \
             Compressor database (data/compressed/*.json, each stored as \
             LZ-string base64) into an output directory under a target \
             root as plain JSON, with a manifest; payloads that do not \
             decompress or do not parse as JSON are recorded, never \
             written. Restores the plain data tree the other MV/MZ \
             lanes locate (data/System.json and the map/database \
             files) for titles that ship compressed-only",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(srd_data::extract_rpgmaker_mv_data),
    );
    registry.register(
        descriptor(
            "extract_rpgmaker_mz_data",
            ToolClass::Observe,
            "rpgmaker",
            "Extract and census a RPG Maker MZ game's plain data tree \
             (data/*.json at the game root, no compression) into an \
             output directory under a target root: every file that \
             parses as JSON is copied verbatim with a manifest \
             carrying SHA-256 digests, the System summary, the \
             map/event census with the event-command histogram, and \
             dialogue counts reconciled against the raw 101 command \
             count; files that do not parse are recorded, never \
             written. Serves the plain MZ layout the SRD rung \
             (extract_rpgmaker_mv_data) refuses",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(mz_data::extract_rpgmaker_mz_data),
    );
    registry.register(
        descriptor(
            "census_rpgmaker_mv_tree",
            ToolClass::Read,
            "rpgmaker",
            "Census an RPG Maker MV game tree (an extracted game directory, www layout, possibly nested one level down): whole-tree file census by extension, the System.json summary (encryption key reported as a presence flag and its SHA-256 digest only, never the key), database table row counts, map/event/page/common-event counts, the event-command histogram, the locale table census, and dialogue counts reconciled against the raw 101/401 counts. Serves the MV www layout the MZ verb (extract_rpgmaker_mz_data) does not reach",
            target_schema(),
        ),
        Arc::new(mv_census::census_rpgmaker_mv_tree),
    );
    registry.register(
        descriptor(
            "inspect_rpgmaker_mv_stamp",
            ToolClass::Read,
            "rpgmaker",
            "Analyse an opaque Stamp.json-class blob from an RPG Maker MV holding: size, SHA-256, JSON test, base64 decode attempt, zlib/gzip/raw-deflate attempts on the decoded bytes, byte entropy, and the printable-string census. Structure only; no schema is guessed",
            target_schema(),
        ),
        Arc::new(mv_census::inspect_rpgmaker_mv_stamp),
    );
    registry.register(
        descriptor(
            "census_srpg_studio_tree",
            ToolClass::Read,
            "srpgstudio",
            "Census one extracted SRPG Studio game tree: environment.evs key recovery (the resource key is reported as a SHA-256 digest only), the SDTS container (data.dts: 168-byte header census, the plaintext script section parsed to its exact end, and the Project.srpgs tail RC4-decrypted with its first 16 bytes cross-verified against the EVS key), the SRTS container (runtime.rts: full section-grammar parse — section directory, named records, sub-payloads, tiling exact — reconciled against the carved-PNG count), every .srk resource RC4-decrypted under MD5 of the resource key and classed by payload magic (PNG/JPEG/MP3), and language.dat decrypted and record-censused when present. Key material is never emitted",
            target_schema(),
        ),
        Arc::new(srpg_studio::census_srpg_studio_tree),
    );
    registry.register(
        descriptor(
            "decrypt_srpg_studio_language",
            ToolClass::Read,
            "srpgstudio",
            "Decrypt one SRPG Studio language.dat (RC2-CBC, key = MD5 of \"_du\" in UTF-16LE, zero IV, effective key length 128, PKCS#7 padding) and census its record grammar: record count, per-record length-prefix verification, termination exactness, and sample records. The first record is partial by construction (its opening characters sit inside the 16-byte binary head, which is characterised, not field-decoded)",
            target_schema(),
        ),
        Arc::new(srpg_studio::decrypt_srpg_studio_language),
    );
    registry.register(
        descriptor(
            "parse_srpg_studio_project",
            ToolClass::Read,
            "srpgstudio",
            "Parse one SRPG Studio Project.srpgs (target: the game's data.dts): the SDTS tail is RC4-decrypted under MD5 of the \"_dynamic\" truncation bytes and cross-verified against a sibling environment.evs when present; the blob's structure is parsed byte-exactly — the 16-u32 head table-count vector reported verbatim, a complete offset-addressed directory of its NUL-terminated UTF-16LE strings (digest-pinned), and the terminal (100, id) index table — with head, body, and tail tiling the blob exactly. The database body's per-table record grammar is characterised, not field-decoded. Key material is never emitted",
            target_schema(),
        ),
        Arc::new(srpg_studio::parse_srpg_studio_project),
    );
    registry.register(
        descriptor(
            "extract_unity_bundle",
            ToolClass::Observe,
            "unity",
            "Extract payloads from a UnityFS bundle (formats 6-8) or standalone \
             SerializedFile into an output directory under a target root, with a \
             manifest: TextAsset script bytes verbatim, Texture2D metadata plus \
             raw payload (pixels not decoded), MonoBehaviour raw payloads plus \
             carved moc3 spans; LZMA-compressed blocks info and data blocks are decoded",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(unity::extract_unity_bundle),
    );
    registry.register(
        descriptor(
            "extract_unity_payloads",
            ToolClass::Observe,
            "unity",
            "Extract object-level Unity payloads from a UnityFS bundle, a standalone \
             SerializedFile, or a directory of them, into an output directory under \
             a target root, with a manifest: Texture2D decoded to PNG, Mesh emitted \
             as deterministic OBJ with geometry facts plus a fathom-unity-skin/1 \
             sidecar (bind-pose matrices, per-vertex bone weights/indices, \
             blend-shape names and deltas), TextAsset script bytes verbatim \
             with a content classification (Spine JSON named with its version), \
             GameObject / Transform / RectTransform / SkinnedMeshRenderer / \
             Sprite / SpriteRenderer as native-class JSON documents (SMR \
             bone-binding tables, Transform hierarchies, sprite vertex/ \
             bone-weight data and renderer pairing), AnimationClip as a \
             fathom-animation-clip/1 curve document (legacy curves plus streamed / \
             dense / constant reconstruction), MonoBehaviour as raw bytes plus a \
             type-tree-decoded document where the type tree is present \
             (managed references decoded through the file's referenced-type \
             table; tree-less objects may borrow a sibling file's tree via \
             the optional typetree_cache_dir); unsupported variants are \
             refused by name per object",
            target_and(
                json!({
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "typetree_cache_dir": {"type": "string", "description": "Optional sibling type-tree cache directory under a configured target root: type trees are persisted there keyed by (class, type hash), and tree-less objects borrow a hash-matching sibling tree (exact consumption still required)"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(unity_payload::extract_unity_payloads),
    );
    registry.register(
        descriptor(
            "decompile_rpyc",
            ToolClass::Observe,
            "renpy",
            "Decompile Ren'Py .rpyc scripts (RPC2 containers, Ren'Py 8.2 \
             node set) into readable .rpy reconstructions with a per-file \
             structural census and a manifest: the pickle layer is a \
             restricted interpreter that constructs only the rung's own \
             AST mirror types — arbitrary pickle execution is forbidden \
             by design; slot 2 (the translation mirror) is censused, \
             never decompiled; reconstructions are structural, since \
             formatting and comments are not recoverable from the \
             compiled form",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(rpyc::decompile_rpyc),
    );
    registry.register(
        descriptor(
            "decode_unity_textures",
            ToolClass::Observe,
            "unity",
            "Decode Texture2D objects (BC1/BC3, BC7, BC6H, the rung 2 uncompressed \
             family, and the Crunched DXT1/DXT5 wrappers) from the SerializedFiles \
             under a target directory (or a single SerializedFile / UnityFS bundle \
             target) into per-mip-level .rgba files under an output directory, \
             with a JSON manifest (name, format, dimensions, per-level SHA-256). \
             The descent mirrors the media census: loose SerializedFiles under \
             every census name (*.assets, level<N>, globalgamemanagers, ...) plus \
             the serialized nodes of UnityFS bundles. Layouts are pinned per Unity \
             generator version (D-1654 census era map) and validated by mip-chain \
             size arithmetic; streamed textures resolve only against their own \
             container's .resS resource (a bundle node, or a sibling .resS file); \
             other formats and unresolvable streams are recorded as unsupported, \
             never guessed",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(texture_codec::decode_unity_textures),
    );
    registry.register(
        descriptor(
            "extract_unreal_pak",
            ToolClass::Observe,
            "unreal",
            "Extract a pak's verified payloads (versions 11 and 12) into an \
             output directory under a target root, with a manifest: entries \
             are written only after their stored bytes SHA-1-verify against \
             the data-area header; Zlib entries are inflated; encrypted \
             entries are written only when the optional encryption_key \
             (hex or base64) decrypts them through the same SHA-1 gate; \
             other compression methods (for example Oodle) are recorded, \
             never written",
            target_and(
                json!({
                    "encryption_key": {"type": "string", "description": "Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes"},
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(unreal::extract_unreal_pak),
    );
    registry.register(
        descriptor(
            "write_unreal_pak",
            ToolClass::Observe,
            "unreal",
            "Build an Unreal Engine pak at a caller-chosen version (11 or 12, \
             the target runtime's era — not the host tool's) from a JSON build \
             spec named by target: version, mount point, path-hash seed, \
             compression-method name slots, output filename, and the files to \
             store, each stored uncompressed (method None), the ini/config \
             class. The output pak is written under output_dir and refused if \
             it already exists. No path-hash index is emitted (the hash \
             function matched no standard candidate in the G-27 census); the \
             full directory index is authoritative, and runtime mount \
             acceptance is an Owner-session check, never claimed",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(unreal::write_unreal_pak),
    );
    registry.register(
        descriptor(
            "repack_unreal_pak",
            ToolClass::Observe,
            "unreal",
            "Rebuild a verified Unreal Engine pak (204-byte footer, versions \
             11 and 12) into output_dir at the source's version, or at the \
             optional version override: every entry's stored payload is \
             carried verbatim (compressed entries stay compressed under \
             their recorded method — no codec is held or invented) after the \
             census's full verification (segment decode, data-area header \
             agreement, stored-byte SHA-1); any entry failing verification, \
             any encrypted entry or index, and any deleted-entry marker \
             refuses the repack by name. The rebuilt container recomputes \
             every SHA-1 over the written bytes; the path-hash index is not \
             carried (see write_unreal_pak)",
            target_and(
                json!({
                    "filename": {"type": "string", "description": "Optional output file name (default: the source pak's file name)"},
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "version": {"type": "integer", "description": "Optional pak version override (11 or 12); default: the source pak's version"},
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(unreal::repack_unreal_pak),
    );
    registry.register(
        descriptor(
            "extract_xp3_archive",
            ToolClass::Observe,
            "kirikiri",
            "Extract a KiriKiri .xp3 archive's entries into an output \
             directory under a target root, with a manifest: entry \
             content is the concatenation of its segments in index \
             order, inflated where flagged, written only at exactly \
             the declared size; protected entries are recorded, \
             never written",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(kirikiri::extract_xp3_archive),
    );
    registry.register(
        descriptor(
            "extract_zip_archive",
            ToolClass::Observe,
            "archive",
            "Extract the files of a ZIP archive into an output directory under a target root, with a manifest: stored and deflated entries are decoded and verified against their central-directory size and CRC-32 before landing; encrypted entries and other compression methods are refused per entry, by name, in the manifest; entry paths are confined to the output directory",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(archive::extract_zip_archive),
    );
    registry.register(
        descriptor(
            "extract_rar_archive",
            ToolClass::Observe,
            "archive",
            "Extract the stored files of a RAR archive (RAR4 and RAR5) into an output directory under a target root, with a manifest: stored entries are verified against their header size and CRC-32 before landing; compressed entries are refused per entry as rar_codec_unsupported (the placeholder for the clean-room RAR codec programme), and encrypted and volume-split entries are refused per entry, by name, in the manifest; entry paths are confined to the output directory",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(archive::extract_rar_archive),
    );
    registry.register(
        descriptor(
            "find_anti_analysis_techniques",
            ToolClass::Read,
            "ghidra",
            "Anti-debug, anti-VM, and timing indicators from imports, instructions, strings",
            target_schema(),
        ),
        Arc::new(ghidra::detection::find_anti_analysis_techniques),
    );
    registry.register(
        descriptor(
            "find_next_undefined_function",
            ToolClass::Read,
            "ghidra",
            "Next instructions (at or after 'start') that no function body covers",
            target_and(json!({"start": {"type": "string"}}), &[]),
        ),
        Arc::new(ghidra::functions::find_next_undefined_function),
    );
    registry.register(
        descriptor(
            "find_similar_functions",
            ToolClass::Read,
            "ghidra",
            "Find target functions sharing a source function's hash (exact match; ambiguity is flagged, never guessed) (G3)",
            source_and(
                json!({"function": {"type": "string"}}),
                &["function"],
            ),
        ),
        Arc::new(ghidra::transfer::find_similar_functions),
    );
    registry.register(
        descriptor(
            "get_bulk_function_hashes",
            ToolClass::Read,
            "ghidra",
            "Every function's SHA-256 hash (instruction bytes, address order) for cross-binary matching (G3)",
            target_schema(),
        ),
        Arc::new(ghidra::transfer::get_bulk_function_hashes),
    );
    registry.register(
        descriptor(
            "get_bulk_xrefs",
            ToolClass::Read,
            "ghidra",
            "References to and from up to 32 addresses in one engine run",
            target_and(
                json!({"addresses": {"type": "array", "items": {"type": "string"},
                    "minItems": 1, "maxItems": fathom_core::limits::ADDRESS_QUERY_COUNT_MAX}}),
                &["addresses"],
            ),
        ),
        Arc::new(ghidra::xrefs::get_bulk_xrefs),
    );
    registry.register(
        descriptor(
            "get_comment",
            ToolClass::Read,
            "ghidra",
            "Stored comments at one address, optionally of one type",
            target_and(
                json!({
                    "address": {"type": "string"},
                    "type": {"type": "string",
                        "enum": ["eol", "plate", "post", "pre", "repeatable"]},
                }),
                &["address"],
            ),
        ),
        Arc::new(ghidra::program::get_comment),
    );
    registry.register(
        descriptor(
            "get_data_type_size",
            ToolClass::Read,
            "ghidra",
            "Length Ghidra records for one named data type (name or /category/path)",
            target_and(json!({"name": {"type": "string"}}), &["name"]),
        ),
        Arc::new(ghidra::types::get_data_type_size),
    );
    registry.register(
        descriptor(
            "get_entry_points",
            ToolClass::Read,
            "ghidra",
            "External entry points (exports and the program entry; paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::get_entry_points),
    );
    registry.register(
        descriptor(
            "get_enum_values",
            ToolClass::Read,
            "ghidra",
            "Names and values of one enum data type",
            target_and(json!({"name": {"type": "string"}}), &["name"]),
        ),
        Arc::new(ghidra::types::get_enum_values),
    );
    registry.register(
        descriptor(
            "get_external_location",
            ToolClass::Read,
            "ghidra",
            "External (imported) locations matching one name or address",
            target_and(
                json!({"address": {"type": "string"}, "name": {"type": "string"}}),
                &[],
            ),
        ),
        Arc::new(ghidra::program::get_external_location),
    );
    registry.register(
        descriptor(
            "get_full_call_graph",
            ToolClass::Read,
            "ghidra",
            "Every resolved call edge in the program (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::functions::get_full_call_graph),
    );
    registry.register(
        descriptor(
            "get_function_call_graph",
            ToolClass::Read,
            "ghidra",
            "Call-graph neighborhood of one function to a bounded depth",
            target_and(
                json!({
                    "depth": {"type": "integer", "minimum": 1,
                        "maximum": fathom_core::limits::CALL_GRAPH_DEPTH_MAX},
                    "direction": {"type": "string", "enum": ["both", "callees", "callers"]},
                    "function": {"type": "string"},
                }),
                &["function"],
            ),
        ),
        Arc::new(ghidra::functions::get_function_call_graph),
    );
    registry.register(
        descriptor(
            "get_function_documentation",
            ToolClass::Read,
            "ghidra",
            "One function's full documentation set: name, prototype, comments, bookmarks, tags, variables (G3)",
            target_and(
                json!({"function": {"type": "string"}}),
                &["function"],
            ),
        ),
        Arc::new(ghidra::transfer::get_function_documentation),
    );
    registry.register(
        descriptor(
            "get_function_hash",
            ToolClass::Read,
            "ghidra",
            "One function's SHA-256 hash (instruction bytes, address order) (G3)",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::transfer::get_function_hash),
    );
    registry.register(
        descriptor(
            "get_function_jump_targets",
            ToolClass::Read,
            "ghidra",
            "Jump instructions in a function and their resolved targets",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::functions::get_function_jump_targets),
    );
    registry.register(
        descriptor(
            "get_function_labels",
            ToolClass::Read,
            "ghidra",
            "Label symbols stored inside a function body",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::functions::get_function_labels),
    );
    registry.register(
        descriptor(
            "get_function_pcode",
            ToolClass::Read,
            "ghidra",
            "Raw p-code per instruction, or the decompiler's high p-code (paged)",
            target_and(
                with_page(json!({
                    "function": {"type": "string"},
                    "high": {"type": "boolean"},
                })),
                &["function"],
            ),
        ),
        Arc::new(ghidra::functions::get_function_pcode),
    );
    registry.register(
        descriptor(
            "get_function_signature",
            ToolClass::Read,
            "ghidra",
            "One function's signature: prototype string, return type, and parameters (G3)",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::transfer::get_function_signature),
    );
    registry.register(
        descriptor(
            "get_function_tags",
            ToolClass::Read,
            "ghidra",
            "Function tags applied to one function",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::functions::get_function_tags),
    );
    registry.register(
        descriptor(
            "get_function_variables",
            ToolClass::Read,
            "ghidra",
            "Listing parameters and locals, plus the decompiler's variables",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::functions::get_function_variables),
    );
    registry.register(
        descriptor(
            "get_function_xrefs",
            ToolClass::Read,
            "ghidra",
            "References into a function's entry and out of its instructions",
            target_and(json!({"function": {"type": "string"}}), &["function"]),
        ),
        Arc::new(ghidra::xrefs::get_function_xrefs),
    );
    registry.register(
        descriptor(
            "get_plate_comment",
            ToolClass::Read,
            "ghidra",
            "Stored plate comment at an address or a function's entry",
            target_and(
                json!({"address": {"type": "string"}, "function": {"type": "string"}}),
                &[],
            ),
        ),
        Arc::new(ghidra::program::get_plate_comment),
    );
    registry.register(
        descriptor(
            "get_program_options",
            ToolClass::Read,
            "ghidra",
            "Program options with types and values, optionally one group (paged)",
            target_and(with_page(json!({"group": {"type": "string"}})), &[]),
        ),
        Arc::new(ghidra::program::get_program_options),
    );
    registry.register(
        descriptor(
            "get_project_info",
            ToolClass::Read,
            "ghidra",
            "Fathom's cached Ghidra project for the target, read from the state dir",
            target_schema(),
        ),
        Arc::new(ghidra::program::get_project_info),
    );
    registry.register(
        descriptor(
            "get_property",
            ToolClass::Read,
            "ghidra",
            "Value of one user property map at one address",
            target_and(
                json!({"address": {"type": "string"}, "map": {"type": "string"}}),
                &["address", "map"],
            ),
        ),
        Arc::new(ghidra::program::get_property),
    );
    registry.register(
        descriptor(
            "get_struct_layout",
            ToolClass::Read,
            "ghidra",
            "Defined components of a structure or union, with undefined regions",
            target_and(json!({"name": {"type": "string"}}), &["name"]),
        ),
        Arc::new(ghidra::types::get_struct_layout),
    );
    registry.register(
        descriptor(
            "get_type_size",
            ToolClass::Read,
            "ghidra",
            "Size a type expression denotes ('char *', 'uint[16]'), derived by a stated grammar",
            target_and(json!({"type": {"type": "string"}}), &["type"]),
        ),
        Arc::new(ghidra::types::get_type_size),
    );
    registry.register(
        descriptor(
            "get_valid_data_types",
            ToolClass::Read,
            "ghidra",
            "Built-in and program-defined data type names (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::types::get_valid_data_types),
    );
    registry.register(
        descriptor(
            "get_xrefs_from",
            ToolClass::Read,
            "ghidra",
            "References recorded from one address (paged)",
            target_and(
                with_page(json!({"address": {"type": "string"}})),
                &["address"],
            ),
        ),
        Arc::new(ghidra::xrefs::get_xrefs_from),
    );
    registry.register(
        descriptor(
            "get_xrefs_to",
            ToolClass::Read,
            "ghidra",
            "References to one address, with referencing functions (paged)",
            target_and(
                with_page(json!({"address": {"type": "string"}})),
                &["address"],
            ),
        ),
        Arc::new(ghidra::xrefs::get_xrefs_to),
    );
    registry.register(
        descriptor(
            "infer_struct",
            ToolClass::Read,
            "struct",
            "Infer the layout of an unknown binary format from 2-32 sample \
             files: constant/magic runs, lengths, counts, checksums, times, \
             offsets, strings, record tables, trailers, and a Kaitai draft. \
             The layout is a hypothesis from the samples, not a proof.",
            json!({
                "type": "object",
                "properties": {
                    "files": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 2,
                        "maxItems": 32,
                        "description": "Sample files of one format, under a target root. 3+ that differ in size find counts and lengths."
                    },
                    "max_kb": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65536,
                        "description": "KiB read per sample (default 1024). Whole-file checksums need the whole file under this."
                    }
                },
                "required": ["files"],
                "additionalProperties": false
            }),
        ),
        Arc::new(structinfer::infer_struct),
    );
    registry.register(
        descriptor(
            "inspect_artifact",
            ToolClass::Read,
            "artifact",
            "File identity and classification, or a bounded directory inventory",
            target_schema(),
        ),
        Arc::new(artifact::inspect_artifact),
    );
    registry.register(
        descriptor(
            "inspect_beam_module",
            ToolClass::Read,
            "beam",
            "BEAM module census: IFF chunk inventory, atom table, imports, \
             exports, locals, and lambdas resolved through the atom table, \
             Code header cross-checked against the function tables, literal \
             table walked as external terms; the opcode stream is \
             inventoried, never decoded",
            target_schema(),
        ),
        Arc::new(beam::inspect_beam_module),
    );
    registry.register(
        descriptor(
            "inspect_binary_layout",
            ToolClass::Read,
            "native-layout",
            "Container layout and mitigation candidates, read directly (no engine)",
            target_schema(),
        ),
        Arc::new(layout::inspect_binary_layout),
    );
    registry.register(
        descriptor(
            "inspect_fbx_binary",
            ToolClass::Read,
            "mesh",
            "Census one FBX binary file: header version and the node-tree \
             name census (geometry/model/material/deformer counts). \
             Property payloads are skipped by declared length, never \
             interpreted",
            target_schema(),
        ),
        Arc::new(mesh::inspect_fbx_binary),
    );
    registry.register(
        descriptor(
            "census_detour_navmesh",
            ToolClass::Read,
            "mesh",
            "Census one Detour navmesh tile-data file (a stream of \
             dtMeshHeader-framed tile blobs, version 7): tile count, \
             per-tile and total polygon/vertex/link counts, detail-mesh \
             and BV-node counts, off-mesh connection count, the polyref \
             width resolved by exact fit (32 or 64; undetermined when \
             the stream carries no links), and union bounds. Payload \
             sections are sized and skipped by header counts, never \
             interpreted; no navmesh is generated and no path is queried",
            target_schema(),
        ),
        Arc::new(mesh::census_detour_navmesh),
    );
    registry.register(
        descriptor(
            "inspect_gamemaker_datawin",
            ToolClass::Read,
            "gamemaker",
            "Census one GameMaker data.win: the FORM chunk table (walked \
             exactly to the FORM end), GEN8 display/file names, the STRG \
             string table, and entry counts for the standard count + \
             offset-table chunks",
            target_schema(),
        ),
        Arc::new(gamemaker::inspect_gamemaker_datawin),
    );
    registry.register(
        descriptor(
            "inspect_gltf_model",
            ToolClass::Read,
            "mesh",
            "Census one glTF model (.gltf JSON or .glb): nodes, meshes \
             with per-primitive morph-target counts and target names, \
             skins with joint counts, animations, materials. Buffers \
             are not decoded",
            target_schema(),
        ),
        Arc::new(mesh::inspect_gltf_model),
    );
    registry.register(
        descriptor(
            "census_gltf_geometry",
            ToolClass::Read,
            "mesh",
            "Geometry census of one glTF model (.gltf JSON or .glb):              decode POSITION and index accessors and measure counts,              local and world bounds, unique positions, connected              components, and the boundary/manifold/nonmanifold edge              census. Single-buffer files only; external or data-URI              buffers are refused by name",
            target_schema(),
        ),
        Arc::new(mesh::census_gltf_geometry),
    );
    registry.register(
        descriptor(
            "census_tauri_assets",
            ToolClass::Read,
            "game",
            "Embedded-asset census of one Tauri v2 ELF binary: walk the .data.rel.ro asset table, resolve key/value pointers through R_X86_64_RELATIVE relocations, brotli-decode each value in memory, and report the asset manifest (paths, stored/decoded sizes, SHA-256 of decoded bytes). Census only; nothing is extracted to disk. Non-ELF targets and binaries without a Tauri asset table are refused by name",
            target_schema(),
        ),
        Arc::new(tauri::census_tauri_assets),
    );
    registry.register(
        descriptor(
            "census_pgmmv_project",
            ToolClass::Observe,
            "game",
            "Census one Pixel Game Maker MV (AGTK) project document (data/project.json): folder-expanded leaf counts for scenes, objects, animations and texts, placed scene parts, action and link totals, the command vocabulary and link-condition vocabulary with counts, registered plugin files, and the player object id. Fail-closed: a non-JSON payload or a document missing an identity list (sceneList / objectList / animationList) is refused by name",
            target_schema(),
        ),
        Arc::new(pgmmv::census_pgmmv_project),
    );
    registry.register(
        descriptor(
            "decrypt_pgmmv_resources",
            ToolClass::Observe,
            "game",
            "Decrypt a whole Pixel Game Maker MV (AGTK) Resources tree (the stock PGMMV 'enc' resource scheme): the operative key is unwrapped from the tree's own data/info.json (Weakfish-CBC unwrap under the scheme's fixed IV, NUL padding stripped; the key itself is never written anywhere — the manifest carries its length and SHA-256 only), then every 'enc'-framed file is decrypted with its per-file length-mutated subkey (Weakfish-CBC for operative keys of 8 bytes or fewer, Twofish-CBC for longer keys) and verified mechanically by class (PNG/GIF/Ogg/RIFF magic, a full JSON parse for .json, UTF-8 for .js). Unframed files carry through byte-identical. A file failing decryption or verification is refused by name, written nowhere, and named in the deterministic pgmmv-decryption-manifest.json at the output root, which is also the verb's evidence finding. A target without a readable data/info.json key refuses the whole call before any file is touched; originals are never modified",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(pgmmv_decrypt::decrypt_pgmmv_resources),
    );
    registry.register(
        descriptor(
            "inspect_archive_container",
            ToolClass::Read,
            "archive",
            "Archive container census by signature: a ZIP archive is censused in full (see inspect_zip_archive), and a RAR archive's container is censused in full (see inspect_rar_archive; its compressed entries are refused at extraction as rar_codec_unsupported) — a RAR signature past an SFX stub routes to the RAR census too; 7z archives are refused by name with the reason and the cure scope — no decoder for that stack exists in the estate, and a partial census of it would be fabrication",
            target_schema(),
        ),
        Arc::new(archive::inspect_archive_container),
    );
    registry.register(
        descriptor(
            "inspect_godot_pck",
            ToolClass::Read,
            "godot",
            "Godot PCK archive inventory: header, directory entries with \
             content hashes and MD5 cross-checks; encrypted, sparse, and \
             unreadable entries are explicit unknowns. With the optional \
             encryption_key (the 64-hex script encryption key), encrypted \
             directories and entries are decrypted and verified; texture \
             entries (.ctex/.stex) carry their PNG/WebP payload facts",
            target_and(
                json!({
                    "encryption_key": {
                        "type": "string",
                        "description": "Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted)",
                    },
                }),
                &[],
            ),
        ),
        Arc::new(godot::inspect_godot_pck),
    );
    registry.register(
        descriptor(
            "extract_godot_pck",
            ToolClass::Observe,
            "godot",
            "Extract the files of a Godot PCK archive (formats 1-4) into an \
             output directory under a target root, with a manifest: every \
             entry's content is verified against the directory MD5 before \
             it is written and a mismatch is refused; entry paths are \
             confined to the output directory. With the optional entry \
             argument, only that one entry is extracted. Encrypted entries \
             extract only with the optional encryption_key; removal, \
             delta, and sparse-bundle entries carry no content in the pack",
            target_and(
                json!({
                    "entry": {
                        "type": "string",
                        "description": "Optional single entry path to extract, exactly as named in the archive directory",
                    },
                    "encryption_key": {
                        "type": "string",
                        "description": "Optional Godot script encryption key: 64 hexadecimal characters (0x prefix accepted)",
                    },
                    "output_dir": {
                        "type": "string",
                        "description": "Output directory under a configured target root",
                    },
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(godot::extract_godot_pck),
    );
    registry.register(
        descriptor(
            "census_godot_project",
            ToolClass::Read,
            "godot",
            "Census one extracted Godot project tree (the directory form \
             extract_godot_pck produces): the project configuration surface \
             (project.godot parsed; project.binary walked with a bounded ECFG \
             Variant reader that stops named at the first unsized value), \
             every .tscn/.tres text resource parsed to its node tree with \
             script attachments and its ext_resource table resolved within \
             the project, the script inventory (decompiled .gd sources from \
             the optional scripts_dir overlay or in-tree, .gdc bytecode \
             paired or unpaired), and every scene emitted in the \
             estate-scene-spec/1 form for the torogao/lumen scene model. \
             Every file is accounted in the coverage ledger; nothing is \
             executed",
            target_and(
                json!({
                    "scripts_dir": {
                        "type": "string",
                        "description": "Optional decompiled-source tree whose .gd files pair against the project's .gdc bytecode by project-relative path",
                    },
                    "scene_spec_version": {
                        "type": "integer",
                        "description": "estate-scene-spec version to emit: 1 (default) or 2 (parentage by path with stated detachment, per-document script measures)",
                    },
                }),
                &[],
            ),
        ),
        Arc::new(godot_project::census_godot_project),
    );
    registry.register(
        descriptor(
            "decode_godot_textures",
            ToolClass::Observe,
            "godot",
            "Decode Godot GST2 texture containers (.ctex CompressedTexture2D and the custom .scaledtex ScaledCompressedTexture2D layout) from one file or a directory tree to PNG files under an output directory, with a manifest accounting for every texture found: source and decoded SHA-256, dimensions, payload format, or the named refusal (truncated, lying dimensions, unknown or unimplemented format, raw or Basis payload). Per-file byte and pixel bounds and a total output byte bound apply",
            target_and(
                json!({
                    "output_dir": {
                        "type": "string",
                        "description": "Output directory under a configured target root",
                    },
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(godot::decode_godot_textures),
    );
    registry.register(
        descriptor(
            "transcode_godot_audio",
            ToolClass::Observe,
            "godot",
            "Transcode Godot audio wrapper resources (.oggvorbisstr AudioStreamOggVorbis and .sample AudioStreamWAV, the RSRC binary resources the Godot importer writes) from one file or a directory tree to Ogg Vorbis and WAV files under an output directory, with a manifest accounting for every audio file found: source and transcoded SHA-256, format facts, or the named refusal. Ogg payloads are the source Vorbis packets re-framed with the packet sequence's own granule positions (no re-encode); WAV payloads are 16-bit PCM (QOA decoded with the reference LMS decoder, PCM carried directly, IMA-ADPCM refused by name)",
            target_and(
                json!({
                    "output_dir": {
                        "type": "string",
                        "description": "Output directory under a configured target root",
                    },
                }),
                &["output_dir"],
            ),
        ),
        Arc::new(godot_audio::transcode_godot_audio),
    );
    registry.register(
        descriptor(
            "decode_godot_save",
            ToolClass::Read,
            "godot",
            "Read Godot save/state files to typed JSON documents: JSON-lines \
             saves (user://globals.save and user://<name>.save, plus the \
             hex-encoded JSON export form), game-data JSON, ConfigFile text \
             (.cfg and project.godot), .tres text resources (Variant text \
             values typed: scalars native, constructors and non-string-keyed \
             dictionaries as $t/$v), and .res/.scn binary resources (RSRC \
             plain or RSCC compressed: header, string table, external and \
             internal resource tables, every internal resource's properties \
             in the binary parse_variant dialect; objects decode structurally \
             as resource references, never instantiated). A directory target \
             walks the whole tree and accounts every file: parsed, failed \
             with the reason named, or inventoried as not save-shaped. \
             Encrypted saves and binary Variant (store_var) streams are \
             refused by name -- the vanguard census found zero of either",
            target_schema(),
        ),
        Arc::new(godot_save::decode_godot_save),
    );
    registry.register(
        descriptor(
            "inspect_gpu_code_object",
            ToolClass::Read,
            "gpu",
            "GPU code-object census: a standalone AMDGPU ELF (target from \
             e_flags, kernel symbols with descriptor presence, NT_AMDGPU_METADATA \
             note decoded from MessagePack or YAML), a Clang offload bundle, or \
             a host binary with bundles embedded; instruction streams are \
             inventoried, never disassembled",
            target_schema(),
        ),
        Arc::new(gpu::inspect_gpu_code_object),
    );
    registry.register(
        descriptor(
            "inspect_pe_resources",
            ToolClass::Read,
            "pe",
            "PE resource census: the .rsrc directory walked to its \
             leaves — RT_DIALOG templates decoded (classic and \
             DLGTEMPLATEEX), RT_GROUP_ICON reassembled into .ico \
             form and hashed, RT_BITMAP reassembled into .bmp \
             form, RT_MANIFEST inlined, RCDATA fingerprinted; \
             header facts carry architecture, subsystem, DLL \
             characteristics, sections, and .NET presence",
            target_schema(),
        ),
        Arc::new(resources::inspect_pe_resources),
    );
    registry.register(
        descriptor(
            "inspect_protected_bundle",
            ToolClass::Read,
            "unity",
            "Unity protected-bundle census (MPAB1 .pab, MPSC1 .pscn): header \
             fields, body/payload extents and hashes, encryption indicators \
             (entropy, chi-square, block alignment, repeated-block scan), the \
             MPSC1 embedded UnityFS node directory, and the join against the \
             sidecar manifests. No decryption is attempted; a missing key is \
             stated per file, never guessed",
            target_schema(),
        ),
        Arc::new(mpab::inspect_protected_bundle),
    );
    registry.register(
        descriptor(
            "inspect_python_artifact",
            ToolClass::Read,
            "python",
            "Python artifact census: a .pyc (PEP 552 header facts and the \
             code-object tree — functions, classes, lambdas, names, string \
             constants — read with a bounded marshal reader) or a PyInstaller \
             archive (CArchive TOC with stored-byte SHA-256 per entry and the \
             nested PYZ module census); bytecode instructions are not decoded",
            target_schema(),
        ),
        Arc::new(python::inspect_python_artifact),
    );
    registry.register(
        descriptor(
            "census_python_app",
            ToolClass::Read,
            "python",
            "Python application tree census: every .pyc inventoried with its              interpreter version identified from the header magic, .py sources with              their imports and the in-tree module graph, distribution metadata and              entry points, and web-framework route literals",
            target_schema(),
        ),
        Arc::new(pycensus::census_python_app),
    );
    registry.register(
        descriptor(
            "census_pe_exception_directory",
            ToolClass::Read,
            "pe",
            "PE exception-directory census: the section table (names, \
             sizes, entropy class), all sixteen data directories, a \
             validity parse of the RUNTIME_FUNCTION table at the \
             exception directory's declared location and at the .pdata \
             section's raw bytes, and the divergence verdict — agree, \
             relocated (the genuine table lives under another section \
             name: the protection-marker signal), or invalid — with the \
             violation counts behind it",
            target_schema(),
        ),
        Arc::new(pe_exception::census_pe_exception_directory),
    );
    registry.register(
        descriptor(
            "census_skipdata_disassembly",
            ToolClass::Read,
            "pe",
            "Skipdata disassembly census (the R1/R2B pattern for protected PEs whose .pdata is void): int3 segmentation of .text (runs of >= 2 0xCC bytes) in place of the exception directory, skipdata decode with an invalid-instruction guard over caller-named ranges  --  instruction counts, data-byte counts with the strict-decode stop address each range's counts depend on, direct and indirect call accounting, RIP-relative references, and object-lane/indexed memory-operand accounting  --  plus a verified caller census: raw E8 rel32 candidates over .text, each counted only when a skipdata decode of its containing segment confirms the call at that address",
            target_and(
                json!({
                    "image_base": {"type": "string", "description": "Image base as a hexadecimal string; ranges and call targets are virtual addresses under it (default 0x180000000)"},
                    "call_targets": {"type": "array", "items": {"type": "string"}, "description": "Caller-census targets as hexadecimal strings (bounded at 16)"},
                    "ranges": {"type": "array", "items": {"type": "object", "properties": {"start": {"type": "string"}, "end": {"type": "string"}}, "required": ["start", "end"], "additionalProperties": false}, "description": "Ranges to decode and account, as hexadecimal start/end virtual addresses inside .text (bounded at 64)"}
                }),
                &[],
            ),
        ),
        Arc::new(skipdata_census::census_skipdata_disassembly),
    );
    registry.register(
        descriptor(
            "decode_protected_metadata",
            ToolClass::Observe,
            "unity",
            "Invert the vendor-protected IL2CPP metadata repack characterised by the Hypnosis2 metadata rung: fits the repack's head size and counter-XOR phases from in-file anchors (the string-literal chain, the heap anchor strings, the ECMA token series), derives every section count from the plaintext typedef table, undoes the 36-byte method repack, and writes the reconstructed standard v29 global-metadata.dat plus a manifest of what was recovered, synthesized and refused. No GameAssembly-side input is needed. A file that fails any stage — including a standard, unprotected metadata file — is refused by name with no partial output",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(protected_metadata::decode_protected_metadata),
    );
    registry.register(
        descriptor(
            "inspect_iostore_container",
            ToolClass::Read,
            "unreal",
            "Census one Unreal IoStore container (.utoc): the header \
             facts for any TOC version, and for version 8 the full chunk \
             directory — chunk and block counts, the compression method \
             table, per-type chunk counts, the directory index mount \
             point, and the retained chunk list export. The directory \
             index entries and the hash-lookup table are recorded, not \
             interpreted",
            target_schema(),
        ),
        Arc::new(iostore::inspect_iostore_container),
    );
    registry.register(
        descriptor(
            "inspect_dmx_file",
            ToolClass::Read,
            "source",
            "Census one DMX file (Valve Datamodel eXchange): the header and \
             encoding facts for the keyvalues2 text encoding and binary \
             versions 1-5 and 9, the full element and attribute census with \
             reference accounting, and the Source 1 model / animation / \
             session sections \u{2014} joints, the combination-operator flex \
             system (input controls, domination rules, vertex delta states \
             with their corrected flags), channels and logs, and session \
             structure \u{2014} when that vocabulary is present",
            target_schema(),
        ),
        Arc::new(dmx::inspect_dmx_file),
    );
    registry.register(
        descriptor(
            "inspect_mhy1_container",
            ToolClass::Read,
            "unity",
            "Census one miHoYo mhy1 block container (.blk, Zenless Zone Zero): the header facts after the mhynewec header transform, and — when an Oodle decoder is configured — the full bundle index of every sub-container in the file (entry names, flags, payload offsets and sizes, the trailing block records, and the block/entry/payload arithmetic; blocks_match_payload accounts every sub-container's declared blocks against the file's payload bytes, and is null — refused, with the reason in payload_accounting_note — when a sub-container's index cannot be read)",
            target_schema(),
        ),
        Arc::new(mhy1::inspect_mhy1_container),
    );
    registry.register(
        descriptor(
            "decode_mhy1_container",
            ToolClass::Read,
            "unity",
            "Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end:              every sub-container's payload blocks are descrambled and decompressed              (Oodle family via the configured ooz decoder), entries are reassembled              from the uncompressed space, verified against their index sizes and              SHA-256 hashed; blocks that cannot decode are reported by name with              their reason",
            target_schema(),
        ),
        Arc::new(mhy1::decode_mhy1_container),
    );
    registry.register(
        descriptor(
            "decode_mhy1_payload",
            ToolClass::Read,
            "unity",
            "Decode one miHoYo mhy1 block container (.blk, Zenless Zone Zero) end to end with the estate Kraken decoder: every sub-container's payload blocks are descrambled and decompressed in-process (Oodle Kraken; no external decoder is configured or consulted), entries are reassembled from the uncompressed space, verified against their index sizes and SHA-256 hashed; every block is accounted in the document — decoded with its hash, or failed with its named reason",
            target_schema(),
        ),
        Arc::new(mhy1::decode_mhy1_payload),
    );
    registry.register(
        descriptor(
            "inspect_renpy_archive",
            ToolClass::Read,
            "renpy",
            "Ren'Py RPA archive census (RPA-3.0 and RPA-2.0): header and key facts, \
             a restricted data-only pickle interpreter for the index (never a real \
             unpickler), and SHA-256 of every segment's stored bytes; the format \
             carries no content anchor and the census says so",
            target_schema(),
        ),
        Arc::new(renpy::inspect_renpy_archive),
    );
    registry.register(
        descriptor(
            "inspect_rgss_archive",
            ToolClass::Read,
            "rpgmaker",
            "RPG Maker RGSS archive census (RGSSAD version 1 and version 3): \
             entry names, sizes, and SHA-256 of every entry's decrypted payload",
            target_schema(),
        ),
        Arc::new(rpgmaker::inspect_rgss_archive),
    );
    registry.register(
        descriptor(
            "inspect_unity_bundle",
            ToolClass::Read,
            "unity",
            "Unity UnityFS bundle (formats 6-8) or standalone SerializedFile \
             (versions 9-22) census: blocks-info directory (LZ4; LZMA reported, \
             never decoded), per-file type/object summaries with type trees \
             skipped, and the data hash recorded as an unverified fact",
            target_schema(),
        ),
        Arc::new(unity::inspect_unity_bundle),
    );
    registry.register(
        descriptor(
            "inspect_uasset_package",
            ToolClass::Read,
            "unreal",
            "Census one Unreal .uasset package summary: the name table, \
             import map (class package, class, name), and export map \
             (objects with resolved classes and serial sizes) under the \
             two corpus-proven summary layouts. Property data is out of \
             scope by design",
            target_schema(),
        ),
        Arc::new(uasset::inspect_uasset_package),
    );
    registry.register(
        descriptor(
            "census_uasset",
            ToolClass::Read,
            "unreal",
            "Census one Unreal .uasset package's export payloads (UE5 layout): \
             per-export tagged property streams in the complete-type-name form \
             with scalar, name, enum, object-index, scalar-array and known-layout \
             struct values decoded, AssetImportData JSON-string payloads validated, \
             native payload tails counted per export, and MetaData maps counted \
             as a named residue",
            target_schema(),
        ),
        Arc::new(uasset::census_uasset),
    );
    registry.register(
        descriptor(
            "census_zen_package",
            ToolClass::Read,
            "unreal",
            "Census one Unreal Zen (IoStore) package (zen-package/1): the \
             offset-table-first header, the name map (big-endian length \
             table, UTF-16-flagged names), the export map and the \
             export-bundle walk, feeding the shared export-data core — \
             tagged property streams decode through the same payload \
             rung as census_uasset; unversioned property streams are \
             classified and counted when no schema is given, and \
             decoded against an operator-supplied .usmap schema \
             (optional `schema` path, optional `class_overrides` map of \
             export name to schema class) when one is: a schema that \
             does not parse refuses the whole call, and a payload that \
             disagrees with the schema is a named schema_mismatch \
             refusal, never a partial decode",
            target_and(
                json!({
                    "schema": {"type": "string", "description": "Optional .usmap schema path under a configured target root; enables unversioned-stream decoding"},
                    "class_overrides": {"type": "object", "description": "Optional map of export name to schema class name, taking precedence over export-map and name-prefix class resolution", "additionalProperties": {"type": "string"}},
                }),
                &[],
            ),
        ),
        Arc::new(uasset::census_zen_package),
    );
    registry.register(
        descriptor(
            "census_usmap",
            ToolClass::Read,
            "unreal",
            "Census one Unreal .usmap schema artefact: the mapping is \
             parsed whole (format versions 0-5; a newer version or a \
             malformed body refuses the call by name, never partially \
             applies) and reported as version, engine version, and the \
             name, enum and struct table sizes; with the optional \
             `class` argument the answer carries that class's \
             flattened slot list (super chain first, non-serialized \
             slots named as gaps) with readable property types, and \
             with the optional `enum` argument that enum's value \
             table — a queried class or enum the schema does not \
             define is a named refusal",
            target_and(
                json!({
                    "class": {"type": "string", "description": "Optional schema class name to answer with its flattened slot list"},
                    "enum": {"type": "string", "description": "Optional schema enum name to answer with its value table"},
                }),
                &[],
            ),
        ),
        Arc::new(uasset::census_usmap),
    );
    registry.register(
        descriptor(
            "recover_zen_schema",
            ToolClass::Observe,
            "unreal",
            "Recover the Zen unversioned-property schema (.usmap) of one \
             Unreal Engine Windows shipping executable from its own static \
             reflection registration data (class records, lazy-getter \
             descriptor entries, struct and enum descriptors), written as \
             schema.usmap into an output directory under a target root. \
             Static analysis only: the target is read as bytes and never \
             executed. The lazy-construction helper is discovered from \
             the getter census, never assumed; owners whose super struct \
             or property types cannot be resolved from the binary are \
             excluded from the schema and reported by name, never \
             guessed; the emitted schema is re-parsed whole before it \
             is claimed",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(zen_schema::recover_zen_schema),
    );
    registry.register(
        descriptor(
            "inspect_unreal_pak",
            ToolClass::Read,
            "unreal",
            "Unreal Engine pak (versions 11 and 12) census: footer and index SHA-1 \
             verification, full-directory paths, encoded-entry decode cross-checked \
             against data-area headers, stored-byte SHA-1 verification for every \
             entry; with the optional encryption_key (hex or base64) an encrypted \
             index and encrypted entries are decrypted and held to the same \
             SHA-1 gates; without one, encrypted entries are reported, never \
             decrypted",
            target_and(
                json!({
                    "encryption_key": {"type": "string", "description": "Optional pak encryption key: 64 hexadecimal characters (0x prefix accepted) or base64 for 32 bytes"},
                }),
                &[],
            ),
        ),
        Arc::new(unreal::inspect_unreal_pak),
    );
    registry.register(
        descriptor(
            "inspect_system4_afa",
            ToolClass::Read,
            "system4",
            "Census one AliceSoft System4 .afa archive (AFAH v3): header, \
             the encrypted index region's size and byte distribution \
             (reported as encrypted-not-decoded; its key is not in the \
             holding), and a signature carve of the plain file data — \
             QNT image headers with dimensions, Ogg page/BOS/EOS \
             counts, EX HEAD/EXTF pairs. No entry extraction: the \
             index is encrypted",
            target_schema(),
        ),
        Arc::new(system4::inspect_system4_afa),
    );
    registry.register(
        descriptor(
            "inspect_system4_ain",
            ToolClass::Read,
            "system4",
            "Census one AliceSoft System4 .ain scenario: AI2 header, \
             zlib-inflated section table (VERS/CODE by declared size, \
             MSG by record walk, ENUM by name walk, the remaining \
             count sections located by a chain scan that must tile \
             exactly or the file is refused). The MSG string table's \
             transform is recovered: with the operator's seat-held \
             key file (FATHOM_SYSTEM4_MSG_KEY_FILE) the rung reports \
             decoded-distribution statistics under a fail-closed \
             likelihood validation; without one it reports the layer \
             as key-not-provided. String content is never emitted",
            target_schema(),
        ),
        Arc::new(system4::inspect_system4_ain),
    );
    registry.register(
        descriptor(
            "inspect_system4_ex",
            ToolClass::Read,
            "system4",
            "Census one AliceSoft System4 EX data-table file: the \
             HEAD/DATA chunk walk must tile the file; HEAD declares \
             the EXTF field family and field count, and DATA \
             payloads are decoded (popcount-rotation descramble, \
             bounded inflate to the declared size) and walked \
             under the six-type table grammar — counts and \
             structural validation only, decoded content is \
             never emitted. An AFA v3 container target is carved \
             for its EX HEAD/DATA pairs and each pair is decoded \
             the same way",
            target_schema(),
        ),
        Arc::new(system4::inspect_system4_ex),
    );
    registry.register(
        descriptor(
            "inspect_xp3_archive",
            ToolClass::Read,
            "kirikiri",
            "Census one KiriKiri .xp3 archive: index form (plain or \
             zlib-compressed), per-entry names, original/stored \
             sizes, segment counts and compression, protection flags",
            target_schema(),
        ),
        Arc::new(kirikiri::inspect_xp3_archive),
    );
    registry.register(
        descriptor(
            "inspect_vpk_archive",
            ToolClass::Read,
            "source",
            "Census one Valve VPK _dir archive: version, tree size, \
             per-entry paths, CRC32s, preload sizes, archive \
             placement (embedded vs numbered chunk), totals",
            target_schema(),
        ),
        Arc::new(source::inspect_vpk_archive),
    );
    registry.register(
        descriptor(
            "extract_vpk_archive",
            ToolClass::Observe,
            "source",
            "Extract a Valve VPK _dir archive's entries into an \
             output directory under a target root, with a manifest: \
             an entry is written only when its stored CRC32 \
             verifies over preload + remainder; CRC mismatches, \
             missing external chunks, unsafe paths and budget \
             overruns are recorded by name, never written",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(source::extract_vpk_archive),
    );
    registry.register(
        descriptor(
            "inspect_mdl_model",
            ToolClass::Read,
            "source",
            "Census one Source .mdl model (versions 44-49, 54): \
             header, bones, hitbox sets, textures and CD paths, \
             skin families, body parts and meshes, the flex \
             system (descriptors, controllers, rules with \
             reconstructed expressions), pose parameters, \
             attachments, IK chains, animations and sequences, \
             plus companion-file presence",
            target_schema(),
        ),
        Arc::new(source::inspect_mdl_model),
    );
    registry.register(
        descriptor(
            "extract_mdl_model",
            ToolClass::Observe,
            "source",
            "Decompile one Source .mdl with its .vvd/.vtx (and \
             .ani) companions into QC + SMD + VTA under an output \
             directory, with a manifest gating each stage \
             (skeleton, geometry incl. LODs, flexes, animations) \
             separately; companion checksums must agree with the \
             MDL or the run refuses",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(source_decompile::extract_mdl_model),
    );
    registry.register(
        descriptor(
            "decompile_mdl_model",
            ToolClass::Execute,
            "source",
            "Decompile a Source .mdl model set with the pinned \
             Crowbar X engine (operator-configured source_engine \
             path, hashed into the evidence): refuses incomplete \
             sets (missing .vvd or .dx90.vtx) and unsupported \
             versions before the engine runs, bounds the \
             invocation (process group, capped output, timeout), \
             and censuses the emitted QC/SMD/VTA set, \
             cross-checked against the clean-room MDL census, \
             before depositing it with a manifest (Lane B wrap, \
             carried at the 2026-12-04 canonical landing as the \
             clean-room build's validation/oracle path)",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(source_wrap::decompile_mdl_model),
    );
    registry.register(
        descriptor(
            "inspect_rar_archive",
            ToolClass::Read,
            "archive",
            "RAR archive census (RAR4 and RAR5, from RARLAB's published container notes): the header walk per entry — name, compression method and dictionary, split/solid/encryption flags, CRC-32, packed and declared sizes — with every header CRC verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Stored entries are verified against the declared CRC-32 at extraction (extract_rar_archive); compressed entries are refused there as rar_codec_unsupported, and archives with encrypted headers are refused by name",
            target_schema(),
        ),
        Arc::new(archive::inspect_rar_archive),
    );
    registry.register(
        descriptor(
            "inspect_zip_archive",
            ToolClass::Read,
            "archive",
            "ZIP archive census (classic and ZIP64): the central directory per entry — name, compression method, CRC-32, stored and declared sizes, local-header offset — with every local header and data extent verified. The reader is seek-based, so multi-gigabyte wrappers census without being materialised. Declared CRCs are verified at extraction (extract_zip_archive), and the census record says so",
            target_schema(),
        ),
        Arc::new(archive::inspect_zip_archive),
    );
    registry.register(
        descriptor(
            "census_wolf_project",
            ToolClass::Read,
            "wolf",
            "Census one WOLF RPG Editor game tree (an extracted game directory or editor project): .wolf files classed by header (DX-archive vs other-header, with the version field), .dat and .mps files counted with sizes, .project files reported by line count, engine binaries (GamePro.exe / Game.exe / Config.exe) named, and the whole tree reconciled by file/byte totals over a sorted (path, size) manifest digest",
            target_schema(),
        ),
        Arc::new(wolf::census_wolf_project),
    );
    registry.register(
        descriptor(
            "inspect_wolf_archive",
            ToolClass::Read,
            "wolf",
            "Census one WOLF RPG Editor DXA archive (.wolf; DXA v5/v6/v8): the crypt mode is proven, not assumed — the built-in mode table plus the Pro key derived from the game's key file (Data/Game.wolf, derivable via the key_file argument) are tried until a parse succeeds and its smallest entry decodes; the census then reports format, crypt version and mode, and the entry table (names, declared sizes, data offsets, per-file-key presence). A derived Pro key is reported by SHA-256 and length only, never as key material. Declared sizes are verified at extraction",
            target_and(
                json!({"key_file": {"type": "string", "description": "Pro key file (e.g. Data/Game.wolf) under a configured target root; default: searched beside the archive"}}),
                &[],
            ),
        ),
        Arc::new(wolf::inspect_wolf_archive),
    );
    registry.register(
        descriptor(
            "extract_wolf_archive",
            ToolClass::Observe,
            "wolf",
            "Extract the files of one WOLF RPG Editor DXA archive (.wolf; DXA v5/v6/v8) into an output directory under a target root, with a manifest: the crypt mode is proven as in inspect_wolf_archive (built-in table plus the derived Pro key from the game's key file, or the key_file argument), every written file is verified against its declared size before landing and hashed (SHA-256) in the manifest, decode failures are refused per entry by name, and entry paths are confined to the output directory. Extraction is byte-faithful: the anti-extraction prefix some titles prepend to data files is preserved, never stripped",
            target_and(
                json!({"key_file": {"type": "string", "description": "Pro key file (e.g. Data/Game.wolf) under a configured target root; default: searched beside the archive"}, "output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(wolf::extract_wolf_archive),
    );
    registry.register(
        descriptor(
            "unprotect_wolf_data",
            ToolClass::Observe,
            "wolf",
            "Remove the WOLF RPG Editor Pro protection from a BasicData tree: the tree named by target is copied into output_dir first and the unprotection runs over the copy only (v3.5: the six protected .dat payloads decrypted in the copy, the copy's originals kept under its backup/; v1: decrypted copies under unprotected/; other generations refused by name). The target tree is never written. Per-file outcomes (unprotected / not_protected / failed with reason) are reported",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Output directory under a configured target root"}}),
                &["output_dir"],
            ),
        ),
        Arc::new(wolf::unprotect_wolf_data),
    );
    registry.register(
        descriptor(
            "parse_wolf_data",
            ToolClass::Read,
            "wolf",
            "Structural parse of one WOLF RPG Editor Pro data file (the wolfparse parsers, verified byte-exact at 100% input consumption over the Lanhua corpus): .project schemas, .dat databases (decoded against the sibling .project in the same directory), CommonEvent.dat, Game.dat, MapTree.dat, MapTreeOpenStatus.dat, TileSetData.dat, .mps maps, and the Game.wolf Pro key file (v2 route; v1/CC2 key files refused by name). The result carries the format tag, embedded-string statistics, and headline structure counts; naming output_dir also writes the full parse JSON there. Key material in a Game.wolf parse is carried by SHA-256 only, never emitted",
            target_and(
                json!({"output_dir": {"type": "string", "description": "Optional output directory under a configured target root for the full parse JSON"}}),
                &[],
            ),
        ),
        Arc::new(wolf::parse_wolf_data),
    );
    registry.register(
        descriptor(
            "parse_wolf_save",
            ToolClass::Read,
            "wolf",
            "Decode one WOLF RPG Editor Pro save file (SystemData.sav class): the repeating 128-byte XOR keystream is removed, the plaintext is partitioned into a section map covering 100% of the input (zero runs, small-magnitude i32 arrays with values, opaque spans characterised by entropy and hex prefix, never dropped), and the round-trip check (decode, reassemble, re-encode, byte-compare) is carried in the result. The keystream is reported by SHA-256 and length only",
            target_schema(),
        ),
        Arc::new(wolf::parse_wolf_save),
    );
    registry.register(
        descriptor(
            "census_il2cpp_metadata",
            ToolClass::Observe,
            "unity",
            "Single-file census of one IL2CPP global-metadata.dat: \
             header magic and version, the 31-section table with \
             offsets and sizes, the string-pool count, and the \
             image / assembly / type-definition counts — the last \
             two proven in-document by cross-checks (image type \
             counts sum to the type-definition count; assembly \
             reference counts sum to the referenced-assemblies \
             table). Header data only, no method-body claims. A \
             transformed metadata or a version outside the proven \
             layouts (29, 30, 31) refuses by name",
            target_schema(),
        ),
        Arc::new(il2cpp_metadata::census_il2cpp_metadata),
    );
    registry.register(
        descriptor(
            "census_bepinex_package",
            ToolClass::Observe,
            "unity",
            "Census one extracted BepInEx IL2CPP package root: the \
             Doorstop version and config dialect (target assembly, \
             CoreCLR path), the CoreCLR corlib version, the 14 \
             required bridging assemblies named present/missing, \
             the native detour backend (dobby), and the \
             interop-generation state per the staleness rule \
             (absent / present_no_hash / present_with_hash), with \
             bridging_complete stating whether the bridging \
             surface is whole. A missing assembly is named in the \
             census, not a refusal; a Mono-target package (the \
             preloader as Doorstop target, no [Il2Cpp] section) \
             refuses by name — this census is the IL2CPP dialect. \
             Nothing is loaded, patched, or executed",
            target_schema(),
        ),
        Arc::new(bepinex::census_bepinex_package),
    );
    registry.register(
        descriptor(
            "plan_bepinex_plugins",
            ToolClass::Observe,
            "unity",
            "Plan the BepInEx chainloader load order over a \
             plugins/ tree: plugin.manifest discovery, dedup by \
             GUID with the highest version winning (superseded \
             named), then the dependency-first load order with \
             each plugin's declared hard/soft dependencies and \
             incompatibilities. An incompatibility with a present \
             plugin, a missing hard dependency, a too-low \
             dependency version, and a dependency cycle each \
             refuse by name — never a partial plan. Planning \
             only: nothing is loaded or executed",
            target_schema(),
        ),
        Arc::new(bepinex::plan_bepinex_plugins),
    );
    registry.register(
        descriptor(
            "il2cpp_apply",
            ToolClass::Execute,
            "ghidra-il2cpp",
            "Apply a script.json method/string map to a Ghidra project (headless, idempotent)",
            json!({
                "type": "object",
                "properties": {
                    "map": {"type": "string"},
                    "program": {"type": "string"},
                    "project": {"type": "string"},
                    "project_name": {"type": "string"},
                },
                "required": ["map", "project", "project_name"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(il2cpp::il2cpp_apply),
    );
    registry.register(
        descriptor(
            "il2cpp_decompile",
            ToolClass::Read,
            "ghidra-il2cpp",
            "Decompile one IL2CPP method (by name or 0x RVA) with depth-1 callees",
            json!({
                "type": "object",
                "properties": {
                    "game_namespaces": {"type": "array", "items": {"type": "string"}},
                    "map": {"type": "string"},
                    "method": {"type": "string"},
                    "program": {"type": "string"},
                    "project": {"type": "string"},
                    "project_name": {"type": "string"},
                },
                "required": ["method", "project", "project_name"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(il2cpp::il2cpp_decompile),
    );
    registry.register(
        descriptor(
            "il2cpp_xrefs",
            ToolClass::Read,
            "ghidra-il2cpp",
            "Reference census for IL2CPP addresses, callers grouped and namespace-classified",
            json!({
                "type": "object",
                "properties": {
                    "game_namespaces": {"type": "array", "items": {"type": "string"}},
                    "map": {"type": "string"},
                    "program": {"type": "string"},
                    "project": {"type": "string"},
                    "project_name": {"type": "string"},
                    "targets": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["project", "project_name", "targets"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(il2cpp::il2cpp_xrefs),
    );
    registry.register(
        descriptor(
            "list_analyzers",
            ToolClass::Read,
            "ghidra",
            "Auto-analysis analyzers recorded in the program, with enablement (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_analyzers),
    );
    registry.register(
        descriptor(
            "list_bookmarks",
            ToolClass::Read,
            "ghidra",
            "Bookmarks, optionally filtered by type or category (paged)",
            target_and(
                with_page(json!({
                    "category": {"type": "string"},
                    "type": {"type": "string"},
                })),
                &[],
            ),
        ),
        Arc::new(ghidra::program::list_bookmarks),
    );
    registry.register(
        descriptor(
            "list_calling_conventions",
            ToolClass::Read,
            "ghidra",
            "Calling conventions the program's compiler spec defines",
            target_schema(),
        ),
        Arc::new(ghidra::program::list_calling_conventions),
    );
    registry.register(
        descriptor(
            "list_class_members",
            ToolClass::Read,
            "ghidra",
            "Symbols inside one class namespace (paged)",
            target_and(with_page(json!({"class": {"type": "string"}})), &["class"]),
        ),
        Arc::new(ghidra::program::list_class_members),
    );
    registry.register(
        descriptor(
            "list_classes",
            ToolClass::Read,
            "ghidra",
            "Class namespaces with member counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_classes),
    );
    registry.register(
        descriptor(
            "list_data_items",
            ToolClass::Read,
            "ghidra",
            "Defined data items with types, values, and reference counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_data_items),
    );
    registry.register(
        descriptor(
            "list_data_items_by_xrefs",
            ToolClass::Read,
            "ghidra",
            "Defined data items ranked by references to them (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_data_items_by_xrefs),
    );
    registry.register(
        descriptor(
            "list_data_type_categories",
            ToolClass::Read,
            "ghidra",
            "Data type categories with type and subcategory counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::types::list_data_type_categories),
    );
    registry.register(
        descriptor(
            "list_data_types",
            ToolClass::Read,
            "ghidra",
            "Program data types, optionally filtered by category or kind (paged)",
            target_and(
                with_page(json!({
                    "category": {"type": "string"},
                    "kind": {"type": "string", "enum": ["array", "builtin", "enum",
                        "function_definition", "other", "pointer", "structure", "typedef",
                        "union"]},
                })),
                &[],
            ),
        ),
        Arc::new(ghidra::types::list_data_types),
    );
    registry.register(
        descriptor(
            "list_external_locations",
            ToolClass::Read,
            "ghidra",
            "External (imported) locations, optionally one library (paged)",
            target_and(with_page(json!({"library": {"type": "string"}})), &[]),
        ),
        Arc::new(ghidra::program::list_external_locations),
    );
    registry.register(
        descriptor(
            "list_function_tags",
            ToolClass::Read,
            "ghidra",
            "Function tags defined in the program, with use counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::functions::list_function_tags),
    );
    registry.register(
        descriptor(
            "list_functions",
            ToolClass::Read,
            "ghidra",
            "Function inventory with classifications and signatures; \
             offset/limit page the retained rows",
            inventory_schema(),
        ),
        Arc::new(ghidra::list_functions),
    );
    registry.register(
        descriptor(
            "list_names",
            ToolClass::Read,
            "ghidra",
            "Symbol inventory: addresses, names, types; \
             offset/limit page the retained rows",
            inventory_schema(),
        ),
        Arc::new(ghidra::list_names),
    );
    registry.register(
        descriptor(
            "list_namespaces",
            ToolClass::Read,
            "ghidra",
            "Namespace, class, and library symbols with member counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_namespaces),
    );
    registry.register_not_implemented(
        descriptor(
            "list_open_programs",
            ToolClass::Read,
            "ghidra",
            "Open programs — not implemented: fathom is stateless per call and holds no \
             open-program session (SPEC §4); see list_projects",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
        ),
        "§4 (stateless per-call tools; session binding not implemented)",
    );
    registry.register(
        descriptor(
            "list_option_groups",
            ToolClass::Read,
            "ghidra",
            "Program option groups with option counts (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_option_groups),
    );
    registry.register(
        descriptor(
            "list_project_files",
            ToolClass::Read,
            "ghidra",
            "Domain files in the target's cached Ghidra project (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_project_files),
    );
    registry.register(
        descriptor(
            "list_projects",
            ToolClass::Read,
            "ghidra",
            "Fathom's per-subject Ghidra project caches in the state dir (paged)",
            json!({
                "type": "object",
                "properties": ghidra::query::page_properties(),
                "additionalProperties": false,
            }),
        ),
        Arc::new(ghidra::program::list_projects),
    );
    registry.register(
        descriptor(
            "list_properties",
            ToolClass::Read,
            "ghidra",
            "User property map entries, optionally one map (paged)",
            target_and(with_page(json!({"map": {"type": "string"}})), &[]),
        ),
        Arc::new(ghidra::program::list_properties),
    );
    registry.register(
        descriptor(
            "list_property_maps",
            ToolClass::Read,
            "ghidra",
            "User property maps with value classes and sizes (paged)",
            target_and(with_page(json!({})), &[]),
        ),
        Arc::new(ghidra::program::list_property_maps),
    );
    registry.register(
        descriptor(
            "list_scripts",
            ToolClass::Read,
            "ghidra",
            "Scripts in fathom's provider script dir, with digests",
            fathom_core::registry::empty_schema(),
        ),
        Arc::new(ghidra::program::list_scripts),
    );
    registry.register(
        descriptor(
            "list_strings",
            ToolClass::Read,
            "ghidra",
            "Defined-string inventory with addresses; \
             offset/limit page the retained rows",
            inventory_schema(),
        ),
        Arc::new(ghidra::list_strings),
    );
    registry.register(
        descriptor(
            "match_functions_across_builds",
            ToolClass::Read,
            "native-layout",
            "Line the functions of two builds of a program up (source = older build, \
             target = newer build): staged matching by exact name, Rust name without \
             its compiler hash, identical body bytes, address-masked body bytes, then \
             structural similarity. Pairs flag renames and carry the body comparison; \
             ambiguous candidates are reported, never guessed; functions only one \
             build has are listed as removed (source) and added (target). Read \
             directly from the artifacts with goblin — no Ghidra run needed",
            source_and(json!({}), &[]),
        ),
        Arc::new(function_match::match_functions_across_builds),
    );
    registry.register(
        descriptor(
            "merge_program_documentation",
            ToolClass::Execute,
            "ghidra",
            "Transfer documentation from a documented binary onto every hash-matched function of the target in one transaction; unmatched and ambiguous functions are reported, never guessed (Execute; G3)",
            source_and(json!({}), &[]),
        ),
        Arc::new(ghidra::transfer::merge_program_documentation),
    );
    registry.register(
        descriptor(
            "modify_struct_field",
            ToolClass::Execute,
            "ghidra",
            "Change one structure field's type (Execute; G2)",
            target_and(
                json!({"field": {"type": "string"}, "new_type": {"type": "string"}, "struct": {"type": "string"}}),
                &["field", "new_type", "struct"],
            ),
        ),
        Arc::new(ghidra::write::modify_struct_field),
    );
    registry.register(
        descriptor(
            "move_data_type_to_category",
            ToolClass::Execute,
            "ghidra",
            "Move a data type into a category (Execute; G2)",
            target_and(
                json!({"category": {"type": "string"}, "name": {"type": "string"}}),
                &["category", "name"],
            ),
        ),
        Arc::new(ghidra::write::move_data_type_to_category),
    );
    registry.register(
        descriptor(
            "project_info",
            ToolClass::Read,
            "ghidra",
            "The target's cached Ghidra project as Ghidra reports it",
            target_schema(),
        ),
        Arc::new(ghidra::program::project_info),
    );
    registry.register(
        descriptor(
            "remove_function_tag",
            ToolClass::Execute,
            "ghidra",
            "Remove a tag from a function (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "tag": {"type": "string"}}),
                &["address", "tag"],
            ),
        ),
        Arc::new(ghidra::write::remove_function_tag),
    );
    registry.register(
        descriptor(
            "remove_reference",
            ToolClass::Execute,
            "ghidra",
            "Remove the references between two addresses (Execute; transactional G2 mutation path)",
            target_and(
                json!({"from": {"type": "string"}, "to": {"type": "string"}}),
                &["from", "to"],
            ),
        ),
        Arc::new(ghidra::write::remove_reference),
    );
    registry.register(
        descriptor(
            "remove_struct_field",
            ToolClass::Execute,
            "ghidra",
            "Remove one structure field (Execute; G2)",
            target_and(
                json!({"field": {"type": "string"}, "struct": {"type": "string"}}),
                &["field", "struct"],
            ),
        ),
        Arc::new(ghidra::write::remove_struct_field),
    );
    registry.register(
        descriptor(
            "rename_data",
            ToolClass::Execute,
            "ghidra",
            "Rename the data symbol at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "new_name": {"type": "string"}}),
                &["address", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_data),
    );
    registry.register(
        descriptor(
            "rename_data_type",
            ToolClass::Execute,
            "ghidra",
            "Rename a data type (Execute; G2)",
            target_and(
                json!({"name": {"type": "string"}, "new_name": {"type": "string"}}),
                &["name", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_data_type),
    );
    registry.register(
        descriptor(
            "rename_function",
            ToolClass::Execute,
            "ghidra",
            "Rename a function by its address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "new_name": {"type": "string"}}),
                &["address", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_function),
    );
    registry.register(
        descriptor(
            "rename_function_by_address",
            ToolClass::Execute,
            "ghidra",
            "Rename the function at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "new_name": {"type": "string"}}),
                &["address", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_function_by_address),
    );
    registry.register(
        descriptor(
            "rename_global_variable",
            ToolClass::Execute,
            "ghidra",
            "Rename the global symbol at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "new_name": {"type": "string"}}),
                &["address", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_global_variable),
    );
    registry.register(
        descriptor(
            "rename_label",
            ToolClass::Execute,
            "ghidra",
            "Rename the primary label at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "new_name": {"type": "string"}}),
                &["address", "new_name"],
            ),
        ),
        Arc::new(ghidra::write::rename_label),
    );
    registry.register(
        descriptor(
            "rename_variable",
            ToolClass::Execute,
            "ghidra",
            "Rename a function variable (Execute; G2)",
            target_and(
                json!({"function": {"type": "string"}, "new_name": {"type": "string"}, "variable": {"type": "string"}}),
                &["function", "new_name", "variable"],
            ),
        ),
        Arc::new(ghidra::write::rename_variable),
    );
    registry.register(
        descriptor(
            "scan_key_candidates",
            ToolClass::Read,
            "unreal",
            "Hunt AES-256 key candidates in a binary: sliding-window entropy \
             candidates with false-positive filters, ranked with AES S-box \
             proximity; with pak_target, candidates are verified against the \
             pak and only a candidate that actually decrypts it is reported \
             VERIFIED. Rows carry SHA-256 fingerprints, never key bytes",
            target_and(
                json!({
                    "limit": {"type": "integer", "minimum": 1, "description": "Maximum candidate rows returned (default 32); verified rows always return"},
                    "pak_target": {"type": "string", "description": "Optional pak under a configured target root to verify candidates against"},
                }),
                &[],
            ),
        ),
        Arc::new(keyhunt::scan_key_candidates),
    );
    registry.register(
        descriptor(
            "search_byte_patterns",
            ToolClass::Read,
            "ghidra",
            "Masked byte-pattern search over initialized memory ('48 8b ?? 05'; paged)",
            target_and(
                with_page(json!({"pattern": {"type": "string"}})),
                &["pattern"],
            ),
        ),
        Arc::new(ghidra::search::search_byte_patterns),
    );
    registry.register(
        descriptor(
            "search_data_types",
            ToolClass::Read,
            "ghidra",
            "Case-insensitive substring search over data type paths (paged)",
            target_and(with_page(json!({"query": {"type": "string"}})), &["query"]),
        ),
        Arc::new(ghidra::types::search_data_types),
    );
    registry.register(
        descriptor(
            "search_functions_by_tag",
            ToolClass::Read,
            "ghidra",
            "Functions carrying one tag (exact, case-sensitive; paged)",
            target_and(with_page(json!({"tag": {"type": "string"}})), &["tag"]),
        ),
        Arc::new(ghidra::functions::search_functions_by_tag),
    );
    registry.register(
        descriptor(
            "search_instructions",
            ToolClass::Read,
            "ghidra",
            "Instructions by exact mnemonic or rendered-text substring (paged)",
            target_and(
                with_page(json!({
                    "match": {"type": "string", "enum": ["mnemonic", "text"]},
                    "query": {"type": "string"},
                })),
                &["query"],
            ),
        ),
        Arc::new(ghidra::search::search_instructions),
    );
    registry.register(
        descriptor(
            "search_inventory",
            ToolClass::Read,
            "ghidra",
            "Substring search across functions, symbols, and strings",
            json!({
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "target": {"type": "string"},
                },
                "required": ["query", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(ghidra::search_inventory),
    );
    registry.register(
        descriptor(
            "set_bookmark",
            ToolClass::Execute,
            "ghidra",
            "Set a bookmark at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "category": {"type": "string"}, "comment": {"type": "string"}, "type": {"type": "string"}}),
                &["address", "category", "comment"],
            ),
        ),
        Arc::new(ghidra::write::set_bookmark),
    );
    registry.register(
        descriptor(
            "set_comment",
            ToolClass::Execute,
            "ghidra",
            "Set a comment (eol/plate/post/pre/repeatable) at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "text": {"type": "string"}, "type": {"type": "string"}}),
                &["address", "text"],
            ),
        ),
        Arc::new(ghidra::write::set_comment),
    );
    registry.register(
        descriptor(
            "set_decompiler_comment",
            ToolClass::Execute,
            "ghidra",
            "Set the decompiler (EOL) comment at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "text": {"type": "string"}}),
                &["address", "text"],
            ),
        ),
        Arc::new(ghidra::write::set_decompiler_comment),
    );
    registry.register(
        descriptor(
            "set_decompiler_variable_type",
            ToolClass::Execute,
            "ghidra",
            "Set a decompiler variable's type (Execute; G2)",
            target_and(
                json!({"function": {"type": "string"}, "type": {"type": "string"}, "variable": {"type": "string"}}),
                &["function", "type", "variable"],
            ),
        ),
        Arc::new(ghidra::write::set_decompiler_variable_type),
    );
    registry.register(
        descriptor(
            "set_disassembly_comment",
            ToolClass::Execute,
            "ghidra",
            "Set the disassembly (EOL) comment at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "text": {"type": "string"}}),
                &["address", "text"],
            ),
        ),
        Arc::new(ghidra::write::set_disassembly_comment),
    );
    registry.register(
        descriptor(
            "set_function_no_return",
            ToolClass::Execute,
            "ghidra",
            "Mark a function as no-return (Execute; G2)",
            target_and(json!({"address": {"type": "string"}}), &["address"]),
        ),
        Arc::new(ghidra::write::set_function_no_return),
    );
    registry.register(
        descriptor(
            "set_function_prototype",
            ToolClass::Execute,
            "ghidra",
            "Set a function's prototype from a C signature (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "prototype": {"type": "string"}}),
                &["address", "prototype"],
            ),
        ),
        Arc::new(ghidra::write::set_function_prototype),
    );
    registry.register(
        descriptor(
            "set_function_tag_comment",
            ToolClass::Execute,
            "ghidra",
            "Set a function tag's comment (Execute; G2)",
            target_and(
                json!({"comment": {"type": "string"}, "tag": {"type": "string"}}),
                &["comment", "tag"],
            ),
        ),
        Arc::new(ghidra::write::set_function_tag_comment),
    );
    registry.register(
        descriptor(
            "set_local_variable_type",
            ToolClass::Execute,
            "ghidra",
            "Set a local variable's type (Execute; G2)",
            target_and(
                json!({"function": {"type": "string"}, "type": {"type": "string"}, "variable": {"type": "string"}}),
                &["function", "type", "variable"],
            ),
        ),
        Arc::new(ghidra::write::set_local_variable_type),
    );
    registry.register(
        descriptor(
            "set_parameter_type",
            ToolClass::Execute,
            "ghidra",
            "Set one parameter's type by index (Execute; G2)",
            target_and(
                json!({"function": {"type": "string"}, "index": {"type": "integer", "minimum": 0}, "type": {"type": "string"}}),
                &["function", "index", "type"],
            ),
        ),
        Arc::new(ghidra::write::set_parameter_type),
    );
    registry.register(
        descriptor(
            "set_plate_comment",
            ToolClass::Execute,
            "ghidra",
            "Set the plate comment at an address (Execute; G2)",
            target_and(
                json!({"address": {"type": "string"}, "text": {"type": "string"}}),
                &["address", "text"],
            ),
        ),
        Arc::new(ghidra::write::set_plate_comment),
    );
    registry.register(
        descriptor(
            "spec_record",
            ToolClass::Execute,
            "spec",
            "Write/validate/diff fathom-spec/1 records: write needs title, \
             fingerprint, author, origin_lane, content_label; diff needs \
             reference, census, model",
            json!({
                "type": "object",
                "properties": {
                    "author": {"type": "string"},
                    "both_sides": {"type": "string"},
                    "census": {"type": "string"},
                    "content_label": {"type": "string", "enum": ["restricted", "general"]},
                    "fingerprint": {"type": "string"},
                    "model": {"type": "string"},
                    "operation": {"type": "string", "enum": ["diff", "validate", "write"]},
                    "origin_lane": {"type": "string"},
                    "output_dir": {"type": "string"},
                    "reference": {"type": "string"},
                    "target": {"type": "string", "description": "Write: census envelope; validate/diff: spec (target-root path)"},
                    "title": {"type": "string"},
                },
                "required": ["operation", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(spec::spec_record),
    );
    registry.register(
        descriptor(
            "validate_data_type",
            ToolClass::Read,
            "ghidra",
            "Whether a type expression parses and resolves, with the reason if not",
            target_and(json!({"type": {"type": "string"}}), &["type"]),
        ),
        Arc::new(ghidra::types::validate_data_type),
    );
    registry.register(
        descriptor(
            "validate_data_type_exists",
            ToolClass::Read,
            "ghidra",
            "Whether a data type name exists in the program or Ghidra's built-ins",
            target_and(json!({"name": {"type": "string"}}), &["name"]),
        ),
        Arc::new(ghidra::types::validate_data_type_exists),
    );
    registry.register(
        descriptor(
            "validate_function_prototype",
            ToolClass::Read,
            "ghidra",
            "Whether a C prototype's return and parameter types resolve in the program",
            target_and(json!({"prototype": {"type": "string"}}), &["prototype"]),
        ),
        Arc::new(ghidra::types::validate_function_prototype),
    );
}
