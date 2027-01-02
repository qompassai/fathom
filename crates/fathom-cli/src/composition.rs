//! The composition root: builds the one tool registry every
//! surface serves (upstream's composition layer, SPEC §2), then
//! scopes it to the launch's tool profile (D-910). The registry a
//! surface serves IS the profile's catalog: the full profile
//! applies no filter, so its registry is the unmodified build.

use fathom_core::profile::ToolProfile;
use fathom_core::registry::Registry;

use crate::combined_tools;
use crate::core_tools;
use crate::intake_tools;

/// Build the registry for one launch: core tools plus every
/// provider, filtered to `profile`.
pub fn build_registry(profile: &ToolProfile) -> Registry {
    let mut registry = Registry::new();
    core_tools::register(&mut registry);
    combined_tools::register(&mut registry);
    intake_tools::register(&mut registry);
    fathom_art::register(&mut registry);
    fathom_js::register(&mut registry);
    fathom_managed::register(&mut registry);
    fathom_native::register(&mut registry);
    fathom_observe::register(&mut registry);
    fathom_video::register(&mut registry);
    fathom_web::register(&mut registry);
    registry.retain_profile(profile);
    registry
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::profile::CORE_PROVIDERS;

    fn names(profile: &ToolProfile) -> Vec<String> {
        build_registry(profile)
            .descriptors()
            .iter()
            .map(|d| d.name.clone())
            .collect()
    }

    #[test]
    fn validation_default_profile_serves_only_the_core_spine() {
        let expected: Vec<String> = [
            "build_reconstruction_obligation_ledger",
            "census_combined_app",
            "compare_artifacts",
            "delete_reconstruction_proof",
            "export_evidence_bundle",
            "intake_cue_translation",
            "intake_declare",
            "intake_preflight",
            "intake_screen",
            "intake_verify_declaration",
            "scan_gguf_artifact",
            "scan_model_artifact",
            "scan_serve_verdict",
            "session_info",
            "spec_record",
            "verify_evidence_bundle",
            "verify_reconstruction_proof",
        ]
        .iter()
        .map(|name| name.to_string())
        .collect();
        assert_eq!(names(&ToolProfile::default()), expected);
    }

    /// The core profile's served tools/list payload, reconstructed
    /// exactly as fathom-mcp's `descriptor_to_tool` builds it
    /// (name, description, inputSchema, annotations, _meta), so the
    /// metadata diet of 2026-12-23 cannot silently regrow.
    ///
    /// The conformance loop's handshake instrument (cl100k over the
    /// served array) measured the core payload at 3,770 tokens
    /// before the diet and 2,635 after, against the Tiger Style
    /// MCP metadata budget of 2,500. The residual overage is
    /// structural, not prose: the annotations and the test-pinned
    /// `_meta` Apps contract hold ~900 tokens of the floor, and
    /// what prose remains is the minimum sufficient set (record:
    /// fathom-core-diet-20261223). These caps pin the dieted size
    /// — compact serialized bytes and total description chars —
    /// with headroom for wording fixes, not regrowth.
    /// Owner ruling 2026-12-23: the 2,635-token core payload is
    /// accepted as a written exception to the 2,500 budget — the
    /// zero-prose floor is 2,176 (annotations ~391 and _meta ~508
    /// are contract-mandated) and the remaining ~459 tokens of
    /// prose are the minimum-sufficient set.
    #[test]
    fn validation_core_profile_payload_stays_on_the_diet() {
        use fathom_core::policy::ToolClass;
        use serde_json::{Value, json};

        const CORE_SERVE_BYTES_CAP: usize = 9_600;
        const CORE_PROSE_CHARS_CAP: usize = 1_950;

        fn served_tool(descriptor: &fathom_core::registry::ToolDescriptor) -> Value {
            let mut meta = json!({
                "fathom": {
                    "availability": serde_json::to_value(&descriptor.availability).unwrap(),
                    "class": descriptor.tool_class.as_str(),
                    "provider": descriptor.provider,
                }
            });
            if descriptor.name == "session_info" {
                // The SEP-1865 Apps link, as in descriptor_to_tool.
                meta["ui"] = json!({"resourceUri": "ui://fathom/surface-index"});
            }
            json!({
                "name": descriptor.name,
                "description": descriptor.description,
                "inputSchema": descriptor.input_schema,
                "annotations": {
                    "readOnlyHint": descriptor.tool_class == ToolClass::Read,
                    "destructiveHint": false,
                    "openWorldHint": false,
                },
                "_meta": meta,
            })
        }

        fn prose_chars(value: &Value) -> usize {
            match value {
                Value::Object(map) => map
                    .iter()
                    .map(|(key, item)| {
                        if key == "description" {
                            item.as_str().map_or(0, str::len)
                        } else {
                            prose_chars(item)
                        }
                    })
                    .sum(),
                Value::Array(items) => items.iter().map(prose_chars).sum(),
                _ => 0,
            }
        }

        let registry = build_registry(&ToolProfile::default());
        let tools: Vec<Value> = registry.descriptors().iter().map(served_tool).collect();
        let bytes = serde_json::to_string(&tools).unwrap().len();
        let prose: usize = tools
            .iter()
            .map(|tool| {
                tool["description"].as_str().map_or(0, str::len) + prose_chars(&tool["inputSchema"])
            })
            .sum();
        assert!(
            bytes <= CORE_SERVE_BYTES_CAP,
            "core tools/list payload regrew: {bytes} bytes > cap {CORE_SERVE_BYTES_CAP}"
        );
        assert!(
            prose <= CORE_PROSE_CHARS_CAP,
            "core description prose regrew: {prose} chars > cap {CORE_PROSE_CHARS_CAP}"
        );
    }

    #[test]
    fn validation_media_profile_adds_the_capture_lane() {
        let names = names(&ToolProfile::parse("media").unwrap());
        assert!(names.contains(&"capture_danbooru_media".to_string()));
        assert!(names.contains(&"observe_captured_media".to_string()));
        assert!(names.contains(&"session_info".to_string()));
        assert!(!names.contains(&"analyze_function".to_string()));
    }

    #[test]
    fn validation_every_full_catalog_provider_has_exactly_one_home() {
        // Coverage law (D-910): each provider label in the full
        // catalog is core, or belongs to exactly one pack — a new
        // provider cannot ship without a pack decision.
        for descriptor in build_registry(&ToolProfile::full()).descriptors() {
            let provider = descriptor.provider.as_str();
            let in_core = CORE_PROVIDERS.contains(&provider);
            let pack_homes = ToolProfile::pack_names()
                .iter()
                .filter(|name| {
                    ToolProfile::pack_providers(name)
                        .unwrap()
                        .contains(&provider)
                })
                .count();
            assert!(
                (in_core && pack_homes == 0) || (!in_core && pack_homes == 1),
                "provider {provider} (tool {}) has in_core={in_core}, pack_homes={pack_homes}",
                descriptor.name
            );
        }
    }

    #[test]
    fn validation_full_profile_is_the_complete_catalog() {
        // The full build is the reference every profile scopes
        // from; its size is the census of record (185 at D-910;
        // 192 at the D-1355 landing, 2026-11-11: +7 from the
        // audio-RE lane, the Unity expansion, and RPG Maker audio;
        // 193 at the D-1616 blutter rung, 2026-11-16: +1;
        // 194 at the D-1620 aotopsy lane, 2026-11-16: +1;
        // 195 at the D-1620 jadart lane, 2026-11-16: +1;
        // 196 at the D-1650 IoStore landing, 2026-11-16: +1 from
        // the IoStore rung (D-1638), extract_iostore_chunks;
        // 197 at the D-1664 texture-codec rung 1 landing,
        // 2026-11-16: +1 from the texture-codec rung (D-1654),
        // decode_unity_textures).
        // 198 at the D-1651 MV/MZ landing, 2026-11-17: +1 for
        // the RPG Maker MV/MZ encrypted-image lane.
        // 199 at the W8 Spine-census landing, 2026-12-01: +1 for
        // census_spine_json (the Censor F3 Spine 4.1 JSON census
        // parser, harvested from the proving ground; BLOCH
        // origin_lane=ntranch, content_label=sfw mechanism).
        // 200 at the WS1 pre-flight census landing, 2026-12-01:
        // +1 for census_asset_tree (the whole-tree UnityFS
        // packing-class census curing the W6/W9 silent-skip;
        // BLOCH origin_lane=ntranch, content_label=sfw mechanism).
        // 201 at the WS2 bundle-normalization landing, 2026-12-01:
        // +1 for normalize_asset_tree (the bundle normalization
        // pre-pass over the WS1 census classes; BLOCH
        // origin_lane=ntranch, content_label=sfw mechanism).
        // 203 at the Fathom-A landing, 2026-12-01: +2 for
        // census_dragonbones (the W3 DragonBones *_ske.json census)
        // and census_spine_interaction_grammar (the Kotama
        // pose-vs-timed / timeline-vocabulary census extending
        // census_spine_json); BLOCH origin_lane=ntranch,
        // content_label=sfw mechanism for both.
        // 206 at the host-gap cluster-B landing, 2026-12-01:
        // +3 for census_glb_rigpack, verify_vrm_humanoid, and
        // census_animator_graph (the W3/W12 proving-ground
        // harvest verbs; BLOCH origin_lane=ntranch,
        // content_label=sfw mechanism).
        // 208 at the WS3 decrypt front-end landing, 2026-12-01:
        // +2 for census_il2cpp_crypto and decrypt_blob_set (the
        // IL2CPP crypto-construction census and the spec-driven
        // blob-set decryptor generalizing the W12 construction
        // recovery; BLOCH origin_lane=ntranch, content_label=sfw
        // mechanism).
        // 211 at the anim-census landing, 2026-12-03: +3 for
        // census_animation_techniques (the animation-technique
        // census over a local video) and the two brief tools
        // build_animation_rebuild_brief and
        // build_animation_original_brief over its retained
        // artefacts; BLOCH origin_lane=ntranch, content_label=sfw
        // mechanism.
        // 212 at the VRM-census landing, 2026-12-04: +1 for
        // census_vrm (the VRM 0.x / 1.0 model census rung of the
        // platform-adaptation plan, proven on the CC0 VRoid β
        // specimen corpus; BLOCH origin_lane=ntranch,
        // content_label=sfw mechanism).
        // 214 at the branch-stack main merge, 2026-12-05: +1 for
        // census_gltf_geometry (clean-room programme game #3 fill,
        // 2026-12-04) and +1 for census_tauri_assets (game #5
        // fill, 2026-12-04), carried onto main by the glb-geometry
        // and tauri-assets stack branches. On the stack's own
        // count line from the shared 208 base these were recorded
        // as its 209 and 210; the merged count here is re-measured
        // mechanically at the merge candidate, not carried
        // forward by arithmetic.
        // 215 at the branch-stack main merge, 2026-12-05: +1 for
        // extract_asar (clean-room programme game #7 fill,
        // 2026-12-04; the ASAR extraction half of the inspect_asar
        // rung; BLOCH origin_lane=ntranch, content_label=sfw
        // mechanism; on the stack's own count line this was its
        // 211). Merged count re-measured mechanically at this
        // merge step.
        // 216 at the branch-stack main merge, 2026-12-05: +1 for
        // extract_rpgmaker_mv_data (the SRD DataCompressor rung:
        // the LZ-string base64 data lane for SRD-compressed MV
        // titles, landed 2026-12-04; on the stack's own count
        // line this was its 212). Merged count re-measured
        // mechanically at this merge step.
        // 217 at the branch-stack main merge, 2026-12-05: +1 for
        // census_pgmmv_project (the PGMMV (AGTK) project census
        // rung, landed on the stack 2026-12-04 without a count
        // update — the stack line's 212 assertion was already
        // stale for this tool). Merged count re-measured
        // mechanically at this merge step.
        // 219 at the fill-integration landing, 2026-12-05: +2 for
        // census_unity_media_objects and extract_unity_media_objects
        // (the SerializedFile media-object rung, harvest commission
        // ③, clean-room programme). On the fill branch's own count
        // line from its 211 base this landing was recorded as 213;
        // the integrated count here is re-measured mechanically at
        // this integration step, not carried forward by arithmetic.
        // 220 at the fill-integration landing, 2026-12-05: +1 for
        // census_addressables (the Unity Addressables catalog
        // reader, an Amendment #2 tooling fill from the originals
        // clean-room programme closing game #22's unread
        // catalog.bin address map; BLOCH origin_lane=ntranch,
        // content_label=sfw mechanism). On the fill branch's own
        // count line from its pre-stack-merge 208 base this landing
        // was recorded as 209; that ledger predates the branch-stack
        // main merge, and the integrated count here is re-measured
        // mechanically at this integration step, not carried
        // forward by arithmetic.
        // 221 at the MPAB rung landing, 2026-12-05: +1 for
        // inspect_protected_bundle (the MPAB1/MPSC1 protected-
        // bundle structural reader, gated on its own branch
        // 2026-11-17; BLOCH origin_lane=ntranch,
        // content_label=nsfw). On the rung branch's own count
        // line from its 195 base this was recorded as 196; the
        // landed count here is re-measured mechanically at
        // this landing, not carried forward by arithmetic.
        // 226 at the stand-in backend landing, 2026-12-05: +4 for
        // web_standin_record/verify/start/stop. 222 at the rpyc
        // integration landing, 2026-12-05: +1 for
        // decompile_rpyc (the Ren'Py .rpyc decompiler rung:
        // restricted-unpickler AST recovery for compiled Ren'Py
        // scripts, commissioned by decision walk item 45). On the
        // rpyc branch's own count line from its 5ac30c0 base this
        // was recorded as 218; the integrated count here is
        // re-measured mechanically at this integration step, not
        // carried forward by arithmetic.
        // 227 at the Swift-demangler landing, 2026-12-05: +1 for
        // demangle_swift_symbols (craft-anything adoption ITEM 2:
        // the Swift demangler imported from storytold/craft-anything
        // under the Apache-2.0 election, validated by differential
        // run against swift-demangle 6.1.2). On this branch's own
        // count line from its 222 base this was recorded as 223;
        // the landed count here is re-measured mechanically at
        // this landing, not carried forward by arithmetic.
        // 228 at the function-matching landing, 2026-12-05: +1 for
        // match_functions_across_builds (craft-anything adoption
        // ITEM 7a, plan row 12: staged cross-build function
        // matching in fathom-native, goblin-read, no engine).
        // 230 at the JS runtime-match landing, 2026-12-05: +2 for
        // match_js_runtime_code and recover_source_map_sources
        // (craft-anything adoption ITEM 7b, plan row 13: V8-coverage
        // line matching and source-map source recovery in
        // fathom-js).
        // 231 at the Apple census rung landing, 2026-12-05: +1 for
        // census_apple_target (craft-anything adoption ITEM 5:
        // BinaryPlist + keyed archive + NIB + .car + Mach-O
        // ObjC/Swift/code-signature census, Apache-2.0 election).
        // On this branch's own count line from its 227 base this was
        // recorded as 228; the landed count here is re-measured
        // mechanically at this landing, not carried forward by
        // arithmetic.
        // 233 at the craft-anything ITEM 7d firmware landing,
        // 2026-12-05: +2 for list_firmware_regions and
        // extract_firmware_regions (header-validated firmware
        // region identification and extraction beside
        // inspect_firmware).
        // 239 at the ADB device-surface landing, 2026-12-05: +6 for
        // census_android_device, pull_android_apk, and
        // read_android_logcat (observe class) plus
        // install_android_apk, launch_android_activity, and
        // force_stop_android_app (execute class, policy-gated) —
        // craft-anything adoption ITEM 7c, plan row 16: the
        // selective ADB device surface in fathom-observe
        // mechanizing the by-hand C-07 Android rung. On this
        // branch's own count line from its 230 base this was
        // recorded as 236; the landed count here is re-measured
        // mechanically at this landing, not carried forward by
        // arithmetic.
        // 240 at the C-06 landing, 2026-12-05: +1 for
        // extract_unreal_cooked_values (the C-06 Zen
        // cooked-value rung: CDO-adjacent header values and
        // FRichCurve keys from UE IoStore/Zen packages).
        // On the rung branch's own count line from its
        // 5ac30c0 base this was recorded as 218; the landed
        // count here is re-measured mechanically at this
        // landing, not carried forward by arithmetic.
        // 241 at the C-11 landing, 2026-12-05: +1 for
        // inspect_rgs_scene (the C5b Fyrox .rgs census rung in
        // fathom-observe, with the F2 fingerprint layer riding
        // the existing inspect_android_apk envelope; BLOCH
        // origin_lane=ntranch, content_label=nsfw). On the
        // C-11 branch's own count line from its 5ac30c0 base
        // this was recorded as 218; the landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 243 at the C5 Fyrox re-spec landing, 2026-12-05: +2
        // from the art provider riding the landed
        // pax/fathom-fyrox-signature-20261130 branch —
        // census_media_file and discern_hand_animation (the
        // media-discernment amendment, 2026-11-27; on the
        // branch's own count line from its 7552cb40 base these
        // were recorded as 195). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 244 at the Spine .skel reader rung landing,
        // 2026-12-06: +1 for read_spine_skel (the structural
        // reader beside census_spine_json; on the branch's own
        // count line from its 3a31611 base this was recorded
        // as 243). The landed count here is re-measured
        // mechanically at this landing, not carried forward by
        // arithmetic.
        // 247 in the gap-batch composition, 2026-12-06: +3 for
        // inspect_system4_ain, inspect_system4_afa, and
        // inspect_system4_ex (the System4 rung; on the branch's
        // own count line from its 3a31611 base this was recorded
        // as 246). The landed count here is re-measured
        // mechanically at this landing, not carried forward by
        // arithmetic.
        // 248 in the gap-batch composition, 2026-12-06: +1 for
        // census_bink_audio (the TOOLING-GAP-253-1 Bink audio
        // census rung; on the branch's own count line from its
        // 3a31611 base this was recorded as 244). The landed
        // count here is re-measured mechanically at this landing,
        // not carried forward by arithmetic.
        // 249 in the gap-batch, 2026-12-06: +1 for
        // census_web_tree (the TOOLING-GAP-249-HTMLJS
        // hand-written web census rung; on the branch's
        // own count line from its c5a65f9 base this was
        // recorded as 249). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 252 on the archive-reader branch, 2026-12-06: +3
        // for inspect_archive_container, inspect_zip_archive,
        // and extract_zip_archive (the TOOLING-GAP-MSD-1
        // archive rung; on the branch's own count line from
        // its a9d7ea8 base this is recorded as 252). The
        // landed count is re-measured mechanically at the
        // landing, not carried forward by arithmetic.
        // 253 at the Cubism-recovery landing, 2026-12-07:
        // +1 for recover_cubism_models (the N1 recovery rung,
        // gated 2026-11-29 at 57/57 models and re-gated on
        // this branch; composed onto the post-train main's
        // 252 — the count here is re-measured mechanically
        // at this landing, not carried forward by arithmetic).
        // 254 at the MSD-2 landing, 2026-12-07: +1 for
        // census_html5_shell (the TOOLING-GAP-MSD-2
        // NW.js/HTML5 shell census rung; on the branch's
        // own count line from its a9d7ea8 base this was
        // recorded as 250). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 256 at the RAR container+stored landing,
        // 2026-12-07: +2 for inspect_rar_archive and
        // extract_rar_archive (the TOOLING-GAP-MSD-1 RAR
        // container+stored fill; on the branch's own count
        // line from its archive-reader base this was
        // recorded as 254). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 257 at the payload-extraction landing, 2026-12-07:
        // +1 for extract_unity_payloads (the Unity bundle
        // payload rung: Texture2D PNG, Mesh OBJ,
        // AnimationClip curve documents, MonoBehaviour
        // typetree decode; on the branch's own count line
        // from its a9d7ea8 base this was recorded as 250).
        // The landed count here is re-measured mechanically
        // at this landing, not carried forward by arithmetic.
        // 258 at the AudioClip rung landing, 2026-12-08:
        // +1 for extract_unity_audio_clips (the AudioClip
        // census+decode rung). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 260 at the gate fold-in landing, 2026-12-08: +2 for
        // scan_gguf_artifact and scan_model_artifact (the
        // model-artefact intake gates folded into the core
        // spine as wrapper tools over the /opt installs of
        // record: gguf-radar 0.1.4 and model_gate.py v1.3;
        // on the fold-in branch's own d2205af base this was
        // recorded as 259). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 261 at the Godot PCK extraction rung landing,
        // 2026-12-09: +1 for extract_godot_pck (the extraction
        // half of the inspect_godot_pck rung: MD5-verified,
        // path-confined extraction into a caller-named output
        // directory with a manifest; pre-extraction corpus
        // census gap G-3). The landed count here is
        // re-measured mechanically at this landing, not
        // carried forward by arithmetic.
        // 262 at the loose-.uasset rung landing (commit
        // 62a5e8b): +1 for census_uasset, registered in
        // fathom-native without a composition ledger entry
        // at the time. The miss is pre-existing, not caused
        // by any later rung: the base-control run on
        // pristine 8f6f697 (2026-12-10, brokered, job-id
        // fathom-intake-fold-cure) measured the base
        // registry at 262 against the stale 261 assertion
        // above and failed on exactly that delta. (The MV
        // conversion rung recorded the same correction
        // independently on its own branch.)
        // 266 at the MV conversion rung, 2026-12-09: +4 for
        // convert_mv_desktop, verify_mv_desktop,
        // transcode_mv_audio, and convert_mv_android (the
        // C-12 holdings-conversion programme graduated from
        // standalone tooling to a rung on the Owner's
        // ruling; both routes re-proven against the MCQ
        // specimen in the rung's own gate battery).
        // 267 at the C-12 landing on main, 2026-12-10: main
        // had advanced past the rung's 8b50802 base by the
        // Zen (IoStore) front-end (+1 for
        // census_zen_package, READINESS row 2, landed in
        // d39a7dc) before that merge, and the C-12 landing
        // re-measured the merged tree mechanically (the
        // composition test's own failure printed left: 267
        // against the carried 266 before its correction).
        // +4 more at the corpus-screen intake fold:
        // intake_declare, intake_verify_declaration,
        // intake_preflight, and intake_screen (the
        // corpus-screening pipeline folded into fathom as
        // the fathom-intake module on the core spine,
        // beside the scan_gguf_artifact /
        // scan_model_artifact intake gates; Owner ruling,
        // Matt, 2026-12-09).
        // 271 at the intake fold landing on main,
        // 2026-12-10: the merged tree's registry build,
        // counted mechanically by this test at this
        // landing (its failure printed left: 271 against
        // a placeholder assertion before this
        // correction), not carried forward by arithmetic.
        // 272 at the serve-verdict landing on main,
        // 2026-12-10: +1 for scan_serve_verdict (the P-11
        // serve-preflight census + A2A verdict exchange,
        // pulled forward by the Owner's MCPxA2A ruling,
        // 2026-12-09; BLOCH origin_lane=qompassai,
        // content_label=sfw). Composed onto main 2f7f8e7
        // by cherry-pick of a95f80c (the branch's own count
        // line recorded this as its 209 on the shared
        // 73e4dee base); the merged count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 273 at the fathom -> ardor translation-cue landing,
        // 2026-12-11: +1 for intake_cue_translation (the
        // fathom-translation-cue/1 emission verb on the core
        // spine, beside the other intake tools; programme
        // record fathom-ardor-cue-20261211). The landed count
        // here is re-measured mechanically at this landing,
        // not carried forward by arithmetic.
        // 274 at the Opal G1 landing on main, 2026-12-14:
        // +1 for measure_reference_motion (the reference-
        // motion measurement instrument, Opal G1, landed
        // from claude/fathom-motion-measure-20261214). The
        // merged count here is re-measured mechanically
        // by this test at this landing (its failure printed
        // left: 274 against the carried 273), not carried
        // forward by arithmetic.
        // 275 at the Opal G3 landing on main, 2026-12-14:
        // +1 for compare_motion_to_bar (the motion-bar/1
        // bar checker, Opal G3, landed from
        // claude/fathom-motion-bar-20261214). The merged
        // count here is re-measured mechanically by this
        // test at this landing (its failure printed left:
        // 275 against the carried 274), not carried
        // forward by arithmetic.
        // 278 on the Python/JavaScript app-RE branch,
        // 2026-12-15: +3 for census_js_bundle (fathom-js,
        // the built-web-app bundle census),
        // census_python_app (fathom-native, the Python
        // tree census), and census_combined_app
        // (fathom-cli, the composition-level seam census
        // on the core spine). The count here is
        // re-measured mechanically by this test on this
        // branch, not carried forward by arithmetic.
        // 279 on the PE exception-directory census
        // branch, 2026-12-15: +1 for
        // census_pe_exception_directory (fathom-native,
        // the exception-directory divergence census).
        // The count here is re-measured mechanically by
        // this test at this landing, not carried forward
        // by arithmetic.
        // 280 at the mhy1 payload landing on main,
        // 2026-12-16: +1 for inspect_mhy1_container (the
        // miHoYo mhy1 block container census). The count
        // here is re-measured mechanically by this test
        // at this landing, not carried forward by
        // arithmetic.
        // 281 at the mhy1 payload landing on main,
        // 2026-12-16: +1 for decode_mhy1_container (the
        // mhy1 payload-block decompression and entry
        // reassembly). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 282 at the AKPK census landing on main,
        // 2026-12-16: +1 for census_akpk_container
        // (fathom-native, the Wwise AKPK package
        // census). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 284 at the USM census landing on main,
        // 2026-12-16: +2 for census_cri_usm and
        // demux_cri_usm (the CRI Sofdec USM census +
        // demuxer, ZZZ RE programme rung D6). The count
        // here is re-measured mechanically by this test
        // at this landing, not carried forward by
        // arithmetic.
        // 285 at the VP9 tile-prefix repair landing on
        // main, 2026-12-16: +1 for repair_cri_usm_vp9
        // (the CRI Sofdec USM VP9 tile-prefix repair,
        // ZZZ RE programme). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 286 at the protected-metadata landing on
        // main, 2026-12-16: +1 for
        // decode_protected_metadata (fathom-native, the
        // Hypnosis2-rung vendor metadata repack
        // inverter). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 287 at the mhy1 payload estate-decoder landing on
        // main, 2026-12-16: +1 for
        // decode_mhy1_payload (fathom-native, the estate
        // Oodle payload decoder - Kraken (RE2) plus
        // Mermaid/Selkie and Leviathan (RE2b); ooz remains
        // the differential oracle, never a dependency).
        // The count here is re-measured mechanically by
        // this test at this landing, not carried forward
        // by arithmetic.
        // 288 at the UnityFS clip census landing on main,
        // 2026-12-16: +1 for census_unityfs_clips
        // (fathom-native, the UnityFS -> SerializedFile
        // -> AnimationClip census pipeline). The count
        // here is re-measured mechanically by this test
        // at this landing, not carried forward by
        // arithmetic.
        // 289 at the RE5 dispatcher landing on main,
        // 2026-12-16: +1 for route_intake_artifact
        // (fathom-native, the magic-first intake
        // dispatcher + custody manifest, ASTRA 6.3
        // audit plan RE5 remainder). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 290 at the Godot data-leg landing on main,
        // 2026-12-16: +1 for census_godot_project
        // (fathom-native, the extracted-Godot-project
        // census + the estate-scene-spec/1 emitter;
        // the vanguard programme's named next rung).
        // The count here is re-measured mechanically
        // by this test at this landing, not carried
        // forward by arithmetic.
        // 291 at the Godot texture decode landing on main,
        // 2026-12-16: +1 for decode_godot_textures
        // (fathom-native, the GST2 .ctex/.scaledtex -> PNG
        // rung, vanguard distance item L-1; branch rebased
        // from base 1b122dc onto 579f016). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 291 at the Wwise event-graph landing on main,
        // 2026-12-16: +1 for census_akpk_event_graph
        // (fathom-native, the AKPK HIRC event->sound
        // graph census, coverage gap G2 rung 1). The
        // count here is re-measured mechanically by
        // this test at this landing, not carried
        // forward by arithmetic.
        // 292 at the combined landing on main, 2026-12-16:
        // the two 291 landings above (decode_godot_textures
        // + census_akpk_event_graph) rebased together onto
        // one tip; the pin is their union. The count here
        // is re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 293 at the vanguard follow-ons landing on main,
        // 2026-12-16: +1 for transcode_godot_audio
        // (fathom-native, the .oggvorbisstr/.sample -> Ogg
        // Vorbis/WAV rung, vanguard distance item L-2).
        // 294 at the Godot save-reader landing on main,
        // 2026-12-16: +1 for decode_godot_save
        // (fathom-native, the Godot save/state reader,
        // coverage gap G3 rung 1), rebased onto the 293 tip.
        // The count here is re-measured mechanically by
        // this test at this landing, not carried forward
        // by arithmetic.
        // 295 at the maker event-graph landing on main,
        // 2026-12-16: +1 for extract_rpgmaker_mv_event_graphs
        // (fathom-native, the RPG Maker MV/MZ event-graph
        // reader, coverage gap G5 rung 5), rebased onto the
        // 294 tip.
        // 296 on the held branch
        // pax/fathom-packed-il2cpp-decoder-20261217,
        // 2026-12-17: +1 for decode_packed_il2cpp_metadata
        // (fathom-managed, the packed IL2CPP metadata
        // decoder - the M5 static-RE transform codified),
        // rebased onto the 295 tip.
        // 297 at the EB-9 landing, 2026-12-18: +1 for
        // reconstruct_rpgmaker_story_graph (the RPG Maker
        // MV/MZ story-graph reconstructor: transfer/call
        // edges and per-page branch structure over event
        // programs, EVERY-BYTE continuation of the
        // originals clean-room programme, closing game
        // #17's NOT-EXTRACTED story graph; BLOCH
        // origin_lane=ntranch, content_label=sfw
        // mechanism). On the EB-9 branch's own count
        // line from its 226 base this was recorded as
        // 227; the landed count here is re-measured
        // mechanically at this integration step, not
        // carried forward by arithmetic.
        // 301 at the CE-programme L1 landing, 2026-12-18:
        // +4 for the memory-scan family (scan_new, scan_next,
        // scan_results, scan_aob; fathom-observe, provider
        // `process`, observe pack) over the seat-session spine.
        // 305 at the CE-programme L2 landing, 2026-12-18:
        // +4 for the pointer family + session table
        // (pointermap_snapshot, pointer_scan, pointer_rescan,
        // session_table; fathom-observe, provider `process`,
        // observe pack) over the same spine.
        // 308 at the CE-programme L4 landing, 2026-12-18:
        // +3 for the watchpoint family (watch_set, watch_hits,
        // watch_clear; fathom-observe, provider `process`,
        // observe pack) over the same spine.
        // 310 at the CE-programme L3 landing, 2026-12-18:
        // +2 for the dissect family (dissect_structure,
        // dissect_compare; fathom-observe, provider
        // `process`, observe pack) over the same spine.
        // 314 at the CE-programme L5 landing, 2026-12-18:
        // +4 for the mono runtime family (mono_attach,
        // mono_enum, mono_instances, mono_resolve;
        // fathom-observe, provider `process`, observe
        // pack) over the same spine, speaking to the
        // seat-only collector inside the target.
        // 316 at the CE-programme L6 landing, 2026-12-18:
        // +2 for the patch-script family (patch_check,
        // patch_apply; fathom-observe, provider `process`,
        // observe + execute classes) over the same spine —
        // the programme's only target-writing surface,
        // recording fathom-patch-record/1 entries into the
        // session table.
        // 317 at the Zen-schema recovery landing,
        // 2026-12-18: +1 for recover_zen_schema
        // (fathom-native, provider `unreal_pe_schema`,
        // observe class) over the same spine, recovering a
        // cooked title's .usmap property schema from its
        // shipping executable's static registration data;
        // extract_unreal_cooked_values gains the optional
        // schema decode over the same spine. The count
        // here is re-measured mechanically by this test at
        // this landing, not carried forward by arithmetic.
        // 318 at the cooked-asset converter landing,
        // 2026-12-18: +1 for convert_unreal_cooked_spec
        // (the fathom -> torogao/lumen converter rung:
        // decoded cooked assets out as frozen
        // torogao-motion-clip/2 spec documents plus a
        // census manifest; GAP item 2 of the three-target
        // build-proof programme). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 319 at the .je XOR bundle landing, 2026-12-19:
        // +1 for decrypt_xor_unityfs_set (fathom-native,
        // the repeating-XOR UnityFS rung: known-plaintext
        // key recovery over the header anchors, verified
        // decryption, container map never consulted;
        // BLOCH origin_lane=ntranch, content_label=sfw
        // mechanism). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 321 at the HM-T1/HM-T2 landing, 2026-12-19: +2
        // for census_il2cpp_metadata (fathom-native,
        // single-file global-metadata.dat header census:
        // section table, string-pool count, image /
        // assembly counts cross-checked in-document) and
        // census_animator_states (fathom-native, the G4
        // cure: AnimatorController state-grain census over
        // the packed constant form — states, transitions
        // with conditions, parameters, clip bindings;
        // BLOCH origin_lane=ntranch, content_label=sfw
        // mechanism for both). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 322 at the FSB5 decode landing, 2026-12-19: +1
        // for decode_fsb5 (fathom-native, the T2 rung:
        // FSB5 bank decode — PCM-family streams rewrapped
        // to WAV verbatim, codec-15 Vorbis streams
        // reconstructed to Ogg Vorbis from the pinned
        // setup-header table (T2-D1) and decoded to PCM
        // through lewton (T2-D2); unknown setup ids are
        // refused by name, never force-fit; BLOCH
        // origin_lane=ntranch, content_label=sfw
        // mechanism). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 324 at the BepInEx mod-layer landing, 2026-12-19:
        // +2 for census_bepinex_package and
        // plan_bepinex_plugins (fathom-native, provider
        // `unity`, games pack) over the folded
        // chainloader-core crate — the IL2CPP package census
        // and the chainloader load planner; census_game_tree
        // routes modded trees to the census in the same run.
        // The count here is re-measured mechanically by this
        // test at this landing, not carried forward by
        // arithmetic.
        // 330 at the GameMaker SHDR carve landing,
        // 2026-12-20: +2 for census_gamemaker_shaders and
        // extract_gamemaker_shaders (fathom-native, provider
        // `gamemaker`: the SHDR pointer-table walk, STRG
        // source dereference, and validated DXBC carving —
        // the one corpus class where original shader source
        // survives shipping). The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 328 at the shader-capability landing, 2026-12-20:
        // +3 for census_unity_shaders, extract_unity_shaders
        // (fathom-native, provider `unity`: the class-48
        // parsed-form property walk, program-marker census,
        // Material -> Shader binding join, and payload
        // extraction with validated-container carving) and
        // disassemble_shader_bytecode (the standalone DXBC /
        // SPIR-V disassembly census), over the
        // resolve_unity_shaders rung landed the same day.
        // The count here is re-measured mechanically by this
        // test at this landing, not carried forward by
        // arithmetic.
        // 329 at the P1 pgmmv-decrypt landing, 2026-12-20:
        // +1 for decrypt_pgmmv_resources (fathom-native
        // pgmmv_decrypt verb, SK-0670) over the 328 above.
        // Re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 330 at the P1 MZ-data landing, 2026-12-20:
        // +1 for extract_rpgmaker_mz_data (fathom-native
        // mz_data verb, SK-0671) over the 329 above.
        // Re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 332 at the GameMaker SHDR carve landing,
        // 2026-12-21: +2 for census_gamemaker_shaders and
        // extract_gamemaker_shaders (fathom-native, provider
        // `gamemaker`: the SHDR pointer-table walk, STRG
        // source dereference, and validated DXBC carving —
        // the one corpus class where original shader source
        // survives shipping) over the 330 above. The count
        // here is re-measured mechanically by this test at
        // this landing, not carried forward by arithmetic.
        // 334 at the G-27 pak-writer landing, 2026-12-21:
        // +2 for write_unreal_pak and repack_unreal_pak
        // (fathom-native, provider `unreal`, observe
        // class) over the 332 above -- the pak reader's
        // write half: version-matched (11/12) pak builds
        // from a JSON build spec, and verified-payload
        // repacks of a pak of record. The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 337 at the seat-harness landing, 2026-12-21:
        // +3 for seat_launch, seat_status, and seat_dispose
        // (fathom-observe, provider `process`: the harness
        // route that launches a target confined to a seat
        // and issues the seat-session handle the runtime
        // families take, closing the
        // seat-harness-unavailable class of rollout batch
        // 03) over the 334 above. The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 343 at the WOLF rung landing (GAP-1), 2026-12-22:
        // +6 for census_wolf_project, inspect_wolf_archive,
        // extract_wolf_archive, unprotect_wolf_data,
        // parse_wolf_data, and parse_wolf_save
        // (fathom-native, provider `wolf`, games pack) over
        // the 337 above -- the DXA v5/v6/v8 census and
        // extraction rung over the vendored unwolf 0.2.0
        // modules (MIT), the wolfparse structural data
        // parsers (GAP-2/GAP-3), and the wolfsave save
        // parser (GAP-4), closing the WOLF/DXA gap of
        // record since 2026-12-07. The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 345 at the MV rung landing (Cowgirl Maid Milk
        // Cafe), 2026-12-23: +2 for census_rpgmaker_mv_tree
        // and inspect_rpgmaker_mv_stamp (fathom-native,
        // provider `rpgmaker`) over the 343 above -- the
        // mv_extract.py instrument's census (www layout,
        // table/locale census, reconciled dialogue) and
        // Stamp structural analysis carried into the fleet
        // home of record, closing the fathom MV rung
        // residual of record since 2026-12-20. The count
        // here is re-measured mechanically by this test at
        // this landing, not carried forward by arithmetic.
        // 347 at the SRPG Studio rung landing, 2026-12-23:
        // +2 for census_srpg_studio_tree and
        // decrypt_srpg_studio_language (fathom-native,
        // provider `srpgstudio`, games pack) over the 345
        // above -- the SRPG Studio structured census
        // (EVS/DTS/SRK) and language.dat RC2 decryption
        // rung, byte-proven against the Dominant Tale
        // corpus on its lane. The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 348 at the SRPG rung R3/R4 extension, 2026-12-23:
        // +1 for parse_srpg_studio_project (fathom-native,
        // provider `srpgstudio`, games pack) over the 347
        // above -- the Project.srpgs structured parse
        // (head table-count vector, offset string
        // directory, terminal index table) plus the full
        // SRTS section-grammar parse inside
        // census_srpg_studio_tree, byte-proven against
        // the Dominant Tale corpus on its lane. The
        // count here is re-measured mechanically by this
        // test at this landing, not carried forward by
        // arithmetic.
        // 349 at the FMOD strings-bank landing, 2026-12-23:
        // +1 for decode_fmod_strings_bank (fathom-native,
        // provider `fmod`, read class) over the 348 above --
        // the STDT path-tree / GUID-table / lookup-map decode
        // of an FMOD Studio strings bank, cross-validated
        // three ways before any entry is served; commissioned
        // against the Delilah closure residual (GUID-exact
        // FMOD voice resolution). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 350 at the ZZZ capability-gaps landing, 2026-12-25:
        // +1 for decode_packed_il2cpp_parameters
        // (fathom-managed, provider `managed`) over the 349
        // above -- the R2B method-parameter table decoder
        // (census leg 6.2): the descriptor +0x98 parameter
        // table under its per-record keystream, joined to
        // methods by the (start, count) tiling, population-
        // validated on the ZZZ instance in its lane. The
        // count here is re-measured mechanically by this
        // test at this landing, not carried forward by
        // arithmetic.
        // 352 at the serialized-strings fold-in landing, 2026-12-25:
        // +1 for extract_unity_serialized_strings (fathom-native,
        // provider `unity`) over the 351 below -- the standing
        // form of the SerializedFile GameObject/TextMesh string
        // parser the Maji_Iki data lane built in-lane (its T5
        // rung). The count here is re-measured mechanically by
        // this test at this landing, not carried forward by
        // arithmetic.
        // 351 at the ZZZ capability-gaps landing, 2026-12-25:
        // +1 for census_skipdata_disassembly (fathom-native,
        // provider `pe`) over the 350 above -- the R1/R2B
        // skipdata + int3-segmentation + verified-caller
        // census pattern (R1 GAP-1) codified. The count
        // here is re-measured mechanically by this test
        // at this landing, not carried forward by
        // arithmetic.
        // 353 at the sumus C2 Cubism-write landing, 2026-12-27:
        // +1 for write_cubism_model (fathom-native, provider
        // `cubism`, execute class) over the 352 above -- the
        // moc3 version-5 writer: an estate-authored flat-rig
        // spec (parts, parameters, art-mesh keyforms, bindings,
        // draw-order groups) emitted as .moc3 + .model3.json +
        // companions, round-tripped through census_cubism_model
        // in its own tests. The count here is re-measured
        // mechanically by this test at this landing, not carried
        // forward by arithmetic.
        // 355 at the rig pack-home cure, 2026-12-28:
        // the estate-rig/1 landing (dbe3211) registered
        // +2 tools under the new provider `rig` over the
        // 353 above without updating this count or the
        // pack table; this cure homes `rig` in the games
        // pack (fathom-core profile) and re-measures the
        // count mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 356 at the KC6 USD re-scope landing, 2026-12-28:
        // +1 for census_usd (fathom-native, provider
        // `game`, observe class) over the 355 above -- the
        // census-class time-sample reader for USD crate
        // files and .usdz packages (the re-scope the Owner
        // ruled after KC6's static-only premise was
        // falsified by the specimen set: read-and-report of
        // SkelAnimation prims, per-attribute time-sample
        // counts, time ranges, and frame rates; no ingest
        // or playback claimed). The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        // 357 at the GT18 .usmap recovery landing, 2026-12-28:
        // +1 for census_usmap (fathom-native, provider
        // `unreal`, read class) over the 356 above -- the
        // queryable-schema census for .usmap artefacts
        // (whole-parse with versions refused by name, plus
        // optional class slot-list and enum-table answers),
        // riding the existing `unreal` provider home beside
        // census_zen_package and recover_zen_schema. The
        // count here is re-measured mechanically by this
        // test at this landing, not carried forward by
        // arithmetic.
        // 358 at the ZZZ fork-clip production-wiring landing,
        // 2026-12-28: +1 for convert_zzz_fork_clip
        // (fathom-native, provider `unity`, read class) over
        // the 357 above -- the production surface for the
        // landed zzz_acl decoder (payload file + optional
        // companion .resS -> frozen torogao-motion-clip/2
        // document), riding the existing `unity` provider
        // home in the games pack beside the other Unity
        // converters. The count here is re-measured
        // mechanically by this test at this landing, not
        // carried forward by arithmetic.
        // 366 at the Source-line landing, 2027-01-01: the
        // registry measures 366. Main's own count had
        // already drifted -- pristine a621a6ae measures
        // 359 against the 358 asserted above (verified by
        // a brokered baseline run of this test at this
        // landing) -- and this landing adds +7: the
        // source provider's five tools
        // (inspect_vpk_archive, extract_vpk_archive,
        // inspect_mdl_model, extract_mdl_model,
        // decompile_mdl_model), inspect_dmx_file (source
        // provider) and infer_struct (struct provider) --
        // the reconciled landing of the 2026-11-30
        // source.rs lineages, the DMX census and the
        // ReversePort adaptations. The count here is
        // re-measured mechanically by this test at this
        // landing, not carried forward by arithmetic.
        assert_eq!(build_registry(&ToolProfile::full()).len(), 366);
    }
}
