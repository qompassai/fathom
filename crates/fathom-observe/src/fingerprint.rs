//! Framework fingerprint layer (F2, G0-RECORD §5; W3 queue
//! head, Commission C-11).
//!
//! Rules over an APK's entry list (Layer A — zip surface),
//! its DEX string-pool census (Layer B — `dex.rs`), and the
//! manifest facts `inspect_android_apk` already parses, that
//! name the framework a package was built with, from markers
//! alone. This module absorbs the C5a Fyrox signature row
//! (branch `pax/fathom-fyrox-signature-20261130`, landed
//! ahead of F2) as its Fyrox rule, per the PHASE.md addendum:
//! "When the F2 build lands, it absorbs this module as its
//! Fyrox row rather than re-deriving it." The C5 re-spec
//! of that row — the ground-truth staged-companion layout
//! marker, the executor library name asserted as
//! observed-with-provenance, and the single-specimen
//! limitation — landed into the rule below on 2026-12-05
//! from the same branch (commit `35e0a81`).
//!
//! Rule shape (the wing's spoof-control discipline): each
//! rule collects independent marker *groups* — a group is a
//! marker family evidenced by different entries or a
//! different layer, so one planted entry can never satisfy
//! two groups. A rule with ≥2 groups reports `identified`;
//! exactly one group reports `possible` — never a firm
//! identification from a single marker. All findings are
//! Derived confidence (the C5a precedent): the marker matches
//! named in a finding are observed entry names / DEX strings,
//! the identification itself is a derivation and says so.
//!
//! Negative identification (the corpus's home stack): when
//! no rule fires, one finding reports "no framework
//! signature; native, engine indeterminate" — Slint vs Bevy
//! vs egui are NOT separable at this layer and the finding
//! says so, rather than guessing an engine.

use serde_json::{Value, json};

use fathom_core::evidence::{Confidence, Finding};

use crate::dex::DexCensus;

/// Entry names / strings listed per marker group.
const MATCHES_LISTED_MAX: usize = 64;

/// Everything the fingerprint layer reads, gathered by
/// `inspect_android_apk` from facts it already produces.
pub(crate) struct FingerprintInputs<'a> {
    /// All ZIP entry names in the archive.
    pub entry_names: &'a [&'a str],
    /// Layer B census over the archive's DEX files, when at
    /// least one DEX was readable.
    pub dex: Option<&'a DexCensus>,
    /// Manifest component class names plus the application
    /// class name, as parsed from the binary manifest.
    pub manifest_classes: &'a [String],
    /// DEX file names present (for the negative finding).
    pub dex_files: &'a [String],
    /// Native library file names across ABIs (negative finding).
    pub native_libraries: &'a [String],
}

/// One marker group: a named marker family and the matches
/// that evidenced it.
struct Group {
    marker: &'static str,
    role: &'static str,
    matches: Vec<String>,
}

impl Group {
    fn new(marker: &'static str, role: &'static str, matches: Vec<String>) -> Option<Group> {
        if matches.is_empty() {
            None
        } else {
            Some(Group {
                marker,
                role,
                matches,
            })
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "marker": self.marker,
            "match_count": self.matches.len(),
            "matches": self
                .matches
                .iter()
                .take(MATCHES_LISTED_MAX)
                .collect::<Vec<_>>(),
            "matches_truncated": self.matches.len() > MATCHES_LISTED_MAX,
            "role": self.role,
        })
    }
}

/// Evaluate every rule; one finding per rule that fires, or
/// the single negative finding when none do.
pub(crate) fn fingerprint_findings(inputs: &FingerprintInputs) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut push = |finding: Option<Finding>| {
        if let Some(finding) = finding {
            findings.push(finding);
        }
    };
    push(fyrox_rule(inputs));
    push(flutter_rule(inputs));
    // IL2CPP and Mono are two readings of one Unity surface;
    // the IL2CPP pair decides which one may fire. Suppression
    // keys on the pair actually firing — an *identified*
    // IL2CPP reading (at least two independent marker groups).
    // A `possible` reading can rest on libunity.so alone, a
    // marker group both layouts share; keying the veto on any
    // IL2CPP finding at all let that one shared marker silence
    // a two-group Mono identification outright.
    let il2cpp = unity_il2cpp_rule(inputs);
    let il2cpp_identified = il2cpp
        .as_ref()
        .is_some_and(|finding| finding.facts["identification"].as_str() == Some("identified"));
    push(il2cpp);
    if !il2cpp_identified {
        push(unity_mono_rule(inputs));
    }
    push(godot_rule(inputs));
    push(renpy_rule(inputs));
    push(react_native_rule(inputs));
    push(dotnet_rule(inputs));
    push(capacitor_cordova_rule(inputs));
    push(tauri_rule(inputs));
    push(compose_rule(inputs));
    if findings.is_empty() {
        findings.push(negative_finding(inputs));
    }
    findings
}

/// Assemble one rule's finding from its groups.
fn rule_finding(
    framework: &str,
    basis: &str,
    marker_rule: &str,
    groups: Vec<Option<Group>>,
    limitation: Option<&str>,
) -> Option<Finding> {
    let groups: Vec<Group> = groups.into_iter().flatten().collect();
    if groups.is_empty() {
        return None;
    }
    let identified = groups.len() >= 2;
    let mut finding = Finding::new(
        "framework_fingerprint",
        Confidence::Derived,
        json!({
            "basis": basis,
            "framework": framework,
            "identification": if identified { "identified" } else { "possible" },
            "marker_rule": marker_rule,
            "markers": groups.iter().map(Group::to_json).collect::<Vec<_>>(),
        }),
    );
    if let Some(limitation) = limitation {
        finding = finding.with_limitation(limitation);
    }
    Some(finding)
}

/// Entry names whose final path segment equals `leaf`.
fn leaf_matches(names: &[&str], leaf: &str) -> Vec<String> {
    names
        .iter()
        .filter(|name| name.rsplit('/').next() == Some(leaf))
        .map(|name| name.to_string())
        .collect()
}

/// Entry names under the `lib/<abi>/` prefix whose file name
/// equals `leaf`.
fn library_matches(names: &[&str], leaf: &str) -> Vec<String> {
    names
        .iter()
        .filter(|name| is_native_library(name) && name.rsplit('/').next() == Some(leaf))
        .map(|name| name.to_string())
        .collect()
}

/// Entry names starting with `prefix`.
fn prefix_matches(names: &[&str], prefix: &str) -> Vec<String> {
    names
        .iter()
        .filter(|name| name.starts_with(prefix))
        .map(|name| name.to_string())
        .collect()
}

/// Entry names ending with `suffix`.
fn suffix_matches(names: &[&str], suffix: &str) -> Vec<String> {
    names
        .iter()
        .filter(|name| name.ends_with(suffix))
        .map(|name| name.to_string())
        .collect()
}

/// A Layer B group from one DEX marker id.
fn dex_group(inputs: &FingerprintInputs, marker: &'static str) -> Option<Group> {
    let hit = inputs.dex?.hit(marker)?;
    Group::new(marker, "dex_string_pool", hit.examples.clone())
}

/// A manifest group: component/application class names
/// containing any of `needles`.
fn manifest_group(inputs: &FingerprintInputs, needles: &[&str]) -> Option<Group> {
    let matches: Vec<String> = inputs
        .manifest_classes
        .iter()
        .filter(|class| needles.iter().any(|needle| class.contains(needle)))
        .cloned()
        .collect();
    Group::new("manifest_activity", "manifest", matches)
}

/// `lib/<abi>/<name>.so` with no further path segments.
fn is_native_library(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("lib/") else {
        return false;
    };
    let Some((abi, library)) = rest.split_once('/') else {
        return false;
    };
    !abi.is_empty() && library.ends_with(".so") && !library.contains('/')
}

/// A companion of the scene payloads in the staged `data/`
/// contents. cargo-apk stages the project's `data/` folder
/// *contents* at the APK's `assets/` root (ground truth: the
/// 2026-11-30 smoke APK — `assets/scene.rgs`,
/// `assets/scene.rgs.meta`, `assets/resources.registry`, no
/// `data` segment on any entry), so the layout marker keys on
/// the companions observed there: the resource registry the
/// Fyrox resource manager writes at the staged root, and the
/// `.rgs.meta` sidecar staged beside each scene payload.
fn is_staged_data_companion(name: &str) -> bool {
    name == "assets/resources.registry"
        || (name.starts_with("assets/") && name.ends_with(".rgs.meta"))
}

// ---- Rules ---------------------------------------------------

/// Fyrox — the C5a row, absorbed in shape and re-specified
/// against ground truth at the C5 landing (2026-12-05, branch
/// `pax/fathom-fyrox-signature-20261130` commit `35e0a81`):
/// the `.rgs` scene payload is discriminating; a firm report
/// additionally requires a supporting marker from a different
/// entry (the assets-root staged data companions or a native
/// executor library), so the payload alone — even at the
/// canonical path — reports only `possible`. Ground truth
/// corrected the layout marker: cargo-apk stages the
/// *contents* of the project's `data/` folder at the APK's
/// `assets/` root — no `data` path segment exists in the real
/// APK — so the layout marker keys on the staged companions
/// observed there, not on a `data/` segment. The executor
/// library name observed on that APK, `libexecutor_android.so`,
/// is asserted in the finding as an observation with its
/// provenance; the library marker keys on the `lib/<abi>/*.so`
/// shape, never the name.
fn fyrox_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    let scene_matches = suffix_matches(inputs.entry_names, ".rgs");
    if scene_matches.is_empty() {
        return None;
    }
    let mut data_matches: Vec<String> = Vec::new();
    let mut library_matches: Vec<String> = Vec::new();
    for name in inputs.entry_names {
        if name.ends_with(".rgs") {
            continue;
        }
        if is_staged_data_companion(name) {
            // The layout marker counts the payload's staged
            // companions — different entries from the payload
            // itself, so one planted file cannot satisfy both
            // markers.
            data_matches.push(name.to_string());
        }
        if is_native_library(name) {
            library_matches.push(name.to_string());
        }
    }
    let mut finding = rule_finding(
        "fyrox",
        "signature specified from Fyrox's documented build route (Fyrox Book — cargo-apk executor-android, project data/ asset folder, .rgs scene payloads) and verified against one observed ground-truth APK: the Fyrox 1.0.1 template smoke APK (sha256 0e3ad6692c0d7bf0f9c5a85971f79a7e73635fb6d6145e2294910484ad233019; entry census in the C5 execution record); the marker matches below are observed entry names",
        "identified requires the .rgs scene payload plus at least one supporting marker from a different entry (assets-root staged data companions — assets/resources.registry or a .rgs.meta sidecar — or a native executor library); the payload alone reports possible",
        vec![
            Group::new("rgs_scene_payload", "discriminating", scene_matches),
            Group::new("data_asset_layout", "supporting", data_matches),
            Group::new("native_executor_library", "supporting", library_matches),
        ],
        Some(
            "signature verified against a single observed specimen (the Fyrox 1.0.1 template smoke APK); other Fyrox versions and non-template projects are unobserved",
        ),
    )?;
    finding.facts["ground_truth"] = json!({
        "apk": "Fyrox 1.0.1 fyrox-template smoke APK, built 2026-11-30",
        "apk_sha256": "0e3ad6692c0d7bf0f9c5a85971f79a7e73635fb6d6145e2294910484ad233019",
        "executor_library_name": "libexecutor_android.so",
        "executor_library_name_status": "observed on the ground-truth APK — an observation, not a format constant: the name is derived from the executor crate name, a renamed crate changes it, and the native_executor_library marker keys on the lib/<abi>/*.so shape, never the name",
    });
    Some(finding)
}

fn flutter_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "flutter",
        "Flutter's documented Android embedding: the engine and AOT snapshot ship as per-ABI native libraries and the asset bundle under flutter_assets/",
        "identified requires at least two independent marker groups (engine library, AOT snapshot library, flutter_assets tree, DEX embedding classes, or the manifest embedding activity)",
        vec![
            Group::new(
                "flutter_engine_library",
                "native_library",
                library_matches(inputs.entry_names, "libflutter.so"),
            ),
            Group::new(
                "flutter_aot_library",
                "native_library",
                library_matches(inputs.entry_names, "libapp.so"),
            ),
            Group::new(
                "flutter_assets_tree",
                "asset_tree",
                prefix_matches(inputs.entry_names, "flutter_assets/"),
            ),
            dex_group(inputs, "flutter"),
            manifest_group(inputs, &["flutter"]),
        ],
        None,
    )
}

fn unity_il2cpp_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "unity_il2cpp",
        "Unity's IL2CPP Android layout: libil2cpp.so + libunity.so per ABI and the IL2CPP metadata blob under assets/bin/Data/Managed/Metadata/",
        "identified requires at least two independent marker groups (il2cpp library, unity library, global-metadata.dat, DEX player classes, or the manifest player activity)",
        vec![
            Group::new(
                "il2cpp_library",
                "native_library",
                library_matches(inputs.entry_names, "libil2cpp.so"),
            ),
            Group::new(
                "unity_library",
                "native_library",
                library_matches(inputs.entry_names, "libunity.so"),
            ),
            Group::new(
                "global_metadata",
                "asset",
                leaf_matches(inputs.entry_names, "global-metadata.dat"),
            ),
            dex_group(inputs, "unity"),
            manifest_group(inputs, &["UnityPlayerActivity", "com.unity3d"]),
        ],
        None,
    )
}

fn unity_mono_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    let managed: Vec<String> = inputs
        .entry_names
        .iter()
        .filter(|name| name.starts_with("assets/bin/Data/Managed/") && name.ends_with(".dll"))
        .map(|name| name.to_string())
        .collect();
    rule_finding(
        "unity_mono",
        "Unity's Mono Android layout: libunity.so with the managed assembly set under assets/bin/Data/Managed/ and no IL2CPP pair (the IL2CPP rule fires instead when libil2cpp.so is present)",
        "identified requires at least two independent marker groups (unity library, managed assembly set, DEX player classes, or the manifest player activity)",
        vec![
            Group::new(
                "unity_library",
                "native_library",
                library_matches(inputs.entry_names, "libunity.so"),
            ),
            Group::new("managed_assemblies", "asset_tree", managed),
            dex_group(inputs, "unity"),
            manifest_group(inputs, &["UnityPlayerActivity", "com.unity3d"]),
        ],
        None,
    )
}

fn godot_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    let mut godot_libs = library_matches(inputs.entry_names, "libgodot_android.so");
    godot_libs.extend(library_matches(inputs.entry_names, "libgodot.so"));
    rule_finding(
        "godot",
        "Godot's Android export: the engine library, a .pck payload (APK-embedded or under assets/), and the org.godotengine.godot DEX classes",
        "identified requires at least two independent marker groups (engine library, .pck payload, DEX engine classes, or the manifest engine activity)",
        vec![
            Group::new("godot_engine_library", "native_library", godot_libs),
            Group::new(
                "pck_payload",
                "asset",
                suffix_matches(inputs.entry_names, ".pck"),
            ),
            dex_group(inputs, "godot"),
            manifest_group(inputs, &["org.godotengine", "GodotActivity"]),
        ],
        None,
    )
}

fn renpy_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    let mut tree = prefix_matches(inputs.entry_names, "renpy/");
    tree.extend(prefix_matches(inputs.entry_names, "assets/renpy/"));
    rule_finding(
        "renpy",
        "Ren'Py's Android packaging: the renpy/ runtime tree and .rpa archives among the assets",
        "identified requires both the runtime tree and at least one .rpa archive; either alone reports possible",
        vec![
            Group::new("renpy_tree", "asset_tree", tree),
            Group::new(
                "rpa_archives",
                "asset",
                suffix_matches(inputs.entry_names, ".rpa"),
            ),
        ],
        None,
    )
}

fn react_native_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "react_native",
        "React Native's Android layout: the Hermes engine library and the JS bundle under assets/, with com.facebook.react DEX classes",
        "identified requires at least two independent marker groups (Hermes library, JS bundle, or DEX framework classes)",
        vec![
            Group::new(
                "hermes_library",
                "native_library",
                library_matches(inputs.entry_names, "libhermes.so"),
            ),
            Group::new(
                "js_bundle",
                "asset",
                leaf_matches(inputs.entry_names, "index.android.bundle"),
            ),
            dex_group(inputs, "react_native"),
        ],
        None,
    )
}

fn dotnet_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "dotnet_maui_xamarin",
        ".NET for Android / Xamarin layout: the Mono runtime library and the assembly store entries, with mono/android DEX classes",
        "identified requires at least two independent marker groups (Mono runtime library, assembly store, or DEX runtime classes)",
        vec![
            Group::new(
                "monodroid_library",
                "native_library",
                library_matches(inputs.entry_names, "libmonodroid.so"),
            ),
            Group::new(
                "assembly_store",
                "asset_tree",
                prefix_matches(inputs.entry_names, "assemblies/"),
            ),
            dex_group(inputs, "dotnet"),
        ],
        None,
    )
}

fn capacitor_cordova_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    let web_files: Vec<String> = inputs
        .entry_names
        .iter()
        .filter(|name| {
            name.rsplit('/').next() == Some("cordova.js")
                || name.rsplit('/').next() == Some("config.xml")
        })
        .map(|name| name.to_string())
        .collect();
    rule_finding(
        "capacitor_cordova",
        "Capacitor/Cordova web-shell layout: the web payload under assets/www/ with the shell's cordova.js / config.xml, and org.apache.cordova DEX classes on the Cordova line",
        "identified requires at least two independent marker groups (www tree, shell files, or DEX framework classes)",
        vec![
            Group::new(
                "www_tree",
                "asset_tree",
                prefix_matches(inputs.entry_names, "assets/www/"),
            ),
            Group::new("shell_files", "asset", web_files),
            dex_group(inputs, "cordova"),
        ],
        None,
    )
}

fn tauri_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "tauri",
        "Tauri 2's Android shell: the zip surface is weak by construction (web assets are embedded in the app library — G0 corpus), so this rule rests on the DEX string pool (app.tauri classes, the Wry activity) and the manifest activity class",
        "identified requires both the DEX markers and the manifest activity; the DEX markers alone report possible",
        vec![
            dex_group(inputs, "tauri"),
            manifest_group(inputs, &["tauri", "WryActivity"]),
        ],
        Some(
            "no discriminating zip-surface marker exists for Tauri; identification rests on DEX and manifest evidence only",
        ),
    )
}

fn compose_rule(inputs: &FingerprintInputs) -> Option<Finding> {
    rule_finding(
        "jetpack_compose_kotlin",
        "A Kotlin/Jetpack Compose application: androidx.compose DEX classes on a kotlin.* runtime, the shell-stack separation the G0 corpus could not make from the zip surface",
        "identified requires both the Compose and Kotlin DEX marker groups; either alone reports possible",
        vec![dex_group(inputs, "compose"), dex_group(inputs, "kotlin")],
        None,
    )
}

/// The negative identification: no rule fired.
fn negative_finding(inputs: &FingerprintInputs) -> Finding {
    Finding::new(
        "framework_fingerprint",
        Confidence::Derived,
        json!({
            "basis": "no framework rule fired on the zip surface, the DEX string pool, or the manifest classes; the observed shape is recorded in the markers below",
            "framework": "none",
            "identification": "no_framework_signature",
            "marker_rule": "a bare app library per ABI with no framework runtime libraries, and a DEX absent (pure NativeActivity shape) or carrying no framework class markers, is reported as native with the engine indeterminate — never as a guessed engine",
            "markers": [{
                "marker": "observed_native_shape",
                "match_count": inputs.native_libraries.len(),
                "matches": inputs
                    .native_libraries
                    .iter()
                    .take(MATCHES_LISTED_MAX)
                    .collect::<Vec<_>>(),
                "matches_truncated": inputs.native_libraries.len() > MATCHES_LISTED_MAX,
                "role": "observed_shape",
            }],
            "dex_files": inputs.dex_files,
        }),
    )
    .with_limitation(
        "Slint vs Bevy vs egui (and other native toolkits) are not separable at the fingerprint layer; separating them is .so-string work, F3-class, out of F2's scope",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(
        entry_names: &'a [&'a str],
        dex: Option<&'a DexCensus>,
        manifest_classes: &'a [String],
    ) -> FingerprintInputs<'a> {
        FingerprintInputs {
            entry_names,
            dex,
            manifest_classes,
            dex_files: &[],
            native_libraries: &[],
        }
    }

    fn identification(findings: &[Finding], framework: &str) -> Option<String> {
        findings
            .iter()
            .find(|finding| finding.facts["framework"] == framework)
            .map(|finding| {
                finding.facts["identification"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
    }

    fn dex_with(marker: &'static str, examples: &[&str]) -> DexCensus {
        DexCensus {
            files_examined: 1,
            strings_examined: examples.len(),
            hits: vec![crate::dex::DexMarkerHit {
                marker,
                count: examples.len(),
                examples: examples.iter().map(|s| s.to_string()).collect(),
            }],
            truncated: false,
        }
    }

    // ---- Fyrox (the absorbed C5a battery) --------------------

    #[test]
    fn validation_fyrox_full_markers_identify_as_derived() {
        let names = [
            "AndroidManifest.xml",
            "assets/data/scene.rgs",
            "assets/data/textures/bricks.png",
            "classes.dex",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        let finding = findings
            .iter()
            .find(|finding| finding.facts["framework"] == "fyrox")
            .expect("fingerprint must fire on the full marker set");
        assert_eq!(finding.confidence, Confidence::Derived);
        assert_eq!(finding.facts["identification"], "identified");
    }

    #[test]
    fn validation_fyrox_scene_plus_library_identifies() {
        let names = ["assets/scene.rgs", "lib/armeabi-v7a/libgame.so"];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "fyrox").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn adversarial_fyrox_lone_scene_payload_is_only_possible() {
        // Spoof control: one planted entry — even at the
        // canonical path — never carries a firm identification.
        let names = ["assets/data/scene.rgs"];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "fyrox").as_deref(),
            Some("possible")
        );
    }

    #[test]
    fn validation_ground_truth_census_identifies_as_derived() {
        // The censused entry list of record for the real smoke
        // APK (C5 execution record, 2026-12-05 addendum):
        // payload, its meta sidecar, and the resource registry
        // staged at the assets root, plus the executor library.
        // Landed with the C5 re-spec (2026-12-05).
        let names = [
            "assets/resources.registry",
            "assets/scene.rgs",
            "assets/scene.rgs.meta",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        let finding = findings
            .iter()
            .find(|finding| finding.facts["framework"] == "fyrox")
            .expect("fingerprint must fire on the ground-truth census");
        assert_eq!(finding.confidence, Confidence::Derived);
        assert_eq!(finding.facts["identification"], "identified");
        let marker_names: Vec<&str> = finding.facts["markers"]
            .as_array()
            .expect("markers are an array")
            .iter()
            .filter_map(|marker| marker["marker"].as_str())
            .collect();
        assert!(marker_names.contains(&"rgs_scene_payload"));
        assert!(marker_names.contains(&"data_asset_layout"));
        assert!(marker_names.contains(&"native_executor_library"));
        // The observed executor library name is asserted as an
        // observation with its provenance, not a constant.
        assert_eq!(
            finding.facts["ground_truth"]["executor_library_name"],
            "libexecutor_android.so"
        );
        assert_eq!(
            finding.facts["ground_truth"]["apk_sha256"],
            "0e3ad6692c0d7bf0f9c5a85971f79a7e73635fb6d6145e2294910484ad233019"
        );
    }

    #[test]
    fn validation_fyrox_scene_plus_staged_companions_identifies() {
        // The re-specified layout marker carries an
        // identification on its own: payload plus the registry,
        // or payload plus its meta sidecar, no library present.
        let registry = ["assets/resources.registry", "assets/scene.rgs"];
        let findings = fingerprint_findings(&inputs(&registry, None, &[]));
        assert_eq!(
            identification(&findings, "fyrox").as_deref(),
            Some("identified")
        );
        let sidecar = ["assets/scene.rgs", "assets/scene.rgs.meta"];
        let findings = fingerprint_findings(&inputs(&sidecar, None, &[]));
        assert_eq!(
            identification(&findings, "fyrox").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn adversarial_data_segment_alone_no_longer_identifies() {
        // Re-spec regression: under the documentation-derived
        // spec this tree identified via the `data/` layout.
        // Ground truth shows cargo-apk stages no `data`
        // segment, so a `data/`-segment tree with no staged
        // companions and no library is only `possible`.
        let names = ["assets/data/scene.rgs", "assets/data/textures/bricks.png"];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "fyrox").as_deref(),
            Some("possible")
        );
    }

    #[test]
    fn adversarial_staged_companions_without_payload_do_not_detect() {
        // The staged companions without a scene payload say
        // nothing: the payload is the discriminating marker and
        // no supporting marker fires alone.
        let companions_only = [
            "assets/resources.registry",
            "assets/scene.rgs.meta",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        let findings = fingerprint_findings(&inputs(&companions_only, None, &[]));
        assert!(identification(&findings, "fyrox").is_none());
    }

    #[test]
    fn adversarial_non_fyrox_trees_do_not_detect() {
        let tauri = ["classes.dex", "lib/arm64-v8a/libtauri_shell_smoke_lib.so"];
        let findings = fingerprint_findings(&inputs(&tauri, None, &[]));
        assert!(identification(&findings, "fyrox").is_none());
        let unity = [
            "assets/bin/Data/globalgamemanagers",
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            "lib/arm64-v8a/libil2cpp.so",
            "lib/arm64-v8a/libunity.so",
        ];
        let findings = fingerprint_findings(&inputs(&unity, None, &[]));
        assert!(identification(&findings, "fyrox").is_none());
        let data_only = ["assets/data/config.json", "lib/arm64-v8a/libapp.so"];
        let findings = fingerprint_findings(&inputs(&data_only, None, &[]));
        assert!(identification(&findings, "fyrox").is_none());
    }

    // ---- F2 Layer A + B --------------------------------------

    #[test]
    fn validation_flutter_two_groups_identify() {
        let names = [
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "flutter_assets/AssetManifest.json",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "flutter").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn adversarial_lone_libflutter_is_only_possible() {
        // The G0 spoof control: a zip carrying a lone planted
        // libflutter.so name (no libapp.so, no flutter_assets/)
        // must report at most possible, never identified.
        let names = ["lib/arm64-v8a/libflutter.so", "classes.dex"];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "flutter").as_deref(),
            Some("possible")
        );
    }

    #[test]
    fn validation_unity_il2cpp_identifies_and_mono_stays_silent() {
        let names = [
            "lib/arm64-v8a/libil2cpp.so",
            "lib/arm64-v8a/libunity.so",
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            "assets/bin/Data/Managed/Assembly-CSharp.dll",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "unity_il2cpp").as_deref(),
            Some("identified")
        );
        assert!(identification(&findings, "unity_mono").is_none());
    }

    #[test]
    fn adversarial_il2cpp_pair_suppresses_mono_despite_managed_assemblies() {
        // Adversarial control for the suppression key: the
        // IL2CPP pair itself (libil2cpp.so + libunity.so) with
        // a full Mono-shaped managed-assembly surface and NO
        // global-metadata.dat must still identify as IL2CPP and
        // must not double-report Mono — suppression rests on
        // the pair firing, not on the metadata blob.
        let names = [
            "lib/arm64-v8a/libil2cpp.so",
            "lib/arm64-v8a/libunity.so",
            "assets/bin/Data/Managed/Assembly-CSharp.dll",
            "assets/bin/Data/Managed/UnityEngine.dll",
            "assets/bin/Data/Managed/mscorlib.dll",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "unity_il2cpp").as_deref(),
            Some("identified")
        );
        assert!(identification(&findings, "unity_mono").is_none());
    }

    #[test]
    fn adversarial_shared_unity_library_alone_does_not_veto_mono() {
        // The defect this guards: libunity.so is a marker group
        // in BOTH Unity rules. As an IL2CPP reading on its own
        // it is a single-group `possible`; that reading must
        // not suppress the Mono rule, whose own two groups
        // (unity library + managed assemblies) identify.
        let names = [
            "lib/arm64-v8a/libunity.so",
            "assets/bin/Data/Managed/Assembly-CSharp.dll",
            "assets/bin/Data/Managed/UnityEngine.dll",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "unity_il2cpp").as_deref(),
            Some("possible")
        );
        assert_eq!(
            identification(&findings, "unity_mono").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn validation_unity_mono_identifies_without_il2cpp_pair() {
        let names = [
            "lib/arm64-v8a/libunity.so",
            "assets/bin/Data/Managed/Assembly-CSharp.dll",
            "assets/bin/Data/Managed/UnityEngine.dll",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "unity_mono").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn validation_godot_from_dex_and_pck() {
        // The shell-stack separation Layer B exists for: one
        // dex + payload, separated by the string pool.
        let names = [
            "classes.dex",
            "assets/game.pck",
            "lib/arm64-v8a/libgodot_android.so",
        ];
        let dex = dex_with("godot", &["Lorg/godotengine/godot/Godot;"]);
        let findings = fingerprint_findings(&inputs(&names, Some(&dex), &[]));
        assert_eq!(
            identification(&findings, "godot").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn validation_tauri_from_dex_and_manifest() {
        let names = ["classes.dex", "lib/arm64-v8a/libtauri_shell_smoke_lib.so"];
        let dex = dex_with("tauri", &["Lapp/tauri/plugin/Plugin;", "WryActivity"]);
        let classes = vec!["ai.qompass.tauri_shell_smoke.WryActivity".to_string()];
        let findings = fingerprint_findings(&inputs(&names, Some(&dex), &classes));
        assert_eq!(
            identification(&findings, "tauri").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn adversarial_mislabelled_copy_follows_the_artifact() {
        // Mislabel control (G0 verifier shape): the fingerprint
        // reads bytes, never a corpus label — a Tauri-shaped
        // artifact entered anywhere as "flutter" still comes
        // back Tauri, and Flutter never fires on it.
        let names = ["classes.dex", "lib/arm64-v8a/libtauri_shell_smoke_lib.so"];
        let dex = dex_with("tauri", &["Lapp/tauri/plugin/Plugin;"]);
        let findings = fingerprint_findings(&inputs(&names, Some(&dex), &[]));
        assert!(identification(&findings, "flutter").is_none());
        assert_eq!(
            identification(&findings, "tauri").as_deref(),
            Some("possible")
        );
    }

    #[test]
    fn validation_rust_native_shape_reports_the_honest_negative() {
        // light-show shape: no dex at all, one app library per ABI.
        let names = [
            "lib/arm64-v8a/liblight_show.so",
            "lib/armeabi-v7a/liblight_show.so",
            "assets/icon.png",
        ];
        let mut inputs = inputs(&names, None, &[]);
        let native_libraries = ["liblight_show.so".to_string()];
        inputs.native_libraries = &native_libraries;
        let findings = fingerprint_findings(&inputs);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].facts["framework"], "none");
        assert_eq!(
            findings[0].facts["identification"],
            "no_framework_signature"
        );
    }

    #[test]
    fn validation_renpy_tree_and_rpa_identify() {
        let names = [
            "assets/renpy/common/00start.rpy",
            "assets/game/archive.rpa",
            "classes.dex",
        ];
        let findings = fingerprint_findings(&inputs(&names, None, &[]));
        assert_eq!(
            identification(&findings, "renpy").as_deref(),
            Some("identified")
        );
    }

    #[test]
    fn validation_compose_needs_both_dex_groups() {
        let dex = dex_with("compose", &["Landroidx/compose/ui/Modifier;"]);
        let findings = fingerprint_findings(&inputs(&["classes.dex"], Some(&dex), &[]));
        assert_eq!(
            identification(&findings, "jetpack_compose_kotlin").as_deref(),
            Some("possible")
        );
    }
}
