//! Framework fingerprint signatures (the F2 Layer A pattern,
//! G0-RECORD §5): rules over an APK's entry list that name the
//! framework a package was built with, from markers alone.
//!
//! One rule lands today: **Fyrox** (C5a — Fyrox adaptation
//! review Decision 3, RULED 2026-11-30). Its markers were
//! specified from Fyrox's documented build route (Fyrox Book:
//! the `cargo-apk` executor-android crate, the project's
//! `data/` asset folder, and `.rgs` scene payloads), then
//! checked against ground truth: the stand-up lane's Fyrox
//! 1.0.1 template smoke APK (built 2026-11-30, sha256
//! `0e3ad669…`; entry census in the C5 execution record,
//! 2026-12-05 addendum). Ground truth corrected one marker:
//! cargo-apk stages the *contents* of `data/` at the APK's
//! `assets/` root — no `data` path segment exists in the real
//! APK — so the layout marker keys on the staged companions
//! observed there (the resource registry and the scenes'
//! `.meta` sidecars), not on a `data/` segment. The executor
//! library name observed on that APK,
//! `libexecutor_android.so`, is recorded in the finding as an
//! observation with its provenance; the name is derived from
//! the executor crate name and a renamed crate changes it,
//! so the library marker keys on the `lib/<abi>/*.so` shape,
//! never the name. The identification is reported at Derived
//! confidence: the rule is verified against a single observed
//! specimen. The marker matches named in the finding are
//! observed entry names.
//!
//! Rule shape (the F2 idiom): the `.rgs` scene payload is the
//! discriminating marker. A firm `identified` report requires
//! it to be joined by at least one supporting marker from a
//! different entry — the assets-root staged data layout or a
//! native executor library — so a single planted entry can
//! never carry a firm identification (the wing's spoof-control
//! discipline). The payload alone reports `possible`.

use serde_json::{Value, json};

use fathom_core::evidence::{Confidence, Finding};

/// Entry names listed per marker in the finding.
const MARKER_MATCHES_LISTED_MAX: usize = 64;

/// The Fyrox fingerprint over one APK's entry names, present
/// only when the discriminating marker is present at all.
pub(crate) fn fyrox_fingerprint(entry_names: &[&str]) -> Option<Finding> {
    let mut data_matches: Vec<&str> = Vec::new();
    let mut library_matches: Vec<&str> = Vec::new();
    let mut scene_matches: Vec<&str> = Vec::new();
    for name in entry_names {
        if name.ends_with(".rgs") {
            scene_matches.push(name);
        } else if is_staged_data_companion(name) {
            // The layout marker counts the payload's staged
            // companions — different entries from the payload
            // itself, so one planted file cannot satisfy both
            // markers.
            data_matches.push(name);
        }
        if is_native_library(name) {
            library_matches.push(name);
        }
    }
    if scene_matches.is_empty() {
        return None;
    }
    let identified = !data_matches.is_empty() || !library_matches.is_empty();
    let mut markers = vec![marker_json(
        "rgs_scene_payload",
        "discriminating",
        &scene_matches,
    )];
    if !data_matches.is_empty() {
        markers.push(marker_json(
            "data_asset_layout",
            "supporting",
            &data_matches,
        ));
    }
    if !library_matches.is_empty() {
        markers.push(marker_json(
            "native_executor_library",
            "supporting",
            &library_matches,
        ));
    }
    Some(
        Finding::new(
            "framework_fingerprint",
            Confidence::Derived,
            json!({
                "basis": "signature specified from Fyrox's documented build route (Fyrox Book — cargo-apk executor-android, project data/ asset folder, .rgs scene payloads) and verified against one observed ground-truth APK: the Fyrox 1.0.1 template smoke APK (sha256 0e3ad6692c0d7bf0f9c5a85971f79a7e73635fb6d6145e2294910484ad233019; entry census in the C5 execution record); the marker matches below are observed entry names",
                "framework": "fyrox",
                "ground_truth": {
                    "apk": "Fyrox 1.0.1 fyrox-template smoke APK, built 2026-11-30",
                    "apk_sha256": "0e3ad6692c0d7bf0f9c5a85971f79a7e73635fb6d6145e2294910484ad233019",
                    "executor_library_name": "libexecutor_android.so",
                    "executor_library_name_status": "observed on the ground-truth APK — an observation, not a format constant: the name is derived from the executor crate name, a renamed crate changes it, and the native_executor_library marker keys on the lib/<abi>/*.so shape, never the name",
                },
                "identification": if identified { "identified" } else { "possible" },
                "marker_rule": "identified requires the .rgs scene payload plus at least one supporting marker from a different entry (assets-root staged data companions — assets/resources.registry or a .rgs.meta sidecar — or a native executor library); the payload alone reports possible",
                "markers": markers,
            }),
        )
        .with_limitation(
            "signature verified against a single observed specimen (the Fyrox 1.0.1 template smoke APK); other Fyrox versions and non-template projects are unobserved",
        ),
    )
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

fn marker_json(marker: &str, role: &str, matches: &[&str]) -> Value {
    json!({
        "marker": marker,
        "match_count": matches.len(),
        "matches": matches
            .iter()
            .take(MARKER_MATCHES_LISTED_MAX)
            .copied()
            .collect::<Vec<_>>(),
        "matches_truncated": matches.len() > MARKER_MATCHES_LISTED_MAX,
        "role": role,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identification(entry_names: &[&str]) -> Option<(Confidence, String)> {
        let finding = fyrox_fingerprint(entry_names)?;
        let identification = finding.facts["identification"].as_str()?.to_string();
        Some((finding.confidence, identification))
    }

    #[test]
    fn validation_ground_truth_census_identifies_as_derived() {
        // The censused entry list of record for the real smoke
        // APK (C5 execution record, 2026-12-05 addendum):
        // payload, its meta sidecar, and the resource registry
        // staged at the assets root, plus the executor library.
        let names = [
            "assets/resources.registry",
            "assets/scene.rgs",
            "assets/scene.rgs.meta",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        let finding =
            fyrox_fingerprint(&names).expect("fingerprint must fire on the ground-truth census");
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
    fn validation_scene_plus_staged_companions_identifies() {
        // The re-specified layout marker carries an
        // identification on its own: payload plus the registry,
        // or payload plus its meta sidecar, no library present.
        let registry = ["assets/resources.registry", "assets/scene.rgs"];
        let (_, registry_identification) =
            identification(&registry).expect("payload plus registry must identify");
        assert_eq!(registry_identification, "identified");
        let sidecar = ["assets/scene.rgs", "assets/scene.rgs.meta"];
        let (_, sidecar_identification) =
            identification(&sidecar).expect("payload plus its sidecar must identify");
        assert_eq!(sidecar_identification, "identified");
    }

    #[test]
    fn validation_scene_plus_library_identifies() {
        let names = ["assets/scene.rgs", "lib/armeabi-v7a/libgame.so"];
        let (_, identification) =
            identification(&names).expect("scene payload plus executor library must identify");
        assert_eq!(identification, "identified");
    }

    #[test]
    fn adversarial_data_segment_alone_no_longer_identifies() {
        // Re-spec regression: under the documentation-derived
        // spec this tree identified via the `data/` layout.
        // Ground truth shows cargo-apk stages no `data`
        // segment, so a `data/`-segment tree with no staged
        // companions and no library is only `possible`.
        let names = ["assets/data/scene.rgs", "assets/data/textures/bricks.png"];
        let (_, identification) =
            identification(&names).expect("the payload alone still reports, weakly");
        assert_eq!(identification, "possible");
    }

    #[test]
    fn adversarial_lone_scene_payload_is_only_possible() {
        // Spoof control: one planted entry — even at the
        // canonical path — never carries a firm identification.
        let names = ["assets/scene.rgs"];
        let (_, identification) =
            identification(&names).expect("the payload alone still reports, weakly");
        assert_eq!(identification, "possible");
    }

    #[test]
    fn adversarial_non_fyrox_trees_do_not_detect() {
        // Tauri-shaped: shim dex + app library, web assets
        // embedded in the library — no payload, no layout.
        let tauri = ["classes.dex", "lib/arm64-v8a/libtauri_shell_smoke_lib.so"];
        assert!(fyrox_fingerprint(&tauri).is_none());
        // Unity-shaped: the `Data` segment is capitalised and
        // there is no `.rgs` payload.
        let unity = [
            "assets/bin/Data/globalgamemanagers",
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            "lib/arm64-v8a/libil2cpp.so",
            "lib/arm64-v8a/libunity.so",
        ];
        assert!(fyrox_fingerprint(&unity).is_none());
        // A bare `data/` layout with no scene payload says
        // nothing about Fyrox.
        let data_only = ["assets/data/config.json", "lib/arm64-v8a/libapp.so"];
        assert!(fyrox_fingerprint(&data_only).is_none());
        // The staged companions without a scene payload say
        // nothing either: the payload is the discriminating
        // marker and no supporting marker fires alone.
        let companions_only = [
            "assets/resources.registry",
            "assets/scene.rgs.meta",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        assert!(fyrox_fingerprint(&companions_only).is_none());
    }
}
