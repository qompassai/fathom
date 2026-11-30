//! Framework fingerprint signatures (the F2 Layer A pattern,
//! G0-RECORD §5): rules over an APK's entry list that name the
//! framework a package was built with, from markers alone.
//!
//! One rule lands today: **Fyrox** (C5a — Fyrox adaptation
//! review Decision 3, RULED 2026-11-30). Its markers are
//! specified from Fyrox's documented build route (Fyrox Book:
//! the `cargo-apk` executor-android crate, the project's
//! `data/` asset folder, and `.rgs` scene payloads). No Fyrox
//! APK has been observed in the estate corpus yet — the
//! stand-up lane stopped before building one — so the
//! identification is reported at Derived confidence with its
//! basis stated, never as an observed fact. The marker
//! matches named in the finding are observed entry names.
//!
//! Rule shape (the F2 idiom): the `.rgs` scene payload is the
//! discriminating marker. A firm `identified` report requires
//! it to be joined by at least one supporting marker from a
//! different entry — the `data/` asset layout or a native
//! executor library — so a single planted entry can never
//! carry a firm identification (the wing's spoof-control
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
        } else if name.split('/').any(|segment| segment == "data") {
            // The scene payloads themselves live under `data/`;
            // the layout marker counts the *other* entries, so
            // one planted file cannot satisfy both markers.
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
                "basis": "documentation-derived signature: markers specified from Fyrox's documented build route (Fyrox Book — cargo-apk executor-android, project data/ asset folder, .rgs scene payloads); the marker matches below are observed entry names",
                "framework": "fyrox",
                "identification": if identified { "identified" } else { "possible" },
                "marker_rule": "identified requires the .rgs scene payload plus at least one supporting marker from a different entry (data/ asset layout or a native executor library); the payload alone reports possible",
                "markers": markers,
            }),
        )
        .with_limitation(
            "signature rule is documentation-derived; no Fyrox APK ground truth has been observed yet",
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
    fn validation_full_markers_identify_as_derived() {
        let names = [
            "AndroidManifest.xml",
            "assets/data/scene.rgs",
            "assets/data/textures/bricks.png",
            "classes.dex",
            "lib/arm64-v8a/libexecutor_android.so",
        ];
        let (confidence, identification) =
            identification(&names).expect("fingerprint must fire on the full marker set");
        assert_eq!(confidence, Confidence::Derived);
        assert_eq!(identification, "identified");
    }

    #[test]
    fn validation_scene_plus_library_identifies() {
        let names = ["assets/scene.rgs", "lib/armeabi-v7a/libgame.so"];
        let (_, identification) =
            identification(&names).expect("scene payload plus executor library must identify");
        assert_eq!(identification, "identified");
    }

    #[test]
    fn adversarial_lone_scene_payload_is_only_possible() {
        // Spoof control: one planted entry — even at the
        // canonical path — never carries a firm identification.
        let names = ["assets/data/scene.rgs"];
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
    }
}
