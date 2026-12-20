//! Game-tree census: engine fingerprinting and the
//! unified extraction manifest (programme rung R2).
//!
//! A game directory (or a bare archive file) is walked
//! once, bounded by the GAME_WALK limits; the walk feeds
//! three products in one manifest: the engine verdict
//! (a fingerprint over directory and file names, with
//! the evidence for the verdict kept), the container
//! inventory (archives and packs with size and SHA-256,
//! each naming the fathom reader that censuses it), and
//! per-class asset counts. The manifest is the shape
//! every later programme rung extends (audio, meshes,
//! dialogue, UI sections join it per-title). The UAR
//! adaptation (D-704) adds the runtime-framework rows
//! (Delphi, .NET, Qt, Electron, NW.js — name markers,
//! distinct from the engine verdict), the primary
//! binary's PE header facts (the resource census's
//! parser, shared), a mapping from the class vocabulary
//! to UAR's taxonomy, and the per-kind reader-support
//! matrix (the census/extract tools actually
//! registered, or honest nulls).
//!
//! Honesty contract: a fingerprint is a name-pattern
//! verdict, not a proof of engine — the evidence lines
//! are the claim, and competing engines are reported as
//! also-detected instead of being hidden by the winner.
//! Chromium `.pak` files (NW.js/Electron locales and
//! resource packs) are explicitly not Unreal evidence.
//! A bare `.zip`/`.apk` target is fingerprinted from its
//! central-directory names without extraction; a bare
//! `.rar` target's listing is not read inline by this
//! census (inspect_rar_archive is its reader), and `.7z`
//! listings are not read (no reader), so those targets
//! record the container and an unknown engine.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, FILE_COUNT_MAX, GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

/// One walked file (relative path in `/` form).
struct WalkedFile {
    bytes: u64,
    ext: String,
    name: String,
    rel: String,
}

/// The bounded walk result.
struct Walk {
    capped: bool,
    dirs: Vec<String>,
    files: Vec<WalkedFile>,
    unreadable: usize,
}

/// Walk a directory tree without following directory
/// symlinks (a symlink loop cannot hang the census);
/// entries are visited in name order so the manifest is
/// deterministic.
fn walk_tree(root: &Path) -> Walk {
    let mut walk = Walk {
        capped: false,
        dirs: Vec::new(),
        files: Vec::new(),
        unreadable: 0,
    };
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if walk.files.len() >= GAME_WALK_FILES_MAX || depth > GAME_WALK_DEPTH_MAX {
            walk.capped = true;
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                walk.unreadable += 1;
                continue;
            }
        };
        let mut rows: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let kind = match entry.file_type() {
                        Ok(kind) => kind,
                        Err(_) => {
                            walk.unreadable += 1;
                            continue;
                        }
                    };
                    rows.push((
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                        kind,
                    ));
                }
                Err(_) => walk.unreadable += 1,
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path, kind) in rows {
            if walk.files.len() >= GAME_WALK_FILES_MAX {
                walk.capped = true;
                break;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if kind.is_dir() {
                walk.dirs.push(rel.clone());
                stack.push((path, rel, depth + 1));
            } else if kind.is_file() {
                let bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
                walk.files.push(WalkedFile {
                    bytes,
                    ext: extension_of(&name),
                    name: name.to_lowercase(),
                    rel,
                });
            }
        }
    }
    walk
}

/// Lowercased final extension (no dot), or "".
fn extension_of(name: &str) -> String {
    name.rsplit_once('.')
        .map(|(_, ext)| ext.to_lowercase())
        .unwrap_or_default()
}

/// The asset class an extension belongs to (the
/// manifest's per-class counts).
pub(crate) fn asset_class(ext: &str) -> &'static str {
    match ext {
        "7z" | "afa" | "apk" | "asar" | "pab" | "pak" | "pck" | "pscn" | "rar" | "rgss3a"
        | "rpa" | "ucas" | "utoc" | "xp3" | "zip" => "archive",
        "aac" | "acb" | "adx" | "aif" | "aiff" | "awb" | "bank" | "bnk" | "flac" | "fsb"
        | "hca" | "m4a" | "m4a_" | "mp3" | "ogg" | "ogg_" | "opus" | "rpgmvo" | "wav" | "wem" => {
            "audio"
        }
        "ain" | "csv" | "ex" | "ini" | "json" | "ks" | "locres" | "nani" | "rvdata" | "rvdata2"
        | "rxdata" | "txt" | "uasset" | "ubulk" | "uexp" | "umap" | "xml" | "yaml" | "yml" => {
            "data"
        }
        "appimage" | "bpl" | "dll" | "dylib" | "exe" | "so" => "executable",
        "fnt" | "otf" | "ttf" | "woff" | "woff2" => "font",
        "avif" | "bmp" | "ctex" | "dds" | "gif" | "jpeg" | "jpeg_" | "jpg" | "jpg_" | "ktx"
        | "png" | "png_" | "psd" | "rpgmvp" | "stex" | "tga" | "webp" | "webp_" => "image",
        "blend" | "fbx" | "glb" | "gltf" | "moc3" => "model",
        "c" | "cpp" | "cs" | "gd" | "h" | "java" | "js" | "lua" | "py" | "rpy" | "rpyc" | "sh"
        | "ts" => "script",
        "cginc" | "glsl" | "hlsl" | "shader" | "spv" | "wgsl" => "shader",
        "assets" | "bundle" | "res" | "resource" => "unity_data",
        "avi" | "bk2" | "mkv" | "mov" | "mp4" | "rpgmvm" | "usm" | "webm" | "wmv" => "video",
        _ => "other",
    }
}

/// One engine candidate from the fingerprint rules.
struct Candidate {
    engine: &'static str,
    evidence: String,
    strength: u32,
    variant: &'static str,
}

/// Fingerprint an engine from walked names. `files` are
/// lowercased relative paths, `dirs` likewise. Returns
/// the winning candidate (if any), every candidate's
/// evidence lines, and the losing engines' names.
/// What the `.pck` files in a walked tree actually
/// are, counted by the magic bytes at their heads —
/// never by the extension the two formats share.
/// `akpk` counts Wwise AKPK packages, `godot` counts
/// Godot PCK packs (GDPC magic), `unknown` counts
/// `.pck` files whose head matches neither.
#[derive(Clone, Copy, Default)]
struct PckMagicFacts {
    akpk: usize,
    godot: usize,
    unknown: usize,
}

/// Read the first four bytes of a file, if it has them.
fn read_magic(path: &Path) -> Option<[u8; 4]> {
    let mut file = File::open(path).ok()?;
    let mut buffer = [0u8; 4];
    file.read_exact(&mut buffer).ok()?;
    Some(buffer)
}

/// Count a walked tree's `.pck` files by magic.
fn pck_magic_facts(root: &Path, files: &[WalkedFile]) -> PckMagicFacts {
    let mut facts = PckMagicFacts::default();
    for file in files {
        if file.ext != "pck" {
            continue;
        }
        match read_magic(&root.join(&file.rel)) {
            Some(magic) if &magic == crate::akpk::AKPK_MAGIC => facts.akpk += 1,
            Some(magic) if &magic == crate::akpk::GODOT_PCK_MAGIC => facts.godot += 1,
            _ => facts.unknown += 1,
        }
    }
    facts
}

fn fingerprint(
    files: &[String],
    dirs: &[String],
    pck_magic: Option<&PckMagicFacts>,
) -> (Option<Candidate>, Vec<String>, Vec<String>) {
    let mut candidates: Vec<Candidate> = Vec::new();
    let has_file = |pred: &dyn Fn(&str) -> bool| files.iter().any(|f| pred(f));
    let has_dir = |name: &str| {
        dirs.iter()
            .any(|d| d == name || d.ends_with(&format!("/{name}")))
    };

    // Unity: a *_Data directory holding the standard
    // payloads, or the player/IL2CPP binaries. The check
    // is on the final path segment (an APK's bin/Data is
    // a segment of its own, not a *_Data suffix).
    let data_dir = dirs.iter().find(|d| {
        let segment = d.rsplit('/').next().unwrap_or(d);
        segment == "data" || segment.ends_with("_data")
    });
    if let Some(dir) = data_dir {
        let marker = files.iter().find(|f| {
            f.starts_with(&format!("{dir}/"))
                && (f.ends_with("globalgamemanagers")
                    || f.ends_with("globalgamemanagers.assets")
                    || f.contains("sharedassets")
                    || f.ends_with("/level0"))
        });
        if let Some(marker) = marker {
            candidates.push(Candidate {
                engine: "unity",
                evidence: format!("Unity data directory '{dir}' with '{marker}'"),
                strength: 100,
                variant: "unity",
            });
        }
    }
    if has_file(&|f| f.ends_with("unityplayer.dll")) {
        candidates.push(Candidate {
            engine: "unity",
            evidence: "UnityPlayer.dll present".to_string(),
            strength: 100,
            variant: "unity",
        });
    }
    if has_file(&|f| f.ends_with("libil2cpp.so") || f.ends_with("libunity.so")) {
        candidates.push(Candidate {
            engine: "unity",
            evidence:
                "Unity native library (libil2cpp.so/libunity.so) in an Android package layout"
                    .to_string(),
            strength: 90,
            variant: "unity",
        });
    }
    if has_file(&|f| f.ends_with("gameassembly.dll")) {
        candidates.push(Candidate {
            engine: "unity",
            evidence: "GameAssembly.dll present (IL2CPP build)".to_string(),
            strength: 90,
            variant: "unity-il2cpp",
        });
    }
    // Unreal: a .pak in the Content/Paks layout, or any
    // .pak beside an Engine/Binaries layout. Chromium
    // .pak files (locales, nw.pak, resources.pak at an
    // NW.js root) are excluded by name and path.
    let unreal_pak = files.iter().find(|f| {
        f.ends_with(".pak")
            && !f.contains("locales/")
            && !f.ends_with("nw.pak")
            && !f.ends_with("resources.pak")
            && (f.contains("content/paks/") || has_dir("engine") || has_dir("binaries"))
    });
    if let Some(pak) = unreal_pak {
        candidates.push(Candidate {
            engine: "unreal",
            evidence: format!("Unreal pak '{pak}' in a Content/Paks or Engine layout"),
            strength: 90,
            variant: "unreal",
        });
    }
    // Ren'Py: the renpy/ runtime directory is decisive;
    // archives and loose scripts corroborate.
    if has_dir("renpy") {
        candidates.push(Candidate {
            engine: "renpy",
            evidence: "renpy/ runtime directory present".to_string(),
            strength: 85,
            variant: "renpy",
        });
    } else if has_file(&|f| f.ends_with(".rpa")) {
        candidates.push(Candidate {
            engine: "renpy",
            evidence: "Ren'Py .rpa archive present".to_string(),
            strength: 80,
            variant: "renpy",
        });
    } else if has_file(&|f| {
        (f.starts_with("game/") || f.contains("/game/"))
            && (f.ends_with(".rpy") || f.ends_with(".rpyc"))
    }) {
        candidates.push(Candidate {
            engine: "renpy",
            evidence: "game/ holds Ren'Py scripts".to_string(),
            strength: 75,
            variant: "renpy",
        });
    }
    if has_file(&|f| f.ends_with("x-android.json") || f.ends_with("android-presplash.jpg")) {
        candidates.push(Candidate {
            engine: "renpy",
            evidence: "Ren'Py Android packaging markers (x-android.json / android-presplash.jpg)"
                .to_string(),
            strength: 80,
            variant: "renpy-android",
        });
    }
    // RPG Maker: archive/data generations.
    if has_file(&|f| f.ends_with(".rgssad") || f.ends_with(".rgss2a")) {
        candidates.push(Candidate {
            engine: "rpgmaker",
            evidence: "RGSS archive (.rgssad/.rgss2a) present (XP/VX generation)".to_string(),
            strength: 85,
            variant: "rgss-archive",
        });
    } else if has_file(&|f| f.ends_with(".rgss3a")) {
        candidates.push(Candidate {
            engine: "rpgmaker",
            evidence: "Game.rgss3a archive present (VX Ace generation)".to_string(),
            strength: 85,
            variant: "vx-ace",
        });
    } else if has_file(&|f| f.ends_with(".rvdata2")) {
        candidates.push(Candidate {
            engine: "rpgmaker",
            evidence: "Data/*.rvdata2 present (VX Ace generation)".to_string(),
            strength: 80,
            variant: "vx-ace",
        });
    } else if has_file(&|f| f.ends_with(".rxdata")) {
        candidates.push(Candidate {
            engine: "rpgmaker",
            evidence: "Data/*.rxdata present (XP generation)".to_string(),
            strength: 80,
            variant: "xp",
        });
    }
    if has_file(&|f| f.contains("www/data/") && f.ends_with(".json")) && has_dir("js") {
        candidates.push(Candidate {
            engine: "rpgmaker",
            evidence: "www/data/*.json with js/ runtime (MV/MZ generation)".to_string(),
            strength: 85,
            variant: "mv-mz",
        });
    }
    // KiriKiri / Tyrano.
    if has_dir("tyrano") || has_file(&|f| f.contains("tyrano/")) {
        candidates.push(Candidate {
            engine: "tyrano",
            evidence: "tyrano/ framework directory present".to_string(),
            strength: 85,
            variant: "tyrano",
        });
    }
    if has_file(&|f| f.ends_with(".xp3")) {
        candidates.push(Candidate {
            engine: "kirikiri",
            evidence: "KiriKiri .xp3 archive present".to_string(),
            strength: 80,
            variant: "kirikiri",
        });
    }
    // AliceSoft System4.
    if has_file(&|f| f.ends_with(".ain")) {
        candidates.push(Candidate {
            engine: "system4",
            evidence: "AliceSoft System4 .ain scenario present".to_string(),
            strength: 80,
            variant: "system4",
        });
    }
    // GameMaker.
    if has_file(&|f| f.ends_with("data.win")) {
        candidates.push(Candidate {
            engine: "gamemaker",
            evidence: "GameMaker data.win present".to_string(),
            strength: 85,
            variant: "gamemaker",
        });
    }
    // Flutter/Dart AOT: the arm64-v8a library pair of an
    // Android Flutter build (libapp.so is the Dart AOT
    // snapshot, libflutter.so the engine). Both files must
    // be present; a lone libapp.so is not a Flutter verdict.
    if has_file(&|f| f.ends_with("lib/arm64-v8a/libapp.so"))
        && has_file(&|f| f.ends_with("lib/arm64-v8a/libflutter.so"))
    {
        candidates.push(Candidate {
            engine: "flutter",
            evidence: "Flutter/Dart AOT library pair (lib/arm64-v8a/libapp.so + libflutter.so)"
                .to_string(),
            strength: 95,
            variant: "flutter-dart-aot",
        });
    }
    // Electron / NW.js runtimes (weakest: wrappers, not
    // game engines — they lose to any engine above).
    // Godot: a .pck data pack, the .NET bindings, the
    // Android native library, or a source project file.
    if has_file(&|f| f.ends_with("godotsharp.dll") || f.ends_with("libgodot_android.so")) {
        candidates.push(Candidate {
            engine: "godot",
            evidence: "Godot runtime binding (GodotSharp.dll / libgodot_android.so) present"
                .to_string(),
            strength: 90,
            variant: "godot",
        });
    } else if has_file(&|f| f.ends_with(".pck")) {
        // The .pck extension alone is not Godot evidence:
        // Wwise AKPK audio packages share it, and a tree
        // full of AKPK packages (Zenless Zone Zero's
        // StreamingAssets/Audio is the case of record) is
        // not a Godot tree. When the census walked real
        // files it read their magics; route by those. A
        // bare archive listing cannot be sniffed, so it
        // keeps the name-based reading.
        match pck_magic {
            Some(facts) if facts.godot > 0 => {
                candidates.push(Candidate {
                    engine: "godot",
                    evidence: format!(
                        "Godot .pck data pack present ({} pack(s) with GDPC magic)",
                        facts.godot
                    ),
                    strength: 80,
                    variant: "godot",
                });
            }
            Some(facts) if facts.akpk > 0 => {
                candidates.push(Candidate {
                    engine: "wwise",
                    evidence: format!(
                        "{} Wwise AKPK .pck audio package(s) present (AKPK magic) — not Godot packs",
                        facts.akpk
                    ),
                    strength: 40,
                    variant: "wwise-akpk",
                });
            }
            Some(_) => {}
            None => {
                candidates.push(Candidate {
                    engine: "godot",
                    evidence: "Godot .pck data pack present".to_string(),
                    strength: 80,
                    variant: "godot",
                });
            }
        }
    } else if has_file(&|f| f.ends_with("project.godot")) {
        candidates.push(Candidate {
            engine: "godot",
            evidence: "project.godot source project present".to_string(),
            strength: 85,
            variant: "godot",
        });
    }
    if has_file(&|f| f.ends_with("app.asar")) {
        candidates.push(Candidate {
            engine: "electron",
            evidence: "Electron app.asar present".to_string(),
            strength: 60,
            variant: "electron",
        });
    }
    if has_file(&|f| f.ends_with("nw.dll")) || has_file(&|f| f.ends_with("nw.pak")) {
        candidates.push(Candidate {
            engine: "nwjs",
            evidence: "NW.js runtime files present".to_string(),
            strength: 35,
            variant: "nwjs",
        });
    }

    // Hand-written HTML/JS: an HTML entry document
    // plus loose JavaScript, claimed only when no
    // engine or wrapper above matched and no file
    // name is export-shaped (an engine web export's
    // runtime files, a Tyrano tree, a WebAssembly
    // payload). A name-level verdict, in line with
    // every rule above; the content-level
    // classification is census_web_tree's.
    if candidates.is_empty() {
        let export_shaped = has_file(&|f| {
            let base = f.rsplit('/').next().unwrap_or(f);
            base.starts_with("phaser")
                || base.starts_with("rpg_")
                || base == "c2runtime.js"
                || base == "c3runtime.js"
                || base.contains("unityloader")
                || f.ends_with(".wasm")
                || f.split('/').any(|segment| segment == "tyrano")
        });
        if !export_shaped {
            let html = files
                .iter()
                .find(|f| f.ends_with(".html") || f.ends_with(".htm"));
            let js = files.iter().find(|f| f.ends_with(".js"));
            if let (Some(html), Some(js)) = (html, js) {
                candidates.push(Candidate {
                    engine: "html-js",
                    evidence: format!(
                        "HTML entry document '{html}' with loose script '{js}' and no engine markers (hand-written web game)"
                    ),
                    strength: 30,
                    variant: "handwritten",
                });
            }
        }
    }

    candidates.sort_by(|a, b| b.strength.cmp(&a.strength).then(a.engine.cmp(b.engine)));
    let evidence: Vec<String> = candidates.iter().map(|c| c.evidence.clone()).collect();
    let winner_engine = candidates.first().map(|c| c.engine);
    let mut also_detected: Vec<String> = Vec::new();
    for candidate in &candidates {
        if Some(candidate.engine) != winner_engine
            && !also_detected.contains(&candidate.engine.to_string())
        {
            also_detected.push(candidate.engine.to_string());
        }
    }
    let winner = candidates.into_iter().next();
    (winner, evidence, also_detected)
}

/// Engine fingerprint over a placed tree, as a standalone
/// public surface: the same walk + fingerprint code the
/// game census (`census_game_tree`) runs, projected to the
/// shape the fathom->ardor translation cue
/// (`fathom-translation-cue/1`) carries. Returns JSON:
/// `{name, variant, runtime_class, version, evidence,
/// also_detected}` with keys in alphabetical order.
///
/// `runtime_class` is derived only from recorded markers,
/// never guessed: `il2cpp` when the winning variant says so
/// or a GameAssembly.dll is present; `mono` for a Unity tree
/// carrying a `*_Data/Managed` directory or a
/// MonoBleedingEdge directory; `script` for the
/// script-engine families (Ren'Py, RPG Maker, KiriKiri,
/// Tyrano, GameMaker, System4, hand-written HTML/JS);
/// `native` for Unreal; otherwise `unknown`.
///
/// `version` is Unity-only: the first substring of the
/// placed tree's `*_Data/globalgamemanagers` head (first
/// 8192 bytes) matching the Unity version shape
/// `\\d{4}.\\d{1,2}.\\d{1,2}[abfp]\\d+`, or null. The match
/// is a substring match, not a whole-token match: a
/// China-variant suffix (`2020.3.45f1c1`) yields
/// `2020.3.45f1`. Non-Unity trees record null.
pub fn engine_fingerprint(target: &Path) -> Value {
    let (fp_files, fp_dirs, walked_files): (Vec<String>, Vec<String>, Vec<WalkedFile>) =
        if target.is_dir() {
            let walk = walk_tree(target);
            (
                walk.files
                    .iter()
                    .map(|f| f.rel.to_lowercase())
                    .collect::<Vec<_>>(),
                walk.dirs
                    .iter()
                    .map(|d| d.to_lowercase())
                    .collect::<Vec<_>>(),
                walk.files,
            )
        } else if target.is_file() {
            match zip_listing(target) {
                Some((files, dirs)) => (
                    files.iter().map(|f| f.to_lowercase()).collect(),
                    dirs.iter().map(|d| d.to_lowercase()).collect(),
                    Vec::new(),
                ),
                None => (Vec::new(), Vec::new(), Vec::new()),
            }
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
    let pck_facts = if target.is_dir() {
        Some(pck_magic_facts(target, &walked_files))
    } else {
        None
    };
    let (winner, evidence, also_detected) =
        fingerprint(&fp_files, &fp_dirs, pck_facts.as_ref());
    let (name, variant) = match &winner {
        Some(candidate) => (candidate.engine, candidate.variant),
        None => ("unknown", "unknown"),
    };
    let has_game_assembly = fp_files.iter().any(|f| f.ends_with("gameassembly.dll"));
    let runtime_class = if variant.contains("il2cpp") || has_game_assembly {
        "il2cpp"
    } else if name == "unreal" {
        "native"
    } else if name == "unity" {
        let mono = fp_dirs.iter().any(|d| {
            let segments: Vec<&str> = d.split('/').collect();
            segments
                .windows(2)
                .any(|w| w[0].ends_with("_data") && w[1] == "managed")
                || segments.contains(&"monobleedingedge")
        });
        if mono { "mono" } else { "unknown" }
    } else if matches!(
        name,
        "renpy" | "rpgmaker" | "kirikiri" | "tyrano" | "gamemaker" | "system4" | "html-js"
    ) {
        "script"
    } else {
        "unknown"
    };
    let version = if name == "unity" && target.is_dir() {
        unity_version_from_tree(target, &walked_files)
    } else {
        None
    };
    json!({
        "also_detected": also_detected,
        "evidence": evidence,
        "name": name,
        "runtime_class": runtime_class,
        "variant": variant,
        "version": version,
    })
}

/// The Unity version recorded in a placed tree: scan the
/// head of the `*_Data/globalgamemanagers` file (the first
/// file of that name under a `*_Data` directory).
fn unity_version_from_tree(target: &Path, walked: &[WalkedFile]) -> Option<String> {
    let file = walked.iter().find(|f| {
        let lower = f.rel.to_lowercase();
        let parent = lower.rsplit('/').nth(1).unwrap_or("");
        (parent.ends_with("_data") || parent == "data")
            && lower.rsplit('/').next().unwrap_or("") == "globalgamemanagers"
    })?;
    let mut handle = File::open(target.join(&file.rel)).ok()?;
    let mut head = vec![0_u8; 8192];
    let read = handle.read(&mut head).ok()?;
    head.truncate(read);
    scan_unity_version(&head)
}

/// Hand-scan for the first substring of the shape
/// `\d{4}\.\d{1,2}\.\d{1,2}[abfp]\d+` (a Unity version
/// string). No regex dependency: the shape is fixed and
/// small. Substring, not whole-token: trailing suffix
/// bytes after the shape (e.g. the `c1` of a China build)
/// are not part of the match.
fn scan_unity_version(bytes: &[u8]) -> Option<String> {
    fn digits(bytes: &[u8], start: usize, count: usize) -> bool {
        start + count <= bytes.len()
            && bytes[start..start + count]
                .iter()
                .all(|b| b.is_ascii_digit())
    }
    for i in 0..bytes.len() {
        if !digits(bytes, i, 4) {
            continue;
        }
        let mut pos = i + 4;
        if bytes.get(pos) != Some(&b'.') {
            continue;
        }
        pos += 1;
        for a_len in [2_usize, 1] {
            if !digits(bytes, pos, a_len) {
                continue;
            }
            let mut p2 = pos + a_len;
            if bytes.get(p2) != Some(&b'.') {
                continue;
            }
            p2 += 1;
            for b_len in [2_usize, 1] {
                if !digits(bytes, p2, b_len) {
                    continue;
                }
                let p3 = p2 + b_len;
                match bytes.get(p3) {
                    Some(b'a') | Some(b'b') | Some(b'f') | Some(b'p') => {}
                    _ => continue,
                }
                let mut p4 = p3 + 1;
                if p4 >= bytes.len() || !bytes[p4].is_ascii_digit() {
                    continue;
                }
                while p4 < bytes.len() && bytes[p4].is_ascii_digit() {
                    p4 += 1;
                }
                return Some(String::from_utf8_lossy(&bytes[i..p4]).into_owned());
            }
        }
    }
    None
}

/// Read a zip's central directory entry names (no
/// extraction), bounded by FILE_COUNT_MAX. Returns the
/// entry names in `/` form plus implied directories, or
/// None when the file is not a readable zip.
fn zip_listing(path: &Path) -> Option<(Vec<String>, Vec<String>)> {
    let bytes = read_bounded_file(path)?;
    if bytes.len() < 22 {
        return None;
    }
    // End of central directory: scan the tail backwards
    // for the signature.
    let tail_start = bytes.len().saturating_sub(65_557);
    let mut eocd = None;
    for index in (tail_start..=bytes.len() - 22).rev() {
        if bytes[index..index + 4] == [0x50, 0x4B, 0x05, 0x06] {
            eocd = Some(index);
            break;
        }
    }
    let eocd = eocd?;
    let count = u16::from_le_bytes(bytes[eocd + 10..eocd + 12].try_into().ok()?) as usize;
    let mut position = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().ok()?) as usize;
    let mut files = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    for _ in 0..count.min(FILE_COUNT_MAX) {
        if position + 46 > bytes.len() || bytes[position..position + 4] != [0x50, 0x4B, 0x01, 0x02]
        {
            return None;
        }
        let name_len =
            u16::from_le_bytes(bytes[position + 28..position + 30].try_into().ok()?) as usize;
        let extra_len =
            u16::from_le_bytes(bytes[position + 30..position + 32].try_into().ok()?) as usize;
        let comment_len =
            u16::from_le_bytes(bytes[position + 32..position + 34].try_into().ok()?) as usize;
        let name_start = position + 46;
        let name_end = name_start.checked_add(name_len)?;
        let name = String::from_utf8_lossy(bytes.get(name_start..name_end)?).into_owned();
        if name.ends_with('/') {
            dirs.push(name.trim_end_matches('/').to_string());
        } else {
            files.push(name.clone());
            let mut prefix = name.as_str();
            while let Some((head, _)) = prefix.rsplit_once('/') {
                if dirs.iter().any(|dir| dir == head) {
                    break;
                }
                dirs.push(head.to_string());
                prefix = head;
            }
        }
        position = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
    }
    Some((files, dirs))
}

/// Read a whole file bounded by ARCHIVE_TARGET_BYTES_MAX.
fn read_bounded_file(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        if bytes.len() as u64 + read as u64 > ARCHIVE_TARGET_BYTES_MAX {
            return None;
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    Some(bytes)
}

/// Streaming SHA-256 of one file (containers only).
fn sha256_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hex_bytes(&hasher.finalize()))
}

/// Lowercase hex of a byte slice.
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The fathom reader that censuses a container kind, if
/// one exists.
fn container_tool(kind: &str) -> Option<&'static str> {
    match kind {
        "acb" => Some("census_cri_acb"),
        "akpk" => Some("census_akpk_container"),
        "data_win" => Some("inspect_gamemaker_datawin"),
        "fsb5" => Some("census_fsb5_container"),
        "pab" => Some("inspect_protected_bundle"),
        "pak" => Some("inspect_unreal_pak"),
        "pck" => Some("inspect_godot_pck"),
        "pscn" => Some("inspect_protected_bundle"),
        "rar" => Some("inspect_rar_archive"),
        "rgss3a" => Some("inspect_rgss_archive"),
        "rpa" => Some("inspect_renpy_archive"),
        "utoc" => Some("inspect_iostore_container"),
        "afa" => Some("inspect_system4_afa"),
        "ain" => Some("inspect_system4_ain"),
        "ex" => Some("inspect_system4_ex"),
        "xp3" => Some("inspect_xp3_archive"),
        "zip" => Some("inspect_zip_archive"),
        _ => None,
    }
}

/// The fathom tool that extracts a container kind, if
/// one exists.
fn container_extract_tool(kind: &str) -> Option<&'static str> {
    match kind {
        "data_win" => Some("extract_gamemaker_audio"),
        "pak" => Some("extract_unreal_pak"),
        "rar" => Some("extract_rar_archive"),
        "rgss3a" => Some("extract_rgss_archive"),
        "rpa" => Some("extract_renpy_archive"),
        "xp3" => Some("extract_xp3_archive"),
        "zip" => Some("extract_zip_archive"),
        _ => None,
    }
}

/// Why a container kind's reader support is partial, when
/// that needs saying next to the tool names.
fn reader_support_note(kind: &str) -> Option<&'static str> {
    match kind {
        "7z" => Some(
            "no fathom reader: inspect_archive_container refuses 7z by name — its LZMA/LZMA2 + BCJ filter stack is not implemented (TOOLING-GAP-MSD-1)",
        ),
        "asar" => Some("no fathom reader; the archive is inventoried as a file only"),
        "rar" => Some(
            "container and stored entries are censused and stored entries extracted with CRC-32 verification (inspect_rar_archive / extract_rar_archive); compressed entries are refused as rar_codec_unsupported — the codec is a separate clean-room programme (TOOLING-GAP-MSD-1, MSD-RAR-SPIKE)",
        ),
        "apk" => {
            Some("the game census lists the central directory inline; no standalone reader tool")
        }
        "zip" => Some(
            "stored and deflated entries are censused and extracted with CRC-32 verification; encrypted entries and other compression methods are refused by name",
        ),
        "data_win" => Some("extraction covers audio groups only"),
        "pab" => Some(
            "structural census only; the body is encrypted and no key ships with the title (decryption is a named gap)",
        ),
        "akpk" => Some(
            "census only: AKPK header/tables, per-bank section inventory with DIDX/HIRC facts, and the wem tables; no decode — vgmstream is the named decode oracle for a later rung",
        ),
        "pck" => {
            Some("no standalone extract tool; the census reader verifies entry contents in place")
        }
        "pscn" => Some(
            "MPSC1 wrapper over a plaintext UnityFS bundle; the census lists its node directory, the wrapper tag is unverified",
        ),
        "ucas" => Some(
            "read through its paired .utoc by inspect_iostore_container, which reports the .ucas size",
        ),
        "utoc" => Some("header census only; the chunk entry table is a named gap in the reader"),
        "afa" => Some(
            "census only: the AFA v3 index is encrypted (its key is not in the holding); the reader carves the plain file data by signature and offers no entry extraction",
        ),
        "ain" => Some(
            "census only: the MSG string table is encrypted; the reader reports the section table, counts, and distribution, never string content",
        ),
        "ex" => Some(
            "census only: EX DATA payloads are decoded (descramble plus bounded inflate) and their tables walked under the six-type grammar; the reader reports counts and structural validation, never decoded content",
        ),
        _ => None,
    }
}

/// The reader-support matrix for every container kind
/// the census recognises: the census and extraction
/// tools registered for it, or nulls where fathom has
/// none. Tool names are the registry's, verified
/// against the registrations, never aspirational.
fn reader_support_rows() -> Vec<Value> {
    const KINDS: [&str; 19] = [
        "7z", "afa", "ain", "akpk", "apk", "asar", "data_win", "ex", "pab", "pak", "pck", "pscn",
        "rar", "rgss3a", "rpa", "ucas", "utoc", "xp3", "zip",
    ];
    KINDS
        .iter()
        .map(|kind| {
            json!({
                "census_tool": container_tool(kind),
                "extract_tool": container_extract_tool(kind),
                "kind": kind,
                "note": reader_support_note(kind),
            })
        })
        .collect()
}

/// The UAR (universal-asset-ripper) category each fathom
/// asset class maps to, or the reason no mapping exists.
/// A mapping table, not a rename: the manifest keeps
/// fathom's class vocabulary, and this table is where
/// the two taxonomies are reconciled.
fn taxonomy_rows() -> Vec<Value> {
    const ROWS: [(&str, Option<&str>, &str); 12] = [
        (
            "archive",
            None,
            "containers are inventoried per kind in reader_support; UAR has no archive class",
        ),
        ("audio", Some("audio"), "direct counterpart"),
        (
            "data",
            Some("manifests"),
            "structured data and Unreal package sidecars; manifests is the nearest UAR category",
        ),
        (
            "executable",
            None,
            "binaries are fingerprinted (primary_binary, frameworks), not ripped as assets",
        ),
        ("font", Some("fonts"), "direct counterpart"),
        ("image", Some("textures"), "UAR files images under textures"),
        ("model", Some("meshes"), "UAR files models under meshes"),
        (
            "other",
            None,
            "unclassified extensions; no honest UAR counterpart",
        ),
        ("script", Some("scripts"), "direct counterpart"),
        ("shader", Some("shaders"), "direct counterpart"),
        (
            "unity_data",
            Some("scenes"),
            "Unity serialized data holds scene and asset payloads; scenes is the nearest UAR category",
        ),
        ("video", Some("videos"), "direct counterpart"),
    ];
    ROWS.iter()
        .map(|(class, uar_category, note)| {
            json!({"class": class, "note": note, "uar_category": uar_category})
        })
        .collect()
}

/// Runtime-framework evidence from walked file names
/// (lowercased relative paths): the frameworks a game
/// binary depends on, distinct from its engine. Each
/// row carries the strongest single marker found;
/// strength follows the engine fingerprint's scale.
fn detect_frameworks(files: &[String]) -> Vec<Value> {
    let mut best: BTreeMap<&'static str, (u32, String)> = BTreeMap::new();
    let mut offer = |name: &'static str, strength: u32, evidence: String| {
        let entry = best.entry(name).or_insert((0, String::new()));
        if strength > entry.0 {
            *entry = (strength, evidence);
        }
    };
    for file in files {
        let name = file.rsplit('/').next().unwrap_or(file);
        match name {
            "app.asar" => offer(
                "electron",
                70,
                "Electron application archive app.asar present".to_string(),
            ),
            "borlndmm.dll" => offer(
                "delphi",
                80,
                "Delphi/C++Builder memory manager borlndmm.dll present".to_string(),
            ),
            "coreclr.dll" | "hostfxr.dll" => {
                offer("dotnet", 90, format!(".NET runtime library {name} present"))
            }
            "nw.dll" => offer(
                "nwjs",
                70,
                "NW.js runtime library nw.dll present".to_string(),
            ),
            "qt5core.dll" | "qt6core.dll" | "libqt5core.so" | "libqt6core.so" => {
                offer("qt", 80, format!("Qt core library {name} present"))
            }
            "qwindows.dll" if file.contains("platforms/") => offer(
                "qt",
                60,
                "Qt Windows platform plugin platforms/qwindows.dll present".to_string(),
            ),
            _ => {}
        }
        if name.ends_with(".bpl") {
            offer(
                "delphi",
                70,
                format!("Delphi runtime package {name} present"),
            );
        }
        if name.ends_with(".deps.json") || name.ends_with(".runtimeconfig.json") {
            offer(
                "dotnet",
                70,
                format!(".NET application manifest {name} present"),
            );
        }
        if name.starts_with("libqt5core.so.") || name.starts_with("libqt6core.so.") {
            offer("qt", 80, format!("Qt core library {name} present"));
        }
    }
    best.iter()
        .map(|(name, (strength, evidence))| {
            json!({"evidence": evidence, "name": name, "strength": strength})
        })
        .collect()
}

/// The largest primary binary the census reads into
/// memory for its PE header facts.
const PRIMARY_BINARY_PARSE_MAX: u64 = 536_870_912;

/// PE header facts for one binary (the PE parse is the
/// resource census's, shared not duplicated), or the
/// read/parse failure as a fact row — a file named .exe
/// is not always a PE.
fn pe_facts_for(path: &Path, rel: &str, bytes: u64) -> Value {
    if bytes > PRIMARY_BINARY_PARSE_MAX {
        return json!({
            "bytes": bytes,
            "note": "primary binary exceeds the in-memory parse bound; its header was not read",
            "path": rel,
        });
    }
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            return json!({
                "bytes": bytes,
                "note": format!("primary binary could not be read: {error}"),
                "path": rel,
            });
        }
    };
    match crate::resources::parse_pe(&data) {
        Ok(head) => {
            let mut max_entropy: f64 = 0.0;
            for section in &head.sections {
                if section.raw_size == 0 {
                    continue;
                }
                let start = section.raw_pointer as usize;
                let end = start.saturating_add(section.raw_size as usize);
                if end <= data.len() {
                    let entropy = crate::resources::shannon_entropy(&data[start..end]);
                    if entropy > max_entropy {
                        max_entropy = entropy;
                    }
                }
            }
            json!({
                "arch": head.arch(),
                "bytes": bytes,
                "dll_characteristics": crate::resources::dll_characteristic_names(head.dll_characteristics),
                "dotnet": head.dotnet,
                "entropy_basis": "maximum per-section Shannon entropy of raw section bytes; >= 7.2 flags packed or encrypted content as a heuristic, not a verdict",
                "machine": format!("0x{:04x}", head.machine),
                "max_section_entropy": (max_entropy * 100.0).round() / 100.0,
                "packed_or_encrypted_suspected": max_entropy >= 7.2,
                "path": rel,
                "sections": head.sections.len(),
                "subsystem": head.subsystem,
            })
        }
        Err(error) => json!({
            "bytes": bytes,
            "parse_error": error.message,
            "path": rel,
        }),
    }
}

/// The primary binary of a game tree: the executable
/// whose stem matches the tree's root name when there
/// is one, else the largest executable.
fn primary_binary_facts(root: &Path, files: &[WalkedFile], root_name: &str) -> Option<Value> {
    let exes: Vec<&WalkedFile> = files.iter().filter(|file| file.ext == "exe").collect();
    let wanted = format!("{}.exe", root_name.to_lowercase());
    let chosen = exes
        .iter()
        .find(|file| file.name == wanted)
        .copied()
        .or_else(|| exes.iter().max_by_key(|file| file.bytes).copied())?;
    Some(pe_facts_for(
        &root.join(&chosen.rel),
        &chosen.rel,
        chosen.bytes,
    ))
}

/// The container kind a walked file represents, if any.
fn container_kind(file: &WalkedFile) -> Option<&'static str> {
    match file.ext.as_str() {
        "7z" => Some("7z"),
        "acb" => Some("acb"),
        "bank" | "fsb" => Some("fsb5"),
        "apk" => Some("apk"),
        "asar" => Some("asar"),
        "pab" => Some("pab"),
        "pak" => Some("pak"),
        "pck" => Some("pck"),
        "pscn" => Some("pscn"),
        "rar" => Some("rar"),
        "rgss3a" => Some("rgss3a"),
        "rpa" => Some("rpa"),
        "ucas" => Some("ucas"),
        "utoc" => Some("utoc"),
        "afa" => Some("afa"),
        "ain" => Some("ain"),
        "ex" => Some("ex"),
        "xp3" => Some("xp3"),
        "zip" => Some("zip"),
        _ => {
            if file.name == "data.win" {
                Some("data_win")
            } else {
                None
            }
        }
    }
}

/// Census one game tree or bare archive file and emit
/// the unified manifest.
/// RPG Maker MV/MZ encrypted-media facts: counts of the
/// encrypted image/audio/movie extensions, a sample
/// check of the `RPGMV` header signature the encrypted
/// format carries, and the System.json encryption flags
/// (the key itself is never recorded — only that one is
/// present). Returns None when a tree holds neither
/// encrypted media nor a System.json.
fn encrypted_media_facts(root: &Path, files: &[WalkedFile]) -> Option<Value> {
    let mut audio = 0_usize;
    let mut images = 0_usize;
    let mut movies = 0_usize;
    let mut header_checked = 0_usize;
    let mut header_valid = 0_usize;
    let mut system: Option<Value> = None;
    for file in files {
        match file.ext.as_str() {
            "rpgmvo" | "ogg_" | "m4a_" => audio += 1,
            "rpgmvp" | "png_" | "jpg_" | "jpeg_" | "webp_" => {
                images += 1;
                if header_checked < 8 {
                    header_checked += 1;
                    let mut head = [0_u8; 5];
                    if let Ok(mut handle) = File::open(root.join(&file.rel))
                        && handle.read_exact(&mut head).is_ok()
                        && &head == b"RPGMV"
                    {
                        header_valid += 1;
                    }
                }
            }
            "rpgmvm" => movies += 1,
            _ => {}
        }
        if system.is_none()
            && file.name == "system.json"
            && file.rel.to_lowercase().contains("data/")
            && let Ok(text) = std::fs::read_to_string(root.join(&file.rel))
            && let Ok(parsed) = serde_json::from_str::<Value>(&text)
        {
            system = Some(json!({
                "encryption_key_present": parsed.get("encryptionKey").is_some(),
                "has_encrypted_audio": parsed.get("hasEncryptedAudio").cloned().unwrap_or(Value::Null),
                "has_encrypted_images": parsed.get("hasEncryptedImages").cloned().unwrap_or(Value::Null),
            }));
        }
    }
    if audio == 0 && images == 0 && movies == 0 && system.is_none() {
        return None;
    }
    Some(json!({
        "encrypted_audio_files": audio,
        "encrypted_image_files": images,
        "encrypted_movie_files": movies,
        "header_signature_checked": header_checked,
        "header_signature_valid": header_valid,
        "system_json": system,
    }))
}

/// The BepInEx mod-layer hand-off: a tree carrying all
/// three root markers (`winhttp.dll`, `doorstop_config.ini`,
/// `BepInEx/core`) is a modded tree, and its mod layer is
/// censused in this same run via the `unity` provider's
/// package census (`crate::bepinex`), so the layer enters
/// the manifest — and with it the retained export and the
/// evidence bundle — as a reconciled class instead of
/// passing as a plain engine tree. A census refusal is
/// named in the returned section and in `unknowns`; the
/// tree census itself stands. No markers (or only some)
/// returns `Null`: no mod layer is claimed.
fn mod_layer_facts(
    target: &Path,
    fp_files: &[String],
    fp_dirs: &[String],
    unknowns: &mut Vec<(String, String)>,
) -> Value {
    let has_proxy = fp_files.iter().any(|f| f == "winhttp.dll");
    let has_config = fp_files.iter().any(|f| f == "doorstop_config.ini");
    let has_core = fp_dirs.iter().any(|d| d == "bepinex/core")
        || fp_files.iter().any(|f| f.starts_with("bepinex/core/"));
    if !(has_proxy && has_config && has_core) {
        return Value::Null;
    }
    match crate::bepinex::census_package_at(target) {
        Ok(pkg) => {
            let mut census = crate::bepinex::package_census_value(&pkg, target);
            if let Some(object) = census.as_object_mut() {
                object.insert("detected".to_string(), json!(true));
                object.insert(
                    "markers".to_string(),
                    json!(["winhttp.dll", "doorstop_config.ini", "BepInEx/core"]),
                );
                // The manifest is hash-bound (the retention
                // digest below), so its form of the census
                // must be path-invariant: the tree's own name
                // for `root`, the root-relative path for
                // `corlib_dir`. The standalone tool keeps the
                // absolute forms; a digest over absolute paths
                // would bind the same tree at two locations to
                // two different manifests.
                object.insert(
                    "root".to_string(),
                    json!(target
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_default()),
                );
                if let Ok(relative) = pkg.corlib_dir.strip_prefix(target) {
                    object.insert(
                        "corlib_dir".to_string(),
                        json!(relative.display().to_string()),
                    );
                }
            }
            census
        }
        Err(error) => {
            unknowns.push((
                "mod layer census".to_string(),
                format!(
                    "the tree carries the BepInEx mod-layer markers (winhttp.dll, doorstop_config.ini, BepInEx/core) but the package census refused: {}",
                    error.message
                ),
            ));
            json!({
                "census_refused": error.message,
                "detected": true,
                "markers": ["winhttp.dll", "doorstop_config.ini", "BepInEx/core"],
            })
        }
    }
}

pub fn census_game_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat game target {}: {error}", target.display()),
        )
    })?;
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut unknowns: Vec<(String, String)> = Vec::new();
    let mut classes: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
    let mut containers: Vec<Value> = Vec::new();
    let (fp_files, fp_dirs, total_files, total_bytes, walk_facts, encrypted_media, walked) =
        if metadata.is_dir() {
            let walk = walk_tree(&target);
            if walk.capped {
                unknowns.push((
                "walk coverage".to_string(),
                format!(
                    "the tree walk stopped at a bound (GAME_WALK_FILES_MAX {GAME_WALK_FILES_MAX} files / depth {GAME_WALK_DEPTH_MAX}); counts are a floor, not a total"
                ),
            ));
            }
            if walk.unreadable > 0 {
                unknowns.push((
                    "unreadable entries".to_string(),
                    format!(
                        "{} directory entries could not be read and are uncounted",
                        walk.unreadable
                    ),
                ));
            }
            for file in &walk.files {
                let entry = classes.entry(asset_class(&file.ext)).or_default();
                entry.0 += 1;
                entry.1 += file.bytes;
                if let Some(kind) = container_kind(file) {
                    // A .pck file's kind is its magic, not
                    // its extension: AKPK packages route to
                    // the Wwise census, GDPC packs to the
                    // Godot reader, and a .pck matching
                    // neither claims no reader.
                    let (kind, census_tool) = if kind == "pck" {
                        match read_magic(&target.join(&file.rel)) {
                            Some(magic) if &magic == crate::akpk::AKPK_MAGIC => {
                                ("akpk", container_tool("akpk"))
                            }
                            Some(magic) if &magic == crate::akpk::GODOT_PCK_MAGIC => {
                                ("pck", container_tool("pck"))
                            }
                            _ => ("pck", None),
                        }
                    } else {
                        (kind, container_tool(kind))
                    };
                    containers.push(json!({
                        "bytes": file.bytes,
                        "census_tool": census_tool,
                        "kind": kind,
                        "path": file.rel,
                        "sha256": sha256_file(&target.join(&file.rel)),
                    }));
                }
            }
            (
                walk.files
                    .iter()
                    .map(|f| f.rel.to_lowercase())
                    .collect::<Vec<_>>(),
                walk.dirs
                    .iter()
                    .map(|d| d.to_lowercase())
                    .collect::<Vec<_>>(),
                walk.files.len(),
                walk.files.iter().map(|f| f.bytes).sum::<u64>(),
                Some(json!({
                    "capped": walk.capped,
                    "files": walk.files.len(),
                    "unreadable": walk.unreadable,
                })),
                encrypted_media_facts(&target, &walk.files),
                walk.files,
            )
        } else {
            // Bare file target: a container in its own
            // right; zip-family files also fingerprint from
            // their central-directory names.
            let ext = extension_of(&target_name);
            let kind = match ext.as_str() {
                "7z" => "7z",
                "apk" => "apk",
                "rar" => "rar",
                "zip" => "zip",
                _ => "file",
            };
            containers.push(json!({
                "bytes": metadata.len(),
                "census_tool": container_tool(kind),
                "kind": kind,
                "path": target_name,
                "sha256": sha256_file(&target),
            }));
            let mut listing: Option<(Vec<String>, Vec<String>)> = None;
            if kind == "zip" || kind == "apk" {
                match zip_listing(&target) {
                Some((files, dirs)) => {
                    if let Some(row) = containers.last_mut() {
                        row["entries"] = json!(files.len());
                    }
                    for rel in &files {
                        classes.entry(asset_class(&extension_of(rel))).or_default().0 += 1;
                    }
                    listing = Some((
                        files.iter().map(|f| f.to_lowercase()).collect(),
                        dirs.iter().map(|d| d.to_lowercase()).collect(),
                    ));
                }
                None => unknowns.push((
                    "archive listing".to_string(),
                    "the zip central directory could not be read; the engine verdict rests on the file alone".to_string(),
                )),
            }
            } else if kind == "rar" {
                unknowns.push((
                "archive listing".to_string(),
                "the game census does not list rar contents inline; inspect_rar_archive censuses the container (the engine verdict rests on the file alone)".to_string(),
            ));
            } else if kind == "7z" {
                unknowns.push((
                "archive listing".to_string(),
                format!(
                    "fathom has no {kind} listing reader; the engine is unrecorded until the archive is extracted"
                ),
            ));
            }
            match listing {
                Some((files, dirs)) => {
                    let total = files.len();
                    (files, dirs, total, metadata.len(), None, None, Vec::new())
                }
                None => (
                    Vec::new(),
                    Vec::new(),
                    1,
                    metadata.len(),
                    None,
                    None,
                    Vec::new(),
                ),
            }
        };

    let pck_facts = if metadata.is_dir() {
        Some(pck_magic_facts(&target, &walked))
    } else {
        None
    };
    let (winner, evidence, also_detected) =
        fingerprint(&fp_files, &fp_dirs, pck_facts.as_ref());
    let (engine, variant) = match &winner {
        Some(candidate) => (candidate.engine, candidate.variant),
        None => {
            unknowns.push((
                "engine".to_string(),
                "no fingerprint rule matched; the engine is unrecorded, not guessed".to_string(),
            ));
            ("unknown", "unknown")
        }
    };
    let frameworks = detect_frameworks(&fp_files);
    let mod_layer = if metadata.is_dir() {
        mod_layer_facts(&target, &fp_files, &fp_dirs, &mut unknowns)
    } else {
        Value::Null
    };
    let primary_binary = if metadata.is_dir() {
        primary_binary_facts(&target, &walked, &target_name)
    } else if extension_of(&target_name) == "exe" || extension_of(&target_name) == "dll" {
        Some(pe_facts_for(&target, &target_name, metadata.len()))
    } else {
        None
    };
    let class_rows: Vec<Value> = classes
        .iter()
        .map(|(class, (count, bytes))| json!({"bytes": bytes, "class": class, "count": count}))
        .collect();
    let container_total = containers.len();
    let manifest = json!({
        "asset_classes": class_rows,
        "containers": containers,
        "dialogue": Value::Null,
        "encrypted_media": encrypted_media,
        "engine": {
            "also_detected": also_detected,
            "evidence": evidence,
            "name": engine,
            "variant": variant,
        },
        "files": {"bytes": total_bytes, "total": total_files},
        "frameworks": frameworks,
        "mod_layer": mod_layer.clone(),
        "primary_binary": primary_binary,
        "reader_support": reader_support_rows(),
        "root": target_name,
        "taxonomy": taxonomy_rows(),
        "ui": Value::Null,
        "walk": walk_facts,
    });

    // Retention: file targets bind to their subject;
    // directory targets bind to the manifest's own hash.
    let (digest, retention_note) = if metadata.is_file() {
        match subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
            Ok(subject) => {
                let sha = subject.sha256.clone();
                match proof::retain_export(config, &sha, "game_census", &manifest) {
                    Ok(digest) => (Some(digest), None),
                    Err(error) => (None, Some(error.message)),
                }
            }
            Err(error) => (None, Some(error.message)),
        }
    } else {
        let canonical = serde_json::to_string(&manifest).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        let key = hex_bytes(&hasher.finalize());
        match proof::retain_export(config, &key, "game_census", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        }
    };
    if let Some(note) = retention_note {
        unknowns.push((
            "retention".to_string(),
            format!("manifest retention failed ({note}); the census facts stand, but no proof can bind this run"),
        ));
    }

    let mut evidence_record = Evidence::new("census_game_tree", "game");
    if metadata.is_file()
        && let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX)
    {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new("game_census", Confidence::Observed, manifest));
    evidence_record.add_finding(Finding::new(
        "game",
        Confidence::Observed,
        json!({
            "containers": container_total,
            "engine": engine,
            "export_digest": digest,
            "files": total_files,
            "root": target_name,
            "variant": variant,
        }),
    ));
    if !mod_layer.is_null() {
        evidence_record.add_finding(Finding::new(
            "bepinex_mod_layer",
            Confidence::Observed,
            mod_layer,
        ));
    }
    for (aspect, reason) in unknowns {
        evidence_record.add_unknown(aspect, reason);
    }
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    /// Files of one fingerprint test tree: (name, bytes).
    type CaseFiles = Vec<(&'static str, Vec<u8>)>;

    use super::*;
    use fathom_core::config::Config;
    use fathom_core::error::FathomError;
    use fathom_core::registry::Registry;
    use std::fs;
    use std::path::PathBuf;

    fn run_game(
        test_name: &str,
        files: &[(&str, Vec<u8>)],
    ) -> (PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-game-test-{}-{test_name}",
            std::process::id()
        ));
        let game = root.join("game");
        fs::create_dir_all(&game).unwrap();
        for (name, bytes) in files {
            let path = game.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": game.display().to_string()});
        let result = census_game_tree(&Registry::new(), &config, &args);
        (root, result)
    }

    fn run_game_file(
        test_name: &str,
        file_name: &str,
        bytes: &[u8],
    ) -> (PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-game-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let file = root.join(file_name);
        fs::write(&file, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": file.display().to_string()});
        let result = census_game_tree(&Registry::new(), &config, &args);
        (root, result)
    }

    fn manifest_of(value: &Value) -> &Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "game_census")
            .map(|finding| &finding["facts"])
            .unwrap()
    }

    /// Minimal stored-entry zip (local headers + central
    /// directory + end record), contents empty.
    fn build_zip(names: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for name in names {
            let offset = out.len() as u32;
            out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&0_u32.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&20_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u16.to_le_bytes());
            central.extend_from_slice(&0_u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_at = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_at.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    #[test]
    fn validation_unity_tree() {
        let (root, result) = run_game(
            "unity",
            &[
                ("Game_Data/globalgamemanagers", b"x".to_vec()),
                ("Game_Data/sharedassets0.assets", b"y".to_vec()),
                ("UnityPlayer.dll", b"z".to_vec()),
                ("Game.exe", b"e".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unity");
        assert_eq!(manifest["files"]["total"], 4);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_renpy_tree_with_rpa_container() {
        let (root, result) = run_game(
            "renpy",
            &[
                ("renpy/common/00start.rpy", b"#".to_vec()),
                ("game/archive.rpa", b"RPA-3.0 fake".to_vec()),
                ("Game.exe", b"e".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "renpy");
        let containers = manifest["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0]["kind"], "rpa");
        assert_eq!(containers[0]["census_tool"], "inspect_renpy_archive");
        assert_eq!(containers[0]["sha256"].as_str().unwrap().len(), 64);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_rpgmaker_mv_and_vxace() {
        let (root, result) = run_game(
            "mv",
            &[
                ("www/data/Actors.json", b"[]".to_vec()),
                ("js/rpg_core.js", b"//".to_vec()),
                ("Game.exe", b"e".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "rpgmaker");
        assert_eq!(manifest["engine"]["variant"], "mv-mz");
        fs::remove_dir_all(&root).ok();

        let (root, result) = run_game(
            "vxace",
            &[
                ("Game.rgss3a", b"RGSSAD".to_vec()),
                ("Game.exe", b"e".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "rpgmaker");
        assert_eq!(manifest["engine"]["variant"], "vx-ace");
        assert_eq!(manifest["containers"][0]["kind"], "rgss3a");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_unreal_kirikiri_gamemaker_electron() {
        let cases: &[(&str, CaseFiles, &str)] = &[
            (
                "unreal",
                vec![
                    ("Game/Content/Paks/game.pak", b"pak".to_vec()),
                    ("Engine/Binaries/x.dll", b"d".to_vec()),
                ],
                "unreal",
            ),
            ("kirikiri", vec![("data.xp3", b"xp3".to_vec())], "kirikiri"),
            (
                "system4",
                vec![("dohnadohna.ain", b"AI2".to_vec())],
                "system4",
            ),
            (
                "gamemaker",
                vec![("data.win", b"FORM".to_vec()), ("game.exe", b"e".to_vec())],
                "gamemaker",
            ),
            (
                "electron",
                vec![
                    ("resources/app.asar", b"asar".to_vec()),
                    ("app.exe", b"e".to_vec()),
                ],
                "electron",
            ),
        ];
        for (name, files, engine) in cases {
            let refs: Vec<(&str, Vec<u8>)> = files.clone();
            let (root, result) = run_game(name, &refs);
            let value = result.unwrap();
            assert_eq!(
                manifest_of(&value)["engine"]["name"],
                *engine,
                "case {name}"
            );
            fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn validation_bare_zip_and_apk_listings() {
        let zip = build_zip(&["renpy/common/00start.rpy", "game/script.rpy"]);
        let (root, result) = run_game_file("barezip", "game.zip", &zip);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "renpy");
        assert_eq!(manifest["containers"][0]["entries"], 2);
        fs::remove_dir_all(&root).ok();

        let apk = build_zip(&["assets/bin/Data/globalgamemanagers", "classes.dex"]);
        let (root, result) = run_game_file("bareapk", "game.apk", &apk);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unity");
        assert_eq!(manifest["containers"][0]["kind"], "apk");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_unity_nested_apk_layout() {
        // Regression: an APK-style layout nests the Data
        // directory (assets/bin/Data); the *_Data check
        // must see the final segment, not a path suffix.
        let (root, result) = run_game(
            "nested-unity",
            &[
                ("assets/bin/Data/globalgamemanagers", b"x".to_vec()),
                ("classes.dex", b"y".to_vec()),
            ],
        );
        let value = result.unwrap();
        assert_eq!(manifest_of(&value)["engine"]["name"], "unity");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_chromium_paks_are_not_unreal() {
        let (root, result) = run_game(
            "chromium",
            &[
                ("locales/en-US.pak", b"pak".to_vec()),
                ("resources.pak", b"pak".to_vec()),
                ("nw.pak", b"pak".to_vec()),
                ("nw.dll", b"d".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_ne!(manifest["engine"]["name"], "unreal");
        assert_eq!(manifest["engine"]["name"], "nwjs");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_flutter_tree() {
        let files: CaseFiles = vec![
            ("lib/arm64-v8a/libapp.so", b"a".to_vec()),
            ("lib/arm64-v8a/libflutter.so", b"f".to_vec()),
            ("assets/flutter_assets/AssetManifest.bin", b"m".to_vec()),
        ];
        let (root, result) = run_game("flutter", &files);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "flutter");
        assert_eq!(manifest["engine"]["variant"], "flutter-dart-aot");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_lone_libapp_is_not_flutter() {
        let files: CaseFiles = vec![("lib/arm64-v8a/libapp.so", b"a".to_vec())];
        let (root, result) = run_game("lone-libapp", &files);
        let value = result.unwrap();
        assert_ne!(manifest_of(&value)["engine"]["name"], "flutter");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_empty_tree_and_bare_rar_are_unknown() {
        let (root, result) = run_game("empty", &[]);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unknown");
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "engine")
        );
        fs::remove_dir_all(&root).ok();

        let (root, result) = run_game_file("barerare", "game.rar", b"Rar! fake bytes");
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unknown");
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "archive listing")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_symlink_loop_terminates() {
        let (root, result) = run_game("loop", &[("readme.txt", b"hi".to_vec())]);
        let game = root.join("game");
        std::os::unix::fs::symlink(&game, game.join("selflink")).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": game.display().to_string()});
        let value = census_game_tree(&Registry::new(), &config, &args).unwrap();
        let _ = result;
        assert_eq!(manifest_of(&value)["files"]["total"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_deep_nesting_reports_the_cap() {
        let root =
            std::env::temp_dir().join(format!("fathom-game-test-{}-deep", std::process::id()));
        let mut dir = root.join("game");
        for level in 0..30 {
            dir = dir.join(format!("d{level}"));
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("bottom.txt"), b"x").unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": root.join("game").display().to_string()});
        let value = census_game_tree(&Registry::new(), &config, &args).unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["walk"]["capped"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn modded_tree_routes_to_the_bepinex_census() {
        // A tree carrying the full BepInEx IL2CPP mod layer:
        // the game census must surface the layer in its
        // manifest (mod_layer, the package census embedded)
        // and as an evidence finding — not pass the tree as
        // a plain engine tree.
        let root = std::env::temp_dir().join(format!(
            "fathom-game-test-{}-modded",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let game = root.join("game");
        let write = |rel: &str, bytes: &[u8]| {
            let path = game.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        };
        write("winhttp.dll", b"");
        write(".doorstop_version", b"4.3.0");
        write(
            "doorstop_config.ini",
            b"[General]\nenabled = true\ntarget_assembly = BepInEx\\core\\BepInEx.Unity.IL2CPP.dll\nredirect_output_log = false\nboot_config_override =\nignore_disable_switch = false\n[UnityMono]\ndll_search_path_override =\ndebug_enabled = false\ndebug_start_server = true\ndebug_address = 127.0.0.1:10000\ndebug_suspend = false\n[Il2Cpp]\ncoreclr_path = dotnet\\coreclr.dll\ncorlib_dir = dotnet\n",
        );
        write("dotnet/coreclr.dll", b"");
        write(
            "dotnet/.version",
            b"0ec02c8c96e2eda06dc5b5edfdbdba0f36415082\n6.0.7\n",
        );
        for name in chainloader_core::il2cpp::REQUIRED_CORE_ASSEMBLIES {
            write(&format!("BepInEx/core/{name}"), b"");
        }
        write("BepInEx/core/dobby.dll", b"");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": game.display().to_string()});
        let value = census_game_tree(&Registry::new(), &config, &args).unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["mod_layer"]["detected"], true);
        assert_eq!(manifest["mod_layer"]["corlib_version"], "6.0.7");
        assert_eq!(manifest["mod_layer"]["bridging_complete"], true);
        assert_eq!(manifest["mod_layer"]["core_missing"], json!([]));
        assert!(
            value["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "bepinex_mod_layer"),
            "evidence carries the mod-layer finding"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn plain_tree_has_no_mod_layer() {
        let (_root, result) = run_game("plain-mod", &[("readme.txt", b"hi".to_vec())]);
        let value = result.unwrap();
        assert!(manifest_of(&value)["mod_layer"].is_null());
    }

    #[test]
    fn adversarial_second_engine_is_also_detected() {
        let (root, result) = run_game(
            "multi",
            &[
                ("Game_Data/globalgamemanagers", b"x".to_vec()),
                ("game/archive.rpa", b"RPA-3.0 fake".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unity");
        assert!(
            manifest["engine"]["also_detected"]
                .as_array()
                .unwrap()
                .iter()
                .any(|engine| engine == "renpy")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_android_and_godot_and_rgss_layouts() {
        let cases: &[(&str, CaseFiles, &str)] = &[
            (
                "apk-unity",
                vec![("extracted/lib/arm64-v8a/libil2cpp.so", b"x".to_vec())],
                "unity",
            ),
            (
                "apk-godot",
                vec![("extracted/lib/arm64-v8a/libgodot_android.so", b"x".to_vec())],
                "godot",
            ),
            ("godot-pck", vec![("game.pck", b"GDPC".to_vec())], "godot"),
            (
                "rgssad",
                vec![("Game.rgssad", b"RGSSAD".to_vec())],
                "rpgmaker",
            ),
            (
                "renpy-apk",
                vec![("extracted/assets/x-android.json", b"{}".to_vec())],
                "renpy",
            ),
        ];
        for (name, files, engine) in cases {
            let refs: Vec<(&str, Vec<u8>)> = files.clone();
            let (root, result) = run_game(name, &refs);
            let value = result.unwrap();
            assert_eq!(manifest_of(&value)["engine"]["name"], *engine, "{name}");
            fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn adversarial_also_detected_excludes_winner_engine() {
        // Two Unity rules fire (player binary + IL2CPP
        // assembly): also_detected must not list unity.
        let (root, result) = run_game(
            "also-self",
            &[
                ("UnityPlayer.dll", b"x".to_vec()),
                ("GameAssembly.dll", b"x".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unity");
        assert_eq!(
            manifest["engine"]["also_detected"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_mv_encrypted_media_facts() {
        let (root, result) = run_game(
            "mv-encrypted",
            &[
                ("www/data/System.json", br#"{"hasEncryptedAudio":true,"hasEncryptedImages":true,"encryptionKey":"d41d8cd98f00b204e9800998ecf8427e"}"#.to_vec()),
                ("www/img/pic.rpgmvp", b"RPGMV\x00\x00\x00\x03\x01".to_vec()),
                ("www/audio/bgm.rpgmvo", b"OggS".to_vec()),
                ("www/js/plugins.js", b"// plugins".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "rpgmaker");
        let media = &manifest["encrypted_media"];
        assert_eq!(media["encrypted_image_files"], 1);
        assert_eq!(media["encrypted_audio_files"], 1);
        assert_eq!(media["header_signature_valid"], 1);
        assert_eq!(media["system_json"]["encryption_key_present"], true);
        assert_eq!(media["system_json"]["has_encrypted_images"], true);
        // The key VALUE must never be recorded.
        assert!(!format!("{media}").contains("d41d8cd9"));
        fs::remove_dir_all(&root).ok();
    }

    /// Minimal PE32+ with one `.text` section whose raw
    /// bytes come from `fill`, for primary-binary facts.
    fn build_pe(fill: &dyn Fn(usize) -> u8, raw_len: usize) -> Vec<u8> {
        let mut out = vec![0_u8; 0x400];
        out[0..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&128_u32.to_le_bytes());
        out[128..132].copy_from_slice(b"PE\0\0");
        let coff = 132;
        out[coff..coff + 2].copy_from_slice(&0x8664_u16.to_le_bytes());
        out[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
        out[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
        let opt = coff + 20;
        out[opt..opt + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        out[opt + 68..opt + 70].copy_from_slice(&2_u16.to_le_bytes());
        out[opt + 108..opt + 112].copy_from_slice(&16_u32.to_le_bytes());
        let sections = opt + 240;
        out[sections..sections + 8].copy_from_slice(b".text\0\0\0");
        out[sections + 8..sections + 12].copy_from_slice(&(raw_len as u32).to_le_bytes());
        out[sections + 12..sections + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        out[sections + 16..sections + 20].copy_from_slice(&(raw_len as u32).to_le_bytes());
        out[sections + 20..sections + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        out.resize(0x400 + raw_len, 0);
        for index in 0..raw_len {
            out[0x400 + index] = fill(index);
        }
        out
    }

    #[test]
    fn validation_frameworks_and_primary_binary() {
        let (root, result) = run_game(
            "frameworks",
            &[
                (
                    "game.exe",
                    build_pe(
                        &|i| {
                            let x = (i as u32)
                                .wrapping_mul(1_664_525)
                                .wrapping_add(1_013_904_223);
                            (x >> 24) as u8
                        },
                        8192,
                    ),
                ),
                ("borlndmm.dll", b"x".to_vec()),
                ("coreclr.dll", b"x".to_vec()),
                ("Qt6Core.dll", b"x".to_vec()),
                ("app.asar", b"x".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        let frameworks = manifest["frameworks"].as_array().unwrap();
        let names: Vec<&str> = frameworks
            .iter()
            .map(|row| row["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["delphi", "dotnet", "electron", "qt"]);
        let primary = &manifest["primary_binary"];
        assert_eq!(primary["path"], "game.exe");
        assert_eq!(primary["arch"], "x86_64");
        assert_eq!(primary["dotnet"], false);
        assert_eq!(primary["packed_or_encrypted_suspected"], true);
        assert!(primary["max_section_entropy"].as_f64().unwrap() >= 7.2);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_primary_binary_low_entropy_not_flagged() {
        let (root, result) = run_game(
            "primary-low-entropy",
            &[("game.exe", build_pe(&|_| 0, 8192))],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        let primary = &manifest["primary_binary"];
        assert_eq!(primary["packed_or_encrypted_suspected"], false);
        assert_eq!(primary["max_section_entropy"], 0.0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_taxonomy_and_reader_support() {
        let (root, result) = run_game("taxonomy", &[("a.png", b"x".to_vec())]);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        let taxonomy = manifest["taxonomy"].as_array().unwrap();
        assert_eq!(taxonomy.len(), 12);
        let category = |class: &str| {
            taxonomy.iter().find(|row| row["class"] == class).unwrap()["uar_category"].clone()
        };
        assert_eq!(category("image"), "textures");
        assert_eq!(category("font"), "fonts");
        assert_eq!(category("model"), "meshes");
        assert_eq!(category("unity_data"), "scenes");
        assert_eq!(category("archive"), Value::Null);
        let support = manifest["reader_support"].as_array().unwrap();
        assert_eq!(support.len(), 19);
        let row = |kind: &str| {
            support
                .iter()
                .find(|row| row["kind"] == kind)
                .unwrap()
                .clone()
        };
        assert_eq!(row("akpk")["census_tool"], "census_akpk_container");
        assert_eq!(row("afa")["census_tool"], "inspect_system4_afa");
        assert_eq!(row("ain")["census_tool"], "inspect_system4_ain");
        assert_eq!(row("ex")["census_tool"], "inspect_system4_ex");
        assert_eq!(row("pak")["census_tool"], "inspect_unreal_pak");
        assert_eq!(row("pak")["extract_tool"], "extract_unreal_pak");
        assert_eq!(row("7z")["census_tool"], Value::Null);
        assert_eq!(row("7z")["extract_tool"], Value::Null);
        assert_eq!(row("utoc")["census_tool"], "inspect_iostore_container");
        assert_eq!(row("utoc")["extract_tool"], Value::Null);
        assert_eq!(row("rgss3a")["extract_tool"], "extract_rgss_archive");
        assert_eq!(row("zip")["census_tool"], "inspect_zip_archive");
        assert_eq!(row("zip")["extract_tool"], "extract_zip_archive");
        assert_eq!(row("rar")["census_tool"], "inspect_rar_archive");
        assert_eq!(row("rar")["extract_tool"], "extract_rar_archive");
        assert_eq!(row("data_win")["census_tool"], "inspect_gamemaker_datawin");
        assert_eq!(row("pab")["census_tool"], "inspect_protected_bundle");
        assert_eq!(row("pscn")["census_tool"], "inspect_protected_bundle");
        assert_eq!(row("pab")["extract_tool"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_new_asset_classes_and_pck_container() {
        let (root, result) = run_game(
            "new-classes",
            &[
                ("font.ttf", b"x".to_vec()),
                ("effect.glsl", b"x".to_vec()),
                ("game.pck", b"GDPC".to_vec()),
                ("tex.ctex", b"x".to_vec()),
                ("snd.rpgmvo", b"x".to_vec()),
                ("pic.rpgmvp", b"RPGMV".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        let count = |class: &str| {
            manifest["asset_classes"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["class"] == class)
                .map(|row| row["count"].as_u64().unwrap())
        };
        assert_eq!(count("font"), Some(1));
        assert_eq!(count("shader"), Some(1));
        assert_eq!(count("archive"), Some(1));
        assert_eq!(count("image"), Some(2));
        assert_eq!(count("audio"), Some(1));
        let containers = manifest["containers"].as_array().unwrap();
        let pck = containers.iter().find(|row| row["kind"] == "pck").unwrap();
        assert_eq!(pck["census_tool"], "inspect_godot_pck");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_akpk_pck_is_wwise_never_godot() {
        // The taxonomy cure of record (ZZZ RE programme
        // rung D4): a .pck file whose head is AKPK magic
        // is a Wwise package. It must route to the AKPK
        // census and must not put godot in the engine
        // verdict or the also-detected list.
        let (root, result) = run_game(
            "akpk-pck",
            &[
                ("Audio/SoundBank_SFX_0.pck", b"AKPK".to_vec()),
                ("Audio/Streamed_SFX_0.pck", b"AKPK".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        let containers = manifest["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 2);
        for row in containers {
            assert_eq!(row["kind"], "akpk");
            assert_eq!(row["census_tool"], "census_akpk_container");
        }
        assert_ne!(manifest["engine"]["name"], "godot");
        let also = manifest["engine"]["also_detected"].as_array().unwrap();
        assert!(
            !also.iter().any(|engine| engine == "godot"),
            "godot must not be also-detected for AKPK packages: {also:?}"
        );
        assert!(
            also.iter().any(|engine| engine == "wwise") || manifest["engine"]["name"] == "wwise"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_fake_exe_is_a_parse_error_row() {
        let (root, result) = run_game("fake-exe", &[("game.exe", b"not a pe at all".to_vec())]);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert!(manifest["primary_binary"]["parse_error"].is_string());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_no_exe_no_primary_binary() {
        let (root, result) = run_game("no-exe", &[("a.png", b"x".to_vec())]);
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["primary_binary"], Value::Null);
        assert_eq!(manifest["frameworks"].as_array().unwrap().len(), 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_handwritten_web_names_fingerprint() {
        let (root, result) = run_game(
            "webnames",
            &[
                ("index.html", b"<html></html>".to_vec()),
                ("app.js", b"function main() {}".to_vec()),
                ("style.css", b"body {}".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "html-js");
        assert_eq!(manifest["engine"]["variant"], "handwritten");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_phaser_file_names_are_not_handwritten() {
        let (root, result) = run_game(
            "phaserweb",
            &[
                ("index.html", b"<html></html>".to_vec()),
                ("phaser.min.js", b"// bundle".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "unknown");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_nwjs_wrapper_keeps_its_verdict() {
        let (root, result) = run_game(
            "nwjsweb",
            &[
                ("index.html", b"<html></html>".to_vec()),
                ("app.js", b"function main() {}".to_vec()),
                ("nw.pak", b"fake".to_vec()),
            ],
        );
        let value = result.unwrap();
        let manifest = manifest_of(&value);
        assert_eq!(manifest["engine"]["name"], "nwjs");
        fs::remove_dir_all(&root).ok();
    }

    /// Build a bare fixture tree for `engine_fingerprint`
    /// (no server config needed: the wrapper is standalone).
    fn fingerprint_tree(test_name: &str, files: &[(&str, Vec<u8>)]) -> (PathBuf, Value) {
        let root = std::env::temp_dir().join(format!(
            "fathom-fingerprint-test-{}-{test_name}",
            std::process::id()
        ));
        let game = root.join("game");
        fs::create_dir_all(&game).unwrap();
        for (name, bytes) in files {
            let path = game.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let value = engine_fingerprint(&game);
        (root, value)
    }

    #[test]
    fn fingerprint_unity_mono_tree() {
        let (root, value) = fingerprint_tree(
            "unity-mono",
            &[
                ("Game_Data/globalgamemanagers", b"xx 2019.4.1f1 yy".to_vec()),
                ("Game_Data/Managed/Assembly-CSharp.dll", b"mz".to_vec()),
                ("UnityPlayer.dll", b"mz".to_vec()),
            ],
        );
        assert_eq!(value["name"], "unity");
        assert_eq!(value["runtime_class"], "mono");
        assert_eq!(value["version"], "2019.4.1f1");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fingerprint_unity_il2cpp_tree() {
        let (root, value) = fingerprint_tree(
            "unity-il2cpp",
            &[
                ("Game_Data/globalgamemanagers", b"no version here".to_vec()),
                ("GameAssembly.dll", b"mz".to_vec()),
                ("UnityPlayer.dll", b"mz".to_vec()),
            ],
        );
        assert_eq!(value["name"], "unity");
        assert_eq!(value["runtime_class"], "il2cpp");
        assert_eq!(value["version"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fingerprint_unknown_tree() {
        let (root, value) = fingerprint_tree("unknown", &[("readme.txt", b"hello".to_vec())]);
        assert_eq!(value["name"], "unknown");
        assert_eq!(value["variant"], "unknown");
        assert_eq!(value["runtime_class"], "unknown");
        assert_eq!(value["version"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn version_scan_china_suffix_yields_base_version() {
        // Verified firsthand on the Domestic_Rhapsody placed
        // tree: globalgamemanagers carries "2020.3.45f1c1"
        // (China-variant suffix); the scan returns the first
        // substring matching the version shape.
        assert_eq!(
            scan_unity_version(b"\x00\x01 2020.3.45f1c1 \x00"),
            Some("2020.3.45f1".to_string())
        );
        let (root, value) = fingerprint_tree(
            "unity-china",
            &[(
                "NTRLegendHiGaer_Data/globalgamemanagers",
                b"head 2020.3.45f1c1 tail".to_vec(),
            )],
        );
        assert_eq!(value["name"], "unity");
        assert_eq!(value["version"], "2020.3.45f1");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn version_scan_miss_records_null() {
        assert_eq!(scan_unity_version(b"2020.3.45 is not it"), None);
        assert_eq!(scan_unity_version(b""), None);
        let (root, value) = fingerprint_tree(
            "unity-noversion",
            &[
                ("Game_Data/globalgamemanagers", b"plain bytes".to_vec()),
                ("Game_Data/Managed/Assembly-CSharp.dll", b"mz".to_vec()),
            ],
        );
        assert_eq!(value["name"], "unity");
        assert_eq!(value["version"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }
}
