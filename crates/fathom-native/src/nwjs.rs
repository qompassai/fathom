//! NW.js / Electron shell and HTML5 payload census
//! (TOOLING-GAP-MSD-2).
//!
//! A large class of holdings ships as a web game in a
//! desktop shell: an NW.js or Electron runtime wrapped
//! around an HTML/JavaScript payload (an RPG Maker
//! MV/MZ web tree, a TyranoBuilder export, a Construct
//! or Phaser build, a Twine page, or loose hand-written
//! HTML5). `census_game_tree` fingerprints the wrapper
//! (NW.js at strength 35, Electron by `app.asar`) but
//! stops at the shell; `census_web_tree` classifies
//! hand-written HTML/JS but has no shell model. This
//! rung is the dedicated census MSD-2 named:
//!
//! - the shell: NW.js / Electron / none, from runtime
//!   name markers scored per family (never from the
//!   manifest's own claims), with the app root located
//!   (the target itself, or `resources/app` under an
//!   Electron wrapper);
//! - the manifest: `package.json` read as data — name,
//!   version, entry point, window block, dependency
//!   names — with its engine *claims* recorded as
//!   claims, so a manifest that contradicts the tree's
//!   structure is reported as a conflict, not believed;
//! - the payload family, identified by structure
//!   alone: a `tyrano/` runtime with scenario files, an
//!   RPG Maker MZ tree (`data/System.json` plus
//!   `rmmz_*.js`), MV (`rpg_*.js`), a Unity WebGL
//!   payload, Construct's runtime, a Phaser bundle,
//!   Twine's `<tw-storydata>`, or plain HTML5. A tree
//!   with no positive structure is `unidentified` —
//!   refused by name, never guessed;
//! - the script inventory: every game script (outside
//!   `node_modules`, which is dependency code and is
//!   counted, not inventoried) with size, SHA-256,
//!   bundle shape, source-map presence, and whether an
//!   entry document references it;
//! - the asset census in `census_game_tree`'s own
//!   class taxonomy (the two censuses reconcile by
//!   construction), with RPG Maker encrypted media
//!   counted and the `System.json` encryption flags
//!   reported — the key's *presence* only, never its
//!   value;
//! - delegation, not reimplementation: for an MV/MZ
//!   payload the dialogue leg is `extract_rpgmaker_
//!   dialogue` itself, called through the registry
//!   when the caller supplies an output directory, and
//!   the media legs are named (`extract_rpgmaker_mv_
//!   audio` / `extract_rpgmaker_mv_images`) with their
//!   encrypted-file counts;
//! - the study surface: licence/readme/credits files
//!   and age-evidence marker locations, surfaced for
//!   the §3/licence pipeline. The rung makes no §3 or
//!   licence verdict of its own.
//!
//! Honesty limits, stated once here and surfaced as
//! unknowns on every run: nothing is executed — no
//! script, no binary, no page is rendered; the shell
//! and family verdicts are name-and-structure
//! evidence, so a shell whose runtime files were
//! renamed away from their stock names can score as
//! `none`/`unresolved`; scripts a page loads
//! dynamically are inventoried as files, their loading
//! edge is not traced; a payload packed inside
//! `app.asar` is censused from outside only (this tree
//! carries no asar reader) and its family is
//! `unidentified` with that reason named.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::game::asset_class;

type Result<T> = std::result::Result<T, FathomError>;

/// Largest text file (manifest, entry document,
/// surface text) read in full. A larger file is
/// inventoried and its head sniffed where a check
/// needs content.
const SHELL_TEXT_BYTES_MAX: u64 = 8_388_608;
/// Bytes of an oversized script read for the
/// bundle-shape check.
const SCRIPT_SNIFF_BYTES: usize = 1_048_576;
/// A script counts as bundle-shaped when it is at
/// least this large and its longest line exceeds the
/// line bound (the `census_web_tree` values).
const BUNDLE_BYTES_MIN: u64 = 50_000;
const BUNDLE_LINE_MAX: usize = 20_000;
/// Script rows listed in full; the counts are always
/// exact and a truncated listing says so.
const SCRIPT_ROWS_MAX: usize = 1_024;
/// Licence/readme surface rows listed.
const SURFACE_ROWS_MAX: usize = 128;
/// Age-evidence rows listed.
const AGE_ROWS_MAX: usize = 64;
/// Age-evidence marker vocabulary (matched
/// case-insensitively over surface texts and entry
/// documents). Locations are surfaced; no verdict.
const AGE_MARKERS: &[&str] = &[
    "18+",
    "r-18",
    "r18",
    "adults only",
    "adult only",
    "18 or older",
    "over 18",
    "must be 18",
    "成人向け",
    "18歳以上",
    "18才以上",
    "年齢制限",
];

/// One walked file (relative path in `/` form).
struct WalkedFile {
    bytes: u64,
    ext: String,
    rel: String,
}

/// The bounded walk result (the `census_game_tree`
/// walk shape: name order, no directory symlinks),
/// with directory relative paths retained — shell
/// structure (a `tyrano/` directory, `resources/app`)
/// is directory evidence.
struct Walk {
    capped: bool,
    dirs: Vec<String>,
    files: Vec<WalkedFile>,
    unreadable: usize,
}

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

/// Final path segment of a `/`-form relative path.
fn basename(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// Read a whole file, or None when it cannot be read.
fn read_file(path: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Read at most `bound` bytes from the head of a file.
fn read_head(path: &Path, bound: usize) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let mut bytes = vec![0_u8; bound];
    let mut filled = 0;
    while filled < bound {
        let read = file.read(&mut bytes[filled..]).ok()?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    bytes.truncate(filled);
    Some(bytes)
}

/// Streaming SHA-256 of one file.
fn stream_sha256(path: &Path) -> Option<String> {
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

/// Longest line length (bytes between newlines).
fn longest_line(bytes: &[u8]) -> usize {
    bytes
        .split(|byte| *byte == b'\n')
        .map(|line| line.len())
        .max()
        .unwrap_or(0)
}

/// Whether `rel` sits under the directory prefix
/// (`""` = the tree root).
fn under(rel: &str, prefix: &str) -> bool {
    prefix.is_empty() || rel.starts_with(&format!("{prefix}/"))
}

/// `rel` relative to a directory prefix.
fn strip_prefix<'a>(rel: &'a str, prefix: &str) -> &'a str {
    if prefix.is_empty() {
        rel
    } else {
        rel.strip_prefix(&format!("{prefix}/")).unwrap_or(rel)
    }
}

/// Score the desktop shell from runtime name markers
/// over the whole walked tree. Returns the verdict
/// (`nwjs` / `electron` / `none` / `unresolved`), the
/// per-family evidence lines, and whether an unpacked
/// `app.asar` payload was seen. The manifest's own
/// fields are evidence here only as NW.js *format*
/// markers (a `window` block is NW.js manifest
/// shape); what the manifest *claims* the engine is
/// is scored by the family rules, not here.
fn identify_shell(files: &[WalkedFile], manifest: Option<&Value>) -> (String, Vec<String>, bool) {
    let mut nwjs: Vec<(u32, String)> = Vec::new();
    let mut electron: Vec<(u32, String)> = Vec::new();
    let mut packed_asar = false;
    for file in files {
        let name = basename(&file.rel);
        match name {
            "nw.dll" => nwjs.push((3, "NW.js runtime library nw.dll present".to_string())),
            "nw.pak" => nwjs.push((3, "NW.js resource pack nw.pak present".to_string())),
            "nwjc.exe" | "nwjc" => nwjs.push((2, "NW.js script compiler nwjc present".to_string())),
            "node.dll" => nwjs.push((
                1,
                "node.dll present (the NW.js Node runtime library)".to_string(),
            )),
            "app.asar" => {
                packed_asar = true;
                electron.push((3, "Electron app.asar present".to_string()));
            }
            _ => {}
        }
        if file.rel == "credits.html" {
            nwjs.push((
                1,
                "credits.html at the shell root (the NW.js credits page)".to_string(),
            ));
        }
        if file.rel == "licenses.chromium.html" {
            electron.push((2, "LICENSES.chromium.html at the shell root".to_string()));
        }
        if file.rel == "chrome_100_percent.pak" {
            electron.push((1, "chrome_100_percent.pak at the shell root".to_string()));
        }
        if file.rel == "snapshot_blob.bin" {
            electron.push((1, "snapshot_blob.bin at the shell root".to_string()));
        }
        if file.rel == "version" {
            electron.push((1, "version file at the shell root".to_string()));
        }
    }
    if let Some(manifest) = manifest
        && (manifest.get("window").is_some() || manifest.get("chromium-args").is_some())
    {
        nwjs.push((
            1,
            "package.json carries the NW.js manifest shape (window / chromium-args)".to_string(),
        ));
    }
    let nw_score: u32 = nwjs.iter().map(|(score, _)| score).sum();
    let el_score: u32 = electron.iter().map(|(score, _)| score).sum();
    let mut evidence: Vec<String> = Vec::new();
    for (_, line) in nwjs.iter().chain(electron.iter()) {
        evidence.push(line.clone());
    }
    let shell = if nw_score == 0 && el_score == 0 {
        "none"
    } else if nw_score > el_score {
        "nwjs"
    } else if el_score > nw_score {
        "electron"
    } else {
        "unresolved"
    };
    (shell.to_string(), evidence, packed_asar)
}

/// The engine a manifest *claims*, from its name and
/// description text. A claim is recorded as a claim:
/// structure decides the family, and a claim that
/// disagrees is a reported conflict.
fn manifest_claim(manifest: &Value) -> Option<&'static str> {
    let mut text = String::new();
    if let Some(name) = manifest["name"].as_str() {
        text.push_str(name);
        text.push(' ');
    }
    if let Some(description) = manifest["description"].as_str() {
        text.push_str(description);
    }
    let text = text.to_lowercase();
    if text.contains("tyrano") {
        Some("tyrano")
    } else if text.contains("rmmz") || text.contains("rpg maker mz") {
        Some("rpgmaker-mz")
    } else if text.contains("rmmv") || text.contains("rpg maker mv") {
        Some("rpgmaker-mv")
    } else if text.contains("phaser") {
        Some("phaser")
    } else if text.contains("construct") {
        Some("construct")
    } else if text.contains("twine") {
        Some("twine")
    } else if text.contains("unity") {
        Some("unity-webgl")
    } else {
        None
    }
}

/// Identify the payload family by structure alone,
/// over payload-relative paths. Returns the family,
/// its evidence lines, and the other families whose
/// rules also fired.
fn identify_family(
    rels: &BTreeSet<String>,
    dirs: &BTreeSet<String>,
    entry_texts: &[String],
    script_count: usize,
) -> (String, Vec<String>, Vec<String>) {
    let has_dir = |segment: &str| {
        dirs.iter()
            .any(|dir| dir == segment || dir.ends_with(&format!("/{segment}")))
    };
    let has_base = |pred: &dyn Fn(&str) -> bool| rels.iter().any(|rel| pred(basename(rel)));
    let system_json = rels.contains("data/system.json");

    let mut fired: Vec<(&'static str, Vec<String>)> = Vec::new();

    // Tyrano: the tyrano/ runtime directory plus its
    // runtime script or scenario data.
    let tyrano_runtime =
        has_base(&|name| matches!(name, "tyrano.base.js" | "tyrano.js" | "tyrano.min.js"));
    let tyrano_scenario = rels
        .iter()
        .any(|rel| rel.contains("/scenario/") && rel.ends_with(".ks"));
    if has_dir("tyrano") && (tyrano_runtime || tyrano_scenario) {
        let mut evidence = vec!["tyrano/ runtime directory present".to_string()];
        if tyrano_runtime {
            evidence.push("tyrano runtime script (tyrano.base.js / tyrano.js) present".to_string());
        }
        if tyrano_scenario {
            evidence.push("Tyrano scenario files (.ks under a scenario/ directory)".to_string());
        }
        fired.push(("tyrano", evidence));
    }
    // RPG Maker MZ: System.json plus the rmmz runtime.
    if system_json && has_base(&|name| name.starts_with("rmmz_")) {
        fired.push((
            "rpgmaker-mz",
            vec![
                "data/System.json present".to_string(),
                "MZ runtime scripts (rmmz_*.js) present".to_string(),
            ],
        ));
    }
    // RPG Maker MV: System.json plus the rpg_ runtime.
    if system_json && has_base(&|name| name.starts_with("rpg_") && name.ends_with(".js")) {
        fired.push((
            "rpgmaker-mv",
            vec![
                "data/System.json present".to_string(),
                "MV runtime scripts (rpg_*.js) present".to_string(),
            ],
        ));
    }
    // Unity WebGL: a wasm payload plus the loader
    // shape that ships it.
    let wasm = rels.iter().any(|rel| rel.ends_with(".wasm"));
    let unity_loader =
        has_base(&|name| name == "unityloader.js" || name.ends_with(".framework.js"))
            || has_dir("build");
    if wasm && unity_loader {
        fired.push((
            "unity-webgl",
            vec![
                "WebAssembly payload present".to_string(),
                "Unity WebGL loader shape (UnityLoader.js / *.framework.js / Build/)".to_string(),
            ],
        ));
    }
    // Construct: the c2/c3 runtime script.
    if has_base(&|name| matches!(name, "c2runtime.js" | "c3runtime.js")) {
        fired.push((
            "construct",
            vec!["Construct runtime script (c2runtime.js / c3runtime.js) present".to_string()],
        ));
    }
    // Phaser: a phaser bundle by name.
    if has_base(&|name| name.starts_with("phaser") && name.ends_with(".js")) {
        fired.push((
            "phaser",
            vec!["Phaser bundle (phaser*.js) present".to_string()],
        ));
    }
    // Twine: the story-data element in an entry
    // document.
    if entry_texts
        .iter()
        .any(|text| text.contains("<tw-storydata"))
    {
        fired.push((
            "twine",
            vec!["<tw-storydata> element in an entry document".to_string()],
        ));
    }

    if let Some((family, evidence)) = fired.first() {
        let also: Vec<String> = fired[1..]
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        return (family.to_string(), evidence.clone(), also);
    }
    // Plain HTML5: positive structure — an entry
    // document and at least one script — and no
    // engine rule above fired.
    let has_entry = rels.iter().any(|rel| basename(rel) == "index.html") || !entry_texts.is_empty();
    if has_entry && script_count > 0 {
        return (
            "plain-html5".to_string(),
            vec![
                "an HTML entry document and loose scripts, with no engine runtime structure"
                    .to_string(),
            ],
            Vec::new(),
        );
    }
    (
        "unidentified".to_string(),
        vec![
            "no payload structure matched: no tyrano/ runtime, no RPG Maker System.json + \
             runtime scripts, no Unity WebGL loader, no Construct runtime, no Phaser bundle, \
             no Twine story data, and no entry document with scripts"
                .to_string(),
        ],
        Vec::new(),
    )
}

/// Whether a file name marks it as study surface
/// (licence / readme / credits class).
fn is_surface_name(name: &str) -> bool {
    let name = name.to_lowercase();
    name.starts_with("readme")
        || name.starts_with("license")
        || name.starts_with("licence")
        || name.starts_with("copying")
        || name.starts_with("notice")
        || name.starts_with("terms")
        || name.starts_with("eula")
        || name.starts_with("credits")
        || name.starts_with("authors")
        || name.contains("license")
        || name.contains("licence")
}

/// Census an NW.js / Electron shell or plain HTML5
/// tree: the shell, the manifest and its claims, the
/// payload family by structure, the script inventory,
/// the asset census, RPG Maker delegation, and the
/// §3/licence study surface. See the module doc for
/// the discipline and the honesty limits.
pub fn census_html5_shell(registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat shell target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "census_html5_shell censuses a directory tree (a shell root or an HTML5 tree), \
             not a single file",
        ));
    }
    let mut unknowns: Vec<(String, String)> = Vec::new();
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
    let rels: BTreeSet<String> = walk
        .files
        .iter()
        .map(|file| file.rel.to_lowercase())
        .collect();
    // Matching is case-insensitive (a holding's
    // data/System.json is the same file whatever its
    // case), but reads must use the real on-disk path.
    let actual: BTreeMap<String, String> = walk
        .files
        .iter()
        .map(|file| (file.rel.to_lowercase(), file.rel.clone()))
        .collect();
    let total_files = walk.files.len();
    let total_bytes: u64 = walk.files.iter().map(|file| file.bytes).sum();

    // --- the app root and the manifest --------------
    let app_prefix: &str = if rels.contains("package.json") {
        ""
    } else if rels.contains("resources/app/package.json") {
        "resources/app"
    } else {
        ""
    };
    let manifest_rel = if app_prefix.is_empty() {
        "package.json".to_string()
    } else {
        format!("{app_prefix}/package.json")
    };
    let manifest: Option<Value> = if rels.contains(&manifest_rel) {
        let path = target.join(&actual[&manifest_rel]);
        match read_file(&path) {
            Some(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => Some(value),
                Err(error) => {
                    unknowns.push((
                        "manifest".to_string(),
                        format!(
                            "{manifest_rel} is present but does not parse as JSON ({error}); the shell and family verdicts rest on structure alone"
                        ),
                    ));
                    None
                }
            },
            None => {
                unknowns.push((
                    "manifest".to_string(),
                    format!("{manifest_rel} is present but could not be read"),
                ));
                None
            }
        }
    } else {
        None
    };
    let claim = manifest.as_ref().and_then(manifest_claim);

    // --- the shell ----------------------------------
    let (shell, shell_evidence, packed_asar) = identify_shell(&walk.files, manifest.as_ref());
    if packed_asar && manifest.is_none() {
        unknowns.push((
            "packed payload".to_string(),
            "the payload is packed inside app.asar; this tree carries no asar reader, so the \
             shell is censused from outside and the payload family is unidentified"
                .to_string(),
        ));
    }

    // --- the payload root ----------------------------
    // An MV-era tree may nest the game under www/.
    let payload_prefix: String = {
        let at_app = |suffix: &str| {
            if app_prefix.is_empty() {
                rels.contains(suffix)
            } else {
                rels.contains(&format!("{app_prefix}/{suffix}"))
            }
        };
        if !at_app("data/system.json") && at_app("www/data/system.json") {
            if app_prefix.is_empty() {
                "www".to_string()
            } else {
                format!("{app_prefix}/www")
            }
        } else {
            app_prefix.to_string()
        }
    };
    let payload_rels: BTreeSet<String> = walk
        .files
        .iter()
        .filter(|file| under(&file.rel.to_lowercase(), &payload_prefix))
        .map(|file| strip_prefix(&file.rel.to_lowercase(), &payload_prefix).to_string())
        .collect();
    let payload_dirs: BTreeSet<String> = walk
        .dirs
        .iter()
        .map(|dir| dir.to_lowercase())
        .filter(|dir| under(dir, &payload_prefix))
        .map(|dir| strip_prefix(&dir, &payload_prefix).to_string())
        .collect();

    // --- entry documents ------------------------------
    let mut entry_rels: Vec<String> = Vec::new();
    if let Some(main) = manifest
        .as_ref()
        .and_then(|manifest| manifest["main"].as_str())
    {
        let main = main.to_lowercase();
        if main.ends_with(".html") || main.ends_with(".htm") {
            let rel = if app_prefix.is_empty() {
                main.clone()
            } else {
                format!("{app_prefix}/{main}")
            };
            if rels.contains(&rel) {
                entry_rels.push(rel);
            }
        }
    }
    for candidate in [
        format!("{payload_prefix}/index.html"),
        "index.html".to_string(),
    ] {
        let candidate = candidate.trim_start_matches('/').to_string();
        if rels.contains(&candidate) && !entry_rels.contains(&candidate) {
            entry_rels.push(candidate);
        }
    }
    entry_rels.sort();
    let mut entry_texts: Vec<String> = Vec::new();
    for rel in &entry_rels {
        if let Some(real) = actual.get(rel)
            && let Some(bytes) = read_file(&target.join(real))
        {
            entry_texts.push(String::from_utf8_lossy(&bytes).into_owned());
        }
    }

    // --- the script inventory -------------------------
    let main_script_text: Option<String> = manifest
        .as_ref()
        .and_then(|manifest| manifest["main"].as_str())
        .filter(|main| main.ends_with(".js"))
        .and_then(|main| {
            let rel = if app_prefix.is_empty() {
                main.to_lowercase()
            } else {
                format!("{app_prefix}/{}", main.to_lowercase())
            };
            actual
                .get(&rel)
                .and_then(|real| read_file(&target.join(real)))
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        });
    let mut script_rows: Vec<Value> = Vec::new();
    let mut scripts_total = 0usize;
    let mut scripts_bytes_total: u64 = 0;
    let mut dependency_scripts = 0usize;
    let mut dependency_bytes: u64 = 0;
    for file in &walk.files {
        if !matches!(file.ext.as_str(), "js" | "mjs") {
            continue;
        }
        let lower = file.rel.to_lowercase();
        if lower.split('/').any(|segment| segment == "node_modules") {
            dependency_scripts += 1;
            dependency_bytes += file.bytes;
            continue;
        }
        if !under(&lower, app_prefix) {
            continue;
        }
        scripts_total += 1;
        scripts_bytes_total += file.bytes;
        if script_rows.len() >= SCRIPT_ROWS_MAX {
            continue;
        }
        let path = target.join(&file.rel);
        let (bundle_shaped, sampled) = if file.bytes <= SHELL_TEXT_BYTES_MAX {
            match read_file(&path) {
                Some(bytes) => (
                    file.bytes >= BUNDLE_BYTES_MIN && longest_line(&bytes) > BUNDLE_LINE_MAX,
                    false,
                ),
                None => (false, false),
            }
        } else {
            match read_head(&path, SCRIPT_SNIFF_BYTES) {
                Some(bytes) => (
                    file.bytes >= BUNDLE_BYTES_MIN && longest_line(&bytes) > BUNDLE_LINE_MAX,
                    true,
                ),
                None => (false, false),
            }
        };
        let name = basename(&file.rel).to_string();
        let referenced = entry_texts.iter().any(|text| text.contains(&name))
            || main_script_text
                .as_deref()
                .is_some_and(|text| text.contains(&name));
        let source_map = rels.contains(&format!("{lower}.map"))
            || read_head(&path, SCRIPT_SNIFF_BYTES)
                .map(|bytes| {
                    let tail = &bytes[bytes.len().saturating_sub(512)..];
                    String::from_utf8_lossy(tail).contains("sourceMappingURL=")
                })
                .unwrap_or(false);
        script_rows.push(json!({
            "bundle_shaped": bundle_shaped,
            "bytes": file.bytes,
            "path": file.rel,
            "referenced": referenced,
            "sampled": sampled,
            "sha256": stream_sha256(&path),
            "source_map": source_map,
        }));
    }
    if scripts_total > script_rows.len() {
        unknowns.push((
            "script inventory".to_string(),
            format!(
                "{scripts_total} game scripts counted; {SCRIPT_ROWS_MAX} rows listed (the inventory bound)"
            ),
        ));
    }

    // --- the family -----------------------------------
    let (family, family_evidence, also_matched) =
        identify_family(&payload_rels, &payload_dirs, &entry_texts, scripts_total);
    let manifest_conflict = match (claim, family.as_str()) {
        (Some(claimed), actual) if claimed != actual => Some(format!(
            "package.json claims {claimed} (name/description text) but the payload structure is {actual}; the structural verdict stands"
        )),
        _ => None,
    };
    if family == "unidentified"
        && let Some(claimed) = claim
    {
        unknowns.push((
            "unidentified payload".to_string(),
            format!(
                "package.json claims {claimed} but no structure evidences it; the claim is not believed"
            ),
        ));
    }

    // --- the asset census (census_game_tree taxonomy) -
    let mut class_counts: BTreeMap<&'static str, (u64, u64)> = BTreeMap::new();
    for file in &walk.files {
        let entry = class_counts.entry(asset_class(&file.ext)).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += file.bytes;
    }
    let class_rows: Vec<Value> = class_counts
        .iter()
        .map(|(class, (files, bytes))| json!({"bytes": bytes, "class": class, "files": files}))
        .collect();
    let class_facts: Value = class_counts
        .iter()
        .map(|(class, (files, _))| (class.to_string(), json!(files)))
        .collect::<serde_json::Map<String, Value>>()
        .into();

    // --- RPG Maker encrypted media + System.json ------
    let encrypted_audio = walk
        .files
        .iter()
        .filter(|file| matches!(file.ext.as_str(), "ogg_" | "m4a_" | "rpgmvo"))
        .count();
    let encrypted_images = walk
        .files
        .iter()
        .filter(|file| {
            matches!(
                file.ext.as_str(),
                "png_" | "jpg_" | "jpeg_" | "webp_" | "rpgmvp"
            )
        })
        .count();
    let system_rel = if payload_prefix.is_empty() {
        "data/system.json".to_string()
    } else {
        format!("{payload_prefix}/data/system.json")
    };
    let mut system_facts = json!({
        "encryption_key_present": false,
        "has_encrypted_audio": Value::Null,
        "has_encrypted_images": Value::Null,
        "present": rels.contains(&system_rel),
    });
    if rels.contains(&system_rel)
        && let Some(bytes) = actual
            .get(&system_rel)
            .and_then(|real| read_file(&target.join(real)))
    {
        match serde_json::from_slice::<Value>(&bytes) {
                Ok(document) => {
                    // The key's presence is reported; its
                    // value never enters the census.
                    system_facts["encryption_key_present"] = json!(
                        document["encryptionKey"]
                            .as_str()
                            .map(|key| !key.is_empty())
                            .unwrap_or(false)
                    );
                    system_facts["has_encrypted_audio"] =
                        document["hasEncryptedAudio"].clone();
                    system_facts["has_encrypted_images"] =
                        document["hasEncryptedImages"].clone();
                }
                Err(_) => unknowns.push((
                    "system.json".to_string(),
                    format!("{system_rel} is present but does not parse as JSON; its encryption flags are unreported"),
                )),
            }
    }

    // --- delegation ------------------------------------
    let mut delegation = json!({});
    if matches!(family.as_str(), "rpgmaker-mv" | "rpgmaker-mz") {
        let payload_root = if payload_prefix.is_empty() {
            target.clone()
        } else {
            target.join(&payload_prefix)
        };
        delegation["media"] = json!({
            "audio": {"encrypted_files": encrypted_audio, "ran": false, "tool": "extract_rpgmaker_mv_audio"},
            "images": {"encrypted_files": encrypted_images, "ran": false, "tool": "extract_rpgmaker_mv_images"},
            "note": "the media legs are named, not run: each writes the whole media tree, which is a separate act from a census",
        });
        match args.get("output_dir").and_then(Value::as_str) {
            Some(output_dir) => {
                let call_args = json!({
                    "output_dir": output_dir,
                    "target": payload_root.display().to_string(),
                });
                match registry.call(config, "extract_rpgmaker_dialogue", &call_args) {
                    Ok(value) => {
                        let facts = value["findings"]
                            .as_array()
                            .and_then(|findings| {
                                findings
                                    .iter()
                                    .find(|finding| finding["kind"] == "dialogue")
                            })
                            .map(|finding| finding["facts"].clone())
                            .unwrap_or(Value::Null);
                        delegation["dialogue"] = json!({
                            "choice_sets": facts["choice_sets"],
                            "dump_sha256": facts["dump_sha256"],
                            "files": facts["files"],
                            "maps_with_dialogue": facts["maps_with_dialogue"],
                            "messages": facts["messages"],
                            "ran": true,
                            "text_lines": facts["text_lines"],
                            "tool": "extract_rpgmaker_dialogue",
                        });
                    }
                    Err(error) => {
                        delegation["dialogue"] = json!({
                            "error": error.message,
                            "ran": false,
                            "tool": "extract_rpgmaker_dialogue",
                        });
                        unknowns.push((
                            "dialogue delegation".to_string(),
                            format!(
                                "the delegated extract_rpgmaker_dialogue call failed ({})",
                                error.message
                            ),
                        ));
                    }
                }
            }
            None => {
                delegation["dialogue"] = json!({
                    "ran": false,
                    "reason": "no output_dir argument: the dialogue leg is delegated to extract_rpgmaker_dialogue and writes a dump; supply output_dir to run it",
                    "tool": "extract_rpgmaker_dialogue",
                });
            }
        }
    }

    // --- the §3 / licence surface -----------------------
    let mut surface_rows: Vec<Value> = Vec::new();
    for file in walk
        .files
        .iter()
        .filter(|file| is_surface_name(basename(&file.rel)))
    {
        if surface_rows.len() < SURFACE_ROWS_MAX {
            surface_rows.push(json!({"bytes": file.bytes, "path": file.rel}));
        }
    }
    let surface_total = walk
        .files
        .iter()
        .filter(|file| is_surface_name(basename(&file.rel)))
        .count();
    let mut age_rows: Vec<Value> = Vec::new();
    let mut age_candidates: Vec<&WalkedFile> = walk
        .files
        .iter()
        .filter(|file| {
            is_surface_name(basename(&file.rel))
                && matches!(file.ext.as_str(), "txt" | "md" | "html" | "htm" | "")
                && file.bytes <= SHELL_TEXT_BYTES_MAX
        })
        .collect();
    let mut age_seen: BTreeSet<String> =
        age_candidates.iter().map(|file| file.rel.clone()).collect();
    for rel in &entry_rels {
        if age_seen.insert(rel.clone())
            && let Some(file) = walk.files.iter().find(|file| &file.rel == rel)
        {
            age_candidates.push(file);
        }
    }
    for file in age_candidates {
        if age_rows.len() >= AGE_ROWS_MAX {
            break;
        }
        let Some(bytes) = read_file(&target.join(&file.rel)) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        let markers: Vec<&str> = AGE_MARKERS
            .iter()
            .filter(|marker| text.contains(**marker))
            .copied()
            .collect();
        if !markers.is_empty() {
            age_rows.push(json!({"markers": markers, "path": file.rel}));
        }
    }

    // --- the document, retention, evidence --------------
    let manifest_facts = match &manifest {
        Some(manifest) => json!({
            "chromium_args": manifest.get("chromium-args").is_some(),
            "claim": claim,
            "dependencies": manifest["dependencies"]
                .as_object()
                .map(|deps| deps.keys().cloned().collect::<Vec<String>>())
                .unwrap_or_default(),
            "description": manifest["description"],
            "main": manifest["main"],
            "name": manifest["name"],
            "present": true,
            "version": manifest["version"],
            "window": manifest.get("window").is_some(),
            "window_title": manifest["window"]["title"],
        }),
        None => json!({"present": rels.contains(&manifest_rel)}),
    };
    let document = json!({
        "app_root": if app_prefix.is_empty() { "." } else { app_prefix },
        "asset_classes": class_rows,
        "delegation": delegation,
        "entries": entry_rels,
        "family": {
            "also_matched": also_matched,
            "evidence": family_evidence,
            "kind": family,
            "manifest_conflict": manifest_conflict,
        },
        "manifest": manifest_facts,
        "payload_root": if payload_prefix.is_empty() { "." } else { payload_prefix.as_str() },
        "scripts": script_rows,
        "shell": {"evidence": shell_evidence, "kind": shell},
        "surface": {"age_evidence": age_rows, "files": surface_rows},
        "system": system_facts,
    });
    let canonical = serde_json::to_string(&document).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let key = hex_bytes(&hasher.finalize());
    let (digest, retention_note) =
        match proof::retain_export(config, &key, "html5_shell_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    if let Some(note) = retention_note {
        unknowns.push((
            "retention".to_string(),
            format!(
                "manifest retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        ));
    }
    unknowns.push((
        "execution".to_string(),
        "nothing in the tree was executed or rendered: no script ran, no binary launched, no page loaded; every verdict is name-and-structure evidence".to_string(),
    ));
    unknowns.push((
        "dynamic loading".to_string(),
        "scripts a page loads dynamically are inventoried as files; their loading edge is not traced".to_string(),
    ));
    unknowns.push((
        "surface".to_string(),
        "licence/readme files and age-evidence locations are surfaced for the study pipeline; census_html5_shell makes no §3 or licence verdict".to_string(),
    ));
    if dependency_scripts > 0 {
        unknowns.push((
            "dependency scripts".to_string(),
            format!(
                "{dependency_scripts} script(s) under node_modules ({dependency_bytes} bytes) are dependency code: counted, not inventoried"
            ),
        ));
    }

    let dialogue_messages = delegation["dialogue"]["messages"].clone();
    let mut evidence = Evidence::new("census_html5_shell", "game");
    evidence.add_finding(Finding::new(
        "shell_census",
        Confidence::Observed,
        json!({
            "app_root": document["app_root"],
            "asset_classes": class_facts,
            "dialogue_messages": dialogue_messages,
            "encrypted_audio": encrypted_audio,
            "encrypted_images": encrypted_images,
            "encryption_key_present": system_facts["encryption_key_present"],
            "export_digest": digest,
            "family": family,
            "files": total_files,
            "files_bytes": total_bytes,
            "manifest_claim": claim,
            "manifest_conflict": document["family"]["manifest_conflict"],
            "payload_root": document["payload_root"],
            "scripts": scripts_total,
            "scripts_bytes": scripts_bytes_total,
            "shell": shell,
            "surface_files": surface_total,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({
            "asset_classes": document["asset_classes"],
            "delegation": document["delegation"],
            "entries": document["entries"],
            "family_evidence": document["family"]["evidence"],
            "manifest": document["manifest"],
            "scripts": document["scripts"],
            "shell_evidence": document["shell"]["evidence"],
            "surface": document["surface"],
            "system": document["system"],
        }),
    ));
    for (aspect, reason) in unknowns {
        evidence.add_unknown(aspect, reason);
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use fathom_core::policy::ToolClass;
    use fathom_core::registry::{descriptor, target_schema};
    use std::fs;
    use std::sync::Arc;

    fn registry_with_dialogue() -> Registry {
        let mut registry = Registry::new();
        registry.register(
            descriptor(
                "extract_rpgmaker_dialogue",
                ToolClass::Observe,
                "dialogue",
                "test registration of the real dialogue handler",
                target_schema(),
            ),
            Arc::new(crate::dialogue::extract_rpgmaker_dialogue),
        );
        registry
    }

    fn run_shell(
        test_name: &str,
        files: &[(&str, Vec<u8>)],
        extra_args: Option<Value>,
    ) -> (PathBuf, std::result::Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-nwjs-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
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
            "state_dir = {:?}\ntarget_roots = [{:?}]\nallow_tools = [\"extract_rpgmaker_dialogue\"]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let mut args = json!({"target": game.display().to_string()});
        if let Some(extra) = extra_args {
            for (key, value) in extra.as_object().unwrap() {
                args[key] = value.clone();
            }
        }
        let result = census_html5_shell(&registry_with_dialogue(), &config, &args);
        (root, result)
    }

    fn finding<'a>(value: &'a Value, kind: &str) -> &'a Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == kind)
            .unwrap_or_else(|| panic!("no finding of kind {kind}"))
    }

    fn census_of(value: &Value) -> Value {
        finding(value, "shell_census")["facts"].clone()
    }

    fn entries_of(value: &Value) -> Value {
        finding(value, "entries")["facts"].clone()
    }

    /// The MZ fixture's System.json key. The census
    /// must report its presence and never its value.
    const MZ_KEY: &str = "0123456789abcdeffedcba9876543210";

    fn mz_files(manifest: &str) -> Vec<(String, Vec<u8>)> {
        vec![
            ("package.json".to_string(), manifest.as_bytes().to_vec()),
            (
                "index.html".to_string(),
                b"<html><head><script src=\"js/main.js\"></script></head></html>".to_vec(),
            ),
            (
                "js/rmmz_core.js".to_string(),
                b"function rmmzCore() { return 1; }".to_vec(),
            ),
            (
                "js/main.js".to_string(),
                b"const boot = () => { return 7; };".to_vec(),
            ),
            (
                "data/System.json".to_string(),
                format!(
                    "{{\"hasEncryptedImages\":true,\"hasEncryptedAudio\":true,\"encryptionKey\":\"{MZ_KEY}\"}}"
                )
                .into_bytes(),
            ),
            (
                "data/Map001.json".to_string(),
                br#"{"events":[null,{"id":1,"pages":[{"list":[
                    {"code":101,"parameters":["",0,0,2,"Hero"]},
                    {"code":401,"parameters":["Hello."]},
                    {"code":401,"parameters":["World."]},
                    {"code":102,"parameters":[["Yes","No"],0,0,2,0]},
                    {"code":0,"parameters":[]}
                ]}]}]}"#
                    .to_vec(),
            ),
            ("img/pic.png_".to_string(), vec![1, 2, 3]),
            ("audio/bgm/theme.ogg_".to_string(), vec![4, 5, 6]),
            ("nw.dll".to_string(), Vec::new()),
            ("node.dll".to_string(), Vec::new()),
            ("credits.html".to_string(), b"<html></html>".to_vec()),
            ("Game.exe".to_string(), Vec::new()),
        ]
    }

    const MZ_MANIFEST: &str = "{\"name\":\"rmmz-game\",\"main\":\"index.html\",\"window\":{\"title\":\"Fixture Maiden\",\"width\":1280,\"height\":720}}";

    #[test]
    fn validation_nwjs_mz_shell_family_and_delegation() {
        let files = mz_files(MZ_MANIFEST);
        let refs: Vec<(&str, Vec<u8>)> =
            files.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let (root, result) = run_shell("mz", &refs, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["shell"], "nwjs");
        assert_eq!(census["family"], "rpgmaker-mz");
        assert_eq!(census["manifest_claim"], "rpgmaker-mz");
        assert_eq!(census["manifest_conflict"], Value::Null);
        assert_eq!(census["asset_classes"]["image"], 1);
        assert_eq!(census["asset_classes"]["audio"], 1);
        assert_eq!(census["asset_classes"]["data"], 3);
        assert_eq!(census["asset_classes"]["script"], 2);
        assert_eq!(census["encrypted_audio"], 1);
        assert_eq!(census["encrypted_images"], 1);
        assert_eq!(census["encryption_key_present"], true);
        // The key's value is nowhere in the envelope.
        assert!(
            !serde_json::to_string(&value).unwrap().contains(MZ_KEY),
            "the System.json encryption key value must never be emitted"
        );
        // Without output_dir the dialogue leg is named,
        // not run.
        let entries = entries_of(&value);
        assert_eq!(entries["delegation"]["dialogue"]["ran"], false);
        assert_eq!(
            entries["delegation"]["media"]["audio"]["tool"],
            "extract_rpgmaker_mv_audio"
        );
        assert_eq!(
            entries["delegation"]["media"]["audio"]["encrypted_files"],
            1
        );
        assert_eq!(entries["system"]["has_encrypted_images"], true);
        let _ = fs::remove_dir_all(&root);

        // With output_dir the delegated rung itself
        // produces the counts. The output directory
        // must sit under the second run's own root.
        let root2 = std::env::temp_dir().join(format!(
            "fathom-nwjs-test-{}-mz-delegated",
            std::process::id()
        ));
        let out = root2.join("out");
        let (root, result) = run_shell(
            "mz-delegated",
            &refs,
            Some(json!({"output_dir": out.display().to_string()})),
        );
        let value = result.unwrap();
        let entries = entries_of(&value);
        let dialogue = &entries["delegation"]["dialogue"];
        assert_eq!(dialogue["ran"], true);
        assert_eq!(dialogue["messages"], 1);
        assert_eq!(dialogue["text_lines"], 2);
        assert_eq!(dialogue["choice_sets"], 1);
        assert_eq!(dialogue["maps_with_dialogue"], 1);
        assert_eq!(census_of(&value)["dialogue_messages"], 1);
        assert!(out.join("dialogue.jsonl").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_electron_tyrano_resources_app() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("game.exe", Vec::new()),
            ("chrome_100_percent.pak", Vec::new()),
            ("LICENSES.chromium.html", b"<html></html>".to_vec()),
            ("version", b"1.0.0".to_vec()),
            ("snapshot_blob.bin", Vec::new()),
            (
                "resources/app/package.json",
                b"{\"name\":\"FixtureTyrano\",\"description\":\"TyranoScript Ver5\",\"main\":\"main.js\",\"window\":{\"title\":\"T\"}}"
                    .to_vec(),
            ),
            (
                "resources/app/index.html",
                b"<html><body></body></html>".to_vec(),
            ),
            (
                "resources/app/main.js",
                b"const main = () => { return 1; };".to_vec(),
            ),
            (
                "resources/app/tyrano/tyrano.base.js",
                b"var TYRANO = {};".to_vec(),
            ),
            (
                "resources/app/tyrano/tyrano.css",
                b"body { margin: 0; }".to_vec(),
            ),
            (
                "resources/app/data/scenario/scene1.ks",
                b"[text]hello".to_vec(),
            ),
            ("resources/app/data/bgimage/bg.png", vec![1, 2, 3]),
        ];
        let (root, result) = run_shell("tyrano", &files, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["shell"], "electron");
        assert_eq!(census["family"], "tyrano");
        assert_eq!(census["app_root"], "resources/app");
        assert_eq!(census["manifest_claim"], "tyrano");
        assert_eq!(census["manifest_conflict"], Value::Null);
        assert_eq!(census["scripts"], 2);
        let entries = entries_of(&value);
        assert_eq!(entries["manifest"]["name"], "FixtureTyrano");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_plain_html5_with_age_surface() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            (
                "index.html",
                b"<html><head><script src=\"app.js\"></script></head></html>".to_vec(),
            ),
            ("app.js", b"function boot() { return 1; }".to_vec()),
            ("style.css", b"body { color: black; }".to_vec()),
            ("pic.png", vec![1, 2, 3]),
            (
                "README.txt",
                b"Fixture game. Adults only - 18+ only, please.".to_vec(),
            ),
        ];
        let (root, result) = run_shell("plain", &files, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["shell"], "none");
        assert_eq!(census["family"], "plain-html5");
        assert_eq!(census["surface_files"], 1);
        let entries = entries_of(&value);
        let age = &entries["surface"]["age_evidence"];
        assert_eq!(age.as_array().unwrap().len(), 1);
        assert_eq!(age[0]["path"], "README.txt");
        let markers = age[0]["markers"].as_array().unwrap();
        assert!(markers.iter().any(|marker| marker == "18+"));
        assert!(markers.iter().any(|marker| marker == "adults only"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_phaser_bundle_family() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            (
                "index.html",
                b"<html><head><script src=\"phaser.min.js\"></script><script src=\"game.js\"></script></head></html>"
                    .to_vec(),
            ),
            ("phaser.min.js", b"var Phaser = {};".to_vec()),
            ("game.js", b"const game = new Phaser.Game();".to_vec()),
        ];
        let (root, result) = run_shell("phaser", &files, None);
        let value = result.unwrap();
        assert_eq!(census_of(&value)["family"], "phaser");
        assert_eq!(census_of(&value)["shell"], "none");
        let _ = fs::remove_dir_all(&root);
    }

    /// PLANTED CONTROL: the manifest claims Tyrano;
    /// the structure is an MZ tree. Structure must
    /// win and the conflict must be reported — a
    /// census that believes the manifest fails here.
    #[test]
    fn adversarial_mislabelled_manifest_structure_wins() {
        let files = mz_files(
            "{\"name\":\"tyrano-game\",\"description\":\"TyranoScript Ver5 (C) ShikemokuMK\",\"main\":\"index.html\"}",
        );
        let refs: Vec<(&str, Vec<u8>)> =
            files.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let (root, result) = run_shell("mislabelled", &refs, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["family"], "rpgmaker-mz");
        assert_eq!(census["manifest_claim"], "tyrano");
        let conflict = census["manifest_conflict"].as_str().unwrap();
        assert!(conflict.contains("claims tyrano"), "{conflict}");
        assert!(conflict.contains("rpgmaker-mz"), "{conflict}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_unidentified_payload_refused_by_name() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("blob.bin", vec![9, 9, 9, 9]),
            (
                "package.json",
                b"{\"name\":\"mystery\",\"main\":\"missing.html\"}".to_vec(),
            ),
        ];
        let (root, result) = run_shell("unidentified", &files, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["family"], "unidentified");
        let entries = entries_of(&value);
        let evidence = entries["family_evidence"].as_array().unwrap();
        assert!(
            evidence.iter().any(|line| line
                .as_str()
                .unwrap()
                .contains("no payload structure matched")),
            "{evidence:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_malformed_manifest_structure_still_decides() {
        let files = mz_files("{not json");
        let refs: Vec<(&str, Vec<u8>)> =
            files.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let (root, result) = run_shell("malformed", &refs, None);
        let value = result.unwrap();
        assert_eq!(census_of(&value)["family"], "rpgmaker-mz");
        let entries = entries_of(&value);
        assert_eq!(entries["manifest"]["present"], true);
        assert_eq!(entries["manifest"]["name"], Value::Null);
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns
                .iter()
                .any(|unknown| unknown["aspect"] == "manifest"),
            "{unknowns:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_packed_asar_payload_unidentified() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("game.exe", Vec::new()),
            ("chrome_100_percent.pak", Vec::new()),
            ("LICENSES.chromium.html", b"<html></html>".to_vec()),
            ("resources/app.asar", vec![1, 2, 3, 4]),
        ];
        let (root, result) = run_shell("asar", &files, None);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["shell"], "electron");
        assert_eq!(census["family"], "unidentified");
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns
                .iter()
                .any(|unknown| unknown["aspect"] == "packed payload"),
            "{unknowns:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
