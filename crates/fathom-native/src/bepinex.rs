//! BepInEx mod-layer census and chainloader planning.
//!
//! Until this rung fathom had no modded-tree awareness: a
//! BepInEx-modded IL2CPP title entering intake was censused
//! as a plain Unity tree, and its entire mod layer (Doorstop
//! config, bridging surface, plugin set + dependency order,
//! interop state) was invisible — an unreconciled artefact
//! class under the RE completeness contract. Two observe-class
//! tools close the gap, both over the clean-room
//! `chainloader-core` crate folded into this workspace:
//!
//! - `census_bepinex_package` — the package census over an
//!   extracted BepInEx IL2CPP package root: Doorstop version
//!   and config dialect, CoreCLR corlib version, the 14
//!   required bridging assemblies named present/missing, the
//!   native detour backend, and the interop-generation state
//!   per the staleness rule. A Mono-target package (the
//!   preloader as Doorstop target, no `[Il2Cpp]` section)
//!   refuses BY NAME: this census is the IL2CPP dialect, and
//!   the Mono side is the planner's shared semantics below,
//!   not a second census.
//! - `plan_bepinex_plugins` — the chainloader load plan over
//!   a `plugins/` tree: manifest discovery, GUID dedup with
//!   highest-version-wins, incompatibility and
//!   missing-dependency refusals, and the dependency-first
//!   DFS order. A cycle is a named refusal, never a partial
//!   plan.
//!
//! The mechanism reference of record is SPEC S10 of the
//! BepInEx clean-room programme (hatch
//! `~/workspace/third-party-tool-cleanroom-20261219/bepinex/SPEC.md`):
//! Doorstop/CoreCLR hosting, the Cpp2IL -> Il2CppInterop
//! generation pipeline and its staleness rule, and the
//! chainloader planning semantics. The runtime bridge stays
//! specified-not-built there; these tools study modded
//! trees, they never load, patch, or execute an assembly.
//!
//! `census_game_tree` routes here: a tree carrying the
//! mod-layer markers (`winhttp.dll` + `doorstop_config.ini`
//! + `BepInEx/core`) gets this census in the same run (see
//! `game::census_game_tree`), so the mod layer enters the
//! evidence bundle as a reconciled class.
//!
//! BLOCH: origin_lane=ntranch (BepInEx clean-room
//! programme), content_label=sfw for the mechanism — a
//! public-format package census and load planner; reports
//! carry inventory and order only.

use serde_json::{Value, json};
use std::path::Path;

use chainloader_core::il2cpp::{Il2cppPackage, InteropState, REQUIRED_CORE_ASSEMBLIES};
use chainloader_core::manifest::{PluginManifest, discover};
use chainloader_core::planner::plan;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// The interop-generation state as the wire name the
/// census reports (SPEC S10.4 staleness-rule inputs).
fn interop_state_name(state: InteropState) -> &'static str {
    match state {
        InteropState::Absent => "absent",
        InteropState::PresentNoHash => "present_no_hash",
        InteropState::PresentWithHash => "present_with_hash",
    }
}

/// The package census as one JSON document — the finding
/// payload of `census_bepinex_package` and the `mod_layer`
/// section `census_game_tree` embeds when it routes a
/// modded tree here.
pub(crate) fn package_census_value(pkg: &Il2cppPackage, root: &Path) -> Value {
    json!({
        "bridging_complete": pkg.bridging_complete(),
        "core_missing": pkg.core_missing,
        "core_present": pkg.core_present,
        "core_required": REQUIRED_CORE_ASSEMBLIES.len(),
        "corlib_dir": pkg.corlib_dir.display().to_string(),
        "corlib_version": pkg.corlib_version,
        "doorstop": {
            "coreclr_path": pkg.doorstop.coreclr_path,
            "corlib_dir": pkg.doorstop.corlib_dir,
            "enabled": pkg.doorstop.enabled,
            "ignore_disable_switch": pkg.doorstop.ignore_disable_switch,
            "redirect_output_log": pkg.doorstop.redirect_output_log,
            "target_assembly": pkg.doorstop.target_assembly,
        },
        "doorstop_version": pkg.doorstop_version,
        "interop_state": interop_state_name(pkg.interop_state),
        "native_backend": {
            "name": chainloader_core::il2cpp::REQUIRED_NATIVE_BACKEND,
            "present": pkg.native_backend_present,
        },
        "root": root.display().to_string(),
    })
}

/// Run the package census over a directory, mapping the
/// crate's named refusals onto fathom's refusal shape.
pub(crate) fn census_package_at(target: &Path) -> Result<Il2cppPackage, FathomError> {
    Il2cppPackage::census(target).map_err(|error| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("bepinex package census refused: {error}"),
        )
    })
}

/// Census one extracted BepInEx IL2CPP package root:
/// Doorstop dialect, corlib version, bridging assemblies
/// present/missing, detour backend, interop state — as
/// data. A Mono-target package refuses by name.
pub fn census_bepinex_package(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "bepinex package target {} is not a directory",
                target.display()
            ),
        ));
    }
    let pkg = census_package_at(&target)?;
    let census = package_census_value(&pkg, &target);
    let mut evidence_record = Evidence::new("census_bepinex_package", "unity");
    evidence_record.add_finding(Finding::new(
        "bepinex_package_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

/// One planned plugin as the wire document: identity,
/// declared dependencies (with minimum versions), and
/// incompatibilities, in load order.
fn manifest_value(manifest: &PluginManifest) -> Value {
    let deps = |list: &[chainloader_core::manifest::Dependency]| -> Vec<Value> {
        list.iter()
            .map(|dep| {
                json!({
                    "guid": dep.guid,
                    "minimum_version": dep.minimum_version.as_ref().map(|v| v.to_string()),
                })
            })
            .collect()
    };
    json!({
        "guid": manifest.guid,
        "hard_dependencies": deps(&manifest.hard_dependencies),
        "incompatibilities": manifest.incompatibilities,
        "location": manifest.location.display().to_string(),
        "name": manifest.name,
        "soft_dependencies": deps(&manifest.soft_dependencies),
        "version": manifest.version.to_string(),
    })
}

/// Plan the chainloader load order over a BepInEx
/// `plugins/` tree: manifest discovery, dedup by GUID
/// (highest version wins, superseded named), then the
/// dependency-first DFS order. Incompatibility, a missing
/// hard dependency, a too-low dependency version, and a
/// dependency cycle each refuse BY NAME — never a partial
/// plan.
pub fn plan_bepinex_plugins(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_dir() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "bepinex plugins target {} is not a directory",
                target.display()
            ),
        ));
    }
    let manifests = discover(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("bepinex plugin discovery refused: {error}"),
        )
    })?;
    let load_plan = plan(manifests).map_err(|error| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("bepinex load plan refused: {error}"),
        )
    })?;
    let load_order: Vec<Value> = load_plan.order.iter().map(manifest_value).collect();
    let plan_value = json!({
        "load_order": load_order,
        "plugin_count": load_plan.order.len(),
        "plugins_dir": target.display().to_string(),
        "superseded": load_plan.superseded,
    });
    let mut evidence_record = Evidence::new("plan_bepinex_plugins", "unity");
    evidence_record.add_finding(Finding::new(
        "bepinex_load_plan",
        Confidence::Observed,
        plan_value,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::registry::Registry;
    use std::fs;
    use std::path::PathBuf;

    fn temp_tree(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-bepinex-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp tree");
        dir
    }

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write fixture file");
    }

    fn config_for(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .expect("config")
    }

    const IL2CPP_INI: &str = "\
[General]
enabled = true
target_assembly = BepInEx\\core\\BepInEx.Unity.IL2CPP.dll
redirect_output_log = false
boot_config_override =
ignore_disable_switch = false
[UnityMono]
dll_search_path_override =
debug_enabled = false
debug_start_server = true
debug_address = 127.0.0.1:10000
debug_suspend = false
[Il2Cpp]
coreclr_path = dotnet\\coreclr.dll
corlib_dir = dotnet
";

    fn complete_package(tag: &str) -> PathBuf {
        let root = temp_tree(tag);
        write(&root.join("winhttp.dll"), "");
        write(&root.join(".doorstop_version"), "4.3.0");
        write(&root.join("doorstop_config.ini"), IL2CPP_INI);
        write(&root.join("dotnet").join("coreclr.dll"), "");
        write(
            &root.join("dotnet").join(".version"),
            "0ec02c8c96e2eda06dc5b5edfdbdba0f36415082\n6.0.7\n",
        );
        for name in REQUIRED_CORE_ASSEMBLIES {
            write(&root.join("BepInEx").join("core").join(name), "");
        }
        write(&root.join("BepInEx").join("core").join("dobby.dll"), "");
        root
    }

    fn finding(value: &Value, kind: &str) -> Value {
        value["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .find(|f| f["kind"] == kind)
            .unwrap_or_else(|| panic!("finding {kind} present"))["facts"]
            .clone()
    }

    #[test]
    fn census_reports_the_be733_bridging_surface() {
        let root = complete_package("complete");
        let config = config_for(&root);
        let value = census_bepinex_package(
            &Registry::new(),
            &config,
            &json!({"target": root.display().to_string()}),
        )
        .expect("census succeeds");
        let census = finding(&value, "bepinex_package_census");
        assert_eq!(census["doorstop_version"], "4.3.0");
        assert_eq!(census["corlib_version"], "6.0.7");
        assert_eq!(census["core_required"], 14);
        assert_eq!(census["core_missing"], json!([]));
        assert_eq!(census["native_backend"]["present"], true);
        assert_eq!(census["interop_state"], "absent");
        assert_eq!(census["bridging_complete"], true);
    }

    #[test]
    fn census_names_a_missing_assembly_without_refusing() {
        let root = complete_package("missing-asm");
        fs::remove_file(root.join("BepInEx").join("core").join("Mono.Cecil.dll"))
            .expect("remove fixture assembly");
        let config = config_for(&root);
        let value = census_bepinex_package(
            &Registry::new(),
            &config,
            &json!({"target": root.display().to_string()}),
        )
        .expect("census succeeds");
        let census = finding(&value, "bepinex_package_census");
        assert_eq!(census["core_missing"], json!(["Mono.Cecil.dll"]));
        assert_eq!(census["bridging_complete"], false);
    }

    #[test]
    fn census_refuses_a_mono_target_by_name() {
        let root = complete_package("mono");
        let ini = IL2CPP_INI.replace("BepInEx.Unity.IL2CPP.dll", "BepInEx.Preloader.dll");
        write(&root.join("doorstop_config.ini"), &ini);
        let config = config_for(&root);
        let error = census_bepinex_package(
            &Registry::new(),
            &config,
            &json!({"target": root.display().to_string()}),
        )
        .expect_err("mono target refuses");
        assert!(
            error.message.contains("not the IL2CPP preloader"),
            "named refusal: {}",
            error.message
        );
    }

    fn manifest_text(guid: &str, name: &str, version: &str, deps: &str) -> String {
        format!("[plugin]\nguid = {guid}\nname = {name}\nversion = {version}\n{deps}")
    }

    #[test]
    fn plan_orders_dependencies_before_dependents() {
        let root = temp_tree("plan-order");
        let plugins = root.join("plugins");
        write(
            &plugins.join("bar").join("plugin.manifest"),
            &manifest_text("com.example.bar", "Bar", "1.0.0", ""),
        );
        write(
            &plugins.join("foo").join("plugin.manifest"),
            &manifest_text(
                "com.example.foo",
                "Foo",
                "2.0.0",
                "[dependencies]\ncom.example.bar = 1.0.0\n",
            ),
        );
        let config = config_for(&root);
        let value = plan_bepinex_plugins(
            &Registry::new(),
            &config,
            &json!({"target": plugins.display().to_string()}),
        )
        .expect("plan succeeds");
        let plan_value = finding(&value, "bepinex_load_plan");
        assert_eq!(plan_value["plugin_count"], 2);
        assert_eq!(plan_value["load_order"][0]["guid"], "com.example.bar");
        assert_eq!(plan_value["load_order"][1]["guid"], "com.example.foo");
    }

    #[test]
    fn plan_refuses_a_cycle_by_name() {
        let root = temp_tree("plan-cycle");
        let plugins = root.join("plugins");
        write(
            &plugins.join("a").join("plugin.manifest"),
            &manifest_text(
                "com.example.a",
                "A",
                "1.0.0",
                "[dependencies]\ncom.example.b =\n",
            ),
        );
        write(
            &plugins.join("b").join("plugin.manifest"),
            &manifest_text(
                "com.example.b",
                "B",
                "1.0.0",
                "[dependencies]\ncom.example.a =\n",
            ),
        );
        let config = config_for(&root);
        let error = plan_bepinex_plugins(
            &Registry::new(),
            &config,
            &json!({"target": plugins.display().to_string()}),
        )
        .expect_err("cycle refuses");
        assert!(
            error.message.contains("CyclicDependency"),
            "named refusal: {}",
            error.message
        );
    }
}
