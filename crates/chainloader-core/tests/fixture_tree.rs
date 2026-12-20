//! Gate test: a fixture game tree (doorstop ini + BepInEx.cfg + plugin
//! manifests forming a dependency chain) must produce the exact expected
//! load order; a cyclic fixture must be refused with the named
//! CyclicDependency error.

use chainloader_core::config::ConfigFile;
use chainloader_core::doorstop::DoorstopConfig;
use chainloader_core::manifest::discover;
use chainloader_core::planner::{PlanError, plan};
use std::fs;
use std::path::{Path, PathBuf};

fn temp_tree(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "chainloader-core-test-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp tree");
    dir
}

fn write(path: &PathBuf, text: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, text).expect("write fixture file");
}

fn plugin(root: &Path, dir: &str, manifest: &str) {
    write(
        &root
            .join("BepInEx")
            .join("plugins")
            .join(dir)
            .join("plugin.manifest"),
        manifest,
    );
}

fn base_tree(tag: &str) -> PathBuf {
    let root = temp_tree(tag);
    write(
        &root.join("doorstop_config.ini"),
        "[General]\nenabled = true\ntarget_assembly=BepInEx\\core\\BepInEx.Preloader.dll\n\
         redirect_output_log = false\nignore_disable_switch = false\n\n\
         [UnityMono]\ndll_search_path_override =\ndebug_enabled = false\ndebug_suspend = false\n",
    );
    write(
        &root.join("BepInEx").join("config").join("BepInEx.cfg"),
        "[Caching]\nEnableAssemblyCache = false\n\n[Preloader.Entrypoint]\n\
         Assembly = UnityEngine.CoreModule.dll\nType = Application\nMethod = .cctor\n",
    );
    root
}

#[test]
fn fixture_chain_plans_exact_order() {
    let root = base_tree("chain");
    // Chain: app -> mid -> core ; app also soft-depends on present logger.
    plugin(
        &root,
        "Core",
        "[plugin]\nguid = com.example.core\nname = Core\nversion = 1.0.0\n",
    );
    plugin(
        &root,
        "Mid",
        "[plugin]\nguid = com.example.mid\nname = Mid\nversion = 1.1.0\n\n\
         [dependencies]\ncom.example.core = 1.0.0\n",
    );
    plugin(
        &root,
        "Logger",
        "[plugin]\nguid = com.example.logger\nname = Logger\nversion = 0.3.0\n",
    );
    plugin(
        &root,
        "App",
        "[plugin]\nguid = com.example.app\nname = App\nversion = 2.0.0\n\n\
         [dependencies]\ncom.example.mid = 1.0.0\n\n\
         [soft-dependencies]\ncom.example.logger =\ncom.example.absent =\n",
    );

    let doorstop =
        DoorstopConfig::load(&root.join("doorstop_config.ini")).expect("doorstop parses");
    assert!(doorstop.enabled);
    assert_eq!(
        doorstop.target_assembly,
        "BepInEx\\core\\BepInEx.Preloader.dll"
    );

    let mut cfg = ConfigFile::load(&root.join("BepInEx/config/BepInEx.cfg")).expect("cfg parses");
    assert!(
        !cfg.bind_bool("Caching", "EnableAssemblyCache", true)
            .unwrap()
    );
    assert_eq!(
        cfg.bind_string("Preloader.Entrypoint", "Method", ".cctor")
            .unwrap(),
        ".cctor"
    );
    // Unbound default: key absent from the file falls back to the default.
    assert!(
        !cfg.bind_bool("Chainloader", "HideManagerGameObject", false)
            .unwrap()
    );

    let manifests = discover(&root.join("BepInEx/plugins")).expect("discovery");
    assert_eq!(manifests.len(), 4);
    let load_plan = plan(manifests).expect("plan succeeds");
    let order: Vec<&str> = load_plan.order.iter().map(|p| p.guid.as_str()).collect();
    assert_eq!(
        order,
        vec![
            "com.example.core",
            "com.example.mid",
            "com.example.logger",
            "com.example.app"
        ]
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fixture_cycle_is_refused_with_named_error() {
    let root = base_tree("cycle");
    plugin(
        &root,
        "A",
        "[plugin]\nguid = com.example.a\nname = A\nversion = 1.0.0\n\n\
         [dependencies]\ncom.example.b =\n",
    );
    plugin(
        &root,
        "B",
        "[plugin]\nguid = com.example.b\nname = B\nversion = 1.0.0\n\n\
         [dependencies]\ncom.example.a =\n",
    );
    let manifests = discover(&root.join("BepInEx/plugins")).expect("discovery");
    let err = plan(manifests).expect_err("cycle must be refused");
    match &err {
        PlanError::CyclicDependency { cycle } => {
            assert!(cycle.contains(&"com.example.a".to_string()));
            assert!(cycle.contains(&"com.example.b".to_string()));
        }
        other => panic!("expected CyclicDependency, got {other:?}"),
    }
    assert!(err.to_string().starts_with("CyclicDependency:"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn missing_hard_dependency_and_low_version_are_named_errors() {
    let root = base_tree("missing");
    plugin(
        &root,
        "Needy",
        "[plugin]\nguid = com.example.needy\nname = Needy\nversion = 1.0.0\n\n\
         [dependencies]\ncom.example.ghost = 9.9.9\n",
    );
    let manifests = discover(&root.join("BepInEx/plugins")).expect("discovery");
    let err = plan(manifests).expect_err("missing dep must be refused");
    assert!(matches!(err, PlanError::MissingDependency { .. }));

    let root = base_tree("lowver");
    plugin(
        &root,
        "Old",
        "[plugin]\nguid = com.example.lib\nname = Lib\nversion = 1.0.0\n",
    );
    plugin(
        &root,
        "Needy",
        "[plugin]\nguid = com.example.needy\nname = Needy\nversion = 1.0.0\n\n\
         [dependencies]\ncom.example.lib = 2.0.0\n",
    );
    let manifests = discover(&root.join("BepInEx/plugins")).expect("discovery");
    let err = plan(manifests).expect_err("low version must be refused");
    assert!(matches!(err, PlanError::DependencyVersionTooLow { .. }));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn duplicate_guid_keeps_highest_version() {
    let root = base_tree("dupe");
    plugin(
        &root,
        "P1",
        "[plugin]\nguid = com.example.p\nname = P\nversion = 1.0.0\n",
    );
    plugin(
        &root,
        "P2",
        "[plugin]\nguid = com.example.p\nname = P\nversion = 1.5.0\n",
    );
    let manifests = discover(&root.join("BepInEx/plugins")).expect("discovery");
    let load_plan = plan(manifests).expect("plan succeeds");
    assert_eq!(load_plan.order.len(), 1);
    assert_eq!(load_plan.order[0].version.to_string(), "1.5.0");
    assert_eq!(load_plan.superseded.len(), 1);
    let _ = fs::remove_dir_all(&root);
}
