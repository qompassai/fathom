//! CLI: `chainloader-core plan <game-root>` — read `doorstop_config.ini`,
//! `BepInEx/config/BepInEx.cfg` and `BepInEx/plugins/` from a game tree
//! and print the load plan (or the named refusal).
//!
//! `chainloader-core il2cpp-plan <package-root>` — census a BepInEx 6
//! IL2CPP package tree and print its bridging surface (SPEC §10).

use chainloader_core::config::ConfigFile;
use chainloader_core::doorstop::DoorstopConfig;
use chainloader_core::il2cpp::{Il2cppPackage, InteropState};
use chainloader_core::manifest::discover;
use chainloader_core::planner::plan;
use std::path::PathBuf;
use std::process::ExitCode;

fn il2cpp_plan(root_arg: &str) -> ExitCode {
    let root = PathBuf::from(root_arg);
    let pkg = match Il2cppPackage::census(&root) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "doorstop: version={} enabled={} target={}",
        pkg.doorstop_version, pkg.doorstop.enabled, pkg.doorstop.target_assembly
    );
    println!(
        "coreclr: path={} corlib_dir={} runtime={}",
        pkg.doorstop.coreclr_path,
        pkg.corlib_dir.display(),
        pkg.corlib_version
    );
    println!(
        "bridging assemblies: {}/{} present, native backend (dobby)={}",
        pkg.core_present.len(),
        pkg.core_present.len() + pkg.core_missing.len(),
        pkg.native_backend_present
    );
    for missing in &pkg.core_missing {
        println!("missing: {missing}");
    }
    match pkg.interop_state {
        InteropState::Absent => {
            println!("interop: absent — generation runs on first boot");
        }
        InteropState::PresentNoHash => {
            println!(
                "interop: present, no assembly-hash.txt — bootstrap warns and regenerates unless disabled"
            );
        }
        InteropState::PresentWithHash => {
            println!(
                "interop: present with assembly-hash.txt — regeneration only on hash mismatch"
            );
        }
    }
    if pkg.bridging_complete() {
        println!("bridging surface: complete");
        ExitCode::SUCCESS
    } else {
        eprintln!("error: BridgingIncomplete: required IL2CPP bridging assemblies are missing");
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "il2cpp-plan" {
        return il2cpp_plan(&args[2]);
    }
    if args.len() != 3 || args[1] != "plan" {
        eprintln!(
            "usage: chainloader-core plan <game-root> | chainloader-core il2cpp-plan <package-root>"
        );
        return ExitCode::from(2);
    }
    let root = PathBuf::from(&args[2]);

    let doorstop = match DoorstopConfig::load(&root.join("doorstop_config.ini")) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "doorstop: enabled={} target={}",
        doorstop.enabled, doorstop.target_assembly
    );
    if !doorstop.enabled {
        eprintln!("error: DoorstopDisabled: [General] enabled = false in doorstop_config.ini");
        return ExitCode::FAILURE;
    }

    let cfg_path = root.join("BepInEx").join("config").join("BepInEx.cfg");
    let mut cfg = match ConfigFile::load(&cfg_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Core bindings the planner reports on (defaults from BepInEx.cfg).
    let cache = cfg.bind_bool("Caching", "EnableAssemblyCache", true);
    let entry_asm = cfg.bind_string(
        "Preloader.Entrypoint",
        "Assembly",
        "UnityEngine.CoreModule.dll",
    );
    let entry_type = cfg.bind_string("Preloader.Entrypoint", "Type", "Application");
    let entry_method = cfg.bind_string("Preloader.Entrypoint", "Method", ".cctor");
    match (cache, entry_asm, entry_type, entry_method) {
        (Ok(c), Ok(a), Ok(t), Ok(m)) => {
            println!("core config: EnableAssemblyCache={c} entrypoint={a}:{t}.{m}");
        }
        (r1, r2, r3, r4) => {
            for r in [
                r1.map(|_| ()),
                r2.map(|_| ()),
                r3.map(|_| ()),
                r4.map(|_| ()),
            ] {
                if let Err(e) = r {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
            unreachable!()
        }
    }

    let plugins_dir = root.join("BepInEx").join("plugins");
    let manifests = match discover(&plugins_dir) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match plan(manifests) {
        Ok(load_plan) => {
            for skipped in &load_plan.superseded {
                println!("superseded: {skipped}");
            }
            println!("load order:");
            for (i, p) in load_plan.order.iter().enumerate() {
                println!("  {}. {} — {} {}", i + 1, p.guid, p.name, p.version);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
