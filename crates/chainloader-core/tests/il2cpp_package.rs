//! Gate tests for the BepInEx 6 IL2CPP package census (SPEC §10):
//! a complete synthetic package censuses clean with the exact be.733
//! dialect values; each missing piece is refused with its named error;
//! the three interop states are distinguished.

use chainloader_core::il2cpp::{
    Il2cppError, Il2cppPackage, InteropState, REQUIRED_CORE_ASSEMBLIES,
};
use std::fs;
use std::path::PathBuf;

fn temp_tree(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "chainloader-core-il2cpp-test-{}-{tag}",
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

fn touch(path: &PathBuf) {
    write(path, "");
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
    touch(&root.join("winhttp.dll"));
    write(&root.join(".doorstop_version"), "4.3.0");
    write(&root.join("doorstop_config.ini"), IL2CPP_INI);
    touch(&root.join("dotnet").join("coreclr.dll"));
    write(
        &root.join("dotnet").join(".version"),
        "0ec02c8c96e2eda06dc5b5edfdbdba0f36415082\n6.0.7\n",
    );
    for name in REQUIRED_CORE_ASSEMBLIES {
        touch(&root.join("BepInEx").join("core").join(name));
    }
    touch(&root.join("BepInEx").join("core").join("dobby.dll"));
    root
}

#[test]
fn complete_package_censuses_with_be733_dialect() {
    let root = complete_package("complete");
    let pkg = Il2cppPackage::census(&root).expect("census");
    assert_eq!(pkg.doorstop_version, "4.3.0");
    assert_eq!(
        pkg.doorstop.target_assembly,
        "BepInEx\\core\\BepInEx.Unity.IL2CPP.dll"
    );
    assert_eq!(pkg.doorstop.coreclr_path, "dotnet\\coreclr.dll");
    assert!(pkg.doorstop.debug_start_server);
    assert_eq!(pkg.corlib_version, "6.0.7");
    assert!(pkg.core_missing.is_empty());
    assert!(pkg.native_backend_present);
    assert!(pkg.bridging_complete());
    assert_eq!(pkg.interop_state, InteropState::Absent);
}

#[test]
fn missing_core_assembly_is_named_not_fatal_to_census() {
    let root = complete_package("missing-asm");
    fs::remove_file(
        root.join("BepInEx")
            .join("core")
            .join("Il2CppInterop.Generator.dll"),
    )
    .expect("remove fixture assembly");
    let pkg = Il2cppPackage::census(&root).expect("census");
    assert_eq!(
        pkg.core_missing,
        vec!["Il2CppInterop.Generator.dll".to_string()]
    );
    assert!(!pkg.bridging_complete());
}

#[test]
fn mono_target_is_refused() {
    let root = complete_package("mono-target");
    let ini = IL2CPP_INI.replace("BepInEx.Unity.IL2CPP.dll", "BepInEx.Preloader.dll");
    write(&root.join("doorstop_config.ini"), &ini);
    match Il2cppPackage::census(&root) {
        Err(Il2cppError::NotIl2cppTarget { .. }) => {}
        other => panic!("expected NotIl2cppTarget, got {other:?}"),
    }
}

#[test]
fn missing_proxy_and_missing_corlib_are_named() {
    let root = complete_package("no-proxy");
    fs::remove_file(root.join("winhttp.dll")).expect("remove proxy");
    match Il2cppPackage::census(&root) {
        Err(Il2cppError::MissingProxy) => {}
        other => panic!("expected MissingProxy, got {other:?}"),
    }

    let root = complete_package("no-corlib");
    fs::remove_file(root.join("dotnet").join("coreclr.dll")).expect("remove coreclr");
    match Il2cppPackage::census(&root) {
        Err(Il2cppError::MissingCorlib { .. }) => {}
        other => panic!("expected MissingCorlib, got {other:?}"),
    }
}

#[test]
fn interop_states_are_distinguished() {
    let root = complete_package("interop-states");
    let interop = root.join("BepInEx").join("interop");
    fs::create_dir_all(&interop).expect("mkdir interop");
    let pkg = Il2cppPackage::census(&root).expect("census");
    assert_eq!(pkg.interop_state, InteropState::PresentNoHash);
    write(&interop.join("assembly-hash.txt"), "deadbeef");
    let pkg = Il2cppPackage::census(&root).expect("census");
    assert_eq!(pkg.interop_state, InteropState::PresentWithHash);
}
