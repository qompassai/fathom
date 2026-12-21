//! fathom-observe: runtime and capture providers (SPEC §9.4).
//!
//! `capture_process` (execute class, default-deny), HAR capture
//! reading, browser observation, firmware inspection, and EVM
//! selector extraction, the Android APK provider, and the
//! Android device surface (census/pull/logcat observe-class;
//! install/launch/force-stop execute-class) are built.
#![forbid(unsafe_code)]

mod android;
mod browser;
mod capture;
mod device;
mod dex;
pub mod dissect;
mod evm;
mod fingerprint;
mod firmware;
mod firmware_regions;
mod har;
mod harness;
pub mod memscan;
pub mod mono;
pub mod patch;
mod pck;
pub mod pointers;
mod rgs;
pub mod watchpoint;

use std::sync::Arc;

use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, target_schema};

pub use dissect::register_dissect;
pub use memscan::register_memscan;
pub use mono::register_mono_runtime;
pub use patch::register_patchscript;
pub use pointers::register_pointers;
use serde_json::json;
pub use watchpoint::register_watchpoint;

/// Register this provider's tools with the registry.
pub fn register(registry: &mut Registry) {
    memscan::register_memscan(registry);
    pointers::register_pointers(registry);
    watchpoint::register_watchpoint(registry);
    dissect::register_dissect(registry);
    mono::register_mono_runtime(registry);
    harness::register_harness(registry);
    patch::register_patchscript(registry);
    registry.register(
        descriptor(
            "capture_process",
            ToolClass::Execute,
            "process",
            "Run an allowlisted command confined, capturing output, exit, timing, and hashes",
            json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "array",
                        "items": {"type": "string"},
                        "minItems": 1,
                        "description": "argv; the program must be allowlisted by name in config",
                    },
                },
                "required": ["command"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(capture::capture_process),
    );
    registry.register(
        descriptor(
            "inspect_android_apk",
            ToolClass::Read,
            "android",
            "Static APK inventory: ZIP contents, contents classes, and the binary-XML manifest (package, permissions, components)",
            target_schema(),
        ),
        Arc::new(android::inspect_android_apk),
    );
    registry.register(
        descriptor(
            "inspect_rgs_scene",
            ToolClass::Read,
            "fyrox",
            "Static Fyrox .rgs scene census: FTAX Visitor text form (node/field-type census, scene-graph pool cross-check, TypeUuid inventory); the binary Visitor form is reported cannot-establish, never guessed",
            target_schema(),
        ),
        Arc::new(rgs::inspect_rgs_scene),
    );
    registry.register(
        descriptor(
            "census_android_device",
            ToolClass::Observe,
            "android",
            "Live Android device census over adb: attached-device facts (release, build id, SDK, ABI, boot state) plus a shell control-echo round-trip; an absent or unready named device fails closed",
            json!({
                "type": "object",
                "properties": {
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                },
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::census_android_device),
    );
    registry.register(
        descriptor(
            "force_stop_android_app",
            ToolClass::Execute,
            "android",
            "Force-stop one package on an attached Android device over adb (execute class, policy-gated)",
            json!({
                "type": "object",
                "properties": {
                    "package": {"type": "string"},
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                },
                "required": ["package"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::force_stop_android_app),
    );
    registry.register(
        descriptor(
            "install_android_apk",
            ToolClass::Execute,
            "android",
            "Install an APK from a validated target path onto an attached Android device over adb (execute class, policy-gated)",
            json!({
                "type": "object",
                "properties": {
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                    "target": {"type": "string", "description": "APK file under a target root"},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::install_android_apk),
    );
    registry.register(
        descriptor(
            "launch_android_activity",
            ToolClass::Execute,
            "android",
            "Launch one activity (package/activity) on an attached Android device over adb (execute class, policy-gated)",
            json!({
                "type": "object",
                "properties": {
                    "activity": {"type": "string"},
                    "package": {"type": "string"},
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                },
                "required": ["activity", "package"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::launch_android_activity),
    );
    registry.register(
        descriptor(
            "pull_android_apk",
            ToolClass::Observe,
            "android",
            "Pull an installed package's APK(s) off an attached Android device over adb into a validated output directory, hashing the pulled bytes",
            json!({
                "type": "object",
                "properties": {
                    "output_dir": {"type": "string", "description": "Output directory under a target root"},
                    "package": {"type": "string"},
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                },
                "required": ["output_dir", "package"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::pull_android_apk),
    );
    registry.register(
        descriptor(
            "read_android_logcat",
            ToolClass::Observe,
            "android",
            "Read an attached Android device's logcat dump over adb, optionally substring-filtered, with bounded scan and return",
            json!({
                "type": "object",
                "properties": {
                    "filter": {"type": "string", "description": "Substring a returned line must contain"},
                    "max_lines": {"type": "integer", "minimum": 1, "maximum": 5000},
                    "serial": {"type": "string", "description": "Device serial; omit only when exactly one device is attached"},
                },
                "additionalProperties": false,
            }),
        ),
        Arc::new(device::read_android_logcat),
    );
    registry.register(
        descriptor(
            "inspect_evm_bytecode",
            ToolClass::Read,
            "evm",
            "Offline EVM bytecode: dispatcher scan and inferred function selectors",
            json!({
                "type": "object",
                "properties": {
                    "bytecode": {"type": "string", "description": "Hex bytecode, optional 0x prefix"},
                    "target": {"type": "string", "description": "Or a file under a target root"},
                },
                "additionalProperties": false,
            }),
        ),
        Arc::new(evm::inspect_evm_bytecode),
    );
    registry.register(
        descriptor(
            "inspect_firmware",
            ToolClass::Read,
            "firmware",
            "Firmware inspection: header/format detection, embedded-filesystem signature scan, entropy profile (no extraction)",
            target_schema(),
        ),
        Arc::new(firmware::inspect_firmware),
    );
    registry.register(
        descriptor(
            "list_firmware_regions",
            ToolClass::Read,
            "firmware",
            "Firmware region identification: header-validated regions (uImage, device tree, squashfs, ELF, TRX, tar, cpio, zip) with derived extents, plus rejected and unbounded candidates with reasons (no extraction)",
            target_schema(),
        ),
        Arc::new(firmware_regions::list_firmware_regions),
    );
    registry.register(
        descriptor(
            "extract_firmware_regions",
            ToolClass::Observe,
            "firmware",
            "Extract every header-validated region of a firmware image into an output directory under a target root, with a sha256 manifest; rejected and unbounded candidates are named in the manifest as refused, never written",
            json!({
                "type": "object",
                "properties": {
                    "output_dir": {"type": "string", "description": "Output directory under a configured target root"},
                    "target": {"type": "string", "description": "Path under a configured target root"},
                },
                "required": ["output_dir", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(firmware_regions::extract_firmware_regions),
    );
    registry.register(
        descriptor(
            "inspect_web_capture",
            ToolClass::Read,
            "web",
            "HAR capture reading: request/response inventory and payload exposure",
            target_schema(),
        ),
        Arc::new(har::inspect_web_capture),
    );
    registry.register(
        descriptor(
            "observe_browser",
            ToolClass::Observe,
            "browser",
            "Chromium-headless page observation: title, meta, script, link, and form inventory from the serialized DOM",
            json!({
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                },
                "required": ["url"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(browser::observe_browser),
    );
}
