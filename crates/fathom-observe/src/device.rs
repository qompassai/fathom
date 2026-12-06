//! Android device surface over `adb` (SPEC §9.4): live device
//! census, APK pull, and logcat read (observe class), plus the
//! policy-gated execute-class install / launch / force-stop.
//!
//! This mechanizes the by-hand C-07 Android rung (executed on
//! primo 2026-12-05, PASS): the same device facts (release,
//! build id, ABI), the same APK identity (SHA-256 of the pulled
//! bytes), and the same on-device smoke trajectory hash, now
//! driven through registry tools instead of a shell script.
//!
//! Discipline, following the estate's process law and the
//! behavioural shape of the upstream ADB toolset studied in the
//! craft-anything census (mechanism adaptation; no upstream code
//! imported):
//!
//! - `adb` runs only through `fathom_core::process` — argv form,
//!   never a host shell string; stdin closed, output capped, the
//!   process group killed on timeout.
//! - Serials, package names, and activity names are checked
//!   against strict patterns and passed as separate argv items.
//!   Device-shell commands are fixed verbs (`getprop`, `echo`,
//!   `am`, `pm`, `pidof`) whose only variable parts are those
//!   already-validated values.
//! - A named device that is absent, or present but not in state
//!   `device`, fails closed with a named refusal — a census is
//!   never fabricated for a device that is not there.

use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, hash_file, sha256_hex};
use fathom_core::paths;
use fathom_core::process::{self, ProcessOutcome, ProcessSpec};
use fathom_core::registry::{Registry, optional_str, require_str};

/// Wall-clock bound for one quick `adb` command.
const ADB_TIMEOUT_SECS: u64 = 60;
/// Wall-clock bound for `adb install` (large APKs on emulators).
const INSTALL_TIMEOUT_SECS: u64 = 300;
/// Per-stream output cap for quick commands.
const OUTPUT_CAP_BYTES: usize = 1_048_576;
/// Per-stream output cap for a `logcat -d` dump.
const LOGCAT_CAP_BYTES: usize = 16_777_216;
/// Most device rows one `adb devices -l` parse will look at.
const DEVICES_MAX: usize = 256;
/// Most lines one logcat dump will be scanned for matches.
const LOGCAT_LINES_MAX: usize = 200_000;
/// Most matching lines one logcat read returns.
const LOGCAT_RETURN_MAX: usize = 5_000;
/// Default matching lines returned when `max_lines` is absent.
const LOGCAT_RETURN_DEFAULT: usize = 200;
/// Longest serial accepted.
const SERIAL_LEN_MAX: usize = 128;
/// Token the census control echo must round-trip verbatim; the
/// same positive-control shape the by-hand C-07 rung used.
const CONTROL_TOKEN: &str = "FATHOM_DEVICE_CONTROL_OK";

/// One row of `adb devices -l`.
#[derive(Debug, PartialEq, Serialize)]
struct DeviceEntry {
    device: Option<String>,
    model: Option<String>,
    product: Option<String>,
    serial: String,
    state: String,
}

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into())
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message.into())
}

/// Run `adb` with the given argv and bound; a timeout is a typed
/// provider timeout, never a silent empty result.
fn run_adb(
    args: &[String],
    timeout_secs: u64,
    output_cap: usize,
) -> Result<ProcessOutcome, FathomError> {
    let outcome = process::run(&ProcessSpec {
        args: args.to_vec(),
        cwd: None,
        env: Vec::new(),
        output_cap,
        program: "adb".to_string(),
        timeout: Duration::from_secs(timeout_secs),
    })?;
    if outcome.timed_out {
        return Err(FathomError::new(
            ErrorCode::ProviderTimeout,
            format!(
                "adb {} did not finish within {timeout_secs} seconds",
                args.join(" ")
            ),
        ));
    }
    Ok(outcome)
}

/// Run `adb` and require exit 0; failure names the command and
/// carries the stderr tail as evidence of what adb said.
fn run_adb_checked(
    args: &[String],
    timeout_secs: u64,
    output_cap: usize,
) -> Result<ProcessOutcome, FathomError> {
    let outcome = run_adb(args, timeout_secs, output_cap)?;
    if outcome.exit_code != Some(0) {
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        let tail: String = stderr.trim().chars().take(512).collect();
        return Err(FathomError::new(
            ErrorCode::ExecutionFailure,
            format!(
                "adb {} failed (exit {:?}, signal {:?}): {tail}",
                args.join(" "),
                outcome.exit_code,
                outcome.signal
            ),
        ));
    }
    Ok(outcome)
}

fn stdout_text(outcome: &ProcessOutcome) -> String {
    String::from_utf8_lossy(&outcome.stdout).into_owned()
}

/// `adb devices -l` rows, bounded and never panicking on hostile
/// output: lines that do not split into serial + state are
/// skipped, and parsing stops at the daemon banner's end.
fn parse_devices(text: &str) -> Vec<DeviceEntry> {
    let mut devices = Vec::new();
    for line in text.lines().take(DEVICES_MAX + 1) {
        let line = line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(serial), Some(state)) = (fields.next(), fields.next()) else {
            continue;
        };
        let mut entry = DeviceEntry {
            device: None,
            model: None,
            product: None,
            serial: serial.to_string(),
            state: state.to_string(),
        };
        for field in fields {
            if let Some((key, value)) = field.split_once(':') {
                match key {
                    "device" => entry.device = Some(value.to_string()),
                    "model" => entry.model = Some(value.to_string()),
                    "product" => entry.product = Some(value.to_string()),
                    _ => {}
                }
            }
        }
        devices.push(entry);
        if devices.len() >= DEVICES_MAX {
            break;
        }
    }
    devices
}

/// A serial is a single argv item: alphanumerics plus `.`, `_`,
/// `-`, `:` (host:port form), never leading with `-` (which adb
/// would read as a flag) and never carrying shell metacharacters.
fn validate_serial(serial: &str) -> Result<String, FathomError> {
    if serial.is_empty() || serial.len() > SERIAL_LEN_MAX || serial.starts_with('-') {
        return Err(invalid(format!(
            "serial '{serial}' is not a usable device serial"
        )));
    }
    if !serial
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(invalid(format!(
            "serial '{serial}' contains characters outside [A-Za-z0-9._:-]"
        )));
    }
    Ok(serial.to_string())
}

/// A package name: at least two dot-separated segments, each a
/// Java-style identifier (letter or `_`, then alphanumerics/`_`).
fn validate_package(package: &str) -> Result<String, FathomError> {
    let segments: Vec<&str> = package.split('.').collect();
    let segment_ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if segments.len() < 2 || !segments.iter().all(|s| segment_ok(s)) {
        return Err(invalid(format!(
            "package '{package}' is not a dotted package name"
        )));
    }
    Ok(package.to_string())
}

/// An activity name: a class name in the package/activity argv
/// item — alphanumerics plus `.`, `_`, `$` (inner classes), with
/// an optional leading `.` for the package-relative form.
fn validate_activity(activity: &str) -> Result<String, FathomError> {
    let body = activity.strip_prefix('.').unwrap_or(activity);
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
        || body.starts_with('.')
        || body.ends_with('.')
    {
        return Err(invalid(format!(
            "activity '{activity}' is not a usable activity class name"
        )));
    }
    Ok(activity.to_string())
}

/// Resolve the device a call will talk to, fail-closed: a named
/// serial must be attached in state `device`; with no serial,
/// exactly one such device must be attached. Anything else is a
/// named refusal, never a guess and never a fabricated census.
fn resolve_device(serial_arg: Option<&str>) -> Result<DeviceEntry, FathomError> {
    let outcome = run_adb_checked(
        &["devices".to_string(), "-l".to_string()],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let devices = parse_devices(&stdout_text(&outcome));
    if let Some(serial) = serial_arg {
        let serial = validate_serial(serial)?;
        return match devices.iter().find(|d| d.serial == serial) {
            Some(entry) if entry.state == "device" => Ok(DeviceEntry {
                device: entry.device.clone(),
                model: entry.model.clone(),
                product: entry.product.clone(),
                serial: entry.serial.clone(),
                state: entry.state.clone(),
            }),
            Some(entry) => Err(unavailable(format!(
                "device '{serial}' is attached in state '{}', not 'device'; refusing to census a device that is not ready",
                entry.state
            ))
            .with_remediation(
                "Wait for the device to finish booting (sys.boot_completed = 1) or reconnect it, then retry.",
            )),
            None => Err(unavailable(format!(
                "device '{serial}' is not attached; refusing to fabricate a census for an absent device"
            ))
            .with_remediation(
                "Attach the device (or boot its emulator AVD) and retry, or omit 'serial' to use the one attached device.",
            )),
        };
    }
    let ready: Vec<&DeviceEntry> = devices.iter().filter(|d| d.state == "device").collect();
    match ready.len() {
        1 => Ok(DeviceEntry {
            device: ready[0].device.clone(),
            model: ready[0].model.clone(),
            product: ready[0].product.clone(),
            serial: ready[0].serial.clone(),
            state: ready[0].state.clone(),
        }),
        0 => Err(unavailable(
            "no Android device in state 'device' is attached; refusing to fabricate a census",
        )
        .with_remediation("Attach a device or boot an emulator AVD, then retry.")),
        _ => Err(invalid(format!(
            "{} devices are attached in state 'device'; name one with 'serial'",
            ready.len()
        ))),
    }
}

/// One `adb shell getprop <name>` value (fixed property names
/// only — callers pass constants, never user input).
fn getprop(serial: &str, property: &str) -> Result<String, FathomError> {
    let outcome = run_adb_checked(
        &[
            "-s".to_string(),
            serial.to_string(),
            "shell".to_string(),
            "getprop".to_string(),
            property.to_string(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    Ok(stdout_text(&outcome)
        .trim()
        .trim_end_matches('\r')
        .trim()
        .to_string())
}

/// Census one attached Android device.
pub(crate) fn census_android_device(
    _: &Registry,
    _: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let entry = resolve_device(optional_str(args, "serial"))?;
    let serial = entry.serial.clone();
    let release = getprop(&serial, "ro.build.version.release")?;
    let build_id = getprop(&serial, "ro.build.id")?;
    let sdk = getprop(&serial, "ro.build.version.sdk")?;
    let abi = getprop(&serial, "ro.product.cpu.abi")?;
    let boot_completed = getprop(&serial, "sys.boot_completed")?;
    // Positive control: a fixed token must round-trip through
    // the device shell verbatim (the C-07 rung's control shape).
    let echo_outcome = run_adb_checked(
        &[
            "-s".to_string(),
            serial.clone(),
            "shell".to_string(),
            "echo".to_string(),
            CONTROL_TOKEN.to_string(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let control_ok = stdout_text(&echo_outcome).trim() == CONTROL_TOKEN;

    let mut evidence = Evidence::new("census_android_device", "android");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.add_finding(Finding::new(
        "device_census",
        Confidence::Observed,
        json!({
            "abi": abi,
            "boot_completed": boot_completed,
            "build_id": build_id,
            "control_echo_ok": control_ok,
            "device": entry.device,
            "model": entry.model,
            "product": entry.product,
            "release": release,
            "sdk": sdk,
            "serial": entry.serial,
            "state": entry.state,
        }),
    ));
    if !control_ok {
        evidence.add_unknown(
            "shell_control",
            "the control token did not round-trip through the device shell; shell facts beyond getprop are unestablished",
        );
    }
    Ok(evidence.to_value())
}

/// `pm path` output lines (`package:<device path>`) → paths.
fn parse_pm_paths(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("package:"))
        .map(|path| path.trim().to_string())
        .filter(|path| !path.is_empty())
        .collect()
}

/// Pull one installed package's APK(s) off a device and hash the
/// pulled bytes — the APK identity the C-07 rung recorded.
pub(crate) fn pull_android_apk(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let package = validate_package(require_str(args, "package")?)?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let entry = resolve_device(optional_str(args, "serial"))?;
    let serial = entry.serial.clone();

    let pm = run_adb_checked(
        &[
            "-s".to_string(),
            serial.clone(),
            "shell".to_string(),
            "pm".to_string(),
            "path".to_string(),
            package.clone(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let device_paths = parse_pm_paths(&stdout_text(&pm));
    if device_paths.is_empty() {
        return Err(unavailable(format!(
            "package '{package}' is not installed on device '{serial}' (pm path returned no APK)"
        ))
        .with_remediation("Install the package first (install_android_apk, execute class) or name an installed package."));
    }

    let mut evidence = Evidence::new("pull_android_apk", "android");
    evidence.coverage.total = device_paths.len() as u64;
    for device_path in &device_paths {
        let file_name = device_path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| invalid(format!("device path '{device_path}' has no file name")))?;
        let local_path = output_dir.join(file_name);
        let pull = run_adb(
            &[
                "-s".to_string(),
                serial.clone(),
                "pull".to_string(),
                device_path.clone(),
                local_path.display().to_string(),
            ],
            INSTALL_TIMEOUT_SECS,
            OUTPUT_CAP_BYTES,
        )?;
        if pull.exit_code != Some(0) || !local_path.is_file() {
            let stderr = String::from_utf8_lossy(&pull.stderr);
            let tail: String = stderr.trim().chars().take(512).collect();
            return Err(FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("adb pull of '{device_path}' from device '{serial}' failed: {tail}"),
            ));
        }
        let (sha256, size_bytes) = hash_file(&local_path)?;
        evidence.coverage.examined += 1;
        if evidence.subject.is_none() {
            evidence = evidence.with_subject(fathom_core::evidence::Subject {
                path: local_path.display().to_string(),
                sha256: sha256.clone(),
                size_bytes,
            });
        }
        evidence.add_finding(Finding::new(
            "pulled_apk",
            Confidence::Observed,
            json!({
                "device_path": device_path,
                "local_path": local_path.display().to_string(),
                "package": package,
                "serial": serial,
                "sha256": sha256,
                "size_bytes": size_bytes,
            }),
        ));
    }
    Ok(evidence.to_value())
}

/// The lines of a logcat dump that contain `filter` (all lines
/// when the filter is empty), bounded in scan and in return.
fn filter_logcat(text: &str, filter: &str, max_lines: usize) -> (Vec<String>, u64, u64) {
    let mut matched = Vec::new();
    let mut scanned: u64 = 0;
    let mut total_matched: u64 = 0;
    for line in text.lines().take(LOGCAT_LINES_MAX) {
        scanned += 1;
        if filter.is_empty() || line.contains(filter) {
            total_matched += 1;
            if matched.len() < max_lines {
                matched.push(line.trim_end_matches('\r').to_string());
            }
        }
    }
    (matched, scanned, total_matched)
}

/// Read a device's logcat dump, optionally filtered.
pub(crate) fn read_android_logcat(
    _: &Registry,
    _: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let entry = resolve_device(optional_str(args, "serial"))?;
    let filter = optional_str(args, "filter").unwrap_or("");
    let max_lines = match args.get("max_lines").and_then(Value::as_u64) {
        Some(n) => (n as usize).clamp(1, LOGCAT_RETURN_MAX),
        None => LOGCAT_RETURN_DEFAULT,
    };
    let outcome = run_adb_checked(
        &[
            "-s".to_string(),
            entry.serial.clone(),
            "logcat".to_string(),
            "-d".to_string(),
        ],
        ADB_TIMEOUT_SECS,
        LOGCAT_CAP_BYTES,
    )?;
    let text = stdout_text(&outcome);
    let (lines, scanned, matched) = filter_logcat(&text, filter, max_lines);
    let mut evidence = Evidence::new("read_android_logcat", "android");
    evidence.coverage.examined = matched;
    evidence.coverage.total = scanned;
    evidence.add_finding(Finding::new(
        "logcat_lines",
        Confidence::Observed,
        json!({
            "filter": filter,
            "lines": lines,
            "lines_matched": matched,
            "lines_returned": lines.len(),
            "lines_scanned": scanned,
            "logcat_sha256": sha256_hex(text.as_bytes()),
            "serial": entry.serial,
            "truncated": outcome.stdout_truncated,
        }),
    ));
    Ok(evidence.to_value())
}

/// Install an APK from a validated target path (execute class).
pub(crate) fn install_android_apk(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(unavailable("APK target must be a regular file"));
    }
    let (sha256, size_bytes) = hash_file(&target)?;
    let entry = resolve_device(optional_str(args, "serial"))?;
    let outcome = run_adb(
        &[
            "-s".to_string(),
            entry.serial.clone(),
            "install".to_string(),
            "-r".to_string(),
            target.display().to_string(),
        ],
        INSTALL_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let text = stdout_text(&outcome);
    if outcome.exit_code != Some(0) || !text.contains("Success") {
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        return Err(FathomError::new(
            ErrorCode::ExecutionFailure,
            format!(
                "adb install of {} on device '{}' did not report Success: {} {}",
                target.display(),
                entry.serial,
                text.trim(),
                stderr.trim()
            ),
        ));
    }
    let mut evidence = Evidence::new("install_android_apk", "android");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.add_finding(Finding::new(
        "apk_install",
        Confidence::Observed,
        json!({
            "apk_sha256": sha256,
            "apk_size_bytes": size_bytes,
            "apk_target": target.display().to_string(),
            "result": "Success",
            "serial": entry.serial,
        }),
    ));
    Ok(evidence.to_value())
}

/// Launch one activity on a device (execute class).
pub(crate) fn launch_android_activity(
    _: &Registry,
    _: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let package = validate_package(require_str(args, "package")?)?;
    let activity = validate_activity(require_str(args, "activity")?)?;
    let entry = resolve_device(optional_str(args, "serial"))?;
    let component = format!("{package}/{activity}");
    let outcome = run_adb_checked(
        &[
            "-s".to_string(),
            entry.serial.clone(),
            "shell".to_string(),
            "am".to_string(),
            "start".to_string(),
            "-W".to_string(),
            "-n".to_string(),
            component.clone(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let text = stdout_text(&outcome);
    if text.contains("Error:") || text.contains("Error type") {
        return Err(FathomError::new(
            ErrorCode::ExecutionFailure,
            format!(
                "am start of '{component}' on device '{}' reported: {}",
                entry.serial,
                text.trim()
            ),
        ));
    }
    let mut evidence = Evidence::new("launch_android_activity", "android");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.add_finding(Finding::new(
        "activity_launch",
        Confidence::Observed,
        json!({
            "activity": activity,
            "am_start_output": text.trim(),
            "component": component,
            "package": package,
            "serial": entry.serial,
        }),
    ));
    Ok(evidence.to_value())
}

/// Force-stop one package on a device (execute class).
pub(crate) fn force_stop_android_app(
    _: &Registry,
    _: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let package = validate_package(require_str(args, "package")?)?;
    let entry = resolve_device(optional_str(args, "serial"))?;
    run_adb_checked(
        &[
            "-s".to_string(),
            entry.serial.clone(),
            "shell".to_string(),
            "am".to_string(),
            "force-stop".to_string(),
            package.clone(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let pid = run_adb(
        &[
            "-s".to_string(),
            entry.serial.clone(),
            "shell".to_string(),
            "pidof".to_string(),
            package.clone(),
        ],
        ADB_TIMEOUT_SECS,
        OUTPUT_CAP_BYTES,
    )?;
    let pid_text = stdout_text(&pid).trim().to_string();
    let mut evidence = Evidence::new("force_stop_android_app", "android");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.add_finding(Finding::new(
        "app_force_stop",
        Confidence::Observed,
        json!({
            "package": package,
            "pid_after": if pid_text.is_empty() { Value::Null } else { json!(pid_text) },
            "serial": entry.serial,
        }),
    ));
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_parse_devices_reads_rows_and_properties() {
        let text = "List of devices attached\n\
                    emulator-5554\tdevice product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64a transport_id:1\n\
                    0a1b2c3d\tunauthorized transport_id:2\n";
        let devices = parse_devices(text);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].serial, "emulator-5554");
        assert_eq!(devices[0].state, "device");
        assert_eq!(devices[0].model.as_deref(), Some("sdk_gphone64_x86_64"));
        assert_eq!(devices[1].state, "unauthorized");
    }

    #[test]
    fn adversarial_parse_devices_skips_garbage_and_banners() {
        let text = "* daemon not running; starting now at tcp:5037\n\
                    * daemon started successfully\n\
                    List of devices attached\n\
                    \n\
                    one-field-only\n";
        assert!(parse_devices(text).is_empty());
        assert!(parse_devices("").is_empty());
    }

    #[test]
    fn validation_serial_accepts_emulator_and_hostport_forms() {
        assert!(validate_serial("emulator-5554").is_ok());
        assert!(validate_serial("192.168.1.10:5555").is_ok());
    }

    #[test]
    fn adversarial_serial_rejects_flags_and_shell_metacharacters() {
        assert!(validate_serial("-s").is_err());
        assert!(validate_serial("emulator-5554; rm -rf /").is_err());
        assert!(validate_serial("emu $(id)").is_err());
        assert!(validate_serial("").is_err());
    }

    #[test]
    fn validation_package_accepts_dotted_names() {
        assert!(validate_package("ai.ntranch.torogaostopking.spike").is_ok());
        assert!(validate_package("com.example.app").is_ok());
    }

    #[test]
    fn adversarial_package_rejects_single_segment_and_metacharacters() {
        assert!(validate_package("nodots").is_err());
        assert!(validate_package("com.example;id").is_err());
        assert!(validate_package("com.9bad.app").is_err());
        assert!(validate_package("com.example.").is_err());
        assert!(validate_package("").is_err());
    }

    #[test]
    fn validation_activity_accepts_qualified_and_relative_forms() {
        assert!(validate_activity("android.app.NativeActivity").is_ok());
        assert!(validate_activity(".MainActivity").is_ok());
        assert!(validate_activity("com.example.Outer$Inner").is_ok());
    }

    #[test]
    fn adversarial_activity_rejects_shell_and_path_forms() {
        assert!(validate_activity("Main; rm").is_err());
        assert!(validate_activity("../Main").is_err());
        assert!(validate_activity("").is_err());
        assert!(validate_activity(".").is_err());
    }

    #[test]
    fn validation_parse_pm_paths_reads_split_apks() {
        let text = "package:/data/app/~~x/com.example-1/base.apk\npackage:/data/app/~~x/com.example-1/split_config.arm64_v8a.apk\n";
        assert_eq!(parse_pm_paths(text).len(), 2);
        assert!(parse_pm_paths("").is_empty());
    }

    #[test]
    fn validation_filter_logcat_matches_and_bounds() {
        let text = "line one\nhash=abc marker\nline three\nhash=def marker\n";
        let (lines, scanned, matched) = filter_logcat(text, "marker", 1);
        assert_eq!(scanned, 4);
        assert_eq!(matched, 2);
        assert_eq!(lines.len(), 1);
        let (all, _, all_matched) = filter_logcat(text, "", 10);
        assert_eq!(all.len(), 4);
        assert_eq!(all_matched, 4);
    }
}
