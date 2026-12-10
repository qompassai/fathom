//! RPG Maker MV holdings conversion (the C-12 programme,
//! graduated to a fathom rung 2026-12-09 on DECISION-RULED
//! `c12-holdings-conversion-goal` and the Owner's graduation
//! ruling of the same day).
//!
//! The standalone programme tools (`mv-desktop-convert.sh`,
//! `mv-verify-linux.sh`, `mv-audio-transcode.py`,
//! `mv-android-convert.sh`, C-12-conversion v0.2.0) proved both
//! conversion routes on the MCQ specimen (C-12-RECORD §10–§11):
//! the desktop route is pixel-identical (title AE 0.0, first-map
//! AE 0.0) and the Android route transcodes 225/225 cues with a
//! booting APK and zero audio load failures. This module is a
//! re-homing of those tools, not a redesign: every step, cure,
//! PASS band, and manifest field is the standalone's, with the
//! shell/Python orchestration carried into Rust and every child
//! process run through `fathom_core::process` (bounded, owned,
//! timed) or — for the three daemons (Xvfb, the NW.js build
//! under test, the emulator) — spawned directly and stopped by
//! the standalone's own kill discipline (child handle + the
//! measured `pkill -f` sweeps; `adb emu kill` for the emulator).
//!
//! The four tools are Execute-class: they run external
//! programmes and execute copies of a holding's payload, so
//! they are default-deny and run only when the operator names
//! them in `allow_tools` — the rung form of the probe's
//! named-exception discipline (C-12-RECORD §10). Holdings are
//! never modified or executed in place; every cure and
//! transformation lands on copies inside the caller's output
//! directory. Audio silence throughout: `--mute-audio` and
//! dummy/null sinks on desktop, `-no-audio` on the emulator;
//! audio files are transformed, never played.
//!
//! The never-record discipline of the MV lanes holds: the
//! holding's encryption key is read from its own System.json,
//! held in memory only, and never written to a manifest, a log,
//! an error message, or any other artifact.
//!
//! Scope: same-generation MV (`www/` layout) holdings. The
//! root-layout MZ shape is refused by name, as in the
//! standalone (C-12-RECORD §11.5).

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file};
use fathom_core::limits::{MV_FILE_BYTES_MAX, MV_FILES_MAX, MV_SYSTEM_JSON_BYTES_MAX};
use fathom_core::paths;
use fathom_core::process::{self, ProcessOutcome, ProcessSpec};
use fathom_core::proof;
use fathom_core::registry::{Registry, optional_str, require_str};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::audio_re::{mv_decrypt, mv_key_from_hex, write_atomic};

type Result<T> = std::result::Result<T, FathomError>;

fn invalid(message: String) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn target_unavailable(message: String) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message)
}

fn io_failed(context: &str, error: std::io::Error) -> FathomError {
    target_unavailable(format!("{context}: {error}"))
}

fn epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// SHA-256 of a file, streamed in bounded chunks (runtime
/// tarballs run to ~70 MB; nothing here loads one whole).
fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).map_err(|e| io_failed("cannot open for hashing", e))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| io_failed("cannot read for hashing", e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

// ---------------------------------------------------------------------
// Bounded child processes
// ---------------------------------------------------------------------

const LOG_OUTPUT_CAP: usize = 8_388_608;
const BINARY_OUTPUT_CAP: usize = 33_554_432;

/// Run one bounded child to completion through the core
/// process runner (own process group, capped output, timeout
/// kill). A spawn failure is a typed error; a non-zero exit is
/// the caller's to judge (several proven steps — `compare`,
/// `pkill` — report through their exit code).
fn run_child(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    env: &[(String, String)],
    output_cap: usize,
    timeout: Duration,
) -> Result<ProcessOutcome> {
    process::run(&ProcessSpec {
        args: args.to_vec(),
        cwd: cwd.map(Path::to_path_buf),
        env: env.to_vec(),
        output_cap,
        program: program.to_string(),
        timeout,
    })
}

/// `run_child` for steps whose failure aborts the conversion:
/// a timeout or non-zero exit is a typed error naming the step
/// and carrying a bounded tail of the child's stderr.
fn run_step(
    step: &str,
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    env: &[(String, String)],
    timeout: Duration,
) -> Result<ProcessOutcome> {
    let outcome = run_child(program, args, cwd, env, LOG_OUTPUT_CAP, timeout)?;
    if outcome.timed_out {
        return Err(target_unavailable(format!(
            "{step}: timed out after {}s",
            timeout.as_secs()
        )));
    }
    if outcome.exit_code != Some(0) {
        let tail = String::from_utf8_lossy(&outcome.stderr);
        let tail: String = tail
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(target_unavailable(format!(
            "{step}: {program} exited {:?}: {tail}",
            outcome.exit_code
        )));
    }
    Ok(outcome)
}

/// Write a finished child's captured streams to its log file,
/// the rung form of the standalone's `>log 2>&1` redirections.
fn write_child_log(path: &Path, outcome: &ProcessOutcome) -> Result<()> {
    let mut bytes = outcome.stdout.clone();
    bytes.extend_from_slice(&outcome.stderr);
    write_atomic(path, &bytes)?;
    Ok(())
}

fn sleep_s(seconds: u64) {
    std::thread::sleep(Duration::from_secs(seconds));
}

/// A daemon child (Xvfb, an NW.js build under test): spawned
/// detached from our stdio into its log file, stopped by
/// handle. Group sweeps stay with the callers, exactly as the
/// standalone scripts perform them.
struct Daemon {
    child: std::process::Child,
}

impl Daemon {
    fn spawn(
        program: &Path,
        args: &[String],
        cwd: Option<&Path>,
        env: &[(String, String)],
        log_path: &Path,
    ) -> Result<Daemon> {
        let log = fs::File::create(log_path).map_err(|e| io_failed("cannot create log", e))?;
        let log_err = log
            .try_clone()
            .map_err(|e| io_failed("cannot clone log handle", e))?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        if let Some(dir) = cwd {
            command.current_dir(dir);
        }
        for (key, value) in env {
            command.env(key, value);
        }
        let child = command
            .spawn()
            .map_err(|e| io_failed(&format!("cannot spawn {}", program.display()), e))?;
        Ok(Daemon { child })
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The standalone's measured sweep: `pkill -f <pattern>`,
/// result ignored (no match is a normal outcome).
fn pkill_pattern(pattern: &str) {
    let _ = run_child(
        "pkill",
        &["-f".to_string(), pattern.to_string()],
        None,
        &[],
        LOG_OUTPUT_CAP,
        Duration::from_secs(15),
    );
}

// ---------------------------------------------------------------------
// Pure cores (unit-tested without any external programme)
// ---------------------------------------------------------------------

/// The MV fake header, byte for byte as the standalone
/// transcode carries it (`RPGMV` + the format's fixed version
/// bytes). `audio_re::mv_decrypt` checks the `RPGMV` prefix;
/// the transcode's stricter full-header check lives here, as
/// it does in the standalone.
const MV_FAKE_HEADER: [u8; 16] = [
    0x52, 0x50, 0x47, 0x4d, 0x56, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Re-encrypt a plaintext payload into MV's encrypted form:
/// the fake header plus the body with its first 16 bytes
/// XORed with the key — the exact inverse of `mv_decrypt`,
/// matching the standalone's `mv_encrypt`.
fn mv_encrypt(plain: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(MV_FAKE_HEADER.len() + plain.len());
    out.extend_from_slice(&MV_FAKE_HEADER);
    out.extend_from_slice(plain);
    for (index, byte) in out[MV_FAKE_HEADER.len()..].iter_mut().take(16).enumerate() {
        *byte ^= key[index];
    }
    out
}

/// Determine the holding's NW.js version from its vendor
/// `lib/libnw.so`: the first `process.versions['node-webkit']
/// = 'X.Y.Z'` assignment in the binary, the standalone's
/// strings-scan determination. Chunked with a carry so a
/// 100 MB+ library is never loaded whole; the needle plus a
/// version is far shorter than the carry.
fn nw_version_from_libnw(path: &Path) -> Result<Option<String>> {
    const CARRY: usize = 128;
    let mut file = fs::File::open(path).map_err(|e| io_failed("cannot open libnw.so", e))?;
    let mut window: Vec<u8> = Vec::new();
    let mut buffer = [0_u8; 1_048_576];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| io_failed("cannot read libnw.so", e))?;
        if read == 0 {
            return Ok(parse_nw_version(&window).map(str::to_string));
        }
        window.extend_from_slice(&buffer[..read]);
        if let Some(version) = parse_nw_version(&window) {
            return Ok(Some(version.to_string()));
        }
        if window.len() > CARRY {
            let keep_from = window.len() - CARRY;
            window.drain(..keep_from);
        }
    }
}

/// The version parse over one byte window: needle, then
/// `digits.digits.digits`, then the closing quote — anything
/// else is not a determination.
fn parse_nw_version(window: &[u8]) -> Option<&str> {
    const NEEDLE: &[u8] = b"process.versions['node-webkit'] = '";
    let start = window.windows(NEEDLE.len()).position(|w| w == NEEDLE)? + NEEDLE.len();
    let rest = window.get(start..)?;
    let mut components = 0_usize;
    let mut index = 0_usize;
    let mut current_has_digit = false;
    while index < rest.len() {
        match rest[index] {
            b'0'..=b'9' => {
                current_has_digit = true;
                index += 1;
            }
            b'.' if current_has_digit => {
                components += 1;
                current_has_digit = false;
                index += 1;
            }
            b'\'' if current_has_digit && components == 2 => {
                return std::str::from_utf8(&rest[..index]).ok();
            }
            _ => return None,
        }
    }
    None
}

/// What the GNU_STACK cure did to one ELF copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GnustackOutcome {
    /// p_flags carried the X bit and it was cleared (7 -> 6
    /// on the measured specimen).
    Cleared { from: u32, to: u32 },
    /// p_flags already had no X bit; nothing was written.
    AlreadyClear(u32),
}

/// The GNU_STACK cure (C-12-RECORD §10.2), ported byte-for-byte
/// from `mv-fix-gnustack.py`: a 2018-era `libnode.so` carries
/// PT_GNU_STACK RWE and modern glibc refuses the dlopen;
/// clearing the X bit on a COPY cures it (`setarch -X` does
/// not). Errors where the Python exits 1: not an ELF64 file,
/// or no PT_GNU_STACK segment.
fn clear_gnustack_x(path: &Path) -> Result<GnustackOutcome> {
    const PT_GNU_STACK: u32 = 0x6474_e551;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| io_failed("cannot open ELF for the GNU_STACK cure", e))?;
    let mut head = vec![0_u8; 65_536];
    let read = file
        .read(&mut head)
        .map_err(|e| io_failed("cannot read ELF header", e))?;
    head.truncate(read);
    if head.len() < 64 || &head[0..4] != b"\x7fELF" || head[4] != 2 {
        return Err(unsupported(format!(
            "{}: not an ELF64 file",
            path.display()
        )));
    }
    let phoff = u64::from_le_bytes(
        head[0x20..0x28]
            .try_into()
            .map_err(|_| mismatch("ELF header truncated at e_phoff".to_string()))?,
    );
    let phentsize = u16::from_le_bytes(
        head[0x36..0x38]
            .try_into()
            .map_err(|_| mismatch("ELF header truncated at e_phentsize".to_string()))?,
    ) as u64;
    let phnum = u16::from_le_bytes(
        head[0x38..0x3a]
            .try_into()
            .map_err(|_| mismatch("ELF header truncated at e_phnum".to_string()))?,
    ) as u64;
    for index in 0..phnum {
        let offset = phoff + index * phentsize;
        let offset_usize = usize::try_from(offset)
            .map_err(|_| mismatch("program header offset out of range".to_string()))?;
        let entry = head.get(offset_usize..offset_usize + 8).ok_or_else(|| {
            mismatch(format!(
                "{}: program header {index} past the read window",
                path.display()
            ))
        })?;
        let p_type = u32::from_le_bytes(
            entry[0..4]
                .try_into()
                .map_err(|_| mismatch("program header entry truncated".to_string()))?,
        );
        let p_flags = u32::from_le_bytes(
            entry[4..8]
                .try_into()
                .map_err(|_| mismatch("program header entry truncated".to_string()))?,
        );
        if p_type == PT_GNU_STACK {
            if p_flags & 1 == 0 {
                return Ok(GnustackOutcome::AlreadyClear(p_flags));
            }
            let new_flags = p_flags & !1;
            file.seek(SeekFrom::Start(offset + 4))
                .map_err(|e| io_failed("cannot seek to PT_GNU_STACK flags", e))?;
            file.write_all(&new_flags.to_le_bytes())
                .map_err(|e| io_failed("cannot write PT_GNU_STACK flags", e))?;
            return Ok(GnustackOutcome::Cleared {
                from: p_flags,
                to: new_flags,
            });
        }
    }
    Err(unsupported(format!(
        "{}: no PT_GNU_STACK segment found",
        path.display()
    )))
}

/// Parse the first number in an ImageMagick `compare` metric
/// line (the standalone's `first_float`): AE prints a bare
/// count, RMSE a count with a parenthesised fraction; the
/// first number is the metric in both.
fn first_float(text: &str) -> Option<f64> {
    let mut start: Option<usize> = None;
    for (index, ch) in text.char_indices() {
        if ch.is_ascii_digit() || ch == '.' {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(begin) = start {
            return text[begin..index].parse::<f64>().ok();
        }
    }
    start.and_then(|begin| text[begin..].parse::<f64>().ok())
}

/// Frame area from `identify -format "%w %h"` output (the
/// standalone's method; the `%[fx:w*h]` form prints large
/// areas in scientific notation and does not parse).
fn parse_frame_pixels(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let w = parts.next()?.parse::<u64>().ok()?;
    let h = parts.next()?.parse::<u64>().ok()?;
    Some(w * h)
}

/// The verify PASS band (C-12-RECORD §11.2, measured on MCQ):
/// title AE at most 0.1% of pixels and first-map AE at most
/// 0.5%, minima over the capture pairs — the band separates a
/// same-screen pair (<= 0.25% measured, including the
/// inter-build sub-pixel text delta) from a different screen
/// (42% measured) by two orders of magnitude on both sides.
fn verify_passes(title_ae_min: f64, map_ae_min: f64, pixels: u64) -> bool {
    pixels > 0 && title_ae_min <= 0.001 * pixels as f64 && map_ae_min <= 0.005 * pixels as f64
}

/// The transcode's deterministic audit sample: stride
/// `max(1, n / max(1, k))`, every stride-th entry from zero,
/// capped at k — the standalone's selection exactly.
fn audit_sample_indices(total_ok: usize, sample_audit: usize) -> Vec<usize> {
    if total_ok == 0 || sample_audit == 0 {
        return Vec::new();
    }
    let stride = (total_ok / sample_audit.max(1)).max(1);
    (0..total_ok).step_by(stride).take(sample_audit).collect()
}

/// Recursively copy a tree, preserving permissions and
/// symlinks (the standalone's `cp -a`), returning the number
/// of regular files copied.
fn copy_tree(source: &Path, destination: &Path) -> Result<u64> {
    let mut count = 0_u64;
    copy_tree_into(source, destination, &mut count)?;
    Ok(count)
}

fn copy_tree_into(source: &Path, destination: &Path, count: &mut u64) -> Result<()> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|e| io_failed(&format!("cannot stat {}", source.display()), e))?;
    let kind = metadata.file_type();
    if kind.is_symlink() {
        let target = fs::read_link(source)
            .map_err(|e| io_failed(&format!("cannot read link {}", source.display()), e))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, destination)
            .map_err(|e| io_failed(&format!("cannot link {}", destination.display()), e))?;
        #[cfg(not(unix))]
        fs::copy(source, destination)
            .map_err(|e| io_failed(&format!("cannot copy {}", source.display()), e))?;
        return Ok(());
    }
    if kind.is_dir() {
        fs::create_dir_all(destination)
            .map_err(|e| io_failed(&format!("cannot create {}", destination.display()), e))?;
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(source)
            .map_err(|e| io_failed(&format!("cannot list {}", source.display()), e))?
        {
            entries.push(
                entry
                    .map_err(|e| io_failed("cannot read directory entry", e))?
                    .path(),
            );
        }
        entries.sort();
        for entry in entries {
            let name = entry
                .file_name()
                .ok_or_else(|| invalid(format!("path {} has no file name", entry.display())))?;
            copy_tree_into(&entry, &destination.join(name), count)?;
        }
        return Ok(());
    }
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| io_failed(&format!("cannot create {}", parent.display()), e))?;
    }
    fs::copy(source, destination)
        .map_err(|e| io_failed(&format!("cannot copy {}", source.display()), e))?;
    *count += 1;
    Ok(())
}

/// Sorted recursive collection of files under `root` whose
/// name ends with `suffix` (the transcode's sorted walk; the
/// wrap's `.rpgmvm` collection). Bounded by MV_FILES_MAX.
fn collect_files(root: &Path, suffix: &str) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    collect_files_into(root, suffix, &mut found)?;
    found.sort();
    if found.len() > MV_FILES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "{} files under {} exceed the MV file bound {MV_FILES_MAX}",
                found.len(),
                root.display()
            ),
        ));
    }
    Ok(found)
}

fn collect_files_into(root: &Path, suffix: &str, found: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(root).map_err(|e| io_failed(&format!("cannot list {}", root.display()), e))?
    {
        entries.push(
            entry
                .map_err(|e| io_failed("cannot read directory entry", e))?
                .path(),
        );
    }
    entries.sort();
    for entry in entries {
        let metadata = fs::symlink_metadata(&entry)
            .map_err(|e| io_failed(&format!("cannot stat {}", entry.display()), e))?;
        if metadata.is_dir() {
            collect_files_into(&entry, suffix, found)?;
        } else if metadata.is_file()
            && entry
                .file_name()
                .map(|name| name.to_string_lossy().ends_with(suffix))
                .unwrap_or(false)
        {
            found.push(entry);
        }
    }
    Ok(())
}

/// Read a file with a byte bound, the MV lanes' discipline.
fn read_bounded(path: &Path, bound: u64, context: &str) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path)
        .map_err(|e| io_failed(&format!("cannot stat {context} {}", path.display()), e))?;
    if metadata.len() > bound {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "{context} {} is {} bytes, over the bound {bound}",
                path.display(),
                metadata.len()
            ),
        ));
    }
    fs::read(path).map_err(|e| io_failed(&format!("cannot read {context}"), e))
}

/// Retain one conversion document as proof, godot-style:
/// retention failure is an envelope unknown, never a failed
/// conversion.
fn retain_document(
    config: &Config,
    subject_sha256: &str,
    export_name: &str,
    document: &Value,
    evidence: &mut Evidence,
) {
    match proof::retain_export(config, subject_sha256, export_name, document) {
        Ok(digest) => {
            evidence.add_finding(Finding::new(
                "retention",
                Confidence::Observed,
                json!({"export": export_name, "export_digest": digest}),
            ));
        }
        Err(error) => {
            evidence.add_unknown(
                "retention",
                format!(
                    "retention failed ({}); the conversion facts stand, but no proof can bind this run",
                    error.message
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------
// convert_mv_desktop
// ---------------------------------------------------------------------

/// Refuse anything that is not an MV `www/`-layout payload
/// (the standalone's exit-3 refusal, named for the MZ
/// remainder in C-12-RECORD §11).
fn require_mv_layout(payload: &Path) -> Result<()> {
    if payload.join("www").is_dir() && payload.join("package.json").is_file() {
        return Ok(());
    }
    Err(unsupported(format!(
        "REFUSED: {} is not an MV www-layout payload (needs www/ + root package.json). \
         Root-layout MZ holdings are out of scope for this tool (named remainder, C-12-RECORD §11)",
        payload.display()
    )))
}

/// The desktop conversion: pinned NW.js runtime of the
/// holding's own generation, payload copied in, the cure-set
/// applied to the copies, `build-manifest.json` written —
/// `mv-desktop-convert.sh`, step for step.
pub fn convert_mv_desktop(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let started = Instant::now();
    let t0 = epoch_s();
    let holding = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    require_mv_layout(&holding)?;
    fs::create_dir_all(&out).map_err(|e| io_failed("cannot create output directory", e))?;

    // 1. Runtime version determination (the holding's own
    //    libnw.so, or the caller's override).
    let nw_version = match optional_str(args, "nw_version") {
        Some(version) => version.to_string(),
        None => {
            let libnw = holding.join("lib").join("libnw.so");
            if libnw.is_file() {
                nw_version_from_libnw(&libnw)?.unwrap_or_default()
            } else {
                String::new()
            }
        }
    };
    if nw_version.is_empty() {
        return Err(unsupported(
            "REFUSED: could not determine the holding's NW.js version from lib/libnw.so; \
             pass nw_version"
                .to_string(),
        ));
    }

    // 2. Pinned runtime, cached (the standalone's cache,
    //    confined: the caller's cache_dir, or a sibling of the
    //    output directory under the same target root).
    let cache = match optional_str(args, "cache_dir") {
        Some(dir) => paths::validate_output_dir(config, Path::new(dir))?,
        None => out
            .parent()
            .ok_or_else(|| invalid("output_dir has no parent for the runtime cache".to_string()))?
            .join("mv-convert-cache"),
    };
    fs::create_dir_all(&cache).map_err(|e| io_failed("cannot create runtime cache", e))?;
    let tarball = cache.join(format!("nwjs-v{nw_version}-linux-x64.tar.gz"));
    if !tarball.is_file() {
        let tmp = cache.join(format!("nwjs-v{nw_version}-linux-x64.tar.gz.tmp"));
        run_step(
            "runtime fetch",
            "curl",
            &[
                "-fL".to_string(),
                "--retry".to_string(),
                "3".to_string(),
                "-o".to_string(),
                tmp.display().to_string(),
                format!("https://dl.nwjs.io/v{nw_version}/nwjs-v{nw_version}-linux-x64.tar.gz"),
            ],
            None,
            &[],
            Duration::from_secs(900),
        )?;
        fs::rename(&tmp, &tarball).map_err(|e| io_failed("cannot store runtime tarball", e))?;
    }
    let tarball_sha = sha256_file(&tarball)?;

    let runtime = out.join("runtime");
    if runtime.exists() {
        fs::remove_dir_all(&runtime)
            .map_err(|e| io_failed("cannot clear the previous runtime tree", e))?;
    }
    fs::create_dir_all(&runtime).map_err(|e| io_failed("cannot create runtime tree", e))?;
    run_step(
        "runtime extract",
        "tar",
        &[
            "-xzf".to_string(),
            tarball.display().to_string(),
            "-C".to_string(),
            runtime.display().to_string(),
            "--strip-components=1".to_string(),
        ],
        None,
        &[],
        Duration::from_secs(300),
    )?;

    // 3. Payload copy.
    let app = runtime.join("app");
    fs::create_dir_all(&app).map_err(|e| io_failed("cannot create app tree", e))?;
    let mut payload_files = 0_u64;
    copy_tree_into(
        &holding.join("package.json"),
        &app.join("package.json"),
        &mut payload_files,
    )?;
    copy_tree_into(&holding.join("www"), &app.join("www"), &mut payload_files)?;

    // 4. Cure-set (copies only).
    let mut cures: Vec<String> = Vec::new();
    let nw_binary = runtime.join("nw");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(&nw_binary)
            .map_err(|e| io_failed("cannot stat the runtime nw binary", e))?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(permissions.mode() | 0o111);
        fs::set_permissions(&nw_binary, permissions)
            .map_err(|e| io_failed("cannot restore the nw exec bit", e))?;
    }
    cures.push("exec-bit:nw".to_string());
    let libnode = runtime.join("lib").join("libnode.so");
    if libnode.is_file() && clear_gnustack_x(&libnode).is_ok() {
        cures.push("gnustack:lib/libnode.so".to_string());
    }

    // 5. Manifest.
    let t1 = epoch_s();
    let manifest = json!({
        "tool": "convert_mv_desktop",
        "tool_version": env!("CARGO_PKG_VERSION"),
        "holding": holding.display().to_string(),
        "nw_version": nw_version,
        "runtime_tarball": tarball.display().to_string(),
        "runtime_tarball_sha256": tarball_sha,
        "payload_files_copied": payload_files,
        "cures_applied": cures.join(" "),
        "started_epoch": t0,
        "finished_epoch": t1,
        "elapsed_s": started.elapsed().as_secs(),
    });
    write_atomic(
        &out.join("build-manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;

    let subject = subject_for_file(&holding.join("package.json"))?;
    let subject_sha = subject.sha256.clone();
    let mut evidence = Evidence::new("convert_mv_desktop", "rpgmaker");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "mv_desktop_convert",
        Confidence::Observed,
        json!({
            "nw_version": nw_version,
            "runtime_tarball_sha256": tarball_sha,
            "payload_files_copied": payload_files,
            "cures_applied": cures,
            "runtime_dir": runtime.display().to_string(),
            "app_dir": app.display().to_string(),
            "elapsed_s": started.elapsed().as_secs(),
        }),
    ));
    retain_document(
        config,
        &subject_sha,
        "mv_desktop_convert",
        &manifest,
        &mut evidence,
    );
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// verify_mv_desktop
// ---------------------------------------------------------------------

/// One `compare` invocation: (AE, RMSE) at 5% fuzz for AE,
/// the standalone's metric pair. `compare` exits non-zero
/// when the images differ at all, so the outcome is judged
/// from its stderr text, never its exit code.
fn compare_pair(first: &Path, second: &Path, env: &[(String, String)]) -> (f64, f64) {
    let ae = run_child(
        "compare",
        &[
            "-metric".to_string(),
            "AE".to_string(),
            "-fuzz".to_string(),
            "5%".to_string(),
            first.display().to_string(),
            second.display().to_string(),
            "null:".to_string(),
        ],
        None,
        env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(120),
    );
    let rmse = run_child(
        "compare",
        &[
            "-metric".to_string(),
            "RMSE".to_string(),
            first.display().to_string(),
            second.display().to_string(),
            "null:".to_string(),
        ],
        None,
        env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(120),
    );
    let ae_text = ae
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .unwrap_or_default();
    let rmse_text = rmse
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .unwrap_or_default();
    (
        first_float(&ae_text).unwrap_or(-1.0),
        first_float(&rmse_text).unwrap_or(-1.0),
    )
}

fn xdotool(args: &[String], env: &[(String, String)]) -> Option<String> {
    let outcome = run_child(
        "xdotool",
        args,
        None,
        env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(30),
    )
    .ok()?;
    if outcome.exit_code != Some(0) {
        return None;
    }
    Some(String::from_utf8_lossy(&outcome.stdout).into_owned())
}

/// The verify leg's window focus: the last window matching
/// the title pattern (or the `nw` class), activated — the
/// standalone's `focus_game`.
fn focus_game(title_pattern: &str, env: &[(String, String)]) {
    let found = xdotool(
        &[
            "search".to_string(),
            "--name".to_string(),
            title_pattern.to_string(),
        ],
        env,
    )
    .filter(|text| !text.trim().is_empty())
    .or_else(|| {
        xdotool(
            &[
                "search".to_string(),
                "--class".to_string(),
                "nw".to_string(),
            ],
            env,
        )
    });
    if let Some(text) = found
        && let Some(wid) = text.lines().last().map(str::trim).filter(|l| !l.is_empty())
    {
        let _ = xdotool(
            &[
                "windowactivate".to_string(),
                "--sync".to_string(),
                wid.to_string(),
            ],
            env,
        );
        let _ = xdotool(
            &[
                "windowfocus".to_string(),
                "--sync".to_string(),
                wid.to_string(),
            ],
            env,
        );
    }
}

fn shot(out_shots: &Path, name: &str, env: &[(String, String)], logs: &Path) {
    if let Ok(outcome) = run_child(
        "import",
        &[
            "-window".to_string(),
            "root".to_string(),
            out_shots.join(name).display().to_string(),
        ],
        None,
        env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(60),
    ) {
        let _ = write_child_log(&logs.join("import.log"), &outcome);
    }
}

/// One build's screenshot choreography, the standalone's
/// `run_and_shoot`: title (twice), click New Game, first map
/// (Return + settle, twice). Both hazard cures are carried:
/// the mouse click (the vendor build intermittently ignores
/// synthetic Return) and the dual captures (animated screens
/// differ by frame phase even between runs of one build).
#[allow(clippy::too_many_arguments)]
fn run_and_shoot(
    nw_binary: &Path,
    app_dir: &Path,
    prefix: &str,
    title_pattern: &str,
    newgame_x: i64,
    newgame_y: i64,
    shots_dir: &Path,
    logs: &Path,
    env: &[(String, String)],
) -> Result<()> {
    let mut daemon = Daemon::spawn(
        nw_binary,
        &[
            app_dir.display().to_string(),
            "--mute-audio".to_string(),
            "--no-sandbox".to_string(),
        ],
        None,
        env,
        &logs.join(format!("{prefix}-run.log")),
    )?;
    sleep_s(25);
    focus_game(title_pattern, env);
    shot(shots_dir, &format!("{prefix}-title.png"), env, logs);
    sleep_s(3);
    shot(shots_dir, &format!("{prefix}-titleb.png"), env, logs);
    focus_game(title_pattern, env);
    let _ = xdotool(
        &[
            "mousemove".to_string(),
            newgame_x.to_string(),
            newgame_y.to_string(),
            "click".to_string(),
            "1".to_string(),
        ],
        env,
    );
    sleep_s(15);
    shot(shots_dir, &format!("{prefix}-firstmap.png"), env, logs);
    focus_game(title_pattern, env);
    let _ = xdotool(&["key".to_string(), "Return".to_string()], env);
    sleep_s(15);
    shot(shots_dir, &format!("{prefix}-firstmap2.png"), env, logs);
    sleep_s(3);
    shot(shots_dir, &format!("{prefix}-firstmap2b.png"), env, logs);
    daemon.stop();
    sleep_s(2);
    pkill_pattern(&format!(
        "{} {} --mute-audio",
        nw_binary.display(),
        app_dir.display()
    ));
    sleep_s(1);
    Ok(())
}

/// The desktop verification: vendor build (scratch copy,
/// cures on the copy) vs converted build under Xvfb, muted;
/// title + first-map pairs compared at the §11.2 PASS band.
/// A FAIL is a typed error after the report is written and
/// retained — the standalone's non-zero exit, in rung form.
pub fn verify_mv_desktop(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let started = Instant::now();
    let holding = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let build = paths::validate_target(config, Path::new(require_str(args, "build_dir")?))?;
    let app = paths::validate_target(config, Path::new(require_str(args, "app_dir")?))?;
    let out = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let display = optional_str(args, "display").unwrap_or(":98").to_string();
    let newgame_x = args.get("newgame_x").and_then(Value::as_i64).unwrap_or(640);
    let newgame_y = args.get("newgame_y").and_then(Value::as_i64).unwrap_or(463);
    let shots_dir = out.join("shots");
    let logs = out.join("logs");
    fs::create_dir_all(&shots_dir).map_err(|e| io_failed("cannot create shots directory", e))?;
    fs::create_dir_all(&logs).map_err(|e| io_failed("cannot create logs directory", e))?;

    // Vendor scratch copy (cures on the copy only).
    let vendor = out.join("vendor-scratch");
    if vendor.exists() {
        fs::remove_dir_all(&vendor)
            .map_err(|e| io_failed("cannot clear the previous vendor scratch", e))?;
    }
    copy_tree(&holding, &vendor)?;
    let vendor_nw = vendor.join("nw");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(&vendor_nw) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(permissions.mode() | 0o111);
            let _ = fs::set_permissions(&vendor_nw, permissions);
        }
    }
    let vendor_libnode = vendor.join("lib").join("libnode.so");
    if vendor_libnode.is_file() {
        let note = match clear_gnustack_x(&vendor_libnode) {
            Ok(GnustackOutcome::Cleared { from, to }) => {
                format!(
                    "{}: PT_GNU_STACK flags {from} -> {to} (X cleared)",
                    vendor_libnode.display()
                )
            }
            Ok(GnustackOutcome::AlreadyClear(flags)) => {
                format!(
                    "{}: PT_GNU_STACK flags already {flags} (no X) — no-op",
                    vendor_libnode.display()
                )
            }
            Err(error) => format!("{}: {}", vendor_libnode.display(), error.message),
        };
        let _ = write_atomic(&logs.join("cures.log"), note.as_bytes());
    }

    // Xvfb, muted.
    let env: Vec<(String, String)> = vec![
        ("DISPLAY".to_string(), display.clone()),
        ("SDL_AUDIODRIVER".to_string(), "dummy".to_string()),
        ("PULSE_SINK".to_string(), "null_sink".to_string()),
    ];
    pkill_pattern(&format!("Xvfb {display}"));
    sleep_s(1);
    let mut xvfb = Daemon::spawn(
        Path::new("Xvfb"),
        &[
            display.clone(),
            "-screen".to_string(),
            "0".to_string(),
            "1280x800x24".to_string(),
        ],
        None,
        &[],
        &logs.join("xvfb.log"),
    )?;
    sleep_s(2);

    // The window-title pattern from the app manifest (the
    // standalone's 20-character cut), fallback `nw`.
    let manifest_text = fs::read_to_string(app.join("package.json")).unwrap_or_default();
    let manifest_json: Value = serde_json::from_str(&manifest_text).unwrap_or(Value::Null);
    let title_pattern = manifest_json
        .get("window")
        .and_then(|w| w.get("title"))
        .and_then(Value::as_str)
        .or_else(|| manifest_json.get("name").and_then(Value::as_str))
        .unwrap_or("")
        .chars()
        .take(20)
        .collect::<String>();
    let title_pattern = if title_pattern.is_empty() {
        "nw".to_string()
    } else {
        title_pattern
    };

    let shoot_result = run_and_shoot(
        &vendor_nw,
        &vendor,
        "vendor-linux",
        &title_pattern,
        newgame_x,
        newgame_y,
        &shots_dir,
        &logs,
        &env,
    )
    .and_then(|()| {
        run_and_shoot(
            &build.join("nw"),
            &app,
            "probe-linux",
            &title_pattern,
            newgame_x,
            newgame_y,
            &shots_dir,
            &logs,
            &env,
        )
    });
    xvfb.stop();
    pkill_pattern(&format!("Xvfb {display}"));
    shoot_result?;

    // Comparison: minima over the cross pairs, primary pair
    // and self-consistency reported alongside (the standalone's
    // exact accounting).
    let pair = |a: &str, b: &str| compare_pair(&shots_dir.join(a), &shots_dir.join(b), &env);
    let (title_ae_primary, _) = pair("vendor-linux-title.png", "probe-linux-title.png");
    let mut title_ae = f64::INFINITY;
    let mut title_rmse_at_min = 0.0_f64;
    for v in ["vendor-linux-title.png", "vendor-linux-titleb.png"] {
        for p in ["probe-linux-title.png", "probe-linux-titleb.png"] {
            let (ae, rmse) = pair(v, p);
            if ae < title_ae {
                title_ae = ae;
                title_rmse_at_min = rmse;
            }
        }
    }
    let (map_ae_primary, _) = pair("vendor-linux-firstmap2.png", "probe-linux-firstmap2.png");
    let mut map_ae = f64::INFINITY;
    let mut map_rmse_at_min = 0.0_f64;
    for v in ["vendor-linux-firstmap2.png", "vendor-linux-firstmap2b.png"] {
        for p in ["probe-linux-firstmap2.png", "probe-linux-firstmap2b.png"] {
            let (ae, rmse) = pair(v, p);
            if ae < map_ae {
                map_ae = ae;
                map_rmse_at_min = rmse;
            }
        }
    }
    let (vendor_self_ae, _) = pair("vendor-linux-firstmap2.png", "vendor-linux-firstmap2b.png");
    let (probe_self_ae, _) = pair("probe-linux-firstmap2.png", "probe-linux-firstmap2b.png");
    let pixels = run_child(
        "identify",
        &[
            "-format".to_string(),
            "%w %h".to_string(),
            shots_dir
                .join("vendor-linux-title.png")
                .display()
                .to_string(),
        ],
        None,
        &env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(60),
    )
    .ok()
    .and_then(|o| {
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        parse_frame_pixels(&text)
    })
    .unwrap_or(0);
    let pass = verify_passes(title_ae, map_ae, pixels);

    let report = json!({
        "tool": "verify_mv_desktop",
        "title_ae_fuzz5_primary_pair": title_ae_primary,
        "title_ae_fuzz5_min_over_pairs": title_ae,
        "title_rmse_at_min": title_rmse_at_min,
        "firstmap2_ae_fuzz5_primary_pair": map_ae_primary,
        "firstmap2_ae_fuzz5_min_over_pairs": map_ae,
        "firstmap2_rmse_at_min": map_rmse_at_min,
        "firstmap2_self_ae_vendor": vendor_self_ae,
        "firstmap2_self_ae_probe": probe_self_ae,
        "pixels_per_frame": pixels,
        "pass": pass,
        "elapsed_s": started.elapsed().as_secs(),
    });
    write_atomic(
        &out.join("verify-report.json"),
        serde_json::to_string_pretty(&report)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    let subject = subject_for_file(&holding.join("package.json"))?;
    let subject_sha = subject.sha256.clone();
    let mut evidence = Evidence::new("verify_mv_desktop", "rpgmaker");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "mv_desktop_verify",
        Confidence::Observed,
        json!({
            "title_ae_fuzz5_min_over_pairs": title_ae,
            "firstmap2_ae_fuzz5_min_over_pairs": map_ae,
            "pixels_per_frame": pixels,
            "pass": pass,
            "elapsed_s": started.elapsed().as_secs(),
        }),
    ));
    retain_document(
        config,
        &subject_sha,
        "mv_desktop_verify",
        &report,
        &mut evidence,
    );
    if !pass {
        return Err(mismatch(format!(
            "VERIFY FAIL: title AE {title_ae} and firstmap AE {map_ae} over {pixels} px \
             exceed the PASS band (title <= 0.1%, firstmap <= 0.5%); report at {}",
            out.join("verify-report.json").display()
        )));
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// transcode_mv_audio
// ---------------------------------------------------------------------

/// One ffprobe duration read (the standalone's `duration`).
fn media_duration(path: &Path) -> Result<f64> {
    let outcome = run_step(
        "ffprobe",
        "ffprobe",
        &[
            "-v".to_string(),
            "error".to_string(),
            "-show_entries".to_string(),
            "format=duration".to_string(),
            "-of".to_string(),
            "json".to_string(),
            path.display().to_string(),
        ],
        None,
        &[],
        Duration::from_secs(60),
    )?;
    let text = String::from_utf8_lossy(&outcome.stdout);
    let parsed: Value = serde_json::from_str(&text).map_err(|e| {
        mismatch(format!(
            "ffprobe output for {} is not JSON: {e}",
            path.display()
        ))
    })?;
    parsed
        .get("format")
        .and_then(|f| f.get("duration"))
        .and_then(|d| d.as_str())
        .and_then(|d| d.parse::<f64>().ok())
        .ok_or_else(|| {
            mismatch(format!(
                "ffprobe reported no duration for {}",
                path.display()
            ))
        })
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// The Android audio pipeline (`mv-audio-transcode.py`): for
/// every `audio/**/*.rpgmvo`, decrypt with the holding's own
/// key, verify the OGG magic, transcode to M4A/AAC with
/// ffmpeg, re-encrypt to `.rpgmvm`; per-file hashes and
/// durations in `transcode-manifest.json`; the sampled audit
/// (round-trip byte-identity + duration drift <= 0.15 s) must
/// pass and every file must transcode, or the tool fails
/// after writing the manifest — the standalone's exit
/// contract. The key is never recorded.
pub fn transcode_mv_audio(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let started = Instant::now();
    let www = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let bitrate = optional_str(args, "bitrate").unwrap_or("128k").to_string();
    let sample_audit = args
        .get("sample_audit")
        .and_then(Value::as_u64)
        .unwrap_or(12) as usize;

    let system_path = www.join("data").join("System.json");
    let system_bytes = read_bounded(&system_path, MV_SYSTEM_JSON_BYTES_MAX, "System.json")?;
    let system: Value = serde_json::from_slice(&system_bytes)
        .map_err(|e| mismatch(format!("System.json is not valid JSON: {e}")))?;
    if system.get("hasEncryptedAudio").and_then(Value::as_bool) != Some(true) {
        return Err(unsupported(
            "REFUSED: System.json does not declare encrypted audio; \
             this pipeline is for encrypted trees only"
                .to_string(),
        ));
    }
    let key_hex = system
        .get("encryptionKey")
        .and_then(Value::as_str)
        .ok_or_else(|| unsupported("System.json carries no encryptionKey".to_string()))?;
    let key = mv_key_from_hex(key_hex).ok_or_else(|| {
        unsupported("System.json encryptionKey is not 32 hex characters".to_string())
    })?;

    let audio_root = www.join("audio");
    let sources = collect_files(&audio_root, ".rpgmvo")?;
    let mut entries: Vec<Value> = Vec::new();
    let mut failures: Vec<Value> = Vec::new();
    for source in &sources {
        let rel = source
            .strip_prefix(&audio_root)
            .map_err(|_| {
                invalid(format!(
                    "source {} escaped the audio root",
                    source.display()
                ))
            })?
            .to_path_buf();
        let stem = rel.with_extension("");
        let ogg_path = out.join("ogg").join(&stem).with_extension("ogg");
        let m4a_path = out.join("m4a").join(&stem).with_extension("m4a");
        let rpg_path = out.join("rpgmvm").join(&stem).with_extension("rpgmvm");
        let cue = rel.display().to_string();
        let attempt = |source: &Path,
                       ogg_path: &Path,
                       m4a_path: &Path,
                       rpg_path: &Path,
                       bitrate: &str,
                       key: &[u8; 16]|
         -> Result<Value> {
            let encrypted = read_bounded(source, MV_FILE_BYTES_MAX, "audio cue")?;
            if encrypted.len() < MV_FAKE_HEADER.len() || encrypted[..16] != MV_FAKE_HEADER {
                return Err(mismatch("bad RPGMV header signature".to_string()));
            }
            let ogg = mv_decrypt(&encrypted, key)
                .ok_or_else(|| mismatch("bad RPGMV header signature".to_string()))?;
            if !ogg.starts_with(b"OggS") {
                return Err(mismatch("decrypted bytes lack OggS magic".to_string()));
            }
            if let Some(parent) = ogg_path.parent() {
                fs::create_dir_all(parent).map_err(|e| io_failed("cannot create ogg tree", e))?;
            }
            write_atomic(ogg_path, &ogg)?;
            if let Some(parent) = m4a_path.parent() {
                fs::create_dir_all(parent).map_err(|e| io_failed("cannot create m4a tree", e))?;
            }
            run_step(
                "ffmpeg transcode",
                "ffmpeg",
                &[
                    "-y".to_string(),
                    "-v".to_string(),
                    "error".to_string(),
                    "-i".to_string(),
                    ogg_path.display().to_string(),
                    "-c:a".to_string(),
                    "aac".to_string(),
                    "-b:a".to_string(),
                    bitrate.to_string(),
                    "-movflags".to_string(),
                    "+faststart".to_string(),
                    m4a_path.display().to_string(),
                ],
                None,
                &[],
                Duration::from_secs(300),
            )?;
            let m4a = read_bounded(m4a_path, MV_FILE_BYTES_MAX, "transcoded cue")?;
            if let Some(parent) = rpg_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| io_failed("cannot create rpgmvm tree", e))?;
            }
            let rpg = mv_encrypt(&m4a, key);
            write_atomic(rpg_path, &rpg)?;
            Ok(json!({
                "cue": cue,
                "rpgmvo_sha256": sha256_hex(&encrypted),
                "ogg_sha256": sha256_hex(&ogg),
                "m4a_sha256": sha256_hex(&m4a),
                "rpgmvm_sha256": sha256_hex(&rpg),
                "ogg_duration_s": round3(media_duration(ogg_path)?),
                "m4a_duration_s": round3(media_duration(m4a_path)?),
                "status": "ok",
            }))
        };
        match attempt(source, &ogg_path, &m4a_path, &rpg_path, &bitrate, &key) {
            Ok(entry) => entries.push(entry),
            Err(error) => {
                failures.push(json!({"cue": cue, "error": error.message}));
                entries.push(json!({"cue": cue, "status": format!("FAILED: {}", error.message)}));
            }
        }
    }
    let ok_entries: Vec<&Value> = entries
        .iter()
        .filter(|e| e.get("status").and_then(Value::as_str) == Some("ok"))
        .collect();

    // Sampled audit: round-trip byte-identity + duration
    // agreement, over the deterministic stride sample.
    let mut audit_failures: Vec<String> = Vec::new();
    let mut roundtrip_ok = 0_u64;
    let mut duration_ok = 0_u64;
    let sample = audit_sample_indices(ok_entries.len(), sample_audit);
    for index in &sample {
        let entry = ok_entries[*index];
        let cue = entry.get("cue").and_then(Value::as_str).unwrap_or("");
        let stem = Path::new(cue).with_extension("");
        let m4a = read_bounded(
            &out.join("m4a").join(&stem).with_extension("m4a"),
            MV_FILE_BYTES_MAX,
            "audit cue",
        )?;
        let rpg = read_bounded(
            &out.join("rpgmvm").join(&stem).with_extension("rpgmvm"),
            MV_FILE_BYTES_MAX,
            "audit cue",
        )?;
        match mv_decrypt(&rpg, &key) {
            Some(back) if back == m4a => roundtrip_ok += 1,
            _ => audit_failures.push(format!("{cue}: round-trip mismatch")),
        }
        let ogg_duration = entry
            .get("ogg_duration_s")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let m4a_duration = entry
            .get("m4a_duration_s")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        if (ogg_duration - m4a_duration).abs() <= 0.15 {
            duration_ok += 1;
        } else {
            audit_failures.push(format!(
                "{cue}: duration drift {ogg_duration} vs {m4a_duration}"
            ));
        }
    }
    let audit = json!({
        "sampled": sample.len(),
        "roundtrip_ok": roundtrip_ok,
        "duration_ok": duration_ok,
        "failures": audit_failures,
    });

    let manifest = json!({
        "tool": "transcode_mv_audio",
        "source_www": www.display().to_string(),
        "total_rpgmvo": sources.len(),
        "transcoded_ok": ok_entries.len(),
        "failed": failures,
        "bitrate": bitrate,
        "audit": audit,
        "elapsed_s": round3(started.elapsed().as_secs_f64()),
        "entries": entries,
    });
    fs::create_dir_all(&out).map_err(|e| io_failed("cannot create output directory", e))?;
    write_atomic(
        &out.join("transcode-manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;

    let subject = subject_for_file(&system_path)?;
    let subject_sha = subject.sha256.clone();
    let mut evidence = Evidence::new("transcode_mv_audio", "rpgmaker");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "mv_audio_transcode",
        Confidence::Observed,
        json!({
            "total_rpgmvo": sources.len(),
            "transcoded_ok": ok_entries.len(),
            "audit_sampled": sample.len(),
            "audit_roundtrip_ok": roundtrip_ok,
            "audit_duration_ok": duration_ok,
            "elapsed_s": round3(started.elapsed().as_secs_f64()),
        }),
    ));
    if !failures.is_empty() {
        evidence.add_unknown(
            "cue transcodes",
            format!(
                "{} of {} cues failed to transcode; each is named in transcode-manifest.json",
                failures.len(),
                sources.len()
            ),
        );
    }
    retain_document(
        config,
        &subject_sha,
        "mv_audio_transcode",
        &manifest,
        &mut evidence,
    );
    if ok_entries.len() != sources.len() || !audit_failures.is_empty() {
        return Err(mismatch(format!(
            "TRANSCODE INCOMPLETE: {}/{} cues transcoded, audit failures: {}; manifest at {}",
            ok_entries.len(),
            sources.len(),
            audit_failures.len(),
            out.join("transcode-manifest.json").display()
        )));
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// convert_mv_android
// ---------------------------------------------------------------------

const ANDROID_SDK_ROOT: &str = "/opt/android-sdk";
const JAVA_HOME: &str = "/usr/lib/jvm/java-17-openjdk";
const AVD_NAME: &str = "c12convert";
const EMULATOR_SERIAL: &str = "emulator-5556";

/// The Android conversion (`mv-android-convert.sh`): Cordova
/// wrap with the transformed audio tree, debug APK, seat-
/// confined AVD boot to the first screen, logcat swept for
/// audio failures. The gate fails loudly — typed error — if
/// the app is not foreground at either checkpoint: launcher
/// screenshots are not a pass.
pub fn convert_mv_android(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let started = Instant::now();
    let holding = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let seat = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let rpgmvm_dir = paths::validate_target(config, Path::new(require_str(args, "rpgmvm_dir")?))?;
    let appid = optional_str(args, "appid")
        .unwrap_or("ai.qompass.c12convert")
        .to_string();
    if !holding.join("www").is_dir() {
        return Err(unsupported(format!(
            "REFUSED: no www/ under {}",
            holding.display()
        )));
    }
    if !rpgmvm_dir.is_dir() {
        return Err(unsupported(format!(
            "REFUSED: no rpgmvm tree at {} (run transcode_mv_audio first)",
            rpgmvm_dir.display()
        )));
    }
    let work = seat.join("work");
    let logs = seat.join("logs");
    let shots = seat.join("shots");
    let avd_home = seat.join("avd-home");
    for dir in [&work, &logs, &shots, &avd_home] {
        fs::create_dir_all(dir).map_err(|e| io_failed("cannot create seat directory", e))?;
    }

    // Environment: the seat Gradle cure leads PATH when a
    // real distribution is present (primo's system gradle is
    // a broken shim — C-12-RECORD §10.4).
    let gradle_dist = match optional_str(args, "gradle_dist") {
        Some(dir) => Some(paths::validate_target(config, Path::new(dir))?),
        None => match std::env::var("MV_GRADLE_DIST") {
            Ok(dir) => Some(PathBuf::from(dir)),
            Err(_) => Some(seat.join("gradle-dist")),
        },
    };
    let inherited_path = std::env::var("PATH").unwrap_or_default();
    let mut path_parts: Vec<String> = Vec::new();
    if let Some(dist) = &gradle_dist
        && dist.join("bin").join("gradle").is_file()
    {
        path_parts.push(dist.join("bin").display().to_string());
    }
    path_parts.push(format!("{JAVA_HOME}/bin"));
    path_parts.push(format!("{ANDROID_SDK_ROOT}/platform-tools"));
    path_parts.push(format!("{ANDROID_SDK_ROOT}/emulator"));
    path_parts.push(format!("{ANDROID_SDK_ROOT}/cmdline-tools/latest/bin"));
    path_parts.push(inherited_path);
    let env: Vec<(String, String)> = vec![
        ("ANDROID_SDK_ROOT".to_string(), ANDROID_SDK_ROOT.to_string()),
        ("ANDROID_HOME".to_string(), ANDROID_SDK_ROOT.to_string()),
        ("JAVA_HOME".to_string(), JAVA_HOME.to_string()),
        (
            "ANDROID_AVD_HOME".to_string(),
            avd_home.display().to_string(),
        ),
        ("PATH".to_string(), path_parts.join(":")),
    ];
    let gradle_check = run_child(
        "gradle",
        &["--version".to_string()],
        None,
        &env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(120),
    )?;
    let gradle_text = String::from_utf8_lossy(&gradle_check.stdout).into_owned()
        + &String::from_utf8_lossy(&gradle_check.stderr);
    if gradle_check.exit_code != Some(0) || !gradle_text.contains("Gradle") {
        return Err(unsupported(
            "REFUSED: no working gradle (system shim is broken; supply gradle_dist)".to_string(),
        ));
    }

    // AVD (seat-confined), created once.
    if !avd_home.join(format!("{AVD_NAME}.avd")).is_dir() {
        let outcome = run_child(
            "avdmanager",
            &[
                "create".to_string(),
                "avd".to_string(),
                "-n".to_string(),
                AVD_NAME.to_string(),
                "-k".to_string(),
                "system-images;android-34;google_apis_playstore;x86_64".to_string(),
                "-d".to_string(),
                "pixel_5".to_string(),
                "--force".to_string(),
            ],
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(300),
        )?;
        write_child_log(&logs.join("avdmanager.log"), &outcome)?;
        if outcome.exit_code != Some(0) {
            return Err(target_unavailable(
                "AVD CREATE FAILED; see logs/avdmanager.log".to_string(),
            ));
        }
    }

    // Cordova project + transformed www.
    let app = work.join("app");
    if !app.is_dir() {
        let outcome = run_child(
            "cordova",
            &[
                "create".to_string(),
                "app".to_string(),
                appid.clone(),
                "MVConvert".to_string(),
            ],
            Some(&work),
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(300),
        )?;
        write_child_log(&logs.join("cordova-create.log"), &outcome)?;
        if outcome.exit_code != Some(0) {
            return Err(target_unavailable(
                "CORDOVA CREATE FAILED; see logs/cordova-create.log".to_string(),
            ));
        }
    }
    let app_www = app.join("www");
    if app_www.exists() {
        fs::remove_dir_all(&app_www).map_err(|e| io_failed("cannot clear the wrap www", e))?;
    }
    copy_tree(&holding.join("www"), &app_www)?;
    let _ = fs::copy(
        holding.join("package.json"),
        app_www.join("mv-package.json"),
    );
    let app_audio = app_www.join("audio");
    for stale in collect_files(&app_audio, ".rpgmvo")? {
        fs::remove_file(&stale).map_err(|e| io_failed("cannot remove a wrapped .rpgmvo", e))?;
    }
    let mut wrap_cues = 0_u64;
    for cue in collect_files(&rpgmvm_dir, ".rpgmvm")? {
        let rel = cue
            .strip_prefix(&rpgmvm_dir)
            .map_err(|_| invalid(format!("cue {} escaped the rpgmvm tree", cue.display())))?
            .to_path_buf();
        let mut copied = 0_u64;
        copy_tree_into(&cue, &app_audio.join(&rel), &mut copied)?;
        wrap_cues += copied;
    }
    let config_xml_path = app.join("config.xml");
    let config_xml = fs::read_to_string(&config_xml_path)
        .map_err(|e| io_failed("cannot read the wrap config.xml", e))?;
    if !config_xml.contains("name=\"Orientation\"") {
        let updated = config_xml.replace(
            "</widget>",
            "    <preference name=\"Orientation\" value=\"landscape\" />\n    \
             <preference name=\"Fullscreen\" value=\"true\" />\n</widget>",
        );
        write_atomic(&config_xml_path, updated.as_bytes())?;
    }
    if !app.join("platforms").join("android").is_dir() {
        let outcome = run_child(
            "cordova",
            &[
                "platform".to_string(),
                "add".to_string(),
                "android".to_string(),
            ],
            Some(&app),
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(900),
        )?;
        write_child_log(&logs.join("cordova-platform.log"), &outcome)?;
        if outcome.exit_code != Some(0) {
            return Err(target_unavailable(
                "PLATFORM ADD FAILED; see logs/cordova-platform.log".to_string(),
            ));
        }
    }

    // Build.
    let build_started = Instant::now();
    let outcome = run_child(
        "cordova",
        &[
            "build".to_string(),
            "android".to_string(),
            "--debug".to_string(),
        ],
        Some(&app),
        &env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(1200),
    )?;
    write_child_log(&logs.join("cordova-build.log"), &outcome)?;
    let apk = collect_files(&app.join("platforms").join("android"), "app-debug.apk")?
        .into_iter()
        .next()
        .ok_or_else(|| {
            target_unavailable("APK BUILD FAILED; see logs/cordova-build.log".to_string())
        })?;
    let apk_build_s = build_started.elapsed().as_secs();
    let apk_size = fs::metadata(&apk)
        .map_err(|e| io_failed("cannot stat the APK", e))?
        .len();
    let apk_sha = sha256_file(&apk)?;

    // Emulator: cold boot every run (a quickboot snapshot
    // restore killed the app in gate run 2 — C-12-RECORD
    // §11.3; verification state is deterministic, not fast).
    let adb = format!("{ANDROID_SDK_ROOT}/platform-tools/adb");
    let adb_args = |tail: &[&str]| -> Vec<String> {
        let mut v = vec!["-s".to_string(), EMULATOR_SERIAL.to_string()];
        v.extend(tail.iter().map(|s| s.to_string()));
        v
    };
    let mut emulator = Daemon::spawn(
        Path::new(&format!("{ANDROID_SDK_ROOT}/emulator/emulator")),
        &[
            format!("@{AVD_NAME}"),
            "-port".to_string(),
            "5556".to_string(),
            "-no-window".to_string(),
            "-no-audio".to_string(),
            "-no-boot-anim".to_string(),
            "-gpu".to_string(),
            "swiftshader_indirect".to_string(),
            "-no-snapshot".to_string(),
            "-no-snapshot-save".to_string(),
        ],
        None,
        &env,
        &logs.join("emulator.log"),
    )?;
    let run_result = (|| -> Result<(bool, bool, u64)> {
        run_step(
            "adb wait-for-device",
            &adb,
            &adb_args(&["wait-for-device"]),
            None,
            &env,
            Duration::from_secs(180),
        )?;
        let mut booted = false;
        for _ in 0..60 {
            let outcome = run_child(
                &adb,
                &adb_args(&["shell", "getprop", "sys.boot_completed"]),
                None,
                &env,
                LOG_OUTPUT_CAP,
                Duration::from_secs(30),
            )?;
            if String::from_utf8_lossy(&outcome.stdout).trim() == "1" {
                booted = true;
                break;
            }
            sleep_s(5);
        }
        if !booted {
            return Err(target_unavailable(
                "EMULATOR BOOT FAILED; see logs/emulator.log".to_string(),
            ));
        }
        let _ = run_child(
            &adb,
            &adb_args(&["shell", "settings", "put", "system", "volume_system", "0"]),
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(30),
        );
        let _ = run_child(
            &adb,
            &adb_args(&[
                "shell",
                "settings",
                "put",
                "secure",
                "immersive_mode_confirmations",
                "confirmed",
            ]),
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(30),
        );
        let _ = run_child(
            &adb,
            &adb_args(&["logcat", "-c"]),
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(30),
        );
        let install = run_child(
            &adb,
            &adb_args(&["install", "-r", &apk.display().to_string()]),
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(300),
        )?;
        write_child_log(&logs.join("adb-install.log"), &install)?;
        if install.exit_code != Some(0) {
            return Err(target_unavailable(
                "INSTALL FAILED; see logs/adb-install.log".to_string(),
            ));
        }
        let fg_top = |adb: &str, env: &[(String, String)], appid: &str| -> bool {
            let outcome = run_child(
                adb,
                &adb_args(&["shell", "dumpsys", "activity", "activities"]),
                None,
                env,
                LOG_OUTPUT_CAP,
                Duration::from_secs(30),
            );
            match outcome {
                Ok(outcome) => String::from_utf8_lossy(&outcome.stdout)
                    .lines()
                    .find(|line| line.contains("topResumedActivity"))
                    .map(|line| line.contains(appid))
                    .unwrap_or(false),
                Err(_) => false,
            }
        };
        let screencap = |adb: &str, env: &[(String, String)], dest: &Path| -> Result<()> {
            let outcome = run_child(
                adb,
                &adb_args(&["exec-out", "screencap", "-p"]),
                None,
                env,
                BINARY_OUTPUT_CAP,
                Duration::from_secs(60),
            )?;
            write_atomic(dest, &outcome.stdout)?;
            Ok(())
        };
        // First-boot GMS churn kills the fonts provider once
        // and Android force-removes apps holding it; the
        // provider restarts clean, so relaunch up to 3 starts
        // before judging (C-12-RECORD §11.3).
        let mut fg_title = false;
        for _attempt in 0..3 {
            let _ = run_child(
                &adb,
                &adb_args(&[
                    "shell",
                    "am",
                    "start",
                    "-n",
                    &format!("{appid}/.MainActivity"),
                ]),
                None,
                &env,
                LOG_OUTPUT_CAP,
                Duration::from_secs(60),
            );
            sleep_s(30);
            screencap(&adb, &env, &shots.join("android-title.png"))?;
            fg_title = fg_top(&adb, &env, &appid);
            if fg_title {
                break;
            }
        }
        let size_outcome = run_child(
            &adb,
            &adb_args(&["shell", "wm", "size"]),
            None,
            &env,
            LOG_OUTPUT_CAP,
            Duration::from_secs(30),
        )?;
        let size_text = String::from_utf8_lossy(&size_outcome.stdout).into_owned();
        let (mut dw, mut dh) = parse_wm_size(&size_text).unwrap_or((0, 0));
        if dw < dh {
            std::mem::swap(&mut dw, &mut dh);
        }
        let cx = dw / 2;
        let tap_through = |adb: &str, env: &[(String, String)], shots: &Path| -> Result<()> {
            for frac in [63_i64, 59, 67] {
                let _ = run_child(
                    adb,
                    &adb_args(&[
                        "shell",
                        "input",
                        "tap",
                        &cx.to_string(),
                        &(dh * frac / 100).to_string(),
                    ]),
                    None,
                    env,
                    LOG_OUTPUT_CAP,
                    Duration::from_secs(30),
                );
                sleep_s(12);
                screencap(
                    adb,
                    env,
                    &shots.join(format!("android-after-tap-{frac}.png")),
                )?;
            }
            Ok(())
        };
        tap_through(&adb, &env, &shots)?;
        let mut fg_taps = fg_top(&adb, &env, &appid);
        if !fg_taps {
            let _ = run_child(
                &adb,
                &adb_args(&[
                    "shell",
                    "am",
                    "start",
                    "-n",
                    &format!("{appid}/.MainActivity"),
                ]),
                None,
                &env,
                LOG_OUTPUT_CAP,
                Duration::from_secs(60),
            );
            sleep_s(25);
            tap_through(&adb, &env, &shots)?;
            fg_taps = fg_top(&adb, &env, &appid);
        }
        let _ = fs::copy(
            shots.join("android-after-tap-63.png"),
            shots.join("android-firstmap.png"),
        );
        let logcat = run_child(
            &adb,
            &adb_args(&["logcat", "-d"]),
            None,
            &env,
            BINARY_OUTPUT_CAP,
            Duration::from_secs(120),
        )?;
        write_child_log(&logs.join("logcat-run.txt"), &logcat)?;
        let logcat_text = String::from_utf8_lossy(&logcat.stdout).into_owned()
            + &String::from_utf8_lossy(&logcat.stderr);
        let failed_audio = logcat_text.matches("Failed to load: audio").count() as u64;
        Ok((fg_title, fg_taps, failed_audio))
    })();
    let _ = run_child(
        &adb,
        &adb_args(&["emu", "kill"]),
        None,
        &env,
        LOG_OUTPUT_CAP,
        Duration::from_secs(60),
    );
    emulator.stop();
    let (fg_title, fg_taps, failed_audio) = run_result?;

    let report = json!({
        "tool": "convert_mv_android",
        "appid": appid,
        "apk": apk.display().to_string(),
        "apk_size_bytes": apk_size,
        "apk_sha256": apk_sha,
        "apk_build_s": apk_build_s,
        "rpgmvm_files_in_wrap": wrap_cues,
        "failed_audio_loads_in_logcat": failed_audio,
        "app_foreground_at_title": fg_title,
        "app_foreground_after_taps": fg_taps,
        "elapsed_s": started.elapsed().as_secs(),
    });
    write_atomic(
        &seat.join("android-run-report.json"),
        serde_json::to_string_pretty(&report)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    let subject = subject_for_file(&holding.join("package.json"))?;
    let subject_sha = subject.sha256.clone();
    let mut evidence = Evidence::new("convert_mv_android", "rpgmaker");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "mv_android_convert",
        Confidence::Observed,
        json!({
            "apk": apk.display().to_string(),
            "apk_size_bytes": apk_size,
            "apk_sha256": apk_sha,
            "rpgmvm_files_in_wrap": wrap_cues,
            "failed_audio_loads_in_logcat": failed_audio,
            "app_foreground_at_title": fg_title,
            "app_foreground_after_taps": fg_taps,
            "elapsed_s": started.elapsed().as_secs(),
        }),
    ));
    retain_document(
        config,
        &subject_sha,
        "mv_android_convert",
        &report,
        &mut evidence,
    );
    if !fg_title || !fg_taps || failed_audio != 0 {
        return Err(mismatch(format!(
            "ANDROID CONVERT FAILED its checkpoints: foreground_at_title={fg_title}, \
             foreground_after_taps={fg_taps}, failed_audio_loads={failed_audio}; \
             report at {}",
            seat.join("android-run-report.json").display()
        )));
    }
    Ok(evidence.to_value())
}

/// Parse the first `WxH` pair from `wm size` output (the
/// standalone's grep for `[0-9]+x[0-9]+`).
fn parse_wm_size(text: &str) -> Option<(i64, i64)> {
    let bytes = text.as_bytes();
    let mut index = 0_usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
            }
            if index < bytes.len() && bytes[index] == b'x' {
                let width: i64 = text[start..index].parse().ok()?;
                let hstart = index + 1;
                let mut hend = hstart;
                while hend < bytes.len() && bytes[hend].is_ascii_digit() {
                    hend += 1;
                }
                if hend > hstart {
                    let height: i64 = text[hstart..hend].parse().ok()?;
                    return Some((width, height));
                }
            }
        } else {
            index += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-mvconvert-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ---- version determination ----

    #[test]
    fn validation_nw_version_parses_the_vendor_assignment() {
        let bytes = b"noise process.versions['node-webkit'] = '0.29.0' more noise";
        assert_eq!(parse_nw_version(bytes), Some("0.29.0"));
    }

    #[test]
    fn adversarial_nw_version_rejects_partial_shapes() {
        // Two components only: not a determination.
        assert_eq!(
            parse_nw_version(b"process.versions['node-webkit'] = '0.29'"),
            None
        );
        // Four components: the quote never lands after the third.
        assert_eq!(
            parse_nw_version(b"process.versions['node-webkit'] = '0.29.0.1'"),
            None
        );
        // No needle at all.
        assert_eq!(parse_nw_version(b"node-webkit 0.29.0"), None);
        // Needle but a non-numeric version.
        assert_eq!(
            parse_nw_version(b"process.versions['node-webkit'] = 'latest'"),
            None
        );
    }

    // ---- GNU_STACK cure ----

    fn elf_fixture(phdr: Option<(u32, u32)>) -> Vec<u8> {
        let mut bytes = vec![0_u8; 64 + 56];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2; // ELF64
        bytes[0x20..0x28].copy_from_slice(&64_u64.to_le_bytes());
        bytes[0x36..0x38].copy_from_slice(&56_u16.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes());
        if let Some((p_type, p_flags)) = phdr {
            bytes[64..68].copy_from_slice(&p_type.to_le_bytes());
            bytes[68..72].copy_from_slice(&p_flags.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn validation_gnustack_clears_the_x_bit() {
        let dir = temp_dir("gnustack-clear");
        let path = dir.join("libnode.so");
        fs::write(&path, elf_fixture(Some((0x6474_e551, 7)))).unwrap();
        let outcome = clear_gnustack_x(&path).unwrap();
        assert_eq!(outcome, GnustackOutcome::Cleared { from: 7, to: 6 });
        let after = fs::read(&path).unwrap();
        assert_eq!(u32::from_le_bytes(after[68..72].try_into().unwrap()), 6);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_gnustack_already_clear_is_a_noop() {
        let dir = temp_dir("gnustack-noop");
        let path = dir.join("libnode.so");
        fs::write(&path, elf_fixture(Some((0x6474_e551, 6)))).unwrap();
        assert_eq!(
            clear_gnustack_x(&path).unwrap(),
            GnustackOutcome::AlreadyClear(6)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_gnustack_refuses_non_elf_and_missing_segment() {
        let dir = temp_dir("gnustack-refuse");
        let not_elf = dir.join("not-elf.so");
        fs::write(&not_elf, b"MZ not an elf at all, just bytes").unwrap();
        assert!(clear_gnustack_x(&not_elf).is_err());
        // ELF64 whose single program header is PT_LOAD, not
        // PT_GNU_STACK: no cure exists to apply.
        let no_stack = dir.join("no-stack.so");
        fs::write(&no_stack, elf_fixture(Some((1, 5)))).unwrap();
        assert!(clear_gnustack_x(&no_stack).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_gnustack_truncated_phdr_is_an_error_not_a_panic() {
        // The header claims one program header at offset 64,
        // but the file ends inside it.
        let dir = temp_dir("gnustack-truncated");
        let path = dir.join("truncated.so");
        let mut bytes = elf_fixture(Some((0x6474_e551, 7)));
        bytes.truncate(68);
        fs::write(&path, bytes).unwrap();
        assert!(clear_gnustack_x(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_nw_version_needle_at_the_window_edge() {
        // The needle with no room for a version after it is
        // not a determination.
        assert_eq!(
            parse_nw_version(b"process.versions['node-webkit'] = '"),
            None
        );
        assert_eq!(
            parse_nw_version(b"process.versions['node-webkit'] = '0."),
            None
        );
    }

    // ---- MV encrypt/decrypt ----

    #[test]
    fn validation_mv_encrypt_round_trips_and_carries_the_header() {
        let key = [0x11_u8; 16];
        let plain = b"OggS\x00\x02the rest of the cue bytes follow here";
        let encrypted = mv_encrypt(plain, &key);
        assert_eq!(&encrypted[..16], &MV_FAKE_HEADER);
        assert_eq!(mv_decrypt(&encrypted, &key).unwrap(), plain.to_vec());
    }

    #[test]
    fn adversarial_mv_decrypt_rejects_a_foreign_header() {
        let key = [0x22_u8; 16];
        let mut foreign = mv_encrypt(b"payload", &key);
        foreign[0] = b'X';
        assert!(mv_decrypt(&foreign, &key).is_none());
        // A short file cannot carry the header at all.
        assert!(mv_decrypt(b"RPGMV", &key).is_none());
    }

    // ---- compare metric parsing + PASS band ----

    #[test]
    fn validation_first_float_reads_compare_output() {
        assert_eq!(first_float("0"), Some(0.0));
        assert_eq!(first_float("721"), Some(721.0));
        assert_eq!(first_float("1949 (0.00190234)"), Some(1949.0));
        assert_eq!(first_float(""), None);
        assert_eq!(first_float("no numbers here"), None);
    }

    #[test]
    fn validation_verify_band_matches_the_measured_envelope() {
        // The §11 gate values: pixel-identical.
        assert!(verify_passes(0.0, 0.0, 1_024_000));
        // The characterised worst same-screen pair: 0.24% map.
        assert!(verify_passes(0.0, 2478.0, 1_024_000));
        // A build that failed to advance: 42% — far outside.
        assert!(!verify_passes(0.0, 430_080.0, 1_024_000));
        // Title over its tighter band fails even with a clean map.
        assert!(!verify_passes(2048.0, 0.0, 1_024_000));
        // No frame, no pass.
        assert!(!verify_passes(0.0, 0.0, 0));
    }

    // ---- audit sampling ----

    #[test]
    fn validation_audit_sample_matches_the_standalone_stride() {
        // The MCQ tree: 225 cues, sample 12 -> stride 18.
        assert_eq!(
            audit_sample_indices(225, 12),
            vec![0, 18, 36, 54, 72, 90, 108, 126, 144, 162, 180, 198]
        );
        // Fewer cues than the sample size: everything, once.
        assert_eq!(audit_sample_indices(5, 12), vec![0, 1, 2, 3, 4]);
        assert!(audit_sample_indices(0, 12).is_empty());
        assert!(audit_sample_indices(10, 0).is_empty());
    }

    #[test]
    fn validation_frame_pixels_parse_like_the_standalone() {
        assert_eq!(parse_frame_pixels("1280 800"), Some(1_024_000));
        assert_eq!(parse_frame_pixels("1280 800\n"), Some(1_024_000));
        // The fx form's scientific notation is not a count.
        assert_eq!(parse_frame_pixels("1.024e+06"), None);
        assert_eq!(parse_frame_pixels(""), None);
    }

    // ---- wm size ----

    #[test]
    fn validation_wm_size_parses_the_first_pair() {
        assert_eq!(
            parse_wm_size("Physical size: 2400x1080\n"),
            Some((2400, 1080))
        );
        assert_eq!(parse_wm_size("no size reported"), None);
    }

    // ---- file collection ----

    #[test]
    fn validation_collect_files_is_sorted_and_suffix_bound() {
        let dir = temp_dir("collect");
        let audio = dir.join("audio");
        fs::create_dir_all(audio.join("se")).unwrap();
        fs::create_dir_all(audio.join("bgm")).unwrap();
        fs::write(audio.join("se").join("BookShort.rpgmvo"), b"x").unwrap();
        fs::write(audio.join("bgm").join("Theme.rpgmvo"), b"x").unwrap();
        fs::write(audio.join("bgm").join("notes.txt"), b"x").unwrap();
        let found = collect_files(&audio, ".rpgmvo").unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[0].ends_with("bgm/Theme.rpgmvo"));
        assert!(found[1].ends_with("se/BookShort.rpgmvo"));
        let _ = fs::remove_dir_all(&dir);
    }
}
