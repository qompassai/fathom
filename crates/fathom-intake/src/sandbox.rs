//! The sandbox runner (design §4).
//!
//! Two layers, each doing what the primo probe proved:
//! - **Provisioning (host side): Nix.** The tool closure is a
//!   locked flake realised `--offline` with the options pinned on
//!   every invocation — `--option sandbox true --option
//!   sandbox-fallback false` — because primo's effective config
//!   carries `sandbox-fallback = true`, the exact silent-fallback
//!   defect this programme exists to close. The runner supplies
//!   its own minimal nix config from its own home directory: the
//!   host user config is never inherited (it also carries a live
//!   plaintext credential; design §1.3).
//! - **Execution: bubblewrap + systemd-user scope.** Listing and
//!   extraction run under `bwrap --unshare-all` (corpus bound
//!   read-only, tmpfs home, scrubbed environment, loopback only)
//!   inside a `systemd-run --user` scope with cgroup bounds.
//!
//! Refusal law (design §4.4): there is no code path in this module
//! that degrades to unsandboxed execution. Preflight failure is a
//! named refusal and nothing runs; a tool missing from the locked
//! closure is a preflight failure — there is no PATH fallback to
//! host tools for in-sandbox work.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::envelope::Envelope;
use crate::json::Json;
use crate::proc::{ProcOutcome, run_bounded, run_bounded_env};

/// Deadline for realising the closure. A cold store compiles the
/// tool set once — on primo's store the fleet nixpkgs pin's stdenv
/// chain was not realised, so the first realisation is a full
/// bootstrap build (measured in tens of minutes; the outputs are
/// store-cached thereafter and every later run is a cache hit).
/// First realisation on a new host is a provisioning act; this
/// deadline bounds a hung build, not the provisioning.
const CLOSURE_DEADLINE: Duration = Duration::from_secs(3600);
/// Grace added to the in-sandbox wall bound for the host-side
/// deadline, so RuntimeMaxSec (the mechanism) fires first and the
/// host kill is only a backstop.
const HOST_GRACE_SECONDS: u64 = 30;

/// Tools the closure must provide. This list IS the in-sandbox tool
/// allowlist; anything else does not exist inside the sandbox.
pub const CLOSURE_TOOLS: &[&str] = &[
    "bash",
    "7zz",
    // RARLAB unrar, admitted 2026-12-11 for RAR compression-v6
    // extraction only (see flake.nix for the licence posture).
    // Listing never uses it; no other route invokes it.
    "unrar",
    // "bsdtar" is deliberately absent in tranche 1: no T1 script
    // invokes it (7zz lists and peels every T1 container class),
    // and its store output is the one unrealised closure member
    // on the reference host — see flake.nix and the crate README.
    "sha256sum",
    "find",
    "sort",
    "xargs",
    "mkdir",
];

fn refusal(check: &str, message: String) -> Envelope {
    let mut details = Json::obj();
    details.put("check", Json::from(check.to_string()));
    Envelope::new(
        "SANDBOX_PREFLIGHT_REFUSAL",
        "screening.sandbox",
        message,
        "Restore the named primitive and re-run. The runner never falls back to unsandboxed execution.",
        details,
    )
}

/// What a pre-existing unit with this run's deterministic name is,
/// per the user manager's own report (FR-48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeDisposition {
    /// No unit with that name is loaded; the name is free.
    Clear,
    /// A unit is loaded but not active (failed or inactive): a dead
    /// predecessor — e.g. an OOM-killed extract scope, which systemd
    /// leaves loaded in failed state (Result=oom-kill) until
    /// reset-failed. The name stays taken, and systemd-run refuses
    /// to start a transient unit under a loaded name.
    Stale,
    /// A unit is loaded and active: a live predecessor owns the
    /// name. It must never be reclaimed from under its run.
    Live,
    /// The manager's report does not classify. Treated as Live:
    /// the gate never reclaims what it cannot prove dead.
    Unclassifiable,
}

/// Classify a unit from its LoadState/ActiveState pair. Pure, so
/// the disposition table is testable without a live manager.
fn classify_scope_state(load_state: &str, active_state: &str) -> ScopeDisposition {
    if load_state != "loaded" {
        return ScopeDisposition::Clear;
    }
    match active_state {
        "failed" | "inactive" => ScopeDisposition::Stale,
        "active" | "activating" | "deactivating" | "reloading" | "maintenance" => {
            ScopeDisposition::Live
        }
        _ => ScopeDisposition::Unclassifiable,
    }
}

/// Parse the LoadState/ActiveState pair out of
/// `systemctl show --property=LoadState,ActiveState` output.
/// Returns None when either key is absent (an unparseable report
/// classifies as Unclassifiable at the gate, never as Clear).
fn parse_scope_state(stdout: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(stdout);
    let mut load_state = None;
    let mut active_state = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("LoadState=") {
            load_state = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("ActiveState=") {
            active_state = Some(value.trim().to_string());
        }
    }
    match (load_state, active_state) {
        (Some(load), Some(active)) => Some((load, active)),
        _ => None,
    }
}

/// Ask the user manager about `full_unit`. None when the probe
/// itself failed or its output did not parse.
fn probe_scope_state(systemctl: &Path, full_unit: &str) -> Option<(String, String)> {
    let args = vec![
        "--user".to_string(),
        "show".to_string(),
        full_unit.to_string(),
        "--property=LoadState,ActiveState".to_string(),
    ];
    let outcome = run_bounded(systemctl, &args, Duration::from_secs(15));
    if outcome.exit_code != Some(0) {
        return None;
    }
    parse_scope_state(&outcome.stdout)
}

/// A harness-level refusal in the shape run_sandboxed's callers
/// already surface: the in-sandbox script never ran, so no .rc file
/// exists, and the pipeline quotes this stderr as the failure
/// excerpt. The message names the unit and the condition.
fn scope_refusal(full_unit: &str, started: Instant, message: String) -> ProcOutcome {
    ProcOutcome {
        exit_code: Some(1),
        stdout: Vec::new(),
        stderr: format!("fathom-intake: unit {full_unit}: {message}").into_bytes(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        wall_ms: started.elapsed().as_millis() as u64,
    }
}

/// The FR-48 gate: before a run takes its deterministic unit name,
/// dispose of whatever a previous run left under that name.
///
/// - Clear: proceed.
/// - Stale: stop + reset-failed the dead unit, then re-probe; only
///   a verified-free name proceeds. (reset-failed is what unloads
///   a failed unit; stop first terminates any straggler process a
///   dead-but-not-empty cgroup might still hold.)
/// - Live or Unclassifiable: refuse, named. A live predecessor's
///   scope is never reclaimed; an unreadable manager is never
///   second-guessed — systemd-run would fail on the same manager,
///   and starting blind could collide with a live run.
/// - Probe failure: refuse, named (same reasoning).
fn gate_scope_unit(config: &Config, full_unit: &str) -> Result<(), ProcOutcome> {
    let started = Instant::now();
    let systemctl = config.systemd_run_path.with_file_name("systemctl");
    let (load_state, active_state) = match probe_scope_state(&systemctl, full_unit) {
        Some(pair) => pair,
        None => {
            return Err(scope_refusal(
                full_unit,
                started,
                "could not probe the unit's state (systemctl show failed or was \
                 unparseable); refusing to start blind"
                    .to_string(),
            ));
        }
    };
    match classify_scope_state(&load_state, &active_state) {
        ScopeDisposition::Clear => Ok(()),
        ScopeDisposition::Live | ScopeDisposition::Unclassifiable => Err(scope_refusal(
            full_unit,
            started,
            format!(
                "a predecessor scope holds this unit (LoadState={load_state}, \
                 ActiveState={active_state}); refusing to reclaim a live or \
                 unclassifiable scope — a concurrent run owns this unit, or \
                 the manager's report cannot prove it dead"
            ),
        )),
        ScopeDisposition::Stale => {
            for verb in ["stop", "reset-failed"] {
                let args = vec![
                    "--user".to_string(),
                    verb.to_string(),
                    full_unit.to_string(),
                ];
                let _ = run_bounded(&systemctl, &args, Duration::from_secs(15));
            }
            match probe_scope_state(&systemctl, full_unit) {
                Some((load, active))
                    if classify_scope_state(&load, &active) == ScopeDisposition::Clear =>
                {
                    Ok(())
                }
                _ => Err(scope_refusal(
                    full_unit,
                    started,
                    format!(
                        "stale scope (LoadState={load_state}, ActiveState={active_state}) \
                         could not be reclaimed; the unit is still loaded after \
                         stop + reset-failed — manual disposition: \
                         systemctl --user stop {full_unit} && \
                         systemctl --user reset-failed {full_unit}"
                    ),
                )),
            }
        }
    }
}

/// A preflighted sandbox: the realised closure plus the runner
/// environment every nix invocation uses.
pub struct Sandbox {
    closure_path: PathBuf,
    /// The closure's full store requisite set. The closure is a
    /// symlinkJoin: its `bin/` entries point into the member
    /// packages' own store paths, and every binary's ELF
    /// interpreter points into the C library's — so the sandbox
    /// binds exactly these paths, each at itself, read-only.
    /// Nothing else from the store is visible inside (gate
    /// battery 2026-12-09: a closure-only bind left every tool a
    /// dangling symlink).
    requisite_paths: Vec<PathBuf>,
    runner_home: PathBuf,
}

impl Sandbox {
    /// The environment every runner subprocess gets: scrubbed, with
    /// HOME and XDG_CONFIG_HOME pointed at the runner's own home so
    /// the host's nix config (and its credential) is never read.
    fn runner_env(&self) -> Vec<(String, String)> {
        vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            (
                "HOME".to_string(),
                self.runner_home.to_string_lossy().into_owned(),
            ),
            (
                "XDG_CONFIG_HOME".to_string(),
                self.runner_home
                    .join(".config")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ]
    }

    fn pinned_nix_args(&self) -> Vec<String> {
        vec![
            "--option".to_string(),
            "sandbox".to_string(),
            "true".to_string(),
            "--option".to_string(),
            "sandbox-fallback".to_string(),
            "false".to_string(),
        ]
    }

    /// Run preflight (design §4.3 item 3): every primitive checked,
    /// each failure a loud, named refusal. On success the closure
    /// is realised and its tool list verified.
    pub fn preflight(config: &Config) -> Result<Sandbox, Envelope> {
        // Host primitives exist.
        for (label, path) in [
            ("bwrap", &config.bwrap_path),
            ("systemd-run", &config.systemd_run_path),
            ("nix", &config.nix_path),
        ] {
            if !path.is_file() {
                return Err(refusal(
                    label,
                    format!("host primitive {label} not found at {}", path.display()),
                ));
            }
        }
        // User namespaces are enabled (the probe's UNPROBED case:
        // checked here, on every run, from the sysctls themselves).
        match std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
            Ok(value) if value.trim() == "1" => {}
            Ok(value) => {
                return Err(refusal(
                    "userns",
                    format!(
                        "kernel.unprivileged_userns_clone is {:?}, expected 1",
                        value.trim()
                    ),
                ));
            }
            Err(_) => {
                // Some kernels lack the knob; fall back to the
                // namespace budget, which must be positive.
                match std::fs::read_to_string("/proc/sys/user/max_user_namespaces") {
                    Ok(value) if value.trim().parse::<u64>().map(|n| n > 0).unwrap_or(false) => {}
                    _ => {
                        return Err(refusal(
                            "userns",
                            "user namespaces unavailable (no unprivileged_userns_clone, max_user_namespaces not positive)".to_string(),
                        ));
                    }
                }
            }
        }

        // Runner home with its own minimal nix config.
        let runner_home = config.state_dir.join("runner-home");
        let nix_config_dir = runner_home.join(".config").join("nix");
        std::fs::create_dir_all(&nix_config_dir).map_err(|e| {
            refusal(
                "runner-home",
                format!("cannot create runner home {}: {e}", runner_home.display()),
            )
        })?;
        std::fs::write(
            nix_config_dir.join("nix.conf"),
            "experimental-features = nix-command flakes\n",
        )
        .map_err(|e| {
            refusal(
                "runner-home",
                format!("cannot write runner nix config: {e}"),
            )
        })?;

        let sandbox = Sandbox {
            closure_path: PathBuf::new(),
            requisite_paths: Vec::new(),
            runner_home,
        };

        // Nix daemon reachable under the runner environment.
        let mut args = vec!["store".to_string(), "info".to_string()];
        args.extend(sandbox.pinned_nix_args());
        let info = run_bounded_env(
            &config.nix_path,
            &args,
            Duration::from_secs(60),
            true,
            &sandbox.runner_env(),
            None,
        );
        if info.exit_code != Some(0) {
            return Err(refusal(
                "nix-daemon",
                format!(
                    "nix store info failed under the runner environment (exit {:?}); daemon unreachable or config rejected",
                    info.exit_code
                ),
            ));
        }

        // Realise the locked closure, offline, pinned options.
        let flake_ref = format!("{}#closure", config.closure_flake_dir.display());
        let mut args = vec![
            "build".to_string(),
            flake_ref,
            "--offline".to_string(),
            "--no-link".to_string(),
            "--print-out-paths".to_string(),
        ];
        args.extend(sandbox.pinned_nix_args());
        let build = run_bounded_env(
            &config.nix_path,
            &args,
            CLOSURE_DEADLINE,
            true,
            &sandbox.runner_env(),
            None,
        );
        if build.exit_code != Some(0) {
            let stderr = String::from_utf8_lossy(&build.stderr).into_owned();
            let excerpt: String = stderr.chars().take(1500).collect();
            return Err(refusal(
                "closure",
                format!(
                    "tool closure failed to realise offline (exit {:?}): {excerpt}",
                    build.exit_code
                ),
            ));
        }
        let stdout = String::from_utf8_lossy(&build.stdout).into_owned();
        let closure_line = stdout
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("/nix/store/"))
            .ok_or_else(|| refusal("closure", "nix build printed no store path".to_string()))?;
        let closure_path = PathBuf::from(closure_line);
        // The closure is the tool list: verify every named tool.
        for tool in CLOSURE_TOOLS {
            let candidate = closure_path.join("bin").join(tool);
            if !candidate.is_file() {
                return Err(refusal(
                    "closure",
                    format!("closure tool {tool} missing at {}", candidate.display()),
                ));
            }
        }
        // The closure's store requisites — the exact set the
        // sandbox will bind (see the field's comment).
        let mut req_args = vec![
            "path-info".to_string(),
            "--recursive".to_string(),
            closure_line.to_string(),
        ];
        req_args.extend(sandbox.pinned_nix_args());
        let reqs = run_bounded_env(
            &config.nix_path,
            &req_args,
            Duration::from_secs(120),
            true,
            &sandbox.runner_env(),
            None,
        );
        if reqs.exit_code != Some(0) {
            return Err(refusal(
                "closure-requisites",
                "could not enumerate the closure's store requisites".to_string(),
            ));
        }
        let req_stdout = String::from_utf8_lossy(&reqs.stdout).into_owned();
        let mut requisite_paths: Vec<PathBuf> = req_stdout
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("/nix/store/"))
            .map(PathBuf::from)
            .collect();
        if !requisite_paths.contains(&closure_path) {
            requisite_paths.push(closure_path.clone());
        }
        if requisite_paths.len() < 2 {
            return Err(refusal(
                "closure-requisites",
                "closure requisite set is implausibly small".to_string(),
            ));
        }
        Ok(Sandbox {
            closure_path,
            requisite_paths,
            runner_home: sandbox.runner_home,
        })
    }

    pub fn closure_path(&self) -> &Path {
        &self.closure_path
    }

    /// One sandboxed invocation of the in-sandbox script `run.sh`
    /// (written by the caller into `work_dir`, which is bound at
    /// `/out`). The item is bound read-only at `/item.bin`; the
    /// closure at `/tools`. When `secret` is given, that host file
    /// (the tmpfs-staged archive password) is bound read-only at
    /// `/key/password.txt` for this invocation only — it is never
    /// under the work dir, so it never lands in a retained run
    /// artefact. Returns the raw outcome; interpretation is the
    /// caller's.
    pub fn run_sandboxed(
        &self,
        config: &Config,
        unit_stem: &str,
        item: &Path,
        work_dir: &Path,
        secret: Option<&Path>,
    ) -> ProcOutcome {
        let unit = format!("fathom-intake-{unit_stem}");
        let full_unit = format!("{unit}.scope");
        // FR-48: a dead predecessor (classically an OOM-killed
        // scope, left loaded in failed state) poisons this unit
        // name for the next run. Dispose of the name before taking
        // it; a live predecessor refuses, named.
        if let Err(outcome) = gate_scope_unit(config, &full_unit) {
            return outcome;
        }
        let budgets = &config.budgets;
        let mut args: Vec<String> = vec![
            "--user".to_string(),
            "--scope".to_string(),
            format!("--unit={unit}"),
            // Long-option form on purpose: systemd-run parses the
            // short form `-p=Assignment` with the `=` glued into
            // the assignment ("Unknown assignment: =MemoryMax=…",
            // gate battery 2026-12-09) — `--property=` is the
            // unambiguous spelling.
            format!("--property=MemoryMax={}", budgets.sandbox_memory_bytes),
            "--property=MemorySwapMax=0".to_string(),
            format!("--property=CPUQuota={}%", budgets.sandbox_cpu_percent),
            format!("--property=RuntimeMaxSec={}", budgets.sandbox_wall_seconds),
            format!("--property=TasksMax={}", budgets.sandbox_tasks_max),
            "--".to_string(),
            config.bwrap_path.to_string_lossy().into_owned(),
            "--unshare-all".to_string(),
            "--die-with-parent".to_string(),
            "--new-session".to_string(),
            "--hostname".to_string(),
            "fathom-intake".to_string(),
            "--clearenv".to_string(),
            "--setenv".to_string(),
            "PATH".to_string(),
            "/tools/bin".to_string(),
            "--setenv".to_string(),
            "HOME".to_string(),
            "/home/sandbox".to_string(),
            "--setenv".to_string(),
            "LC_ALL".to_string(),
            "C.UTF-8".to_string(),
            "--ro-bind".to_string(),
            self.closure_path.to_string_lossy().into_owned(),
            "/tools".to_string(),
        ];
        // The closure's requisites at their own store paths, so
        // the /tools symlinks and every ELF interpreter resolve.
        // Exactly this set — no other store path is visible.
        for path in &self.requisite_paths {
            let rendered = path.to_string_lossy().into_owned();
            args.push("--ro-bind".to_string());
            args.push(rendered.clone());
            args.push(rendered);
        }
        args.extend([
            "--ro-bind".to_string(),
            item.to_string_lossy().into_owned(),
            "/item.bin".to_string(),
        ]);
        if let Some(secret) = secret {
            args.extend([
                "--ro-bind".to_string(),
                secret.to_string_lossy().into_owned(),
                crate::passwords::SECRET_SANDBOX_PATH.to_string(),
            ]);
        }
        args.extend([
            "--bind".to_string(),
            work_dir.to_string_lossy().into_owned(),
            "/out".to_string(),
            "--tmpfs".to_string(),
            "/tmp".to_string(),
            "--tmpfs".to_string(),
            "/home".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            "--".to_string(),
            "/tools/bin/bash".to_string(),
            "/out/run.sh".to_string(),
        ]);
        let deadline = Duration::from_secs(budgets.sandbox_wall_seconds + HOST_GRACE_SECONDS);
        let outcome = run_bounded(&config.systemd_run_path, &args, deadline);
        if outcome.timed_out {
            // Backstop kill, addressed by the FULL unit name — a
            // bare name silently misses while the process keeps
            // running (probe §3).
            let stop_args = vec!["--user".to_string(), "stop".to_string(), full_unit.clone()];
            let _ = run_bounded(
                &config.systemd_run_path.with_file_name("systemctl"),
                &stop_args,
                Duration::from_secs(15),
            );
        }
        outcome
    }
}

/// The listing script (runner-authored; written into the work dir).
///
/// The password form redirects the opener's stdin from the
/// staged secret (`/key/password.txt`): 7zz reads the password
/// from stdin when stdin is not a tty (measured on 7z 26.x:
/// correct value → exit 0, wrong value → exit 2 "Wrong
/// password?", /dev/null → exit 255). The value never appears
/// in argv, in the script, or in any output file.
///
/// The passwordless form feeds exactly one newline: on 7zz
/// 26.02 an EOF at the password prompt (stdin /dev/null or an
/// empty pipe — the sandbox's ambient stdin) aborts the
/// listing with exit 255 "Break signaled", which is
/// indistinguishable from a broken container and defeats the
/// encrypted classification entirely; one newline is an
/// empty-password attempt, which the opener answers with its
/// semantic exit 2 "Wrong password?" on a sealed container
/// and never reads at all on an unsealed one (measured
/// 2026-12-19 against the closure's 7zz 26.02). The recorded
/// exit status is the pipeline's last command — the opener's.
pub fn listing_script(password: bool) -> String {
    let stdin = if password { " < /key/password.txt" } else { "" };
    let feed = if password { "" } else { "printf '\\n' | " };
    format!(
        "#!/tools/bin/bash\n\
         set -u\n\
         {feed}/tools/bin/7zz l -slt -- /item.bin{stdin} > /out/listing.txt 2> /out/listing.err\n\
         echo $? > /out/listing.rc\n"
    )
}

/// The extraction script for `opener`: extract ONE container
/// layer into the quarantine subdir of the output mount (the
/// opener peels exactly one layer, which is what the pipeline's
/// level model recurses over), then hash every extracted
/// regular file (NUL-delimited throughout; filenames are data).
///
/// The passwordless unrar form is non-interactive and
/// fail-closed by construction: stdin is /dev/null, `-p-`
/// forbids any password query (an encrypted member fails
/// instead of prompting), `-o+` fixes overwrite behaviour
/// explicitly, `-y` assumes yes on any other query, and the
/// exit status is recorded for the caller to check.
///
/// The password forms feed the staged secret on stdin instead:
/// 7zz reads the password from stdin (see `listing_script`),
/// and this unrar line takes the password only via its stdin
/// prompt (estate-measured: fed value rc 0, wrong value fails
/// closed). `-p-` is dropped in the unrar password form —
/// with it, unrar would refuse the password outright. The
/// value never appears in argv or in the script. Neither
/// opener's own path handling is trusted: writes are confined
/// by the sandbox bind mounts, and the caller verifies the
/// extracted tree against the listing facts (names, sizes,
/// census) before any verdict.
pub fn extraction_script(opener: crate::listing::Opener, password: bool) -> String {
    let extract_line = match (opener, password) {
        (crate::listing::Opener::SevenZip, false) => {
            // One newline, as in `listing_script`: an EOF at
            // 7zz's password prompt aborts with exit 255
            // instead of the semantic wrong-password exit 2.
            "printf '\\n' | /tools/bin/7zz x -y -o/out/quarantine -- /item.bin > /out/extract.log 2> /out/extract.err\n"
        }
        (crate::listing::Opener::SevenZip, true) => {
            "/tools/bin/7zz x -y -o/out/quarantine -- /item.bin < /key/password.txt > /out/extract.log 2> /out/extract.err\n"
        }
        (crate::listing::Opener::Unrar, false) => {
            "/tools/bin/unrar x -o+ -p- -y -idq /item.bin /out/quarantine/ < /dev/null > /out/extract.log 2> /out/extract.err\n"
        }
        (crate::listing::Opener::Unrar, true) => {
            "/tools/bin/unrar x -o+ -y -idq /item.bin /out/quarantine/ < /key/password.txt > /out/extract.log 2> /out/extract.err\n"
        }
    };
    let mut script = String::new();
    script.push_str("#!/tools/bin/bash\nset -u\n/tools/bin/mkdir -p /out/quarantine\n");
    script.push_str(extract_line);
    script.push_str("echo $? > /out/extract.rc\n");
    script.push_str("cd /out/quarantine && /tools/bin/find . -type f -print0 | LC_ALL=C /tools/bin/sort -z | /tools/bin/xargs -0 -r /tools/bin/sha256sum > /out/members.sha256 2> /out/members.err\n");
    script.push_str("echo $? > /out/members.rc\n");
    script
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listing::Opener;

    #[test]
    fn scope_state_classification_table() {
        // The FR-48 stale state, verbatim from the 2026-12-19
        // reproduction on primo (Result=oom-kill).
        assert_eq!(
            classify_scope_state("loaded", "failed"),
            ScopeDisposition::Stale
        );
        assert_eq!(
            classify_scope_state("loaded", "inactive"),
            ScopeDisposition::Stale
        );
        // No unit loaded under the name: free, whatever the rest says.
        assert_eq!(
            classify_scope_state("not-found", "inactive"),
            ScopeDisposition::Clear
        );
        assert_eq!(classify_scope_state("", ""), ScopeDisposition::Clear);
    }

    #[test]
    fn scope_state_classification_never_reclaims_the_unproven() {
        // Adversarial arm: anything active-ish is Live, and
        // anything unrecognised is Unclassifiable — both refuse.
        for active in [
            "active",
            "activating",
            "deactivating",
            "reloading",
            "maintenance",
        ] {
            assert_eq!(
                classify_scope_state("loaded", active),
                ScopeDisposition::Live,
                "active state {active} must classify Live"
            );
        }
        assert_eq!(
            classify_scope_state("loaded", "some-future-state"),
            ScopeDisposition::Unclassifiable
        );
    }

    #[test]
    fn scope_state_parser_reads_the_show_pair() {
        let parsed = parse_scope_state(b"LoadState=loaded\nActiveState=failed\nResult=oom-kill\n");
        assert_eq!(parsed, Some(("loaded".to_string(), "failed".to_string())));
        // Missing either key: unparseable, never silently Clear.
        assert_eq!(parse_scope_state(b"LoadState=loaded\n"), None);
        assert_eq!(parse_scope_state(b"ActiveState=failed\n"), None);
        assert_eq!(parse_scope_state(b""), None);
        assert_eq!(parse_scope_state(b"garbage\n"), None);
    }

    /// Live-manager gate test (FR-48): drives gate_scope_unit
    /// against the real user manager with a test-only unit name.
    /// Ignored by default — CI and casual test runs have no user
    /// manager to interrogate. Run explicitly:
    /// `cargo test -p fathom-intake scope_gate -- --ignored`
    #[test]
    #[ignore = "needs a live systemd user manager"]
    fn scope_gate_reclaims_stale_and_spares_live() {
        use std::process::Command;
        let systemctl = PathBuf::from("/usr/bin/systemctl");
        let systemd_run = PathBuf::from("/usr/bin/systemd-run");
        let stem = format!("fathom-intake-fr48test-{}", std::process::id());
        let full_unit = format!("{stem}.scope");
        let config = Config::default_with_xdg();
        let ctl = |verb: &str| {
            let _ = Command::new(&systemctl)
                .args(["--user", verb, &full_unit])
                .output();
        };
        ctl("stop");
        ctl("reset-failed");

        // Clear arm: an unused name gates open.
        assert!(gate_scope_unit(&config, &full_unit).is_ok());

        // Stale arm: OOM-kill a hog under a tiny MemoryMax, the way
        // the extract scope dies; the unit lingers loaded+failed.
        let hog = Command::new(&systemd_run)
            .args([
                "--user",
                "--scope",
                &format!("--unit={stem}"),
                "--property=MemoryMax=33554432",
                "--property=MemorySwapMax=0",
                "--",
                "python3",
                "-c",
                "x = bytearray(400_000_000)",
            ])
            .output()
            .expect("hog run");
        assert!(!hog.status.success(), "hog must die at the cap");
        let (load, active) =
            probe_scope_state(&systemctl, &full_unit).expect("stale unit must be probeable");
        assert_eq!(
            classify_scope_state(&load, &active),
            ScopeDisposition::Stale,
            "OOM-killed scope must present stale, got {load}/{active}"
        );
        // The gate reclaims it, and the name then starts cleanly —
        // the FR-48 failure, cured end to end.
        assert!(gate_scope_unit(&config, &full_unit).is_ok());
        let rerun = Command::new(&systemd_run)
            .args([
                "--user",
                "--scope",
                &format!("--unit={stem}"),
                "--",
                "/bin/true",
            ])
            .output()
            .expect("rerun");
        assert!(
            rerun.status.success(),
            "second run under the reclaimed name must start: {}",
            String::from_utf8_lossy(&rerun.stderr)
        );
        // The rerun's own scope lingers briefly on its way out
        // (deactivating); wait for the name to verify fully free
        // before the live arm takes it, or the live spawn races
        // the corpse and systemd-run refuses it instead. (First
        // live-test run, 2026-12-19, failed exactly this way: the
        // poll mistook the dying rerun scope — ActiveState=
        // deactivating, classified Live — for the live arm's own
        // scope, and by the gate call the name was already free.)
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match probe_scope_state(&systemctl, &full_unit) {
                Some((load, active))
                    if classify_scope_state(&load, &active) == ScopeDisposition::Clear =>
                {
                    break;
                }
                _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
                other => panic!("rerun scope never cleared: {other:?}"),
            }
        }

        // Live arm (adversarial): a running scope is refused and
        // left untouched.
        let mut live = Command::new(&systemd_run)
            .args([
                "--user",
                "--scope",
                &format!("--unit={stem}"),
                "--",
                "sleep",
                "60",
            ])
            .spawn()
            .expect("live scope spawn");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            // Break only while the spawned systemd-run itself is
            // still running — a dead child means its scope never
            // existed, whatever a predecessor's corpse reported.
            let child_running = matches!(live.try_wait(), Ok(None));
            match probe_scope_state(&systemctl, &full_unit) {
                Some((load, active))
                    if child_running
                        && classify_scope_state(&load, &active) == ScopeDisposition::Live =>
                {
                    break;
                }
                _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(100)),
                other => panic!("live scope never presented Live: {other:?}"),
            }
        }
        let refusal =
            gate_scope_unit(&config, &full_unit).expect_err("a live scope must refuse the gate");
        assert!(
            String::from_utf8_lossy(&refusal.stderr).contains("refusing to reclaim"),
            "refusal must name itself: {}",
            String::from_utf8_lossy(&refusal.stderr)
        );
        let (load, active) =
            probe_scope_state(&systemctl, &full_unit).expect("live unit must still be probeable");
        assert_eq!(
            classify_scope_state(&load, &active),
            ScopeDisposition::Live,
            "live scope must be untouched by the refused gate"
        );
        ctl("stop");
        let _ = live.wait();
        ctl("reset-failed");
    }

    #[test]
    fn unrar_script_is_noninteractive_and_fail_closed() {
        let script = extraction_script(Opener::Unrar, false);
        assert!(script.contains("/tools/bin/unrar x"));
        assert!(script.contains("-p-")); // never query a password
        assert!(script.contains("-o+")); // overwrite behaviour explicit
        assert!(script.contains("< /dev/null")); // stdin closed to prompts
        assert!(script.contains("echo $? > /out/extract.rc"));
        let seven = extraction_script(Opener::SevenZip, false);
        assert!(seven.contains("printf '\\n' | /tools/bin/7zz x"));
        assert!(!seven.contains("unrar"));
        assert!(!seven.contains("password")); // no secret path without a password
    }

    #[test]
    fn password_scripts_feed_the_secret_on_stdin_never_argv() {
        // The staged secret is consumed via stdin redirect in
        // every password form; the value itself is in no script.
        let list = listing_script(true);
        assert!(list.contains("/tools/bin/7zz l -slt -- /item.bin < /key/password.txt"));
        let list_plain = listing_script(false);
        assert!(!list_plain.contains("password"));
        assert!(list_plain.contains("printf '\\n' | /tools/bin/7zz l -slt -- /item.bin >"));

        let seven = extraction_script(Opener::SevenZip, true);
        assert!(
            seven
                .contains("/tools/bin/7zz x -y -o/out/quarantine -- /item.bin < /key/password.txt")
        );
        // No password switch on the opener line, so no argv value
        // (the hash-census lines below legitimately carry -print0).
        assert!(
            !seven
                .lines()
                .any(|l| l.contains("7zz") && l.contains(" -p"))
        );

        let unrar = extraction_script(Opener::Unrar, true);
        assert!(unrar.contains(
            "/tools/bin/unrar x -o+ -y -idq /item.bin /out/quarantine/ < /key/password.txt"
        ));
        assert!(!unrar.contains("-p-")); // -p- would refuse the fed password
        assert!(!unrar.contains("< /dev/null"));
    }
}
