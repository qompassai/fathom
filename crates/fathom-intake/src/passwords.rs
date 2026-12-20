//! Archive password supply: `pass`-entry resolution, in-memory
//! custody, and tmpfs staging for the sandboxed openers.
//!
//! The contract (sealed-archive design, 2026-12-19):
//!
//! - Passwords enter the pipeline as entry **names** only. A
//!   name is validated against an explicit contract, then
//!   resolved once per run through `pass show <name>` under the
//!   bounded runner — one attempt, a 30 s deadline, no retry.
//! - A value never appears in argv (the openers read it from
//!   stdin), in an environment variable, in a log line, or in
//!   any retained artefact. In memory it lives in a
//!   [`PasswordSet`]; on a filesystem it exists only inside the
//!   tmpfs [`SecretStage`], bound read-only into the sandbox
//!   for the duration of one opener invocation.
//! - Attempts are bounded to the supplied set, in order. There
//!   is no dictionary, no generation, no widening: a set that
//!   does not open a container produces
//!   `ARCHIVE_PASSWORD_REJECTED`, not a search.
//! - Resolution failure is a run refusal
//!   (`ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE`) before anything
//!   runs: an unresolvable name — absent entry, locked GPG
//!   agent, failed invocation, empty value — is named, never
//!   silently skipped, so a typo cannot masquerade as a
//!   rejected password.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::Config;
use crate::envelope::Envelope;
use crate::json::Json;
use crate::proc::run_bounded;

/// Hard cap on the password entries one screen run may resolve.
/// The supplied set is the whole search space by design; the
/// cap keeps a caller's list from turning a screen into an
/// unbounded attempt loop.
pub const PASSWORD_ENTRIES_MAX: usize = 16;

/// Deadline for one `pass show` resolution. A locked agent
/// behind a pinentry prompt must surface as a named refusal
/// inside this bound, never as a hang.
const PASS_DEADLINE: Duration = Duration::from_secs(30);

/// The in-sandbox path the staged password file is bound at:
/// the path of the estate precedent of record (the Yandere
/// deliberate-channel decryption, 2026-12-09).
pub const SECRET_SANDBOX_PATH: &str = "/key/password.txt";

/// Validate one `pass` entry name. A name becomes an argv
/// element of the `pass` invocation, so the contract is
/// explicit: non-empty, no leading `-` (never parsed as a
/// flag), path-shaped characters only, no `..` segment.
pub fn validate_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("password entry name is empty".to_string());
    }
    if name.starts_with('-') {
        return Err(format!(
            "password entry name {name:?} starts with '-'; entry names are never flags"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '.' | '-'))
    {
        return Err(format!(
            "password entry name {name:?} carries characters outside [A-Za-z0-9/_+.-]"
        ));
    }
    if name
        .split('/')
        .any(|segment| segment == ".." || segment.is_empty())
    {
        return Err(format!(
            "password entry name {name:?} carries an empty or '..' path segment"
        ));
    }
    Ok(())
}

/// One resolved archive password: the entry it came from and
/// the value bytes. The value has no `Debug`, is never logged
/// or copied into a record, and is overwritten with zeros when
/// the candidate is dropped.
pub struct Candidate {
    entry: String,
    value: Vec<u8>,
}

impl Candidate {
    /// The `pass` entry name this candidate was resolved from.
    /// Names are not secrets and are recorded for audit.
    pub fn entry(&self) -> &str {
        &self.entry
    }

    /// The value bytes. Crate-internal: only the staging write
    /// and the (value-free) length checks consume them.
    pub(crate) fn value(&self) -> &[u8] {
        &self.value
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        for byte in self.value.iter_mut() {
            *byte = 0;
        }
    }
}

/// The resolved candidate set for one screen run, in the
/// order the operator supplied the entry names.
pub struct PasswordSet {
    candidates: Vec<Candidate>,
}

impl PasswordSet {
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&Candidate> {
        self.candidates.get(index)
    }

    /// The entry names, in supplied order. Names only — safe
    /// for records and envelopes.
    pub fn entry_names(&self) -> Vec<String> {
        self.candidates.iter().map(|c| c.entry.clone()).collect()
    }

    /// Attempt order for one archive level: the candidate that
    /// already opened the level's listing first (if any), then
    /// the rest in supplied order, each exactly once.
    pub fn attempt_order(&self, preferred: Option<usize>) -> Vec<usize> {
        let mut order: Vec<usize> = Vec::with_capacity(self.candidates.len());
        if let Some(index) = preferred {
            if index < self.candidates.len() {
                order.push(index);
            }
        }
        for index in 0..self.candidates.len() {
            if Some(index) != preferred {
                order.push(index);
            }
        }
        order
    }
}

fn source_unavailable(entry: &str, check: &str, message: String) -> Envelope {
    let mut details = Json::obj();
    details.put("entry", Json::from(entry.to_string()));
    details.put("check", Json::from(check.to_string()));
    Envelope::new(
        "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE",
        "screening.password",
        message,
        "Populate the named pass entry, unlock the GPG agent, or correct the entry name; \
         the screen was not run.",
        details,
    )
}

/// Resolve the named `pass` entries into a candidate set.
///
/// Fail-fast and whole: the first unresolvable name refuses
/// the run (see the module contract). `pass` is invoked with
/// the entry name as its only argument; the value is the
/// first line of its stdout (the `pass` convention), taken
/// verbatim apart from the line terminator.
pub fn resolve_passwords(config: &Config, entries: &[String]) -> Result<PasswordSet, Envelope> {
    if entries.len() > PASSWORD_ENTRIES_MAX {
        let mut details = Json::obj();
        details.put("entries_supplied", Json::from(entries.len() as u64));
        details.put("entries_max", Json::from(PASSWORD_ENTRIES_MAX as u64));
        return Err(Envelope::new(
            "ARCHIVE_PASSWORD_SOURCE_UNAVAILABLE",
            "screening.password",
            format!(
                "{} password entries supplied, over the per-run cap of {PASSWORD_ENTRIES_MAX}",
                entries.len()
            ),
            "Supply at most the cap; the supplied set is the whole attempt space by design.",
            details,
        ));
    }
    let mut candidates = Vec::with_capacity(entries.len());
    for entry in entries {
        validate_entry_name(entry)
            .map_err(|message| source_unavailable(entry, "entry-name", message))?;
        let args = vec!["show".to_string(), entry.clone()];
        let outcome = run_bounded(&config.pass_path, &args, PASS_DEADLINE);
        if outcome.timed_out {
            return Err(source_unavailable(
                entry,
                "pass-timeout",
                format!(
                    "resolving pass entry {entry:?} exceeded the {}s bound \
                     (a locked agent behind a prompt surfaces here, never as a hang)",
                    PASS_DEADLINE.as_secs()
                ),
            ));
        }
        if outcome.exit_code != Some(0) {
            return Err(source_unavailable(
                entry,
                "pass-exit",
                format!(
                    "pass show for entry {entry:?} failed (exit {:?}); the entry is absent \
                     or the store could not be decrypted",
                    outcome.exit_code
                ),
            ));
        }
        let stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
        let first_line = stdout.split('\n').next().unwrap_or("");
        let value = first_line.strip_suffix('\r').unwrap_or(first_line);
        if value.is_empty() {
            return Err(source_unavailable(
                entry,
                "pass-empty",
                format!("pass entry {entry:?} resolved to an empty value"),
            ));
        }
        candidates.push(Candidate {
            entry: entry.clone(),
            value: value.as_bytes().to_vec(),
        });
    }
    Ok(PasswordSet { candidates })
}

/// The tmpfs stage: the one place a password value touches a
/// filesystem. A mode-0700 directory under `/dev/shm`
/// (memory-only tmpfs) holding one mode-0600 file; the sandbox
/// binds the file read-only at [`SECRET_SANDBOX_PATH`] for one
/// opener invocation at a time. The stage is removed on drop,
/// on every exit path. There is no fallback to persistent
/// disk: a stage that cannot be created refuses the run.
pub struct SecretStage {
    dir: PathBuf,
    file: PathBuf,
}

impl SecretStage {
    /// Create the stage for one run. `run_tag` is the run id;
    /// it is path-shaped by construction (digits and dashes).
    pub fn create(run_tag: &str) -> Result<SecretStage, Envelope> {
        use std::os::unix::fs::PermissionsExt;
        let dir = PathBuf::from("/dev/shm").join(format!(
            "fathom-intake-secret-{}-{run_tag}",
            std::process::id()
        ));
        let refuse = |message: String| {
            let mut details = Json::obj();
            details.put("stage_dir", Json::from(dir.display().to_string()));
            Envelope::new(
                "ARCHIVE_PASSWORD_STAGING_FAILED",
                "screening.password",
                message,
                "Restore a writable /dev/shm tmpfs; the stage never falls back to persistent disk.",
                details,
            )
        };
        std::fs::create_dir(&dir)
            .map_err(|e| refuse(format!("cannot create secret stage {}: {e}", dir.display())))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| refuse(format!("cannot set stage permissions: {e}")))?;
        let file = dir.join("password");
        Ok(SecretStage { dir, file })
    }

    /// Write one candidate's bytes as the staged password,
    /// replacing any previous candidate. The file is created
    /// mode 0600 and truncated on every stage.
    pub fn stage(&self, candidate: &Candidate) -> Result<(), Envelope> {
        use std::os::unix::fs::OpenOptionsExt;
        let refuse = |message: String| {
            Envelope::new(
                "ARCHIVE_PASSWORD_STAGING_FAILED",
                "screening.password",
                message,
                "Restore a writable /dev/shm tmpfs; the stage never falls back to persistent disk.",
                Json::obj(),
            )
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options
            .open(&self.file)
            .map_err(|e| refuse(format!("cannot open staged password file: {e}")))?;
        use std::io::Write;
        file.write_all(candidate.value())
            .map_err(|e| refuse(format!("cannot write staged password file: {e}")))?;
        Ok(())
    }

    /// The host path of the staged file (bound into the
    /// sandbox by the runner).
    pub fn file(&self) -> &Path {
        &self.file
    }
}

impl Drop for SecretStage {
    fn drop(&mut self) {
        // Best-effort by necessity (Drop cannot report): the
        // directory is private to this run and tmpfs-resident,
        // so a failed removal leaves bytes in memory only,
        // never on a persistent filesystem.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_name_contract() {
        assert!(validate_entry_name("distributors/kimochi").is_ok());
        assert!(validate_entry_name("otomi-games").is_ok());
        assert!(validate_entry_name("a/b_c+d.e-f").is_ok());
        assert!(validate_entry_name("").is_err());
        assert!(validate_entry_name("-p").is_err());
        assert!(validate_entry_name("--output").is_err());
        assert!(validate_entry_name("a/../b").is_err());
        assert!(validate_entry_name("a//b").is_err());
        assert!(validate_entry_name("/leading").is_err());
        assert!(validate_entry_name("trailing/").is_err());
        assert!(validate_entry_name("white space").is_err());
        assert!(validate_entry_name("semi;colon").is_err());
    }

    #[test]
    fn attempt_order_prefers_the_known_opener() {
        let set = PasswordSet {
            candidates: vec![
                Candidate {
                    entry: "a".to_string(),
                    value: vec![1],
                },
                Candidate {
                    entry: "b".to_string(),
                    value: vec![2],
                },
                Candidate {
                    entry: "c".to_string(),
                    value: vec![3],
                },
            ],
        };
        assert_eq!(set.attempt_order(None), vec![0, 1, 2]);
        assert_eq!(set.attempt_order(Some(2)), vec![2, 0, 1]);
        assert_eq!(set.attempt_order(Some(9)), vec![0, 1, 2]);
        assert_eq!(set.entry_names(), vec!["a", "b", "c"]);
    }

    #[test]
    fn stage_writes_exact_bytes_with_owner_only_modes() {
        use std::os::unix::fs::PermissionsExt;
        let stage = SecretStage::create("test-stage-unit").expect("stage");
        let candidate = Candidate {
            entry: "test/entry".to_string(),
            value: b"a value with spaces".to_vec(),
        };
        stage.stage(&candidate).expect("stage write");
        let bytes = std::fs::read(stage.file()).expect("read back");
        assert_eq!(bytes, b"a value with spaces");
        let file_mode = std::fs::metadata(stage.file())
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir_mode = std::fs::metadata(&stage.dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        // The second stage truncates: no residue of the first.
        let second = Candidate {
            entry: "test/entry".to_string(),
            value: b"x".to_vec(),
        };
        stage.stage(&second).expect("second stage write");
        assert_eq!(std::fs::read(stage.file()).expect("read back"), b"x");
    }
}
