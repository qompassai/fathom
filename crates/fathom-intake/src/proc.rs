//! Bounded subprocess execution.
//!
//! Every external program this tool drives (the gates of record,
//! nix, systemd-run) is run through here: direct argv (never a
//! shell), a wall-clock deadline with kill, and capped output
//! capture. Exit codes are read from the child itself — never from
//! a pipeline, which is how a probe once masked nix's rc (design
//! §4.3 item 3).

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const OUTPUT_BYTES_MAX: usize = 4 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub struct ProcOutcome {
    /// Exit code, or None when the child died by signal or deadline.
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub wall_ms: u64,
}

fn drain_capped(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 8192];
        loop {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < OUTPUT_BYTES_MAX {
                        let take = (OUTPUT_BYTES_MAX - out.len()).min(n);
                        out.extend_from_slice(&buffer[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        (out, truncated)
    })
}

/// Run `program` with `args`, no shell, bounded by `deadline`.
/// Environment is inherited unless the caller scrubbed it via the
/// returned Command builder pattern in `run_bounded_env`.
pub fn run_bounded(program: &std::path::Path, args: &[String], deadline: Duration) -> ProcOutcome {
    run_bounded_env(program, args, deadline, false, &[], None)
}

/// As `run_bounded`, with explicit environment control: when
/// `clear_env` is set the inherited environment is wiped first;
/// `envs` are then set. `cwd` optionally sets the working
/// directory.
pub fn run_bounded_env(
    program: &std::path::Path,
    args: &[String],
    deadline: Duration,
    clear_env: bool,
    envs: &[(String, String)],
    cwd: Option<&std::path::Path>,
) -> ProcOutcome {
    let started = Instant::now();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if clear_env {
        command.env_clear();
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let mut child: Child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return ProcOutcome {
                exit_code: None,
                stdout: Vec::new(),
                stderr: format!("spawn failed: {error}").into_bytes(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                wall_ms: started.elapsed().as_millis() as u64,
            };
        }
    };
    let stdout_pipe = child.stdout.take().expect("stdout piped");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let stdout_thread = drain_capped(stdout_pipe);
    let stderr_thread = drain_capped(stderr_pipe);

    let mut timed_out = false;
    let exit_code;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if started.elapsed() > deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    exit_code = None;
                    break;
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(_) => {
                exit_code = None;
                break;
            }
        }
    }
    let (stdout, stdout_truncated) = stdout_thread.join().unwrap_or((Vec::new(), false));
    let (stderr, stderr_truncated) = stderr_thread.join().unwrap_or((Vec::new(), false));
    ProcOutcome {
        exit_code,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        wall_ms: started.elapsed().as_millis() as u64,
    }
}
