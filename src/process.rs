//! Bounded subprocess execution: argv only, closed stdin, timeout, output
//! cap, and kill + reap of the whole process group on timeout or interrupt.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub const OUTPUT_LIMIT: usize = 4 * 1024 * 1024;

pub fn request_interrupt() {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

/// Why a command produced no usable output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The program is not on PATH.
    NotFound(String),
    /// Ran but exited non-zero.
    Exit {
        code: Option<i32>,
        stderr: String,
    },
    Timeout(Duration),
    TooLarge(usize),
    Interrupted,
    Other(String),
}

impl RunError {
    /// True when the tool itself is missing (evidence "unavailable" rather than "failed").
    pub fn is_missing(&self) -> bool {
        matches!(self, RunError::NotFound(_))
    }
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::NotFound(p) => write!(f, "{p} not found on PATH"),
            RunError::Exit { code, stderr } => {
                let code = code.map_or("signal".to_string(), |c| c.to_string());
                if stderr.is_empty() {
                    write!(f, "exited with status {code}")
                } else {
                    write!(f, "exited with status {code}: {stderr}")
                }
            }
            RunError::Timeout(d) => write!(f, "timed out after {}s", d.as_secs()),
            RunError::TooLarge(n) => write!(f, "output exceeded {n} bytes"),
            RunError::Interrupted => write!(f, "interrupted"),
            RunError::Other(m) => write!(f, "{m}"),
        }
    }
}

/// Locate a program on PATH (no shell involved).
pub fn find_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|p| p.join(name))
        .find(|p| p.is_file())
}

pub fn command_exists(name: &str) -> bool {
    find_in_path(name).is_some()
}

/// Run `bin args…` with the default timeout and return stdout as text when it
/// exits successfully.
pub fn run_text(bin: &str, args: &[&str]) -> Result<String, RunError> {
    run_text_timeout(bin, args, DEFAULT_TIMEOUT)
}

pub fn run_text_timeout(bin: &str, args: &[&str], timeout: Duration) -> Result<String, RunError> {
    let out = run_output(bin, args, timeout, OUTPUT_LIMIT)?;
    if !out.status.success() {
        let stderr: String = String::from_utf8_lossy(&out.stderr)
            .trim()
            .chars()
            .take(300)
            .collect();
        return Err(RunError::Exit {
            code: out.status.code(),
            stderr,
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run and return the raw output regardless of exit status.
pub fn run_output(
    bin: &str,
    args: &[&str],
    timeout: Duration,
    limit: usize,
) -> Result<Output, RunError> {
    let path = find_in_path(bin).ok_or_else(|| RunError::NotFound(bin.to_string()))?;
    let mut cmd = Command::new(path);
    cmd.args(args.iter().map(OsStr::new));
    // Stable, parseable output from iproute2/ss/nmcli.
    cmd.env("LC_ALL", "C");
    run(&mut cmd, timeout, limit)
}

#[cfg(not(unix))]
fn run(_: &mut Command, _: Duration, _: usize) -> Result<Output, RunError> {
    Err(RunError::Other("bounded commands require Unix".into()))
}

#[cfg(unix)]
pub(crate) fn run(
    command: &mut Command,
    timeout: Duration,
    limit: usize,
) -> Result<Output, RunError> {
    use std::io::{ErrorKind, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Stdio};
    use std::time::Instant;

    struct Guard(Child, bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.1 {
                return;
            }
            // SAFETY: the positive child PID came from a successful spawn and
            // is still unreaped, so the process group id is reserved.
            unsafe { libc::kill(-(self.0.id() as i32), libc::SIGKILL) };
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn nonblocking(pipe: &impl AsRawFd) -> Result<(), RunError> {
        // SAFETY: pipe owns a live FD for both calls.
        let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(RunError::Other(format!(
                "could not configure command pipe: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn read_chunk(
        pipe: &mut impl Read,
        data: &mut Vec<u8>,
        other_len: usize,
        limit: usize,
    ) -> Result<bool, RunError> {
        let mut buffer = [0u8; 8192];
        match pipe.read(&mut buffer) {
            Ok(0) => Ok(true),
            Ok(n) => {
                if n > limit.saturating_sub(data.len() + other_len) {
                    return Err(RunError::TooLarge(limit));
                }
                data.extend_from_slice(&buffer[..n]);
                Ok(false)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(e) => Err(RunError::Other(format!(
                "could not read command output: {e}"
            ))),
        }
    }

    if interrupted() {
        return Err(RunError::Interrupted);
    }
    let started = Instant::now();
    let mut child = Guard(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .map_err(|e| {
                if e.kind() == ErrorKind::NotFound {
                    RunError::NotFound(format!("{:?}", command.get_program()))
                } else {
                    RunError::Other(format!("could not start command: {e}"))
                }
            })?,
        true,
    );
    let mut stdout = child.0.stdout.take().expect("piped stdout");
    let mut stderr = child.0.stderr.take().expect("piped stderr");
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut out_eof, mut err_eof) = (false, false);
    loop {
        if interrupted() {
            return Err(RunError::Interrupted);
        }
        if started.elapsed() >= timeout {
            return Err(RunError::Timeout(timeout));
        }
        if !out_eof {
            out_eof = read_chunk(&mut stdout, &mut out, err.len(), limit)?;
        }
        if !err_eof {
            err_eof = read_chunk(&mut stderr, &mut err, out.len(), limit)?;
        }
        if out_eof && err_eof {
            if let Some(status) = child
                .0
                .try_wait()
                .map_err(|e| RunError::Other(format!("could not wait for command: {e}")))?
            {
                child.1 = false;
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Instant;

    fn shell(script: &str, limit: usize) -> Result<Output, RunError> {
        run(
            Command::new("/bin/sh").args(["-c", script]),
            Duration::from_millis(300),
            limit,
        )
    }

    #[test]
    fn captures_streams_and_exit() {
        let out = shell("printf evidence; printf diag >&2; exit 7", 100).unwrap();
        assert_eq!(out.stdout, b"evidence");
        assert_eq!(out.stderr, b"diag");
        assert_eq!(out.status.code(), Some(7));
    }

    #[test]
    fn output_is_bounded() {
        let start = Instant::now();
        let r = shell("while :; do printf 12345678; done", 64);
        assert_eq!(r.unwrap_err(), RunError::TooLarge(64));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn hung_process_times_out() {
        let r = shell("exec 1>&- 2>&-; while :; do :; done", 100);
        assert!(matches!(r, Err(RunError::Timeout(_))));
    }

    #[test]
    fn stdin_is_closed() {
        assert_eq!(shell("read a || printf eof", 100).unwrap().stdout, b"eof");
    }

    #[test]
    fn missing_program_is_not_found() {
        let r = run_text("definitely-not-a-netidentity-test-binary", &[]);
        assert!(r.unwrap_err().is_missing());
    }
}
