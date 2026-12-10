//! Landlock probe and optional external tools.
//!
//! [`landlock_probe`] restricts the calling thread with the `landlock` crate's
//! safe API. It does that only when the current executable is
//! `beast-landlock-probe`. Cargo tests spawn that binary and must not call
//! [`landlock_probe`] in-process. When the kernel cannot enforce the ruleset,
//! the probe leaves the forbidden path untouched.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
use landlock::{
    path_beneath_rules, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetError, RulesetStatus, ABI,
};

/// File name created inside the allowed directory when Landlock is enforced.
pub const LANDLOCK_MARKER_NAME: &str = "landlock-marker";

const MARKER_BYTES: &[u8] = b"landlock\n";

/// Result of a probe that passed its path checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandlockProbe {
    /// The ruleset was enforced, the marker exists, and the forbidden path was not writable.
    Applied,
    /// Landlock could not be enforced. The forbidden path was not modified.
    Unavailable,
}

/// `true` only when `name --version` exits 0.
#[must_use]
pub fn optional_tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Restrict this thread so `allowed` is the only writable directory.
///
/// Returns [`LandlockProbe::Unavailable`] without calling `restrict_self` when
/// this process is not `beast-landlock-probe`. A cargo test must spawn the
/// binary instead of calling this function.
pub fn landlock_probe(allowed: &Path, forbidden: &Path) -> Result<LandlockProbe, String> {
    let allowed = canonicalize_dir(allowed)?;
    let forbidden = forbidden_outside(&allowed, forbidden)?;
    if !in_probe_binary() || !enforce_write_ruleset(&allowed) {
        return Ok(LandlockProbe::Unavailable);
    }
    if !write_is_refused(&forbidden)? {
        return Ok(LandlockProbe::Unavailable);
    }
    let marker = allowed.join(LANDLOCK_MARKER_NAME);
    fs::write(&marker, MARKER_BYTES).map_err(|error| format!("write marker: {error}"))?;
    Ok(LandlockProbe::Applied)
}

fn canonicalize_dir(path: &Path) -> Result<PathBuf, String> {
    let path = path
        .canonicalize()
        .map_err(|error| format!("allowed directory {}: {error}", path.display()))?;
    if path.is_dir() {
        Ok(path)
    } else {
        Err(format!("allowed path {} is not a directory", path.display()))
    }
}

fn forbidden_outside(allowed: &Path, forbidden: &Path) -> Result<PathBuf, String> {
    if !forbidden.is_file() {
        return Err(format!("forbidden path {} is not a file", forbidden.display()));
    }
    let forbidden = forbidden
        .canonicalize()
        .map_err(|error| format!("forbidden path {}: {error}", forbidden.display()))?;
    if forbidden.starts_with(allowed) {
        return Err(format!(
            "forbidden path {} is inside {}",
            forbidden.display(),
            allowed.display()
        ));
    }
    Ok(forbidden)
}

fn in_probe_binary() -> bool {
    in_binary("beast-landlock-probe")
}

/// Whether this process is the executable called `expected`. Only the two
/// small binaries may restrict themselves, so a cargo test or the `beast`
/// process can never lock itself out by calling into this module.
fn in_binary(expected: &str) -> bool {
    let Ok(path) = std::env::current_exe() else {
        return false;
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.strip_suffix(".exe").unwrap_or(name);
    name == expected
}

/// File name of the helper that confines a shell command with Landlock.
pub const EXEC_HELPER_NAME: &str = "beast-landlock-exec";

/// Device files a confined command may write besides its writable trees, so
/// `> /dev/null` and `2>/dev/null` keep working.
#[cfg(target_os = "linux")]
const WRITABLE_DEVICES: [&str; 5] =
    ["/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/urandom"];

/// Restrict this process: read and execute anywhere, write only beneath each
/// of `writable` and to [`WRITABLE_DEVICES`]. Nothing is returned for a kernel
/// that does not enforce the ruleset, so the caller never runs a command it
/// believes is confined when it is not.
///
/// This function restricts the calling process for good, so it refuses to run
/// anywhere but in `beast-landlock-exec`. The `landlock` crate makes the
/// syscalls; this crate contains no `unsafe`.
#[cfg(target_os = "linux")]
fn confine_self(writable: &[PathBuf]) -> Result<(), String> {
    if !in_binary(EXEC_HELPER_NAME) {
        return Err(format!("only {EXEC_HELPER_NAME} may restrict its own process"));
    }
    let status = ruleset_for(writable).map_err(|error| format!("landlock: {error}"))?;
    match status.ruleset {
        RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => Ok(()),
        RulesetStatus::NotEnforced => Err("landlock is not enforced by this kernel".into()),
    }
}

#[cfg(target_os = "linux")]
fn ruleset_for(writable: &[PathBuf]) -> Result<landlock::RestrictionStatus, RulesetError> {
    // ABI v3 is the newest one that only adds file rights; a newer kernel
    // enforces it as is and an older one enforces what it knows.
    let abi = ABI::V3;
    let read = AccessFs::from_read(abi);
    let device = read | AccessFs::WriteFile | AccessFs::Truncate;
    Ruleset::default()
        .handle_access(AccessFs::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(["/"], read))?
        .add_rules(path_beneath_rules(WRITABLE_DEVICES, device))?
        .add_rules(path_beneath_rules(writable, AccessFs::from_all(abi)))?
        .restrict_self()
}

#[cfg(not(target_os = "linux"))]
fn confine_self(_writable: &[PathBuf]) -> Result<(), String> {
    Err("landlock exists only on Linux".into())
}

/// Entry point of `beast-landlock-exec`.
///
/// `[--check] [--write DIR]... -- PROGRAM [ARG]...`: restrict this process
/// (see `confine_self`), then replace it with `PROGRAM`. With `--check` the
/// process restricts itself and exits 0 without running anything. Exit 2 means
/// Landlock cannot be enforced here and nothing ran; 126 and 127 are a program
/// that cannot be started; 64 is a bad command line or a `--write` path that is not a directory.
///
/// `exec` is `std::os::unix::process::CommandExt::exec`, a safe function, so
/// the confinement and the hand-over need no `unsafe` in this workspace.
pub fn landlock_exec_main(args: Vec<OsString>) -> ExitCode {
    let mut check = false;
    let mut writable = Vec::new();
    let mut command = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--check") => check = true,
            Some("--write") => match args.next() {
                Some(dir) => writable.push(PathBuf::from(dir)),
                None => return usage(),
            },
            Some("--") => {
                command.extend(args.by_ref());
                break;
            }
            _ => return usage(),
        }
    }
    if check != command.is_empty() {
        return usage();
    }
    if let Some(dir) = writable.iter().find(|dir| !dir.is_dir()) {
        eprintln!("{EXEC_HELPER_NAME}: writable path {} is not a directory", dir.display());
        return ExitCode::from(64);
    }
    if let Err(error) = confine_self(&writable) {
        println!("landlock unavailable");
        eprintln!("{EXEC_HELPER_NAME}: {error}");
        return ExitCode::from(2);
    }
    if check {
        return ExitCode::SUCCESS;
    }
    exec_program(&command)
}

fn usage() -> ExitCode {
    eprintln!("usage: {EXEC_HELPER_NAME} [--check] [--write DIR]... [-- PROGRAM [ARG]...]");
    ExitCode::from(64)
}

#[cfg(unix)]
fn exec_program(command: &[OsString]) -> ExitCode {
    use std::os::unix::process::CommandExt;
    let Some((program, rest)) = command.split_first() else {
        return usage();
    };
    // `exec` returns only when it failed.
    let error = Command::new(program).args(rest).exec();
    eprintln!("{EXEC_HELPER_NAME}: cannot run {}: {error}", Path::new(program).display());
    ExitCode::from(if error.kind() == ErrorKind::NotFound { 127 } else { 126 })
}

#[cfg(not(unix))]
fn exec_program(_command: &[OsString]) -> ExitCode {
    ExitCode::from(2)
}

/// The helper binary: next to the running executable, or one directory up
/// (a cargo test binary lives in `deps/`, the helper beside `deps/`).
fn exec_helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let found = [Some(dir), dir.parent()]
        .into_iter()
        .flatten()
        .map(|dir| dir.join(EXEC_HELPER_NAME))
        .find(|candidate| candidate.is_file());
    found
}

/// The helper's path when Landlock can confine a command here: the helper
/// exists, this kernel enforces a ruleset in it, and the network can be cut
/// (the confined command always runs without one). Found by running the helper
/// once; the answer is kept for the life of the process.
pub(crate) fn landlock_usable() -> Result<PathBuf, String> {
    static CACHED: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            if !cfg!(target_os = "linux") {
                return Err("filesystem sandbox unavailable: landlock exists only on Linux".into());
            }
            let helper = exec_helper().ok_or_else(|| {
                format!(
                    "filesystem sandbox unavailable: {EXEC_HELPER_NAME} is not next to this executable (build the workspace or install it beside beast)"
                )
            })?;
            let scratch = std::env::temp_dir();
            let output = Command::new(&helper)
                .arg("--check")
                .arg("--write")
                .arg(&scratch)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| format!("filesystem sandbox unavailable: cannot start {EXEC_HELPER_NAME}: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "filesystem sandbox unavailable: this kernel does not enforce a landlock ruleset ({})",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            if !crate::network_isolation_available() {
                return Err("filesystem sandbox unavailable: landlock confines files only and the network cannot be cut here".into());
            }
            Ok(helper)
        })
        .clone()
}

/// Whether the Landlock sandbox can run here, for `beast doctor`.
#[must_use]
pub fn probe_landlock_sandbox() -> crate::SandboxProbe {
    match landlock_usable() {
        Ok(helper) => crate::SandboxProbe {
            available: true,
            backend: "landlock".to_string(),
            detail: format!("landlock through {}", helper.display()),
        },
        Err(detail) => {
            crate::SandboxProbe { available: false, backend: "none".to_string(), detail }
        }
    }
}

/// A directory only one shell call uses as `TMPDIR`; removed when dropped.
pub(crate) struct PrivateTmp(PathBuf);

impl PrivateTmp {
    pub(crate) fn create() -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "beast-landlock-{}-{stamp}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|error| {
            format!("cannot make a temporary directory {}: {error}", path.display())
        })?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateTmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `sh -c command` confined by Landlock and with no network: the helper runs
/// under `unshare --net`, restricts itself to writes beneath `workspace` and
/// `tmp`, and execs the shell. `TMPDIR` is `tmp`.
pub(crate) fn shell_command(
    workspace: &Path,
    tmp: &Path,
    command: &str,
) -> Result<Command, String> {
    let helper = landlock_usable()?;
    let helper = helper.to_str().ok_or_else(|| {
        "filesystem sandbox unavailable: the helper path is not UTF-8".to_string()
    })?;
    let mut confined = crate::isolated(helper);
    confined
        .arg("--write")
        .arg(workspace)
        .arg("--write")
        .arg(tmp)
        .args(["--", "sh", "-c", command])
        .env("TMPDIR", tmp);
    Ok(confined)
}

/// Landlock exists only on Linux; elsewhere the ruleset is never enforced.
#[cfg(not(target_os = "linux"))]
fn enforce_write_ruleset(_allowed: &Path) -> bool {
    false
}

/// Write access for Landlock ABI v3, which includes truncate.
///
/// `std::fs::write` opens with `O_TRUNC`. ABI v3 is the first one that can
/// deny that, and this kernel's Landlock ABI is newer than v3.
#[cfg(target_os = "linux")]
fn enforce_write_ruleset(allowed: &Path) -> bool {
    let abi = ABI::V3;
    let access = AccessFs::from_write(abi);
    let Some(parent) = PathFd::new(allowed).ok() else {
        return false;
    };
    let Ok(status) = Ruleset::default()
        .handle_access(access)
        .and_then(|ruleset| ruleset.create())
        .and_then(|ruleset| ruleset.add_rule(PathBeneath::new(parent, access)))
        .and_then(|ruleset| ruleset.restrict_self())
    else {
        return false;
    };
    matches!(status.ruleset, RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced)
}

fn write_is_refused(path: &Path) -> Result<bool, String> {
    match OpenOptions::new().write(true).create(false).truncate(false).open(path) {
        Ok(file) => {
            drop(file);
            Ok(false)
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => Ok(true),
        Err(error) => Err(format!("forbidden path {}: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::{in_probe_binary, optional_tool_available};

    #[test]
    fn version_status_decides_availability() {
        assert!(optional_tool_available("true"));
        assert!(!optional_tool_available("false"));
        assert!(!optional_tool_available("beast-optional-tool-missing"));
    }

    #[test]
    fn cargo_test_process_is_not_the_probe_binary() {
        assert!(!in_probe_binary());
    }
}
