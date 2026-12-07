//! Landlock probe and optional external tools.
//!
//! [`landlock_probe`] restricts the calling thread with the `landlock` crate's
//! safe API. It does that only when the current executable is
//! `beast-landlock-probe`. Cargo tests spawn that binary and must not call
//! [`landlock_probe`] in-process. When the kernel cannot enforce the ruleset,
//! the probe leaves the forbidden path untouched.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
use landlock::{
    AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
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
    let Ok(path) = std::env::current_exe() else {
        return false;
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.strip_suffix(".exe").unwrap_or(name);
    name == "beast-landlock-probe"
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
    fn perf_and_rr_are_not_available() {
        assert!(!optional_tool_available("perf"));
        assert!(!optional_tool_available("rr"));
    }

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
