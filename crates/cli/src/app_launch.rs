//! `beast app`: start the desktop app (`beast-gui`) on a workspace.
//!
//! The app is a separate binary that spawns this CLI, so the two share one
//! install folder. It is found next to this executable first, then on `PATH`.

use std::path::{Path, PathBuf};

const NAME: &str = "beast-gui";

fn is_file(path: &Path) -> bool {
    path.is_file()
}

/// The `beast-gui` next to `exe_dir`, else the first one on `path_env`.
pub fn find_gui(exe_dir: Option<&Path>, path_env: &str) -> Option<PathBuf> {
    let beside = exe_dir.map(|dir| dir.join(NAME)).filter(|path| is_file(path));
    beside
        .or_else(|| std::env::split_paths(path_env).map(|dir| dir.join(NAME)).find(|p| is_file(p)))
}

/// Why the app cannot open a window here, or none when a display is set.
pub fn display_problem(display: Option<&str>, wayland: Option<&str>) -> Option<&'static str> {
    let set = |value: Option<&str>| value.is_some_and(|value| !value.trim().is_empty());
    (!set(display) && !set(wayland)).then_some(
        "no display: DISPLAY and WAYLAND_DISPLAY are both unset, so there is nowhere to open a window; use the terminal commands (`beast run`, `beast tui`) instead",
    )
}

/// Start the app on `workspace` and return without waiting for it to close.
pub fn launch(workspace: &Path) -> Result<(), String> {
    if let Some(problem) = display_problem(
        std::env::var("DISPLAY").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
    ) {
        return Err(problem.to_string());
    }
    let exe_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    let path_env = std::env::var("PATH").unwrap_or_default();
    let gui = find_gui(exe_dir.as_deref(), &path_env).ok_or_else(|| {
        format!(
            "`{NAME}` was not found next to `beast` or on PATH; build it with `cargo build -p beast-gui --release` and put it beside `beast`, or run the install script"
        )
    })?;
    let mut command = std::process::Command::new(&gui);
    command.arg(workspace).stdin(std::process::Stdio::null());
    if let Ok(current) = std::env::current_exe() {
        // The app finds `beast` through BEAST_BIN, so it drives this very binary.
        command.env("BEAST_BIN", current);
    }
    command
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("could not start {}: {error}", gui.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_app_beside_the_binary_before_path() {
        let beside = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(beside.path().join(NAME), "").unwrap();
        std::fs::write(other.path().join(NAME), "").unwrap();
        let path = other.path().display().to_string();
        assert_eq!(find_gui(Some(beside.path()), &path), Some(beside.path().join(NAME)));
        assert_eq!(find_gui(None, &path), Some(other.path().join(NAME)));
        assert_eq!(find_gui(None, ""), None);
    }

    #[test]
    fn a_missing_display_is_named() {
        assert!(display_problem(None, None).is_some());
        assert!(display_problem(Some(" "), Some("")).is_some());
        assert!(display_problem(Some(":0"), None).is_none());
        assert!(display_problem(None, Some("wayland-0")).is_none());
    }
}
