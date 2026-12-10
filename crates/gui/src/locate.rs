//! Finding the `beast` binary, in the order the macOS app uses.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Where `beast` was found, and every path that was looked at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Located {
    pub path: Option<PathBuf>,
    pub origin: String,
    pub checked: Vec<String>,
}

/// What the lookup reads, so a test can give it a fake environment.
#[derive(Clone, Debug, Default)]
pub struct LocateInput {
    pub beast_bin: Option<String>,
    pub home: Option<PathBuf>,
    pub cwd: PathBuf,
    /// The directory that holds the running app, the counterpart of the directory that holds `BEAST.app`.
    pub app_dir: Option<PathBuf>,
    pub fixed: Vec<PathBuf>,
    pub path_env: String,
}

/// The fixed install location checked after the app directory. The macOS app
/// also checks `/opt/homebrew/bin`, which is a Homebrew-on-Apple-silicon path.
// shortcut: no Linuxbrew or ~/.local/bin entry; `PATH` covers them when set.
pub const FIXED: [&str; 1] = ["/usr/local/bin/beast"];

/// Look for `beast`: `BEAST_BIN`, the app's directory, the fixed paths, then `PATH`.
#[must_use]
pub fn locate() -> Located {
    locate_with(&LocateInput {
        beast_bin: std::env::var("BEAST_BIN").ok(),
        home: std::env::var_os("HOME").map(PathBuf::from),
        cwd: std::env::current_dir().unwrap_or_default(),
        app_dir: std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf)),
        fixed: FIXED.iter().map(PathBuf::from).collect(),
        path_env: std::env::var("PATH").unwrap_or_default(),
    })
}

#[must_use]
pub fn locate_with(input: &LocateInput) -> Located {
    let mut checked: Vec<String> = Vec::new();
    let found = |path: PathBuf, origin: &str, checked: Vec<String>| Located {
        path: Some(path),
        origin: origin.to_string(),
        checked,
    };
    if let Some(raw) = input.beast_bin.as_deref().map(str::trim).filter(|raw| !raw.is_empty()) {
        let path = resolve(raw, input);
        checked.push(path.display().to_string());
        if is_executable(&path) {
            return found(path, "BEAST_BIN", checked);
        }
    }
    let beside = input.app_dir.as_ref().map(|dir| dir.join("beast"));
    for (candidate, origin) in beside
        .iter()
        .map(|path| (path.clone(), "app directory".to_string()))
        .chain(input.fixed.iter().map(|path| (path.clone(), path.display().to_string())))
    {
        checked.push(candidate.display().to_string());
        if is_executable(&candidate) {
            return found(candidate, &origin, checked);
        }
    }
    for dir in input.path_env.split(':').filter(|dir| !dir.is_empty()) {
        let candidate = Path::new(dir).join("beast");
        let shown = candidate.display().to_string();
        if checked.contains(&shown) {
            continue;
        }
        checked.push(shown);
        if is_executable(&candidate) {
            return found(candidate, "PATH", checked);
        }
    }
    Located { path: None, origin: String::new(), checked }
}

fn resolve(raw: &str, input: &LocateInput) -> PathBuf {
    let expanded = match (raw.strip_prefix("~/"), &input.home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(raw),
    };
    if expanded.is_absolute() {
        expanded
    } else {
        input.cwd.join(expanded)
    }
}

fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make(dir: &Path, name: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn beast_bin_wins_then_app_dir_then_fixed_then_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for name in ["env", "app", "fixed", "pathdir"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        let env_bin = make(&root.join("env"), "mybeast", 0o755);
        let app_bin = make(&root.join("app"), "beast", 0o755);
        let fixed_bin = make(&root.join("fixed"), "beast", 0o755);
        let path_bin = make(&root.join("pathdir"), "beast", 0o755);
        let mut input = LocateInput {
            beast_bin: Some(env_bin.display().to_string()),
            cwd: root.to_path_buf(),
            app_dir: Some(root.join("app")),
            fixed: vec![fixed_bin.clone()],
            path_env: format!(":{}", root.join("pathdir").display()),
            ..LocateInput::default()
        };
        let got = locate_with(&input);
        assert_eq!((got.path, got.origin.as_str()), (Some(env_bin), "BEAST_BIN"));

        input.beast_bin = Some("relative-and-missing".into());
        let got = locate_with(&input);
        assert_eq!(got.path, Some(app_bin.clone()));
        assert_eq!(got.origin, "app directory");
        // The missing BEAST_BIN was resolved against the cwd and recorded first.
        assert_eq!(got.checked[0], root.join("relative-and-missing").display().to_string());

        fs::remove_file(&app_bin).unwrap();
        assert_eq!(locate_with(&input).path, Some(fixed_bin.clone()));

        fs::remove_file(&fixed_bin).unwrap();
        let got = locate_with(&input);
        assert_eq!((got.path, got.origin.as_str()), (Some(path_bin.clone()), "PATH"));

        fs::remove_file(&path_bin).unwrap();
        let got = locate_with(&input);
        assert_eq!(got.path, None);
        assert_eq!(got.checked.len(), 4, "env, app, fixed, one PATH entry: {:?}", got.checked);
    }

    #[test]
    fn a_file_without_the_execute_bit_is_not_beast() {
        let tmp = tempfile::tempdir().unwrap();
        make(tmp.path(), "beast", 0o644);
        let input =
            LocateInput { app_dir: Some(tmp.path().to_path_buf()), ..LocateInput::default() };
        assert_eq!(locate_with(&input).path, None);
    }

    #[test]
    fn tilde_is_expanded_from_home() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = make(tmp.path(), "b", 0o755);
        let input = LocateInput {
            beast_bin: Some("~/b".into()),
            home: Some(tmp.path().to_path_buf()),
            ..LocateInput::default()
        };
        assert_eq!(locate_with(&input).path, Some(bin));
    }
}
