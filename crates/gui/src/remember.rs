//! The last workspace, kept between launches.
//!
//! It lives in the user's config directory (`$XDG_CONFIG_HOME/beast-gui/`, or
//! `~/.config/beast-gui/`), never in a workspace or the repository. The file holds
//! one path and nothing else: no token, no credential, no history. The theme
//! choice is a second file there (`theme`), one word: `system`, `dark` or `light`.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const DIR: &str = "beast-gui";
const FILE: &str = "last-workspace";
const THEME_FILE: &str = "theme";

/// Which look the window uses: follow the desktop, or force one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeChoice {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemeChoice {
    /// The word stored in the file.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [Self::System, Self::Dark, Self::Light].into_iter().find(|choice| choice.word() == word)
    }
}

/// The remembered theme choice. `None` when nothing is stored or the file holds
/// anything but one of the three words.
#[must_use]
pub fn load_theme(dir: &Path) -> Option<ThemeChoice> {
    let text = std::fs::read_to_string(dir.join(THEME_FILE)).ok()?;
    ThemeChoice::from_word(text.trim())
}

/// Remember the theme choice.
///
/// # Errors
/// When the config directory cannot be created or the file cannot be written.
pub fn save_theme(dir: &Path, choice: ThemeChoice) -> io::Result<()> {
    write_in(dir, THEME_FILE, format!("{}\n", choice.word()).as_bytes())
}

/// Write `name` in `dir` beside a temporary file and rename it, so a crash leaves the old value.
fn write_in(dir: &Path, name: &str, content: &[u8]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let temp = dir.join(format!("{name}.tmp"));
    std::fs::write(&temp, content)?;
    std::fs::rename(&temp, dir.join(name))
}

/// The directory the app keeps its own settings in, or `None` when neither
/// `XDG_CONFIG_HOME` nor `HOME` names an absolute path.
#[must_use]
pub fn config_dir() -> Option<PathBuf> {
    config_dir_from(std::env::var_os("XDG_CONFIG_HOME"), std::env::var_os("HOME"))
}

/// The XDG rule: a relative `XDG_CONFIG_HOME` is invalid and is ignored.
fn config_dir_from(
    xdg_config_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let absolute = |value: std::ffi::OsString| {
        let path = PathBuf::from(value);
        path.is_absolute().then_some(path)
    };
    let base = xdg_config_home
        .and_then(absolute)
        .or_else(|| home.and_then(absolute).map(|home| home.join(".config")))?;
    Some(base.join(DIR))
}

/// The workspace to open: the one named on the command line, else the
/// remembered one, else the current directory.
#[must_use]
pub fn startup_workspace(argument: Option<PathBuf>, config: Option<&Path>) -> PathBuf {
    argument
        .or_else(|| config.and_then(load))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_default()
}

/// The remembered workspace. `None` when nothing is stored, the file is
/// unreadable, or the stored path is not a directory any more.
#[must_use]
pub fn load(dir: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(dir.join(FILE)).ok()?;
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    if bytes.is_empty() {
        return None;
    }
    let path = PathBuf::from(OsStr::from_bytes(bytes));
    (path.is_absolute() && path.is_dir()).then_some(path)
}

/// Remember `workspace`. A relative path is not stored; a path with a newline
/// is not stored either, because the file is one line.
///
/// # Errors
/// When the config directory cannot be created or the file cannot be written.
pub fn save(dir: &Path, workspace: &Path) -> io::Result<()> {
    let bytes = workspace.as_os_str().as_bytes();
    if !workspace.is_absolute() || bytes.contains(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only an absolute path on one line is remembered",
        ));
    }
    let mut content = bytes.to_vec();
    content.push(b'\n');
    write_in(dir, FILE, &content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn xdg_config_home_wins_then_home_dot_config() {
        let dir = |xdg: Option<&str>, home: Option<&str>| {
            config_dir_from(xdg.map(OsString::from), home.map(OsString::from))
        };
        assert_eq!(dir(Some("/x/conf"), Some("/h")), Some(PathBuf::from("/x/conf/beast-gui")));
        assert_eq!(dir(None, Some("/h")), Some(PathBuf::from("/h/.config/beast-gui")));
        // A relative XDG_CONFIG_HOME is ignored, as the XDG spec says.
        assert_eq!(dir(Some("rel"), Some("/h")), Some(PathBuf::from("/h/.config/beast-gui")));
        assert_eq!(dir(Some(""), Some("/h")), Some(PathBuf::from("/h/.config/beast-gui")));
        assert_eq!(dir(None, None), None);
        assert_eq!(dir(Some("rel"), Some("rel")), None);
    }

    #[test]
    fn a_saved_workspace_is_loaded_back() {
        let config = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let dir = config.path().join("nested").join("beast-gui");
        assert_eq!(load(&dir), None);
        save(&dir, workspace.path()).unwrap();
        assert_eq!(load(&dir), Some(workspace.path().to_path_buf()));
        // Saving again replaces the value and leaves no temporary file.
        let other = tempfile::tempdir().unwrap();
        save(&dir, other.path()).unwrap();
        assert_eq!(load(&dir), Some(other.path().to_path_buf()));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn the_command_line_beats_the_remembered_workspace_which_beats_the_current_directory() {
        let config = tempfile::tempdir().unwrap();
        let remembered = tempfile::tempdir().unwrap();
        let given = PathBuf::from("/given");
        assert_eq!(startup_workspace(None, Some(config.path())), std::env::current_dir().unwrap());
        save(config.path(), remembered.path()).unwrap();
        assert_eq!(startup_workspace(None, Some(config.path())), remembered.path().to_path_buf());
        assert_eq!(startup_workspace(Some(given.clone()), Some(config.path())), given);
        assert_eq!(startup_workspace(None, None), std::env::current_dir().unwrap());
    }

    #[test]
    fn a_path_with_spaces_and_non_utf8_bytes_round_trips() {
        let config = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let odd = root.path().join(OsStr::from_bytes(b"my work \xff dir"));
        std::fs::create_dir(&odd).unwrap();
        save(config.path(), &odd).unwrap();
        assert_eq!(load(config.path()), Some(odd));
    }

    #[test]
    fn a_missing_or_stale_workspace_is_not_loaded() {
        let config = tempfile::tempdir().unwrap();
        let gone = {
            let workspace = tempfile::tempdir().unwrap();
            save(config.path(), workspace.path()).unwrap();
            workspace.path().to_path_buf()
        };
        assert!(!gone.exists());
        assert_eq!(load(config.path()), None);
        // A file that is a path to a regular file, a relative path and an empty file are refused.
        let file = config.path().join("a-file");
        std::fs::write(&file, "x").unwrap();
        std::fs::write(config.path().join(FILE), format!("{}\n", file.display())).unwrap();
        assert_eq!(load(config.path()), None);
        std::fs::write(config.path().join(FILE), "relative/dir\n").unwrap();
        assert_eq!(load(config.path()), None);
        std::fs::write(config.path().join(FILE), "").unwrap();
        assert_eq!(load(config.path()), None);
    }

    #[test]
    fn the_theme_choice_is_kept_as_one_word_beside_the_workspace() {
        let config = tempfile::tempdir().unwrap();
        let dir = config.path().join("beast-gui");
        assert_eq!(load_theme(&dir), None);
        for choice in [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::System] {
            save_theme(&dir, choice).unwrap();
            assert_eq!(load_theme(&dir), Some(choice));
        }
        save_theme(&dir, ThemeChoice::Light).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("theme")).unwrap(), "light\n");
        // The workspace file is not touched, and no temporary file is left.
        assert_eq!(load(&dir), None);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // Anything but one of the three words is ignored.
        std::fs::write(dir.join("theme"), "solarized\n").unwrap();
        assert_eq!(load_theme(&dir), None);
        std::fs::write(dir.join("theme"), "").unwrap();
        assert_eq!(load_theme(&dir), None);
    }

    #[test]
    fn a_relative_path_or_a_newline_is_refused_and_nothing_is_written() {
        let config = tempfile::tempdir().unwrap();
        let dir = config.path().join("beast-gui");
        assert!(save(&dir, Path::new("relative")).is_err());
        assert!(save(&dir, Path::new("/tmp/a\nb")).is_err());
        assert!(!dir.exists());
    }
}
