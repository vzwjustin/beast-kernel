//! `beast app` against the real binaries. The window test needs Xvfb and a built
//! `beast-gui`; it prints why and passes without them.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn beast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_beast"))
}

fn gui_beside_beast() -> Option<PathBuf> {
    let gui = beast().parent()?.join("beast-gui");
    gui.is_file().then_some(gui)
}

fn alone(dir: &Path) -> PathBuf {
    let copy = dir.join("beast");
    std::fs::copy(beast(), &copy).unwrap();
    copy
}

#[test]
fn app_without_a_display_says_so_and_exits_nonzero() {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(beast())
        .arg("app")
        .current_dir(dir.path())
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no display"));
}

#[test]
fn app_that_is_not_installed_says_where_to_get_it() {
    let dir = tempfile::tempdir().unwrap();
    let lonely = alone(dir.path());
    let out = Command::new(lonely)
        .arg("app")
        .current_dir(dir.path())
        .env("DISPLAY", ":99")
        .env("PATH", "")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("beast-gui") && text.contains("not found"), "{text}");
}

#[test]
fn app_opens_a_real_window_on_the_workspace() {
    let Some(gui) = gui_beside_beast() else {
        println!("skipped: no beast-gui built beside beast (cargo build -p beast-gui)");
        return;
    };
    if Command::new("Xvfb")
        .arg("-help")
        .stderr(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .is_err()
    {
        println!("skipped: Xvfb is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let display = format!(":{}", 700 + std::process::id() % 200);
    let mut xvfb = Command::new("Xvfb")
        .args([&display, "-screen", "0", "1000x700x24"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let status = Command::new(beast())
        .arg("app")
        .current_dir(dir.path())
        .env("DISPLAY", &display)
        .env_remove("WAYLAND_DISPLAY")
        .env("LIBGL_ALWAYS_SOFTWARE", "1")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    // The app is a separate process that stays up; find it by its binary and workspace.
    let mut found = false;
    for _ in 0..40 {
        let listing = Command::new("pgrep").args(["-af", gui.to_str().unwrap()]).output().unwrap();
        let text = String::from_utf8_lossy(&listing.stdout).to_string();
        if text.contains(dir.path().to_str().unwrap()) {
            found = true;
            let _ = Command::new("pkill").args(["-f", gui.to_str().unwrap()]).status();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let _ = xvfb.kill();
    let _ = xvfb.wait();
    assert!(found, "beast-gui was not running on the workspace after `beast app`");
}

#[test]
fn the_install_script_puts_both_binaries_and_a_menu_entry_in_a_prefix() {
    let Some(_) = gui_beside_beast() else {
        println!("skipped: no beast-gui built beside beast (cargo build -p beast-gui)");
        return;
    };
    let from = beast().parent().unwrap().to_path_buf();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/install.sh");
    let prefix = tempfile::tempdir().unwrap();
    let out = Command::new("sh")
        .arg(&script)
        .args(["--from", from.to_str().unwrap(), "--prefix", prefix.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let installed = prefix.path().join("bin/beast");
    assert!(prefix.path().join("bin/beast-gui").is_file());
    let version = Command::new(&installed).arg("--version").output().unwrap();
    assert!(version.status.success());
    let entry = std::fs::read_to_string(prefix.path().join("share/applications/beast-gui.desktop"))
        .unwrap();
    assert!(entry.contains(&format!("Exec={}/bin/beast-gui", prefix.path().display())), "{entry}");
    // A source folder with no binaries is refused with the build command.
    let empty = tempfile::tempdir().unwrap();
    let refused = Command::new("sh")
        .arg(&script)
        .args([
            "--from",
            empty.path().to_str().unwrap(),
            "--prefix",
            prefix.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("cargo build --release"));
}
