//! The real `beast-gui` window under Xvfb: send a task to a stand-in `beast`,
//! click "Stop task" with a real X11 pointer click (`xdotool`), and check that
//! the stand-in got `SIGTERM` and that the window shows the task as stopped.
//!
//! It needs `Xvfb`, `xdotool` and ImageMagick's `import`. Without one of them it
//! prints why and passes, as `crates/cli/tests/app_launch.rs` does.
//!
//! The pointer goes to a fixed point of the 1180x740 window, which a unit test in
//! `src/main.rs` keeps under the "Stop task" button. The window is read back as
//! pixels: the colour the dark theme draws the "Stopped" card in does not appear
//! in the window until the card is shown.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WIDTH: usize = 1180;
const HEIGHT: usize = 740;
/// The "Stop task" button of the top bar while a task runs. See `src/main.rs`.
const STOP_TASK: (u32, u32) = (197, 75);
/// The dark theme's window background, and its caution colour, which the
/// "Stopped" card is drawn in. X11 reports no theme preference, so the app is dark.
const WINDOW_BG: [u8; 3] = [0x1E, 0x21, 0x27];
const CAUTION: [u8; 3] = [0xF0, 0xC6, 0x74];

fn have(program: &str, arg: &str) -> bool {
    Command::new(program).arg(arg).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

/// Kills what the test started, also when an assertion fails.
struct Started(Vec<Child>);

impl Drop for Started {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn xdotool(display: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("xdotool").args(args).env("DISPLAY", display).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The window's pixels as raw RGB, or `None` when they could not be read.
fn shot(display: &str) -> Option<Vec<u8>> {
    let out = Command::new("import")
        .args(["-window", "root", "-crop", &format!("{WIDTH}x{HEIGHT}+0+0"), "+repage"])
        .args(["-depth", "8", "rgb:-"])
        .env("DISPLAY", display)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    (out.status.success() && out.stdout.len() == WIDTH * HEIGHT * 3).then_some(out.stdout)
}

fn count(pixels: &[u8], colour: [u8; 3]) -> usize {
    pixels.as_chunks::<3>().0.iter().filter(|pixel| **pixel == colour).count()
}

/// Poll `check` for up to `seconds`.
fn within<T>(seconds: u64, mut check: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        if let Some(found) = check() {
            return Some(found);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// A `beast` that records its pid, waits, and on `SIGTERM` leaves a marker and
/// dies of the signal, as the real one does. Every other command ends at once.
fn stand_in(dir: &Path) {
    let script = dir.join("beast");
    std::fs::write(
        &script,
        "#!/bin/sh\nd=\"$(dirname \"$0\")\"\nfor a in \"$@\"; do case \"$a\" in run)\n\
         echo $$ > \"$d/run.pid\"\n\
         trap 'kill $child 2>/dev/null; echo terminated > \"$d/ended\"; trap - TERM; kill -TERM $$' TERM\n\
         sleep 60 &\nchild=$!\nwait $child\nexit 0;; esac; done\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
}

#[test]
fn a_real_click_on_stop_task_ends_the_task_and_the_window_shows_it_stopped() {
    for (program, arg) in [("Xvfb", "-help"), ("xdotool", "--version"), ("import", "-version")] {
        if !have(program, arg) {
            println!("skipped: {program} is not installed");
            return;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    stand_in(dir.path());
    let workspace = dir.path().join("ws");
    std::fs::create_dir(&workspace).unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();

    let display = format!(":{}", 900 + std::process::id() % 90);
    let mut started = Started(Vec::new());
    started.0.push(
        Command::new("Xvfb")
            .args([&display, "-screen", "0", "1400x900x24"])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    within(20, || xdotool(&display, &["getdisplaygeometry"]))
        .expect("Xvfb did not start; the display may be in use");
    started.0.push(
        Command::new(env!("CARGO_BIN_EXE_beast-gui"))
            .arg(&workspace)
            .env("DISPLAY", &display)
            .env_remove("WAYLAND_DISPLAY")
            .env("BEAST_BIN", dir.path().join("beast"))
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &home)
            .env("LIBGL_ALWAYS_SOFTWARE", "1")
            .spawn()
            .unwrap(),
    );
    let window =
        within(30, || xdotool(&display, &["search", "--onlyvisible", "--name", "^BEAST$"]))
            .expect("the window did not open")
            .lines()
            .next()
            .unwrap()
            .to_string();
    // The first frame is drawn when the window background is on screen.
    within(30, || shot(&display).filter(|pixels| count(pixels, WINDOW_BG) > 100_000))
        .expect("the window was never drawn");

    // Type the task and send it with the keyboard; the click under test is on Stop.
    xdotool(&display, &["windowfocus", &window]).expect("focus the window");
    xdotool(&display, &["key", "ctrl+k"]).unwrap();
    xdotool(&display, &["type", "--delay", "30", "keep going"]).unwrap();
    xdotool(&display, &["key", "Return"]).unwrap();
    within(20, || dir.path().join("run.pid").is_file().then_some(()))
        .expect("the task never started");
    // While it runs the window has no card in the caution colour.
    let running = shot(&display).expect("a screenshot while the task runs");
    assert_eq!(count(&running, CAUTION), 0, "the stopped card is shown before Stop was clicked");
    assert!(!dir.path().join("ended").exists());

    // A real pointer click on Stop task.
    let (x, y) = (STOP_TASK.0.to_string(), STOP_TASK.1.to_string());
    xdotool(&display, &["mousemove", &x, &y, "click", "1"]).unwrap();

    within(20, || dir.path().join("ended").is_file().then_some(()))
        .expect("the stand-in beast never got SIGTERM: the click did not reach Stop");
    // Stopped by a signal: the window says "Stopped: you cancelled the run" in the
    // caution colour, in a card with a border of it.
    let stopped = within(20, || shot(&display).filter(|pixels| count(pixels, CAUTION) > 200));
    assert!(stopped.is_some(), "the window does not show the stopped card");
}
