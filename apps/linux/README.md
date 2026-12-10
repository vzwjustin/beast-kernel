# BEAST for Linux

A native desktop window for the local `beast` CLI, the counterpart of `apps/macos`. It is drawn with `egui`/`eframe` (pure Rust, OpenGL through `glow`, X11 and Wayland through `winit`). It embeds no browser, has no web view, and loads no URL.

Like the Mac app it spawns the local `beast` CLI. It does not read subscription tokens or credential files, and it does not use the network. The official CLI's own sandbox is outside BEAST's path jail.

The crate is `crates/gui` (`beast-gui`). The logic that is not drawing is the library: finding `beast`, spawning it, parsing its JSON, the session list and the follow state. `src/main.rs` only draws that model. `beast` itself does not link the GUI; it is not in the workspace `default-members`.

## Build and run

```bash
cargo build --release -p beast-gui -p beast-cli
export BEAST_BIN="$PWD/target/release/beast"
target/release/beast-gui [WORKSPACE]
```

`WORKSPACE` is the workspace to open. Without it the app opens the last workspace it remembers, and without that the current directory. The window has a text box for another path and a **Browse…** button that opens a folder dialog.

The dialog is `rfd` with its xdg-desktop-portal backend, so no GTK is linked. `rfd` talks to the portal through `libdbus` loaded at run time, and falls back to the `zenity` program. With neither, Browse shows "No folder was chosen" and you type the path.

The last workspace is stored as one absolute path in `$XDG_CONFIG_HOME/beast-gui/last-workspace` (`~/.config/beast-gui/last-workspace` when that is unset). It is written only for a path that is a directory, never inside a workspace, and holds nothing else. Delete the file to forget it. The app writes nothing else outside the workspace.

The `accesskit` feature of `eframe` is on, so the window offers an accessibility tree to AT-SPI. The text boxes are labelled by their captions.

Building needs no GTK, X11 or Wayland development packages: `winit`, `glutin` and `xkbcommon` load their libraries at run time. Running needs, on the machine, an OpenGL driver (Mesa is enough, including software rendering), `libxkbcommon-x11.so` for an X11 session, and `libxkbcommon.so` plus the Wayland client libraries for a Wayland session. On Debian or Ubuntu the X11 one is `libxkbcommon-x11-0`. Without it `winit` panics at start-up; this was seen on the machine this was built on, before installing it.

## The beast binary

It looks for an executable named `beast` in this order:

1. `BEAST_BIN`
2. The directory that contains `beast-gui`
3. `/usr/local/bin/beast`
4. `PATH`

This is the Mac order without `/opt/homebrew/bin`, which is a Homebrew path on Apple silicon. When none is found the window lists every path it checked and offers Check again. Child processes get `beast`'s directory and `/usr/local/bin` put first on `PATH`, so the official CLIs next to `beast` are found.

## What the window does

- **Subscriptions** (sidebar): runs `beast --workspace <dir> subscriptions --json` and shows Claude, Codex, Cursor and Gemini with the installed and signed-in state `beast` reports. A `beast` without that command shows its stderr and the status `subscriptions command unavailable`.
- **Connect** is on only for an installed CLI with a non-empty `login_command`. It runs `beast --workspace <dir> connect <id>` and shows its output. It does not read credential files and does not run `login_command` itself.
- **Run** sends `beast --workspace <dir> run --task <task> --provider <id> --json`. Providers are `claude`, `codex`, `cursor`, `gemini` and `mock`. It is off while that subscription's `can_run` is false. The result shows the exit code and the pretty-printed JSON. `beast run` exits 1 for an unverified session, and the window shows that code.
- **Sessions** (sidebar) and the **Session** tab are in this app and not in the Mac one. The list is read from `.beast/beast.db`, opened read-only, newest first. Picking one follows it live, as `beast watch` does: status, verdict, the call in flight, the cost, request and tool-call counters, and the transcript. The newest session is selected when the app opens, and a run started from the window selects the session it creates. The view folds events with `beast-tui`'s own `WatchState`, so the terminal and this window agree. Budget limits are not shown as bars.
- **Cancel** sends `SIGTERM` to the running child.

## Tests

```bash
cargo test -p beast-gui                 # locator, process runner, JSON, rules
cargo test -p beast-cli --test gui      # the same library against the real beast binary
```

The second one starts the real `beast` on a temporary workspace: it makes a session with `beast run --script` (a test input), lists it, follows it, checks the database file was not written, runs a task through the model and checks the new session is followed. The drawing code has no unit test.

## What was run, and what was not

Run for real: the tests above, and the built `beast-gui` under `Xvfb` (Mesa software GL) against a temporary workspace with a real session, screenshotted with ImageMagick `import`. With `xdotool` a task was typed into the Task box and Return pressed; `beast run` ran and the window followed the new session.

Not tested: other distributions or library versions, Wayland, a real window manager (focus, title, `StartupWMClass` in `beast-gui.desktop`), HiDPI on a real HiDPI output (scale 1.5 and 2 were forced with `WINIT_X11_SCALE_FACTOR` under Xvfb and drew correctly), a screen reader (the tree is checked by a test that reads egui's accessibility update, and no screen reader such as Orca was run, so what one speaks, focus order and key handling are unknown), the folder dialog under a real portal (only the `zenity` fallback was run), IME input, a real GPU, a subscription that is installed and signed in (Connect was never run here), and any provider other than `mock`. Not packaged: there is no `.deb`, AppImage or Flatpak. `beast-gui.desktop` passes `desktop-file-validate` and is not installed by anything; the app has no icon.

`beast sbom` and `beast package --licenses` read the whole `Cargo.lock`, so the GUI's dependencies appear in them even though the `beast` binary does not contain them.
