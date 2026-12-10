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

The `accesskit` feature of `eframe` is on, so the window offers an accessibility tree to AT-SPI. The text boxes are labelled by their captions, and a button's shortcut is part of its name (`Send Enter`).

Building needs no GTK, X11 or Wayland development packages: `winit`, `glutin` and `xkbcommon` load their libraries at run time. Running needs, on the machine, an OpenGL driver (Mesa is enough, including software rendering), `libxkbcommon-x11.so` for an X11 session, and `libxkbcommon.so` plus the Wayland client libraries for a Wayland session. On Debian or Ubuntu the X11 one is `libxkbcommon-x11-0`. Without it `winit` panics at start-up; this was seen on the machine this was built on, before installing it.

## The beast binary

It looks for an executable named `beast` in this order:

1. `BEAST_BIN`
2. The directory that contains `beast-gui`
3. `/usr/local/bin/beast`
4. `PATH`

This is the Mac order without `/opt/homebrew/bin`, which is a Homebrew path on Apple silicon. When none is found the window lists every path it checked and offers Check again. Child processes get `beast`'s directory and `/usr/local/bin` put first on `PATH`, so the official CLIs next to `beast` are found.

## What the window does

The layout is a chat, the way the Claude and Codex desktop apps are: a sidebar of tasks, one centred column for the conversation, a composer at the bottom, and a Changes panel on the right.

```
+----------------------------------------------------------+
| Workspace [ path ............ ] [Open] [Browse... Ctrl+O] |
| [Sidebar] branch main   $0.00 . 4 requests . 3 tool calls | [Changes (1)]
+---------+------------------------------------+-----------+
| New task|                       [ the task ] | Changes   |
| Today   | +--------------------------------+ | calc.py M |
|  . task | | Finished - all checks passed   | | -  old    |
| Earlier | +--------------------------------+ | +  new    |
|  . task | verified (3 checks)                | [Copy diff]|
|         | v Steps (3)  Read / Edit / Tests   |           |
| ws-name | > Show details                     |           |
| Settings| +--------------------------------+ |           |
| Subscr. | | Describe what you want done... | |           |
|         | | [folder] [provider]  [Send Enter]|           |
+---------+------------------------------------+-----------+
```

- **Welcome.** With no folder chosen the window shows one sentence about BEAST and one button, **Choose a folder... (Ctrl+O)**. With a folder and no session it shows three starting points that only fill the composer.
- **Sessions** (sidebar) are grouped Today, Yesterday and Earlier by the UTC day of `created_at`, each with a one-line title (the first words of the task, read from the stored `user_instruction`) and a status dot. The list is read from `.beast/beast.db`, opened read-only. Picking one follows it live, as `beast watch` does, through `beast-tui`'s `WatchState`.
- **Reply.** A plain sentence first ("Working...", "Finished - all checks passed", "Stopped: the budget ran out", "Couldn't find beast - set BEAST_BIN or install it") with a next step when there is one. The mapping is `describe_session` and `describe_exit` in `model.rs`, one unit test per case. A chip shows the contract result (verified or not, and how many checks ran; the stored event holds the count, not the check names). **Steps** lists tool calls as cards built from the stored events: shell (command, exit code, output), file read, file write (path and line count), and test runs (passed and failed counts read from the output of a shell call that looks like a test run). A failed card is red and open. **Show details** keeps the raw status, stop reason, meters and transcript.
- **Changes** (right panel) lists the files the session wrote, cross-checked with `git status`, and shows the diff of the selected file from `git diff` (green and red rows, line numbers, monospace, scrolls sideways). **Copy diff** copies the raw diff. The window now also runs read-only `git` (`status`, `diff`, `rev-parse`, `symbolic-ref`) in the workspace, with `GIT_OPTIONAL_LOCKS=0`. In a folder that is not a git repository the panel says so.
- **Composer.** Enter sends, Shift+Enter adds a line, Ctrl+Enter also sends. Stop replaces Send while a task runs and sends `SIGTERM` to the child. Send says on hover why it is off ("Enter a task to send it.", "BEAST is busy...").
- **Subscriptions** (sidebar footer): runs `beast --workspace <dir> subscriptions --json` and shows Claude, Codex, Cursor and Gemini with the installed and signed-in state `beast` reports. **Connect** is on only for an installed CLI with a non-empty `login_command`; it runs `beast --workspace <dir> connect <id>` and shows its output. It does not read credential files. **Settings** holds the theme choice and where `beast` was found.
- A run sends `beast --workspace <dir> run --task <task> --provider <id> --json`. Providers are `claude`, `codex`, `cursor`, `gemini` and `mock`. `beast run` exits 1 for an unverified session; the window says what that means and keeps the raw text under Show details.

| Shortcut | Does |
| --- | --- |
| Ctrl+O | Choose a folder |
| Enter / Ctrl+Enter | Send the task |
| Ctrl+N | New task |
| Ctrl+K | Focus the composer |
| Ctrl+B | Show or hide the sidebar |
| Ctrl+Shift+D | Show or hide Changes |

The sidebar hides under 720 px of window width and Changes under 1000 px, so a narrow window keeps the conversation. The window opens at 1180x740, will not shrink under 520x420, and starts smaller on a screen that is smaller than that.

**Theme.** A soft dark and a light palette are set once at start-up; the window follows the system preference when `winit` reports one (X11 usually reports none, so it is dark) and Settings can force either. Body text is 15 px. One blue accent is used for the primary action only. Every text and background pair in both palettes is checked against WCAG AA (4.5:1) by a unit test, and the focus ring is 2 px and checked at 3:1. There is no syntax colouring: `egui_extras` with `syntect` would add many crates for a feature that was not asked for, so code and diffs are plain monospace. The theme choice is not remembered between runs.

## Tests

```bash
cargo test -p beast-gui                 # locator, process runner, JSON, rules
cargo test -p beast-cli --test gui      # the same library against the real beast binary
```

The second one starts the real `beast` on a temporary workspace: it makes a session with `beast run --script` (a test input), lists it, follows it, checks the database file was not written, runs a task through the model and checks the new session is followed. The drawing code is checked through egui's accessibility tree: the tests read the labels and roles, press the shortcuts and render a session with a failed test card.

## What was run, and what was not

Run for real: the tests above, and the built `beast-gui` under `Xvfb` (Mesa software GL, no window manager) against temporary workspaces, screenshotted with ImageMagick `import` and read. States seen: the welcome, an empty folder with the starting points, a finished session, a stopped session (`blocked`, repeated failures), a session that edited a file in a git repository and then failed its tests (a real `beast run --script` with a read, a write and `make test`), and the missing-`beast` page. With `xdotool` Ctrl+K, typing, Shift+Enter, Enter (which started a real `beast run`), Ctrl+B and Ctrl+Shift+D were driven. A 1400x900 screen at scale 2 was forced with `WINIT_X11_SCALE_FACTOR` and nothing clipped sideways.

Not tested: other distributions or library versions, Wayland, a real window manager (focus, title, `StartupWMClass` in `beast-gui.desktop`), the light palette on a real desktop (it is unit-tested for contrast and was not screenshotted), a system that reports a dark or light preference, a real HiDPI output, a screen reader (the tree is checked by a test that reads egui's accessibility update, and no screen reader such as Orca was run, so what one speaks, focus order and key handling are unknown), the folder dialog under a real portal (only the `zenity` fallback was run), IME input, a real GPU, a subscription that is installed and signed in, and any provider other than `mock`. Git is run on the UI thread, so a huge repository can make the window pause. Not packaged: there is no `.deb`, AppImage or Flatpak. `beast-gui.desktop` passes `desktop-file-validate` and is not installed by anything; the app has no icon.

`beast sbom` and `beast package --licenses` read the whole `Cargo.lock`, so the GUI's dependencies appear in them even though the `beast` binary does not contain them.
