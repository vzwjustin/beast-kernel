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

The last workspace is stored as one absolute path in `$XDG_CONFIG_HOME/beast-gui/last-workspace` (`~/.config/beast-gui/last-workspace` when that is unset). It is written only for a path that is a directory, never inside a workspace, and holds nothing else. Delete the file to forget it. The theme choice is a second file beside it, `theme`, holding one word (`system`, `dark` or `light`). The app writes nothing else outside the workspace.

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

The layout is a chat, the way the Claude and Codex desktop apps are: a sidebar of tasks and tools, one centred column for the conversation, a composer at the bottom, and a Changes panel on the right.

```
+----------------------------------------------------------+
| Workspace [ path ............ ] [Open] [Browse... Ctrl+O] |
| [Sidebar] branch main   $0.00 . 4 requests . 3 tool calls | [Changes (1)]
+---------+------------------------------------+-----------+
| New task|                       [ the task ] | Changes   |
| Today   | +--------------------------------+ | calc.py M |
|  . task | | Finished - all checks passed   | | -  old    |
| Tools   | +--------------------------------+ | +  new    |
|  > Understand code                           | [Copy diff]|
|  > Review and merge   v Steps (3)            |           |
|  > Run and compare    > Show details         |           |
|  > Debug  +--------------------------------+ |           |
|  > Release| Describe what you want done... | |           |
|  > More   | [folder] [provider]  [Send]    | |           |
| ws-name | +--------------------------------+ |           |
| Settings|                                    |           |
+---------+------------------------------------+-----------+
```

- **Welcome.** With no folder chosen the window shows one sentence about BEAST and one button, **Choose a folder... (Ctrl+O)**. With a folder and no session it shows three starting points that only fill the composer.
- **Sessions** (sidebar) are grouped Today, Yesterday and Earlier by the UTC day of `created_at`, each with a one-line title (the first words of the task, read from the stored `user_instruction`) and a status dot. The list is read from `.beast/beast.db`, opened read-only. Picking one follows it live, as `beast watch` does, through `beast-tui`'s `WatchState`.
- **Reply.** A plain sentence first ("Working...", "Finished - all checks passed", "Stopped: the budget ran out", "Couldn't find beast - set BEAST_BIN or install it") with a next step when there is one. The mapping is `describe_session` and `describe_exit` in `model.rs`, one unit test per case. A chip shows the contract result (verified or not, and how many checks ran; the stored event holds the count, not the check names). **Steps** lists tool calls as cards built from the stored events: shell (command, exit code, output), file read, file write (path and line count), and test runs (passed and failed counts read from the output of a shell call that looks like a test run). A failed card is red and open. **Show details** keeps the raw status, stop reason, meters and transcript.
- **Changes** (right panel) lists the files the session wrote, cross-checked with `git status`, and shows the diff of the selected file from `git diff` (green and red rows, line numbers, monospace, scrolls sideways). **Copy diff** copies the raw diff. The window also runs read-only `git` (`status`, `diff`, `rev-parse`, `symbolic-ref`) in the workspace, with `GIT_OPTIONAL_LOCKS=0`, on a thread of its own: a slow repository does not freeze the window, the panel says "Reading the diff…" until the answer arrives, and an answer that was asked before the workspace, session or selection changed is dropped. In a folder that is not a git repository the panel says so.
- **Composer.** Enter sends, Shift+Enter adds a line, Ctrl+Enter also sends. Stop replaces Send while a task runs and sends `SIGTERM` to the child. Send says on hover why it is off ("Enter a task to send it.", "A task is running...").
- **Tools** (sidebar, under the sessions): five collapsible groups, one row per tool, and a sixth, **More commands**. Which groups are open is kept in memory only. Choosing a tool puts its page in the main pane in place of the conversation; New task, Ctrl+N, Ctrl+K or a session brings the chat back.

  | Group | Tools (each runs `beast ...`) |
  | --- | --- |
  | Understand code | Code search (`code-search`), Impact and imports (`graph --impact`, `--importers`, `--definitions`, `--cycles`), Tests for a change (`tests-for`), Callers of a name (`callers`), Crate genome (`genome snapshot`, `genome drift`) |
  | Review and merge | Merge branches (`merge`), Check diffs together (`conflicts`), Intent of a session (`intent`, `intent diff`), Review a change (`review`) |
  | Run and compare | Compete diffs (`compete`), Find a breaking commit (`bisect`), Task graphs (`tasks plan`, `run`, `status`, and `tasks`), Workers (`workers list`, `jobs`, `serve`, `register`, `submit`, `cancel`, `apply`, `remove`), Benchmarks (`bench run`, `bench compare`) |
  | Debug | Debug script (`debug-script`), Debug a session (`debug`) |
  | Release and trust | Bill of materials (`sbom`), Package a release (`package`, `package --verify`), Extensions (`ext list`, `ext verify`), Lessons (`lessons list`, `find`, `add`) |

  A tool page is a small labelled form with a hint under each field, the workspace shown at the top, defaults filled in (a session field starts as the open session), and **Browse...** for a file or folder field. A line under Run shows the exact command that will run. Run spawns the real `beast --workspace <dir> ...` through the same process module as a task, streams stdout and stderr, and offers Stop. A tool has its own job slot: a task and a tool run side by side, one tool at a time (Run waits while another tool runs), and neither starts or stops the other. While they run the top bar shows a chip, **Running: task** and **Running: <tool>**, each with its own **Stop task** / **Stop tool**, which sends `SIGTERM` to that process only. (Reading subscriptions has its own slot, so changing folder does not stop a running task; that task keeps running in its old folder and its chip names it. `beast connect` has a slot of its own too, one at a time: a connect and a task run side by side, with the chips **Running: connect <id>** and **Running: task** and the buttons **Stop connect** and **Stop task**; the composer's Stop and a folder change end neither the connect nor, for Stop connect, the task.) `workers serve`, which runs until Stop, has a slot of its own and its own chip (**Running: Start a worker**, **Stop worker**), so a running worker does not hold the tool slot: Register, Send a job, Cancel a job, Apply a job's diff and Forget a worker run beside it. Tick boxes are square, so they do not read as radio buttons. The flags are the ones in `beast <command> --help`; `tools.rs` builds the argument list (`argv`) and a unit test asserts it for every tool.

  The result is a card like a reply: one sentence made from the exit code and the output (`describe_tool` in `model.rs`, one test row per tool and outcome), then the command and the raw output under **Show details**. The exit code decides: 0 is the command's good answer, 1 is its "not clean" answer where it has one (a merge conflict, a diff that does not apply, drift, no candidate passing, a blocking review), and anything else is a refusal that quotes `beast`'s own message. A command that needs a live model or a key shows the CLI's own message in the card; the window adds nothing to it.
- **Workers with a shared secret.** The forms for `workers serve`, `register`, `submit` and `cancel` have a masked **Shared secret** field (`apply` and `remove` need none; Send a job also has a tick box that adds `--sandbox`, which asks the worker to sandbox the job and can only add confinement). `beast` takes a secret from a file or from an environment variable named by `--secret-env`, never as a value on the command line; the window uses the variable. It starts `beast` with `BEAST_GUI_SHARED_SECRET` set to the text and passes only `--secret-env BEAST_GUI_SHARED_SECRET`, so the secret is not in the argument list (`ps` shows no value), not in the "Will run:" line, and not in the result card or its details; if a command echoes it, the window shows dots in its place. The window keeps the text in memory only (the form, until it closes) and writes it nowhere: no file, no log. The variable is readable by the same user (`/proc/<pid>/environ`, and `ps e` for your own processes), as with any variable-based secret. The secret must be 16 bytes or more, as `beast` requires. `workers serve` runs until Stop in its own slot. Cancel a job uses the tool slot, so a Send a job started from the same window has to be Stopped first. The connection between worker and coordinator is `beast`'s own and has no TLS.
- **More commands**: every `beast` subcommand without a page, read at run time from `beast --help`. Choosing one shows its `beast <command> --help` and one **Arguments** line (typed as on a command line: spaces separate, quotes group, nothing is expanded), a Run button and the same result card. A test checks that every command in the real `beast --help` has a page or is in this list.
- **Command palette**: typing `/` at the start of the composer lists the tools above it (every word you type must appear in the tool's name, group or description). Up and Down choose, Enter opens the page (the text is not sent), Esc closes the list and leaves your text. Ctrl+Shift+P opens the same list in a small window with its own search box.
- **Subscriptions** (sidebar footer; it starts open only in a window at least 820 px tall, so the sessions and tools above it keep room): runs `beast --workspace <dir> subscriptions --json` and shows Claude, Codex, Cursor and Gemini with the installed and signed-in state `beast` reports. **Connect** is on only for an installed CLI with a non-empty `login_command`; it runs `beast --workspace <dir> connect <id>` and shows its output. It does not read credential files. **Settings** holds the theme choice and where `beast` was found.
- A run sends `beast --workspace <dir> run --task <task> --provider <id> --json`. Providers are `claude`, `codex`, `cursor`, `gemini` and `mock`. `beast run` exits 1 for an unverified session; the window says what that means and keeps the raw text under Show details.

| Shortcut | Does |
| --- | --- |
| Ctrl+O | Choose a folder |
| Enter / Ctrl+Enter | Send the task |
| Ctrl+N | New task |
| Ctrl+K | Focus the composer |
| Ctrl+B | Show or hide the sidebar |
| Ctrl+Shift+D | Show or hide Changes |
| Ctrl+Shift+P | Search the tools |
| `/` at the start of the composer | Search the tools |

The sidebar hides under 720 px of window width and Changes under 1000 px, so a narrow window keeps the conversation. The workspace bar wraps, so a narrow window moves its buttons to a second line and clips nothing. The window opens at 1180x740, will not shrink under 520x420, and starts smaller on a screen that is smaller than that.

**Theme.** A soft dark and a light palette are set once at start-up; the window follows the system preference when `winit` reports one (X11 usually reports none, so it is dark) and Settings can force either. Body text is 15 px. One blue accent is used for the primary action only. Every text and background pair in both palettes is checked against WCAG AA (4.5:1) by a unit test, and the focus ring is 2 px and checked at 3:1. There is no syntax colouring: `egui_extras` with `syntect` would add many crates for a feature that was not asked for, so code and diffs are plain monospace. The theme choice is remembered between runs (the `theme` file above). Text-box and button outlines are checked at 3:1 against the page in both palettes, and a disabled primary button (Send with no task) is grey with readable text, not faded blue.

## Tests

```bash
cargo test -p beast-gui                 # locator, process runner, JSON, rules
cargo test -p beast-cli --test gui      # the same library against the real beast binary
cargo test -p beast-cli --test gui_tools  # every tool page against the real beast binary
```

The second one starts the real `beast` on a temporary workspace: it makes a session with `beast run --script` (a test input), lists it, follows it, checks the database file was not written, runs a task through the model and checks the new session is followed. `gui_tools` fills each tool's form the way the window does, runs it through the model on a temporary git repository (a Cargo project for `sbom`, two branches for `merge`, a history for `bisect`, and so on) and checks the real answer and the sentence for it. The passing half of the debug-script test needs `gdb` and `gcc` and prints a skip reason without them. A model test starts two real processes (a script that sleeps, as the task and as the tool), asserts both are alive at once and that each Stop ends only its own. `gui_tools` also starts a real `beast workers serve`, registers it and sends it a job from the forms, and asserts the secret is in no preview, card or output. The drawing code is checked through egui's accessibility tree: the tests read the labels and roles, press the shortcuts and render a session with a failed test card.

## What was run, and what was not

Run for real: the tests above, and the built `beast-gui` under `Xvfb` (Mesa software GL, no window manager) against temporary workspaces, screenshotted with ImageMagick `import` and read. States seen: the welcome, an empty folder with the starting points, a finished session, a stopped session (`blocked`, repeated failures), a session that edited a file in a git repository and then failed its tests (a real `beast run --script` with a read, a write and `make test`), and the missing-`beast` page. With `xdotool` Ctrl+K, typing, Shift+Enter, Enter (which started a real `beast run`), Ctrl+B and Ctrl+Shift+D were driven. A 1400x900 screen at scale 2 was forced with `WINIT_X11_SCALE_FACTOR` and nothing clipped sideways.

Tools: the sidebar groups, three tool pages (a result, an error and a conflict card), the More commands page, the palette and the narrow window at scale 2 were screenshotted under `Xvfb` and read at 1400x900, and the same layout at 2800x1800 with scale 2. A merge, a code search, a genome snapshot that failed and an `sbom` were run from the window with `xdotool`. Not tested: Browse on a file or folder field under a real portal (the dialog code is unit-tested; a dialog was not opened), `compete --worker`, and `tasks run` with a live model. Not tested: other distributions or library versions, Wayland, a real window manager (focus, title, `StartupWMClass` in `beast-gui.desktop`), the light palette on a real desktop (it was screenshotted under Xvfb at 1400x900: the chat, a tool page, the palette, a result card and its details, the Workers forms and a running tool, and read; no real desktop), a system that reports a dark or light preference, a real HiDPI output, a screen reader (the tree is checked by a test that reads egui's accessibility update, and no screen reader such as Orca was run, so what one speaks, focus order and key handling are unknown), the folder dialog under a real portal (only the `zenity` fallback was run), IME input, a real GPU, a subscription that is installed and signed in, and any provider other than `mock`. Git no longer runs on the UI thread: each piece of work (branch, status, diff) has a 20 second deadline, runs in its own process group, and is killed when the deadline passes or when the view changes under it (a timeout shows "git did not answer in 20s and was stopped" in the Changes panel). That was tested with a real repository and a stand-in `git` script on `PATH` that sleeps; a huge repository is not tested, and a refresh asked while another is running waits for it (up to the deadline) rather than replacing it. Stop is clicked in tests: egui pointer events for Stop task, the composer's Stop and Stop connect, and one real `xdotool` click on Stop task in the real window under Xvfb (`crates/gui/tests/stop_click_x11.rs`, which presses a fixed point of the 1180x740 window, assumes the dark theme and passes with a printed "skipped" without Xvfb, `xdotool` or ImageMagick `import`); Stop on a tool and on a worker was tested through the model only, and a Connect against an installed, signed-in CLI was not run. The window was driven under Xvfb with `xdotool` (`workers serve` started from the form and stopped with Stop tool); two long jobs side by side were seen only through the model test, not in a screenshot. Not packaged: there is no `.deb`, AppImage or Flatpak. `beast-gui.desktop` passes `desktop-file-validate` and is not installed by anything; the app has no icon.

`beast sbom` and `beast package --licenses` read the whole `Cargo.lock`, so the GUI's dependencies appear in them even though the `beast` binary does not contain them.
