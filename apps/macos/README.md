# BEAST for Mac

This is a native Mac app. The window is SwiftUI and AppKit: `NavigationSplitView`, `List`, `TextField`, `Button`, `TextEditor`, and `Form`. It does not embed a browser, it does not import WebKit, and it does not load a URL.

The app spawns the local `beast` CLI. It does not read subscription tokens. The official CLI's own sandbox is outside BEAST's path jail.

Linux cannot compile it. This tree has no Swift compiler on Linux, and `build-app.sh` exits unless `uname` is Darwin.

## Build on a Mac

From `apps/macos`:

```bash
./build-app.sh
```

The script runs `swiftc -parse-as-library` against the macOS SDK from `xcrun --show-sdk-path`. It targets `arm64-apple-macosx14`, and `x86_64-apple-macosx14` as well when `lipo` is available. The product is `apps/macos/BEAST.app` with `Contents/MacOS/BEAST`, `Contents/Info.plist`, and `Contents/PkgInfo`.

macOS 14 or later. No third-party packages and no storyboard. The language mode is Swift 5 so the Observation macros are not required for a command-line `swiftc` build.

## The beast binary

The app does not download a CLI. It looks for an executable named `beast` in this order:

1. `BEAST_BIN`
2. The directory that contains `BEAST.app`
3. `/opt/homebrew/bin/beast`
4. `/usr/local/bin/beast`
5. `PATH`

From the repository:

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

Or point at the file:

```bash
export BEAST_BIN="$PWD/target/release/beast"
```

A Finder launch does not inherit a shell `PATH`. Set `BEAST_BIN`, or install `beast` in one of the locations above, then open the app. Child processes get that binary's directory, `/opt/homebrew/bin`, and `/usr/local/bin` prepended to `PATH` so the official CLIs next to `beast` can be found. The app does not print that environment.

## What the window does

- **File > Open Workspace** uses `NSOpenPanel` for a directory. The first launch uses the current directory. The last chosen path is stored in UserDefaults under `engineering.beast.macos.workspace`.
- **Subscriptions** lists Claude, Codex, Cursor, and Gemini. The app runs `beast --workspace <dir> subscriptions --json` and decodes `id`, `name`, `installed`, `signed_in` (bool or null), `detail`, `login_command`, `can_run`, `reads_token_files`, and `docs_url`. If this build of `beast` has no such command, the sidebar shows the process stderr and the status `subscriptions command unavailable`.
- **Connect** is enabled only when that record has `installed` true and a non-empty `login_command`. It runs `beast --workspace <dir> connect <id>` and shows stdout and stderr in a text view. It does not read credential files and it does not execute `login_command` itself.
- **Run** sends `beast --workspace <dir> run --task <task> --provider <id> --json`. The provider picker is `claude`, `codex`, `cursor`, `gemini`, and `mock`. Run stays off when that subscription's `can_run` is false, and it stays off for a subscription `beast` has not reported. `mock` is the local scripted provider. A `ProgressView` is visible while a process runs. Pipes are read with `readabilityHandler` so the main thread is not blocked.

`BEAST.entitlements` is an empty property list. It does not enable the App Sandbox and it does not request the network client entitlement. Spawning a local process does not need that entitlement. `build-app.sh` ad-hoc signs the bundle when `codesign` is present.

If the `beast` binary you found has no `subscriptions` command, the sidebar shows that process stderr and the status `subscriptions command unavailable`. A binary that has the command prints JSON for Claude Code, Codex, Gemini CLI, and Cursor Agent. The app does not pretend a missing command succeeded.
