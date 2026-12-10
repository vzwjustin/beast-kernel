//! Filesystem sandbox for one command.
//!
//! `unshare --net` only isolates the network. It is not a filesystem sandbox.
//! A command runs here only when bubblewrap (`bwrap`) is executable and the
//! generated mount list has a single writable bind: the working directory.
//! Anything else fails closed. There is no `sh -c` fallback.

use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Which filesystem sandbox runs a shell command when one is asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    /// Bubblewrap when it can start here, otherwise Landlock when the kernel
    /// and the helper binary allow it, otherwise the command is refused.
    #[default]
    Auto,
    /// Bubblewrap only.
    Bwrap,
    /// Landlock only, through the `beast-landlock-exec` helper.
    Landlock,
}

/// How the shell's filesystem sandbox is built. The default is [`SandboxBackend::Auto`]
/// with no toolchains exposed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SandboxSettings {
    pub backend: SandboxBackend,
    /// Bubblewrap only: also expose the host's Rust and Node toolchains
    /// (`$CARGO_HOME` bin, registry and git, `$RUSTUP_HOME`, and the install
    /// prefix of `cargo`, `rustc`, `node` and `npm` found on `PATH`) read-only
    /// and put their `bin` directories on `PATH`, so a build or test command
    /// can run. Nothing else of `$HOME` is exposed, and the workspace stays the
    /// only writable tree.
    pub toolchains: bool,
}

/// The sandbox a shell call runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    Bwrap,
    Landlock,
}

/// Pick the sandbox for `preference`. `bwrap` and `landlock` report whether
/// that one can run here; each is asked only when the choice needs it. The
/// error says why nothing could be chosen and always contains
/// `filesystem sandbox unavailable`.
pub(crate) fn decide(
    preference: SandboxBackend,
    bwrap: &dyn Fn() -> Result<(), String>,
    landlock: &dyn Fn() -> Result<(), String>,
) -> Result<Chosen, String> {
    match preference {
        SandboxBackend::Bwrap => bwrap().map(|()| Chosen::Bwrap),
        SandboxBackend::Landlock => landlock().map(|()| Chosen::Landlock),
        SandboxBackend::Auto => match bwrap() {
            Ok(()) => Ok(Chosen::Bwrap),
            Err(bwrap_error) => match landlock() {
                Ok(()) => Ok(Chosen::Landlock),
                Err(landlock_error) => {
                    Err(phrase(format!("{bwrap_error}; and landlock: {landlock_error}")))
                }
            },
        },
    }
}

/// [`decide`] with the real probes of this machine.
pub(crate) fn choose_backend(preference: SandboxBackend) -> Result<Chosen, String> {
    decide(preference, &bwrap_usable, &|| crate::landlock::landlock_usable().map(|_| ()))
}

/// Whether bubblewrap can start a sandbox of the kind this module builds
/// (new network, pid and proc namespaces), found by running one. The answer is
/// kept for the life of the process.
fn bwrap_usable() -> Result<(), String> {
    static CACHED: OnceLock<Result<(), String>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            let probe = probe_filesystem_sandbox("bwrap");
            if !probe.available {
                return Err(probe.detail);
            }
            let located = locate_executable("bwrap").map_err(phrase)?;
            let output = Command::new(&located)
                .args([
                    "--unshare-net",
                    "--unshare-pid",
                    "--ro-bind",
                    "/",
                    "/",
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "true",
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|error| phrase(format!("bwrap did not start: {error}")))?;
            if output.status.success() {
                Ok(())
            } else {
                Err(phrase(format!(
                    "bwrap cannot start a sandbox here: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )))
            }
        })
        .clone()
}

/// Host directories a sandboxed build or test command may read, found on this
/// machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Toolchains {
    /// Mounted read-only at the same path.
    pub read_only: Vec<PathBuf>,
    /// Added to the end of the sandbox's `PATH`.
    pub bin: Vec<PathBuf>,
    /// Set in the sandbox (`CARGO_HOME`, `RUSTUP_HOME`).
    pub env: Vec<(String, String)>,
}

/// The toolchains of this machine's environment, for a sandbox whose writable
/// directory is `cwd`.
pub(crate) fn host_toolchains(cwd: &Path) -> Toolchains {
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let home = var("HOME");
    let path = std::env::var_os("PATH").unwrap_or_default();
    toolchains_from(home.as_deref(), var("CARGO_HOME"), var("RUSTUP_HOME"), &path, cwd)
}

/// [`host_toolchains`] from explicit inputs. `$CARGO_HOME/config.toml` and
/// `credentials.toml` are never mounted: only `bin`, `registry` and `git`.
pub(crate) fn toolchains_from(
    home: Option<&Path>,
    cargo_home: Option<PathBuf>,
    rustup_home: Option<PathBuf>,
    path: &OsStr,
    cwd: &Path,
) -> Toolchains {
    let mut found = Toolchains::default();
    let home_real = home.and_then(|home| home.canonicalize().ok());
    // A directory the sandbox can mount: real, not the root, not where the
    // command writes, and not a parent of that.
    let usable = |dir: &Path| -> Option<PathBuf> {
        let real = dir.canonicalize().ok()?;
        (real.is_dir()
            && real.parent().is_some()
            && !real.starts_with(cwd)
            && !cwd.starts_with(&real)
            && !SYSTEM_DIRS.iter().any(|system| real.starts_with(system)))
        .then_some(real)
    };
    let cargo_home = cargo_home.or_else(|| home.map(|home| home.join(".cargo")));
    if let Some(root) = cargo_home {
        for sub in ["bin", "registry", "git"] {
            if let Some(real) = usable(&root.join(sub)) {
                if sub == "bin" {
                    found.bin.push(real.clone());
                }
                found.read_only.push(real);
            }
        }
        if !found.read_only.is_empty() {
            found.env.push(("CARGO_HOME".into(), root.display().to_string()));
        }
    }
    let rustup_home = rustup_home.or_else(|| home.map(|home| home.join(".rustup")));
    if let Some(root) = rustup_home {
        if let Some(real) = usable(&root) {
            found.read_only.push(real);
            found.env.push(("RUSTUP_HOME".into(), root.display().to_string()));
        }
    }
    // The install prefix of a tool found on PATH outside the system
    // directories, such as /opt/node22 or ~/.nvm/versions/node/v20.
    for program in ["cargo", "rustc", "node", "npm"] {
        let Some(bin_dir) = std::env::split_paths(path)
            .find(|dir| dir.join(program).is_file())
            .and_then(|dir| usable(&dir))
        else {
            continue;
        };
        if found.read_only.iter().any(|mounted| bin_dir.starts_with(mounted)) {
            if !found.bin.contains(&bin_dir) {
                found.bin.push(bin_dir);
            }
            continue;
        }
        let prefix = bin_dir
            .parent()
            .filter(|_| bin_dir.file_name().is_some_and(|name| name == "bin"))
            // Not $HOME, and not a direct child of it such as ~/.local, which
            // also holds share/ and state/: those tools get only their bin dir.
            .filter(|prefix| {
                home_real
                    .as_deref()
                    .is_none_or(|home| *prefix != home && prefix.parent() != Some(home))
            })
            .and_then(usable);
        found.read_only.push(prefix.unwrap_or_else(|| bin_dir.clone()));
        found.bin.push(bin_dir);
    }
    // `cc` and other tools under /usr/bin are links into /etc/alternatives, so
    // a build that links needs it (the linker would be "not found" without it).
    let alternatives = Path::new("/etc/alternatives");
    if alternatives.is_dir() && !found.read_only.is_empty() {
        found.read_only.push(alternatives.to_path_buf());
    }
    found.read_only.sort();
    found.read_only.dedup();
    found.bin.dedup();
    // A directory under another mounted one adds nothing.
    let all = found.read_only.clone();
    found.read_only.retain(|dir| !all.iter().any(|other| other != dir && dir.starts_with(other)));
    found
}

/// Directories the sandbox already mounts read-only, so a toolchain under one
/// of them needs nothing more.
const SYSTEM_DIRS: [&str; 5] = ["/usr", "/bin", "/lib", "/lib64", "/sbin"];

/// Whether `program` can confine a command to a writable working directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxProbe {
    /// `true` only when `program` is an executable filesystem sandbox.
    pub available: bool,
    /// `"bwrap"` when bubblewrap can be used, otherwise `"none"`.
    pub backend: String,
    /// Why the probe succeeded or failed.
    pub detail: String,
}

/// Probe `program` as a filesystem sandbox.
///
/// Executability is checked with `which`, then with `program --version`.
/// `unshare` is never reported as a filesystem sandbox.
#[must_use]
pub fn probe_filesystem_sandbox(program: &str) -> SandboxProbe {
    let Some(program) = normalized_program(program) else {
        return unavailable("filesystem sandbox unavailable: invalid program name");
    };
    if program_basename(program) == "unshare" {
        return unavailable(
            "filesystem sandbox unavailable: unshare isolates the network namespace only",
        );
    }
    match locate_executable(program) {
        Ok(path) if is_bwrap(program) && is_bwrap(&path.to_string_lossy()) => SandboxProbe {
            available: true,
            backend: "bwrap".to_string(),
            detail: format!("bubblewrap {}", path.display()),
        },
        Ok(_) => unavailable(&format!(
            "filesystem sandbox unavailable: {program} is not a filesystem sandbox"
        )),
        Err(detail) => unavailable(&detail),
    }
}

/// Run `command` inside `program` with `cwd` as the only writable bind.
///
/// When the sandbox binary is missing, or a safe `bwrap` invocation cannot be
/// built, this returns an error containing `filesystem sandbox unavailable`
/// and does not execute `command`.
pub fn run_sandboxed(
    program: &str,
    cwd: &Path,
    read_only: &[String],
    command: &str,
) -> Result<(i32, String), String> {
    let probe = probe_filesystem_sandbox(program);
    if !probe.available {
        return Err(phrase(probe.detail));
    }
    let Some(program) = normalized_program(program) else {
        return Err(phrase("filesystem sandbox unavailable: invalid program name"));
    };
    let located = locate_executable(program).map_err(phrase)?;
    if !is_bwrap(program) || !is_bwrap(&located.to_string_lossy()) {
        return Err(phrase(format!(
            "filesystem sandbox unavailable: {program} is not a filesystem sandbox"
        )));
    }
    let args = bwrap_arguments(cwd, read_only, command)?;
    let output = Command::new(&located)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| {
            phrase(format!("filesystem sandbox unavailable: failed to start {program}: {error}"))
        })?;
    Ok(combine_output(output))
}

/// Start `command` inside `program` with `cwd` as the only writable bind and
/// return the running child with piped stdin, stdout, and stderr.
///
/// The mounts, the unshared network, and the refusals are those of
/// [`run_sandboxed`]; only the way the process is held differs. The caller owns
/// the child and must kill it.
pub fn spawn_sandboxed(
    program: &str,
    cwd: &Path,
    read_only: &[String],
    command: &str,
) -> Result<std::process::Child, String> {
    let (located, args) = sandbox_invocation(program, cwd, read_only, command)?;
    let mut spawn = Command::new(&located);
    spawn.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        spawn.process_group(0);
    }
    spawn.spawn().map_err(|error| {
        phrase(format!("filesystem sandbox unavailable: failed to start {}: {error}", program))
    })
}

/// The executable and argument list that run `command` inside `program` with
/// `cwd` as the only writable bind, for a caller that starts the process
/// itself (the `pty` tool puts it on a pseudo-terminal). The checks and the
/// refusals are those of [`run_sandboxed`]: nothing is returned when the
/// sandbox is unavailable or a safe invocation cannot be built.
pub(crate) fn sandbox_invocation(
    program: &str,
    cwd: &Path,
    read_only: &[String],
    command: &str,
) -> Result<(PathBuf, Vec<String>), String> {
    sandbox_invocation_with(program, cwd, read_only, None, command)
}

/// [`sandbox_invocation`] that also mounts `toolchains` read-only and puts their
/// `bin` directories on the sandbox's `PATH`.
pub(crate) fn sandbox_invocation_with(
    program: &str,
    cwd: &Path,
    read_only: &[String],
    toolchains: Option<&Toolchains>,
    command: &str,
) -> Result<(PathBuf, Vec<String>), String> {
    let probe = probe_filesystem_sandbox(program);
    if !probe.available {
        return Err(phrase(probe.detail));
    }
    let Some(program) = normalized_program(program) else {
        return Err(phrase("filesystem sandbox unavailable: invalid program name"));
    };
    let located = locate_executable(program).map_err(phrase)?;
    if !is_bwrap(program) || !is_bwrap(&located.to_string_lossy()) {
        return Err(phrase(format!(
            "filesystem sandbox unavailable: {program} is not a filesystem sandbox"
        )));
    }
    let args = bwrap_arguments_with(cwd, read_only, toolchains, command)?;
    Ok((located, args))
}

/// `read_only` names files relative to `cwd` that the command may read and
/// must not change. Each one that is a regular file inside `cwd` is mounted
/// read-only over the writable workspace, so a write, a delete, and a rename
/// onto it all fail. A name that is missing, a directory, or a symlink is
/// skipped: there is nothing to mount.
fn bwrap_arguments(cwd: &Path, read_only: &[String], command: &str) -> Result<Vec<String>, String> {
    bwrap_arguments_with(cwd, read_only, None, command)
}

/// [`bwrap_arguments`] with `toolchains` mounted read-only. They add no
/// writable bind, which `ensure_safe_bwrap_args` still requires to be `cwd`
/// alone.
fn bwrap_arguments_with(
    cwd: &Path,
    read_only: &[String],
    toolchains: Option<&Toolchains>,
    command: &str,
) -> Result<Vec<String>, String> {
    let cwd = cwd
        .canonicalize()
        .map_err(|error| format!("filesystem sandbox unavailable: cwd: {error}"))?;
    if !cwd.is_dir() {
        return Err(format!(
            "filesystem sandbox unavailable: {} is not a directory",
            cwd.display()
        ));
    }
    let Some(parent) = cwd.parent() else {
        return Err(
            "filesystem sandbox unavailable: refusing to bind the filesystem root writable".into(),
        );
    };
    let cwd_text = path_text(&cwd)?;
    let parent_text = path_text(parent)?;

    let mut args = vec![
        "--unshare-net".to_string(),
        "--die-with-parent".to_string(),
        "--unshare-pid".to_string(),
        "--unshare-uts".to_string(),
        "--unshare-ipc".to_string(),
        "--new-session".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
    ];
    if cwd != Path::new("/tmp") {
        args.push("--tmpfs".to_string());
        args.push("/tmp".to_string());
    }
    for host in ["/usr", "/bin", "/lib", "/lib64", "/sbin"] {
        append_readonly_host(&mut args, host, &cwd)?;
    }
    append_ld_cache(&mut args, &cwd)?;
    let mut path_dirs = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string();
    let mut toolchain_env: &[(String, String)] = &[];
    if let Some(toolchains) = toolchains {
        for dir in &toolchains.read_only {
            if dir.starts_with(&cwd) || cwd.starts_with(dir) {
                continue;
            }
            let text = path_text(dir)?;
            args.push("--ro-bind".to_string());
            args.push(text.clone());
            args.push(text);
        }
        for dir in &toolchains.bin {
            path_dirs.push(':');
            path_dirs.push_str(&path_text(dir)?);
        }
        toolchain_env = &toolchains.env;
    }
    let shell = sandbox_shell(&args)?;
    append_ancestor_dirs(&mut args, &cwd)?;
    // The only writable host bind. Ancestors are empty sandbox directories
    // (`--dir`) or read-only system mounts, never `--bind` of the parent.
    args.push("--bind".to_string());
    args.push(cwd_text.clone());
    args.push(cwd_text.clone());
    // Harness state stays readable and is not writable from the sandbox.
    let state = cwd.join(".beast");
    if state.is_dir() {
        let state_text = path_text(&state)?;
        args.push("--ro-bind".to_string());
        args.push(state_text.clone());
        args.push(state_text);
    }
    // Git runs commands named in a repository's configuration and hooks, and
    // the harness runs `git status` on the host after the command. Both stay
    // readable and are not writable from the sandbox.
    for name in [".git/config", ".git/hooks"] {
        let guarded = cwd.join(name);
        let plain = fs::symlink_metadata(&guarded)
            .is_ok_and(|meta| meta.file_type().is_file() || meta.file_type().is_dir());
        if plain {
            let text = path_text(&guarded)?;
            args.push("--ro-bind".to_string());
            args.push(text.clone());
            args.push(text);
        }
    }
    for relative in read_only {
        let file = cwd.join(relative);
        let regular = fs::symlink_metadata(&file).is_ok_and(|meta| meta.file_type().is_file());
        let inside = file.canonicalize().is_ok_and(|real| real.starts_with(&cwd));
        if !regular || !inside || file.starts_with(&state) {
            continue;
        }
        let file_text = path_text(&file)?;
        args.push("--ro-bind".to_string());
        args.push(file_text.clone());
        args.push(file_text);
    }
    args.push("--chdir".to_string());
    args.push(cwd_text.clone());
    args.push("--clearenv".to_string());
    args.push("--setenv".to_string());
    args.push("PATH".to_string());
    args.push(path_dirs);
    for (name, value) in toolchain_env {
        args.push("--setenv".to_string());
        args.push(name.clone());
        args.push(value.clone());
    }
    args.push("--setenv".to_string());
    args.push("HOME".to_string());
    args.push(cwd_text);
    args.push("--setenv".to_string());
    args.push("TMPDIR".to_string());
    args.push("/tmp".to_string());
    // `/bin/sh` is the payload inside bwrap, not a host `sh -c` fallback.
    args.push("--".to_string());
    args.push(shell);
    args.push("-c".to_string());
    args.push(command.to_string());

    ensure_safe_bwrap_args(&args, &cwd, &parent_text)?;
    Ok(args)
}

fn append_readonly_host(args: &mut Vec<String>, host: &str, cwd: &Path) -> Result<(), String> {
    let path = Path::new(host);
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!("filesystem sandbox unavailable: cannot inspect {host}: {error}"));
        }
    };
    if path == cwd || path.starts_with(cwd) {
        return Ok(());
    }
    if let Ok(canonical) = path.canonicalize() {
        if canonical == cwd || canonical.starts_with(cwd) {
            return Ok(());
        }
    }
    if meta.file_type().is_symlink() {
        let target = fs::read_link(path).map_err(|error| {
            format!("filesystem sandbox unavailable: cannot read {host}: {error}")
        })?;
        args.push("--symlink".to_string());
        args.push(path_text(&target)?);
        args.push(host.to_string());
        return Ok(());
    }
    if meta.is_dir() {
        args.push("--ro-bind".to_string());
        args.push(host.to_string());
        args.push(host.to_string());
    }
    Ok(())
}

fn append_ld_cache(args: &mut Vec<String>, cwd: &Path) -> Result<(), String> {
    const CACHE: &str = "/etc/ld.so.cache";
    let path = Path::new(CACHE);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if !meta.file_type().is_file() || path.starts_with(cwd) {
        return Ok(());
    }
    args.push("--ro-bind".to_string());
    args.push(CACHE.to_string());
    args.push(CACHE.to_string());
    Ok(())
}

fn append_ancestor_dirs(args: &mut Vec<String>, cwd: &Path) -> Result<(), String> {
    let mut ancestors = Vec::new();
    let mut current = cwd.parent();
    while let Some(path) = current {
        if path.parent().is_none() {
            break;
        }
        ancestors.push(path.to_path_buf());
        current = path.parent();
    }
    ancestors.reverse();
    let mounted = mount_destinations(args);
    for ancestor in ancestors {
        let text = path_text(&ancestor)?;
        if mounted.iter().any(|dest| dest == &text) {
            continue;
        }
        args.push("--dir".to_string());
        args.push(text);
    }
    Ok(())
}

fn sandbox_shell(args: &[String]) -> Result<String, String> {
    let mounted = mount_destinations(args);
    let has = |dest: &str| mounted.iter().any(|mounted| mounted == dest);
    if has("/bin") && Path::new("/bin/sh").is_file() {
        return Ok("/bin/sh".to_string());
    }
    if has("/usr") && Path::new("/usr/bin/sh").is_file() {
        return Ok("/usr/bin/sh".to_string());
    }
    Err("filesystem sandbox unavailable: cannot expose a read-only shell".into())
}

fn ensure_safe_bwrap_args(args: &[String], cwd: &Path, parent: &str) -> Result<(), String> {
    let cwd_text = path_text(cwd)?;
    if !flag_before_separator(args, "--unshare-net")
        || !flag_before_separator(args, "--die-with-parent")
    {
        return Err("filesystem sandbox unavailable: bwrap isolation flags are missing".into());
    }
    if flag_before_separator(args, "--share-net") {
        return Err(
            "filesystem sandbox unavailable: refusing to share the network namespace".into()
        );
    }
    let writes = writable_binds(args);
    if writes.len() != 1 || writes[0].0 != cwd_text || writes[0].1 != cwd_text {
        return Err(
            "filesystem sandbox unavailable: refusing a bwrap command whose only write bind is not cwd"
                .into(),
        );
    }
    if writes.iter().any(|(src, dest)| src == parent || dest == parent || src == "/" || dest == "/")
    {
        return Err(
            "filesystem sandbox unavailable: refusing to bind the workspace parent writable".into(),
        );
    }
    let separator = args.iter().position(|arg| arg == "--").ok_or_else(|| {
        "filesystem sandbox unavailable: refusing to run without a bwrap argument separator"
            .to_string()
    })?;
    let payload = &args[separator + 1..];
    if payload.len() != 3 || payload[1] != "-c" {
        return Err(
            "filesystem sandbox unavailable: refusing a bwrap payload that is not a confined shell"
                .into(),
        );
    }
    Ok(())
}

fn writable_binds(args: &[String]) -> Vec<(String, String)> {
    flag_pairs(args, &["--bind", "--bind-try", "--dev-bind", "--dev-bind-try"])
}

fn mount_destinations(args: &[String]) -> Vec<String> {
    let mut destinations = Vec::new();
    let mut index = 0;
    let end = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
    while index < end {
        let flag = args[index].as_str();
        if matches!(flag, "--tmpfs" | "--proc" | "--dev" | "--dir" | "--chdir") {
            if let Some(dest) = args.get(index + 1) {
                destinations.push(dest.clone());
            }
            index += 2;
            continue;
        }
        if matches!(
            flag,
            "--bind"
                | "--bind-try"
                | "--dev-bind"
                | "--dev-bind-try"
                | "--ro-bind"
                | "--ro-bind-try"
                | "--symlink"
        ) {
            if let Some(dest) = args.get(index + 2) {
                destinations.push(dest.clone());
            }
            index += 3;
            continue;
        }
        index += 1;
    }
    destinations
}

fn flag_pairs(args: &[String], flags: &[&str]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut index = 0;
    let end = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
    while index < end {
        if flags.contains(&args[index].as_str()) {
            let src = args.get(index + 1).cloned().unwrap_or_default();
            let dest = args.get(index + 2).cloned().unwrap_or_default();
            pairs.push((src, dest));
            index += 3;
            continue;
        }
        index += 1;
    }
    pairs
}

fn flag_before_separator(args: &[String], flag: &str) -> bool {
    args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| arg == flag)
}

fn locate_executable(program: &str) -> Result<PathBuf, String> {
    if let Some(path) = which_program(program) {
        return Ok(path);
    }
    if version_succeeds(program) {
        return Ok(PathBuf::from(program));
    }
    Err(format!("filesystem sandbox unavailable: {program} is not executable"))
}

fn which_program(program: &str) -> Option<PathBuf> {
    let output = Command::new("which")
        .arg("--")
        .arg(program)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    let path = PathBuf::from(line.trim());
    path.is_file().then_some(path)
}

fn version_succeeds(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn normalized_program(program: &str) -> Option<&str> {
    let program = program.trim();
    if program.is_empty() || program.starts_with('-') || program.contains(['\n', '\r']) {
        None
    } else {
        Some(program)
    }
}

fn program_basename(program: &str) -> &str {
    Path::new(program).file_name().and_then(|name| name.to_str()).unwrap_or(program)
}

fn is_bwrap(program: &str) -> bool {
    program_basename(program) == "bwrap"
}

fn path_text(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("filesystem sandbox unavailable: {} is not utf-8", path.display()))
}

fn unavailable(detail: &str) -> SandboxProbe {
    SandboxProbe { available: false, backend: "none".to_string(), detail: phrase(detail) }
}

fn phrase(detail: impl AsRef<str>) -> String {
    let detail = detail.as_ref();
    if detail.contains("filesystem sandbox unavailable") {
        detail.to_string()
    } else {
        format!("filesystem sandbox unavailable: {detail}")
    }
}

/// The most bytes of each stream a sandboxed command's result keeps, the
/// same limit an unsandboxed shell call has.
const STREAM_LIMIT: usize = 64 * 1024;

fn combine_output(output: Output) -> (i32, String) {
    let kept = |bytes: &[u8]| {
        String::from_utf8_lossy(&bytes[..bytes.len().min(STREAM_LIMIT)]).into_owned()
    };
    let mut combined = kept(&output.stdout);
    let stderr = kept(&output.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    (crate::shell_limits::exit_code(output.status), combined)
}

#[cfg(test)]
mod tests {
    use super::{
        bwrap_arguments, bwrap_arguments_with, bwrap_usable, decide, host_toolchains,
        probe_filesystem_sandbox, run_sandboxed, toolchains_from, writable_binds, Chosen,
        SandboxBackend, SandboxProbe,
    };
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    fn assert_unavailable(probe: &SandboxProbe) {
        assert!(!probe.available);
        assert_eq!(probe.backend, "none");
        assert!(probe.detail.contains("filesystem sandbox unavailable"), "{}", probe.detail);
    }

    #[test]
    fn missing_sandbox_does_not_run_the_command() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("ran");
        let command = format!("touch {}", marker.display());
        assert_unavailable(&probe_filesystem_sandbox("beast-bwrap-missing"));
        let error = run_sandboxed("beast-bwrap-missing", root.path(), &[], &command).unwrap_err();
        assert!(error.contains("filesystem sandbox unavailable"), "{error}");
        assert!(!marker.exists());
    }

    #[test]
    fn unshare_is_not_a_filesystem_sandbox() {
        let probe = probe_filesystem_sandbox("unshare");
        assert_unavailable(&probe);
        assert!(probe.detail.contains("network"), "{}", probe.detail);

        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("ran");
        let command = format!("touch {}", marker.display());
        let error = run_sandboxed("unshare", root.path(), &[], &command).unwrap_err();
        assert!(error.contains("filesystem sandbox unavailable"), "{error}");
        assert!(!marker.exists());

        if Path::new("/usr/bin/unshare").is_file() {
            let error = run_sandboxed("/usr/bin/unshare", root.path(), &[], &command).unwrap_err();
            assert!(error.contains("filesystem sandbox unavailable"), "{error}");
            assert!(error.contains("network"), "{error}");
            assert!(!marker.exists());
        }
    }

    #[test]
    fn executable_shell_is_not_a_fallback() {
        let root = tempfile::tempdir().unwrap();
        let marker = root.path().join("ran");
        let command = format!("touch {}", marker.display());
        assert_unavailable(&probe_filesystem_sandbox("sh"));
        let error = run_sandboxed("sh", root.path(), &[], &command).unwrap_err();
        assert!(error.contains("filesystem sandbox unavailable"), "{error}");
        assert!(!marker.exists());
    }

    #[test]
    fn bwrap_only_write_bind_is_cwd() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        fs::create_dir(&cwd).unwrap();
        let cwd = cwd.canonicalize().unwrap();
        let parent = cwd.parent().unwrap().to_path_buf();
        let parent_text = parent.to_str().unwrap();
        let args = bwrap_arguments(&cwd, &[], "touch escaped").unwrap();

        assert!(args.iter().any(|arg| arg == "--unshare-net"), "{args:?}");
        assert!(args.iter().any(|arg| arg == "--die-with-parent"), "{args:?}");
        assert!(!args.iter().any(|arg| arg == "--share-net"), "{args:?}");

        let writes = writable_binds(&args);
        let cwd_text = cwd.to_str().unwrap();
        assert_eq!(writes, vec![(cwd_text.to_string(), cwd_text.to_string())], "{args:?}");
        assert_ne!(writes[0].0, parent_text);
        assert_ne!(writes[0].1, parent_text);

        let separator = args.iter().position(|arg| arg == "--").unwrap();
        assert!(args[..separator].iter().any(|arg| arg == "--unshare-net"));
        assert!(args[..separator].iter().any(|arg| arg == "--die-with-parent"));
        assert_eq!(args.get(separator + 2).map(String::as_str), Some("-c"));
        assert_eq!(args.last().map(String::as_str), Some("touch escaped"));

        for flag in ["--bind", "--bind-try", "--dev-bind", "--dev-bind-try"] {
            assert!(
                !flag_uses_path(&args[..separator], flag, parent_text),
                "{flag} mounted parent in {args:?}"
            );
        }
        assert!(
            !flag_uses_path(&args[..separator], "--ro-bind", parent_text),
            "parent was bind-mounted read-write or read-only: {args:?}"
        );
    }

    // Needs bubblewrap, which only exists on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn bwrap_run_creates_cwd_file_and_leaves_host_parent_untouched() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        fs::create_dir(&cwd).unwrap();
        let cwd = cwd.canonicalize().unwrap();
        assert_ne!(cwd, Path::new("/"));
        let parent = cwd.parent().expect("temp cwd has a parent");
        let sibling = parent.join("host-sibling.txt");
        let inside = cwd.join("inside.txt");
        assert!(sibling.is_absolute());
        assert!(!inside.exists());
        assert!(fs::symlink_metadata(&sibling).is_err());
        let sibling_text = sibling.to_str().expect("utf-8 sibling path");
        assert!(!sibling_text.contains('\''), "{sibling_text}");

        let command =
            format!("/usr/bin/touch inside.txt || exit 1; /usr/bin/touch '{sibling_text}' || true");
        let (code, output) =
            run_sandboxed("bwrap", &cwd, &[], &command).expect("bwrap confinement run");
        assert_eq!(code, 0, "exit {code}, output: {output}");
        assert!(inside.is_file(), "inside.txt missing after sandbox run; output: {output}");
        assert!(
            fs::symlink_metadata(&sibling).is_err(),
            "host sibling {} was created; output: {output}",
            sibling.display()
        );
    }

    #[test]
    fn root_and_missing_cwd_are_unavailable() {
        let root_error = bwrap_arguments(Path::new("/"), &[], "true").unwrap_err();
        assert!(root_error.contains("filesystem sandbox unavailable"), "{root_error}");

        let missing = Path::new("/tmp/beast-sandbox-missing-cwd-92b0");
        assert!(!missing.exists());
        let missing_error = bwrap_arguments(missing, &[], "true").unwrap_err();
        assert!(missing_error.contains("filesystem sandbox unavailable"), "{missing_error}");

        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("not-a-dir");
        fs::write(&file, "x").unwrap();
        let file_error = bwrap_arguments(&file, &[], "true").unwrap_err();
        assert!(file_error.contains("filesystem sandbox unavailable"), "{file_error}");
    }

    fn flag_uses_path(args: &[String], flag: &str, path: &str) -> bool {
        args.windows(3).any(|window| window[0] == flag && (window[1] == path || window[2] == path))
    }

    // Needs bubblewrap, which only exists on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_only_file_cannot_be_written_deleted_or_replaced_and_its_neighbour_can() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().canonicalize().unwrap();
        fs::write(cwd.join("held.txt"), "theirs").unwrap();
        fs::write(cwd.join("free.txt"), "old").unwrap();
        let held = ["held.txt".to_string(), "absent.txt".to_string(), "../x".to_string()];
        let command = "echo mine > held.txt; rm -f held.txt; echo n > new.txt; \
                       mv new.txt held.txt; echo mine > free.txt; cat held.txt";
        let (_, output) = run_sandboxed("bwrap", &cwd, &held, command).expect("sandbox run");
        assert_eq!(fs::read_to_string(cwd.join("held.txt")).unwrap(), "theirs", "{output}");
        assert_eq!(fs::read_to_string(cwd.join("free.txt")).unwrap(), "mine\n", "{output}");
        assert!(output.contains("theirs"), "the held file stays readable: {output}");
    }

    #[test]
    fn auto_prefers_bubblewrap_falls_back_to_landlock_and_otherwise_refuses() {
        let ok = || Ok(());
        let no = |why: &str| -> Result<(), String> { Err(format!("{why} is not usable")) };
        let bwrap_down = || no("bwrap");
        let landlock_down = || no("landlock");
        let boom = || -> Result<(), String> { panic!("must not be asked") };

        assert_eq!(decide(SandboxBackend::Auto, &ok, &boom), Ok(Chosen::Bwrap));
        assert_eq!(decide(SandboxBackend::Auto, &bwrap_down, &ok), Ok(Chosen::Landlock));
        let both = decide(SandboxBackend::Auto, &bwrap_down, &landlock_down).unwrap_err();
        assert!(both.contains("filesystem sandbox unavailable"), "{both}");
        assert!(both.contains("bwrap is not usable") && both.contains("landlock is not usable"));
        // A named backend is never swapped for the other.
        assert_eq!(decide(SandboxBackend::Landlock, &ok, &ok), Ok(Chosen::Landlock));
        assert!(decide(SandboxBackend::Landlock, &ok, &landlock_down).is_err());
        assert_eq!(decide(SandboxBackend::Bwrap, &ok, &boom), Ok(Chosen::Bwrap));
        assert!(decide(SandboxBackend::Bwrap, &bwrap_down, &ok).is_err());
    }

    #[test]
    fn toolchains_expose_the_tools_and_never_the_cargo_credentials() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let cwd = root.path().join("work");
        let node = root.path().join("opt/node22");
        for dir in [".cargo/bin", ".cargo/registry", ".cargo/git", ".rustup/toolchains", "work"] {
            fs::create_dir_all(home.join(dir)).unwrap();
        }
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(node.join("bin")).unwrap();
        fs::write(node.join("bin/node"), "").unwrap();
        fs::write(home.join(".cargo/bin/cargo"), "").unwrap();
        fs::write(home.join(".cargo/credentials.toml"), "token = \"secret\"").unwrap();
        fs::write(home.join(".cargo/config.toml"), "[net]").unwrap();
        let path = std::env::join_paths([home.join(".cargo/bin"), node.join("bin")]).unwrap();

        let found = toolchains_from(Some(&home), None, None, &path, &cwd);
        let real = |p: &Path| p.canonicalize().unwrap();
        for expected in [
            home.join(".cargo/bin"),
            home.join(".cargo/registry"),
            home.join(".cargo/git"),
            home.join(".rustup"),
            node.clone(),
        ] {
            assert!(found.read_only.contains(&real(&expected)), "{expected:?} in {found:?}");
        }
        // Never the whole of CARGO_HOME, so its credentials and config stay out.
        assert!(!found.read_only.contains(&real(&home.join(".cargo"))), "{found:?}");
        assert!(found.read_only.iter().all(|dir| !dir.ends_with("credentials.toml")));
        assert_eq!(found.bin, vec![real(&home.join(".cargo/bin")), real(&node.join("bin"))]);
        assert!(found
            .env
            .contains(&("CARGO_HOME".into(), home.join(".cargo").display().to_string())));
        assert!(found.env.iter().any(|(name, _)| name == "RUSTUP_HOME"));
        // A tool in ~/.local/bin gets its bin directory only, never all of ~/.local.
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(home.join(".local/share/private")).unwrap();
        fs::create_dir_all(home.join(".nvm/versions/node/v20/bin")).unwrap();
        fs::write(home.join(".local/bin/npm"), "").unwrap();
        fs::write(home.join(".nvm/versions/node/v20/bin/node"), "").unwrap();
        let local_path = std::env::join_paths([home.join(".local/bin")]).unwrap();
        let local = toolchains_from(Some(&home), None, None, &local_path, &cwd);
        assert!(local.read_only.contains(&real(&home.join(".local/bin"))), "{local:?}");
        assert!(local.read_only.iter().all(|dir| !dir.ends_with(".local")), "{local:?}");
        // A deeper prefix is still mounted whole, so its lib/ comes with it.
        let nvm_path = std::env::join_paths([home.join(".nvm/versions/node/v20/bin")]).unwrap();
        let nvm = toolchains_from(Some(&home), None, None, &nvm_path, &cwd);
        assert!(nvm.read_only.contains(&real(&home.join(".nvm/versions/node/v20"))), "{nvm:?}");
        // Nothing is exposed that contains the workspace.
        let inside = toolchains_from(Some(root.path()), None, None, &path, &home);
        assert!(inside.read_only.iter().all(|dir| !home.starts_with(dir)), "{inside:?}");
    }

    // Needs bubblewrap, which only exists on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_sandboxed_command_can_run_the_host_cargo_and_node_but_not_write_to_them() {
        if let Err(why) = bwrap_usable() {
            println!("skipped: {why}");
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().canonicalize().unwrap();
        let toolchains = host_toolchains(&cwd);
        let (program, args) = super::sandbox_invocation_with(
            "bwrap",
            &cwd,
            &[],
            Some(&toolchains),
            "cargo --version; echo; rustc --version; echo; \
             touch \"$CARGO_HOME/bin/escaped\" \"$CARGO_HOME/registry/escaped\" 2>/dev/null && echo CARGO-HOME-WRITABLE; \
             echo probe > inside.txt && echo inside-ok; \
             (node --version || echo no-node) 2>&1",
        )
        .unwrap();
        let output = Command::new(program).args(args).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let host_has = |tool: &str| {
            Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
        };
        if host_has("cargo") {
            assert!(text.contains("cargo 1."), "cargo --version in the sandbox: {text}");
            assert!(text.contains("rustc 1."), "rustc --version in the sandbox: {text}");
        } else {
            println!("skipped the cargo check: cargo is not installed here");
        }
        if host_has("node") {
            assert!(text.contains("node v") || text.contains("v2"), "node: {text}");
            assert!(!text.contains("no-node"), "node was not found in the sandbox: {text}");
        } else {
            println!("skipped the node check: node is not installed here");
        }
        assert!(text.contains("inside-ok"), "{text}");
        assert!(!text.contains("CARGO-HOME-WRITABLE"), "{text}");
        for tool_dir in ["bin", "registry"] {
            let host = std::env::var_os("CARGO_HOME").map_or_else(
                || Path::new(&std::env::var("HOME").unwrap_or_default()).join(".cargo"),
                Into::into,
            );
            assert!(
                !host.join(tool_dir).join("escaped").exists(),
                "a sandbox write reached the host"
            );
        }
        assert!(cwd.join("inside.txt").is_file());
    }

    #[test]
    fn toolchains_add_no_writable_bind() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().canonicalize().unwrap();
        let args = bwrap_arguments_with(&cwd, &[], Some(&host_toolchains(&cwd)), "true").unwrap();
        let cwd_text = cwd.to_str().unwrap().to_string();
        assert_eq!(writable_binds(&args), vec![(cwd_text.clone(), cwd_text)], "{args:?}");
    }
}
