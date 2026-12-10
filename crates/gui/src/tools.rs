//! The tools in the sidebar, as data, and the `beast` command line each one builds.
//!
//! A [`Tool`] is a page with one or more [`Mode`]s. A mode is one `beast`
//! command (its `words`) and the [`Field`]s of its form. [`argv`] turns the
//! values typed into a form into the exact argument list, and nothing else
//! decides what runs: the flags below were read from `beast <command> --help`.
//! `beast --help` is read at run time ([`parse_commands`]) so that every
//! command the binary has is reachable, curated or not ([`fallback_commands`]).

use std::path::Path;

/// What a field holds, which decides how the window draws it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    /// A whole number, 0 or more.
    Number,
    /// One file, with a Browse button.
    File,
    /// One folder, with a Browse button.
    Dir,
    /// One path per line, with a button that adds a file. The number is the fewest lines.
    Files(usize),
    /// A tick box; ticked it adds the flag.
    Check,
    /// A session id, filled with the open session.
    Session,
    /// A shared secret, drawn masked. It is never part of the command line: it
    /// goes to `beast` in an environment variable ([`SECRET_ENV`]) and the command
    /// line only names that variable (`--secret-env`). See [`secret_env`].
    Secret,
    /// One value per line, each given as its own flag. The number is the fewest lines.
    Lines(usize),
}

/// The environment variable that carries a [`Kind::Secret`] to `beast`.
pub const SECRET_ENV: &str = "BEAST_GUI_SHARED_SECRET";

/// The fewest bytes `beast workers` accepts for a shared secret.
pub const MIN_SECRET_BYTES: usize = 16;

const SECRET_HINT: &str = "At least 16 characters; the worker must use the same one. It is passed to beast in an environment variable, not on the command line, and this window never saves it.";

/// How a field reaches the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arg {
    /// A positional argument, in field order.
    Pos,
    /// `--flag value`, or just `--flag` for a [`Kind::Check`].
    Flag(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub kind: Kind,
    pub arg: Arg,
    pub default: &'static str,
    pub required: bool,
}

const fn field(id: &'static str, label: &'static str, kind: Kind) -> Field {
    Field { id, label, hint: "", kind, arg: Arg::Pos, default: "", required: false }
}

impl Field {
    const fn hint(mut self, hint: &'static str) -> Self {
        self.hint = hint;
        self
    }
    const fn flag(mut self, name: &'static str) -> Self {
        self.arg = Arg::Flag(name);
        self
    }
    const fn default(mut self, value: &'static str) -> Self {
        self.default = value;
        self
    }
    const fn need(mut self) -> Self {
        self.required = true;
        self
    }
}

/// One `beast` command a page can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// Unique across all tools. The result sentence is chosen by it.
    pub id: &'static str,
    pub label: &'static str,
    pub about: &'static str,
    /// The words after `beast --workspace <dir>`.
    pub words: &'static [&'static str],
    pub fields: &'static [Field],
    /// Runs until stopped, so it has a slot of its own and does not hold the tool slot.
    pub long: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tool {
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    pub modes: &'static [Mode],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub title: &'static str,
    pub tools: &'static [Tool],
}

const fn mode(
    id: &'static str,
    label: &'static str,
    about: &'static str,
    words: &'static [&'static str],
    fields: &'static [Field],
) -> Mode {
    Mode { id, label, about, words, fields, long: false }
}

impl Mode {
    const fn long(mut self) -> Self {
        self.long = true;
        self
    }
}

const fn tool(
    id: &'static str,
    title: &'static str,
    about: &'static str,
    modes: &'static [Mode],
) -> Tool {
    Tool { id, title, about, modes }
}

const DIFF_FILES: &str = "One diff file per line, at least two. Each is named by its file name.";

pub const GROUPS: &[Group] = &[
    Group {
        title: "Understand code",
        tools: &[
            tool(
                "code-search",
                "Code search",
                "Finds the functions, types and files that best match a description of what you are looking for. It matches words, not meaning, and no model is called.",
                &[mode(
                    "code-search",
                    "Code search",
                    "",
                    &["code-search"],
                    &[
                        field("task", "What to look for", Kind::Text)
                            .hint("A few words, such as: retry failed requests with backoff")
                            .need(),
                        field("limit", "Most results", Kind::Number)
                            .flag("--limit")
                            .default("10")
                            .hint("How many matches to list."),
                    ],
                )],
            ),
            tool(
                "impact",
                "Impact and imports",
                "Uses the symbol index to show which files a change can reach. Imports are inferred from the code, so treat the answer as a guide.",
                &[
                    mode(
                        "impact",
                        "What a change can affect",
                        "Files that a change to one file can affect.",
                        &["graph"],
                        &[field("file", "File that changes", Kind::File)
                            .flag("--impact")
                            .hint("Relative to the workspace, such as src/lib.rs")
                            .need()],
                    ),
                    mode(
                        "importers",
                        "Who imports a file",
                        "Files whose imports point at one file.",
                        &["graph"],
                        &[field("file", "File", Kind::File)
                            .flag("--importers")
                            .hint("Relative to the workspace, such as src/lib.rs")
                            .need()],
                    ),
                    mode(
                        "definitions",
                        "Where a name is defined",
                        "Where a function, type or constant with this name is defined.",
                        &["graph"],
                        &[field("name", "Name", Kind::Text).flag("--definitions").need()],
                    ),
                    mode(
                        "cycles",
                        "Import cycles",
                        "Files that import each other in a loop.",
                        &["graph", "--cycles"],
                        &[],
                    ),
                ],
            ),
            tool(
                "tests-for",
                "Tests for a change",
                "Lists the tests that a change to some files can affect, from the symbol index. It goes by names, so it can miss a test that is reached indirectly.",
                &[mode(
                    "tests-for",
                    "Tests for a change",
                    "",
                    &["tests-for"],
                    &[field("files", "Changed files", Kind::Files(0)).hint(
                        "One file per line, relative to the workspace. Leave empty to use the files git lists as changed.",
                    )],
                )],
            ),
            tool(
                "callers",
                "Callers of a name",
                "Lists the places that call a function or method with this name. The match is by name only.",
                &[mode(
                    "callers",
                    "Callers of a name",
                    "",
                    &["callers"],
                    &[field("name", "Name", Kind::Text)
                        .hint("A function or method name, such as add")
                        .need()],
                )],
            ),
            tool(
                "genome",
                "Crate genome",
                "Records which crate depends on which, then tells you when that changes. Cargo workspaces only.",
                &[
                    mode(
                        "genome-snapshot",
                        "Record a baseline",
                        "Saves the crate dependency graph as .beast/genome.json.",
                        &["genome", "snapshot"],
                        &[field("overwrite", "Replace the existing baseline", Kind::Check)
                            .flag("--overwrite")
                            .hint("Without this an existing baseline is kept and the command fails.")],
                    ),
                    mode(
                        "genome-drift",
                        "Check for drift",
                        "Lists crates and dependencies added or removed since the baseline.",
                        &["genome", "drift"],
                        &[],
                    ),
                ],
            ),
        ],
    },
    Group {
        title: "Review and merge",
        tools: &[
            tool(
                "merge",
                "Merge branches",
                "Merges two revisions against their common base in a scratch copy, knowing where each function starts and ends. Your checkout is not touched.",
                &[mode(
                    "merge",
                    "Merge branches",
                    "",
                    &["merge"],
                    &[
                        field("base", "Common base", Kind::Text)
                            .hint("The revision both sides started from, such as main.")
                            .need(),
                        field("ours", "Our side", Kind::Text)
                            .default("HEAD")
                            .hint("A branch, tag or commit.")
                            .need(),
                        field("theirs", "Their side", Kind::Text)
                            .hint("A branch, tag or commit.")
                            .need(),
                        field("verify", "Build or test the merged result", Kind::Check)
                            .flag("--verify")
                            .hint("Runs a command on the merged files before calling the merge good."),
                        field("test_command", "Test command", Kind::Text)
                            .flag("--test-command")
                            .hint("Only with the box above. Without one, the protected contracts are run."),
                        field("branch", "Save the result on a new branch", Kind::Text)
                            .flag("--branch")
                            .hint("Optional. Only written when the merge is clean (and verified, if asked)."),
                    ],
                )],
            ),
            tool(
                "conflicts",
                "Check diffs together",
                "Applies several diff files, one after another, to a scratch copy of HEAD and says which one stops applying and which touch the same code. No tests run and nothing is applied to your files.",
                &[mode(
                    "conflicts",
                    "Check diffs together",
                    "",
                    &["conflicts"],
                    &[field("diffs", "Diff files", Kind::Files(2)).hint(DIFF_FILES).need()],
                )],
            ),
            tool(
                "intent",
                "Intent of a session",
                "Shows what a session was asked to do, task by task, and which changed files no instruction points at. Read from stored data; no model is called.",
                &[
                    mode(
                        "intent",
                        "Requirements of a session",
                        "",
                        &["intent"],
                        &[field("session", "Session", Kind::Session)
                            .hint("A session id. The open session is filled in.")
                            .need()],
                    ),
                    mode(
                        "intent-diff",
                        "What changed between two versions",
                        "The instructions added or removed between two versions of the task.",
                        &["intent", "diff"],
                        &[
                            field("session", "Session", Kind::Session)
                                .hint("A session id. The open session is filled in.")
                                .need(),
                            field("from", "From version", Kind::Number)
                                .hint("Leave empty for version 1."),
                            field("to", "To version", Kind::Number).hint("Leave empty for the latest."),
                        ],
                    ),
                ],
            ),
            tool(
                "review",
                "Review a change",
                "Checks a change for edits to protected paths, weakened tests, stubs and broken crate boundaries. No model is called.",
                &[mode(
                    "review",
                    "Review a change",
                    "",
                    &["review"],
                    &[
                        field("base", "Compare with", Kind::Text)
                            .flag("--base")
                            .hint("A revision. Leave empty to review what is not committed yet."),
                        field("diff", "Or review a diff file", Kind::File)
                            .flag("--diff")
                            .hint("Optional. A unified diff file instead of asking git."),
                    ],
                )],
            ),
        ],
    },
    Group {
        title: "Run and compare",
        tools: &[
            tool(
                "compete",
                "Compete diffs",
                "Tries several candidate diffs on the same base, each in its own git worktree, runs your test command in each and ranks them. Nothing is applied to your files. The commands run on this machine unless you tick the sandbox.",
                &[mode(
                    "compete",
                    "Compete diffs",
                    "",
                    &["compete"],
                    &[
                        field("diffs", "Candidate diffs", Kind::Files(2)).hint(DIFF_FILES).need(),
                        field("test_command", "Test command", Kind::Text)
                            .flag("--test-command")
                            .hint("Run in each worktree, such as: cargo test")
                            .need(),
                        field("jobs", "Run at once", Kind::Number)
                            .flag("--jobs")
                            .default("1")
                            .hint("They share this machine, so more is not always faster."),
                        field("repeat", "Repeat each passing candidate", Kind::Number)
                            .flag("--repeat")
                            .default("1")
                            .hint("A candidate whose runs disagree is called flaky."),
                        field("first", "Stop at the first that passes", Kind::Check)
                            .flag("--stop-at-first-verified"),
                        field("sandbox", "Run in the sandbox", Kind::Check)
                            .flag("--sandbox")
                            .hint("Only the worktree is writable and the network is cut. Needs bubblewrap."),
                    ],
                )],
            ),
            tool(
                "bisect",
                "Find a breaking commit",
                "Searches the history between a good and a bad revision, with a command you give, for the first commit where it starts failing. Done in a scratch worktree; your checkout is not touched.",
                &[mode(
                    "bisect",
                    "Find a breaking commit",
                    "",
                    &["bisect"],
                    &[
                        field("good", "Good revision", Kind::Text)
                            .flag("--good")
                            .hint("Where the command passes: a branch, tag or commit.")
                            .need(),
                        field("bad", "Bad revision", Kind::Text)
                            .flag("--bad")
                            .default("HEAD")
                            .hint("A later revision where it fails.")
                            .need(),
                        field("test_command", "Test command", Kind::Text)
                            .flag("--test-command")
                            .hint("Exit 0 means pass, 125 skips a commit, anything else fails.")
                            .need(),
                        field("timeout", "Seconds per run", Kind::Number)
                            .flag("--timeout-secs")
                            .default("60"),
                        field("descend", "Look inside a merge", Kind::Check)
                            .flag("--descend-merges")
                            .hint("When the culprit is a merge, search the merged branch."),
                    ],
                )],
            ),
            tool(
                "tasks",
                "Task graphs",
                "A task graph is a file of sub-agent tasks that wait for each other. Check it first: that calls no model. Running one needs spawn_agent allowed in .beast/config.toml.",
                &[
                    mode(
                        "tasks-plan",
                        "Check a graph file",
                        "Shows the order a graph would run in, and refuses cycles and unknown dependencies.",
                        &["tasks", "plan"],
                        &[field("file", "Graph file", Kind::File)
                            .hint("A .toml or .json task graph.")
                            .need()],
                    ),
                    mode(
                        "tasks-run",
                        "Run a graph file",
                        "Runs the tasks in order. This calls the configured model and can spend money.",
                        &["tasks", "run"],
                        &[field("file", "Graph file", Kind::File)
                            .hint("A .toml or .json task graph.")
                            .need()],
                    ),
                    mode(
                        "tasks-status",
                        "Status of a graph run",
                        "What a task-graph session recorded.",
                        &["tasks", "status"],
                        &[field("session", "Session", Kind::Session)
                            .hint("The session that ran the graph. The open session is filled in.")
                            .need()],
                    ),
                    mode(
                        "tasks-list",
                        "Recorded tasks",
                        "Every task recorded in this workspace, with its status.",
                        &["tasks"],
                        &[],
                    ),
                ],
            ),
            tool(
                "workers",
                "Workers",
                "Workers are other machines (or processes) that run a job for you. List what is registered, start a worker here, register one, send it a job, cancel a running job, apply a verified job's diff or forget a worker. Starting, registering, sending and cancelling use a shared secret; the connection is not encrypted (no TLS), so use loopback or a network you trust.",
                &[
                    mode(
                        "workers-list",
                        "Registered workers",
                        "Workers added to this workspace, and whether each answered recently.",
                        &["workers", "list"],
                        &[],
                    ),
                    mode(
                        "workers-jobs",
                        "Jobs sent to workers",
                        "Jobs this workspace sent, and their state.",
                        &["workers", "jobs"],
                        &[],
                    ),
                    mode(
                        "workers-serve",
                        "Start a worker",
                        "Listens for jobs from a coordinator and runs each under THIS workspace's policy, until you press Stop. A job's contract command runs only if you list it below. It has a slot of its own, so you can register a worker and send a job from this window while it runs.",
                        &["workers", "serve"],
                        &[
                            field("listen", "Listen on", Kind::Text)
                                .flag("--listen")
                                .default("127.0.0.1:7878")
                                .hint("An address and port. Anything but a loopback address needs the box at the bottom."),
                            field("id", "Worker name", Kind::Text)
                                .flag("--id")
                                .hint("Optional. Without one the worker is called worker-<process id>."),
                            field("secret", "Shared secret", Kind::Secret).hint(SECRET_HINT).need(),
                            field("max_jobs", "Jobs at once", Kind::Number)
                                .flag("--max-jobs")
                                .default("1"),
                            field("allow_command", "Contract commands to allow", Kind::Lines(0))
                                .flag("--allow-command")
                                .hint("One per line, matched exactly. Leave empty to run no contract command from a job."),
                            field("capability", "Extra capabilities", Kind::Lines(0))
                                .flag("--capability")
                                .hint("Optional, one per line."),
                            field("non_loopback", "Allow a non-loopback address", Kind::Check)
                                .flag("--allow-non-loopback")
                                .hint("Traffic is readable by anyone on the path."),
                        ],
                    )
                    .long(),
                    mode(
                        "workers-register",
                        "Register a worker",
                        "Contacts a worker and adds it to this workspace's registry.",
                        &["workers", "register"],
                        &[
                            field("addr", "Worker address", Kind::Text)
                                .flag("--addr")
                                .hint("As the worker printed it, such as 127.0.0.1:7878.")
                                .need(),
                            field("secret", "Shared secret", Kind::Secret).hint(SECRET_HINT).need(),
                            field("non_loopback", "Allow a non-loopback address", Kind::Check)
                                .flag("--allow-non-loopback"),
                        ],
                    ),
                    mode(
                        "workers-submit",
                        "Send a job",
                        "Sends a task and a snapshot of this workspace to a worker and brings the result back under .beast/dist/results/. The diff is not applied to your files. It ends as verified only when the worker's verdict is verified.",
                        &["workers", "submit"],
                        &[
                            field("task", "Task", Kind::Text).flag("--task").need(),
                            field("worker", "Worker", Kind::Text)
                                .flag("--worker")
                                .hint("A registered worker's name. Empty: a live one that offers what the job needs."),
                            field("script", "Script file", Kind::File)
                                .flag("--script")
                                .hint("Optional. A JSON script for the mock provider; the worker must run the mock provider."),
                            field("contract", "Contract file", Kind::File)
                                .flag("--contract")
                                .hint("Optional. Its commands must have been allowed on the worker."),
                            field("sandbox", "Ask the worker to sandbox the contract's commands", Kind::Check)
                                .flag("--sandbox")
                                .hint("Only adds confinement: a worker that sandboxes already does so either way. The worker needs bubblewrap."),
                            field("session", "Record on a session", Kind::Text)
                                .flag("--session")
                                .hint("Optional. A session id in this workspace to record the job on."),
                            field("secret", "Shared secret", Kind::Secret).hint(SECRET_HINT).need(),
                            field("ttl", "Seconds a heartbeat stays fresh", Kind::Number)
                                .flag("--ttl-secs"),
                            field("wait", "Seconds to wait for the result", Kind::Number)
                                .flag("--wait-secs")
                                .default("600"),
                            field("non_loopback", "Allow a non-loopback address", Kind::Check)
                                .flag("--allow-non-loopback"),
                        ],
                    ),
                    mode(
                        "workers-cancel",
                        "Cancel a job",
                        "Stops a running job on its worker, which kills the process group of the command it is running, and marks it cancelled here. Refused when the job is not running. The tool slot is used, so if a Send a job is still running from this window, press Stop on it first.",
                        &["workers", "cancel"],
                        &[
                            field("job", "Job", Kind::Text)
                                .hint("The job id, from Jobs sent to workers.")
                                .need(),
                            field("secret", "Shared secret", Kind::Secret).hint(SECRET_HINT).need(),
                            field("non_loopback", "Allow a non-loopback address", Kind::Check)
                                .flag("--allow-non-loopback"),
                        ],
                    ),
                    mode(
                        "workers-apply",
                        "Apply a job's diff",
                        "Puts the diff a verified job returned into THIS workspace, under this workspace's policy and file claims, all files or none. Refused when the job was not verified, the diff was changed after it came back, it writes a protected path, or a file is claimed by a live run.",
                        &["workers", "apply"],
                        &[field("job", "Job", Kind::Text)
                            .hint("The job id, from Jobs sent to workers.")
                            .need()],
                    ),
                    mode(
                        "workers-remove",
                        "Forget a worker",
                        "Removes a worker from this workspace's registry. The worker itself keeps running.",
                        &["workers", "remove"],
                        &[field("id", "Worker name", Kind::Text)
                            .hint("As Registered workers lists it.")
                            .need()],
                    ),
                ],
            ),
            tool(
                "bench",
                "Benchmarks",
                "Runs a local suite of small tasks through the same path as a real run, and compares two results. These are not SWE-bench or Terminal-Bench, and no outside score comes out. Suites run offline unless they say live.",
                &[
                    mode(
                        "bench-run",
                        "Run a suite",
                        "",
                        &["bench", "run"],
                        &[
                            field("suite", "Suite file", Kind::File)
                                .hint("A .toml suite, such as bench/smoke.toml")
                                .need(),
                            field("repeat", "Runs per task", Kind::Number)
                                .flag("--repeat")
                                .default("1"),
                            field("strict", "Fail when any run fails", Kind::Check)
                                .flag("--require-all-pass"),
                        ],
                    ),
                    mode(
                        "bench-compare",
                        "Compare two results",
                        "The per-task and total difference between two results files of the same suite.",
                        &["bench", "compare"],
                        &[
                            field("left", "First results file", Kind::File)
                                .hint("A .json file a suite run wrote under .beast/bench/")
                                .need(),
                            field("right", "Second results file", Kind::File).need(),
                        ],
                    ),
                ],
            ),
        ],
    },
    Group {
        title: "Debug",
        tools: &[
            tool(
                "debug-script",
                "Debug script",
                "Runs a script of debugger commands under gdb with no model: launch, break, continue, print, expect and so on, one per line. The program needs debug info.",
                &[mode(
                    "debug-script",
                    "Debug script",
                    "",
                    &["debug-script"],
                    &[field("file", "Script file", Kind::File)
                        .hint("One command per line. A line starting with # is a comment.")
                        .need()],
                )],
            ),
            tool(
                "debug",
                "Debug a session",
                "Explains how a session ended: the events that stopped it, the checks that were not met and the last tool errors. Read from stored data.",
                &[mode(
                    "debug",
                    "Debug a session",
                    "",
                    &["debug"],
                    &[field("session", "Session", Kind::Session)
                        .hint("A session id. The open session is filled in.")
                        .need()],
                )],
            ),
        ],
    },
    Group {
        title: "Release and trust",
        tools: &[
            tool(
                "sbom",
                "Bill of materials",
                "Prints a CycloneDX bill of materials: every package in the workspace's Cargo.lock.",
                &[mode(
                    "sbom",
                    "Bill of materials",
                    "",
                    &["sbom"],
                    &[field("licenses", "Add each package's license", Kind::Check)
                        .flag("--licenses")
                        .hint("Reads them with cargo metadata, offline.")],
                )],
            ),
            tool(
                "package",
                "Package a release",
                "Writes a reproducible release archive, its bill of materials and a SHA256SUMS file, or checks a folder of them.",
                &[
                    mode(
                        "package",
                        "Write a release",
                        "",
                        &["package"],
                        &[
                            field("out", "Write into", Kind::Dir)
                                .flag("--out")
                                .default("dist")
                                .hint("Created if missing. Relative to the workspace."),
                            field("binary", "Program to pack", Kind::File)
                                .flag("--binary")
                                .hint("Leave empty to pack beast itself. A release build is better."),
                            field("licenses", "Add each package's license", Kind::Check)
                                .flag("--licenses"),
                        ],
                    ),
                    mode(
                        "package-verify",
                        "Check a release folder",
                        "Checks every file listed in a folder's SHA256SUMS.",
                        &["package"],
                        &[field("dir", "Release folder", Kind::Dir).flag("--verify").need()],
                    ),
                ],
            ),
            tool(
                "ext",
                "Extensions",
                "Signed extension manifests and the list of keys you trust. A signature shows who vouched for a manifest, not that it is safe.",
                &[
                    mode(
                        "ext-list",
                        "Trusted keys and manifests",
                        "",
                        &["ext", "list"],
                        &[],
                    ),
                    mode(
                        "ext-verify",
                        "Check a manifest",
                        "Checks a manifest's signature against the trust list.",
                        &["ext", "verify"],
                        &[
                            field("manifest", "Manifest file", Kind::File).need(),
                            field("kind", "Kind", Kind::Text)
                                .flag("--kind")
                                .hint("hooks, mcp, filters, plugins or skills. Leave empty to guess from the name."),
                        ],
                    ),
                ],
            ),
            tool(
                "lessons",
                "Lessons",
                "Short rules learned from past runs. A lesson whose key word appears in a task is added to that task's context.",
                &[
                    mode(
                        "lessons-list",
                        "All lessons",
                        "",
                        &["lessons", "list"],
                        &[field("candidates", "Only candidates", Kind::Check)
                            .flag("--candidates")
                            .hint("Lessons a run recorded that have no rule yet.")],
                    ),
                    mode(
                        "lessons-find",
                        "Find lessons",
                        "Lessons that match a text.",
                        &["lessons", "find"],
                        &[field("text", "Text", Kind::Text).need()],
                    ),
                    mode(
                        "lessons-add",
                        "Add a lesson",
                        "",
                        &["lessons", "add"],
                        &[
                            field("signature", "Key word", Kind::Text)
                                .flag("--signature")
                                .hint("One word. A task that contains it gets the rule.")
                                .need(),
                            field("invariant", "The rule", Kind::Text)
                                .flag("--invariant")
                                .hint("What must stay true.")
                                .need(),
                            field("root_cause", "Why it went wrong", Kind::Text)
                                .flag("--root-cause")
                                .need(),
                            field("test", "Test that guards it", Kind::Text)
                                .flag("--test")
                                .hint("Optional."),
                        ],
                    ),
                ],
            ),
        ],
    },
];

/// Every curated tool, in sidebar order.
pub fn all_tools() -> impl Iterator<Item = &'static Tool> {
    GROUPS.iter().flat_map(|group| group.tools.iter())
}

/// The title of the tool that has the mode with this id.
#[must_use]
pub fn title_of(mode_id: &str) -> Option<&'static str> {
    all_tools().find(|tool| tool.modes.iter().any(|mode| mode.id == mode_id)).map(|tool| tool.title)
}

/// The mode with this id.
#[must_use]
pub fn mode_by_id(id: &str) -> Option<&'static Mode> {
    all_tools().flat_map(|tool| tool.modes.iter()).find(|mode| mode.id == id)
}

/// Split an arguments line into words the way a shell would for plain text:
/// spaces separate, quotes group, and a backslash makes the next character
/// literal outside single quotes. Nothing is expanded or run.
///
/// # Errors
/// A quote that is never closed, or a backslash at the end.
pub fn split_words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => current.push(c),
            (_, '\\') => match chars.next() {
                Some(next) => {
                    current.push(next);
                    started = true;
                }
                None => return Err("The line ends with a backslash.".into()),
            },
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (_, c) => {
                current.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("A quote is not closed.".into());
    }
    if started {
        words.push(current);
    }
    Ok(words)
}

/// The first word of every command a curated page runs.
#[must_use]
pub fn curated_commands() -> Vec<&'static str> {
    let mut words: Vec<&str> = all_tools()
        .flat_map(|tool| tool.modes.iter())
        .filter_map(|mode| mode.words.first().copied())
        .collect();
    words.sort_unstable();
    words.dedup();
    words
}

/// The default value of each field of `mode`. A session field starts as the open session.
#[must_use]
pub fn defaults(mode: &Mode, open_session: Option<&str>) -> Vec<String> {
    mode.fields
        .iter()
        .map(|field| match (field.kind, open_session) {
            (Kind::Session, Some(id)) => id.to_string(),
            _ => field.default.to_string(),
        })
        .collect()
}

/// A path as the form shows it: relative when it is inside the workspace, which is
/// where `beast` runs, so the form stays short and the command still finds it.
#[must_use]
pub fn display_path(workspace: &Path, picked: &Path) -> String {
    picked.strip_prefix(workspace).unwrap_or(picked).display().to_string()
}

/// The arguments for `beast`, with the workspace first. A required field that is
/// empty, a number that is not one, or too few lines is an `Err` in plain words,
/// and nothing is run. Flags come first and positional arguments last, after
/// `--` when one starts with a dash.
///
/// # Errors
/// The sentence to show next to the form.
pub fn argv(workspace: &Path, mode: &Mode, values: &[String]) -> Result<Vec<String>, String> {
    let mut args = vec!["--workspace".to_string(), workspace.display().to_string()];
    args.extend(mode.words.iter().map(ToString::to_string));
    let mut positional: Vec<String> = Vec::new();
    let mut skipped: Option<&str> = None;
    for (index, field) in mode.fields.iter().enumerate() {
        let raw = values.get(index).map_or("", String::as_str);
        if field.kind == Kind::Secret {
            // The value is not in the argument list: only the name of the variable that holds it.
            if raw.is_empty() {
                if field.required {
                    return Err(format!("{} is needed.", field.label));
                }
            } else if raw.len() < MIN_SECRET_BYTES {
                return Err(format!(
                    "{} must be at least {MIN_SECRET_BYTES} characters long.",
                    field.label
                ));
            } else {
                args.push("--secret-env".to_string());
                args.push(SECRET_ENV.to_string());
            }
            continue;
        }
        let items: Vec<String> = match field.kind {
            Kind::Files(_) | Kind::Lines(_) => raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(String::from)
                .collect(),
            _ => Some(raw.trim())
                .filter(|text| !text.is_empty())
                .map(String::from)
                .into_iter()
                .collect(),
        };
        let fewest = match field.kind {
            Kind::Files(n) | Kind::Lines(n) => n,
            _ => usize::from(field.required),
        };
        if items.len() < fewest {
            return Err(if fewest <= 1 {
                format!("{} is needed.", field.label)
            } else {
                format!("{}: add at least {fewest}, one per line.", field.label)
            });
        }
        if field.kind == Kind::Number {
            if let Some(text) = items.first().filter(|text| text.parse::<u64>().is_err()) {
                return Err(format!("{} must be a whole number, not \"{text}\".", field.label));
            }
        }
        match field.arg {
            Arg::Flag(flag) if field.kind == Kind::Check => {
                if !items.is_empty() {
                    args.push(flag.to_string());
                }
            }
            Arg::Flag(flag) => {
                // A text field has at most one item; a list repeats the flag.
                for value in items {
                    args.push(flag.to_string());
                    args.push(value);
                }
            }
            Arg::Pos => {
                // An optional positional cannot be left out before one that is given.
                if let (Some(earlier), false) = (skipped, items.is_empty()) {
                    return Err(format!("Fill in {earlier} too, or leave this empty."));
                }
                if items.is_empty() {
                    skipped = skipped.or(Some(field.label));
                }
                positional.extend(items);
            }
        }
    }
    if positional.iter().any(|value| value.starts_with('-')) {
        args.push("--".into());
    }
    args.extend(positional);
    Ok(args)
}

/// The environment a form's command needs besides its arguments: the shared
/// secret, when the mode has one and it is filled in. These values go to the child
/// process only; they are never part of an argument list, a preview or a result.
#[must_use]
pub fn secret_env(mode: &Mode, values: &[String]) -> Vec<(String, String)> {
    mode.fields
        .iter()
        .zip(values)
        .filter(|(field, value)| field.kind == Kind::Secret && !value.is_empty())
        .map(|(_, value)| (SECRET_ENV.to_string(), value.clone()))
        .collect()
}

/// A command `beast --help` lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    pub about: String,
}

/// The commands in the output of `beast --help`: the indented lines under
/// `Commands:`, up to the next blank line.
#[must_use]
pub fn parse_commands(help: &str) -> Vec<Command> {
    let mut found = Vec::new();
    let mut inside = false;
    for line in help.lines() {
        if line.trim_end() == "Commands:" {
            inside = true;
        } else if inside {
            if line.trim().is_empty() {
                break;
            }
            let text = line.trim();
            let (name, about) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
            found.push(Command { name: name.into(), about: about.trim().into() });
        }
    }
    found
}

/// Every command that has no curated page: the "More commands" group.
#[must_use]
pub fn fallback_commands(all: &[Command]) -> Vec<Command> {
    let curated = curated_commands();
    all.iter().filter(|command| !curated.contains(&command.name.as_str())).cloned().collect()
}

/// A page the main pane can show in place of the conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Open {
    Tool(&'static Tool),
    /// A command with no curated page, by name.
    More(String),
}

/// One row of the command palette.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub label: String,
    pub group: String,
    pub open: Open,
}

/// The palette rows that match `query`: every word of it must appear in the
/// tool's title, group, description or a mode's name, ignoring case. The
/// leading `/` is not part of the query.
#[must_use]
pub fn palette(query: &str, more: &[Command]) -> Vec<Entry> {
    let query = query.trim().trim_start_matches('/').to_lowercase();
    let words: Vec<&str> = query.split_whitespace().collect();
    let matches = |text: &str| {
        let text = text.to_lowercase();
        words.iter().all(|word| text.contains(word))
    };
    let mut rows = Vec::new();
    for group in GROUPS {
        for tool in group.tools {
            let modes: String =
                tool.modes.iter().map(|mode| mode.label).collect::<Vec<_>>().join(" ");
            if matches(&format!("{} {} {} {modes}", tool.title, group.title, tool.id)) {
                rows.push(Entry {
                    label: tool.title.into(),
                    group: group.title.into(),
                    open: Open::Tool(tool),
                });
            }
        }
    }
    for command in more {
        if matches(&format!("{} {}", command.name, command.about)) {
            rows.push(Entry {
                label: command.name.clone(),
                group: "More commands".into(),
                open: Open::More(command.name.clone()),
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mode_of(id: &str) -> &'static Mode {
        mode_by_id(id).unwrap_or_else(|| panic!("no mode {id}"))
    }

    fn built(id: &str, values: &[&str]) -> Result<Vec<String>, String> {
        let values: Vec<String> = values.iter().map(ToString::to_string).collect();
        argv(&PathBuf::from("/w"), mode_of(id), &values)
    }

    fn args(id: &str, values: &[&str]) -> Vec<String> {
        built(id, values).unwrap_or_else(|error| panic!("{id}: {error}"))
    }

    fn eq(actual: Vec<String>, expected: &[&str]) {
        assert_eq!(actual, expected);
    }

    #[test]
    fn understand_code_builds_these_commands() {
        eq(
            args("code-search", &["retry with backoff", "10"]),
            &["--workspace", "/w", "code-search", "--limit", "10", "retry with backoff"],
        );
        eq(
            args("impact", &["src/lib.rs"]),
            &["--workspace", "/w", "graph", "--impact", "src/lib.rs"],
        );
        eq(
            args("importers", &["src/lib.rs"]),
            &["--workspace", "/w", "graph", "--importers", "src/lib.rs"],
        );
        eq(args("definitions", &["add"]), &["--workspace", "/w", "graph", "--definitions", "add"]);
        eq(args("cycles", &[]), &["--workspace", "/w", "graph", "--cycles"]);
        eq(
            args("tests-for", &["src/a.rs\n  src/b.rs \n\n"]),
            &["--workspace", "/w", "tests-for", "src/a.rs", "src/b.rs"],
        );
        eq(args("tests-for", &[""]), &["--workspace", "/w", "tests-for"]);
        eq(args("callers", &["add"]), &["--workspace", "/w", "callers", "add"]);
        eq(args("genome-snapshot", &[""]), &["--workspace", "/w", "genome", "snapshot"]);
        eq(
            args("genome-snapshot", &["1"]),
            &["--workspace", "/w", "genome", "snapshot", "--overwrite"],
        );
        eq(args("genome-drift", &[]), &["--workspace", "/w", "genome", "drift"]);
    }

    #[test]
    fn review_and_merge_builds_these_commands() {
        eq(
            args("merge", &["main", "HEAD", "topic", "", "", ""]),
            &["--workspace", "/w", "merge", "main", "HEAD", "topic"],
        );
        eq(
            args("merge", &["main", "left", "right", "1", "cargo test", "merged"]),
            &[
                "--workspace",
                "/w",
                "merge",
                "--verify",
                "--test-command",
                "cargo test",
                "--branch",
                "merged",
                "main",
                "left",
                "right",
            ],
        );
        eq(
            args("conflicts", &["a.diff\nb.diff"]),
            &["--workspace", "/w", "conflicts", "a.diff", "b.diff"],
        );
        eq(args("intent", &["s1"]), &["--workspace", "/w", "intent", "s1"]);
        eq(args("intent-diff", &["s1", "", ""]), &["--workspace", "/w", "intent", "diff", "s1"]);
        eq(
            args("intent-diff", &["s1", "1", "3"]),
            &["--workspace", "/w", "intent", "diff", "s1", "1", "3"],
        );
        eq(args("review", &["", ""]), &["--workspace", "/w", "review"]);
        eq(
            args("review", &["main", "x.diff"]),
            &["--workspace", "/w", "review", "--base", "main", "--diff", "x.diff"],
        );
    }

    #[test]
    fn run_and_compare_builds_these_commands() {
        eq(
            args("compete", &["a.diff\nb.diff", "cargo test", "2", "1", "", "1"]),
            &[
                "--workspace",
                "/w",
                "compete",
                "--test-command",
                "cargo test",
                "--jobs",
                "2",
                "--repeat",
                "1",
                "--sandbox",
                "a.diff",
                "b.diff",
            ],
        );
        eq(
            args("bisect", &["v1", "HEAD", "make test", "60", "1"]),
            &[
                "--workspace",
                "/w",
                "bisect",
                "--good",
                "v1",
                "--bad",
                "HEAD",
                "--test-command",
                "make test",
                "--timeout-secs",
                "60",
                "--descend-merges",
            ],
        );
        eq(args("tasks-plan", &["g.toml"]), &["--workspace", "/w", "tasks", "plan", "g.toml"]);
        eq(args("tasks-run", &["g.toml"]), &["--workspace", "/w", "tasks", "run", "g.toml"]);
        eq(args("tasks-status", &["s1"]), &["--workspace", "/w", "tasks", "status", "s1"]);
        eq(args("tasks-list", &[]), &["--workspace", "/w", "tasks"]);
        eq(args("workers-list", &[]), &["--workspace", "/w", "workers", "list"]);
        eq(args("workers-jobs", &[]), &["--workspace", "/w", "workers", "jobs"]);
        eq(
            args("bench-run", &["bench/smoke.toml", "2", "1"]),
            &[
                "--workspace",
                "/w",
                "bench",
                "run",
                "--repeat",
                "2",
                "--require-all-pass",
                "bench/smoke.toml",
            ],
        );
        eq(
            args("bench-compare", &["a.json", "b.json"]),
            &["--workspace", "/w", "bench", "compare", "a.json", "b.json"],
        );
    }

    #[test]
    fn debug_and_release_builds_these_commands() {
        eq(args("debug-script", &["s.txt"]), &["--workspace", "/w", "debug-script", "s.txt"]);
        eq(args("debug", &["s1"]), &["--workspace", "/w", "debug", "s1"]);
        eq(args("sbom", &[""]), &["--workspace", "/w", "sbom"]);
        eq(args("sbom", &["1"]), &["--workspace", "/w", "sbom", "--licenses"]);
        eq(
            args("package", &["dist", "", "1"]),
            &["--workspace", "/w", "package", "--out", "dist", "--licenses"],
        );
        eq(
            args("package", &["out", "/bin/true", ""]),
            &["--workspace", "/w", "package", "--out", "out", "--binary", "/bin/true"],
        );
        eq(
            args("package-verify", &["dist"]),
            &["--workspace", "/w", "package", "--verify", "dist"],
        );
        eq(args("ext-list", &[]), &["--workspace", "/w", "ext", "list"]);
        eq(
            args("ext-verify", &["m.toml", "hooks"]),
            &["--workspace", "/w", "ext", "verify", "--kind", "hooks", "m.toml"],
        );
        eq(args("lessons-list", &["1"]), &["--workspace", "/w", "lessons", "list", "--candidates"]);
        eq(args("lessons-find", &["retry"]), &["--workspace", "/w", "lessons", "find", "retry"]);
        eq(
            args("lessons-add", &["backoff", "retry with backoff", "tight loop", ""]),
            &[
                "--workspace",
                "/w",
                "lessons",
                "add",
                "--signature",
                "backoff",
                "--invariant",
                "retry with backoff",
                "--root-cause",
                "tight loop",
            ],
        );
    }

    const SECRET: &str = "sw0rdfish-0123456789-abc";

    #[test]
    fn worker_forms_name_the_secret_variable_and_never_carry_the_secret() {
        let serve = args(
            "workers-serve",
            &["127.0.0.1:0", "w1", SECRET, "2", "cargo test\nmake check\n", "gpu", ""],
        );
        eq(
            serve.clone(),
            &[
                "--workspace",
                "/w",
                "workers",
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--id",
                "w1",
                "--secret-env",
                SECRET_ENV,
                "--max-jobs",
                "2",
                "--allow-command",
                "cargo test",
                "--allow-command",
                "make check",
                "--capability",
                "gpu",
            ],
        );
        let register = args("workers-register", &["127.0.0.1:7878", SECRET, "1"]);
        eq(
            register.clone(),
            &[
                "--workspace",
                "/w",
                "workers",
                "register",
                "--addr",
                "127.0.0.1:7878",
                "--secret-env",
                SECRET_ENV,
                "--allow-non-loopback",
            ],
        );
        let submit = args(
            "workers-submit",
            &["fix it", "", "s.json", "c.toml", "1", "", SECRET, "", "30", ""],
        );
        eq(
            submit.clone(),
            &[
                "--workspace",
                "/w",
                "workers",
                "submit",
                "--task",
                "fix it",
                "--script",
                "s.json",
                "--contract",
                "c.toml",
                "--sandbox",
                "--secret-env",
                SECRET_ENV,
                "--wait-secs",
                "30",
            ],
        );
        // Not ticked: no flag, so the worker's own configuration decides.
        assert!(!args("workers-submit", &["t", "", "", "", "", "", SECRET, "", "", ""])
            .contains(&"--sandbox".to_string()));
        let cancel = args("workers-cancel", &["job-1", SECRET, "1"]);
        eq(
            cancel.clone(),
            &[
                "--workspace",
                "/w",
                "workers",
                "cancel",
                "--secret-env",
                SECRET_ENV,
                "--allow-non-loopback",
                "job-1",
            ],
        );
        // The secret is in no argument, and the values that go to the child's
        // environment are exactly the secret and nothing else.
        for argv in [&serve, &register, &submit, &cancel] {
            assert!(!argv.iter().any(|arg| arg.contains(SECRET)), "{argv:?}");
        }
        let values: Vec<String> = ["fix it", "", "", "", "", "", SECRET, "", "", ""]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            secret_env(mode_of("workers-submit"), &values),
            [(SECRET_ENV.to_string(), SECRET.to_string())]
        );
        assert_eq!(
            secret_env(mode_of("workers-cancel"), &["job-1".to_string(), SECRET.to_string()]),
            [(SECRET_ENV.to_string(), SECRET.to_string())]
        );
        assert!(secret_env(mode_of("workers-list"), &[]).is_empty());
        assert!(secret_env(mode_of("workers-apply"), &["job-1".to_string()]).is_empty());
    }

    #[test]
    fn apply_and_remove_take_one_name_and_cancel_needs_the_secret() {
        eq(args("workers-apply", &["job-1"]), &["--workspace", "/w", "workers", "apply", "job-1"]);
        eq(args("workers-remove", &["w1"]), &["--workspace", "/w", "workers", "remove", "w1"]);
        assert_eq!(built("workers-apply", &[" "]).unwrap_err(), "Job is needed.");
        assert_eq!(built("workers-remove", &[""]).unwrap_err(), "Worker name is needed.");
        assert_eq!(
            built("workers-cancel", &["job-1", ""]).unwrap_err(),
            "Shared secret is needed."
        );
        assert_eq!(built("workers-cancel", &["", SECRET]).unwrap_err(), "Job is needed.");
        let error = built("workers-cancel", &["job-1", "short"]).unwrap_err();
        assert_eq!(error, "Shared secret must be at least 16 characters long.");
        assert!(!error.contains("short"));
    }

    #[test]
    fn only_serve_runs_until_stopped() {
        let long: Vec<&str> = all_tools()
            .flat_map(|tool| tool.modes)
            .filter(|mode| mode.long)
            .map(|m| m.id)
            .collect();
        assert_eq!(long, ["workers-serve"]);
    }

    #[test]
    fn a_missing_or_short_secret_is_refused_without_quoting_it() {
        let error = built("workers-register", &["127.0.0.1:1", ""]).unwrap_err();
        assert_eq!(error, "Shared secret is needed.");
        let error = built("workers-register", &["127.0.0.1:1", "tooshort"]).unwrap_err();
        assert_eq!(error, "Shared secret must be at least 16 characters long.");
        assert!(!error.contains("tooshort"));
        assert_eq!(
            built("workers-serve", &["127.0.0.1:0", "", "", "1", "", "", ""]).unwrap_err(),
            "Shared secret is needed."
        );
    }

    #[test]
    fn a_value_that_starts_with_a_dash_goes_after_a_double_dash() {
        eq(
            args("code-search", &["-v flag", "5"]),
            &["--workspace", "/w", "code-search", "--limit", "5", "--", "-v flag"],
        );
    }

    #[test]
    fn a_form_that_is_not_filled_in_is_refused_in_words() {
        assert_eq!(built("callers", &[" "]).unwrap_err(), "Name is needed.");
        assert_eq!(built("code-search", &["", "10"]).unwrap_err(), "What to look for is needed.");
        assert_eq!(
            built("code-search", &["x", "many"]).unwrap_err(),
            "Most results must be a whole number, not \"many\"."
        );
        assert_eq!(
            built("conflicts", &["only.diff"]).unwrap_err(),
            "Diff files: add at least 2, one per line."
        );
        assert_eq!(
            built("intent-diff", &["s1", "", "3"]).unwrap_err(),
            "Fill in From version too, or leave this empty."
        );
        assert!(built("merge", &["main", "HEAD", "", "", "", ""])
            .unwrap_err()
            .contains("Their side"));
    }

    #[test]
    fn every_mode_is_unique_and_its_defaults_build_or_ask_for_what_is_missing() {
        let mut seen = Vec::new();
        for tool in all_tools() {
            assert!(!tool.modes.is_empty(), "{}", tool.id);
            for mode in tool.modes {
                assert!(!seen.contains(&mode.id), "duplicate mode {}", mode.id);
                seen.push(mode.id);
                let values = defaults(mode, None);
                assert_eq!(values.len(), mode.fields.len());
                match argv(Path::new("/w"), mode, &values) {
                    Ok(_) => assert!(!mode.fields.iter().any(|f| f.required), "{}", mode.id),
                    Err(error) => assert!(error.contains("needed") || error.contains("at least")),
                }
            }
        }
        assert!(seen.len() >= 34, "{} modes", seen.len());
    }

    #[test]
    fn an_arguments_line_is_split_into_words_without_running_anything() {
        let words = |line: &str| split_words(line).unwrap();
        assert_eq!(
            words("--limit 3 'two words' \"and \\\"this\\\"\""),
            ["--limit", "3", "two words", "and \"this\""]
        );
        assert_eq!(words("  a   b  "), ["a", "b"]);
        assert_eq!(words("''"), [""]);
        assert!(words("").is_empty());
        assert_eq!(words("$HOME `x` a\\ b"), ["$HOME", "`x`", "a b"]);
        assert_eq!(split_words("a 'b").unwrap_err(), "A quote is not closed.");
        assert!(split_words("a\\").is_err());
    }

    #[test]
    fn a_session_field_starts_as_the_open_session() {
        let values = defaults(mode_of("debug"), Some("abc123"));
        assert_eq!(values, ["abc123"]);
        assert_eq!(defaults(mode_of("debug"), None), [""]);
        assert_eq!(defaults(mode_of("code-search"), Some("abc")), ["", "10"]);
    }

    #[test]
    fn a_picked_file_inside_the_workspace_is_shown_relative_to_it() {
        let ws = Path::new("/home/me/proj");
        assert_eq!(display_path(ws, Path::new("/home/me/proj/src/lib.rs")), "src/lib.rs");
        assert_eq!(display_path(ws, Path::new("/tmp/x.diff")), "/tmp/x.diff");
    }

    const HELP: &str = "Local engineering runtime\n\nUsage: beast [OPTIONS] <COMMAND>\n\nCommands:\n  init           Create .beast/ config\n  workers        Run a local worker command [alias: worker]\n  search         Print source lines\n  help           Print this message\n\nOptions:\n      --json  Print JSON\n";

    #[test]
    fn the_command_list_is_read_from_beast_help() {
        let all = parse_commands(HELP);
        let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["init", "workers", "search", "help"]);
        assert_eq!(all[1].about, "Run a local worker command [alias: worker]");
        assert!(parse_commands("no commands here").is_empty());
        // Curated commands are left out of the fallback list; the rest stay in it.
        let more: Vec<String> = fallback_commands(&all).into_iter().map(|c| c.name).collect();
        assert_eq!(more, ["init", "search", "help"]);
    }

    #[test]
    fn the_palette_filters_by_every_word_and_finds_more_commands() {
        let more = parse_commands(HELP);
        let more = fallback_commands(&more);
        let labels = |query: &str| -> Vec<String> {
            palette(query, &more).into_iter().map(|entry| entry.label).collect()
        };
        assert_eq!(labels("").len(), all_tools().count() + more.len());
        assert_eq!(labels("/sbom"), ["Bill of materials"]);
        assert_eq!(labels("/ merge branches"), ["Merge branches"]);
        assert!(labels("review").contains(&"Review a change".to_string()));
        assert_eq!(labels("/release sbom"), ["Bill of materials"]);
        assert_eq!(labels("print source"), ["search"]);
        assert!(labels("zzz").is_empty());
        let entry = &palette("sbom", &more)[0];
        assert_eq!(
            (entry.group.as_str(), matches!(entry.open, Open::Tool(_))),
            ("Release and trust", true)
        );
    }
}
