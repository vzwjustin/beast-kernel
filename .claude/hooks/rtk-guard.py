#!/usr/bin/env python3
"""PreToolUse hook for Bash: stop a command that slips past rtk.

rtk's own hook rewrites most commands (`cargo test` becomes `rtk cargo
test`). Some shapes it leaves alone: a command inside a `for` loop, a command
after `VAR=value`, `find ... | wc`, and `sed -n` used to read a file. This
hook asks rtk how it would rewrite the command, then denies the call if a
command rtk can filter is still left unfiltered, and says how to write it.

It fails open: if rtk is missing or the command cannot be parsed, the call
is allowed. It is a token saver, not a security boundary.
"""
import json
import re
import shlex
import subprocess
import sys

# Commands rtk filters, written as `rtk <command> ...`.
FILTERED = {
    "cargo", "git", "grep", "rg", "ls", "find", "tree", "wc", "diff",
    "cat", "head", "tail", "pytest", "npm", "npx", "pnpm", "go", "docker",
}
# These read stdin when they come after a pipe, which is fine.
STDIN_FILTERS = {"grep", "rg", "wc", "cat", "head", "tail", "sed", "diff"}
# A word after one of these starts a new command.
STARTERS = {";", "&&", "||", "|", "|&", "&", "(", "{", "do", "then", "else", "!", "\n"}
KEYWORDS = {"if", "while", "until", "time", "elif"}
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def allow():
    sys.exit(0)


def deny(reason):
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }))
    sys.exit(0)


def rewritten_by_rtk(payload, command):
    """The command as rtk's hook would run it, or the command unchanged."""
    try:
        done = subprocess.run(
            ["rtk", "hook", "claude"], input=json.dumps(payload),
            capture_output=True, text=True, timeout=10,
        )
        out = json.loads(done.stdout or "{}")
        updated = out.get("hookSpecificOutput", {}).get("updatedInput", {})
        return updated.get("command") or command
    except FileNotFoundError:
        allow()  # rtk is not installed here
    except Exception:
        return command


def strip_opaque(command):
    """Drop here-document bodies and command substitutions: their text is
    data, or output a script consumes, and must not be filtered."""
    lines, out, until = command.split("\n"), [], None
    for line in lines:
        if until is not None:
            if line.strip() == until:
                until = None
            continue
        out.append(line)
        found = re.search(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", line)
        if found:
            until = found.group(2)
    text = "\n".join(out)
    previous = None
    while previous != text:
        previous = text
        text = re.sub(r"\$\([^()]*\)", " SUBST ", text)
    text = re.sub(r"`[^`]*`", " SUBST ", text)
    # Redirecting stderr, or joining it to stdout, does not write the output to a file.
    return re.sub(r"(\d*>&\d+|&>>?\s*/dev/null|\d>>?\s*\S+)", " ", text)


def segments(text):
    """Each simple command as (words, came_after_a_pipe)."""
    lexer = shlex.shlex(text.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    words, piped, result = [], False, []
    for token in lexer:
        if token in STARTERS or set(token) <= set(";&|(){}"):
            if words:
                result.append((words, piped))
            words, piped = [], token in ("|", "|&")
        else:
            words.append(token)
    if words:
        result.append((words, piped))
    return result


def problem(words, piped):
    """Why this simple command slips past rtk, or None."""
    words = list(words)
    while words and (ASSIGNMENT.match(words[0]) or words[0] in KEYWORDS or words[0] == "do"):
        words.pop(0)
    if not words:
        return None
    name, rest = words[0], words[1:]
    if name == "rtk":
        if rest[:1] == ["bypass"]:
            return ("`rtk bypass` is not allowed here: run the command through rtk, and "
                    "if its output is unusable say so to the user")
        return None
    if name == "SUBST":
        return None
    writes = any(w.startswith(">") for w in rest)
    operands = [w for w in rest if not w.startswith("-") and not w.startswith(">")]
    if name == "sed":
        reads = "-n" in rest and not any(w.startswith("-i") for w in rest)
        if reads and not piped and len(operands) >= 2 and not writes:
            return ("`sed -n` to read part of a file: use the Read tool with "
                    "offset and limit, or `rtk read FILE`")
        return None
    if name not in FILTERED:
        return None
    if piped and name in STDIN_FILTERS:
        return None
    if writes and name == "cargo":
        return ("`cargo` output sent to a file without rtk: write `rtk cargo ...` and read "
                "its summary, not a raw log")
    if writes or (name == "cat" and (not operands or "<<" in " ".join(rest))):
        return None  # output goes to a file and must stay exact
    if name in ("cat", "head", "tail"):
        return f"`{name}` on a file without rtk: use `rtk read FILE` or the Read tool"
    return f"`{name}` without rtk: write `rtk {name} ...`"


def main():
    try:
        payload = json.load(sys.stdin)
    except Exception:
        allow()
    if payload.get("tool_name") != "Bash":
        allow()
    command = (payload.get("tool_input") or {}).get("command") or ""
    if not command.strip():
        allow()
    effective = rewritten_by_rtk(payload, command)
    try:
        found = [p for p in (problem(w, piped) for w, piped in segments(strip_opaque(effective))) if p]
    except Exception:
        allow()
    if not found:
        allow()
    unique = list(dict.fromkeys(found))
    deny(
        "This command slips past rtk, which every shell command here must go "
        "through. Fix and run it again: " + "; ".join(unique) + ". rtk rewrites plain commands itself, but not ones inside "
        "a loop, after `VAR=value`, or in some pipelines, so prefix those with "
        "`rtk` yourself (for a loop: `for i in 1 2; do rtk cargo test ...; done`)."
    )


if __name__ == "__main__":
    main()
