"""Run `beast mission --interactive` on a new pseudoterminal and send `q`.

With a fourth argument, `watch`, it runs `beast watch SESSION` instead: it waits for
a frame that shows the session, sends `q`, and prints one JSON line that says what
the terminal saw and whether it was restored.

The child is a session leader with no controlling terminal, so it cannot open the
developer's `/dev/tty`. Its stdin, stdout, and stderr are the pty slave.
"""

import fcntl
import json
import os
import re
import select
import struct
import subprocess
import sys
import termios
import time

WATCHDOG_SECONDS = 5


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def read_until(master, child, seen, done, seconds):
    """Read the pty into `seen` until `done(seen)` or the child exits or time is up."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not done(seen):
        readable, _, _ = select.select([master], [], [], 0.05)
        if readable:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            seen.extend(chunk)
        if child.poll() is not None and not readable:
            break


def watch(beast, workspace, session) -> int:
    master, slave = os.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
    env = dict(os.environ, TERM="xterm-256color")
    child = subprocess.Popen(
        [beast, "--workspace", workspace, "watch", session, "--interval-ms", "50"],
        stdin=slave, stdout=slave, stderr=slave,
        start_new_session=True, close_fds=True, env=env,
    )
    os.close(slave)
    seen = bytearray()
    # Ratatui skips cells that did not change, so the spaces of a line are not sent.
    # Check single words and drop the escape sequences before looking for them.
    strip = lambda raw: re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", bytes(raw)).decode("utf-8", "replace")
    # The view is drawn once the transcript names the task, the last thing to arrive.
    read_until(master, child, seen, lambda s: "following" in strip(s) and "you:" in strip(s), 5)
    frame = strip(seen)
    raw_mode = not (termios.tcgetattr(master)[3] & termios.ICANON)
    os.write(master, b"q")
    read_until(master, child, seen, lambda s: False, 5)
    code = child.poll()
    if code is None:
        child.kill()
        code = child.wait()
    lflag = termios.tcgetattr(master)[3]
    os.close(master)
    print(json.dumps({
        "exit": code,
        "frame": frame,
        "raw_while_running": raw_mode,
        "entered_alt_screen": b"\x1b[?1049h" in seen,
        "left_alt_screen": b"\x1b[?1049l" in seen,
        "cursor_shown": b"\x1b[?25h" in seen,
        "cooked_after": bool(lflag & termios.ICANON) and bool(lflag & termios.ECHO),
    }))
    return 0


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[4] == "watch":
        return watch(*sys.argv[1:4])
    if len(sys.argv) != 4:
        return fail("usage: mission_interactive_pty.py BEAST WORKSPACE SESSION [watch]")
    beast, workspace, session = sys.argv[1:]
    try:
        probe = os.open("/dev/ptmx", os.O_RDWR | os.O_NOCTTY)
    except OSError as error:
        return fail(f"opening /dev/ptmx failed: {error}")
    os.close(probe)

    try:
        master, slave = os.openpty()
    except OSError as error:
        return fail(f"opening /dev/ptmx failed: {error}")

    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    child = subprocess.Popen(
        [beast, "--workspace", workspace, "mission", session, "--interactive"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        close_fds=True,
        env=env,
    )
    os.close(slave)
    try:
        os.write(master, b"q")
    except OSError as error:
        child.kill()
        child.wait()
        return fail(f"writing q failed: {error}")

    captured = bytearray()
    deadline = time.monotonic() + WATCHDOG_SECONDS
    code = None
    watchdog = False
    while code is None:
        code = child.poll()
        if code is not None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if child.poll() is None:
                watchdog = True
                child.kill()
                code = child.wait()
            else:
                code = child.poll()
            break
        readable, _, _ = select.select([master], [], [], min(0.05, remaining))
        if not readable:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            continue
        captured.extend(chunk)
        if len(captured) > 8000:
            del captured[:-4000]

    os.close(master)
    if watchdog:
        print("watchdog: beast still running after 5 seconds", file=sys.stderr)
    if code != 0:
        sys.stderr.buffer.write(bytes(captured))
    print(0 if code is None else code)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
