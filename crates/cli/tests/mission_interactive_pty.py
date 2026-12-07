"""Run `beast mission --interactive` on a new pseudoterminal and send `q`.

The child is a session leader with no controlling terminal, so it cannot open the
developer's `/dev/tty`. Its stdin, stdout, and stderr are the pty slave.
"""

import fcntl
import os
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


def main() -> int:
    if len(sys.argv) != 4:
        return fail("usage: mission_interactive_pty.py BEAST WORKSPACE SESSION")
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
