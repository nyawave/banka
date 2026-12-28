#!/usr/bin/env python3
import os
import re
import signal
import sys
import threading
import time

COLUMNS, ROWS = 120, 40


class Unix:
    def __init__(self, argv):
        import pty

        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            time.sleep(0.2)  # until the size is set
            os.execvp(argv[0], argv)
        self.resize(COLUMNS, ROWS)

    def read(self):
        try:
            return os.read(self.fd, 65536)
        except OSError:
            return b""

    def write(self, data):
        os.write(self.fd, data)

    def resize(self, columns, rows):
        import fcntl
        import struct
        import termios

        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    def kill(self):
        os.kill(self.pid, signal.SIGKILL)


class Windows:
    def __init__(self, argv):
        import winpty

        self.process = winpty.PtyProcess.spawn(argv, dimensions=(ROWS, COLUMNS))

    def read(self):
        try:
            # Empty reads happen without an end.
            while not (data := self.process.read(65536)):
                time.sleep(0.01)
            return data.encode()
        except EOFError:
            return b""

    def write(self, data):
        self.process.write(data.decode())

    def resize(self, columns, rows):
        self.process.setwinsize(rows, columns)

    def kill(self):
        self.process.terminate(force=True)


def text(raw):
    s = raw.decode(errors="replace").replace("\r", "")
    # Words are often placed with cursor movements instead of spaces.
    s = re.sub(r"\x1b\[[0-9]*C", " ", s)
    s = re.sub(r"\x1b\[[0-9;?<>=]*[ -/]*[@-~]", "", s)
    return re.sub(r"\x1b[]()][^\x07\x1b]*(\x07|\x1b\\)?|\x1b.", "", s)


def main():
    split = sys.argv.index("--")
    steps, argv = sys.argv[1:split], sys.argv[split + 1 :]
    timeout = 30.0
    may_time_out = "--timeout-ok" in steps
    steps = [s for s in steps if s != "--timeout-ok"]
    if steps[:1] == ["--timeout"]:
        timeout = float(steps[1])
        steps = steps[2:]
    end = time.monotonic() + timeout
    terminal = (Windows if os.name == "nt" else Unix)(argv)
    output = bytearray()

    def read():
        while data := terminal.read():
            output.extend(data)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    seen, problem = 0, None
    for step in steps:
        kind, _, value = step.partition(":")
        if kind == "expect":
            while (at := text(bytes(output)).find(value, seen)) < 0:
                if time.monotonic() > end or not reader.is_alive():
                    problem = f"never saw {value!r}"
                    break
                time.sleep(0.02)
            if problem:
                break
            seen = at + len(value)
        elif kind == "send":
            terminal.write(value.encode().decode("unicode_escape").encode())
        elif kind == "size":
            terminal.resize(*map(int, value.split("x")))
        else:
            sys.exit(f"unknown step {step}")
    reader.join(max(0.0, end - time.monotonic()) if not problem else 0)
    if reader.is_alive():
        terminal.kill()
        if not may_time_out:
            problem = problem or "still running"
    sys.stdout.buffer.write(text(bytes(output)).encode())
    sys.stdout.flush()
    if problem:
        sys.exit(f"terminal.py: {problem}")
    # Threads of the terminal library may still be around.
    os._exit(0)


main()
