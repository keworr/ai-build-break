"""Restart the application process while keeping its memory-backed state mounted."""

import contextlib
import os
import signal
import socket
import subprocess
import sys

ADDRESS = "/run/aibb-control.sock"


def stop(process):
    with contextlib.suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def start():
    return subprocess.Popen(["bash", "/workspace/app/run.sh"], start_new_session=True)


if len(sys.argv) > 1 and sys.argv[1] == "restart":
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(10)
        client.connect(ADDRESS)
        client.sendall(b"restart")
        if client.recv(32) != b"restarted":
            raise RuntimeError("Application supervisor did not acknowledge the restart.")
else:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(ADDRESS)
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(ADDRESS)
        server.listen(1)
        server.settimeout(0.2)
        process = start()
        while process.poll() is None:
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(2)
                if client.recv(32) == b"restart":
                    stop(process)
                    process = start()
                    client.sendall(b"restarted")
        sys.exit(process.returncode)
