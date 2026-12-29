"""Remove one session's containers and networks when its runner disconnects."""

from __future__ import annotations

import os
import select
import subprocess
import sys


def remove_session(session: str) -> None:
    for kind in ("container", "network"):
        listed = subprocess.run(
            [
                "docker",
                kind,
                "ls",
                *(["-a"] if kind == "container" else []),
                "-q",
                "--filter",
                f"label=aibb.session={session}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        for identifier in listed.stdout.split():
            args = ["docker", kind, "rm"]
            if kind == "container":
                args.append("-f")
            subprocess.run([*args, identifier], capture_output=True, timeout=30)


def main() -> None:
    session, descriptor = sys.argv[1:]
    fd = int(descriptor)
    try:
        while True:
            # Runner death closes the pipe at once; the timeout only covers a hung runner.
            readable, _, _ = select.select([fd], [], [], 60)
            if not readable or not os.read(fd, 4096):
                break
    finally:
        os.close(fd)
        remove_session(session)


if __name__ == "__main__":
    main()
