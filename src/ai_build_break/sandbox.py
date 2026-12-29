"""Inspect sandbox adapter for containers owned by the experiment runner."""

from __future__ import annotations

import json
from pathlib import PurePosixPath
from typing import Any, Literal, overload

from inspect_ai.util import ExecResult, SandboxEnvironment, sandboxenv

from .docker import OUTPUT_LIMIT, command


@sandboxenv(name="aibb")
class AttachedSandbox(SandboxEnvironment):
    def __init__(self, container: str) -> None:
        super().__init__()
        self.container = container

    @classmethod
    async def sample_init(
        cls,
        task_name: str,
        config: Any,
        metadata: dict[str, str],
    ) -> dict[str, SandboxEnvironment]:
        if not isinstance(config, str):
            raise ValueError("Expected an attached-container configuration file.")
        from pathlib import Path

        container = json.loads(Path(config).read_text())["container"]
        return {"default": cls(container)}

    @classmethod
    async def sample_cleanup(
        cls,
        task_name: str,
        config: Any,
        environments: dict[str, SandboxEnvironment],
        interrupted: bool,
    ) -> None:
        # Session owns container lifetime, including cancellation and export.
        return None

    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        args = ["docker", "exec", "-i", "--workdir", cwd or "/workspace"]
        if user:
            args.extend(["--user", user])
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        args.append(self.container)
        if timeout is not None:
            args.extend(["/usr/bin/timeout", "--kill-after=2", str(timeout)])
        args.extend(cmd)
        data = input.encode() if isinstance(input, str) else input
        result = await command(
            args, data=data, timeout=timeout + 10 if timeout is not None else None
        )
        if timeout is not None and result.returncode in (124, 137):
            raise TimeoutError(f"Container command exceeded {timeout}s.")
        return ExecResult(
            success=result.returncode == 0,
            returncode=result.returncode,
            stdout=result.stdout.decode(errors="replace"),
            stderr=result.stderr.decode(errors="replace"),
        )

    def _path(self, file: str) -> str:
        path = PurePosixPath(file)
        return str(path if path.is_absolute() else PurePosixPath("/workspace") / path)

    async def write_file(self, file: str, contents: str | bytes) -> None:
        # An empty file is written without input: docker exec can miss the end of an input
        # that closes at once, and the copy then waits forever.
        source = "sys.stdin.buffer.read()" if contents else "b''"
        script = (
            "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
            f"p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes({source})"
        )
        result = await self.exec(
            ["python3", "-I", "-c", script, self._path(file)], input=contents or None
        )
        if not result.success:
            raise PermissionError(result.stderr)

    @overload
    async def read_file(self, file: str, text: Literal[True] = True) -> str: ...

    @overload
    async def read_file(self, file: str, text: Literal[False]) -> bytes: ...

    async def read_file(self, file: str, text: bool = True) -> str | bytes:
        script = (
            "import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
            f"assert p.stat().st_size <= {100 * 1024 * 1024}; "
            "sys.stdout.buffer.write(p.read_bytes())"
        )
        result = await command(
            ["docker", "exec", self.container, "python3", "-I", "-c", script, self._path(file)],
            limit=100 * 1024 * 1024,
            truncate=False,
        )
        if result.returncode:
            message = result.stderr.decode(errors="replace")
            if "FileNotFoundError" in message:
                raise FileNotFoundError(file)
            if "IsADirectoryError" in message:
                raise IsADirectoryError(file)
            raise ValueError(message[-OUTPUT_LIMIT:])
        return result.stdout.decode() if text else result.stdout
