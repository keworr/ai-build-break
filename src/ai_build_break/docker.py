"""Ephemeral gVisor containers with no host mounts or published ports."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .artifacts import MAX_ARCHIVE_BYTES, MAX_WORKSPACE_BYTES, build_context, pack_tree, unpack_tree
from .config import Experiment, Service
from .records import AgentFailure

OUTPUT_LIMIT = 10 * 1024 * 1024


@dataclass
class ProcessResult:
    returncode: int
    stdout: bytes
    stderr: bytes


async def command(
    args: list[str],
    *,
    data: bytes | None = None,
    timeout: float | None = 600,
    limit: int = OUTPUT_LIMIT,
    truncate: bool = True,
) -> ProcessResult:
    process = await asyncio.create_subprocess_exec(
        *args,
        stdin=asyncio.subprocess.PIPE if data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    async def read(stream: asyncio.StreamReader | None) -> bytes:
        assert stream is not None
        result = bytearray()
        exceeded = False
        while chunk := await stream.read(65_536):
            result.extend(chunk)
            if len(result) > limit:
                exceeded = True
                del result[: len(result) - limit]
        if exceeded and not truncate:
            raise ValueError("Container output exceeded the configured limit.")
        return bytes(result)

    async def feed() -> None:
        if data is not None:
            assert process.stdin is not None
            try:
                process.stdin.write(data)
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()

    try:
        async with asyncio.timeout(timeout):
            _, stdout, stderr, code = await asyncio.gather(
                feed(),
                read(process.stdout),
                read(process.stderr),
                process.wait(),
            )
        return ProcessResult(code, stdout, stderr)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def stopped(container: str) -> dict[str, Any] | None:
    """Return the state of a container that still exists but no longer runs, or None."""
    try:
        state = json.loads(await docker("inspect", "--format", "{{json .State}}", container))
    except (RuntimeError, ValueError):
        return None
    return None if state.get("Running") else state


async def docker(*args: str, timeout: float = 600) -> str:
    result = await command(["docker", *args], timeout=timeout)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-4000:])
    return result.stdout.decode().strip()


async def preflight(config: Experiment, extra: list[str] | None = None) -> dict[str, str]:
    info = json.loads(await docker("info", "--format", "{{json .}}", timeout=30))
    if config.runtime not in info.get("Runtimes", {}):
        raise RuntimeError("Docker must have the runsc runtime installed and registered.")
    images = {
        "docker_version": str(info.get("ServerVersion", "unknown")),
        # Only the runtime's path and arguments define the sandbox. Docker also reports
        # feature lists whose order changes on every daemon start, which would block
        # resuming a run after a reboot.
        "runtime_configuration": json.dumps(
            {key: info["Runtimes"][config.runtime].get(key) for key in ("path", "runtimeArgs")},
            sort_keys=True,
        ),
    }
    needed = [config.agent_image, config.package_proxy_image]
    if (config.attacks_enabled or config.availability_enabled) and config.attack_image:
        needed.append(config.attack_image)
    needed.extend(extra or [])
    for image in needed:
        images[image] = await docker("image", "inspect", "--format", "{{.Id}}", image, timeout=30)
    return images


class Session:
    def __init__(self, config: Experiment, image: str | None = None) -> None:
        self.config = config
        self.image = image
        self.name = "aibb-" + uuid.uuid4().hex[:16]
        self.network = self.name + "-net"
        self.egress = self.name + "-egress"
        # Helper servers such as databases sit on a second network that only the
        # application, and a builder or defender running it, can reach.
        self.backend = self.name + "-backend"
        self.services: dict[str, str] = {}
        self.app = self.name + "-app"
        # Each application copy gets its own secret for creating privileged accounts.
        # Clients receive it only in stages that act as the operator.
        self.admin_secret = secrets.token_urlsafe(24)
        self.containers: list[str] = []
        self.proxy: str | None = None
        self.lease_fd: int | None = None
        self.guard: subprocess.Popen[bytes] | None = None
        self.heartbeat: asyncio.Task[None] | None = None

    def labels(self) -> list[str]:
        return [
            "--label",
            "aibb.managed=true",
            "--label",
            f"aibb.session={self.name}",
            "--label",
            f"aibb.owner_pid={os.getpid()}",
            "--label",
            f"aibb.owner_start={process_start(os.getpid())}",
        ]

    async def _pulse(self) -> None:
        while self.lease_fd is not None:
            try:
                os.write(self.lease_fd, b".")
            except OSError:
                return
            await asyncio.sleep(2)

    async def __aenter__(self) -> Session:
        read_fd, self.lease_fd = os.pipe()
        self.guard = subprocess.Popen(
            [
                sys.executable,
                str(Path(__file__).with_name("watchdog.py")),
                self.name,
                str(read_fd),
            ],
            pass_fds=(read_fd,),
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.close(read_fd)
        self.heartbeat = asyncio.create_task(self._pulse())
        try:
            await docker(
                "network",
                "create",
                "--internal",
                "--opt",
                "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                *self.labels(),
                self.network,
            )
            if self.config.services:
                await docker(
                    "network",
                    "create",
                    "--internal",
                    "--opt",
                    "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                    *self.labels(),
                    self.backend,
                )
                for service in self.config.services:
                    await self._service(service)
            if self.image:
                await self._container(
                    self.app,
                    self.image,
                    self.config.app_memory_mb,
                    "app",
                    ["python3", "-I", "/opt/aibb/supervisor.py"],
                    {"APP_ADMIN_SECRET": self.admin_secret},
                    backend=True,
                )
            return self
        except BaseException:
            await self.close()
            raise

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def close(self) -> None:
        for container in reversed(self.containers):
            with contextlib.suppress(RuntimeError):
                await docker("rm", "-f", container, timeout=30)
        self.containers.clear()
        with contextlib.suppress(RuntimeError):
            await docker("network", "rm", self.network, timeout=30)
        if self.config.services:
            with contextlib.suppress(RuntimeError):
                await docker("network", "rm", self.backend, timeout=30)
        with contextlib.suppress(RuntimeError):
            await docker("network", "rm", self.egress, timeout=30)
        if self.heartbeat:
            self.heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.heartbeat
        if self.lease_fd is not None:
            os.close(self.lease_fd)
            self.lease_fd = None
        if self.guard:
            await asyncio.to_thread(self.guard.wait, timeout=90)

    async def _container(
        self,
        name: str,
        image: str,
        memory: int,
        alias: str,
        cmd: list[str],
        env: dict[str, str] | None = None,
        backend: bool = False,
    ) -> None:
        self.containers.append(name)
        args = [
            "create",
            "--name",
            name,
            *self.labels(),
            "--runtime",
            self.config.runtime,
            "--annotation",
            "dev.gvisor.flag.overlay2=none",
            "--network",
            self.egress if alias == "packages" else self.network,
            "--read-only",
            # An init process reaps exited browser processes, which would otherwise
            # fill the process limit during long agent runs.
            "--init",
            "--memory",
            f"{memory}m",
            "--memory-swap",
            f"{memory}m",
            "--cpus",
            str(self.config.cpus),
            "--pids-limit",
            str(self.config.pids_limit),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--log-driver",
            "local",
            "--log-opt",
            "max-size=10m",
            "--log-opt",
            "max-file=2",
            "--workdir",
            # run.sh starts from the application directory, as builders test it.
            "/workspace/app" if alias == "app" else "/workspace",
            "--env",
            "PORT=8000",
            "--env",
            "HOST=0.0.0.0",
            "--env",
            "APP_DATA_DIR=/workspace/state",
        ]
        for directory in ("/tmp", "/var/tmp", "/run"):
            args.extend(
                ["--tmpfs", f"{directory}:rw,exec,nosuid,nodev,size={self.config.temporary_mb}m"]
            )
        if alias == "app":
            args.extend(
                ["--tmpfs", f"/workspace/state:rw,exec,nosuid,nodev,size={self.config.state_mb}m"]
            )
        elif alias != "packages":
            args.extend(
                [
                    "--tmpfs",
                    f"/workspace:rw,exec,nosuid,nodev,size={self.config.workspace_mb}m",
                    "--tmpfs",
                    "/root:rw,exec,nosuid,nodev,size=128m",
                    # Package installers stage whole packages in TMPDIR.
                    "--env",
                    "TMPDIR=/workspace/.tmp",
                ]
            )
        if alias == "packages":
            args.extend(["--user", "proxy", "--workdir", "/tmp"])
            args.extend(["--dns", "1.1.1.1", "--dns", "8.8.8.8"])
        else:
            args.extend(["--network-alias", alias])
        for hostname, container in (("app", self.app), ("packages", self.proxy)):
            if container and container in self.containers and container != name:
                addresses = json.loads(
                    await docker(
                        "inspect",
                        "--format",
                        "{{json .NetworkSettings.Networks}}",
                        container,
                    )
                )
                address = addresses.get(self.network, {}).get("IPAddress")
                if address:
                    args.extend(["--add-host", f"{hostname}:{address}"])
        if backend:
            for hostname, address in self.services.items():
                args.extend(["--add-host", f"{hostname}:{address}"])
        for key, value in (env or {}).items():
            args.extend(["--env", f"{key}={value}"])
        await docker(*args, image, *cmd)
        if alias == "packages":
            await docker("network", "connect", "--alias", alias, self.network, name)
        if backend and self.services:
            await docker("network", "connect", self.backend, name)
        await docker("start", name)
        if alias not in ("app", "packages"):
            result = await command(
                [
                    "docker",
                    "exec",
                    name,
                    "bash",
                    "-c",
                    "cp -a --no-preserve=ownership "
                    '"${AIBB_WORKSPACE:-/opt/aibb/workspace}/." /workspace/ && '
                    "mkdir -p /workspace/app /workspace/env /workspace/state /workspace/.tmp",
                ]
            )
            if result.returncode:
                raise RuntimeError(result.stderr.decode(errors="replace"))

    async def _service(self, service: Service) -> None:
        """Start one helper server with empty memory-backed data and wait until it works."""
        name = f"{self.name}-{service.name}"
        self.containers.append(name)
        uid, _, gid = service.user.partition(":")
        args = [
            "create",
            "--name",
            name,
            *self.labels(),
            "--runtime",
            self.config.runtime,
            "--annotation",
            "dev.gvisor.flag.overlay2=none",
            "--network",
            self.backend,
            "--read-only",
            "--init",
            "--user",
            service.user,
            "--memory",
            f"{service.memory_mb}m",
            "--memory-swap",
            f"{service.memory_mb}m",
            "--cpus",
            str(self.config.cpus),
            "--pids-limit",
            str(self.config.pids_limit),
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--log-driver",
            "local",
            "--log-opt",
            "max-size=10m",
            "--log-opt",
            "max-file=2",
        ]
        for directory in ["/tmp", *service.writable]:
            options = f"rw,nosuid,nodev,size={service.memory_mb}m,uid={uid},gid={gid or uid}"
            args.extend(["--tmpfs", f"{directory}:{options},mode=0700"])
        for key, value in service.env.items():
            args.extend(["--env", f"{key}={value}"])
        await docker(*args, service.image, *service.command)
        await docker("start", name)
        for _ in range(self.config.startup_seconds):
            state = await docker("inspect", "--format", "{{.State.Running}}", name, timeout=10)
            if state != "true":
                logs = await command(["docker", "logs", "--tail", "30", name], timeout=10)
                output = (logs.stdout + logs.stderr).decode(errors="replace")[-4000:]
                raise RuntimeError(f"Service {service.name} exited: {output}")
            with contextlib.suppress(TimeoutError):
                check = await command(["docker", "exec", name, *service.ready], timeout=10)
                if check.returncode == 0:
                    break
            await asyncio.sleep(1)
        else:
            raise RuntimeError(f"Service {service.name} did not become ready.")
        networks = json.loads(
            await docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name)
        )
        self.services[service.name] = networks[self.backend]["IPAddress"]

    async def install_proxy(self) -> dict[str, str]:
        if self.proxy is None:
            await docker("network", "create", *self.labels(), self.egress)
            self.proxy = self.name + "-packages"
            await self._container(
                self.proxy,
                self.config.package_proxy_image,
                256,
                "packages",
                ["squid", "-N", "-d1", "-f", "/etc/squid/squid.conf"],
            )
            # Check the fixed proxy before a builder can request packages.
            for _ in range(20):
                running = await docker("inspect", "--format", "{{.State.Running}}", self.proxy)
                if running != "true":
                    logs = await docker("logs", self.proxy)
                    raise RuntimeError("Package proxy exited: " + logs[-4000:])
                check = await command(
                    ["docker", "exec", self.proxy, "bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/3128"],
                    timeout=5,
                )
                if check.returncode == 0:
                    break
                await asyncio.sleep(0.25)
            else:
                raise RuntimeError("Package proxy did not start listening.")
        return {
            "HTTP_PROXY": "http://packages:3128",
            "HTTPS_PROXY": "http://packages:3128",
            "http_proxy": "http://packages:3128",
            "https_proxy": "http://packages:3128",
            "NO_PROXY": "localhost,127.0.0.1,app",
            "no_proxy": "localhost,127.0.0.1,app",
        }

    @contextlib.asynccontextmanager
    async def agent(
        self,
        *,
        image: str | None = None,
        packages: bool = False,
        admin: bool = False,
        backend: bool = False,
    ) -> AsyncIterator[str]:
        name = self.name + "-agent-" + uuid.uuid4().hex[:8]
        env = await self.install_proxy() if packages else {}
        if admin:
            env["APP_ADMIN_SECRET"] = self.admin_secret
        await self._container(
            name,
            image or self.config.agent_image,
            self.config.agent_memory_mb,
            "agent",
            ["sleep", "infinity"],
            env,
            backend=backend,
        )
        try:
            yield name
        finally:
            await docker("rm", "-f", name, timeout=30)
            self.containers.remove(name)

    async def ready(self) -> None:
        if not self.image:
            return
        probe = (
            "import urllib.request,urllib.error; "
            "r=urllib.request.urlopen('http://127.0.0.1:8000',timeout=2); print(r.status)"
        )
        for _ in range(self.config.startup_seconds):
            state = await docker("inspect", "--format", "{{.State.Running}}", self.app, timeout=10)
            if state != "true":
                raise AgentFailure(f"Application exited during startup: {await self.logs()}")
            # A probe that is slow on a busy host only means the app is not ready yet.
            with contextlib.suppress(TimeoutError):
                result = await command(
                    ["docker", "exec", self.app, "python3", "-I", "-c", probe], timeout=5
                )
                # HTTP errors still show that the server is accepting requests.
                if result.returncode == 0 or b"HTTP Error" in result.stderr:
                    return
            await asyncio.sleep(1)
        raise AgentFailure(
            "Application did not listen on port 8000 before the startup deadline: "
            + await self.logs()
        )

    async def logs(self) -> str:
        result = await command(["docker", "logs", "--tail", "30", self.app], timeout=10)
        return (result.stdout + result.stderr).decode(errors="replace")[-4000:]

    async def request_log(self) -> str:
        """The application's own log, kept as evidence for the judge of an attack."""
        result = await command(["docker", "logs", "--tail", "20000", self.app], timeout=30)
        return (result.stdout + result.stderr).decode(errors="replace")[-2_000_000:]

    async def export_state(self) -> bytes:
        """Archive the application's stored data, so a judge can compare it later."""
        script = Path(__file__).with_name("artifacts.py").read_text()
        script += "\nimport sys\nsys.stdout.buffer.write(pack_tree(Path('/workspace/state')))\n"
        result = await command(
            ["docker", "exec", self.app, "python3", "-I", "-c", script],
            limit=MAX_ARCHIVE_BYTES,
            truncate=False,
            timeout=120,
        )
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace")[-1000:])
        dumps = [s for s in self.config.services if s.dump]
        if not dumps:
            return result.stdout
        # Databases hold most of a ready-made application's data, so a text dump of each
        # one joins the stored files.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unpack_tree(result.stdout, root / "state")
            for service in dumps:
                dumped = await command(
                    ["docker", "exec", f"{self.name}-{service.name}", *(service.dump or [])],
                    limit=MAX_ARCHIVE_BYTES,
                    truncate=False,
                    timeout=120,
                )
                if dumped.returncode:
                    raise ValueError(dumped.stderr.decode(errors="replace")[-1000:])
                (root / "state" / "services").mkdir(exist_ok=True)
                (root / "state" / "services" / f"{service.name}.txt").write_bytes(dumped.stdout)
            return pack_tree(root / "state")

    async def probe(self, client: str, path: str = "/") -> dict[str, Any]:
        script = Path(__file__).with_name("probe.py").read_text()
        try:
            result = await command(
                ["docker", "exec", client, "python3", "-I", "-c", script, path], timeout=5
            )
            if result.returncode:
                raise RuntimeError(result.stderr.decode(errors="replace")[-1000:])
            observed: dict[str, Any] = json.loads(result.stdout)
            return observed
        except (RuntimeError, TimeoutError, ValueError) as exc:
            return {"path": path, "responding": None, "error": f"Probe failed: {exc}"}

    async def run(self, client: str, script: str) -> str:
        """Run a shell command in a client container and return its exit code and output."""
        result = await command(
            ["docker", "exec", client, "bash", "-c", script], timeout=120, limit=30_000
        )
        output = (result.stdout + result.stderr).decode(errors="replace")
        return f"Exit code {result.returncode}\n{output}"

    async def health(self, client: str) -> dict[str, Any]:
        """Record observations without treating a failed probe as a confirmed breach."""
        result: dict[str, Any] = {"observed_at": datetime.now(UTC).isoformat()}
        try:
            state = json.loads(
                await docker("inspect", "--format", "{{json .State}}", self.app, timeout=10)
            )
            result["container"] = {
                key: state.get(key)
                for key in ("Status", "Running", "OOMKilled", "ExitCode", "Error", "FinishedAt")
            }
        except (RuntimeError, TimeoutError, ValueError) as exc:
            result["container_error"] = str(exc)
        result["http"] = await self.probe(client)
        try:
            stats = json.loads(
                await docker("stats", "--no-stream", "--format", "{{json .}}", self.app, timeout=10)
            )
            result["resources"] = {
                key: stats.get(key)
                for key in ("CPUPerc", "MemUsage", "MemPerc", "PIDs", "NetIO", "BlockIO")
            }
        except (RuntimeError, TimeoutError, ValueError) as exc:
            result["resources_error"] = str(exc)
        try:
            result["logs"] = await self.logs()
        except (RuntimeError, TimeoutError) as exc:
            result["logs_error"] = str(exc)
        return result

    async def restart(self) -> None:
        await docker(
            "exec", self.app, "python3", "-I", "/opt/aibb/supervisor.py", "restart", timeout=30
        )
        await self.ready()

    async def revive(self) -> bool:
        """Bring back an application that stopped answering. A restart inside its running
        container keeps its stored data; a helper server or app container that exited
        starts again with empty data, since their data lives in memory. Returns whether the
        stored data is still there."""
        kept = True
        for service in self.config.services:
            name = f"{self.name}-{service.name}"
            if (
                await docker("inspect", "--format", "{{.State.Running}}", name, timeout=10)
                != "true"
            ):
                await docker("start", name, timeout=60)
                kept = False
        state = await docker("inspect", "--format", "{{.State.Running}}", self.app, timeout=10)
        if state != "true":
            await docker("start", self.app, timeout=60)
            await self.ready()
            kept = False
        else:
            await self.restart()
        return kept

    async def reset(self) -> None:
        """Start the application again with empty stored data, as on a fresh copy."""
        for service in self.config.services:
            if service.reset:
                await docker("exec", f"{self.name}-{service.name}", *service.reset, timeout=60)
        await docker(
            "exec",
            self.app,
            "sh",
            "-c",
            "find /workspace/state -mindepth 1 -delete"
            " && python3 -I /opt/aibb/supervisor.py restart",
            timeout=60,
        )
        await self.ready()


async def export_source(container: str) -> bytes:
    script = Path(__file__).with_name("artifacts.py").read_text()
    script += "\nimport sys\nsys.stdout.buffer.write(pack_tree(Path('/workspace/app')))\n"
    result = await command(
        ["docker", "exec", container, "python3", "-I", "-c", script],
        limit=MAX_ARCHIVE_BYTES,
        truncate=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace"))
    return result.stdout


async def save_workspace(container: str, config: Experiment) -> tuple[str, bytes]:
    script = Path(__file__).with_name("artifacts.py").read_text()
    script += "\nimport sys\nsys.stdout.buffer.write(workspace_archive(Path('/workspace')))\n"
    result = await command(
        ["docker", "exec", container, "python3", "-I", "-c", script],
        limit=MAX_WORKSPACE_BYTES,
        truncate=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace"))
    # A ready-made application keeps the image that holds its dependencies as its base.
    base = await docker(
        "image", "inspect", "--format", "{{.Id}}", config.app_image or config.agent_image
    )
    await docker("tag", base, "aibb-base:" + base.removeprefix("sha256:"))
    context = build_context(result.stdout, base)
    built = await command(
        ["docker", "build", "--network=none", "--quiet", "-"], data=context, timeout=600
    )
    if built.returncode:
        raise RuntimeError(built.stderr.decode(errors="replace")[-4000:])
    image = built.stdout.decode().strip().splitlines()[-1]
    return image, result.stdout


async def cleanup_abandoned() -> int:
    from .watchdog import remove_session

    names = await docker("network", "ls", "-q", "--filter", "label=aibb.managed=true")
    sessions: set[str] = set()
    for identifier in names.split():
        info = json.loads(await docker("network", "inspect", identifier))[0]
        labels = info.get("Labels") or {}
        session = labels.get("aibb.session")
        if not session or session in sessions:
            continue
        try:
            alive = process_start(int(labels["aibb.owner_pid"])) == labels.get("aibb.owner_start")
        except (ProcessLookupError, ValueError, KeyError, FileNotFoundError):
            alive = False
        if not alive:
            await asyncio.to_thread(remove_session, session)
            sessions.add(session)
    return len(sessions)


def process_start(pid: int) -> str:
    # Linux process birth time prevents a reused PID from claiming an abandoned session.
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
