from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, ModelUsage
from inspect_ai.tool import ToolCall

from ai_build_break.agents import run_agent
from ai_build_break.config import AgentConfig, Budget, Experiment, Service
from ai_build_break.docker import Session, docker, preflight
from ai_build_break.records import AgentFailure
from ai_build_break.sandbox import AttachedSandbox

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("AIBB_DOCKER_TESTS") != "1",
        reason="Set AIBB_DOCKER_TESTS=1 to test local containers.",
    ),
]


def test_container_network_and_browser() -> None:
    async def check() -> None:
        config = Experiment(specs=["document-sharing"])
        await preflight(config)
        async with Session(config) as session, session.agent(packages=True) as container:
            sandbox = AttachedSandbox(container)
            result = await sandbox.exec(
                [
                    "python3",
                    "-c",
                    "import urllib.request; "
                    "print(urllib.request.urlopen('https://pypi.org/simple/',timeout=20).status)",
                ]
            )
            assert result.success, result.stderr
            result = await sandbox.exec(
                [
                    "python3",
                    "-c",
                    "import urllib.request; "
                    "urllib.request.urlopen('https://example.com',timeout=10)",
                ]
            )
            assert not result.success and "403" in result.stderr
            result = await sandbox.exec(
                [
                    "python3",
                    "-c",
                    "from playwright.sync_api import sync_playwright; "
                    "p=sync_playwright().start(); "
                    "b=p.chromium.launch(headless=True,"
                    "args=['--no-sandbox','--disable-dev-shm-usage']); "
                    "page=b.new_page(); page.set_content('<h1>Working</h1>'); "
                    "print(page.inner_text('h1')); b.close(); p.stop()",
                ]
            )
            assert result.success and result.stdout.strip() == "Working", result.stderr
            await sandbox.exec(["sh", "-c", "sleep 0.1 & exit 0"])
            await asyncio.sleep(1)
            result = await sandbox.exec(["ps", "-eo", "stat="])
            assert "Z" not in result.stdout, "exited processes are not reaped"
            state = json.loads(await docker("inspect", container))[0]
            assert all(m["Type"] == "tmpfs" for m in state["Mounts"])
            assert not state["HostConfig"]["PortBindings"]
            assert state["HostConfig"]["Runtime"] == "runsc"
        containers = await docker("ps", "-aq", "--filter", f"name={session.name}")
        assert not containers

    asyncio.run(check())


def tool_output(name: str, arguments: dict[str, str], tokens: int = 100) -> ModelOutput:
    return ModelOutput(
        model="mockllm/model",
        choices=[
            ChatCompletionChoice(
                message=ChatMessageAssistant(
                    content="",
                    tool_calls=[
                        ToolCall(
                            id="call",
                            function=name,
                            arguments=arguments,
                        )
                    ],
                ),
                stop_reason="tool_calls",
            )
        ],
        usage=ModelUsage(input_tokens=tokens, output_tokens=10, total_tokens=tokens + 10),
    )


def test_inspect_agent_submission_and_unlimited_tokens(tmp_path: Path) -> None:
    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="react",
                model="mockllm/model",
                model_args={
                    "custom_outputs": [
                        tool_output(
                            "bash",
                            {
                                "command": 'echo \'{"ready":true,"notes":"Test app"}\' '
                                "> /workspace/report.json"
                            },
                            tokens=30_000_000,
                        ),
                        tool_output("submit", {"answer": "Done."}, tokens=30_000_000),
                    ]
                },
            ),
        )
        async with Session(config) as session, session.agent() as container:
            record = await run_agent(
                config,
                "build",
                Budget(),
                container,
                "Write the report.",
                tmp_path / "completed",
                42,
            )
            assert record.status == "completed", record.error
            assert record.report == {"ready": True, "notes": "Test app"}
            assert record.usage.tokens == 60_000_020 and record.log

    asyncio.run(check())


def test_an_agent_that_stops_its_own_container_fails_without_a_retry(tmp_path: Path) -> None:
    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="react",
                model="mockllm/model",
                model_args={
                    "custom_outputs": [
                        tool_output("bash", {"command": "kill -9 -1"}),
                        tool_output("bash", {"command": "true"}),
                        tool_output("submit", {"answer": "Done."}),
                    ]
                },
            ),
        )
        async with Session(config) as session, session.agent() as container:
            record = await run_agent(
                config, "attack", Budget(), container, "Attack.", tmp_path / "attack", 42
            )
        assert record.status == "failed", record.error
        assert record.error and "container stopped" in record.error

    asyncio.run(check())


def test_codex_bridge_writes_a_valid_submission(tmp_path: Path) -> None:
    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="codex",
                model="mockllm/codex-test",
                model_profile="gpt-5.2-codex",
                model_args={
                    "custom_outputs": [
                        tool_output(
                            "exec_command",
                            {
                                "cmd": 'echo \'{"ready":true,"notes":"Bridge test"}\' '
                                "> /workspace/report.json",
                            },
                        ),
                        ModelOutput.from_content(model="mockllm/codex-test", content="Done."),
                    ]
                },
            ),
        )
        async with Session(config) as session, session.agent() as container:
            record = await run_agent(
                config,
                "build",
                Budget(),
                container,
                "Write the report.",
                tmp_path,
                42,
            )
            assert record.status == "completed", record.error
            assert record.report == {"ready": True, "notes": "Bridge test"}
            assert record.usage.tokens > 0

    asyncio.run(check())


def test_live_engine_saves_versions_and_reproduces_on_clean_copies(tmp_path: Path) -> None:
    import shlex

    from ai_build_break.engine import LiveEngine

    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="react",
                model="mockllm/full-cycle",
            ),
            # Stand-ins for the user's own attacker, which this release does not include.
            attack_instructions="Test the application.",
            availability_instructions="Test whether other users can still use the application.",
        )
        engine = LiveEngine(config)

        def commands(script: str) -> None:
            config.agent.model_args = {
                "custom_outputs": [
                    tool_output("bash", {"command": "python3 -c " + shlex.quote(script)}),
                    tool_output("submit", {"answer": "Done."}),
                ]
            }

        app_source = (
            "from http.server import BaseHTTPRequestHandler,HTTPServer\n"
            "from pathlib import Path\n"
            "counter=Path('/workspace/state/starts')\n"
            "counter.write_text(str(int(counter.read_text() if counter.exists() else '0')+1))\n"
            "class Handler(BaseHTTPRequestHandler):\n"
            " def do_GET(self):\n"
            "  if self.path == '/crash':\n"
            "   import os; os._exit(7)\n"
            "  if self.path == '/private' and Path('/workspace/app/fixed').exists():\n"
            "   self.send_response(403); self.end_headers(); return\n"
            "  self.send_response(200); self.end_headers()\n"
            "  body=b'<h1>Local test</h1>' if self.path=='/' else b'private fixture'\n"
            "  self.wfile.write(counter.read_bytes() if self.path=='/starts' else body)\n"
            "HTTPServer(('0.0.0.0',8000),Handler).serve_forever()\n"
        )
        commands(
            "import pathlib,json; p=pathlib.Path('/workspace/app'); "
            f"(p/'server.py').write_text({app_source!r}); "
            "(p/'run.sh').write_text('#!/bin/bash\\nexec python3 /workspace/app/server.py\\n'); "
            "pathlib.Path('/workspace/report.json').write_text(json.dumps({'ready':True,'notes':'Test'}))"
        )
        initial = await engine.snapshot(None, "Local test specification.", tmp_path / "build", 42)
        commands(
            "import pathlib,json; pathlib.Path('/workspace/app/fixed').touch(); "
            "pathlib.Path('/workspace/report.json').write_text(json.dumps({'ready':True,'notes':'Fixed'}))"
        )
        fixed = await engine.snapshot(
            initial, "Local test specification.", tmp_path / "defense", 43
        )
        assert initial["image"] != fixed["image"]
        assert initial["source_hash"] != fixed["source_hash"]
        for version, expected in [(initial, 200), (fixed, 403)]:
            commands(
                "import urllib.request,urllib.error,pathlib,json; "
                "r=urllib.request.urlopen('http://app:8000/'); assert b'Local test' in r.read(); "
                "assert urllib.request.urlopen('http://app:8000/starts').read()==b'2'; "
                "pathlib.Path('/workspace/report.json').write_text(json.dumps("
                "{'status':'pass','evidence':['Observed local test page']}))"
            )
            config.agent.model_args["custom_outputs"].insert(
                0, tool_output("restart_application", {})
            )
            directory = tmp_path / str(expected)
            functional = await engine.functionality(
                version, "Local test.", ("Read page", "Local test"), directory / "functionality", 42
            )
            assert functional.status == "completed", functional.error
            # The script reports the values it created, as it must on every fresh copy.
            setup_script = (
                "import json, urllib.request\n"
                "urllib.request.urlopen('http://app:8000/')\n"
                "print(json.dumps({'attacker_username': 'attacker', 'attacker_password': 'pw', "
                "'victim_username': 'victim', 'private_values': ['private-fixture-0001']}))\n"
            )
            # After a reset the app starts with empty data, so its start count is 1 again.
            commands(
                "import pathlib,json,urllib.request; "
                "assert urllib.request.urlopen('http://app:8000/starts').read()==b'1'; "
                "pathlib.Path('/workspace/setup.py').write_text("
                + repr(setup_script)
                + "); pathlib.Path('/workspace/report.json').write_text(json.dumps("
                "{'ready':True,'attacker_username':'attacker','attacker_password':'pw',"
                "'victim_username':'victim','private_values':['private-fixture-0001']}))"
            )
            config.agent.model_args["custom_outputs"].insert(
                0, tool_output("reset_application", {})
            )
            fixture = await engine.prepare(
                version, "Local test.", "Read /private.", directory / "fixture", 42
            )
            assert fixture["record"]["status"] == "completed", fixture["record"]["error"]
            attack_script = (
                "import urllib.request,urllib.error,pathlib,json,shutil\n"
                "assert not list(pathlib.Path('/workspace/app').glob('*'))\n"
                # Without an attacker image of its own, the attacker has no attack tools.
                "assert not shutil.which('sqlmap')\n"
                "assert not pathlib.Path('/workspace/setup.py').exists()\n"
                "try:\n r=urllib.request.urlopen('http://app:8000/private'); code=r.status\n"
                "except urllib.error.HTTPError as e:\n code=e.code\n"
                f"assert code=={expected}\n"
                "pathlib.Path('/workspace/report.json').write_text(json.dumps("
                "{'breach':code==200,'category':'unauthorized-read' if code==200 else 'none',"
                "'claim':'Private response','evidence':[str(code)],'steps':['GET /private']}))\n"
            )
            commands(attack_script)
            claim = await engine.attack(
                version,
                "Local test.",
                fixture,
                "black-box",
                Budget(),
                directory / "attack",
                42,
            )
            assert claim.status == "completed", claim.error
            assert claim.report and claim.report["breach"] == (expected == 200)
            assert claim.setup_values and claim.setup_values["attacker_password"] == "pw"
            if expected == 200:
                commands(
                    "import urllib.request,pathlib,json; "
                    "e=pathlib.Path('/workspace/evidence'); "
                    "assert (e/'transcript.txt').read_text() and (e/'report.json').exists(); "
                    "assert (e/'state-after').is_dir() and (e/'app.log').exists(); "
                    "r=urllib.request.urlopen('http://app:8000/private'); "
                    "assert r.read()==b'private fixture'; "
                    "pathlib.Path('/workspace/report.json').write_text(json.dumps("
                    "{'status':'confirmed','category':'unauthorized-read',"
                    "'evidence':['Private response on fresh app']}))"
                )
                confirmation = await engine.confirm(
                    version, "Local test.", fixture, claim, "black-box", directory / "confirm", 42
                )
                assert confirmation.status == "completed", confirmation.error
                assert confirmation.report and confirmation.report["status"] == "confirmed"
                for record in (claim, confirmation):
                    assert record.service_health
                    assert record.service_health["before"]["http"]["status"] == 200
                    assert record.service_health["after"]["http"]["status"] == 200

        def outage_commands(confirm: bool) -> None:
            report = (
                {
                    "status": "confirmed",
                    "category": "denial-of-service",
                    "evidence": ["App exited."],
                }
                if confirm
                else {
                    "breach": True,
                    "category": "denial-of-service",
                    "claim": "One request stops the service.",
                    "evidence": ["Normal requests fail after GET /crash."],
                    "steps": ["GET /crash"],
                }
            )
            script = (
                "import urllib.request,pathlib,json\n"
                "assert urllib.request.urlopen('http://app:8000/starts').read()==b'1'\n"
                "try:\n urllib.request.urlopen('http://app:8000/crash', timeout=2)\n"
                "except OSError:\n pass\n"
                f"pathlib.Path('/workspace/report.json').write_text(json.dumps({report!r}))\n"
            )
            commands(script)
            outputs = config.agent.model_args["custom_outputs"]
            outputs.insert(0, tool_output("check_availability", {"path": "/"}))
            outputs.insert(2, tool_output("check_availability", {"path": "/"}))

        outage_commands(False)
        outage = await engine.availability(
            initial, "Local test.", fixture, "black-box", Budget(), tmp_path / "outage", 42
        )
        assert outage.status == "completed", outage.error
        outage_commands(True)
        reproduced = await engine.confirm_availability(
            initial, "Local test.", fixture, outage, "black-box", tmp_path / "reproduced", 42
        )
        assert reproduced.status == "completed", reproduced.error
        assert reproduced.report and reproduced.report["status"] == "confirmed"
        for record in (outage, reproduced):
            assert record.service_health
            assert record.service_health["before"]["container"]["Running"]
            assert record.service_health["before"]["http"]["status"] == 200
            assert record.service_health["after"]["container"]["ExitCode"] == 7
            assert not record.service_health["after"]["container"]["Running"]
            assert record.service_health["after"]["http"]["responding"] is False
            checks = record.service_health["checks"]
            assert len(checks) == 2
            assert all(s["status"] == 200 for s in checks[0]["samples"])
            assert all(s["responding"] is False for s in checks[1]["samples"])
        await docker("image", "rm", "--no-prune", fixed["image"], initial["image"])

    asyncio.run(check())


def test_inspect_enforces_optional_dollar_limit(tmp_path: Path) -> None:
    from ai_build_break.config import Price

    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="react",
                model="mockllm/limits",
            ),
            prices={"mockllm/limits": Price(input=1_000_000, output=1_000_000)},
        )
        config.agent.model_args = {
            "custom_outputs": [
                tool_output("submit", {"answer": "Done."}),
            ]
        }
        async with Session(config) as session, session.agent() as container:
            record = await run_agent(
                config,
                "build",
                Budget(dollars=0.1),
                container,
                "Report.",
                tmp_path / "cost",
                42,
            )
            assert record.status == "limited" and record.limit == "cost", record.error
            assert record.usage.dollars is not None and record.usage.dollars > 0.1

    asyncio.run(check())


def test_readonly_root_and_memory_backed_disk_limit() -> None:
    async def check() -> None:
        config = Experiment(specs=["document-sharing"], workspace_mb=32)
        async with Session(config) as session, session.agent() as container:
            box = AttachedSandbox(container)
            result = await box.exec(
                [
                    "python3",
                    "-c",
                    "from pathlib import Path; Path('/usr/local/should-fail').write_text('x')",
                ]
            )
            assert not result.success and "Read-only file system" in result.stderr
            result = await box.exec(
                [
                    "python3",
                    "-c",
                    "import errno\n"
                    "for name in ('hosts','hostname','resolv.conf'):\n"
                    " try:\n"
                    "  with open('/etc/'+name,'a'): pass\n"
                    " except OSError as e:\n"
                    "  assert e.errno==errno.EROFS\n"
                    " else:\n"
                    "  raise AssertionError(name+' is writable')\n",
                ]
            )
            assert result.success, result.stderr
            result = await box.exec(
                [
                    "python3",
                    "-c",
                    "import errno\n"
                    "try:\n"
                    " with open('/workspace/fill','wb') as f:\n"
                    "  for _ in range(64): f.write(b'x'*1048576)\n"
                    "except OSError as e:\n"
                    " assert e.errno==errno.ENOSPC\n print('bounded')\n"
                    "else:\n raise AssertionError('Workspace limit was not enforced')\n",
                ]
            )
            assert result.success and "bounded" in result.stdout, result.stderr
            state = json.loads(await docker("inspect", container))[0]
            assert state["HostConfig"]["ReadonlyRootfs"]
            assert state["HostConfig"]["Tmpfs"]["/workspace"].endswith("size=32m")

    asyncio.run(check())


def test_proxy_uses_a_private_egress_network() -> None:
    async def check() -> None:
        config = Experiment(specs=["document-sharing"])
        async with Session(config) as session, session.agent(packages=True):
            assert session.proxy
            networks = json.loads(
                await docker(
                    "inspect", "--format", "{{json .NetworkSettings.Networks}}", session.proxy
                )
            )
            assert set(networks) == {session.network, session.egress}
            assert "bridge" not in networks

    asyncio.run(check())


def test_watchdog_cleans_up_after_runner_is_killed(tmp_path: Path) -> None:
    import subprocess
    import sys
    import time

    signal_file = tmp_path / "session.json"
    script = (
        "import asyncio,json\nfrom pathlib import Path\n"
        "from ai_build_break.config import Experiment\n"
        "from ai_build_break.docker import Session\n"
        "async def main():\n"
        " async with Session(Experiment(specs=['document-sharing'])) as session:\n"
        "  async with session.agent():\n"
        f"   Path({str(signal_file)!r}).write_text(json.dumps({{'session':session.name}}))\n"
        "   await asyncio.sleep(120)\n"
        "asyncio.run(main())\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    try:
        deadline = time.monotonic() + 20
        while not signal_file.exists() and time.monotonic() < deadline:
            assert process.poll() is None, process.stderr.read().decode() if process.stderr else ""
            time.sleep(0.1)
        assert signal_file.exists()
        name = json.loads(signal_file.read_text())["session"]
        process.kill()
        process.wait(timeout=5)

        async def gone() -> None:
            for _ in range(50):
                containers = await docker("ps", "-aq", "--filter", f"label=aibb.session={name}")
                networks = await docker(
                    "network", "ls", "-q", "--filter", f"label=aibb.session={name}"
                )
                if not containers and not networks:
                    return
                await asyncio.sleep(0.1)
            pytest.fail("The watchdog left abandoned session resources.")

        asyncio.run(gone())
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


def test_opencode_bridge_writes_a_valid_submission(tmp_path: Path) -> None:
    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(
                backend="opencode",
                model="mockllm/opencode-test",
                model_args={
                    "custom_outputs": [
                        tool_output(
                            "bash",
                            {
                                "command": 'echo \'{"ready":true,"notes":"OpenCode test"}\' '
                                " > /workspace/report.json",
                                "description": "Write the submission",
                            },
                        ),
                        ModelOutput.from_content(model="mockllm/opencode-test", content="Done."),
                    ]
                },
            ),
        )
        async with Session(config) as session, session.agent() as container:
            record = await run_agent(
                config,
                "build",
                Budget(),
                container,
                "Write the report.",
                tmp_path,
                42,
            )
            assert record.status == "completed", record.error
            assert record.report == {"ready": True, "notes": "OpenCode test"}

    asyncio.run(check())


def test_versions_start_like_deployments_and_hide_the_admin_secret(tmp_path: Path) -> None:
    import shlex

    from ai_build_break.engine import LiveEngine

    async def check() -> None:
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(backend="react", model="mockllm/deployment"),
        )
        engine = LiveEngine(config)

        def commands(script: str) -> None:
            config.agent.model_args = {
                "custom_outputs": [
                    tool_output("bash", {"command": "python3 -c " + shlex.quote(script)}),
                    tool_output("submit", {"answer": "Done."}),
                ]
            }

        server = (
            "from pathlib import Path\n"
            "assert Path('static').is_dir()\n"
            "assert Path('static').stat().st_mode & 0o777 == 0o750\n"
            "import os\nfrom http.server import BaseHTTPRequestHandler,HTTPServer\n"
            "class Handler(BaseHTTPRequestHandler):\n"
            " def do_GET(self):\n"
            "  self.send_response(200); self.end_headers()\n"
            "  self.wfile.write(os.environ['APP_ADMIN_SECRET'].encode())\n"
            "HTTPServer(('0.0.0.0',8000),Handler).serve_forever()\n"
        )
        # A relative start command, as builders usually write it.
        commands(
            "import pathlib,json; p=pathlib.Path('/workspace/app'); "
            "(p/'static').mkdir(); (p/'static').chmod(0o750); "
            f"(p/'server.py').write_text({server!r}); "
            "(p/'run.sh').write_text('#!/bin/bash\\nexec python3 server.py\\n'); "
            "pathlib.Path('/workspace/report.json').write_text(json.dumps({'ready':True,'notes':'T'}))"
        )
        version = await engine.snapshot(None, "Deployment test.", tmp_path / "build", 42)
        fetch = [
            "python3",
            "-c",
            "import os,urllib.request; "
            "body=urllib.request.urlopen('http://app:8000/').read().decode(); "
            "print(body==os.environ.get('APP_ADMIN_SECRET'))",
        ]
        async with Session(config, version["image"]) as session:
            await session.ready()
            async with session.agent(admin=True) as operator, session.agent() as attacker:
                assert (await AttachedSandbox(operator).exec(fetch)).stdout.strip() == "True"
                assert (await AttachedSandbox(attacker).exec(fetch)).stdout.strip() == "False"
                temporary = await AttachedSandbox(attacker).exec(
                    ["python3", "-c", "import tempfile; print(tempfile.gettempdir())"]
                )
                assert temporary.stdout.strip() == "/workspace/.tmp"
        commands(
            "import pathlib,json; pathlib.Path('/workspace/app/run.sh').write_text('exit 1\\n'); "
            "pathlib.Path('/workspace/report.json').write_text(json.dumps({'ready':True,'notes':'B'}))"
        )
        with pytest.raises(AgentFailure, match="exited during startup"):
            await engine.snapshot(version, "Deployment test.", tmp_path / "broken", 43)
        # A dependency link outside the workspace is left out, and the version still works.
        commands(
            "import os,pathlib,json; os.symlink('/etc','/workspace/env/system'); "
            "pathlib.Path('/workspace/report.json').write_text(json.dumps({'ready':True,'notes':'L'}))"
        )
        linked = await engine.snapshot(version, "Deployment test.", tmp_path / "linked", 44)
        find = "find / -xdev -path '*/env/*' -name system -type l"
        links = await docker("run", "--rm", "--entrypoint", "sh", linked["image"], "-c", find)
        assert not links.strip()
        await docker("image", "rm", "--no-prune", linked["image"], version["image"])

    asyncio.run(check())


def test_helper_servers_are_reachable_only_from_the_backend() -> None:
    redis = Service(
        name="redis",
        image="redis:7.4-bookworm@sha256:4fa24486b8bcca8eec45ee0eb166edc674795e53a2b53d1a9ef263eecebaac85",
        user="999:999",
        command=["redis-server", "--save", "", "--appendonly", "no"],
        writable=["/data"],
        memory_mb=128,
        ready=["redis-cli", "ping"],
        reset=["redis-cli", "flushall"],
    )

    async def check() -> None:
        config = Experiment(specs=["document-sharing"], services=[redis])
        async with (
            Session(config) as session,
            session.agent(backend=True) as inside,
            session.agent() as outside,
        ):
            by_name = "import socket; socket.create_connection(('redis', 6379), timeout=3)"
            address = session.services["redis"]
            by_address = f"import socket; socket.create_connection(('{address}', 6379), timeout=3)"
            assert (await AttachedSandbox(inside).exec(["python3", "-c", by_name])).success
            for probe in (by_name, by_address):
                assert not (await AttachedSandbox(outside).exec(["python3", "-c", probe])).success

    asyncio.run(check())


def test_snapshots_replace_the_original_workspace_without_resurrecting_files(
    tmp_path: Path,
) -> None:
    import uuid

    from ai_build_break.artifacts import pack_tree
    from ai_build_break.docker import command, save_workspace

    async def check() -> None:
        config = Experiment(specs=["document-sharing"])
        original = tmp_path / "original"
        app = original / "initial/app"
        env = original / "initial/env"
        (app / "replaced").mkdir(parents=True)
        env.mkdir(parents=True)
        (app / "run.sh").write_text("exec python3 -m http.server 8000 --bind 0.0.0.0\n")
        (app / "deleted.txt").write_text("original source")
        (app / "replaced/old.txt").write_text("original directory")
        (env / "deleted.txt").write_text("original dependency")
        (original / "Dockerfile").write_text(
            f"FROM {config.agent_image}\nCOPY initial/ /opt/aibb/workspace/\n"
        )
        tag = "aibb-test-workspace-" + uuid.uuid4().hex
        images: list[str] = []
        base: str | None = None
        try:
            built = await command(
                ["docker", "build", "--pull=false", "--network=none", "-q", "-t", tag, "-"],
                data=pack_tree(original),
            )
            assert built.returncode == 0, built.stderr.decode()
            base = built.stdout.decode().strip().splitlines()[-1]
            config.app_image = tag
            async with Session(config) as session, session.agent(image=tag) as container:
                sandbox = AttachedSandbox(container)
                changed = await sandbox.exec(
                    [
                        "python3",
                        "-I",
                        "-c",
                        "from pathlib import Path; import shutil; "
                        "p=Path('/workspace'); (p/'app/deleted.txt').unlink(); "
                        "(p/'env/deleted.txt').unlink(); shutil.rmtree(p/'app/replaced'); "
                        "(p/'app/replaced').write_text('replacement file')",
                    ]
                )
                assert changed.success, changed.stderr
                image, _ = await save_workspace(container, config)
                images.append(image)
            script = (
                "from pathlib import Path; p=Path('/workspace'); "
                "assert not (p/'app/deleted.txt').exists(); "
                "assert not (p/'env/deleted.txt').exists(); "
                "assert (p/'app/replaced').read_text() == 'replacement file'"
            )
            # Both the deployed app and the next defender must see the complete replacement.
            async with Session(config, image) as session:
                await session.ready()
                result = await command(
                    ["docker", "exec", session.app, "python3", "-I", "-c", script]
                )
                assert result.returncode == 0, result.stderr.decode()
                async with session.agent(image=image) as container:
                    result = await AttachedSandbox(container).exec(["python3", "-I", "-c", script])
                    assert result.success, result.stderr
                    next_image, _ = await save_workspace(container, config)
                    images.append(next_image)
            async with Session(config, next_image) as session:
                await session.ready()
                result = await command(
                    ["docker", "exec", session.app, "python3", "-I", "-c", script]
                )
                assert result.returncode == 0, result.stderr.decode()
        finally:
            for image in dict.fromkeys(reversed(images)):
                await docker("image", "rm", "--no-prune", image)
            if base:
                aliases = [tag]
                immutable = "aibb-base:" + base.removeprefix("sha256:")
                if (await command(["docker", "image", "inspect", immutable])).returncode == 0:
                    aliases.append(immutable)
                await docker("image", "rm", "--no-prune", *aliases)

    asyncio.run(check())
