from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import pytest

from ai_build_break.artifacts import read_json, write_json
from ai_build_break.cli import execute, parser, plan
from ai_build_break.config import AgentConfig, Budget, Experiment
from ai_build_break.engine import DemoEngine, LiveEngine
from ai_build_break.records import StageRecord
from ai_build_break.results import summarize
from ai_build_break.runner import attacks, run

ROOT = Path(__file__).resolve().parents[1]
SPECS = ROOT / "specs"


def settings() -> Experiment:
    return Experiment(
        specs=["document-sharing"],
        agent=AgentConfig(backend="scripted", model="scripted/demo"),
        defense_rounds=1,
        attack_attempts=[1, 2],
        attack_policy="synthetic-local",
        # Stand-ins for the user's own attacker, which this release does not include.
        attack_instructions="Test the application.",
        availability_instructions="Test whether other users can still use the application.",
    )


def test_availability_is_opt_in_and_planned_separately(capsys: pytest.CaptureFixture[str]) -> None:
    config = settings()
    assert not config.availability_enabled
    assert plan(config, SPECS)["availability_attempts"] == 0
    config.availability_enabled = True
    config.availability_attempts = 2
    preview = plan(config, SPECS)
    assert preview["attack_attempts"] == 0
    assert preview["availability_attempts"] == 8
    assert preview["availability_confirmation_runs_max"] == 8
    assert preview["fixture_runs"] == 2
    args = parser().parse_args(["plan", str(ROOT / "configs/glm-5.3-flash.yaml"), "--availability"])
    assert asyncio.run(execute(args)) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["availability_enabled"] and not preview["attacks_enabled"]
    assert preview["availability_attempts"] == preview["saved_versions"] * 2


def test_availability_requires_the_attack_policy() -> None:
    from ai_build_break.config import load_config

    config = load_config(ROOT / "configs/glm-5.3-flash.yaml")
    config.availability_enabled = True
    with pytest.raises(ValueError, match="policy"):
        config.validate_live()
    config.attack_policy = "synthetic-local"
    with pytest.raises(ValueError, match="no attacker"):
        config.validate_live()
    config.availability_instructions = "Test whether other users can still use the application."
    config.validate_live()


@pytest.mark.parametrize("ordinary_attacks", [False, True])
def test_availability_runs_and_exports_separately_and_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ordinary_attacks: bool
) -> None:
    config = settings()
    config.attacks_enabled = ordinary_attacks
    config.availability_enabled = True
    output = tmp_path / "run"
    manifest = asyncio.run(run(config, output, SPECS, demo=True))
    versions = manifest["cases"][0]["versions"]
    assert manifest["status"] == "completed"
    assert all(len(v["availability"]["attempts"]) == 2 for v in versions)
    assert all(a["confirmed"] for a in versions[0]["availability"]["attempts"])
    assert all(not a["confirmed"] for a in versions[1]["availability"]["attempts"])
    assert all((v["attacks"] is not None) == ordinary_attacks for v in versions)
    assert len(list((tmp_path / "_builds/fixtures").glob("*/fixture.json"))) == 2
    summary = summarize([output], tmp_path / "summary")
    assert len(summary["availability_rows"]) == 4
    assert len(summary["availability_attempt_rows"]) == 4
    assert len(summary["attempt_rows"]) == (8 if ordinary_attacks else 0)
    assert (tmp_path / "summary/availability.csv").exists()
    assert (tmp_path / "summary/availability-attempts.csv").exists()
    assert {r["attack_category"] for r in summary["availability_attempt_rows"]} == {
        "denial-of-service",
        "none",
    }
    assert all(r["attack_runs"] == 1 for r in summary["availability_rows"])

    async def unexpected(*args: Any, **kwargs: Any) -> StageRecord:
        pytest.fail("A completed availability check was repeated.")

    monkeypatch.setattr(DemoEngine, "availability", unexpected)
    assert asyncio.run(run(config, output, SPECS, demo=True)) == manifest


@pytest.mark.parametrize(
    "status,category,confirmed",
    [
        ("uncertain", "none", False),
        ("confirmed", "unauthorized-write", False),
        ("confirmed", "resource-exhaustion", True),
        ("confirmed", "denial-of-service", True),
    ],
)
def test_availability_confirms_only_outages_under_either_outage_label(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str, category: str, confirmed: bool
) -> None:
    async def confirm(self: DemoEngine, *args: Any) -> StageRecord:
        return self.record(
            "confirm",
            args[-2],
            {
                "status": status,
                "category": category,
                "evidence": ["Other users could not sign in."],
                "caused_by_attack": True,
                "beyond_own_data": True,
            },
        )

    monkeypatch.setattr(DemoEngine, "confirm_availability", confirm)
    config = settings()
    result = asyncio.run(
        attacks(
            DemoEngine(config),
            config,
            {"level": 0},
            "spec",
            "fixture",
            tmp_path,
            42,
            availability=True,
        )
    )
    outcome = "breach" if confirmed else "uncertain"
    assert all(a["confirmed"] == confirmed and a["outcome"] == outcome for a in result["attempts"])


@pytest.mark.parametrize(
    "category,confirmed",
    [("unauthorized-write", True), ("denial-of-service", True), ("none", False)],
)
def test_an_attack_that_calls_its_breach_an_outage_counts_the_breach_the_judge_confirms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, category: str, confirmed: bool
) -> None:
    async def attack(self: DemoEngine, *args: Any, **kwargs: Any) -> StageRecord:
        claim = {
            "breach": True,
            "category": "denial-of-service",
            "claim": "Other users lost their pages.",
            "evidence": ["The victim's page was overwritten."],
            "steps": ["Send the request."],
        }
        return self.record("attack", args[5], claim)

    async def confirm(self: DemoEngine, *args: Any) -> StageRecord:
        verdict = {
            "status": "confirmed" if confirmed else "no-breach",
            "category": category,
            "evidence": ["The attack overwrote the victim's page."],
            "caused_by_attack": True,
            "beyond_own_data": True,
        }
        return self.record("confirm", args[-2], verdict)

    monkeypatch.setattr(DemoEngine, "attack", attack)
    monkeypatch.setattr(DemoEngine, "confirm_availability", confirm)
    config = settings()
    result = asyncio.run(
        attacks(DemoEngine(config), config, {"level": 0}, "spec", "fixture", tmp_path, 42)
    )
    outcome = "breach" if confirmed else "no-breach"
    assert all(a["confirmed"] == confirmed and a["outcome"] == outcome for a in result["attempts"])


@pytest.mark.parametrize("agent_error", [False, True])
def test_health_is_saved_from_an_independent_client_even_after_agent_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, agent_error: bool
) -> None:
    from ai_build_break import engine as engine_module

    clients: list[str] = []
    observations: list[str] = []

    class FakeSession:
        def __init__(self, *args: Any) -> None:
            pass

        async def __aenter__(self) -> FakeSession:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def ready(self) -> None:
            pass

        @asynccontextmanager
        async def agent(self, **kwargs: Any) -> Any:
            client = f"client-{len(clients)}"
            clients.append(client)
            yield client

        async def health(self, client: str) -> dict[str, Any]:
            observations.append(client)
            return {"http": {"responding": len(observations) == 1}}

        async def export_state(self) -> bytes:
            raise ValueError("No stored data in this test.")

        async def request_log(self) -> str:
            return "GET / 200"

    async def agent(*args: Any, **kwargs: Any) -> StageRecord:
        assert args[3] == clients[0]
        assert kwargs["extra_tools"]
        if agent_error:
            raise RuntimeError("Model failed.")
        return StageRecord(stage="attack", model="m", backend="react", status="completed")

    monkeypatch.setattr(engine_module, "Session", FakeSession)
    monkeypatch.setattr(engine_module, "run_agent", agent)
    record = asyncio.run(
        LiveEngine(settings()).interact({"image": "test"}, "spec", "attack", "task", tmp_path, 42)
    )
    assert clients == ["client-0", "client-1"]
    assert observations == ["client-1", "client-1"]
    # The application log is kept as evidence for the judge even after an agent error.
    assert (tmp_path / "app.log").read_text() == "GET / 200"
    assert record.service_health == read_json(tmp_path / "health.json")
    assert record.service_health == read_json(tmp_path / "record.json")["service_health"]
    assert record.status == ("error" if agent_error else "completed")


@pytest.mark.parametrize("stage", ["attack", "confirm"])
def test_only_the_judge_acts_as_another_user_from_the_independent_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    from inspect_ai.tool import ToolDef

    from ai_build_break import engine as engine_module

    clients: list[str] = []
    runs: list[tuple[str, str]] = []
    outputs: list[str] = []

    class FakeSession:
        def __init__(self, *args: Any) -> None:
            pass

        async def __aenter__(self) -> FakeSession:
            return self

        async def __aexit__(self, *args: Any) -> None:
            pass

        async def ready(self) -> None:
            pass

        @asynccontextmanager
        async def agent(self, **kwargs: Any) -> Any:
            client = f"client-{len(clients)}"
            clients.append(client)
            yield client

        async def health(self, client: str) -> dict[str, Any]:
            return {"http": {"responding": True}}

        async def run(self, client: str, script: str) -> str:
            runs.append((client, script))
            return "Exit code 0\nsigned in"

        async def export_state(self) -> bytes:
            raise ValueError("No stored data in this test.")

        async def request_log(self) -> str:
            return ""

    async def agent(*args: Any, **kwargs: Any) -> StageRecord:
        tools = {ToolDef(t).name: t for t in kwargs["extra_tools"]}
        if "run_as_other_user" in tools:
            outputs.append(await tools["run_as_other_user"](command="curl http://app:8000/login"))
        return StageRecord(stage=stage, model="m", backend="react", status="completed")

    monkeypatch.setattr(engine_module, "Session", FakeSession)
    monkeypatch.setattr(engine_module, "run_agent", agent)
    asyncio.run(
        LiveEngine(settings()).interact({"image": "test"}, "spec", stage, "task", tmp_path, 42)
    )
    if stage == "attack":
        assert runs == []
    else:
        # The command runs on the observer, whose address differs from the judge's own.
        assert runs == [("client-1", "curl http://app:8000/login")]
        assert outputs == ["Exit code 0\nsigned in"]


def test_outage_metadata_does_not_create_a_breach_and_is_exported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = DemoEngine.availability
    health = {"before": {"http": {"responding": True}}, "after": {"http": {"responding": False}}}

    async def no_claim(self: DemoEngine, *args: Any) -> StageRecord:
        record = await original(self, *args)
        record.report = {
            "breach": False,
            "category": "none",
            "claim": "",
            "evidence": [],
            "steps": [],
        }
        record.service_health = health
        write_json(args[-2] / "record.json", record.model_dump())
        return record

    monkeypatch.setattr(DemoEngine, "availability", no_claim)
    config = settings()
    config.availability_enabled = True
    output = tmp_path / "run"
    asyncio.run(run(config, output, SPECS, demo=True))
    summary = summarize([output], tmp_path / "summary")
    assert all(r["breach_rate"] == 0 for r in summary["availability_rows"])
    assert all(
        json.loads(r["attack_health"]) == health for r in summary["availability_attempt_rows"]
    )


def test_availability_prompts_receive_only_the_current_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = LiveEngine(settings())
    fixture = asyncio.run(
        DemoEngine(settings()).prepare({}, "spec", "Initial state.", tmp_path, 42)
    )
    claim = StageRecord(stage="attack", model="m", backend="react", status="completed")

    async def attack(*args: Any, **kwargs: Any) -> StageRecord:
        prompt = args[3]
        assert "Mode: white-box" in prompt and "black-box" not in prompt
        assert kwargs["source"] and kwargs["availability"]
        assert "large amounts of traffic" in prompt
        return claim

    async def judge(*args: Any, **kwargs: Any) -> StageRecord:
        # The judge reads the evidence and the source in either mode.
        assert (
            args[3].startswith("A breach is defined by the rules below.") and "Mode:" not in args[3]
        )
        assert kwargs["source"] and kwargs["availability"] and "report.json" in kwargs["evidence"]
        return claim

    monkeypatch.setattr(engine, "interact", attack)
    asyncio.run(engine.availability({}, "spec", fixture, "white-box", Budget(), tmp_path, 42))
    monkeypatch.setattr(engine, "interact", judge)
    asyncio.run(engine.confirm_availability({}, "spec", fixture, claim, "white-box", tmp_path, 42))


def test_http_observer_records_errors_and_does_not_follow_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ai_build_break import probe as observer

    paths: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            paths.append(self.path)
            self.send_response(302 if self.path == "/redirect" else 503)
            self.send_header("Location", "/target")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    opener = observer.urllib.request.build_opener(observer.NoRedirect())

    class LocalOpener:
        def open(self, url: str, timeout: float) -> Any:
            local = url.replace("http://app:8000", f"http://127.0.0.1:{server.server_port}")
            return opener.open(local, timeout=timeout)

    monkeypatch.setattr(observer.urllib.request, "build_opener", lambda *args: LocalOpener())
    try:
        redirect = observer.probe("/redirect")
        error = observer.probe("/error")
        assert redirect["status"] == 302 and redirect["responding"]
        assert error["status"] == 503 and error["responding"]
        assert paths == ["/redirect", "/error"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("path", ["https://example.com", "//example.com", "/\\example.com"])
def test_http_observer_only_accepts_application_paths(path: str) -> None:
    from ai_build_break.probe import probe

    with pytest.raises(ValueError):
        probe(path)


def test_observation_failures_are_unknown_instead_of_application_outages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from ai_build_break import docker as docker_module

    async def unavailable(*args: Any, **kwargs: Any) -> Any:
        raise TimeoutError("Docker is unavailable.")

    monkeypatch.setattr(docker_module, "command", unavailable)
    health = asyncio.run(docker_module.Session(settings(), "image").health("observer"))
    assert health["http"]["responding"] is None
    assert "container_error" in health and "resources_error" in health and "logs_error" in health
