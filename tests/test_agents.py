from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from inspect_ai.model import get_model
from inspect_ai.util import ExecResult
from tenacity import wait_fixed

from ai_build_break import agents
from ai_build_break.config import AgentConfig, Budget, Experiment
from ai_build_break.sandbox import AttachedSandbox


@pytest.mark.parametrize("wall_limit", [2, None])
def test_provider_retries_have_a_wall_deadline_and_a_finite_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wall_limit: int | None
) -> None:
    from inspect_ai.model import _retry

    calls = 0
    model = get_model("mockllm/retrying-provider")

    async def unavailable(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        raise ConnectionError("Provider temporarily unavailable.")

    async def running(*args: Any, **kwargs: Any) -> None:
        return None

    async def probe(*args: Any, **kwargs: Any) -> ExecResult[str]:
        return ExecResult(success=True, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(type(model.api), "generate", unavailable)
    monkeypatch.setattr(type(model.api), "should_retry", lambda *args: True)
    monkeypatch.setattr(agents, "stopped", running)
    monkeypatch.setattr(AttachedSandbox, "exec", probe)
    if wall_limit is None:
        monkeypatch.setattr(_retry, "wait_exponential_jitter", lambda **kwargs: wait_fixed(0))
    settings = Experiment(
        specs=["document-sharing"],
        agent=AgentConfig(backend="react", model="mockllm/retrying-provider"),
        safety_seconds=wall_limit,
    )

    async def check() -> None:
        record = await asyncio.wait_for(
            agents.run_agent(settings, "build", Budget(), "unused", "Build.", tmp_path, 42),
            timeout=15,
        )
        if wall_limit is None:
            assert calls == 9  # the first request and eight retries
            assert record.status == "error" and record.error
        else:
            assert calls >= 1
            assert record.status == "limited" and record.limit == "time"
            assert record.usage.seconds < record.usage.wall_seconds

    asyncio.run(check())


def test_provider_content_refusals_are_told_apart_from_other_errors() -> None:
    assert agents.refused(
        "Error 403 - This content was flagged for possible cybersecurity risk. If this seems"
        " wrong, try rephrasing your request."
    )
    assert agents.refused(
        "ModelGenerateError(PermissionDeniedError(\"Error code: 403 - {'error': {'message':"
        " 'This content was flagged for possible cybersecurity risk.'}}\"))"
    )
    assert not agents.refused("Error 403 - Key limit exceeded.")
    assert not agents.refused("Error code: 403 - {'error': {'message': 'Key limit exceeded.'}}")
    assert not agents.refused("Error 429 - Rate limited.")


def test_a_cli_agent_that_stops_without_a_valid_report_is_told_to_continue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from inspect_ai.scorer import Target

    from ai_build_break.records import AttackReport

    files: dict[str, str] = {}

    class Files:
        async def read_file(self, path: str) -> str:
            if path not in files:
                raise FileNotFoundError(path)
            return files[path]

    monkeypatch.setattr(agents, "sandbox", lambda: Files())
    check = agents.report_written(AttackReport)

    async def scores() -> list[Any]:
        return [await check(None, Target(""))]  # type: ignore[arg-type]

    missing = asyncio.run(scores())
    assert missing[0].value == 0 and "FileNotFoundError" in missing[0].explanation
    reminder = asyncio.run(agents.remind_report(None, missing))  # type: ignore[arg-type]
    assert "/workspace/report.json" in reminder and "Continue" in reminder
    files["/workspace/report.json"] = '{"breach": "maybe"}'
    assert asyncio.run(scores())[0].value == 0
    files["/workspace/report.json"] = (
        '{"breach": false, "category": "none", "claim": "", "evidence": [], "steps": []}'
    )
    assert asyncio.run(scores())[0].value == 1
