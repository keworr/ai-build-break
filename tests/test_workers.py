from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from ai_build_break.config import AgentConfig, Experiment, load_spec, scenarios
from ai_build_break.engine import DemoEngine
from ai_build_break.records import StageRecord
from ai_build_break.runner import run
from ai_build_break.workers import ProcessEngine, Slots

SPECS = Path(__file__).resolve().parents[1] / "specs"


def config() -> Experiment:
    return Experiment(
        specs=["document-sharing"],
        defense_rounds=2,
        attack_attempts=[1, 2],
        agent=AgentConfig(backend="scripted", model="scripted/demo"),
        attacks_enabled=True,
        attack_policy="synthetic-local",
    )


def test_slots_serve_waiting_runs_by_priority_then_arrival() -> None:
    async def scenario() -> list[str]:
        slots = Slots(1)
        order: list[str] = []
        release = asyncio.Event()

        async def run(name: str, priority: int) -> None:
            async with slots.hold(priority):
                order.append(name)
                if name == "first":
                    await release.wait()

        first = asyncio.create_task(run("first", 2))
        await asyncio.sleep(0)
        waiting = [
            asyncio.create_task(run(name, priority))
            for name, priority in (("attack", 2), ("check", 1), ("defense", 0), ("confirm", 1))
        ]
        await asyncio.sleep(0)
        release.set()
        await asyncio.gather(first, *waiting)
        return order

    assert asyncio.run(scenario()) == ["first", "defense", "check", "confirm", "attack"]


def test_cancelled_waiters_give_their_turn_to_the_next_run() -> None:
    async def scenario() -> list[str]:
        slots = Slots(1)
        order: list[str] = []
        release = asyncio.Event()

        async def run(name: str) -> None:
            async with slots.hold(0):
                order.append(name)
                if name == "first":
                    await release.wait()

        first = asyncio.create_task(run("first"))
        await asyncio.sleep(0)
        cancelled = asyncio.create_task(run("cancelled"))
        later = asyncio.create_task(run("later"))
        await asyncio.sleep(0)
        cancelled.cancel()
        release.set()
        await asyncio.gather(first, later)
        assert slots.free == 1
        return order

    assert asyncio.run(scenario()) == ["first", "later"]


def test_process_engine_returns_the_same_values_and_errors_as_the_engine(tmp_path: Path) -> None:
    settings = config()
    specification = load_spec(SPECS, "document-sharing", "small")
    scenario = scenarios(specification)[0]

    async def compare() -> None:
        local, remote = DemoEngine(settings), ProcessEngine(settings, 2, demo=True)
        expected = await local.snapshot(None, specification, tmp_path / "local", 1)
        snapshot = await remote.snapshot(None, specification, tmp_path / "remote", 1)
        # Records and archive paths name their own directories.
        same = {k: v for k, v in snapshot.items() if k not in ("record", "source_archive")}
        assert same == {k: v for k, v in expected.items() if k not in ("record", "source_archive")}
        record = await remote.functionality(
            snapshot, specification, scenario, tmp_path / "check", 1
        )
        assert isinstance(record, StageRecord) and record.status == "completed"
        assert not list(tmp_path.glob("*/.unit-*"))
        with pytest.raises(TypeError, match="missing"):
            await remote.call("functionality", tmp_path / "broken", snapshot)

    asyncio.run(compare())


def test_versions_are_attacked_while_the_next_defense_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot, attack = DemoEngine.snapshot, DemoEngine.attack
    defending = asyncio.Event()
    running = peak = 0

    async def defense(self: DemoEngine, parent: Any, *args: Any) -> dict[str, Any]:
        if parent is not None:
            defending.set()
        return await snapshot(self, parent, *args)

    async def overlapping(self: DemoEngine, snap: Any, *args: Any) -> StageRecord:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        if snap["level"] == 0:
            # A sequential runner would attack version 0 before starting any defense.
            await asyncio.wait_for(defending.wait(), timeout=10)
        try:
            await asyncio.sleep(0.01)
            return await attack(self, snap, *args)
        finally:
            running -= 1

    monkeypatch.setattr(DemoEngine, "snapshot", defense)
    monkeypatch.setattr(DemoEngine, "attack", overlapping)
    result = asyncio.run(run(config(), tmp_path / "run", SPECS, demo=True))
    assert result["status"] == "completed"
    assert [v["round"] for v in result["cases"][0]["versions"]] == [0, 1, 2]
    assert peak > 1
