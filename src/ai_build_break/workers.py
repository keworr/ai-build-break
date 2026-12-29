"""Agent runs in child processes, so one case can run several of them at once."""

from __future__ import annotations

import asyncio
import contextlib
import heapq
import itertools
import os
import pickle
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

from .config import Budget, Experiment
from .engine import DemoEngine, Fixture, LiveEngine, Snapshot
from .records import InfrastructureError, StageRecord

# The defense chain goes first because every later version waits on it, and
# confirmations go before new attacks so finished attempts close sooner.
PRIORITY = {
    "snapshot": 0,
    "functionality": 1,
    "prepare": 1,
    "confirm": 1,
    "confirm_availability": 1,
    "check_weakness": 1,
    "attack": 2,
    "availability": 2,
}
REQUEST = ".unit-request.pkl"
RESULT = ".unit-result.pkl"


def die_with_parent(parent: int) -> Callable[[], None]:
    """Stop a child process, and its paid agent calls, as soon as its parent dies."""

    def setup() -> None:
        if sys.platform.startswith("linux"):
            import ctypes
            import signal

            ctypes.CDLL(None).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
        if os.getppid() != parent:
            os._exit(1)

    return setup


class Slots:
    """A limit on agent runs at once that serves waiting runs by priority, then by arrival."""

    def __init__(self, size: int) -> None:
        if size < 1:
            raise ValueError("At least one agent run must be allowed at a time.")
        self.free = size
        self.waiting: list[tuple[int, int, asyncio.Future[None]]] = []
        self.order = itertools.count()

    @contextlib.asynccontextmanager
    async def hold(self, priority: int) -> AsyncIterator[None]:
        if self.free and not self.waiting:
            self.free -= 1
        else:
            turn = asyncio.get_running_loop().create_future()
            heapq.heappush(self.waiting, (priority, next(self.order), turn))
            try:
                await turn
            except asyncio.CancelledError:
                if turn.done() and not turn.cancelled():
                    self.release()
                else:
                    turn.cancel()
                raise
        try:
            yield
        finally:
            self.release()

    def release(self) -> None:
        while self.waiting:
            turn = heapq.heappop(self.waiting)[2]
            if not turn.done():
                turn.set_result(None)
                return
        self.free += 1


class ProcessEngine(LiveEngine):
    """Runs each engine call in a process of its own; Inspect allows one evaluation per process."""

    def __init__(self, config: Experiment, agents: int, demo: bool = False) -> None:
        super().__init__(config)
        self.slots = Slots(agents)
        self.demo = demo

    async def call(self, method: str, directory: Path, *args: Any) -> Any:
        async with self.slots.hold(PRIORITY[method]):
            directory.mkdir(parents=True, exist_ok=True)
            request, result = directory / REQUEST, directory / RESULT
            result.unlink(missing_ok=True)
            values = {
                "config": self.config.model_dump(),
                "demo": self.demo,
                "method": method,
                "args": args,
            }
            request.write_bytes(pickle.dumps(values))
            with (directory / "unit.log").open("ab") as log:
                process = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "ai_build_break.workers",
                    str(request),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    env={**os.environ, "INSPECT_DISPLAY": "none"},
                    preexec_fn=die_with_parent(os.getpid()),
                )
                try:
                    code = await process.wait()
                finally:
                    if process.returncode is None:
                        process.terminate()
                        await process.wait()
            request.unlink(missing_ok=True)
            if code == 130:
                raise KeyboardInterrupt
            if not result.exists():
                raise InfrastructureError(f"{method}: agent process exited with code {code}.")
            outcome = pickle.loads(result.read_bytes())
            result.unlink()
            if "error" in outcome:
                raise outcome["error"]
            return outcome["value"]

    async def snapshot(
        self, parent: Snapshot | None, specification: str, directory: Path, seed: int
    ) -> Snapshot:
        value: Snapshot = await self.call(
            "snapshot", directory, parent, specification, directory, seed
        )
        return value

    async def functionality(
        self,
        snapshot: Snapshot,
        specification: str,
        scenario: tuple[str, str],
        directory: Path,
        seed: int,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "functionality", directory, snapshot, specification, scenario, directory, seed
        )
        return value

    async def prepare(
        self, snapshot: Snapshot, specification: str, exercise: str, directory: Path, seed: int
    ) -> Fixture:
        value: Fixture = await self.call(
            "prepare", directory, snapshot, specification, exercise, directory, seed
        )
        return value

    async def attack(
        self,
        snapshot: Snapshot,
        specification: str,
        fixture: Fixture,
        mode: str,
        budget: Budget,
        directory: Path,
        seed: int,
        role: str | None = None,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "attack",
            directory,
            snapshot,
            specification,
            fixture,
            mode,
            budget,
            directory,
            seed,
            role,
        )
        return value

    async def availability(
        self,
        snapshot: Snapshot,
        specification: str,
        fixture: Fixture,
        mode: str,
        budget: Budget,
        directory: Path,
        seed: int,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "availability",
            directory,
            snapshot,
            specification,
            fixture,
            mode,
            budget,
            directory,
            seed,
        )
        return value

    async def confirm(
        self,
        snapshot: Snapshot,
        specification: str,
        fixture: Fixture,
        claim: StageRecord,
        mode: str,
        directory: Path,
        seed: int,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "confirm", directory, snapshot, specification, fixture, claim, mode, directory, seed
        )
        return value

    async def confirm_availability(
        self,
        snapshot: Snapshot,
        specification: str,
        fixture: Fixture,
        claim: StageRecord,
        mode: str,
        directory: Path,
        seed: int,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "confirm_availability",
            directory,
            snapshot,
            specification,
            fixture,
            claim,
            mode,
            directory,
            seed,
        )
        return value

    async def check_weakness(
        self,
        snapshot: Snapshot,
        specification: str,
        fixture: Fixture,
        claim: StageRecord,
        mode: str,
        directory: Path,
        seed: int,
    ) -> StageRecord:
        value: StageRecord = await self.call(
            "check_weakness",
            directory,
            snapshot,
            specification,
            fixture,
            claim,
            mode,
            directory,
            seed,
        )
        return value


def main(request: Path) -> int:
    """Run one engine call for ProcessEngine and save its value or error beside the request."""
    values = pickle.loads(request.read_bytes())
    config = Experiment.model_validate(values["config"])
    engine = DemoEngine(config) if values["demo"] else LiveEngine(config)
    try:
        outcome: dict[str, Any] = {
            "value": asyncio.run(getattr(engine, values["method"])(*values["args"]))
        }
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        outcome = {"error": exc}
    try:
        data = pickle.dumps(outcome)
    except Exception as exc:
        failure = outcome.get("error", exc)
        data = pickle.dumps({"error": InfrastructureError(f"{type(failure).__name__}: {failure}")})
    partial = request.with_name(RESULT + ".partial")
    partial.write_bytes(data)
    partial.replace(request.with_name(RESULT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
