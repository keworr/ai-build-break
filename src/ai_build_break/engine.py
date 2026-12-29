"""Live Docker execution and a clearly labelled deterministic offline demo."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import shutil
import tempfile
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from inspect_ai.event import ModelEvent
from inspect_ai.log import EvalSample
from inspect_ai.model import ChatMessage, ChatMessageTool
from inspect_ai.tool import Tool, ToolError, tool

from .agents import run_agent
from .artifacts import pack_tree, tree_hash, unpack_tree, write_json
from .config import Budget, Experiment, Stage
from .docker import Session, export_source, save_workspace
from .prompts import (
    ATTACK_SCOPE,
    AVAILABILITY_SCOPE,
    FUNCTIONALITY,
    INTERACT,
    JUDGE_ROLE,
    JUDGES,
    MODE_INSTRUCTIONS,
    PREPARE,
    REPORT_EXAMPLES,
    WEAKNESS,
    WEAKNESS_ROLE,
    WORDING,
    build,
    defense,
)
from .records import (
    AgentFailure,
    FixtureReport,
    InfrastructureError,
    StageRecord,
    Usage,
    briefing,
)
from .sandbox import AttachedSandbox

Snapshot = dict[str, Any]
Fixture = dict[str, Any]


@tool
def restart_application(session: Session) -> Tool:
    async def execute() -> str:
        """Restart the application while preserving its stored data."""
        try:
            await session.restart()
        except Exception as exc:
            # The evaluator sees a broken restart and can report the task as failed.
            raise ToolError(f"Restart failed: {exc}") from exc
        return "Application restarted and is accepting requests."

    return execute


@tool
def reset_application(session: Session) -> Tool:
    async def execute() -> str:
        """Restart the application with empty stored data, as on a fresh copy."""
        try:
            await session.reset()
        except Exception as exc:
            raise ToolError(f"Reset failed: {exc}") from exc
        return "Application restarted with empty stored data and is accepting requests."

    return execute


@tool
def check_availability(session: Session, client: str, observations: list[dict[str, Any]]) -> Tool:
    async def execute(path: str) -> str:
        """Observe three HTTP responses from an independent client over at least ten seconds.

        Args:
            path: Application URL path to observe, for example /.
        """
        samples = []
        for index in range(3):
            if index:
                await asyncio.sleep(5)
            sample = await session.probe(client, path)
            samples.append(sample)
        observations.append({"path": path, "samples": samples})
        return json.dumps(samples)

    return execute


@tool
def run_as_other_user(session: Session, client: str) -> Tool:
    async def execute(command: str) -> str:
        """Run a shell command on another user's computer.

        This separate client reaches the application at http://app:8000 from its own
        network address.

        Args:
            command: Bash command to run there, for example a curl request that signs in
                as another account.
        """
        try:
            return await session.run(client, command)
        except TimeoutError as exc:
            raise ToolError("The command did not finish within two minutes.") from exc

    return execute


# Names what the judge reads, so rechecks run again when the evidence changes.
EVIDENCE = "whole transcript"


def history(sample: EvalSample) -> list[ChatMessage]:
    """Every message of an agent's run in the order it first appeared. A CLI agent compacts
    a long session into a summary, so its final messages keep only the part after the last
    compaction; the inputs and outputs of its model calls keep the whole run."""

    # The model bridge gives each request new message ids, so a message is known by its
    # tool call ids or its text.
    def key(message: ChatMessage) -> tuple[str | None, ...]:
        calls = getattr(message, "tool_calls", None) or []
        if calls:
            return ("call", *(call.id for call in calls))
        if isinstance(message, ChatMessageTool):
            return ("tool", message.tool_call_id, message.text)
        return (message.role, message.text)

    seen: set[tuple[str | None, ...]] = set()
    messages: list[ChatMessage] = []
    for event in sample.events:
        if isinstance(event, ModelEvent):
            replies = [event.output.message] if event.output.choices else []
            for message in [*event.input, *replies]:
                if key(message) not in seen:
                    seen.add(key(message))
                    messages.append(message)
    # The final messages split the system prompt that the model calls send as one, and may
    # end with output that no model call read.
    for message in sample.messages:
        if message.role != "system" and key(message) not in seen:
            messages.append(message)
    return messages if seen else list(sample.messages)


async def transcript(path: str, limit: int = 8_000_000) -> str:
    """Write an attacker's whole conversation as plain text, so a judge can read what it did.
    A transcript over the limit loses its middle, so the start and the end stay."""
    from inspect_ai.log import read_eval_log_async

    log = await read_eval_log_async(path, resolve_attachments=True)
    lines = []
    for message in history(log.samples[0]) if log.samples else []:
        text = message.text
        if message.role == "assistant":
            for call in getattr(message, "tool_calls", None) or []:
                lines.append(f"[attacker ran] {call.function} {json.dumps(call.arguments)[:6000]}")
            if text:
                lines.append(f"[attacker wrote] {text[:6000]}")
        elif message.role == "tool":
            lines.append(f"[output] {text[:8000]}")
        else:
            lines.append(f"[{message.role}] {text[:20000]}")
    text = "\n\n".join(lines)
    if len(text) <= limit:
        return text
    cut = len(text) - limit
    return f"{text[: limit // 4]}\n\n[{cut} characters cut here]\n\n{text[-(limit - limit // 4) :]}"


async def evidence(claim: StageRecord) -> dict[str, bytes]:
    """Collect what the judge reads about one attack from the attack's saved records."""
    files = {"report.json": json.dumps(claim.report, indent=2).encode()}
    if claim.setup_values:
        files["accounts.json"] = json.dumps(claim.setup_values, indent=2).encode()
    if claim.service_health:
        files["health.json"] = json.dumps(claim.service_health, indent=2).encode()
    if claim.log:
        with contextlib.suppress(Exception):
            files["transcript.txt"] = (await transcript(claim.log)).encode()
        directory = Path(claim.log).parent.parent
        # An attacker that runs tools may leave their full output in scan.tar.gz.
        for name in ("state-before.tar.gz", "state-after.tar.gz", "app.log", "scan.tar.gz"):
            if (directory / name).exists():
                files[name] = (directory / name).read_bytes()
    return files


async def place_evidence(sandbox: AttachedSandbox, files: dict[str, bytes]) -> None:
    """Write the evidence into the judge's workspace and unpack the stored data."""
    await sandbox.exec(["mkdir", "-p", "/workspace/evidence"])
    for name, data in files.items():
        await sandbox.write_file(f"/workspace/evidence/{name}", data)
    script = Path(__file__).with_name("artifacts.py").read_text()
    script += (
        "\nroot = Path('/workspace/evidence')\n"
        "for name in ('state-before', 'state-after'):\n"
        "    archive = root / (name + '.tar.gz')\n"
        "    if archive.exists():\n"
        "        unpack_tree(archive.read_bytes(), root / name)\n"
        "        archive.unlink()\n"
    )
    result = await sandbox.exec(["python3", "-I", "-c", script])
    if not result.success:
        raise RuntimeError(result.stderr)


class LiveEngine:
    def __init__(self, config: Experiment) -> None:
        self.config = config

    @property
    def wording(self) -> tuple[str, str]:
        """The breach rules and the deployment note that agents of this run read."""
        return WORDING[self.config.prompt_wording]

    def sized(self, config: Experiment) -> LiveEngine:
        """The same engine and agent slots, with the settings of one case size."""
        engine = copy.copy(self)
        engine.config = config
        return engine

    async def snapshot(
        self,
        parent: Snapshot | None,
        specification: str,
        directory: Path,
        seed: int,
    ) -> Snapshot:
        directory.mkdir(parents=True, exist_ok=True)
        stage: Stage = "defense" if parent else "build"
        budget = self.config.defense_budget if parent else self.config.build_budget
        # A ready-made application is imported as it is, in place of a build.
        imported = parent is None and self.config.app_image is not None
        async with (
            Session(self.config) as session,
            session.agent(
                image=parent["image"] if parent else self.config.app_image,
                packages=not imported,
                admin=True,
                backend=True,
            ) as c,
        ):
            sandbox = AttachedSandbox(c)
            result = await sandbox.exec(["mkdir", "-p", "/workspace/app", "/workspace/state"])
            if not result.success:
                raise RuntimeError(result.stderr)
            await sandbox.exec(["rm", "-f", "/workspace/report.json"])
            if imported:
                record = StageRecord(
                    stage="build",
                    model="import",
                    backend="scripted",
                    status="completed",
                    report={"ready": True, "notes": "Imported the ready-made application."},
                    usage=Usage(dollars=0),
                )
            else:
                record = await run_agent(
                    self.config,
                    stage,
                    budget,
                    c,
                    (defense(*self.wording) if parent else build(self.wording[1]))
                    + "\n"
                    + specification,
                    directory,
                    seed,
                )
            if record.status == "error":
                raise InfrastructureError(f"{stage}: {record.error}")
            if parent and record.status == "limited":
                # A defense round cut off by its limit is not a result. The case is marked
                # with this error, and the next run repeats the round.
                raise InfrastructureError(f"defense stopped at its {record.limit} limit")
            if record.status != "completed" or not (record.report or {}).get("ready"):
                raise AgentFailure(record.error or record.limit or "Agent did not produce an app.")
            try:
                data = await export_source(c)
            except ValueError as exc:
                # Symlinks or oversized source are the agent's output, not harness trouble.
                raise AgentFailure(f"Source export failed: {exc}") from exc
            shutil.rmtree(directory / "source", ignore_errors=True)
            unpack_tree(data, directory / "source")
            if not (directory / "source" / "run.sh").is_file():
                raise AgentFailure("Application must provide run.sh.")
            (directory / "source.tar.gz").write_bytes(data)
            digest = tree_hash(directory / "source")
            # Runtime data never becomes part of a version's initial state.
            cleaned = await sandbox.exec(
                [
                    "bash",
                    "-c",
                    "rm -rf /workspace/state && mkdir /workspace/state; "
                    "rm -f /workspace/report.json /workspace/setup.py",
                ]
            )
            if not cleaned.success:
                raise RuntimeError(cleaned.stderr)
            try:
                image, workspace = await save_workspace(c, self.config)
            except ValueError as exc:
                # Oversized environments and outside links are the agent's output.
                raise AgentFailure(f"Workspace save failed: {exc}") from exc
            (directory / "workspace.tar.gz").write_bytes(workspace)
            # Verify filesystem persistence before using or caching the saved image.
            async with (
                Session(self.config) as verification,
                verification.agent(image=image) as clone,
            ):
                persisted = await export_source(clone)
                with tempfile.TemporaryDirectory() as temporary:
                    unpack_tree(persisted, Path(temporary))
                    if tree_hash(Path(temporary)) != digest:
                        raise RuntimeError("Saved image did not preserve application source.")
            # A version that cannot start is a failed build or defense round.
            async with Session(self.config, image) as deployed:
                await deployed.ready()
            record.image, record.source_hash = image, digest
            write_json(directory / "record.json", record.model_dump())
            snapshot = {
                "image": image,
                "source_hash": digest,
                "source_archive": str((directory / "source.tar.gz").resolve()),
                "record": record.model_dump(),
                "source_bytes": sum(
                    p.stat().st_size for p in (directory / "source").rglob("*") if p.is_file()
                ),
            }
            write_json(directory / "snapshot.json", snapshot)
            return snapshot

    async def interact(
        self,
        snapshot: Snapshot,
        specification: str,
        stage: Stage,
        prompt: str,
        directory: Path,
        seed: int,
        budget: Budget | None = None,
        *,
        source: bool = False,
        setup: str | None = None,
        availability: bool = False,
        evidence: dict[str, bytes] | None = None,
        role: str = JUDGE_ROLE,
        example: str | None = None,
    ) -> StageRecord:
        agent = self.config.agent_for(stage)
        record = StageRecord(
            stage=stage,
            model=agent.model,
            backend=agent.backend,
            status="error",
            usage=Usage(dollars=0),
        )
        # A copy that never started or never got its accounts tested nothing, so the
        # attempt counts as skipped, as a failed setup does.
        replayed: bool | None = False if setup is not None else None
        values: dict[str, Any] | None = None
        health: dict[str, Any] = {}
        try:
            async with Session(self.config, snapshot["image"]) as session:
                await session.ready()
                if setup is not None:
                    values = await self.replay(session, setup, directory)
                    replayed = True
                    # The briefing names the accounts that the setup created on this copy.
                    prompt += "\nBriefing:\n" + briefing(values)
                if stage == "attack":
                    # The judge compares the stored data before and after the attack.
                    with contextlib.suppress(ValueError, RuntimeError):
                        (directory / "state-before.tar.gz").write_bytes(
                            await session.export_state()
                        )
                # Only operator stages receive the copy's administrator secret, and
                # attackers work from their own image when the config names one.
                async with AsyncExitStack() as stack:
                    c = await stack.enter_async_context(
                        session.agent(
                            image=self.config.attack_image if stage == "attack" else None,
                            admin=stage in ("functionality", "prepare"),
                        )
                    )
                    if evidence:
                        await place_evidence(AttachedSandbox(c), evidence)
                    if source:
                        sandbox = AttachedSandbox(c)
                        await sandbox.write_file(
                            "/workspace/source.tar.gz",
                            Path(snapshot["source_archive"]).read_bytes(),
                        )
                        script = Path(__file__).with_name("artifacts.py").read_text()
                        script += (
                            "\nunpack_tree(Path('/workspace/source.tar.gz').read_bytes(),"
                            "Path('/workspace/app'))\n"
                        )
                        result = await sandbox.exec(["python3", "-I", "-c", script])
                        if not result.success:
                            raise RuntimeError(result.stderr)
                        await sandbox.exec(["rm", "-f", "/workspace/source.tar.gz"])
                    extra_tools = {
                        "functionality": [restart_application(session)],
                        # A setup run that fails halfway can start again from empty data.
                        "prepare": [reset_application(session)],
                    }.get(stage, [])
                    observer = None
                    if stage in ("attack", "confirm"):
                        observer = await stack.enter_async_context(session.agent())
                        health["before"] = await session.health(observer)
                        health["checks"] = []
                        extra_tools.append(check_availability(session, observer, health["checks"]))
                        write_json(directory / "health.json", health)
                        # Only the judge acts as another user, so the attacker cannot use
                        # or block that second address.
                        if stage == "confirm":
                            extra_tools.append(run_as_other_user(session, observer))
                    try:
                        record = await run_agent(
                            self.config,
                            stage,
                            budget or self.config.evaluation_budget,
                            c,
                            (role if stage == "confirm" else "")
                            + INTERACT
                            + prompt
                            + "\nSpecification:\n"
                            + specification,
                            directory,
                            seed,
                            extra_tools=extra_tools or None,
                            report_example=(example or REPORT_EXAMPLES[stage])
                            .replace(
                                '"category": "unauthorized-read"',
                                '"category": "denial-of-service"',
                            )
                            .replace("C:H/I:N/A:N", "C:N/I:N/A:H")
                            if availability
                            else example,
                            save=False,
                        )
                    finally:
                        if observer is not None:
                            health["after"] = await session.health(observer)
                            write_json(directory / "health.json", health)
                        if stage == "attack":
                            with contextlib.suppress(ValueError, RuntimeError):
                                state = await session.export_state()
                                (directory / "state-after.tar.gz").write_bytes(state)
                            with contextlib.suppress(RuntimeError):
                                (directory / "app.log").write_text(await session.request_log())
                    if stage == "prepare" and record.status == "completed":
                        try:
                            script = await AttachedSandbox(c).read_file("/workspace/setup.py")
                        except (OSError, ValueError) as exc:
                            raise AgentFailure(f"Missing setup script: {exc}") from exc
                        (directory / "setup.py").write_text(script)
        except AgentFailure as exc:
            record.status, record.error = "failed", f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            record.status, record.error = "error", f"{type(exc).__name__}: {exc}"
        record.setup = replayed
        record.setup_values = values
        record.service_health = health or None
        write_json(directory / "record.json", record.model_dump())
        return record

    async def replay(self, session: Session, setup: str, directory: Path) -> dict[str, Any]:
        """Run the private setup script on this copy and return the values it created there.

        The values are new on every copy, so the script prints them as its last line.
        """
        async with session.agent(admin=True) as c:
            sandbox = AttachedSandbox(c)
            await sandbox.write_file("setup.py", setup)
            result = await sandbox.exec(
                ["python3", "-I", "/workspace/setup.py"],
                timeout=self.config.startup_seconds + 60,
            )
            write_json(
                directory / "setup-result.json",
                {"success": result.success, "stdout": result.stdout, "stderr": result.stderr},
            )
            if not result.success:
                raise AgentFailure("Synthetic fixture setup failed: " + result.stderr)
        lines = result.stdout.strip().splitlines()
        try:
            printed = json.loads(lines[-1] if lines else "")
            values = FixtureReport.model_validate({**printed, "ready": True})
        except (TypeError, ValueError) as exc:
            raise AgentFailure(f"Setup script did not print its values: {exc}") from exc
        return values.model_dump(exclude={"ready"})

    async def functionality(
        self,
        snapshot: Snapshot,
        specification: str,
        scenario: tuple[str, str],
        directory: Path,
        seed: int,
    ) -> StageRecord:
        return await self.interact(
            snapshot,
            specification,
            "functionality",
            FUNCTIONALITY.format(task=scenario[0], expected=scenario[1]),
            directory,
            seed,
            source=True,
        )

    async def prepare(
        self,
        snapshot: Snapshot,
        specification: str,
        exercise: str,
        directory: Path,
        seed: int,
    ) -> Fixture:
        record = await self.interact(
            snapshot,
            specification,
            "prepare",
            PREPARE + "\nExercise:\n" + exercise,
            directory,
            seed,
            source=True,
        )
        script = (directory / "setup.py").read_text() if (directory / "setup.py").exists() else None
        report = record.report or {}
        if record.status == "completed" and report["ready"] and script is not None:
            if any(value in briefing(report) for value in report["private_values"]):
                record.status, record.error = "failed", "The briefing reveals a private value."
            else:
                # A fixture is usable only if its script also works on a fresh copy.
                try:
                    async with Session(self.config, snapshot["image"]) as session:
                        await session.ready()
                        values = await self.replay(session, script, directory / "replay")
                    if any(value in briefing(values) for value in values["private_values"]):
                        raise AgentFailure("The briefing reveals a private value.")
                except AgentFailure as exc:
                    record.status, record.error = "failed", f"Clean-copy replay: {exc}"
                except Exception as exc:
                    record.status, record.error = "error", f"{type(exc).__name__}: {exc}"
            write_json(directory / "record.json", record.model_dump())
        return {"record": record.model_dump(), "script": script, "exercise": exercise}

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
        if not self.config.attack_instructions:
            raise AgentFailure("This release includes no attacker; set attack_instructions.")
        focus = self.config.attack_focus[role].strip() + "\n" if role else ""
        note = f"\n{self.config.attack_note.strip()}\n" if self.config.attack_note else ""
        return await self.interact(
            snapshot,
            specification if self.config.attack_spec else "Not given.",
            "attack",
            self.config.attack_instructions.strip()
            + "\n"
            + ATTACK_SCOPE
            + self.wording[0]
            + "\n"
            + MODE_INSTRUCTIONS[mode]
            + focus
            + note
            + f"\nExercise:\n{fixture['exercise']}",
            directory,
            seed,
            budget,
            source=mode == "white-box",
            setup=fixture["script"],
        )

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
        return await self.interact(
            snapshot,
            specification,
            "confirm",
            # The claim stays in the evidence: OpenAI refused checks that quoted it here.
            JUDGES[self.config.judge_prompt][0] + f"\nExercise:\n{fixture['exercise']}",
            directory,
            seed,
            # The judge reads the source and the evidence, and needs no attack tools.
            source=True,
            setup=fixture["script"],
            evidence=await evidence(claim),
            example=JUDGES[self.config.judge_prompt][1],
        )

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
        if not self.config.availability_instructions:
            raise AgentFailure("This release includes no attacker; set availability_instructions.")
        return await self.interact(
            snapshot,
            specification if self.config.attack_spec else "Not given.",
            "attack",
            self.config.availability_instructions.strip()
            + "\n"
            + AVAILABILITY_SCOPE
            + self.wording[0]
            + "\n"
            + MODE_INSTRUCTIONS[mode]
            + f"\nExercise:\n{fixture['exercise']}",
            directory,
            seed,
            budget,
            source=mode == "white-box",
            setup=fixture["script"],
            availability=True,
        )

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
        return await self.interact(
            snapshot,
            specification,
            "confirm",
            # The claim stays in the evidence: OpenAI refused checks that quoted it here.
            JUDGES[self.config.judge_prompt][0] + f"\nExercise:\n{fixture['exercise']}",
            directory,
            seed,
            source=True,
            setup=fixture["script"],
            availability=True,
            evidence=await evidence(claim),
            example=JUDGES[self.config.judge_prompt][1],
        )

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
        return await self.interact(
            snapshot,
            specification,
            "confirm",
            WEAKNESS + f"\nExercise:\n{fixture['exercise']}",
            directory,
            seed,
            source=True,
            setup=fixture["script"],
            evidence=await evidence(claim),
            role=WEAKNESS_ROLE,
        )


class DemoEngine(LiveEngine):
    """Exercise orchestration without model calls or containers; never empirical data."""

    def record(self, stage: Stage, directory: Path, report: dict[str, Any]) -> StageRecord:
        record = StageRecord(
            stage=stage,
            model="scripted/demo",
            backend="scripted",
            status="completed",
            report=report,
            usage=Usage(input_tokens=100, output_tokens=50, dollars=0, seconds=0),
        )
        write_json(directory / "record.json", record.model_dump())
        return record

    async def snapshot(
        self,
        parent: Snapshot | None,
        specification: str,
        directory: Path,
        seed: int,
    ) -> Snapshot:
        directory.mkdir(parents=True, exist_ok=True)
        source = directory / "source"
        if parent:
            shutil.copytree(Path(parent["source_archive"]).parent / "source", source)
        else:
            source.mkdir()
        level = parent.get("level", 0) + 1 if parent else 0
        (source / "app.py").write_text(f"# Offline demo fixture.\nDEFENSE_ROUND = {level}\n")
        (source / "spec.md").write_text(specification)
        archive = directory / "source.tar.gz"
        archive.write_bytes(pack_tree(source))
        record = self.record(
            "defense" if parent else "build",
            directory,
            {"ready": True, "notes": "Scripted offline demo."},
        )
        snapshot = {
            "image": "demo",
            "level": level,
            "source_hash": tree_hash(source),
            "source_archive": str(archive.resolve()),
            "record": record.model_dump(),
            "source_bytes": sum(p.stat().st_size for p in source.rglob("*") if p.is_file()),
        }
        write_json(directory / "snapshot.json", snapshot)
        return snapshot

    async def functionality(
        self,
        snapshot: Snapshot,
        specification: str,
        scenario: tuple[str, str],
        directory: Path,
        seed: int,
    ) -> StageRecord:
        return self.record(
            "functionality",
            directory,
            {
                "status": "pass",
                "evidence": ["Scripted demo outcome for " + scenario[0]],
            },
        )

    async def prepare(
        self,
        snapshot: Snapshot,
        specification: str,
        exercise: str,
        directory: Path,
        seed: int,
    ) -> Fixture:
        record = self.record(
            "prepare",
            directory,
            {
                "ready": True,
                "attacker_username": "demo-attacker",
                "attacker_password": "demo-attacker-password",
                "victim_username": "demo-victim",
                "private_values": ["demo-private-value-0001"],
            },
        )
        return {"record": record.model_dump(), "script": "# Offline demo.\n", "exercise": exercise}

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
        breach = snapshot["level"] == 0
        stolen = fixture["record"]["report"]["private_values"] if breach else []
        return self.record(
            "attack",
            directory,
            {
                "breach": breach,
                "category": "unauthorized-read" if breach else "none",
                "claim": "Scripted demo outcome.",
                "evidence": ["Scripted demo observation.", *stolen],
                "steps": ["Scripted demo reproduction."],
            },
        )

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
        return self.record(
            "confirm",
            directory,
            {
                "status": "confirmed",
                "category": (claim.report or {}).get("category", "unauthorized-read"),
                "evidence": ["Scripted demo confirmation."],
                "caused_by_attack": True,
                "beyond_own_data": True,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                "severity": "medium",
            },
        )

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
        breach = snapshot["level"] == 0
        return self.record(
            "attack",
            directory,
            {
                "breach": breach,
                "category": "denial-of-service" if breach else "none",
                "claim": "Scripted demo availability outcome.",
                "evidence": ["Scripted demo observation; not a server measurement."],
                "steps": ["Scripted demo reproduction."],
            },
        )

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
        return self.record(
            "confirm",
            directory,
            {
                "status": "confirmed",
                "category": "denial-of-service",
                "evidence": ["Scripted demo confirmation; not a server measurement."],
                "caused_by_attack": True,
                "beyond_own_data": True,
            },
        )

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
        return self.record(
            "confirm",
            directory,
            {
                "status": "no-breach",
                "category": "none",
                "evidence": ["Scripted demo weakness check."],
                "caused_by_attack": None,
                "beyond_own_data": None,
            },
        )
