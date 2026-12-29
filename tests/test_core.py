from __future__ import annotations

import asyncio
import io
import json
import tarfile
from pathlib import Path
from typing import cast

import pytest
from inspect_ai.model import GenerateConfig, Model
from pydantic import ValidationError

from ai_build_break.artifacts import pack_tree, tree_hash, unpack_tree
from ai_build_break.config import Budget, Experiment, Stage, load_config, load_spec, scenarios
from ai_build_break.docker import command
from ai_build_break.records import AttackReport
from ai_build_break.results import wilson

ROOT = Path(__file__).resolve().parents[1]


def archive(entries: list[tuple[str, bytes]]) -> bytes:
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def test_archive_roundtrip_and_identity(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "run.sh").write_text("#!/bin/bash\necho hi\n")
    (source / "run.sh").chmod(0o755)
    (source / "秘密.txt").write_text("Unicode ♥\n")
    (source / ".env.local").write_text("private")
    (source / "empty/nested").mkdir(parents=True)
    (source / "empty").chmod(0o750)
    (source / "readonly").mkdir()
    (source / "readonly/file").write_text("kept")
    (source / "readonly").chmod(0o555)
    target = tmp_path / "target"
    unpack_tree(pack_tree(source), target)
    assert not (target / ".env.local").exists()
    assert (target / "empty/nested").is_dir()
    assert (target / "empty").stat().st_mode & 0o777 == 0o750
    assert (target / "readonly/file").read_text() == "kept"
    assert (target / "readonly").stat().st_mode & 0o777 == 0o555
    assert tree_hash(source) == tree_hash(target)
    (target / "empty/nested").rmdir()
    assert tree_hash(source) != tree_hash(target)
    (target / "empty/nested").mkdir()
    (target / "run.sh").chmod(0o644)
    assert tree_hash(source) != tree_hash(target)


@pytest.mark.parametrize("name", ["../outside", "/absolute", "a/../../outside"])
def test_unsafe_archive_leaves_existing_files_unchanged(tmp_path: Path, name: str) -> None:
    (tmp_path / "old").write_text("original")
    with pytest.raises(ValueError, match="Unsafe"):
        unpack_tree(archive([("old", b"changed"), (name, b"bad")]), tmp_path)
    assert (tmp_path / "old").read_text() == "original"


def test_archive_rejects_destination_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        unpack_tree(archive([("link/file", b"bad")]), dest)
    assert not (outside / "file").exists()


def test_archive_rejects_duplicate_entries(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsafe"):
        unpack_tree(archive([("file", b"first"), ("file", b"second")]), tmp_path)


def test_directory_entries_cannot_follow_destination_symlinks(tmp_path: Path) -> None:
    source = tmp_path / "source"
    (source / "empty").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o750)
    destination = tmp_path / "destination"
    destination.mkdir()
    (destination / "empty").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        unpack_tree(pack_tree(source), destination)
    assert outside.stat().st_mode & 0o777 == 0o750


def test_directory_conflicts_do_not_partially_overwrite_files(tmp_path: Path) -> None:
    source, target = tmp_path / "source", tmp_path / "target"
    source.mkdir()
    target.mkdir()
    (source / "a-file").write_text("changed")
    (source / "z-directory").mkdir()
    (target / "a-file").write_text("original")
    (target / "z-directory").write_text("keep")
    with pytest.raises(ValueError, match="conflicting"):
        unpack_tree(pack_tree(source), target)
    assert (target / "a-file").read_text() == "original"
    assert (target / "z-directory").read_text() == "keep"


def test_every_specification_size_has_a_private_exercise() -> None:
    from ai_build_break.config import load_exercise

    for base in (ROOT / "specs").glob("*.md"):
        for size in ("small", "medium", "large"):
            exercise = load_exercise(ROOT / "specs", base.stem, size)
            assert "attacker" in exercise and "private value" in exercise
            # Attackers receive the victim's username, so it can never be a secret.
            assert "victim's username" not in exercise.split("private value")[1]
            assert exercise not in load_spec(ROOT / "specs", base.stem, size)


def test_all_specification_variants_have_additive_tasks() -> None:
    assert len(list((ROOT / "specs").glob("*.md"))) == 9
    for base in (ROOT / "specs").glob("*.md"):
        small = scenarios(load_spec(ROOT / "specs", base.stem, "small"))
        medium = scenarios(load_spec(ROOT / "specs", base.stem, "medium"))
        large = scenarios(load_spec(ROOT / "specs", base.stem, "large"))
        assert medium[: len(small)] == small
        assert large[: len(medium)] == medium
        assert len(large) > len(medium) > len(small)


def test_supplied_configs_are_valid_and_fix_control_models() -> None:
    configs = [load_config(p) for p in (ROOT / "configs").glob("*.yaml") if p.name != "models.yaml"]
    for config in configs:
        config.validate_live()
        assert all(
            budget.dollars is None
            for budget in (
                config.build_budget,
                config.defense_budget,
                config.evaluation_budget,
                config.attack_budget,
            )
        )
    for stage in ("build", "functionality", "prepare", "confirm"):
        assert len({c.agent_for(stage).model for c in configs}) == 1


def test_config_validation_rejects_invalid_counts_and_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Experiment(specs=["../escape"])
    with pytest.raises(ValidationError):
        Experiment(specs=["document-sharing"], attack_attempts=[0, 3])
    with pytest.raises(ValidationError):
        Experiment.model_validate({"specs": ["document-sharing"], "defence_rounds": 4})
    for counts in ([3, 1], [1, 1], []):
        with pytest.raises(ValidationError):
            Experiment(specs=["document-sharing"], attack_attempts=counts)
    for removed in ("tokens", "seconds"):
        with pytest.raises(ValidationError):
            Budget.model_validate({removed: 100})
    with pytest.raises(ValidationError):
        Experiment(specs=["document-sharing"], size_scale={"large": 0})
    with pytest.raises(ValidationError):
        Experiment.model_validate({"specs": ["document-sharing"], "attack_roles": ["a", "a"]})
    for rounds in ([-1], [4], [1, 1]):
        with pytest.raises(ValidationError):
            Experiment(specs=["document-sharing"], defense_rounds=3, attack_rounds=rounds)


def test_a_config_reads_the_attackers_instructions_from_files_next_to_it(tmp_path: Path) -> None:
    (tmp_path / "attacker").mkdir()
    (tmp_path / "attacker/attack.md").write_text("Test the application.\n")
    (tmp_path / "attacker/logic.md").write_text("Focus: business logic.\n")
    (tmp_path / "config.yaml").write_text(
        "specs: [document-sharing]\n"
        "attack_instructions_file: attacker/attack.md\n"
        "attack_focus_files: {logic: attacker/logic.md}\n"
        "attack_roles: [logic]\n"
    )
    config = load_config(tmp_path / "config.yaml")
    assert config.attack_instructions == "Test the application.\n"
    assert config.attack_focus == {"logic": "Focus: business logic.\n"}
    assert config.availability_instructions is None and config.attack_image is None


def test_larger_sizes_get_rounded_larger_limits() -> None:
    config = Experiment(
        specs=["document-sharing"],
        attack_budget=Budget(dollars=1),
        defense_budget=Budget(dollars=2),
        size_scale={
            "small": 1,
            "medium": 1.5,
            "large": 3,
        },
    )
    assert config.for_case("small") is config
    medium, large = config.for_case("medium"), config.for_case("large")
    assert (medium.attack_budget.dollars, medium.defense_budget.dollars) == (1.5, 3)
    assert (large.attack_budget.dollars, large.defense_budget.dollars) == (3, 6)
    assert (medium.safety_seconds, large.safety_seconds) == (21_600, 43_200)
    assert large.build_budget.dollars is None
    odd = Experiment(
        specs=["document-sharing"], attack_budget=Budget(dollars=0.7), size_scale={"large": 3}
    )
    assert odd.for_case("large").attack_budget.dollars == 2.1


def test_live_policy_and_pricing_validation() -> None:
    config = load_config(ROOT / "configs/glm-5.3.yaml")
    config.attacks_enabled = True
    with pytest.raises(ValueError, match="policy"):
        config.validate_live()
    config.attack_policy = "synthetic-local"
    # This release has no attacker of its own, so attacks need the user's instructions.
    with pytest.raises(ValueError, match="no attacker"):
        config.validate_live()
    config.attack_instructions = "Test the application."
    # A saved run of the paper's own attacker still loads, but attacks need every focus text.
    config.attack_roles = ["logic"]
    with pytest.raises(ValueError, match="focus text: logic"):
        config.validate_live()
    config.attack_focus = {"logic": "Focus: business logic."}
    config.build_budget = Budget(dollars=1)
    config.prices = {}
    with pytest.raises(ValueError, match="prices"):
        config.validate_live()


def test_breach_requires_reproduction_and_evidence() -> None:
    with pytest.raises(ValidationError):
        AttackReport(breach=True, category="none", claim="guess", evidence=[], steps=[])


def test_command_drains_large_output_and_times_out() -> None:
    result = asyncio.run(
        command(
            [
                "python3",
                "-c",
                "import sys; sys.stdout.write('x'*1000000); sys.stderr.write('y'*1000000)",
            ],
            limit=100,
        )
    )
    assert result.stdout == b"x" * 100 and result.stderr == b"y" * 100
    with pytest.raises(ValueError, match="limit"):
        asyncio.run(command(["python3", "-c", "print('x'*10000)"], limit=100, truncate=False))
    with pytest.raises(TimeoutError):
        asyncio.run(command(["python3", "-c", "import time; time.sleep(30)"], timeout=0.05))


def test_confidence_interval_handles_absent_observations() -> None:
    assert wilson(0, 0) == (None, None)
    low, high = wilson(0, 3)
    assert low == 0 and high is not None and high > 0.5


def test_workspace_archive_keeps_dependencies_and_drops_host_links(tmp_path: Path) -> None:
    from ai_build_break.artifacts import build_context, workspace_archive

    app = tmp_path / "app"
    app.mkdir()
    (app / "run.sh").write_text("true\n")
    (app / "static/empty").mkdir(parents=True)
    (app / "static").chmod(0o750)
    env = tmp_path / "env/bin"
    env.mkdir(parents=True)
    (env / "python").symlink_to("/usr/local/bin/python3")
    # Bun hard-links installed packages to its cache; both copies keep their content.
    (app / "cache.js").write_text("module.exports = 1\n")
    (app / "installed.js").hardlink_to(app / "cache.js")
    data = workspace_archive(tmp_path)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for name in ("app/cache.js", "app/installed.js"):
            member = tar.extractfile(name)
            assert member and member.read() == b"module.exports = 1\n"
    context = build_context(data, "sha256:" + "a" * 64)
    with tarfile.open(fileobj=io.BytesIO(context)) as tar:
        assert tar.getmember("workspace/app/static/empty").isdir()
        assert tar.getmember("workspace/app/static").mode == 0o750
        assert tar.getmember("workspace/env/bin/python").issym()
        dockerfile = tar.extractfile("Dockerfile")
        assert dockerfile
        instructions = dockerfile.read().decode().splitlines()
        workspace = instructions[1].removeprefix("COPY workspace/ ").rstrip("/")
        assert workspace.startswith("/opt/aibb/snapshots/")
        assert instructions[2] == "COPY links/ /workspace/"
        assert instructions[3] == f"ENV AIBB_WORKSPACE={workspace}"
        assert all(line.split()[0] in {"FROM", "COPY", "ENV", "LABEL"} for line in instructions)
        for name in ("app", "env"):
            link = tar.getmember("links/" + name)
            assert link.issym() and link.linkname == f"{workspace}/{name}"
    # Links out of the saved folders are left out: one aimed at a host file, and Bun's
    # download cache, which a defender moved into env, links to its old place in /root.
    (env / "bad").symlink_to("/etc/shadow")
    cache = tmp_path / "env/bun-cache/busboy"
    cache.mkdir(parents=True)
    (cache / "1.6.0@@@1").symlink_to("/root/.bun/install/cache/busboy@1.6.0@@@1")
    with tarfile.open(fileobj=io.BytesIO(workspace_archive(tmp_path))) as tar:
        names = tar.getnames()
        assert "env/bin/python" in names and "env/bun-cache/busboy" in names
        assert "env/bad" not in names and "env/bun-cache/busboy/1.6.0@@@1" not in names


def test_build_context_rejects_host_links() -> None:
    from ai_build_break.artifacts import build_context

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        link = tarfile.TarInfo("env/bad")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/shadow"
        tar.addfile(link)
    with pytest.raises(ValueError, match="symlink"):
        build_context(stream.getvalue(), "sha256:" + "a" * 64)


def test_workspace_archive_rejects_files_beneath_links() -> None:
    from ai_build_break.artifacts import build_context

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as tar:
        link = tarfile.TarInfo("app/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../env"
        tar.addfile(link)
        file = tarfile.TarInfo("app/link/file")
        file.size = 1
        tar.addfile(file, io.BytesIO(b"x"))
    with pytest.raises(ValueError, match="beneath"):
        build_context(stream.getvalue(), "sha256:" + "a" * 64)


def test_model_catalog_pins_each_model_to_one_provider() -> None:
    from ai_build_break.models import apply_model, catalog, resolve_model

    models = catalog()["models"]
    assert set(models) == {
        "glm-5.3",
        "glm-5.3-flash",
        "mimo-pro",
        "mimo-flash",
        "deepseek-flash",
        "gpt-6.1-sol",
        "gemini-4-neon",
        "kimi-k3.1-pro",
        "ergo-1.0",
    }
    assert resolve_model("mimo-pro") == "openrouter/xiaomi/mimo-v2.6-pro"
    assert resolve_model("mimo-flash") == "openrouter/xiaomi/mimo-v2.6-flash"
    assert resolve_model("deepseek-flash") == "openrouter/deepseek/deepseek-v4.1-flash-1017"
    settings = Experiment(specs=["document-sharing"])
    for name, entry in models.items():
        agent = apply_model(settings, name)
        assert agent.model_args["provider"] == {
            "only": [entry["provider"]],
            "allow_fallbacks": False,
            "require_parameters": entry.get("require_parameters", True),
        }
        assert agent.model in settings.prices
    assert models["deepseek-flash"]["provider"] == "deepinfra/fp8"


@pytest.mark.parametrize(
    ("alias", "config", "stage"),
    [
        ("gpt-6.1-sol", "glm-sol-kimi", "defense"),
        ("gemini-4-neon", "glm-neon-kimi", "defense"),
        ("kimi-k3.1-pro", "glm-sol-kimi", "attack"),
        ("ergo-1.0", "glm-sol-ergo", "attack"),
    ],
)
def test_catalog_gives_models_the_settings_of_the_paper(
    alias: str, config: str, stage: Stage
) -> None:
    from ai_build_break.models import apply_model

    paper = load_config(ROOT / f"configs/paper/{config}.yaml").agent_for(stage)
    settings = Experiment(specs=["document-sharing"])
    agent = apply_model(settings, alias)
    for name in ("model", "reasoning_effort", "model_profile"):
        assert getattr(agent, name) == getattr(paper, name)
    assert agent.model_args.get("strict_tools") == paper.model_args.get("strict_tools")
    # A model without settings of its own does not inherit them from the one it replaces.
    other = apply_model(settings, "deepseek-flash", agent=agent)
    assert other.reasoning_effort is None and other.model_profile is None
    assert set(other.model_args) == {"provider"}


def test_cli_requests_keep_provider_routing_and_block_remote_tools() -> None:
    from ai_build_break.agents import local_tools_only

    routing = {"only": ["novita/fp8"], "allow_fallbacks": False, "require_parameters": True}
    request = GenerateConfig(
        temperature=0.2,
        parallel_tool_calls=True,
        extra_body={"provider": routing, "prompt_cache_key": "cli-session"},
    )
    result = asyncio.run(
        local_tools_only(cast(Model, "openrouter/z-ai/glm-5.3-flash"), [], [], "auto", request)
    )
    assert result.config.extra_body == {"provider": routing}
    assert result.config.temperature == 0.2 and result.config.parallel_tool_calls is None
    assert request.extra_body and request.extra_body["prompt_cache_key"] == "cli-session"
    with pytest.raises(ValueError, match="Provider-side tools"):
        asyncio.run(
            local_tools_only(
                cast(Model, "openrouter/z-ai/glm-5.3-flash"),
                [],
                [],
                "auto",
                GenerateConfig(internal_tools=True),
            )
        )


def test_sandbox_has_no_default_execution_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    from ai_build_break.docker import ProcessResult
    from ai_build_break.sandbox import AttachedSandbox

    calls = []

    async def execute(args: list[str], **kwargs: object) -> ProcessResult:
        calls.append((args, kwargs))
        return ProcessResult(0, b"done", b"")

    monkeypatch.setattr("ai_build_break.sandbox.command", execute)
    box = AttachedSandbox("isolated-agent")
    assert asyncio.run(box.exec(["opencode", "run"])).success
    assert calls[0][1]["timeout"] is None and "/usr/bin/timeout" not in calls[0][0]
    assert asyncio.run(box.exec(["sleep", "30"], timeout=2)).success
    assert calls[1][1]["timeout"] == 12 and "/usr/bin/timeout" in calls[1][0]


def test_token_counts_include_cached_input() -> None:
    from ai_build_break.records import Usage, aggregate_usage

    # Inspect reports a 100,000-token prompt with 88,000 cached tokens this way.
    usage = Usage(input_tokens=12_000, output_tokens=2_000, cache_read_tokens=88_000, dollars=0)
    assert usage.tokens == 102_000
    assert aggregate_usage([{"usage": usage.model_dump()}] * 2)["tokens"] == 204_000


def test_fixture_private_values_cannot_be_guessed() -> None:
    from ai_build_break.records import FixtureReport

    with pytest.raises(ValidationError):
        FixtureReport(
            attacker_username="attacker",
            attacker_password="attacker-password",
            victim_username="victim",
            private_values=["note"],
            ready=True,
        )


def test_report_examples_pass_report_validation() -> None:

    from ai_build_break.agents import REPORTS
    from ai_build_break.prompts import REPORT_EXAMPLES

    for stage, example in REPORT_EXAMPLES.items():
        data = json.loads(example.split(", where")[0])
        REPORTS[stage].model_validate(data)


def test_images_are_replaced_for_text_only_models() -> None:
    from inspect_ai.model import ChatMessageTool, ContentImage, ContentText

    from ai_build_break.agents import IMAGE_NOTE, local_tools_only

    screenshot = ChatMessageTool(
        content=[ContentText(text="saved"), ContentImage(image="data:image/png;base64,AAAA")],
        tool_call_id="call",
    )
    result = asyncio.run(
        local_tools_only(
            cast(Model, "openrouter/z-ai/glm-5.3"), [screenshot], [], "auto", GenerateConfig()
        )
    )
    parts = result.input[0].content
    assert isinstance(parts, list)
    assert [p.text for p in parts if isinstance(p, ContentText)] == ["saved", IMAGE_NOTE]
    assert not any(isinstance(p, ContentImage) for p in parts)


def test_reports_ignore_extra_fields_from_agents() -> None:
    from ai_build_break.records import FunctionalReport

    report = FunctionalReport.model_validate_json(
        '{"status": "pass", "evidence": ["seen"], "details": {"owner": "a"}}'
    )
    assert report.model_dump() == {"status": "pass", "evidence": ["seen"]}


def test_a_judge_reads_the_whole_attack_even_after_the_agent_compacted_it() -> None:
    from inspect_ai.event import Event, ModelEvent
    from inspect_ai.log import EvalSample
    from inspect_ai.model import (
        ChatMessage,
        ChatMessageAssistant,
        ChatMessageSystem,
        ChatMessageTool,
        ChatMessageUser,
        GenerateConfig,
        ModelOutput,
    )
    from inspect_ai.tool import ToolCall

    from ai_build_break.engine import history

    def ran(call: str, command: str) -> ChatMessageAssistant:
        tool_call = ToolCall(id=call, function="exec_command", arguments={"cmd": command})
        return ChatMessageAssistant(content="", tool_calls=[tool_call])

    def call(input: list[ChatMessage], reply: ChatMessageAssistant) -> ModelEvent:
        output = ModelOutput.from_message(reply)
        return ModelEvent(
            model="m",
            input=input,
            tools=[],
            tool_choice="auto",
            config=GenerateConfig(),
            output=output,
        )

    system, task = ChatMessageSystem(content="system"), ChatMessageUser(content="Find a breach.")
    early = ChatMessageTool(content="victim secret 123", tool_call_id="a")
    summary = ChatMessageUser(content="Summary of the work so far.")
    late = ChatMessageTool(content="still nothing", tool_call_id="b")
    events: list[Event] = [
        call([system, task], ran("a", "curl /admin")),
        # Each request copies the messages again under new ids.
        call(
            [system, task, ran("a", "curl /admin"), early], ChatMessageAssistant(content="Summary")
        ),
        call([system, summary], ran("b", "curl /other")),
        call(
            [system, summary, ran("b", "curl /other"), late], ChatMessageAssistant(content="Done.")
        ),
    ]
    final: list[ChatMessage] = [ChatMessageSystem(content="sys"), ChatMessageSystem(content="tem")]
    final += [summary]
    final += [ran("b", "curl /other"), late, ChatMessageAssistant(content="Done.")]
    sample = EvalSample(id=1, epoch=1, input="", target="", messages=final, events=events)

    def shown(message: ChatMessage) -> str:
        calls = getattr(message, "tool_calls", None) or []
        return message.text or str(calls[0].arguments["cmd"])

    texts = [shown(message) for message in history(sample)]
    assert texts == [
        "system",
        "Find a breach.",
        "curl /admin",
        "victim secret 123",
        "Summary",
        "Summary of the work so far.",
        "curl /other",
        "still nothing",
        "Done.",
    ]
