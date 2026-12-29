from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
import yaml

from ai_build_break import cli
from ai_build_break.config import Budget, Experiment, load_config
from ai_build_break.models import catalog


def test_sweep_selects_provider_and_prices_without_changing_stage_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = load_config(cli.ROOT / "configs/glm-5.3-flash.yaml")
    settings.specs = ["document-sharing"]
    settings.build_budget = Budget(dollars=1)
    settings.attack_instructions = "Test the application."
    settings.agents["defense"] = settings.agent.model_copy(
        update={"backend": "opencode", "temperature": 0.2, "reasoning_effort": "high"}
    )
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.safe_dump(settings.model_dump()))
    pairings: list[Experiment] = []

    async def capture(config: Experiment, *args: Any, **kwargs: Any) -> dict[str, Any]:
        pairings.append(config)
        return {"cases": []}

    monkeypatch.setattr(cli, "run", capture)
    monkeypatch.setattr(cli, "summarize", lambda *args: {})
    args = cli.parser().parse_args(
        [
            "sweep",
            str(config_path),
            "--attacks",
            "--defenders",
            "deepseek-flash",
            "glm-5.3-flash",
            "--attackers",
            "deepseek-flash",
            "glm-5.3-flash",
            "--output",
            str(tmp_path / "out"),
        ]
    )
    assert asyncio.run(cli.execute(args)) == 0
    assert len(pairings) == 4
    entries = {entry["model"]: entry for entry in catalog()["models"].values()}
    for pairing in pairings:
        for stage in ("defense", "attack"):
            agent = pairing.agent_for(stage)
            assert agent.model_args["provider"] == {
                "only": [entries[agent.model]["provider"]],
                "allow_fallbacks": False,
                "require_parameters": True,
            }
            assert (
                pairing.prices[agent.model].model_dump(exclude_none=True)
                == entries[agent.model]["prices"]
            )
        defender = pairing.agent_for("defense")
        assert (defender.backend, defender.temperature, defender.reasoning_effort) == (
            "opencode",
            0.2,
            "high",
        )
        assert pairing.agent_for("build") == settings.agent_for("build")
        assert pairing.agent_for("confirm") == settings.agent_for("confirm")
    assert "openrouter/deepseek/deepseek-v4.1-flash-1017" not in settings.prices


def test_harness_option_keeps_the_judge_on_inspects_own_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    planned: list[Experiment] = []

    def capture(config: Experiment, specs_root: Path) -> dict[str, Any]:
        planned.append(config)
        return {}

    monkeypatch.setattr(cli, "plan", capture)
    path = cli.ROOT / "configs/glm-5.3-flash.yaml"
    args = cli.parser().parse_args(["plan", str(path), "--harness", "opencode"])
    assert asyncio.run(cli.execute(args)) == 0
    config = planned[0]
    assert config.agent_for("confirm").backend == "react"
    assert config.agent_for("build").backend == "opencode"
    assert config.fallback_judge is not None
    assert config.fallback_judge.backend == "opencode"
