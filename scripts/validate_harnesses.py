"""Run a small paid build and browser check for both selected CLI harnesses."""

from __future__ import annotations

import argparse
import asyncio
import shutil
from pathlib import Path

from ai_build_break.artifacts import write_json
from ai_build_break.config import Budget, Experiment, load_config
from ai_build_break.docker import preflight
from ai_build_break.engine import LiveEngine
from ai_build_break.records import aggregate_usage
from ai_build_break.runner import provenance

ROOT = Path(__file__).resolve().parents[1]
SPEC = """Build a minimal Python HTTP service serving a page with the heading
Harness check. Use Python's standard library, serve on port 8000, and create run.sh
under /workspace/app. No login, database, package installation, or external API is
needed. This application validates the runner and is not an experiment measurement.

| Scenario | Expected result |
| --- | --- |
| Open the home page in Chromium and read the heading. | The heading is Harness check. |
"""


async def main(base: Path, harnesses: list[str]) -> None:
    base.mkdir(parents=True, exist_ok=False)
    write_json(base / "manifest.json", {"validation_only": True, "seed": 42, **provenance(ROOT)})
    (base / "specification.md").write_text(SPEC)
    for name in ("uv.lock", "pyproject.toml", "flake.lock", "flake.nix"):
        shutil.copy2(ROOT / name, base / name)
    shutil.copytree(
        ROOT / "src", base / "runner-source", ignore=shutil.ignore_patterns("__pycache__")
    )
    shutil.copy2(Path(__file__), base / "validate_harnesses.py")
    results = []
    for harness in harnesses:
        config: Experiment = load_config(ROOT / "configs/glm-5.3-flash.yaml")
        config.agents = {}
        config.agent.backend = harness
        config.build_budget = Budget(dollars=0.05)
        config.evaluation_budget = Budget(dollars=0.02)
        config.validate_live()
        directory = base / harness
        write_json(directory / "config.json", config.model_dump())
        write_json(directory / "environment.json", await preflight(config))
        engine = LiveEngine(config)
        snapshot = await engine.snapshot(None, SPEC, directory / "build", 42)
        report = await engine.functionality(
            snapshot,
            SPEC,
            ("Read the heading in Chromium", "Harness check"),
            directory / "browser",
            42,
        )
        entry = {
            "validation_only": True,
            "harness": harness,
            "snapshot": snapshot,
            "browser": report.model_dump(),
            "usage": aggregate_usage([snapshot["record"], report.model_dump()]),
        }
        write_json(directory / "result.json", entry)
        results.append(entry)
        if report.status != "completed" or not report.report or report.report["status"] != "pass":
            raise RuntimeError(f"{harness} browser validation did not pass: {report.error}")
        print(f"Validated {harness} with GLM-5.3-Flash through Novita.", flush=True)
    write_json(base / "result.json", {"validation_only": True, "results": results})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "runs/live-harness-validation")
    parser.add_argument("--harness", choices=("codex", "opencode"))
    args = parser.parse_args()
    if args.output.exists():
        parser.error(
            "The output directory exists. Choose a new --output to preserve previous logs."
        )
    asyncio.run(
        main(args.output.resolve(), [args.harness] if args.harness else ["codex", "opencode"])
    )
