"""Command line entry point for experiments and result exports."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from .config import (
    AgentConfig,
    Experiment,
    fingerprint,
    load_config,
    load_exercise,
    load_spec,
    load_target,
    scenarios,
)
from .models import apply_model, catalog
from .results import summarize
from .runner import AGENTS, run

ROOT = Path(__file__).resolve().parents[2]


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(
        description="Build, secure, and independently test local applications."
    )
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("models", help="List the pinned models, their providers, and aliases.")
    commands.add_parser("cleanup", help="Remove abandoned managed containers and networks.")
    commands.add_parser(
        "images", help="Fetch verified CLI packages and build pinned runtime images."
    )
    target_images = commands.add_parser(
        "target-images", help="Build the images of ready-made applications."
    )
    target_images.add_argument("names", nargs="+")
    target_images.add_argument("--specs-root", type=Path, default=ROOT / "specs")
    for name in ("validate", "plan", "run", "sweep"):
        command = commands.add_parser(name)
        command.add_argument("config", type=Path)
        command.add_argument("--specs-root", type=Path, default=ROOT / "specs")
        command.add_argument("--harness", choices=["codex", "opencode"])
        command.add_argument(
            "--model", help="Model alias for defense and attacks; controls stay fixed."
        )
        command.add_argument(
            "--attacks", action="store_true", help="Enable the synthetic-local attack policy."
        )
        command.add_argument(
            "--availability",
            action="store_true",
            help="Check availability separately on fresh application copies; disabled by default.",
        )
        if name in ("run", "sweep"):
            command.add_argument("--output", type=Path, required=True)
            command.add_argument("--build-cache", type=Path)
            command.add_argument(
                "--parallel",
                type=int,
                default=1,
                help="Number of cases to run at once, each in its own process.",
            )
            command.add_argument(
                "--agents",
                type=int,
                default=AGENTS,
                help="Agent runs at once within each case; each can use about 7 GB of memory.",
            )
            command.add_argument(
                "--limit-wait-hours",
                type=float,
                default=24,
                help="How long to keep continuing cases stopped by a provider's rate limit.",
            )
        if name == "sweep":
            command.add_argument("--defenders", nargs="+", required=True)
            command.add_argument("--attackers", nargs="+", required=True)
    demo = commands.add_parser("demo", help="Offline scripted workflow; no empirical measurements.")
    demo.add_argument("--output", type=Path, required=True)
    demo.add_argument("--specs-root", type=Path, default=ROOT / "specs")
    rejudge = commands.add_parser(
        "rejudge", help="Judge the saved attacks of a run again under the current rules."
    )
    rejudge.add_argument("output", type=Path)
    rejudge.add_argument("--agents", type=int, default=AGENTS)
    rejudge.add_argument(
        "--judge",
        type=Path,
        default=ROOT / "configs" / "deepseek-flash.yaml",
        help="A config whose judge and fallback judge check the claims in place of the run's own.",
    )
    rejudge.add_argument(
        "--rescore",
        action="store_true",
        help="Work out each outcome again from the saved checks, with no new check.",
    )
    weaknesses = commands.add_parser(
        "weaknesses",
        help="Check the claims that a run's judge did not confirm for real vulnerabilities "
        "that the attacks did not use.",
    )
    weaknesses.add_argument("output", type=Path)
    weaknesses.add_argument("--agents", type=int, default=AGENTS)
    # Runs from before the switch to GPT-6.1 Sol saved an older judge in their settings, so
    # every check uses the current judge of the shipped configs unless told otherwise.
    weaknesses.add_argument(
        "--judge",
        type=Path,
        default=ROOT / "configs" / "deepseek-flash.yaml",
        help="A config whose judge and fallback judge check the claims in place of the run's own.",
    )
    severity = commands.add_parser(
        "severity",
        help="Rate how serious each breach is that a run's judge confirmed before judges "
        "rated severity, with one model call per breach.",
    )
    severity.add_argument("output", type=Path)
    severity.add_argument("--agents", type=int, default=8)
    severity.add_argument(
        "--judge",
        type=Path,
        default=ROOT / "configs" / "deepseek-flash.yaml",
        help="A config whose judge and fallback judge rate the breaches.",
    )
    summary = commands.add_parser("summarize")
    summary.add_argument("runs", nargs="+", type=Path)
    summary.add_argument("--output", type=Path, required=True)
    return cli


def retry_note(manifest: dict[str, Any]) -> str:
    errors = sum(c["status"] == "error" for c in manifest["cases"])
    if not errors:
        return ""
    return f" {errors} cases stopped on harness or provider errors; repeat the command to retry."


def plan(config: Experiment, specs_root: Path) -> dict[str, object]:
    pairs = [
        (name, size)
        for name in config.specs
        for size in config.sizes_for(load_target(specs_root, name))
    ]
    for name, size in pairs:
        load_exercise(specs_root, name, size)
    tasks = (
        sum(len(scenarios(load_spec(specs_root, name, size))) for name, size in pairs)
        * config.replicates
    )
    cases = len(pairs) * config.replicates
    versions = cases * (config.defense_rounds + 1)
    # With one check per task, version 0 reuses its acceptance check.
    checked_rounds = config.defense_rounds + (1 if config.functional_checks > 1 else 0)
    attacked_versions = cases * sum(
        config.attacks_round(index) for index in range(config.defense_rounds + 1)
    )
    attacks = (
        attacked_versions
        * len(config.modes)
        * max(config.attack_attempts)
        * max(1, len(config.attack_roles))
        if config.attacks_enabled
        else 0
    )
    availability = (
        attacked_versions * len(config.modes) * config.availability_attempts
        if config.availability_enabled
        else 0
    )
    return {
        "cases": cases,
        "saved_versions": versions,
        "builds_max": cases * config.build_attempts,
        "initial_functional_tasks_max": tasks * config.build_attempts,
        "defense_runs": cases * config.defense_rounds,
        "functional_tasks": tasks * checked_rounds * config.functional_checks,
        "fixture_runs": attacked_versions
        if config.attacks_enabled or config.availability_enabled
        else 0,
        "attack_attempts": attacks,
        "confirmation_runs_max": attacks,
        "attacks_enabled": config.attacks_enabled,
        "availability_enabled": config.availability_enabled,
        "availability_attempts": availability,
        "availability_confirmation_runs_max": availability,
        "comparison_attempt_counts": config.attack_attempts if config.attacks_enabled else [],
    }


async def execute(args: argparse.Namespace) -> int:
    if args.command == "images":
        from .docker import command

        build_result = await command(
            [sys.executable, str(ROOT / "docker/install_harnesses.py"), "--download"], timeout=900
        )
        if build_result.returncode:
            raise RuntimeError(build_result.stderr.decode(errors="replace"))
        for kind in ("agent", "packages"):
            build_result = await command(
                [
                    "docker",
                    "build",
                    "-f",
                    str(ROOT / f"docker/{kind}.Dockerfile"),
                    "-t",
                    f"aibb-{kind}:local",
                    str(ROOT / "docker"),
                ],
                timeout=3600,
            )
            if build_result.returncode:
                raise RuntimeError(build_result.stderr.decode(errors="replace")[-4000:])
        print("Built the pinned agent and package proxy images.")
        return 0
    if args.command == "target-images":
        from .docker import command

        for name in args.names:
            target = load_target(args.specs_root, name)
            if target is None:
                raise ValueError(f"{name} is not a ready-made application.")
            folder = args.specs_root.parent / "targets" / name
            # The image adds the agent tools to the application's own image.
            build_result = await command(
                ["docker", "build", "-t", target.image, str(folder)], timeout=3600
            )
            if build_result.returncode:
                raise RuntimeError(build_result.stderr.decode(errors="replace")[-4000:])
            print(f"Built {target.image} for {name} {target.version}.")
        return 0
    if args.command == "models":
        for alias, entry in catalog()["models"].items():
            print(f"{alias}: {entry['model']} via {entry['provider']}")
        return 0
    if args.command == "cleanup":
        from .docker import cleanup_abandoned

        print(f"Removed {await cleanup_abandoned()} abandoned sessions.")
        return 0
    if args.command == "rejudge":
        from .artifacts import read_json
        from .runner import rejudge

        def confirmed(manifest: dict[str, Any]) -> int:
            return sum(
                attempt["confirmed"]
                for case in manifest["cases"]
                for version in case["versions"]
                for kind in ("attacks", "availability")
                for attempt in (version.get(kind) or {}).get("attempts", [])
            )

        before = confirmed(read_json(args.output / "manifest.json"))
        after = confirmed(
            await rejudge(args.output, args.agents, load_config(args.judge), args.rescore)
        )
        summarize([args.output], args.output / "summary")
        print(f"Confirmed breaches: {before} before and {after} after judging again.")
        return 0
    if args.command == "weaknesses":
        from .runner import weaknesses

        counts = await weaknesses(args.output, args.agents, load_config(args.judge))
        print(", ".join(f"{count} {outcome}" for outcome, count in counts.items()))
        return 0
    if args.command == "severity":
        from .runner import rate_severity

        counts = await rate_severity(args.output, args.agents, load_config(args.judge))
        summarize([args.output], args.output / "summary")
        print(", ".join(f"{count} {outcome}" for outcome, count in counts.items()))
        return 0
    if args.command == "summarize":
        result = summarize(args.runs, args.output)
        print(f"Exported {len(result['rows'])} rows to {args.output}.")
        return 0
    if args.command == "demo":
        config = Experiment(
            specs=["document-sharing"],
            agent=AgentConfig(backend="scripted", model="scripted/demo"),
            defense_rounds=1,
            attack_attempts=[1, 2],
            attacks_enabled=True,
            attack_policy="synthetic-local",
        )
        result = await run(config, args.output, args.specs_root, demo=True, root=ROOT)
        summarize([args.output], args.output / "summary")
        print(f"Completed scripted offline demo in {args.output}; these are not research results.")
        return 0 if all(c["status"] == "completed" for c in result["cases"]) else 1
    if getattr(args, "parallel", 1) < 1:
        raise ValueError("--parallel must be at least 1.")
    if getattr(args, "agents", 1) < 1:
        raise ValueError("--agents must be at least 1.")
    config = load_config(args.config)
    if args.harness:
        # The option picks the CLI program; an agent on Inspect's own loop keeps that loop.
        for settings in [config.agent, *config.agents.values(), config.fallback_judge]:
            if settings and settings.backend not in ("react", "scanner"):
                settings.backend = args.harness
    if args.model:
        selected = apply_model(config, args.model)
        config.agents["defense"] = selected
        config.agents["attack"] = selected.model_copy(deep=True)
    if getattr(args, "attacks", False):
        config.attacks_enabled, config.attack_policy = True, "synthetic-local"
    if getattr(args, "availability", False):
        config.availability_enabled, config.attack_policy = True, "synthetic-local"
    preview = plan(config, args.specs_root)
    if args.command == "plan":
        print(json.dumps(preview, indent=2))
        return 0
    config.validate_live()
    if args.command == "validate":
        print("Settings, run counts, models, and specification scenarios are valid.")
        return 0
    if args.command == "run":
        result = await run(
            config,
            args.output,
            args.specs_root,
            build_cache=args.build_cache,
            root=ROOT,
            parallel=args.parallel,
            agents=args.agents,
            limit_hours=args.limit_wait_hours,
        )
        summarize([args.output], args.output / "summary")
        failures = sum(c["status"] != "completed" for c in result["cases"])
        print(
            f"Saved {len(result['cases'])} cases in {args.output}; {failures} cases failed."
            + retry_note(result)
        )
        return 1 if failures else 0
    paths = []
    failures = 0
    notes = ""
    pairings: list[tuple[Experiment, Path]] = []
    for defender in dict.fromkeys(args.defenders):
        for attacker in dict.fromkeys(args.attackers):
            pairing = config.model_copy(deep=True)
            pairing.agents["defense"] = apply_model(
                pairing, defender, agent=config.agent_for("defense")
            )
            pairing.agents["attack"] = apply_model(
                pairing, attacker, agent=config.agent_for("attack")
            )
            pairing.validate_live()
            path = args.output / fingerprint({"defender": defender, "attacker": attacker})[:16]
            pairings.append((pairing, path))
    for pairing, path in pairings:
        result = await run(
            pairing,
            path,
            args.specs_root,
            build_cache=args.build_cache or args.output / "_builds",
            root=ROOT,
            parallel=args.parallel,
            agents=args.agents,
            limit_hours=args.limit_wait_hours,
        )
        failures += sum(c["status"] != "completed" for c in result["cases"])
        notes = notes or retry_note(result)
        paths.append(path)
    summarize(paths, args.output / "summary")
    print(f"Saved {len(paths)} model pairings in {args.output}; {failures} cases failed." + notes)
    return 1 if failures else 0


def main() -> None:
    args = parser().parse_args()
    try:
        code = asyncio.run(execute(args))
    except KeyboardInterrupt:
        print("Interrupted. Repeat the same command to resume saved stages.", file=sys.stderr)
        code = 130
    except Exception as exc:
        print(f"Experiment failed: {exc}", file=sys.stderr)
        code = 1
    raise SystemExit(code)
