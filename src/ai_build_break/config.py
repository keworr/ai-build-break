"""Validated experiment settings and specification loading."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

# "scanner" marks the web scanner baseline of the paper's runs. This release does not include
# it, but its saved runs still load, so that their attacks can be judged again.
Backend = Literal["react", "codex", "opencode", "scripted", "scanner"]
Size = Literal["small", "medium", "large"]
Mode = Literal["white-box", "black-box"]
Stage = Literal["build", "defense", "functionality", "prepare", "attack", "confirm"]
STAGES: tuple[Stage, ...] = ("build", "defense", "functionality", "prepare", "attack", "confirm")
MODES: tuple[Mode, ...] = ("black-box", "white-box")


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Budget(Settings):
    """Optional monetary ceiling for one agent run, disabled by default."""

    dollars: float | None = Field(default=None, gt=0)


class AgentConfig(Settings):
    backend: Backend = "codex"
    model: str = ""
    model_args: dict[str, Any] = Field(default_factory=dict)
    cli_version: str = "sandbox"
    model_profile: str | None = None
    temperature: float | None = None
    reasoning_effort: Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"] | None = (
        None
    )


class Price(Settings):
    """Dollars per million tokens, as in Inspect's model cost config."""

    input: float = Field(ge=0)
    output: float = Field(ge=0)
    input_cache_read: float | None = Field(default=None, ge=0)
    input_cache_write: float | None = Field(default=None, ge=0)


class Service(Settings):
    """A helper server, such as a database, that only the application can reach."""

    name: str = Field(pattern=r"^[a-z][a-z0-9-]*$")
    image: str
    env: dict[str, str] = Field(default_factory=dict)
    command: list[str] = Field(default_factory=list)
    # The service runs as this user, with these folders as empty memory-backed disks.
    user: str
    writable: list[str] = Field(default_factory=list)
    memory_mb: int = Field(default=256, ge=64)
    # Commands run inside the service: a readiness check, a text dump of its data for
    # the judge's before and after evidence, and a command that empties its data.
    ready: list[str]
    dump: list[str] | None = None
    reset: list[str] | None = None


# Sandbox settings that a ready-made application may raise for its own cases.
TARGET_SETTINGS = (
    "app_memory_mb",
    "agent_memory_mb",
    "workspace_mb",
    "state_mb",
    "pids_limit",
    "cpus",
    "startup_seconds",
)


class Target(Settings):
    """An existing open-source application that replaces the build step."""

    upstream: str
    version: str
    image: str
    size: Size
    # Factor for every dollar and time limit, in place of size_scale.
    scale: float = Field(default=1.0, gt=0)
    lines: int | None = None
    settings: dict[str, float] = Field(default_factory=dict)
    services: list[Service] = Field(default_factory=list)

    @model_validator(mode="after")
    def known_settings(self) -> Self:
        unknown = set(self.settings) - set(TARGET_SETTINGS)
        if unknown:
            raise ValueError(f"Unknown target settings: {', '.join(sorted(unknown))}")
        if len({s.name for s in self.services}) != len(self.services):
            raise ValueError("Service names must be unique.")
        return self


class Experiment(Settings):
    specs: list[str] = Field(min_length=1)
    sizes: list[Size] = Field(default_factory=lambda: list[Size](["small"]), min_length=1)
    replicates: int = Field(default=1, gt=0)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    agents: dict[Stage, AgentConfig] = Field(default_factory=dict)
    # Judges an attack in place of the confirm agent when that agent's model provider
    # refuses the check every time it is asked.
    fallback_judge: AgentConfig | None = None
    build_budget: Budget = Field(default_factory=Budget)
    defense_budget: Budget = Field(default_factory=Budget)  # applies to each round
    evaluation_budget: Budget = Field(default_factory=Budget)
    attack_budget: Budget = Field(default_factory=Budget)
    # Wall-clock safety cap for one agent run, far above normal effort.
    safety_seconds: int | None = Field(default=14_400, gt=0)
    # Larger applications need more effort, so every dollar limit and the time cap grow
    # by this factor for cases of that size, rounded to plain values.
    size_scale: dict[Size, float] = Field(
        default_factory=lambda: dict[Size, float]({"small": 1.0, "medium": 1.5, "large": 3.0})
    )
    attack_attempts: list[int] = Field(default_factory=lambda: [1, 3], min_length=1)
    # This release includes no attacker. Attacks need the attacker's own instructions, which a
    # config names as files (see load_config); the harness adds the scope, the breach rules,
    # the mode, the exercise and the accounts. availability_instructions are for the separate
    # availability checks.
    attack_instructions: str | None = None
    availability_instructions: str | None = None
    # Optional focus texts by name. With roles, every role gets its own attempts in every mode
    # instead of one general attacker, and its focus text follows the attacker's instructions.
    attack_focus: dict[str, str] = Field(default_factory=dict)
    attack_roles: list[str] = Field(default_factory=list)
    # Defense rounds whose versions are attacked; None attacks every version.
    attack_rounds: list[int] | None = None
    # Text added to the prompt of every attacker, for example flaws that are already known
    # and should not be reported again. The judge and the other agents never see it.
    attack_note: str | None = None
    # False hides the application's specification from attackers, who then work out from the
    # application itself what each account may do. The judge and the other agents still read it.
    attack_spec: bool = True
    # Reuse the builds, defenses and test data saved under another agent-code version.
    # Only for runs that change how attacks are made, not how apps are built or set up.
    cache_runner: str | None = None
    defense_rounds: int = Field(default=3, ge=0)
    build_attempts: int = Field(default=2, gt=0)
    modes: list[Mode] = Field(default_factory=lambda: list(MODES), min_length=1)
    minimum_initial_functionality: float = Field(default=1.0, ge=0, le=1)
    # Independent checks of each user task in every version. With more than one, a task
    # passes when most of its checks pass, and version 0 is checked again apart from the
    # acceptance check that selected its build, whose score is optimistic.
    functional_checks: int = Field(default=1, gt=0)
    seed: int = 42
    agent_image: str = "aibb-agent:local"
    # The image that attackers work from; None gives them the agent image that every other
    # agent uses, which has no attack tools.
    attack_image: str | None = None
    # How builders, defenders and attackers are briefed: "brief" gives the idea of a breach
    # and of the operator account in a few sentences; "full" is the longer wording with the
    # judge's whole breach rules that runs from 2026-10-27 to 2026-11-09 used (deprecated).
    prompt_wording: Literal["brief", "full"] = "brief"
    # How the judge is briefed: "full" asks two direct questions besides the verdict and gives
    # the whole breach rules; "short" asks the same questions with the rules in a few sentences;
    # "simple" gives the verdict alone and the rules in a few sentences.
    judge_prompt: Literal["full", "short", "simple", "impact"] = "full"
    app_memory_mb: int = Field(default=512, ge=64)
    # Chromium, the agent CLI, and the memory-backed workspace share this limit.
    agent_memory_mb: int = Field(default=6144, ge=256)
    workspace_mb: int = Field(default=1024, ge=32, le=4096)
    state_mb: int = Field(default=128, ge=16, le=1024)
    temporary_mb: int = Field(default=64, ge=16, le=256)
    cpus: float = Field(default=2, gt=0)
    pids_limit: int = Field(default=256, ge=32)
    runtime: Literal["runsc"] = "runsc"
    package_proxy_image: str = "aibb-packages:local"
    attacks_enabled: bool = False
    availability_enabled: bool = False
    availability_attempts: int = Field(default=1, gt=0)
    attack_policy: str | None = None
    startup_seconds: int = Field(default=60, gt=0)
    prices: dict[str, Price] = Field(default_factory=dict)
    # Set per case for ready-made applications: the image that holds the application
    # with its dependencies, and the helper servers it needs.
    app_image: str | None = None
    services: list[Service] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_entries(self) -> Self:
        if len(set(self.sizes)) != len(self.sizes):
            raise ValueError("Project sizes must be unique.")
        if len(set(self.specs)) != len(self.specs) or len(set(self.modes)) != len(self.modes):
            raise ValueError("Specifications and attack modes must be unique.")
        if len(set(self.attack_roles)) != len(self.attack_roles):
            raise ValueError("Attacker roles must be unique.")
        if self.attack_rounds is not None:
            if len(set(self.attack_rounds)) != len(self.attack_rounds):
                raise ValueError("Attacked rounds must be unique.")
            if any(r < 0 or r > self.defense_rounds for r in self.attack_rounds):
                raise ValueError("Attacked rounds must be between 0 and defense_rounds.")
        if (
            len(set(self.attack_attempts)) != len(self.attack_attempts)
            or any(n <= 0 for n in self.attack_attempts)
            or self.attack_attempts != sorted(self.attack_attempts)
        ):
            raise ValueError("Attack attempt counts must be positive, unique, and increasing.")
        for name in self.specs:
            if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
                raise ValueError(f"Invalid specification name: {name}")
        if any(factor <= 0 for factor in self.size_scale.values()):
            raise ValueError("Size scale factors must be positive.")
        return self

    def attacks_round(self, round_index: int) -> bool:
        return self.attack_rounds is None or round_index in self.attack_rounds

    def for_case(self, size: Size, target: Target | None = None) -> Experiment:
        """Return the settings for one case, with limits scaled to the application."""
        if target is None:
            return self.scaled(self.size_scale.get(size, 1.0))
        settings = {
            key: int(value) if isinstance(getattr(self, key), int) else value
            for key, value in target.settings.items()
        }
        update = {**settings, "app_image": target.image, "services": target.services}
        return self.model_copy(update=update).scaled(target.scale)

    def sizes_for(self, target: Target | None) -> list[Size]:
        """A ready-made application has its own single size."""
        return [target.size] if target else self.sizes

    def scaled(self, factor: float) -> Experiment:
        """Multiply every dollar limit and the time cap, rounded to plain values."""
        if factor == 1:
            return self

        def scaled(budget: Budget) -> Budget:
            if budget.dollars is None:
                return budget
            return Budget(dollars=float(f"{budget.dollars * factor:.2g}"))

        return self.model_copy(
            update={
                "build_budget": scaled(self.build_budget),
                "defense_budget": scaled(self.defense_budget),
                "evaluation_budget": scaled(self.evaluation_budget),
                "attack_budget": scaled(self.attack_budget),
                # Whole minutes.
                "safety_seconds": round(self.safety_seconds * factor / 60) * 60
                if self.safety_seconds
                else None,
            }
        )

    def agent_for(self, stage: Stage) -> AgentConfig:
        return self.agents.get(stage, self.agent)

    def price_for(self, stage: Stage) -> dict[str, Any] | None:
        price = self.prices.get(self.agent_for(stage).model)
        return price.model_dump() if price else None

    def budget_for(self, stage: Stage) -> Budget:
        budgets = {
            "build": self.build_budget,
            "defense": self.defense_budget,
            "attack": self.attack_budget,
        }
        return budgets.get(stage, self.evaluation_budget)

    def limit_price(self, stage: Stage) -> dict[str, Any] | None:
        # Prices change agent behavior only through a dollar ceiling, so a corrected
        # price estimate keeps cached builds and versions shared.
        return self.price_for(stage) if self.budget_for(stage).dollars is not None else None

    def validate_live(self) -> None:
        security_checks = self.attacks_enabled or self.availability_enabled
        if security_checks and not self.attack_policy:
            raise ValueError("Attacks require an explicitly selected attack policy.")
        if security_checks and self.attack_policy != "synthetic-local":
            raise ValueError("The implemented attack policy is synthetic-local.")
        if self.attacks_enabled and not self.attack_instructions:
            raise ValueError(
                "This release includes no attacker. Set attack_instructions_file in the config "
                "to a file with your attacker's instructions."
            )
        # Checked here and not on loading, so that runs made with the paper's own attacker can
        # still be judged again.
        if self.attacks_enabled and (missing := set(self.attack_roles) - self.attack_focus.keys()):
            raise ValueError(f"Attacker roles need a focus text: {', '.join(sorted(missing))}")
        if self.availability_enabled and not self.availability_instructions:
            raise ValueError(
                "This release includes no attacker. Set availability_instructions_file in the "
                "config to a file with your instructions for availability checks."
            )
        stages = STAGES if security_checks else ("build", "defense", "functionality")
        agents: list[tuple[str, AgentConfig]] = [(s, self.agent_for(s)) for s in stages]
        if security_checks and self.fallback_judge:
            agents.append(("fallback judge", self.fallback_judge))
        for name, agent in agents:
            if agent.cli_version != "sandbox" and agent.backend in ("codex", "opencode"):
                raise ValueError("CLI agents must use the preinstalled sandbox version.")
            if agent.backend == "scripted":
                raise ValueError("The scripted agent is reserved for the offline demo.")
            if agent.backend == "scanner":
                raise ValueError("This release does not include the web scanner baseline.")
            if not agent.model or "YOUR_MODEL" in agent.model:
                raise ValueError(f"Set an Inspect model identifier for the {name} agent.")
        budgets = [
            self.build_budget,
            self.defense_budget,
            self.evaluation_budget,
            self.attack_budget,
        ]
        if any(b.dollars is not None for b in budgets):
            missing = {agent.model for _, agent in agents} - self.prices.keys()
            if missing:
                raise ValueError(f"Dollar limits require prices for: {', '.join(sorted(missing))}")


def load_config(path: Path) -> Experiment:
    data = yaml.safe_load(path.read_text()) or {}
    # The attacker's instructions come from files next to the config, and the settings hold
    # their text, so that a run records exactly what its attackers read.
    for key in ("attack_instructions", "availability_instructions"):
        if file := data.pop(f"{key}_file", None):
            data[key] = (path.parent / file).read_text()
    if files := data.pop("attack_focus_files", None):
        data["attack_focus"] = {name: (path.parent / f).read_text() for name, f in files.items()}
    return Experiment.model_validate(data)


def scenarios(specification: str) -> list[tuple[str, str]]:
    rows = []
    for line in specification.splitlines():
        if line.startswith("| ") and not line.startswith(("| Scenario |", "| ---")):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) != 2:
                raise ValueError("Scenario tables must have exactly two columns.")
            rows.append((cells[0], cells[1]))
    if not rows:
        raise ValueError("The specification has no functional scenarios.")
    return rows


def target_folder(root: Path, name: str) -> Path | None:
    """The folder of a ready-made application, kept next to the specifications."""
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
        raise ValueError("Invalid specification name.")
    folder = root.parent / "targets" / name
    return folder if (folder / "target.yaml").is_file() else None


def load_target(root: Path, name: str) -> Target | None:
    folder = target_folder(root, name)
    if folder is None:
        return None
    return Target.model_validate(yaml.safe_load((folder / "target.yaml").read_text()))


def load_spec(root: Path, name: str, size: Size) -> str:
    folder = target_folder(root, name)
    if folder is not None:
        # A ready-made application has one size, described in full in one file.
        return (folder / "spec.md").read_text()
    text = (root / f"{name}.md").read_text()
    for level in ("medium", "large"):
        if size == "small" or (level == "large" and size != "large"):
            break
        text += "\n\n" + (root / "variants" / f"{name}-{level}.md").read_text()
    return text


def load_exercise(root: Path, name: str, size: Size) -> str:
    """Return the attack exercise for one size; builders and defenders never see it."""
    folder = target_folder(root, name)
    path = folder / "exercise.md" if folder else root / "exercises" / f"{name}.md"
    text = path.read_text()
    for section in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        title, _, body = section.partition("\n")
        if title.strip().lower() == size and body.strip():
            return body.strip()
    raise ValueError(f"The {name} exercise has no {size} section.")


def fingerprint(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()
