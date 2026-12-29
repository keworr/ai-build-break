"""Explicit model aliases, endpoint routing, and provider price snapshots."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .config import AgentConfig, Experiment, Price

CATALOG = Path(__file__).resolve().parents[2] / "configs" / "models.yaml"


def catalog() -> dict[str, Any]:
    value = yaml.safe_load(CATALOG.read_text())
    if not isinstance(value, dict) or not isinstance(value.get("models"), dict):
        raise ValueError("Invalid model catalog.")
    return value


def resolve_model(value: str) -> str:
    entry = catalog()["models"].get(value)
    return str(entry["model"]) if entry else value


def apply_model(config: Experiment, name: str, *, agent: AgentConfig | None = None) -> AgentConfig:
    model = resolve_model(name)
    entry = next((v for v in catalog()["models"].values() if v["model"] == model), None)
    if entry is None:
        if agent is not None and agent.model == model:
            return agent.model_copy(deep=True)
        raise ValueError("Choose a model from `aibb models`, or supply full settings in YAML.")
    config.prices[model] = Price.model_validate(entry["prices"])
    selected = agent.model_copy(deep=True) if agent else AgentConfig(backend=config.agent.backend)
    # Settings that the catalog gives only to the replaced model must not reach the new one.
    replaced: dict[str, Any] = next(
        (v for v in catalog()["models"].values() if v["model"] == selected.model), {}
    )
    old, new = dict(replaced.get("agent", {})), dict(entry.get("agent", {}))
    old_args, new_args = old.pop("model_args", {}), new.pop("model_args", {})
    return selected.model_copy(
        update={
            **dict.fromkeys(old),
            **new,
            "model": model,
            "model_args": {
                **{k: v for k, v in selected.model_args.items() if k not in old_args},
                **new_args,
                "provider": {
                    "only": [entry["provider"]],
                    "allow_fallbacks": False,
                    "require_parameters": entry.get("require_parameters", True),
                },
            },
        }
    )
