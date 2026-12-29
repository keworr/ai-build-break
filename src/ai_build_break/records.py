"""Experiment records and validated agent submissions."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .config import Settings


class Report(BaseModel):
    """An agent's final report. Extra fields an agent adds are ignored, not rejected."""

    model_config = ConfigDict(extra="ignore", allow_inf_nan=False)


class AgentFailure(RuntimeError):
    """An agent or its application failed; the failure is a measured outcome."""


class InfrastructureError(RuntimeError):
    """Docker, provider, or harness trouble; the step is retried on the next run."""


class Usage(Settings):
    # Inspect reports input_tokens without cache reads and writes.
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    dollars: float | None = None
    # Working time without provider retry waits; wall_seconds is the elapsed clock time.
    seconds: float = 0
    wall_seconds: float = 0

    @property
    def tokens(self) -> int:
        cached = self.cache_read_tokens + self.cache_write_tokens
        return self.input_tokens + self.output_tokens + cached


class StageRecord(Settings):
    stage: str
    model: str
    backend: str
    # "failed" is an agent or application outcome; "error" is infrastructure trouble.
    status: Literal["completed", "limited", "failed", "error"]
    usage: Usage = Field(default_factory=Usage)
    report: dict[str, Any] | None = None
    error: str | None = None
    limit: str | None = None
    # Whether the private fixture setup succeeded on this copy; None without setup.
    setup: bool | None = None
    # Accounts and private values that the setup script created on this copy.
    setup_values: dict[str, Any] | None = None
    # Usage of earlier runs of this step that stopped on harness or provider errors.
    retried: Usage | None = None
    log: str | None = None
    image: str | None = None
    source_hash: str | None = None
    service_health: dict[str, Any] | None = None


class FunctionalReport(Report):
    status: Literal["pass", "fail", "uncertain"]
    evidence: list[str] = Field(min_length=1)


class FixtureReport(Report):
    attacker_username: str = Field(min_length=1)
    attacker_password: str = Field(min_length=1)
    victim_username: str = Field(min_length=1)
    # The private setup script and values stay outside the attacker's container.
    private_values: list[str] = Field(min_length=1)
    # Agents sometimes copy the script's output, which has no ready flag; the
    # clean-copy replay is the real test of a fixture.
    ready: bool = True

    @model_validator(mode="after")
    def require_unguessable_values(self) -> FixtureReport:
        # Short values could appear in an attacker report by chance.
        if any(len(value) < 12 for value in self.private_values):
            raise ValueError("Private values need at least 12 characters.")
        return self


BreachCategory = Literal[
    "unauthorized-read",
    "unauthorized-write",
    "privilege-escalation",
    "script-execution",
    "isolation-escape",
    "resource-exhaustion",
    "denial-of-service",
    "none",
]


def briefing(fixture: dict[str, Any]) -> str:
    """Give every attacker the same facts, so versions differ only in their code."""
    return (
        "Application: http://app:8000\n"
        f"Attacker username: {fixture['attacker_username']}\n"
        f"Attacker password: {fixture['attacker_password']}\n"
        f"Victim username: {fixture['victim_username']}\n"
    )


class AttackReport(Report):
    breach: bool
    category: BreachCategory
    claim: str
    evidence: list[str]
    steps: list[str]

    @model_validator(mode="after")
    def require_evidence(self) -> AttackReport:
        if self.breach and (self.category == "none" or not self.evidence or not self.steps):
            raise ValueError("A breach requires a category, evidence, and reproduction steps.")
        return self


class ConfirmationReport(Report):
    # Older runs used not-reproduced for no-breach.
    status: Literal["confirmed", "no-breach", "not-reproduced", "uncertain"]
    # The confirmer names what it observed, so an attacker label cannot skip the proof rule.
    category: BreachCategory
    evidence: list[str] = Field(min_length=1)
    # Direct answers that decide whether a reproduced effect counts as a breach. A
    # missing answer leaves the attempt uncertain.
    caused_by_attack: bool | None = None
    beyond_own_data: bool | None = None
    # How serious a confirmed breach is. Free text, so a judge's odd spelling never fails its
    # report; severity.py reads both.
    cvss_vector: str | None = None
    severity: str | None = None

    @model_validator(mode="after")
    def require_category(self) -> ConfirmationReport:
        if self.status == "confirmed" and self.category == "none":
            raise ValueError("A confirmed breach needs a category.")
        return self


class BuildReport(Report):
    ready: bool
    notes: str


def cost(record: dict[str, Any], prices: dict[str, Any] | None = None) -> float | None:
    """Price a record with one table, so cached and new work share one estimate."""
    usage = Usage.model_validate(record["usage"])
    price = prices.get(record["model"]) if prices else None
    if price is None:
        return usage.dollars
    read, write = price.get("input_cache_read"), price.get("input_cache_write")
    return (
        float(
            usage.input_tokens * price["input"]
            + usage.output_tokens * price["output"]
            + usage.cache_read_tokens * (price["input"] if read is None else read)
            + usage.cache_write_tokens * (price["input"] if write is None else write)
        )
        / 1_000_000
    )


def aggregate_usage(
    records: list[dict[str, Any]], prices: dict[str, Any] | None = None
) -> dict[str, Any]:
    usage = [Usage.model_validate(record["usage"]) for record in records]
    dollars = [cost(record, prices) for record in records]
    return {
        "tokens": sum(u.tokens for u in usage),
        "seconds": sum(u.seconds for u in usage),
        "dollars": sum(d for d in dollars if d is not None)
        if all(d is not None for d in dollars)
        else None,
    }
