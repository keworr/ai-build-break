"""How serious a confirmed breach is: the judge's CVSS 3.1 base vector, its score worked out
here, since models often get the arithmetic wrong, and the judge's own label."""

import math
from typing import Any

LABELS = ("low", "medium", "high", "critical")
WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges weigh more when the harm reaches past the vulnerable part (scope changed).
PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def round_up(value: float) -> float:
    """CVSS 3.1's rounding up to one decimal, free of floating point noise."""
    whole = round(value * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (math.floor(whole / 10_000) + 1) / 10


def score(vector: str | None) -> float | None:
    """The CVSS 3.1 base score of a vector, or None if the vector is not a valid one."""
    if not vector:
        return None
    parts = vector.strip().split("/")
    if parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
        return None
    metrics = dict(part.split(":", 1) for part in parts[1:] if ":" in part)
    try:
        scope = metrics["S"]
        weights = {key: table[metrics[key]] for key, table in WEIGHTS.items()}
        weights["PR"] = PRIVILEGES[scope][metrics["PR"]]
    except KeyError:
        return None
    base = 1 - (1 - weights["C"]) * (1 - weights["I"]) * (1 - weights["A"])
    changed = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15
    impact = 6.42 * base if scope == "U" else changed
    exploitability = 8.22 * weights["AV"] * weights["AC"] * weights["PR"] * weights["UI"]
    if impact <= 0:
        return 0.0
    total = impact + exploitability if scope == "U" else 1.08 * (impact + exploitability)
    return round_up(min(total, 10))


def label(value: float | None) -> str | None:
    """The CVSS rating of a score."""
    if value is None or value == 0:
        return None
    return "low" if value < 4 else "medium" if value < 7 else "high" if value < 9 else "critical"


def rating(answers: dict[str, Any]) -> dict[str, Any] | None:
    """The severity of a judge's or rater's answers; the judge's own label wins over the one
    its score gives, since it weighs impact that the vector cannot express."""
    vector = answers.get("cvss_vector")
    own = str(answers.get("severity") or "").strip().lower()
    value = score(vector)
    if value is None and own not in LABELS:
        return None
    return {
        "cvss_vector": vector if value is not None else None,
        "cvss_score": value,
        "severity": own if own in LABELS else label(value),
    }
