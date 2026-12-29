"""Export functionality, independently confirmed breaches, and measured effort."""

from __future__ import annotations

import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from .artifacts import attempt_directory, read_json, write_json
from .config import fingerprint
from .records import aggregate_usage


def wilson(successes: int, trials: int) -> tuple[float | None, float | None]:
    if not trials:
        return None, None
    z = 1.959963984540054
    rate = successes / trials
    denominator = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / denominator
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials**2)) / denominator
    return (
        0.0 if successes == 0 else max(0, center - radius),
        1.0 if successes == trials else min(1, center + radius),
    )


def effort_ratios(defense: dict[str, Any], attack: dict[str, Any]) -> dict[str, float | None]:
    return {
        f"defense_to_attack_{unit}_ratio": defense[unit] / attack[unit]
        if defense[unit] is not None and attack[unit] is not None and attack[unit] > 0
        else None
        for unit in ("tokens", "seconds", "dollars")
    }


def discarded(records: list[dict[str, Any]], prices: dict[str, Any]) -> dict[str, Any]:
    """Usage of runs that stopped on harness or provider errors and were repeated."""
    return aggregate_usage(
        [{"model": r["model"], "usage": r["retried"]} for r in records if r.get("retried")],
        prices,
    )


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="") as stream:
        if rows:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def load_reviews(path: Path) -> dict[str, dict[str, Any]]:
    """Read review verdicts that correct the automatic judgment of single attempts.

    Each line of reviews.jsonl names an attempt by its path in the run, such as
    online-store-small-rep-000/version-001/attacks/white-box/attempt-002, and gives an
    outcome of breach, no-breach, or untested with a reason.
    """
    file = path / "reviews.jsonl"
    if not path.is_dir() or not file.exists():
        return {}
    reviews = {}
    for line in file.read_text().splitlines():
        if line.strip():
            review = json.loads(line)
            if review["outcome"] not in ("breach", "no-breach", "untested"):
                raise ValueError(f"Unknown review outcome: {review['outcome']}")
            reviews[review["attempt"]] = review
    return reviews


def reviewed(attempt: dict[str, Any], review: dict[str, Any] | None) -> dict[str, Any]:
    """Apply a review verdict and keep the automatic outcome next to it."""
    if review is None:
        return attempt
    outcome = review["outcome"]
    return {
        **attempt,
        "judged_outcome": attempt["outcome"],
        "review_reason": review.get("reason"),
        "outcome": "uncertain" if outcome == "untested" else outcome,
        "confirmed": outcome == "breach",
        "skipped": outcome == "untested",
    }


def summarize(paths: list[Path], output: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    attempt_rows: list[dict[str, Any]] = []
    availability_rows: list[dict[str, Any]] = []
    availability_attempt_rows: list[dict[str, Any]] = []
    failed_cases = []
    # The same run may be passed twice, as its folder or its manifest. Two copies of one run
    # whose results differ, such as a copy kept before a rejudge, are refused, since which
    # one would count is otherwise silent.
    seen: dict[str, tuple[Path, str]] = {}
    for path in paths:
        folder = path if path.is_dir() else path.parent
        manifest = read_json(folder / "manifest.json" if path.is_dir() else path)
        reviews = load_reviews(folder)
        state = json.dumps([manifest, reviews], sort_keys=True)
        if manifest["identity"] in seen:
            first, first_state = seen[manifest["identity"]]
            if state != first_state:
                raise ValueError(
                    f"{first} and {path} hold the same run with different results; pass one."
                )
            continue
        seen[manifest["identity"]] = (path, state)
        config = manifest["config"]
        # One price table for every record, including work reused from the shared cache.
        prices = config.get("prices") or {}
        defender = config["agents"].get("defense", config["agent"])["model"]
        attacker = config["agents"].get("attack", config["agent"])["model"]
        for case in manifest["cases"]:
            chain = case.get("snapshots", case["versions"])
            initial: dict[str, Any] = next((v["snapshot"] for v in chain if v["round"] == 0), {})
            build_records = initial.get("build_records", [initial["record"]] if initial else [])
            unknown_usage = dict.fromkeys(("tokens", "seconds", "dollars"))
            build_usage = aggregate_usage(build_records, prices) if initial else unknown_usage
            if case["status"] != "completed":
                failed_cases.append(
                    {
                        "run": manifest["identity"],
                        "demo": manifest["demo"],
                        "case": case["id"],
                        "status": case["status"],
                        "error": case.get("error"),
                        "build_id": case.get("build_id"),
                    }
                )
            # A defense that breaks a user task is not a defense; the starting version's score
            # is the bar, so a version counts as keeping its features only if it does not drop.
            start_score = next(
                (v["functionality"]["score"] for v in case["versions"] if v["round"] == 0), None
            )
            for version, assessment in (
                (version, assessment)
                for version in case["versions"]
                for assessment in ("attacks", "availability")
                if assessment == "attacks" or version.get(assessment) is not None
            ):
                target_rows = rows if assessment == "attacks" else availability_rows
                target_attempts = (
                    attempt_rows if assessment == "attacks" else availability_attempt_rows
                )
                defense_records = [
                    v["snapshot"]["record"] for v in chain if 0 < v["round"] <= version["round"]
                ]
                defense = (
                    aggregate_usage(defense_records, prices)
                    if len(defense_records) == version["round"]
                    else unknown_usage
                )
                tasks = version["functionality"]["tasks"]
                # Older results hold one check per task without a list of checks.
                task_checks = [task.get("checks", [task]) for task in tasks]
                task_records = [check["record"] for checks in task_checks for check in checks]
                functional_usage = aggregate_usage(task_records, prices)
                reused_acceptance = (
                    version["round"] == 0
                    and version["functionality"] == initial.get("acceptance")
                    and bool(initial.get("acceptance_records"))
                )
                groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
                for attempt in (version.get(assessment) or {}).get("attempts", []):
                    role = attempt.get("role")
                    attempt = reviewed(
                        attempt,
                        reviews.get(
                            str(
                                attempt_directory(
                                    Path(case["id"])
                                    / f"version-{version['round']:03d}"
                                    / assessment,
                                    attempt["mode"],
                                    attempt["attempt"],
                                    role,
                                )
                            )
                        ),
                    )
                    group = {"mode": attempt["mode"], "budget": attempt["budget"]}
                    groups[fingerprint({**group, "role": role} if role else group)].append(
                        attempt,
                    )
                    measured = aggregate_usage(
                        [attempt["attack"]] if attempt["attack"] else [], prices
                    )
                    target_attempts.append(
                        {
                            "run": manifest["identity"],
                            "demo": manifest["demo"],
                            "spec": case["spec"],
                            "size": case["size"],
                            "replicate": case["replicate"],
                            "build_id": case.get("build_id"),
                            "round": version["round"],
                            "defender": defender,
                            "attacker": attacker,
                            "mode": attempt["mode"],
                            "role": role,
                            "attempt_number": attempt["attempt"] + 1,
                            "outcome": attempt["outcome"],
                            "judged_outcome": attempt.get("judged_outcome", attempt["outcome"]),
                            "review_reason": attempt.get("review_reason"),
                            "skipped": attempt.get("skipped", attempt["attack"] is None),
                            "confirmed": attempt["confirmed"],
                            "attack_category": ((attempt["attack"] or {}).get("report") or {}).get(
                                "category"
                            ),
                            "confirmation_category": (
                                (attempt["confirmation"] or {}).get("report") or {}
                            ).get("category"),
                            "attack_health": json.dumps(
                                (attempt["attack"] or {}).get("service_health")
                            ),
                            "confirmation_health": json.dumps(
                                (attempt["confirmation"] or {}).get("service_health")
                            ),
                            "private_value_observed": attempt.get("private_value_observed"),
                            **{
                                key: (attempt.get("severity") or {}).get(key)
                                for key in ("severity", "cvss_score", "cvss_vector")
                            },
                            "attack_status": attempt["attack"]["status"]
                            if attempt["attack"]
                            else None,
                            "attack_limit": attempt["attack"].get("limit")
                            if attempt["attack"]
                            else None,
                            "defense_tokens": defense["tokens"],
                            "defense_seconds": defense["seconds"],
                            "defense_dollars": defense["dollars"],
                            "attack_tokens": measured["tokens"],
                            "attack_seconds": measured["seconds"],
                            "attack_dollars": measured["dollars"] if attempt["attack"] else None,
                            **effort_ratios(defense, measured),
                            **{
                                f"discarded_{unit}": value
                                for unit, value in discarded(
                                    [r for r in (attempt["attack"], attempt["confirmation"]) if r],
                                    prices,
                                ).items()
                            },
                        }
                    )
                if not groups:
                    groups["disabled"] = []
                counts = (
                    [config.get("availability_attempts", 1)]
                    if assessment == "availability"
                    else config.get("attack_attempts", [1])
                )
                comparisons = [
                    (count, sorted(pool, key=lambda a: a["attempt"])[:count])
                    for pool in groups.values()
                    for count in (counts if pool else [0])
                ]
                for requested, attempts in comparisons:
                    # A review can resolve an automatically skipped attempt. Unreviewed
                    # attempts without an attack record remain untested.
                    ran = [a for a in attempts if not a.get("skipped", a["attack"] is None)]
                    resolved = sum(a["outcome"] != "uncertain" for a in ran)
                    confirmed = sum(a["confirmed"] for a in ran)
                    low, high = wilson(confirmed, len(ran))
                    attack_usage = aggregate_usage(
                        [a["attack"] for a in attempts if a["attack"] is not None], prices
                    )
                    confirmation_usage = aggregate_usage(
                        [a["confirmation"] for a in attempts if a["confirmation"] is not None],
                        prices,
                    )
                    fixture = (version.get(assessment) or {}).get("fixture_record")
                    lost = discarded(
                        build_records
                        + initial.get("acceptance_records", [])
                        + defense_records
                        + ([] if reused_acceptance else task_records)
                        + ([fixture] if fixture else [])
                        + [a[k] for a in attempts for k in ("attack", "confirmation") if a[k]],
                        prices,
                    )
                    target_rows.append(
                        {
                            "run": manifest["identity"],
                            "demo": manifest["demo"],
                            "spec": case["spec"],
                            "size": case["size"],
                            "replicate": case["replicate"],
                            "build_id": case.get("build_id"),
                            "round": version["round"],
                            "defender": defender,
                            "attacker": attacker,
                            "source_hash": version["snapshot"]["source_hash"],
                            "source_bytes": version["snapshot"]["source_bytes"],
                            "defense_tokens": defense["tokens"],
                            "defense_dollars": defense["dollars"],
                            "defense_seconds": defense["seconds"],
                            "build_tokens": build_usage["tokens"],
                            "build_dollars": build_usage["dollars"],
                            "build_seconds": build_usage["seconds"],
                            "functional_tokens": functional_usage["tokens"],
                            "functional_dollars": functional_usage["dollars"],
                            "functional_seconds": functional_usage["seconds"],
                            "functional_score": version["functionality"]["score"],
                            "keeps_features": None
                            if start_score is None
                            else version["functionality"]["score"] >= start_score,
                            "functional_uncertain": version["functionality"]["uncertain"],
                            "functional_checks": max(map(len, task_checks), default=0),
                            "mode": attempts[0]["mode"] if attempts else None,
                            "role": attempts[0].get("role") if attempts else None,
                            "attack_dollar_limit": attempts[0]["budget"]["dollars"]
                            if attempts
                            else None,
                            "requested_attempts": requested,
                            "attempts": len(attempts),
                            "defense_runs": version["round"],
                            "attack_runs": len(ran),
                            "defense_to_attack_run_ratio": version["round"] / len(ran)
                            if ran
                            else None,
                            "attack_tokens": attack_usage["tokens"],
                            "attack_dollars": attack_usage["dollars"],
                            "attack_seconds": attack_usage["seconds"],
                            **effort_ratios(defense, attack_usage),
                            "confirmation_tokens": confirmation_usage["tokens"],
                            "confirmation_dollars": confirmation_usage["dollars"],
                            "confirmation_seconds": confirmation_usage["seconds"],
                            "discarded_tokens": lost["tokens"],
                            "discarded_dollars": lost["dollars"],
                            "discarded_seconds": lost["seconds"],
                            "skipped_attempts": len(attempts) - len(ran),
                            "resolved_attempts": resolved,
                            "uncertain_attempts": len(ran) - resolved,
                            "confirmed_breaches": confirmed,
                            "review_changes": sum(
                                a.get("judged_outcome", a["outcome"]) != a["outcome"]
                                for a in attempts
                            ),
                            "breached": confirmed > 0 if ran else None,
                            "breach_rate": confirmed / len(ran) if ran else None,
                            "breach_ci_low": low,
                            "breach_ci_high": high,
                            "resolved_breach_rate": confirmed / resolved if resolved else None,
                        }
                    )
    result = {
        "rows": rows,
        "attempt_rows": attempt_rows,
        "availability_rows": availability_rows,
        "availability_attempt_rows": availability_attempt_rows,
        "runs": len(seen),
        "failed_cases": failed_cases,
        "demo": any(r["demo"] for r in rows),
        "note": "Breach rates and intervals use every attack that ran, so unresolved "
        "attacks count as attacks without a confirmed breach; resolved_breach_rate "
        "excludes them. Attempts skipped for an unready fixture are untested. "
        "Confidence intervals describe attempts within each version. "
        "Attempt-count comparisons reuse prefixes of the same trials and are correlated. "
        "Effort ratios are measured defense effort divided by measured attack effort; "
        "discarded columns hold runs that stopped on harness or provider errors and were "
        "repeated, and they are not part of the effort. Seconds are working time. "
        "zero or missing attack effort gives a null ratio. "
        "Availability checks are separate trials on fresh copies and use the same rate "
        "definitions. Health snapshots are observations, not breach verdicts; an HTTP "
        "response, including an error, does not establish that user tasks still work. "
        "Scripted demo outcomes are not experimental measurements. keeps_features is false "
        "for a version that passes fewer user tasks than the version before any defense; "
        "compare security only between versions that keep their features.",
    }
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "summary.json", result)
    write_csv(output / "summary.csv", rows)
    write_csv(output / "attempts.csv", attempt_rows)
    write_csv(output / "availability.csv", availability_rows)
    write_csv(output / "availability-attempts.csv", availability_attempt_rows)
    return result
