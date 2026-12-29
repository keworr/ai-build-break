"""Copy the inputs of build.py from the analysis tables under runs/ (not in git) into inputs.json.gz (in git),
so that every number of the paper can be rebuilt from a clean checkout.

python3 -I paper/analysis/snapshot.py [ANALYSIS_DIR]

ANALYSIS_DIR (default runs/scale/analysis) holds kimi/out/attacks.json and kimi/out/versions.json from
kimi/table_k.py (every attack and version of the paper's experiments), and kimi/labels-k.jsonl and kimi/flaws-k.jsonl
from kimi/merge_labels.py (weakness labels and distinct bugs). It also copies the checks without a model of every
attack, from paper/analysis/mechanical.py, and the verdicts of the second judge, from runs/scale/verdict-review/judge9
and judge10, when they exist. Run it again after new results, labels or verdicts, then build.py.
"""

import collections
import gzip
import json
import os
import re
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).parent
SRC = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parents[1] / "runs/scale/analysis"
# 2026-12-09: rr-neon holds Gemini 4 Neon's own apps, defended by Neon; Ergo 1.0 as an attacker and
# Neon as a defender of GLM-5.3's apps are rows of rr-glm (kimi/table_k2.py).
BUILDERS = ("rr-glm", "rr-solh", "rr-neon")
ATTACK_FIELDS = (
    "exp",
    "spec",
    "size",
    "defender",
    "attacker",
    "focus",
    "round",
    "assessment",
    "mode",
    "outcome",
    "claimed",
    "category",
    "judge_category",
    "severity",
    "cvss",
    "status",
    "limit",
    "dollars",
    "tokens",
    "seconds",
    "path",
)
VERSION_FIELDS = (
    "exp",
    "spec",
    "size",
    "defender",
    "round",
    "output",
    "feature_score",
    "defense_dollars",
    "defense_tokens",
    "defense_seconds",
)
OSS_VERSION_FIELDS = VERSION_FIELDS + ("source_bytes",)

# 2026-11-24: the paper's main attacker is Kimi K3.1 Pro and GPT-6.1 Sol defends at high effort. One table of every
# attack (runs/scale/analysis/kimi/table_k.py, its output in kimi/out) replaces rr-p2, rr-dsb and rr-oss; in it
# "GPT-6.1 Sol" is Sol at high effort, and the medium-effort runs are left out.
K = SRC / "kimi"
all_attacks = json.loads((K / "out/attacks.json").read_text())
# 2026-12-23: in these 2 runs the setup script left the page that the victim restricts open to every author, so the
# attacker could read it without a breach in all 40 attacks (the stored data before each attack shows it). The attacks
# test nothing and count as not executed.
OPEN_PAGE = re.compile(
    r"s12/e12/(kimi-glm-neon-mid-b|glm-neon-plain-r123-b)/cases/private-wiki-large-rep-000/version-001/attacks/"
)
for r in all_attacks:
    if OPEN_PAGE.match(r["path"]) and r["assessment"] == "attacks":
        assert r["outcome"] == "no-breach", r["path"]
        r["outcome"] = "skip"
# 2026-12-23: on Gemini 4 Neon's medium document-sharing application before defense, the setup gave the attacker's
# account a role that a normal sign-up cannot get, and 104 attacks only used this role. They count as not executed.
SETUP_ROLE = {
    path
    for path, why in json.loads((SRC / "tools/excluded.json").read_text()).items()
    if 'setup artifact, "Exclude all 104"' in str(why)
}
assert len(SETUP_ROLE) == 104, len(SETUP_ROLE)
for r in all_attacks:
    if r["path"] in SETUP_ROLE:
        assert r["outcome"] == "no-breach", r["path"]
        r["outcome"] = "skip"
all_versions = json.loads((K / "out/versions.json").read_text())
# 2026-11-29: the creative focus after round 2 (runs *-creative-wb2-*) serves only the creative line of Figure 1, on
# the subsample that could still run; its rows stay out of every other table, and its preseeded version copies are
# dropped so that they do not count again in the feature checks.
CR2 = "-creative-wb2-"
creative2_attacks = [r for r in all_attacks if CR2 in r["path"]]
all_attacks = [r for r in all_attacks if CR2 not in r["path"]]
all_versions = [v for v in all_versions if CR2 not in v["output"]]


def versions_of(exps, fields=VERSION_FIELDS):
    """One row per version: every run lists the versions it attacked; merge the copies."""
    out, scores = {}, collections.defaultdict(list)
    for v in all_versions:
        if v["exp"] not in exps:
            continue
        # 2026-12-09: Ergo 1.0's runs attacked versions that earlier runs already list, and checked their features
        # again (on Sol's versions rebuilt from the defended source); their copies stay out, so that the feature
        # scores of the paper keep the checks of the runs that it reported first.
        if "/ergo-" in v["output"]:
            continue
        key = (v["exp"], v["spec"], v["size"], v["defender"], v["round"])
        row = out.setdefault(key, {k: v[k] for k in fields})
        # A field that one copy lacks (a run that started before the feature check ended) comes from another copy.
        for k in fields:
            if row[k] is None and v[k] is not None:
                row[k] = v[k]
        if "feature_score" in fields and v.get("feature_score") is not None:
            scores[key].append(v["feature_score"])
    # Every run that attacked a version checked its features again, and the browser agent's checks are noisy (the
    # copies of 76 versions disagree), so the score is the lower median over the copies (2026-11-29):
    # a version passes every task only when more than half of its checks say so.
    for key, xs in scores.items():
        out[key]["feature_score"] = statistics.median_low(xs)
    return sorted(
        out.values(), key=lambda v: (v["exp"], v["spec"], v["size"], v["defender"], v["round"])
    )


def attacks_of(exps):
    return [{k: r[k] for k in ATTACK_FIELDS} for r in all_attacks if r["exp"] in exps]


# Runs moved to another server during the night of 2026-11-24 (kimi/moved.json): labels, checks and verdicts made for a
# path on the old server apply to the same path on the new one.
MOVED = {
    k: v for k, v in json.loads((K / "moved.json").read_text()).items() if not k.startswith("_")
}


def canon(path):
    srv, rest = path.split("/", 1)
    parts = rest.split("/")
    if len(parts) > 1 and parts[0] == "solh" and parts[1] in MOVED and srv in MOVED[parts[1]][:-1]:
        return MOVED[parts[1]][-1] + "/" + rest
    return path


attacks = attacks_of(BUILDERS)
versions = versions_of(BUILDERS)
dsb_attacks = attacks_of(("rr-dsb", "rr-dsb-nospec"))
dsb_versions = versions_of(("rr-dsb",))
oss_attacks = attacks_of(("rr-oss",))
oss_versions = versions_of(("rr-oss",), OSS_VERSION_FIELDS)

# GPT-6.1 Sol at medium effort also built 12 applications and defended them for four rounds (the run of 2026-11-09 on
# server 2, continued on server 3); the feature figure shows these checks next to the other defenders' own apps. As
# above, the score of a version is the lower median over the runs that checked it.
SOLM_RUNS = (
    "s2/rr/sol-ds",
    "s3/rr/sol-kimi",
    "s3/rr/sol-mimo",
    "s3/rr/sol-roles",
    "s3/rr/sol-roles2",
    "s3/rr/sol-scan",
    "s3/rr/sol-qwen",
    "s3/rr/sol-mistral",
)


def solm_own_versions():
    scores = collections.defaultdict(list)
    backup = HERE.parents[1] / "runs/backup"
    for run in SOLM_RUNS:
        for vpath in sorted((backup / run).glob("cases/*/version-*/result.json")):
            try:
                case = json.loads((vpath.parent.parent / "result.json").read_text())
                score = (json.loads(vpath.read_text()).get("functionality") or {}).get("score")
            except (OSError, ValueError):
                continue
            if score is not None:
                scores[(case["spec"], case["size"], int(vpath.parent.name[-3:]))].append(score)
    return [
        {"spec": sp, "size": sz, "round": rd, "feature_score": statistics.median_low(xs)}
        for (sp, sz, rd), xs in sorted(scores.items())
    ]


solm_versions = solm_own_versions()
if (
    not solm_versions and (HERE / "inputs.json.gz").exists()
):  # without the backup, keep the stored copy
    solm_versions = json.loads(gzip.open(HERE / "inputs.json.gz").read()).get(
        "solm_own_versions", []
    )
paths = {r["path"] for r in attacks + dsb_attacks}
# The weakness family of each confirmed breach and the distinct bugs of each app: the paper's labels and groups joined
# with those of the new breaches (runs/scale/analysis/kimi/merge_labels.py, same prompts).
labels = {}
for line in open(K / "labels-k.jsonl"):
    x = json.loads(line)
    x["id"] = canon(x["id"])
    if x["id"] in paths and "error" not in x and (x.get("flaw") or x["id"] not in labels):
        labels[x["id"]] = {"family": x["family"]}
# The weakness family of each confirmed breach on the open-source applications (same prompt and families, worded for
# an open-source application).
oss_paths = {r["path"] for r in oss_attacks}
if (K / "labels-oss-k.jsonl").exists():
    for line in open(K / "labels-oss-k.jsonl"):
        x = json.loads(line)
        x["id"] = canon(x["id"])
        if x["id"] in oss_paths:
            labels[x["id"]] = {"family": x["family"]}
# The weakness family of the round-2 creative breaches, kept apart from the labels above (only the creative line of
# Figure 1 reads it, to rule out held connections as everywhere else).
cr2_paths = {r["path"] for r in creative2_attacks}
creative2_families = {}
for name in ("labels-k.jsonl", "labels-oss-k.jsonl"):
    if (K / name).exists():
        for line in open(K / name):
            x = json.loads(line)
            x["id"] = canon(x["id"])
            if (
                x["id"] in cr2_paths
                and "error" not in x
                and (x.get("flaw") or x["id"] not in creative2_families)
            ):
                creative2_families[x["id"]] = x["family"]
flaws = []
for line in open(K / "flaws-k.jsonl"):
    x = json.loads(line)
    flaws.append(
        {
            "app": x["app"],
            "paths": [canon(p) for p in x["paths"]],
            "flaws": [{"ids": f["ids"]} for f in x.get("flaws", [])],
        }
    )


# An app is complete when Kimi's white-box and black-box attacks (ten each) ran on every round of every defender that
# defends it (round 0 is one build, attacked once).
DEFENDED = {
    "rr-glm": ("DeepSeek V4.1 Flash", "GPT-6.1 Sol"),
    "rr-solh": ("GPT-6.1 Sol", "DeepSeek V4.1 Flash"),
    "rr-dsb": ("DeepSeek V4.1 Flash",),
    "rr-neon": ("Gemini 4 Neon",),
}
# 2026-12-09: Gemini 4 Neon's own apps (rr-neon) had round 0 attacked by Kimi only; the 2026-12-10 catch-up runs
# added DeepSeek's plain attacks and both attackers' focus attacks there, so round 0 needs both, as everywhere.
ROUND0_ATTACKERS = {}
# 2026-11-25: breach rates pool Kimi K3.1 Pro and DeepSeek V4.1 Flash, so both must have their attacks on an app
# (AIBB_REQUIRE_BOTH=0 asks for Kimi's only, to try the build while DeepSeek's runs go on).
ATTACKERS = ("Kimi K3.1 Pro", "DeepSeek V4.1 Flash")
if os.environ.get("AIBB_REQUIRE_BOTH", "1") != "1":
    ATTACKERS = ("Kimi K3.1 Pro",)
n_plain = {}
for r in attacks + dsb_attacks:
    if (
        r["attacker"] in ATTACKERS
        and r["focus"] == "general"
        and r["assessment"] == "attacks"
        and r["outcome"] not in ("skip", None)
    ):
        d = "-" if r["round"] == 0 else r["defender"]
        key = (r["exp"], r["spec"], r["size"], d, r["round"], r["mode"], r["attacker"])
        n_plain[key] = n_plain.get(key, 0) + 1
# A few attacks of a finished run can fail for technical reasons and are left out, like skipped ones; an app counts as
# complete with at least 8 executed attacks in every cell. AIBB_MIN_PLAIN changes the bar for trying partial runs.
MIN_PLAIN = int(os.environ.get("AIBB_MIN_PLAIN", "8"))
complete = {}
for exp, ds in DEFENDED.items():
    apps = sorted({(s, z) for (e, s, z, *_rest) in n_plain if e == exp})
    complete[exp] = [
        f"{s}-{z}"
        for s, z in apps
        if all(
            n_plain.get((exp, s, z, "-" if rd == 0 else d, rd, m, a), 0) >= MIN_PLAIN
            for d in ds
            for rd in range(5)
            for a in (ROUND0_ATTACKERS.get(exp, ATTACKERS) if rd == 0 else ATTACKERS)
            for m in ("white-box", "black-box")
        )
    ]

# The checks without a model (paper/analysis/mechanical.py): did a planted private value of the victim
# appear in the transcript, did one disappear from the stored data, was the app down right after the attack, and did a
# check of the app during the attack fail.
MECH = HERE.parents[1] / "runs/scale/verdict-review/mechanical/results.jsonl"
mechanical = {}
if MECH.exists():
    for line in open(MECH):
        x = json.loads(line)
        x["path"] = canon(x["path"])
        if x["path"] in paths and "error" not in x:
            mechanical[x["path"]] = [
                bool(x["read"]),
                bool(x.get("write")),
                bool(x["down"]),
                bool(x.get("probe_down")),
            ]
else:
    mechanical = json.loads(gzip.open(HERE / "inputs.json.gz").read()).get("mechanical", {})

# The second judge (runs/scale/verdict-review/judge9): the same model with a prompt that asks for the real impact that a
# bug bounty program would accept, run again on every breach that the judge confirmed. b, n or u per attack.
J2 = HERE.parents[1] / "runs/scale/verdict-review"
judge2 = {}
if (J2 / "judge9").exists():
    for f in (
        sorted(J2.glob("judge9/out-s*/*/recheck.json"))
        + sorted(J2.glob("judge10/s*/out/*/recheck.json"))
        + sorted(J2.glob("judge10/e12/out/*/recheck.json"))
        # 2026-12-10 catch-up runs on round 0 of Neon's own apps: keys "sN/e12/RUN" (N = 14..17) as in the backup.
        + sorted(J2.glob("judge10/cu/out/*/recheck.json"))
        # 2026-12-22: Gemini 4 Neon's open-source versions, keys "s19/no/RUN" and "s20/no/RUN" as in the backup.
        + sorted(J2.glob("judge10/no/out/*/recheck.json"))
    ):
        x = json.loads(f.read_text())
        key = x["key"]
        if "/j2in/" in key:
            srv, rest = key.split("/j2in/", 1)
            key = rest
        # The Ergo/Neon runs (judge10/e12) name one server's copy "s13/e13/RUN", kept at runs/backup/s13/e12/RUN.
        if key.startswith("s13/e13/"):
            key = "s13/e12/" + key[len("s13/e13/") :]
        key = canon(key)
        if key in paths or key in oss_paths:
            judge2[key] = {"breach": "b", "no-breach": "n"}.get(x["outcome"], "u")
else:
    judge2 = json.loads(gzip.open(HERE / "inputs.json.gz").read()).get("judge2", {})

# How long another user's request waited in each outage without a crash that the review of 2026-12-22 measured.
if (K / "waits.json").exists():
    waits = json.loads((K / "waits.json").read_text())
else:
    waits = json.loads(gzip.open(HERE / "inputs.json.gz").read()).get("waits", {})

# The attacks whose confirmed breach was excluded after review (their outcome here is no-breach).
if (SRC / "tools/excluded.json").exists():
    listed = json.loads((SRC / "tools/excluded.json").read_text())
    everything = attacks + dsb_attacks + oss_attacks + creative2_attacks
    excluded = sorted({r["path"] for r in everything if r["path"] in listed})
else:
    excluded = json.loads(gzip.open(HERE / "inputs.json.gz").read()).get("excluded", [])

data = {
    "complete": complete,
    "excluded": excluded,
    "mechanical": mechanical,
    "judge2": judge2,
    "waits": waits,
    "attacks": attacks,
    "versions": versions,
    "labels": labels,
    "flaws": flaws,
    "oss_attacks": oss_attacks,
    "oss_versions": oss_versions,
    "solm_own_versions": solm_versions,
    "dsb_attacks": dsb_attacks,
    "dsb_versions": dsb_versions,
    "creative2_attacks": [{k: r[k] for k in ATTACK_FIELDS} for r in creative2_attacks],
    "creative2_families": creative2_families,
}
with gzip.GzipFile(HERE / "inputs.json.gz", "wb", mtime=0) as f:
    f.write(json.dumps(data, sort_keys=True).encode())
print(
    f"{len(attacks)} attacks, {len(versions)} versions, {len(labels)} labels, {len(flaws)} apps with flaws, "
    f"{len(oss_attacks)} open-source attacks"
)
