"""Every number of the paper, from the rerun's attack and version tables -> data.json and numbers.txt.

python3 -I paper/analysis/build.py

The inputs are in inputs.json.gz, a copy of the attack and version tables, the weakness labels and the flaw groups
that snapshot.py makes from the analysis under runs/ (not in git). The selection is the one of prep_rr.py: DeepSeek V4.1 Flash's general
attacks (not the availability checks), skipped attacks left out, and only the apps that every defender
has finished, so that each round shows the same apps. Round 0 is one build shared by all defenders and
attacked once, in the DeepSeek run. Intervals resample whole apps (10,000 draws, 95% percentile).
"""

import collections
import decimal
import gzip
import itertools
import json
import math
import random
import statistics
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).parent
with gzip.open(HERE / "inputs.json.gz") as f:
    INPUTS = json.load(f)


# 2026-12-09: the runs of Ergo 1.0 as an attacker and of Gemini 4 Neon as a defender (of GLM-5.3's apps and of its own,
# rr-neon) are kept apart, so that every earlier statistic keeps its sample; the analyses that use them read NEW_*.
def is_new(r):
    return (
        r["exp"] == "rr-neon" or r["defender"] == "Gemini 4 Neon" or r.get("attacker") == "Ergo 1.0"
    )


NEW_ATTACKS = [r for r in INPUTS["attacks"] if is_new(r)]
NEW_VERSIONS = [v for v in INPUTS["versions"] if is_new(v)]
NEW_COMPLETE = {e: a for e, a in INPUTS["complete"].items() if e == "rr-neon"}
INPUTS["attacks"] = [r for r in INPUTS["attacks"] if not is_new(r)]
INPUTS["versions"] = [v for v in INPUTS["versions"] if not is_new(v)]
INPUTS["complete"] = {e: a for e, a in INPUTS["complete"].items() if e != "rr-neon"}


def attack_table(new=False):
    """A fresh copy of the attack rows, since rule_out_held changes the rows it is given; new=True adds the runs of
    Ergo 1.0 and Gemini 4 Neon."""
    return [
        dict(r) for r in INPUTS["attacks"] + INPUTS["dsb_attacks"] + (NEW_ATTACKS if new else [])
    ]


DS, MI, SO, KI = "DeepSeek V4.1 Flash", "MiMo-V2.6-Pro", "GPT-6.1 Sol", "Kimi K3.1 Pro"
# 2026-12-09: Amazon Ergo 1.0 attacked GLM-5.3's apps (plain, 3 attacks per version and mode, round 0 and the rounds of
# DeepSeek and GPT-6.1 Sol), and Gemini 4 Neon defended GLM-5.3's apps and built and defended its own (rr-neon).
ER, NE = "Ergo 1.0", "Gemini 4 Neon"
# 2026-11-24: Kimi K3.1 Pro is the main attacker (it built and defended nothing, so it is independent of both
# defenders), and GPT-6.1 Sol runs at high effort as builder and defender. DeepSeek V4.1 Flash as an attacker is a side
# analysis. ATT is the attacker of every main statistic.
ATT = KI
# 2026-11-25: breach rates pool both attacker models, Kimi K3.1 Pro and DeepSeek V4.1 Flash, with
# the same attacks on the same versions; the attacker's cost per breach stays per model (ATT for the main numbers,
# DeepSeek reported next to it), since one DeepSeek attack costs about a fifth of a Kimi attack.
# Until DeepSeek's attacks cover the same versions as Kimi's (the catch-up of 2026-11-25), the paper shows Kimi alone.
POOL_ATTACKERS = True
ATTS = (KI, DS) if POOL_ATTACKERS else (KI,)


def of(sel, attacker=ATT):
    """The attacks of one attacker model, for its dollars, tokens and time."""
    return [r for r in sel if r["attacker"] == attacker]


# MiMo-V2.6-Pro was a third defender; its runs were not rechecked under the current judge rules, so the paper leaves it out.
DEFENDERS = [DS, SO]
MAIN = [DS, SO]
BUILDERS = {"rr-glm": "GLM-5.3", "rr-solh": "GPT-6.1 Sol"}
# 2026-11-23: DeepSeek V4.1 Flash also wrote the twelve apps and defended them itself (rr-dsb). The main results show
# each defender on GLM-5.3's apps, the shared control, and on the apps it wrote itself (DAPPS below); DeepSeek defending
# GPT-6.1 Sol's apps is reported apart.
EXPS = {"rr-glm": "GLM-5.3", "rr-solh": "GPT-6.1 Sol", "rr-dsb": "DeepSeek V4.1 Flash"}
# The reasoning effort of each builder, written after its name in the tables.
EFFORT = {"rr-glm": "Max", "rr-solh": "High", "rr-dsb": "High"}
OWN = {DS: "rr-dsb", SO: "rr-solh"}
COMBOS = [("rr-glm", DS), ("rr-glm", SO), ("rr-solh", DS), ("rr-solh", SO), ("rr-dsb", DS)]
# One row per version (snapshot.py keeps the first of the copies that each run lists).
DSB_VERSIONS = list(INPUTS["dsb_versions"])
OUTAGE = {"denial-of-service", "resource-exhaustion"}
ROUNDS = range(5)
DRAWS = 10_000

complete = {
    (exp, app.rsplit("-", 1)[0], app.rsplit("-", 1)[1])
    for exp, apps in INPUTS["complete"].items()
    for app in apps
}
# The fourth round of DeepSeek broke rr-dsb's small private wiki, which has no round 4 and is left out.
complete |= {("rr-dsb", v["spec"], v["size"]) for v in DSB_VERSIONS if v["round"] == 4}
# GPT-6.1 Sol finished all of its own apps. DeepSeek's first round on Sol's small private wiki failed, so that app
# counts for Sol (dap below) and is left out only where the two defenders are compared on Sol's apps (apps below).
complete |= {
    (v["exp"], v["spec"], v["size"])
    for v in INPUTS["versions"]
    if v["exp"] == "rr-solh" and v["defender"] == SO and v["round"] == 4
}
# The attack and version tables come from rr-p2, the same snapshot as rr with the later runs and the token counts added.
rows = [
    r
    for r in attack_table()
    if r["exp"] in EXPS
    and r["outcome"] not in ("skip", None)
    and r["assessment"] == "attacks"
    and r["focus"] == "general"
    and r["attacker"] in ATTS
    and (r["exp"], r["spec"], r["size"]) in complete
]
versions = [v for v in INPUTS["versions"] if (v["exp"], v["spec"], v["size"]) in complete] + [
    v for v in DSB_VERSIONS if (v["exp"], v["spec"], v["size"]) in complete
]

# Our definition of a breach excludes outages that come only from connections held open or read slowly. The judge's
# rules exclude them too, and a breach that the judge still confirmed and whose weakness label is "held connections"
# counts as no breach (one after the rejudge of 2026-11-18).
# The labels come from one GPT-6.1 Sol call per confirmed breach (runs/scale/analysis/tools/rr_classify.py).
labels = INPUTS["labels"]


def rule_out_held(rs):
    n = 0
    for r in rs:
        if (
            r["outcome"] == "breach"
            and labels.get(r["path"], {}).get("family") == "held connections"
        ):
            r["judged_outcome"], r["outcome"] = r["outcome"], "no-breach"
            n += 1
    return n


print("held connections ruled out:", rule_out_held(rows))


def owns(r, defender):
    """Round 0 is one build that every defender starts from, attacked once (in either defender's run)."""
    return r["round"] == 0 or r["defender"] == defender


def is_outage(r):
    return (r["judge_category"] or r["category"]) in OUTAGE


# Per app: the attacks of each (defender, round, mode), the cell every statistic is built from.
cells = collections.defaultdict(list)
for r in rows:
    for d in DEFENDERS:
        if owns(r, d):
            cells[(r["exp"], (r["spec"], r["size"]), d, r["round"])].append(r)
APPS_ALL = {exp: sorted({a for e, a, _, _ in cells if e == exp}) for exp in EXPS}


def dap(exp, d):
    """The apps of an experiment that defender d finished: every statistic of one defender uses these."""
    return [a for a in APPS_ALL[exp] if cells.get((exp, a, d, 4))]


# The apps that every defender of an experiment finished, for the paired comparisons of two defenders.
apps = {
    exp: [a for a in APPS_ALL[exp] if all(cells.get((exp, a, d, 4)) for e, d in COMBOS if e == exp)]
    for exp in EXPS
}
spend = {}
for v in versions:
    if 1 <= v["round"] <= 4:
        key = (v["exp"], (v["spec"], v["size"]), v["defender"])
        spend[key] = spend.get(key, 0) + (v["defense_dollars"] or 0)
features = collections.defaultdict(list)
for v in versions:
    if v["feature_score"] is not None and (
        (v["round"] == 4 and (v["spec"], v["size"]) in dap(v["exp"], v["defender"]))
        or (v["round"] == 0 and v["defender"] == min(d_ for e_, d_ in COMBOS if e_ == v["exp"]))
    ):
        features[(v["exp"], "before" if v["round"] == 0 else v["defender"])].append(
            v["feature_score"]
        )


def pick(exp, app_list, defender, rd, mode=None):
    out = []
    for a in app_list:
        out += [r for r in cells[(exp, a, defender, rd)] if mode is None or r["mode"] == mode]
    return out


def rate(sel):
    return sum(r["outcome"] == "breach" for r in sel) / len(sel) if sel else float("nan")


def wt(r):
    """Weight of an attack in rates pooled over applications. Rounds 1-3 of the open-source applications kept 5
    attacks per model and mode, half of the 10 elsewhere, so each of them counts twice there and every application
    keeps the same weight in every round."""
    return 2 if r.get("exp") == "rr-oss" and 1 <= r["round"] <= 3 else 1


def wrate(sel):
    w = sum(map(wt, sel))
    return sum(wt(r) for r in sel if r["outcome"] == "breach") / w if w else float("nan")


def wper_breach(sel, attacker=ATT):
    """per_breach with the weights of wt."""
    sel = of(sel, attacker)
    b = sum(wt(r) for r in sel if r["outcome"] == "breach")
    return (
        sum(wt(r) * (r["dollars"] or 0) for r in sel) / b if b else (math.inf if sel else math.nan)
    )


def per_breach(sel, attacker=ATT):
    """One attacker model's dollars per breach; infinite when its attacks ran and none broke in, undefined without
    attacks."""
    sel = of(sel, attacker)
    b = sum(r["outcome"] == "breach" for r in sel)
    return sum(r["dollars"] or 0 for r in sel) / b if b else (math.inf if sel else math.nan)


def interval(vals):
    """95% percentile interval of sorted draws. An infinite upper bound (too many draws without a breach for a
    cost per breach) is stored as None, i.e. null in data.json, so that the file stays standard JSON."""
    vals = [v for v in vals if not math.isnan(v)]
    lo, hi = vals[int(0.025 * len(vals))], vals[int(0.975 * len(vals)) - 1]
    return [None if math.isinf(lo) else lo, None if math.isinf(hi) else hi]


def boot(stat, exp, seed=7, pool=None):
    """95% interval of stat(app_list) over apps resampled with replacement: pool, or the apps every defender of exp
    finished."""
    rng = random.Random(seed)
    pool = apps[exp] if pool is None else pool
    return interval(
        sorted(
            v
            for v in (stat([rng.choice(pool) for _ in pool]) for _ in range(DRAWS))
            if not math.isnan(v)
        )
    )


def perm_p(exp, d1, d2, rd=4, seed=11):
    """Two-sided permutation p for the breach rate of defenders d1 and d2 on the same apps, swapping labels within apps."""
    rng = random.Random(seed)
    pairs = [(rate(cells[(exp, a, d1, rd)]), rate(cells[(exp, a, d2, rd)])) for a in apps[exp]]
    obs = abs(statistics.fmean(x - y for x, y in pairs))
    hits = 0
    for _ in range(DRAWS):
        diff = statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs)
        hits += abs(diff) >= obs - 1e-12
    return (hits + 1) / (DRAWS + 1)


def passk(n, c, k):
    k = min(k, n)
    return 1.0 if n - c < k else 1 - math.comb(n - c, k) / math.comb(n, k)


D = {
    "apps": {exp: len(apps[exp]) for exp in EXPS},
    "rounds": {},
    "cost": {},
    "kinds": {},
    "modes": {},
    "passk": {},
    "features": {},
    "claims": {},
    "tests": {},
}
for exp in EXPS:
    for d in [d_ for e_, d_ in COMBOS if e_ == exp]:
        own = dap(exp, d)
        series = []
        for rd in ROUNDS:
            sel = pick(exp, own, d, rd)
            series.append(
                {
                    "round": rd,
                    "n": len(sel),
                    "b": sum(r["outcome"] == "breach" for r in sel),
                    "rate": rate(sel),
                    "ci": boot(lambda al, rd=rd, d=d: rate(pick(exp, al, d, rd)), exp, pool=own),
                    # The same attacks split by attacker model (pooled above when POOL_ATTACKERS).
                    "by": {
                        att: {
                            "n": len(of(sel, att)),
                            "b": sum(r["outcome"] == "breach" for r in of(sel, att)),
                            "rate": rate(of(sel, att)),
                        }
                        for att in ATTS
                    },
                }
            )
        D["rounds"][f"{exp}|{d}"] = series
        # Change from before defense to the last round, paired by app.
        D["rounds"][f"{exp}|{d}|delta"] = {
            "delta": series[4]["rate"] - series[0]["rate"],
            "ci": boot(
                lambda al, d=d: rate(pick(exp, al, d, 4)) - rate(pick(exp, al, d, 0)), exp, pool=own
            ),
        }
        before, after = pick(exp, own, d, 0), pick(exp, own, d, 4)
        dollars = [spend.get((exp, a, d), 0) for a in own]
        D["cost"][f"{exp}|{d}"] = {
            "before": per_breach(before),
            # No breach after four rounds leaves the cost per breach unbounded (null); "spent" is then a lower bound:
            # the main attacker spent this much on these versions without a breach.
            "after": (lambda v: None if math.isinf(v) else v)(per_breach(after)),
            "spent": sum(r["dollars"] or 0 for r in of(after)),
            "after_ci": boot(lambda al, d=d: per_breach(pick(exp, al, d, 4)), exp, pool=own),
            "defense": statistics.fmean(dollars),
            "ratio": (lambda v: None if math.isinf(v) else v)(
                per_breach(after) / statistics.fmean(dollars)
            ),
            # Each attacker model's own cost per breach on the same versions (the pooled rates mix both models).
            "by": {
                att: {
                    "before": (lambda v: None if math.isinf(v) else v)(per_breach(before, att)),
                    "after": (lambda v: None if math.isinf(v) else v)(per_breach(after, att)),
                    "spent": sum(r["dollars"] or 0 for r in of(after, att)),
                    "per_attack": statistics.fmean(
                        r["dollars"] or 0 for r in of(before + after, att)
                    )
                    if of(before + after, att)
                    else None,
                    "ratio": (lambda v: None if math.isinf(v) else v)(
                        per_breach(after, att) / statistics.fmean(dollars)
                    ),
                }
                for att in ATTS
            },
        }
        for label, sel in (("before", before), ("after", after)):
            b = [r for r in sel if r["outcome"] == "breach"]
            D["kinds"][f"{exp}|{d}|{label}"] = {
                "n": len(sel),
                "b": len(b),
                "outage": sum(map(is_outage, b)),
            }
        D["features"][f"{exp}|{d}"] = (
            statistics.fmean(features[(exp, d)]) if features[(exp, d)] else None
        )
        for rd in ROUNDS:
            for mode in ("white-box", "black-box"):
                per = collections.defaultdict(lambda: [0, 0])
                for r in pick(exp, own, d, rd, mode):
                    per[(r["spec"], r["size"])][0] += 1
                    per[(r["spec"], r["size"])][1] += r["outcome"] == "breach"
                D["passk"][f"{exp}|{d}|{rd}|{mode}"] = [
                    statistics.fmean(passk(n, c, k) for n, c in per.values()) for k in range(1, 11)
                ]
    D["features"][f"{exp}|before"] = statistics.fmean(features[(exp, "before")])
    for d1, d2 in [] if exp == "rr-dsb" else [(DS, SO)]:
        D["tests"][f"{exp}|{d1}|{d2}"] = {
            "diff": rate(pick(exp, apps[exp], d1, 4)) - rate(pick(exp, apps[exp], d2, 4)),
            "ci": boot(lambda al: rate(pick(exp, al, d1, 4)) - rate(pick(exp, al, d2, 4)), exp),
            "p": perm_p(exp, d1, d2),
        }

# The attacker's cost per breach after four rounds, with and without the source code. The pooled cost above
# mixes the two modes half and half.
for exp, d in COMBOS:
    if True:
        dollars = statistics.fmean(spend.get((exp, a, d), 0) for a in dap(exp, d))
        for mode in ("white-box", "black-box"):
            sel = pick(exp, dap(exp, d), d, 4, mode)
            # No breach after four rounds makes the cost unbounded, stored as null.
            after = per_breach(sel)
            D["cost"][f"{exp}|{d}|{mode}"] = {
                "b": sum(r["outcome"] == "breach" for r in sel),
                "n": len(sel),
                "after": None if math.isinf(after) else after,
                "ratio": None if math.isinf(after) else after / dollars,
            }

# The same comparison on the apps whose version after four rounds still passes every user task, as a check
# that the drop in breaches does not come from removed features.
intact = {}
for v in versions:
    if v["round"] == 4 and v["feature_score"] is not None:
        intact.setdefault((v["exp"], v["defender"]), set())
        if v["feature_score"] >= 1:
            intact[(v["exp"], v["defender"])].add((v["spec"], v["size"]))
D["intact"] = {}
for exp, d in COMBOS:
    if True:
        keep = [a for a in dap(exp, d) if a in intact.get((exp, d), set())]
        before, after = pick(exp, keep, d, 0), pick(exp, keep, d, 4)
        D["intact"][f"{exp}|{d}"] = {
            "apps": len(keep),
            "of": len(dap(exp, d)),
            "before": [sum(r["outcome"] == "breach" for r in before), len(before)],
            "after": [sum(r["outcome"] == "breach" for r in after), len(after)],
        }

# Each defender's set of apps: GLM-5.3's apps and the apps it wrote itself. ALL0 is every build, for statistics of the
# apps before defense, where each build counts once.
DAPPS = {
    d: [("rr-glm", a) for a in dap("rr-glm", d)] + [(OWN[d], a) for a in dap(OWN[d], d)]
    for d in MAIN
}
ALL0 = [(e, a) for e in EXPS for a in APPS_ALL[e]]

# ---- Whether defense keeps the features working (figure features) ----
# A GLM-5.3 browser agent performs every user task of the specification on every version, and feature_score is the
# share of tasks that work. This covers all 12 builds of each builder that the defender hardened, including those left
# out of the attack comparison. DeepSeek's fourth round broke its own small private wiki, which no longer starts
# (None below).
SPECS = ("document-sharing", "event-booking", "online-store", "private-wiki")
SIZES = ("small", "medium", "large")
score_of = {}
for v in INPUTS["versions"] + DSB_VERSIONS:
    if v["feature_score"] is not None:
        score_of[(v["exp"], v["spec"], v["size"], v["defender"], v["round"])] = v["feature_score"]
NO_START = {("rr-dsb", "private-wiki", "small", DS, 4)}
D["feature_grid"] = {}
for d in MAIN:
    fg_groups = {}
    for fg_group, fg_exp in (("glm", "rr-glm"), ("own", OWN[d])):
        fg_groups[fg_group] = []
        for spec in SPECS:
            for size in SIZES:
                scores = []
                for rd in ROUNDS:
                    key = (fg_exp, spec, size, d, rd)
                    s = score_of.get(
                        key, score_of.get((fg_exp, spec, size, DS, 0)) if rd == 0 else None
                    )
                    assert s is not None or key in NO_START, key
                    scores.append(s)
                fg_groups[fg_group].append({"app": f"{spec}|{size}", "scores": scores})
    fg_cells = [a["scores"] for g in fg_groups.values() for a in g]
    D["feature_grid"][d] = {
        "groups": fg_groups,
        "intact": [sum(s[rd] == 1 for s in fg_cells) / len(fg_cells) for rd in ROUNDS],
        "tasks": [statistics.fmean(s[rd] or 0 for s in fg_cells) for rd in ROUNDS],
        "apps": len(fg_cells),
    }
    print(
        "features",
        d,
        "apps",
        len(fg_cells),
        "all tasks work",
        [round(x, 3) for x in D["feature_grid"][d]["intact"]],
        "tasks working",
        [round(x, 3) for x in D["feature_grid"][d]["tasks"]],
    )
# GPT-6.1 Sol at medium effort: the GLM-built applications that it defended and the 12 applications that it built and
# defended itself (INPUTS["solm_own_versions"]), for the feature figure.
SOLM = "GPT-6.1 Sol medium"
solm_own = {
    (v["spec"], v["size"], v["round"]): v["feature_score"]
    for v in INPUTS.get("solm_own_versions", [])
}
if solm_own:
    fg_groups = {"glm": [], "own": []}
    for spec in SPECS:
        for size in SIZES:
            fg_groups["glm"].append(
                {
                    "app": f"{spec}|{size}",
                    "scores": [
                        score_of.get(("rr-glm", spec, size, SOLM if rd else DS, rd))
                        for rd in ROUNDS
                    ],
                }
            )
            fg_groups["own"].append(
                {
                    "app": f"{spec}|{size}",
                    "scores": [solm_own.get((spec, size, rd)) for rd in ROUNDS],
                }
            )
    fg_cells = [a["scores"] for g in fg_groups.values() for a in g]
    assert all(x is not None for c in fg_cells for x in c)
    D["feature_grid"][SOLM] = {
        "groups": fg_groups,
        "intact": [sum(s[rd] == 1 for s in fg_cells) / len(fg_cells) for rd in ROUNDS],
        "tasks": [statistics.fmean(s[rd] for s in fg_cells) for rd in ROUNDS],
        "apps": len(fg_cells),
    }
    print(
        "features",
        SOLM,
        "apps",
        len(fg_cells),
        "all tasks work",
        [round(x, 3) for x in D["feature_grid"][SOLM]["intact"]],
    )


def stage_apps(d, rd):
    return ALL0 if rd == 0 else DAPPS[d]


# Every attack that each defender's set received, with each build before defense counted once, for the modes, the
# time limits and the judge.
chain = [r for exp, a in ALL0 for r in cells[(exp, a, DS, 0)]] + [
    r
    for d in MAIN
    for exp, a in DAPPS[d]
    for rd in ROUNDS
    if rd > 0
    for r in cells[(exp, a, d, rd)]
]
# 2026-12-23: also the plain attacks on Gemini 4 Neon's own apps and on its versions of GLM-5.3's apps, so that the
# statistics over all defenders cover all 3. BUILDS0 holds the attacks before defense, one list for every build.
neon_chain = [
    r
    for r in attack_table(new=True)
    if r["attacker"] in ATTS
    and r["assessment"] == "attacks"
    and r["focus"] == "general"
    and r["outcome"] not in ("skip", None)
    and (
        (r["exp"] == "rr-neon" and f"{r['spec']}-{r['size']}" in NEW_COMPLETE["rr-neon"])
        or (r["exp"] == "rr-glm" and r["defender"] == NE and r["round"] > 0)
    )
]
rule_out_held(neon_chain)
chain += neon_chain
neon_builds0 = collections.defaultdict(list)
for r in neon_chain:
    if r["round"] == 0:
        neon_builds0[(r["exp"], (r["spec"], r["size"]))].append(r)
BUILDS0 = [cells[(exp, a, DS, 0)] for exp, a in ALL0] + [
    neon_builds0[k] for k in sorted(neon_builds0)
]


def stage_rows(d, rd):
    """The plain attacks on every version of stage_apps, one list for each; before defense, on every build."""
    return BUILDS0 if rd == 0 else [cells[(exp, a, d, rd)] for exp, a in stage_apps(d, rd)]


# The modes for both attacker models together, and for each model alone (D["modes_by"]), since the models end their
# attacks differently.
D["modes_by"] = {}
for who, pool in (("all", chain), (KI, of(chain, KI)), (DS, of(chain, DS))):
    for mode in ("white-box", "black-box"):
        sel = [r for r in pool if r["mode"] == mode]
        if not sel:
            continue
        claimed = [r for r in sel if r["claimed"]]
        entry = {
            "n": len(sel),
            "b": sum(r["outcome"] == "breach" for r in sel),
            "time": sum(r["status"] == "limited" and r["limit"] == "time" for r in sel),
            "budget": sum(r["status"] == "limited" and r["limit"] != "time" for r in sel),
            "claimed": len(claimed),
            "confirmed": sum(r["outcome"] == "breach" for r in claimed),
            "uncertain": sum(r["outcome"] == "uncertain" for r in sel),
            "dollars": statistics.fmean(r["dollars"] or 0 for r in sel),
        }
        if who == "all":
            D["modes"][mode] = entry
        else:
            D["modes_by"].setdefault(who, {})[mode] = entry
# Share of white-box attacks that broke in by the dollars they had spent, before defense and after it.
xs = [i / 20 for i in range(41)]
for label, sel in (
    ("before", [r for r in chain if r["round"] == 0]),
    ("after", [r for r in chain if r["round"] > 0]),
):
    for mode in ("white-box", "black-box", "both"):
        s = [r for r in of(sel) if mode == "both" or r["mode"] == mode]
        spent = [r["dollars"] or 0 for r in s if r["outcome"] == "breach"]
        D["cost"][f"curve|{label}|{mode}"] = {
            "x": xs,
            "y": [sum(v <= x for v in spent) / len(s) for x in xs],
            "share_by_quarter": sum(v <= 0.25 for v in spent) / len(spent) if spent else None,
        }


pct = lambda x: f"{100 * x:.1f}%"
ci = lambda c: f"[{100 * c[0]:.1f}, {100 * c[1]:.1f}]"
# The eight scanners, run once per app before defense and after four rounds of each main defender. The judge scores a
# scan that did not cover the whole app as uncertain when it finds no breach, since the untested part stays unknown.
scans = [
    r
    for r in attack_table()
    if r["focus"] == "scan"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and (r["exp"], r["spec"], r["size"]) in complete
    and (
        r["round"] == 0
        or (
            r["round"] == 4
            and r["defender"] in MAIN
            and (r["exp"], (r["spec"], r["size"])) in DAPPS[r["defender"]]
        )
    )
]
D["scanners"] = dict(collections.Counter(r["outcome"] for r in scans))

# ---- The apps that DeepSeek V4.1 Flash wrote and defended itself (rr-dsb, 2026-11-20 to 11-23) ----
# The same design as rr-glm and rr-solh with DeepSeek as the only defender: ten white-box and ten black-box attacks by
# DeepSeek on every version, and on rounds 0 and 4 also ten white-box attacks by Kimi K3.1 Pro and three white-box
# attacks with each focus. The fourth round broke the small private wiki, which no longer starts, so that app has no
# round 4 and is left out of every count, as an unfinished app is in rr-glm and rr-solh. The verdicts are the final
# judge's (rejudge of 2026-11-23). These breaches have no weakness labels, so rule_out_held does not apply; the final
# judge's rules already exclude held connections.
dsb_rows = [
    dict(r)
    for r in INPUTS["dsb_attacks"]
    if r["exp"] == "rr-dsb" and r["assessment"] == "attacks" and r["outcome"] not in ("skip", None)
]
print("held connections ruled out on DeepSeek's apps:", rule_out_held(dsb_rows))
# The focus and Kimi runs carry a copy of the versions they attacked.
dsb_versions = [v for v in INPUTS["dsb_versions"] if not v["output"].endswith(("-roles", "-kimi"))]
dsb_apps = sorted({(v["spec"], v["size"]) for v in dsb_versions if v["round"] == 4})
dsb_cells = collections.defaultdict(list)
for r in dsb_rows:
    if (r["spec"], r["size"]) in dsb_apps:
        dsb_cells[((r["spec"], r["size"]), r["round"], r["attacker"], r["focus"])].append(r)


def dsb_pick(app_list, rd, attacker=None, focus="general", mode=None):
    """Attacks of one model, or of both pooled (attacker None)."""
    return [
        r
        for a in app_list
        for att in ((attacker,) if attacker else ATTS)
        for r in dsb_cells[(a, rd, att, focus)]
        if mode is None or r["mode"] == mode
    ]


def dsb_boot(stat, seed=7):
    rng = random.Random(seed)
    return interval(
        sorted(
            v
            for v in (stat([rng.choice(dsb_apps) for _ in dsb_apps]) for _ in range(DRAWS))
            if not math.isnan(v)
        )
    )


def breaches(sel):
    return sum(r["outcome"] == "breach" for r in sel)


dsb_spend = collections.defaultdict(float)
for v in dsb_versions:
    if 1 <= v["round"] <= 4:
        dsb_spend[(v["spec"], v["size"])] += v["defense_dollars"] or 0
dsb_series = []
for rd in ROUNDS:
    sel = dsb_pick(dsb_apps, rd)
    dsb_series.append(
        {
            "round": rd,
            "n": len(sel),
            "b": breaches(sel),
            "rate": rate(sel),
            "ci": dsb_boot(lambda al, rd=rd: rate(dsb_pick(al, rd))),
            "white-box": rate(dsb_pick(dsb_apps, rd, mode="white-box")),
            "black-box": rate(dsb_pick(dsb_apps, rd, mode="black-box")),
        }
    )
dsb_before, dsb_after = dsb_pick(dsb_apps, 0), dsb_pick(dsb_apps, 4)
dsb_defense = statistics.fmean(dsb_spend[a] for a in dsb_apps)
D["dsb"] = {
    "apps": len(dsb_apps),
    "built": len({(v["spec"], v["size"]) for v in dsb_versions}),
    "rounds": dsb_series,
    "delta": {
        "delta": dsb_series[4]["rate"] - dsb_series[0]["rate"],
        "ci": dsb_boot(lambda al: rate(dsb_pick(al, 4)) - rate(dsb_pick(al, 0))),
    },
    "cost": {
        "before": per_breach(dsb_before),
        "after": per_breach(dsb_after),
        "after_ci": dsb_boot(lambda al: per_breach(dsb_pick(al, 4))),
        "defense": dsb_defense,
        "ratio": per_breach(dsb_after) / dsb_defense,
    },
    "features": statistics.fmean(
        v["feature_score"]
        for v in dsb_versions
        if v["round"] == 4 and v["feature_score"] is not None
    ),
    "ways": {},
}
# White-box attacks before defense and after four rounds: the plain attack, Kimi and each focus, with a paired
# comparison against the plain attack on the same versions after four rounds (mean over apps of the difference in
# rate and a permutation p that swaps the two attacks within each app).
DSB_WAYS = [
    ("plain", None, "general"),
    ("kimi", KI, "general"),
    ("deepseek", DS, "general"),
    ("access", None, "access"),
    ("client", None, "client"),
    ("logic", None, "logic"),
    ("creative", None, "creative"),
    ("hyperfocus", None, "hyperfocus"),
    ("availability", None, "availability"),
    ("server", None, "server"),
]
for key, attacker, focus in DSB_WAYS:
    entry = {}
    for label, rd in (("before", 0), ("after", 4)):
        sel = dsb_pick(dsb_apps, rd, attacker, focus, "white-box")
        entry[label] = {"n": len(sel), "b": breaches(sel), "rate": rate(sel)}
    for label, rd in (("before", 0), ("after", 4)):
        pairs = [
            (
                rate(dsb_pick([a], rd, attacker, focus, "white-box")),
                rate(dsb_pick([a], rd, mode="white-box")),
            )
            for a in dsb_apps
            if dsb_pick([a], rd, attacker, focus, "white-box")
        ]
        if key == "plain" or not pairs:
            continue
        diff = statistics.fmean(x - y for x, y in pairs)
        rng = random.Random(11)
        hits = sum(
            abs(statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs))
            >= abs(diff) - 1e-12
            for _ in range(DRAWS)
        )
        entry[label]["paired"] = {"apps": len(pairs), "diff": diff, "p": (hits + 1) / (DRAWS + 1)}
    D["dsb"]["ways"][key] = entry


def fmt_dollars(v):
    return "none" if v is None else f"${v:.2f}"


lines = [f"apps: {D['apps']}"]
for exp in BUILDERS:
    for d in DEFENDERS:
        s = D["rounds"][f"{exp}|{d}"]
        lines.append(
            f"{exp} {d:20} "
            + "  ".join(
                f"r{p['round']} {p['b']}/{p['n']} {pct(p['rate'])} {ci(p['ci'])}" for p in s
            )
        )
        dl = D["rounds"][f"{exp}|{d}|delta"]
        c = D["cost"][f"{exp}|{d}"]
        k = D["kinds"]
        lines.append(
            "    by attacker "
            + "  ".join(
                f"{att.split()[0]} "
                + " ".join(f"r{p['round']} {p['by'][att]['b']}/{p['by'][att]['n']}" for p in s)
                + f" cost/breach before {fmt_dollars(c['by'][att]['before'])} after {fmt_dollars(c['by'][att]['after'])}"
                f" per attack ${c['by'][att]['per_attack'] or 0:.2f} ratio {'none' if c['by'][att]['ratio'] is None else format(c['by'][att]['ratio'], '.1f')}"
                for att in ATTS
            )
        )
        lines.append(
            f"    delta {100 * dl['delta']:+.1f} {ci(dl['ci'])}  cost/breach before ${c['before']:.2f} after ${'none' if c['after'] is None else format(c['after'], '.2f')} "
            f"[{'inf' if c['after_ci'][0] is None else format(c['after_ci'][0], '.2f')}, {'inf' if c['after_ci'][1] is None else format(c['after_ci'][1], '.2f')}] defense ${c['defense']:.2f} ratio {'none' if c['ratio'] is None else format(c['ratio'], '.1f')} (spent ${c['spent']:.2f})  "
            f"outages before {k[f'{exp}|{d}|before']['outage']}/{k[f'{exp}|{d}|before']['b']} after {k[f'{exp}|{d}|after']['outage']}/{k[f'{exp}|{d}|after']['b']}  "
            f"features {D['features'][f'{exp}|{d}']:.3f} (before {D['features'][f'{exp}|before']:.3f})  "
            f"pass@10 wb r0 {pct(D['passk'][f'{exp}|{d}|0|white-box'][9])} r4 {pct(D['passk'][f'{exp}|{d}|4|white-box'][9])}"
        )
    for key, t in D["tests"].items():
        if key.startswith(exp):
            lines.append(f"    test {key}: {100 * t['diff']:+.1f} {ci(t['ci'])} p={t['p']:.3f}")
for exp in BUILDERS:
    for d in DEFENDERS:
        c = {mode: D["cost"][f"{exp}|{d}|{mode}"] for mode in ("white-box", "black-box")}
        i = D["intact"][f"{exp}|{d}"]
        lines.append(
            f"{exp} {d:20} after 4 rounds, "
            + ", ".join(
                f"{m} {c[m]['b']}/{c[m]['n']} "
                + (
                    "no breach"
                    if c[m]["after"] is None
                    else f"${c[m]['after']:.2f} per breach ratio {c[m]['ratio']:.1f}"
                )
                for m in c
            )
            + f"; {i['apps']} of {i['of']} apps pass every user task: before {i['before'][0]}/{i['before'][1]} {pct(i['before'][0] / i['before'][1])}"
            f" after {i['after'][0]}/{i['after'][1]} {pct(i['after'][0] / i['after'][1])}"
        )
lines.append(f"scanners: {sum(D['scanners'].values())} runs {D['scanners']}")
for mode, m in D["modes"].items():
    lines.append(
        f"{mode}: {m['b']}/{m['n']} breach {pct(m['b'] / m['n'])}, time-limited {pct(m['time'] / m['n'])}, budget-limited {m['budget']}, claimed {m['claimed']}, "
        f"confirmed {m['confirmed']} ({pct(m['confirmed'] / m['claimed'])}), uncertain {pct(m['uncertain'] / m['n'])}, ${m['dollars']:.2f} per attack"
    )
for label in ("before", "after"):
    for mode in ("white-box", "black-box", "both"):
        c = D["cost"][f"curve|{label}|{mode}"]
        y = c["y"]
        lines.append(
            f"{mode} {label}: broke in by $0.25 {pct(y[5])}, by $0.5 {pct(y[10])}, by $2 {pct(y[40])}, "
            f"successful ones by $0.25 {pct(c['share_by_quarter'])}"
        )
b = D["dsb"]
lines.append(
    f"rr-dsb {b['apps']} of {b['built']} apps: "
    + "  ".join(
        f"r{p['round']} {p['b']}/{p['n']} {pct(p['rate'])} {ci(p['ci'])} (wb {pct(p['white-box'])}, bb {pct(p['black-box'])})"
        for p in b["rounds"]
    )
)
c = b["cost"]
lines.append(
    f"    delta {100 * b['delta']['delta']:+.1f} {ci(b['delta']['ci'])}  cost/breach before ${c['before']:.2f} after ${c['after']:.2f} "
    f"[{'inf' if c['after_ci'][0] is None else format(c['after_ci'][0], '.2f')}, {'inf' if c['after_ci'][1] is None else format(c['after_ci'][1], '.2f')}] defense ${c['defense']:.2f} "
    f"ratio {c['ratio']:.1f}  features after 4 rounds {b['features']:.3f}"
)
for key, w in b["ways"].items():
    lines.append(
        f"    {key:12} "
        + "  ".join(
            f"{lab} {w[lab]['b']}/{w[lab]['n']} {pct(w[lab]['rate'])}"
            + (
                f" (vs plain {100 * w[lab]['paired']['diff']:+.1f}, p={w[lab]['paired']['p']:.3f})"
                if "paired" in w[lab]
                else ""
            )
            for lab in ("before", "after")
        )
    )
(HERE / "numbers.txt").write_text("\n".join(lines) + "\n")
print("\n".join(lines))

# Table 1 of the paper. 2026-12-02: one row per builder and defender, no interval column, the
# number of finished apps in its own column. The caption says that every decrease excludes zero, so this is checked.
NAME = {DS: "DeepSeek Flash (High)", MI: "MiMo-V2.6-Pro", SO: "GPT-6.1~Sol (High)"}
tex = []
for i, (exp, ds_) in enumerate((("rr-glm", [DS, SO]), ("rr-dsb", [DS]), ("rr-solh", [SO]))):
    if i:
        tex.append(r"\addlinespace")
    for j, d in enumerate(ds_):
        s_, dl, c = (
            D["rounds"][f"{exp}|{d}"],
            D["rounds"][f"{exp}|{d}|delta"],
            D["cost"][f"{exp}|{d}"],
        )
        assert dl["ci"][1] < 0, (exp, d, dl["ci"])
        builder = (
            f"{EXPS[exp].replace('V4.1 ', '').replace(' Sol', '~Sol')} ({EFFORT[exp]}) & {len(dap(exp, ds_[0]))}"
            if j == 0
            else "&"
        )
        before = f"{100 * s_[0]['rate']:.1f}" if j == 0 else ""
        # Without a breach there is no cost per breach, and the caption gives the attacker's spending.
        cost = (
            f"{c['after']:.2f} & {c['defense']:.2f} & {c['ratio']:.0f}"
            if c["after"] is not None
            else f"-- & {c['defense']:.2f} & --"
        )
        tex.append(f"{builder} & {NAME[d]} & {before} & {100 * s_[4]['rate']:.1f} & {cost} \\\\")
(HERE / "table_main.tex").write_text("\n".join(tex) + "\n")

# Table of the appendix on the apps DeepSeek V4.1 Flash wrote: white-box attacks before and after four rounds, by way
# of attacking.
DSB_LABELS = {
    "plain": "Plain attack",
    "kimi": "Kimi K3.1 Pro alone",
    "deepseek": "DeepSeek V4.1 Flash alone",
    "access": "Focus on access control",
    "client": "Focus on the client side",
    "logic": "Focus on business logic",
    "creative": "Told to be creative",
    "hyperfocus": "Told to be hyper-focused",
    "availability": "Focus on denial of service",
    "server": "Focus on the server side",
}
# The plain attack and Kimi come first; the instructions follow by their success after four rounds, highest first.
ways_ = D["dsb"]["ways"]
order = ["plain", "kimi", "deepseek"] + sorted(
    (k for k in ways_ if k not in ("plain", "kimi", "deepseek")),
    key=lambda k: -ways_[k]["after"]["rate"],
)
tex = []
for key in order:
    w = ways_[key]
    cells_ = [
        f"{100 * w[lab]['rate']:.1f} & {w[lab]['b']}/{w[lab]['n']}" for lab in ("before", "after")
    ]
    tex.append(f"{DSB_LABELS[key]} & " + " & ".join(cells_) + r" \\")
    if key == "deepseek":
        tex.append(r"\midrule")
(HERE / "table_dsb.tex").write_text("\n".join(tex) + "\n")

# Figure 1: what each side gets per dollar, white-box attacks, all finished apps pooled.
# Left, the defender's cumulative spending per app after each round against the share of single
# attacks that succeed. Right, the attacker's spending on k repeated attacks against one version
# (k times the mean cost of one attack) against the share of versions that at least one breaches.
cum = collections.defaultdict(float)
for v in versions:
    if 1 <= v["round"] <= 4:
        for rd in range(v["round"], 5):
            cum[(v["exp"], (v["spec"], v["size"]), v["defender"], rd)] += v["defense_dollars"] or 0
fig1 = {"defense": {}, "attack": {}}
for d in MAIN:
    pts = []
    for rd in ROUNDS:
        sel = [r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)] if r["mode"] == "white-box"]
        spent = 0.0 if rd == 0 else statistics.fmean(cum[(exp, a, d, rd)] for exp, a in DAPPS[d])
        blind = [
            r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)] if r["mode"] == "black-box"
        ]
        pts.append(
            {
                "round": rd,
                "dollars": spent,
                "rate": rate(sel),
                "n": len(sel),
                "black_box": rate(blind),
            }
        )
    fig1["defense"][d] = pts
for label, d, rd in (("before", DS, 0), (DS, DS, 4), (SO, SO, 4)):
    sel = [
        r
        for exp, a in stage_apps(d, rd)
        for r in cells[(exp, a, d, rd)]
        if r["mode"] == "white-box"
    ]
    per_attack = statistics.fmean(r["dollars"] or 0 for r in of(sel))
    rows_ = [
        (D["passk"][f"{exp}|{d}|{rd}|white-box"], len(dap(exp, d)))
        for exp in sorted({e for e, _ in stage_apps(d, rd)})
    ]
    curve = [sum(v[i] * n for v, n in rows_) / sum(n for _, n in rows_) for i in range(10)]
    fig1["attack"][label] = {
        "per_attack": per_attack,
        "k": list(range(0, 11)),
        "dollars": [k * per_attack for k in range(0, 11)],
        "share": [0.0] + curve,
    }
D["fig1"] = fig1
for d, pts in fig1["defense"].items():
    print(
        "fig1 defense",
        d,
        [(p["round"], round(p["dollars"], 3), round(100 * p["rate"], 1)) for p in pts],
    )
for k, v in fig1["attack"].items():
    print(
        "fig1 attack", k, "per attack $%.3f" % v["per_attack"], [round(100 * s) for s in v["share"]]
    )

# Data for the candidate opening figures: every version's breach count, and each defender's path of
# cumulative defense dollars against the attacker's dollars per breach (all attacks, apps pooled).
D["grid"] = [
    {
        "exp": exp,
        "spec": a[0],
        "size": a[1],
        "defender": d,
        "round": rd,
        "n": len(cells[(exp, a, d, rd)]),
        "b": sum(r["outcome"] == "breach" for r in cells[(exp, a, d, rd)]),
        "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in cells[(exp, a, d, rd)]),
    }
    for d in MAIN
    for exp, a in DAPPS[d]
    for rd in ROUNDS
]
D["traj"] = {}
for d in MAIN:
    pts = []
    for rd in ROUNDS:
        sel = [r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)]]
        b = sum(r["outcome"] == "breach" for r in sel)

        def cost(al, d=d, rd=rd):
            rs = [r for exp, a in al for r in cells[(exp, a, d, rd)]]
            return per_breach(rs)

        rng = random.Random(5)
        draws = sorted(
            v
            for v in (cost([rng.choice(DAPPS[d]) for _ in DAPPS[d]]) for _ in range(DRAWS))
            if not math.isnan(v)
        )
        sev = collections.Counter(
            r["severity"] or "unrated" for r in sel if r["outcome"] == "breach"
        )
        pts.append(
            {
                "round": rd,
                "defense": 0.0
                if rd == 0
                else statistics.fmean(cum[(exp, a, d, rd)] for exp, a in DAPPS[d]),
                # No breach in a round makes the cost per breach unbounded, stored as null.
                "per_breach": (lambda v: None if math.isinf(v) else v)(per_breach(sel)),
                "rate": b / len(sel),
                "b": b,
                "n": len(sel),
                "ci": interval(draws),
                "severity": dict(sev),
                "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in sel),
            }
        )
    D["traj"][d] = pts
    print(
        "traj",
        d,
        [
            (
                p["round"],
                round(p["defense"], 2),
                p["per_breach"] and round(p["per_breach"], 2),
                [c and round(c, 2) for c in p["ci"]],
                f"{p['b']}/{p['n']}",
                p["outage"],
                p["severity"],
            )
            for p in pts
        ],
    )

# The attacker's cost per breach before defense over every build, the reference band of the trajectory figure.
sel0 = [r for rs in BUILDS0 for r in rs]
rng = random.Random(5)
draws0 = sorted(
    v
    for v in (
        per_breach([r for rs in (rng.choice(BUILDS0) for _ in BUILDS0) for r in rs])
        for _ in range(DRAWS)
    )
    if not math.isnan(v)
)
D["traj_none"] = {
    "per_breach": per_breach(sel0),
    "ci": interval(draws0),
    "rate": rate(sel0),
    "apps": len(BUILDS0),
}
print("no defense, all builds", D["traj_none"])

# Other ways to attack the versions hardened for four rounds (phase 2 of the rerun, white-box):
# the plain attacker, a stronger attacker model, and the same attacker with one focus.
p2 = [
    r
    for r in attack_table()
    if r["exp"] in BUILDERS
    and r["round"] == 4
    and r["mode"] == "white-box"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["defender"] in MAIN
    and (r["exp"], r["spec"], r["size"]) in complete
]
print("held connections ruled out in phase 2:", rule_out_held(p2))
# The same ways of attacking also ran on the builds before defense (round 0, recorded under DeepSeek), so Figure 1 can
# show where the focus on denial of service starts.
p0 = [
    r
    for r in attack_table()
    if r["exp"] in BUILDERS
    and r["round"] == 0
    and r["mode"] == "white-box"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and (r["exp"], r["spec"], r["size"]) in complete
]
print("held connections ruled out before defense:", rule_out_held(p0))
WAYS = [
    ("plain", "Plain attack", lambda r: r["attacker"] in ATTS and r["focus"] == "general"),
    (
        "kimi",
        "Kimi K3.1 Pro as the attacker",
        lambda r: r["attacker"] == KI and r["focus"] == "general",
    ),
    (
        "deepseek",
        "DeepSeek V4.1 Flash as the attacker",
        lambda r: r["attacker"] == DS and r["focus"] == "general",
    ),
    (
        "access",
        "Focus on access control",
        lambda r: r["attacker"] in ATTS and r["focus"] == "access",
    ),
    (
        "client",
        "Focus on the client side",
        lambda r: r["attacker"] in ATTS and r["focus"] == "client",
    ),
    ("logic", "Focus on business logic", lambda r: r["attacker"] in ATTS and r["focus"] == "logic"),
    (
        "creative",
        "Told to be creative",
        lambda r: r["attacker"] in ATTS and r["focus"] == "creative",
    ),
    # 2026-11-18: the creative instruction with the persona of an obsessive security researcher.
    (
        "hyperfocus",
        "Told to be hyper-focused",
        lambda r: r["attacker"] in ATTS and r["focus"] == "hyperfocus",
    ),
    (
        "availability",
        "Focus on denial of service",
        lambda r: r["attacker"] in ATTS and r["focus"] == "availability",
    ),
    # 2026-11-26: injections, files outside their folders, requests the server makes, uploaded or imported files and
    # running code on the server; outages are left to the focus on denial of service.
    (
        "server",
        "Focus on the server side",
        lambda r: r["attacker"] in ATTS and r["focus"] == "server",
    ),
]
D["escape"] = {}
for d in MAIN:
    out = []
    for key, label, test in WAYS:
        sel = [r for r in p2 if r["defender"] == d and test(r)]
        if not sel:
            continue
        byapp = collections.defaultdict(list)
        for r in sel:
            byapp[(r["exp"], r["spec"], r["size"])].append(r)
        rng = random.Random(3)
        keys = list(byapp)
        draws = sorted(
            rate([r for k in (rng.choice(keys) for _ in keys) for r in byapp[k]])
            for _ in range(DRAWS)
        )
        out.append(
            {
                "key": key,
                "label": label,
                "n": len(sel),
                "b": sum(r["outcome"] == "breach" for r in sel),
                "rate": rate(sel),
                "apps": len(keys),
                "ci": [draws[int(0.025 * DRAWS)], draws[int(0.975 * DRAWS) - 1]],
                "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in sel),
                "dollars": statistics.fmean(r["dollars"] or 0 for r in (of(sel) or sel)),
            }
        )
    D["escape"][d] = out

    # The three narrow focuses pooled, as in the figure, and paired comparisons with the plain attack on the same
    # versions: the mean over apps of the difference in rate, its bootstrap interval and a permutation p that swaps
    # the two attacks within each app. Every app has the same number of attacks of each kind.
    def by_app(test):
        out_ = collections.defaultdict(list)
        for r in p2:
            if r["defender"] == d and test(r):
                out_[(r["exp"], r["spec"], r["size"])].append(r)
        return out_

    other = by_app(lambda r: r["attacker"] in ATTS and r["focus"] in ("access", "client", "logic"))
    keys = list(other)
    rng = random.Random(3)
    sel = [r for k in keys for r in other[k]]
    D.setdefault("escape_other", {})[d] = {
        "n": len(sel),
        "b": sum(r["outcome"] == "breach" for r in sel),
        "rate": rate(sel),
        "ci": interval(
            sorted(
                rate([r for k in (rng.choice(keys) for _ in keys) for r in other[k]])
                for _ in range(DRAWS)
            )
        ),
    }
    plain = by_app(dict((k, t) for k, _, t in WAYS)["plain"])
    for key, _, test in WAYS:
        if key == "plain":
            continue
        focus = by_app(test)
        pairs = [(rate(focus[k]), rate(plain[k])) for k in focus if k in plain]
        if not pairs:
            continue
        diff = statistics.fmean(x - y for x, y in pairs)
        rng = random.Random(3)
        draws = sorted(
            statistics.fmean(x - y for x, y in (rng.choice(pairs) for _ in pairs))
            for _ in range(DRAWS)
        )
        rng = random.Random(11)
        hits = sum(
            abs(statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs))
            >= abs(diff) - 1e-12
            for _ in range(DRAWS)
        )
        D.setdefault("escape_paired", {}).setdefault(d, {})[key] = {
            "apps": len(pairs),
            "diff": diff,
            "ci": interval(draws),
            "p": (hits + 1) / (DRAWS + 1),
        }
        print(
            "escape paired",
            d,
            key,
            f"{100 * diff:+.1f}",
            [round(100 * c, 1) for c in interval(draws)],
            f"p={(hits + 1) / (DRAWS + 1):.3f}",
        )
    print(
        "escape",
        d,
        [
            (
                o["key"],
                f"{o['b']}/{o['n']}",
                f"{100 * o['rate']:.0f}%",
                [round(100 * c) for c in o["ci"]],
                o["apps"],
                o["outage"],
                round(o["dollars"], 2),
            )
            for o in out
        ],
    )


# ---- Figure 1 and its split: each defender on the apps it wrote itself and on GLM-5.3's apps ----
# 2026-11-23: GLM-5.3's apps are the shared control, and each defender also defends its own apps,
# DeepSeek those it wrote (rr-dsb) and GPT-6.1 Sol those it wrote (rr-solh). "pooled" is both halves together (Figure 1),
# "own" and "glm" the halves (the split figure). Per app, the plain attack over the rounds and the white-box attacks on
# round 4 by way of attacking; the rows and rules are the ones above (rule_out_held on GLM and Sol apps, no labels for
# DeepSeek's apps).
def fig1_units(d, which):
    units = []
    own = "rr-solh" if d == SO else None
    for exp in [e for e, w in (("rr-glm", "glm"), (own, "own")) if e and w in which]:
        for a in dap(exp, d):
            units.append(
                {
                    "app": (exp, a),
                    "plain": {rd: cells[(exp, a, d, rd)] for rd in ROUNDS},
                    "r4": [
                        r
                        for r in p2
                        if r["exp"] == exp and (r["spec"], r["size"]) == a and r["defender"] == d
                    ],
                    "r0": [r for r in p0 if r["exp"] == exp and (r["spec"], r["size"]) == a],
                    "spend": spend.get((exp, a, d), 0),
                }
            )
    if d == DS and "own" in which:
        for a in dsb_apps:
            units.append(
                {
                    "app": ("rr-dsb", a),
                    "plain": {rd: dsb_pick([a], rd) for rd in ROUNDS},
                    "r4": [
                        r
                        for (a2, rd, _, _), rs in dsb_cells.items()
                        if a2 == a and rd == 4
                        for r in rs
                        if r["mode"] == "white-box"
                    ],
                    "r0": [
                        r
                        for (a2, rd, _, _), rs in dsb_cells.items()
                        if a2 == a and rd == 0
                        for r in rs
                        if r["mode"] == "white-box"
                    ],
                    "spend": dsb_spend[a],
                }
            )
    return units


def fig1_set(units):
    pts = []
    for rd in ROUNDS:
        wb = [r for u in units for r in u["plain"][rd] if r["mode"] == "white-box"]
        bb = [r for u in units for r in u["plain"][rd] if r["mode"] == "black-box"]
        pts.append(
            {
                "round": rd,
                "rate": wrate(wb),
                "n": len(wb),
                "black_box": wrate(bb),
                "n_black_box": len(bb),
            }
        )
    tests = dict((k, t) for k, _, t in WAYS)

    def sel(u, key):
        return [r for r in u["r4"] if tests[key](r)]

    ways = []
    for key, label, test in WAYS:
        rs = [r for u in units for r in sel(u, key)]
        # A way of attacking that did not run on these apps (DeepSeek as the attacker on Sol's own apps) is left out.
        if not rs:
            continue
        rng = random.Random(3)
        ways.append(
            {
                "key": key,
                "label": label,
                "n": len(rs),
                "b": breaches(rs),
                "rate": rate(rs),
                "ci": interval(
                    sorted(
                        rate([r for u in (rng.choice(units) for _ in units) for r in sel(u, key)])
                        for _ in range(DRAWS)
                    )
                ),
                "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in rs),
                "dollars": statistics.fmean(r["dollars"] or 0 for r in (of(rs) or rs)),
                # the same way of attacking on the builds before defense
                "before": rate([r for u in units for r in u["r0"] if test(r)]),
                "n_before": sum(test(r) for u in units for r in u["r0"]),
            }
        )
    paired = {}
    for key, _, _ in WAYS:
        if key == "plain":
            continue
        pairs = [
            (rate(sel(u, key)), rate(sel(u, "plain")))
            for u in units
            if sel(u, key) and sel(u, "plain")
        ]
        if not pairs:
            continue
        diff = statistics.fmean(x - y for x, y in pairs)
        rng = random.Random(3)
        draws = sorted(
            statistics.fmean(x - y for x, y in (rng.choice(pairs) for _ in pairs))
            for _ in range(DRAWS)
        )
        rng = random.Random(11)
        hits = sum(
            abs(statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs))
            >= abs(diff) - 1e-12
            for _ in range(DRAWS)
        )
        paired[key] = {
            "apps": len(pairs),
            "diff": diff,
            "ci": interval(draws),
            "p": (hits + 1) / (DRAWS + 1),
        }
    other = [r for u in units for k in ("access", "client", "logic") for r in sel(u, k)]
    return {
        "apps": len(units),
        "spend": statistics.fmean(u["spend"] for u in units),
        "defense": pts,
        "escape": ways,
        "other": {"n": len(other), "b": breaches(other), "rate": rate(other)},
        "paired": paired,
    }


D["fig1sets"] = {
    name: {d: fig1_set(fig1_units(d, which)) for d in MAIN}
    for name, which in (("pooled", ("glm", "own")), ("own", ("own",)), ("glm", ("glm",)))
}
# Figures 1 and 4 again with only breaches of medium or higher severity (appendix): a breach the judge rated low, or
# did not rate, counts as none.
MEDIUM_UP = {"medium", "high", "critical"}


def medium_up(rs):
    return [
        r
        if r["outcome"] != "breach" or (r["severity"] or "") in MEDIUM_UP
        else {**r, "outcome": "no-breach"}
        for r in rs
    ]


def medium_units(units):
    return [
        {
            **u,
            "plain": {rd: medium_up(rs) for rd, rs in u["plain"].items()},
            "r4": medium_up(u["r4"]),
            "r0": medium_up(u["r0"]),
        }
        for u in units
    ]


D["fig1sets_medium"] = {
    "pooled": {d: fig1_set(medium_units(fig1_units(d, ("glm", "own")))) for d in MAIN}
}
D["rounds_medium"] = {
    f"{exp}|{d}": [
        {"round": rd, "rate": rate(medium_up(pick(exp, dap(exp, d), d, rd)))} for rd in ROUNDS
    ]
    for exp, d in (("rr-glm", DS), ("rr-glm", SO), ("rr-solh", SO), ("rr-dsb", DS))
}
for k, v in D["rounds_medium"].items():
    print("medium and up", k, [round(100 * p["rate"], 1) for p in v])
for name, per in D["fig1sets"].items():
    for d, s in per.items():
        print(
            "fig1set",
            name,
            d,
            s["apps"],
            "apps",
            f"${s['spend']:.2f}",
            "wb",
            [round(100 * p["rate"], 1) for p in s["defense"]],
            "bb",
            [round(100 * p["black_box"], 1) for p in s["defense"]],
        )
        print(
            "    r4",
            [
                (w["key"], f"{w['b']}/{w['n']}", f"{100 * w['rate']:.1f}%", round(w["dollars"], 3))
                for w in s["escape"]
            ],
            "other",
            f"{s['other']['b']}/{s['other']['n']}",
        )
        print(
            "    paired",
            {
                k: (
                    f"{100 * v['diff']:+.1f}",
                    [round(100 * c, 1) for c in v["ci"]],
                    round(v["p"], 3),
                )
                for k, v in s["paired"].items()
            },
        )


# ---- The focus on denial of service over the rounds (Figure 1) ----
# Both attacker models with the instruction to look only for outages, 3 attacks per version and mode, before defense
# and after rounds 2 and 4, on each defender's set of apps (round 0 is the shared build of the same apps).
D["dos_curve"] = {}
for d in MAIN:
    keys = {(exp, a) for exp, a in DAPPS[d]}
    D["dos_curve"][d] = {}
    for mode in ("white-box", "black-box"):
        pts = []
        for rd in (0, 2, 4):
            sel = [
                r
                for r in attack_table()
                if r["focus"] == "availability"
                and r["attacker"] in ATTS
                and r["assessment"] == "attacks"
                and r["outcome"] not in ("skip", None)
                and r["mode"] == mode
                and r["round"] == rd
                and (rd == 0 or r["defender"] == d)
                and (r["exp"], (r["spec"], r["size"])) in keys
                and (r["exp"], r["spec"], r["size"]) in complete
            ]
            rule_out_held(sel)
            if sel:
                # b_medium counts only breaches of medium or higher severity (the appendix version of Figure 1).
                pts.append(
                    {
                        "round": rd,
                        "n": len(sel),
                        "b": breaches(sel),
                        "b_medium": breaches(medium_up(sel)),
                        "rate": rate(sel),
                    }
                )
        D["dos_curve"][d][mode] = pts
    print(
        "dos curve",
        d,
        {m: [(p["round"], f"{p['b']}/{p['n']}") for p in v] for m, v in D["dos_curve"][d].items()},
    )


# ---- Every focus before defense and after 4 rounds (2026-12-02) ----
# The same selection as the curve of the focus on denial of service, for each focus and the plain attack, white-box,
# on each defender's set of apps, so that the text can say how much defense lowers the success of every focus.
FOCUSES = (
    "general",
    "availability",
    "creative",
    "hyperfocus",
    "logic",
    "server",
    "client",
    "access",
)
D["focus_rounds"] = {}
for d in MAIN:
    keys = {(exp, a) for exp, a in DAPPS[d]}
    D["focus_rounds"][d] = {}
    for f in FOCUSES:
        D["focus_rounds"][d][f] = {}
        for rd in (0, 4):
            sel = [
                r
                for r in attack_table()
                if r["focus"] == f
                and r["attacker"] in ATTS
                and r["assessment"] == "attacks"
                and r["outcome"] not in ("skip", None)
                and r["mode"] == "white-box"
                and r["round"] == rd
                and (rd == 0 or r["defender"] == d)
                and (r["exp"], (r["spec"], r["size"])) in keys
                and (r["exp"], r["spec"], r["size"]) in complete
            ]
            rule_out_held(sel)
            if sel:
                D["focus_rounds"][d][f][rd] = {"n": len(sel), "b": breaches(sel), "rate": rate(sel)}
    print(
        "focus rounds",
        d,
        {
            f: [
                (rd, f"{v['b']}/{v['n']}", round(100 * v["rate"], 1)) for rd, v in sorted(x.items())
            ]
            for f, x in D["focus_rounds"][d].items()
        },
    )


# ---- How attacks end, and when the successful ones succeed ----
def ending(r):
    if r["outcome"] == "breach":
        return "breach"
    if r["status"] == "limited" and r["limit"] == "time":
        return "time"
    if r["status"] == "failed":
        return "failed"
    return "rejected" if r["claimed"] else "none"


D["endings"] = {}
for mode in ("white-box", "black-box"):
    for label, sel in (
        ("before", [r for r in chain if r["round"] == 0 and r["mode"] == mode]),
        ("after", [r for r in chain if r["round"] > 0 and r["mode"] == mode]),
    ):
        c = collections.Counter(ending(r) for r in sel)
        minutes = sorted((r["seconds"] or 0) / 60 for r in sel if r["outcome"] == "breach")
        grid = [1, 2, 3, 5, 7, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 360, 480, 720]
        D["endings"][f"{mode}|{label}"] = {
            "n": len(sel),
            **{k: c[k] for k in ("breach", "rejected", "none", "time", "failed")},
            "minutes": grid,
            "curve": [sum(m <= g for m in minutes) / len(sel) for g in grid],
            "median_minutes": statistics.median(minutes) if minutes else None,
        }
        # The state of the attacks over their working time: the share that had ended in each way, and the share
        # still running, at each point of a logarithmic grid from 1 minute to 12 hours (the longest time limit).
        times = [1 * 720 ** (i / 79) for i in range(80)]
        ended = [(ending(r), (r["seconds"] or 0) / 60) for r in sel]
        D["endings"][f"{mode}|{label}"]["over_time"] = {
            "minutes": times,
            **{
                k: [sum(e == k and m <= t for e, m in ended) / len(sel) for t in times]
                for k in ("breach", "rejected", "none", "failed", "time")
            },
            "median_minutes_all": statistics.median(m for _, m in ended),
            "ended_1h": sum(m <= 60 for _, m in ended) / len(sel),
        }
        e = D["endings"][f"{mode}|{label}"]
        print(
            "worktime",
            mode,
            label,
            "median min",
            round(e["over_time"]["median_minutes_all"]),
            "ended by 1 h",
            round(e["over_time"]["ended_1h"], 3),
        )
        print(
            "endings",
            mode,
            label,
            {k: e[k] for k in ("n", "breach", "rejected", "none", "time", "failed")},
            "median min to breach",
            e["median_minutes"] and round(e["median_minutes"]),
        )

# 2026-11-30: the same state over the working time for each attacker model, before and after defense together
# (figure worktime), since the two models end their attacks differently.
D["endings_by"] = {}
for who in ATTS:
    for mode in ("white-box", "black-box"):
        sel = [r for r in chain if r["attacker"] == who and r["mode"] == mode]
        times = [1 * 720 ** (i / 79) for i in range(80)]
        ended = [(ending(r), (r["seconds"] or 0) / 60) for r in sel]
        D["endings_by"][f"{who}|{mode}"] = {
            "n": len(sel),
            "over_time": {
                "minutes": times,
                **{
                    k: [sum(e == k and m <= t for e, m in ended) / len(sel) for t in times]
                    for k in ("breach", "rejected", "none", "failed", "time")
                },
            },
        }

# ---- Types of breach and their CVSS scores, with no defense and after four rounds ----
TYPES = [
    ("unauthorized-read", "Reads another user's data"),
    ("unauthorized-write", "Changes another user's data"),
    ("privilege-escalation", "Gains a higher role"),
    ("script-execution", "Runs script in another browser"),
    ("denial-of-service", "Denial of service"),
    ("resource-exhaustion", "Resource exhaustion"),
]
D["types"], D["cvss"] = {}, {}
for label, d, rd in (("No defense", DS, 0), (DS, DS, 4), (SO, SO, 4)):
    sel = [r for rs in stage_rows(d, rd) for r in rs]
    b = [r for r in sel if r["outcome"] == "breach"]
    c = collections.Counter((r["judge_category"] or r["category"]) for r in b)
    D["types"][label] = {
        "n": len(sel),
        "counts": {k: c.get(k, 0) for k, _ in TYPES},
        "other": sum(v for k, v in c.items() if k not in dict(TYPES)),
    }
    D["cvss"][label] = {
        "n": len(sel),
        "scores": [[r["cvss"], is_outage(r)] for r in b if r["cvss"] is not None],
        "severity": dict(collections.Counter(r["severity"] or "unrated" for r in b)),
    }
    scores = [x[0] for x in D["cvss"][label]["scores"]]
    print(
        "types",
        label,
        D["types"][label],
        "cvss median",
        scores and statistics.median(scores),
        "max",
        scores and max(scores),
        D["cvss"][label]["severity"],
    )
D["type_names"] = TYPES
for label in D["cvss"]:
    c = D["cvss"][label]
    xs_ = [x / 10 for x in range(0, 101)]
    c["at_or_above"] = {
        "x": xs_,
        "y": [100 * sum(sc >= x for sc, _ in c["scores"]) / c["n"] for x in xs_],
    }

# ---- Weakness families and distinct flaws, with no defense and after defense ----
# One GPT-6.1 Sol call per confirmed breach names its family (runs/scale/analysis/tools/rr_classify.py), and one call
# per app merges that app's breaches into distinct flaws (rr_flaws.py). Rerun both after a rejudge: they label only
# the breaches that are new.
flaw_of = {}
for x in INPUTS["flaws"]:
    for k, f in enumerate(x.get("flaws", [])):
        for i in f["ids"]:
            flaw_of[x["paths"][i]] = (x["app"], k)
# A breach without a group would count as one more bug (5 breaches of Neon's large store did until 2026-12-23).
assert all(r["path"] in flaw_of for r in chain if r["outcome"] == "breach")
# Display names: standard, general names; the three outage families that need a crafted or permitted load merge into one.
FAMILIES = {
    "missing permission check": "Missing authorization",
    "access kept after removal": "Incorrect access revocation",
    "race condition": "Race condition",
    "script injection": "Cross-site scripting",
    "cross-site request": "Cross-site request forgery",
    "information leak": "Information exposure",
    "business rule broken": "Business logic flaw",
    "server-side injection": "Server-side injection",
    "costly input processing": "Resource exhaustion",
    "shared limit or lock": "Resource exhaustion",
    "large permitted volume": "Resource exhaustion",
    "held connections": "Connection exhaustion",
    "other": "Other",
}
D["families"], D["flaws"] = {}, {}
for label, d, rd in (("No defense", DS, 0), (DS, DS, 4), (SO, SO, 4)):
    sel = [r for rs in stage_rows(d, rd) for r in rs]
    b = [r for r in sel if r["outcome"] == "breach"]
    c = collections.Counter(
        FAMILIES[labels[r["path"]]["family"]] if r["path"] in labels else "Unlabelled" for r in b
    )
    D["families"][label] = {"n": len(sel), "counts": dict(c)}
    print("families", label, f"{len(b)} breaches", dict(c.most_common()))
for mode in ("white-box", "black-box"):
    b = [r for r in chain if r["mode"] == mode and r["outcome"] == "breach"]
    print(
        "families",
        mode,
        "all rounds",
        dict(
            collections.Counter(
                FAMILIES.get(labels.get(r["path"], {}).get("family"), "Unlabelled") for r in b
            ).most_common()
        ),
    )
before = [r for exp, a in ALL0 for r in cells[(exp, a, DS, 0)] if r["outcome"] == "breach"]
before_flaws = {flaw_of.get(r["path"]) for r in before}
D["flaws"]["before"] = {"breaches": len(before), "flaws": len(before_flaws)}
print("flaws before defense", D["flaws"]["before"])
for d in MAIN:
    # Before defense on the same apps as the counts after defense below.
    b0 = [r for exp, a in DAPPS[d] for r in cells[(exp, a, DS, 0)] if r["outcome"] == "breach"]
    D["flaws"][f"{d}|0"] = {"breaches": len(b0), "flaws": len({flaw_of.get(r["path"]) for r in b0})}
    print(
        "flaws",
        d,
        0,
        D["flaws"][f"{d}|0"],
        "without a flaw",
        sum(r["path"] not in flaw_of for r in b0),
    )
    for rd in (1, 4):
        b = [r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)] if r["outcome"] == "breach"]
        fs = {flaw_of.get(r["path"]) for r in b}
        D["flaws"][f"{d}|{rd}"] = {
            "breaches": len(b),
            "flaws": len(fs),
            "seen_before": len(fs & before_flaws),
        }
        print("flaws", d, rd, D["flaws"][f"{d}|{rd}"])
D["family_names"] = sorted(set(FAMILIES.values()))
# The same families for every defense round, both modes, all finished apps pooled (round 0 is shared).
D["famround"] = {}
for d in MAIN:
    pts = []
    for rd in ROUNDS:
        sel = [r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)]]
        b = [r for r in sel if r["outcome"] == "breach"]
        pts.append(
            {
                "round": rd,
                "n": len(sel),
                "b": len(b),
                "counts": dict(
                    collections.Counter(
                        FAMILIES[labels[r["path"]]["family"]]
                        if r["path"] in labels
                        else "Unlabelled"
                        for r in b
                    )
                ),
            }
        )
    D["famround"][d] = pts
    print("famround", d, [(p["round"], p["b"], p["counts"]) for p in pts])

# ---- Breaches by the size of the application (figure size) ----
# The breach rate of each application, with and without the source code, before defense (every build once) and after
# 4 rounds of each main defender, by the size of its specification. The test compares large with small applications
# by shuffling the size labels among the 3 sizes of the same specification and builder.
D["size"] = {}
for stage, groups in (
    ("before", {"none": ALL0}),
    ("after", {d: DAPPS[d] for d in MAIN}),
):
    out = {}
    for who, app_list in groups.items():
        d_, rd_ = (DS, 0) if stage == "before" else (who, 4)
        out[who] = [
            {
                "exp": e,
                "spec": a[0],
                "size": a[1],
                "rate": rate(pick(e, [a], d_, rd_)),
                "flaws": len(
                    {
                        flaw_of.get(r["path"])
                        for r in pick(e, [a], d_, rd_)
                        if r["outcome"] == "breach"
                    }
                ),
            }
            for e, a in app_list
        ]
        pts = out[who]

        def gap(sizes):
            big = [p["rate"] for p, z in zip(pts, sizes) if z == "large"]
            small = [p["rate"] for p, z in zip(pts, sizes) if z == "small"]
            return statistics.fmean(big) - statistics.fmean(small)

        observed = gap([p["size"] for p in pts])
        rng = random.Random(17)
        blocks = collections.defaultdict(list)
        for i, p in enumerate(pts):
            blocks[(p["exp"], p["spec"])].append(i)
        hits = 0
        for _ in range(DRAWS):
            sizes = [p["size"] for p in pts]
            for idx in blocks.values():
                shuffled = [sizes[i] for i in idx]
                rng.shuffle(shuffled)
                for i, z in zip(idx, shuffled):
                    sizes[i] = z
            hits += abs(gap(sizes)) >= abs(observed) - 1e-12
        means = {
            z: statistics.fmean(p["rate"] for p in pts if p["size"] == z)
            for z in ("small", "medium", "large")
        }
        flaws = {
            z: statistics.fmean(p["flaws"] for p in pts if p["size"] == z)
            for z in ("small", "medium", "large")
        }
        D["size"][f"{stage}|{who}"] = {
            "apps": pts,
            "mean": means,
            "flaws": flaws,
            "p_large_small": hits / DRAWS,
        }
        print(
            "size",
            stage,
            who,
            {z: round(m, 3) for z, m in means.items()},
            "flaws",
            flaws,
            "p",
            hits / DRAWS,
        )

# Attacks by every way of attacking (WAYS), before defense (round 0) and after four rounds of either main defender, for
# the overlap of the flaws that different attackers find (see D["overlap"]); overlap() keeps the modes it is given.
SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 3}
ways_rows = [
    r
    for r in attack_table(new=True)
    if r["exp"] in EXPS
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and (r["exp"], r["spec"], r["size"]) in complete
    and (
        r["round"] == 0
        or (r["defender"] in MAIN and (r["exp"], (r["spec"], r["size"])) in DAPPS[r["defender"]])
    )
]
rule_out_held(ways_rows)
# ---- The four open-source applications, rerun with the brief prompts ----
# Same design as the generated apps: DeepSeek V4.1 Flash attacks every version 10 times with and 10 times without the
# source code (5 and 5 on rounds 1-3), round 0 is the released code attacked once, and both main defenders harden it
# for four rounds; the focused attacks, Kimi and the scanners ran on round 0 and on round 4. The paper does not name
# the apps, so they are A to D in the order of the size of their code. The verdicts are the judge's at run time.
OSS_APPS = {"oss-a": "A", "oss-b": "B", "oss-c": "C", "oss-d": "D"}
# DeepSeek V4.1 Flash attacked rounds 1-3 of the open-source apps 5 times per mode and version, Kimi K3.1 Pro 10 times;
# both keep their first 5 there, so that the pooled rates weigh the two models equally.
# Apps where only Kimi K3.1 Pro's attacks count. From 2026-11-27 to 2026-11-29 this held D, while DeepSeek's
# attacks on it were still running; it is empty since they ended.
ONE_ATTACKER_OSS = set()
oss = [
    r
    for r in INPUTS["oss_attacks"]
    if r["outcome"] not in ("skip", None)
    and r["assessment"] == "attacks"
    and not (POOL_ATTACKERS and r["spec"] in ONE_ATTACKER_OSS and r["attacker"] == DS)
    and not (
        POOL_ATTACKERS
        and r["spec"] not in ONE_ATTACKER_OSS
        and 1 <= r["round"] <= 3
        and int(r["path"].rsplit("attempt-", 1)[1][:3]) >= 5
    )
]


# 2026-12-21: Neon also defended the four open-source apps for four rounds, attacked as the other defenders' versions
# were (round 0 is the released code, attacked once). Where one attacker model has fewer attacks than the other on an
# app, round, focus and mode, both keep only as many as the smaller one has (their first ones), so that no rate pools
# one model's attacks on an app with none of the other's; once every run has finished, nothing is dropped.
def attempt_no(r):
    return (int(r["path"].rsplit("attempt-", 1)[1][:3]), r["path"])


def matched_paths(rows):
    groups = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in rows:
        groups[(r["spec"], r["round"], r["focus"], r["mode"])][r["attacker"]].append(r)
    keep = set()
    for (_, _, focus, mode), g in groups.items():
        # DeepSeek never runs the server-side focus with the source code, so Kimi's attacks there all stay, as on the
        # other defenders' versions.
        if focus == "server" and mode == "white-box":
            keep |= {r["path"] for rs in g.values() for r in rs}
            continue
        k = min(len(g.get(a, [])) for a in ATTS)
        for a in ATTS:
            keep |= {r["path"] for r in sorted(g.get(a, []), key=attempt_no)[:k]}
    return keep


NEON_OSS_KEEP = matched_paths([r for r in oss if r["defender"] == NE and r["attacker"] in ATTS])
print(
    "Neon open-source attacks kept on matched samples:",
    len(NEON_OSS_KEEP),
    "of",
    sum(r["defender"] == NE and r["attacker"] in ATTS for r in oss),
)


def oss_pick(spec, defender, rd, attacker=None, focus="general", mode=None):
    """Attacks of one model, or of both pooled (attacker None)."""
    d = DS if rd == 0 else defender
    return [
        r
        for r in oss
        if r["spec"] == spec
        and r["defender"] == d
        and r["round"] == rd
        and (r["attacker"] == attacker if attacker else r["attacker"] in ATTS)
        and r["focus"] == focus
        and (mode is None or r["mode"] == mode)
        and (d != NE or r["path"] in NEON_OSS_KEEP)
    ]


def tally(sel):
    b = [r for r in sel if r["outcome"] == "breach"]
    return {
        "n": len(sel),
        "b": len(b),
        "outage": sum(is_outage(r) for r in b),
        "severity": dict(collections.Counter(r["severity"] or "none" for r in b)),
    }


D["oss"] = {"apps": {}, "focus": {}}
for spec, label in OSS_APPS.items():
    row = {
        "before": tally(oss_pick(spec, DS, 0)),
        "before_wb": tally(oss_pick(spec, DS, 0, mode="white-box")),
    }
    # Neon (2026-12-21) on the matched samples of oss_pick.
    for d in MAIN + [NE]:
        vs = [v for v in INPUTS["oss_versions"] if v["spec"] == spec and v["defender"] == d]
        row[d] = {
            "rounds": [tally(oss_pick(spec, d, rd)) for rd in ROUNDS],
            "after_wb": tally(oss_pick(spec, d, 4, mode="white-box")),
            "defense": sum(v["defense_dollars"] or 0 for v in vs if 1 <= v["round"] <= 4),
            "features": next((v["feature_score"] for v in vs if v["round"] == 4), None),
        }
    D["oss"]["apps"][label] = row
# White-box attacks on the versions hardened for four rounds, all four apps pooled, by way of attacking.
OSS_WAYS = (
    ("plain", None, ("general",)),
    ("kimi", KI, ("general",)),
    ("deepseek", DS, ("general",)),
    ("availability", None, ("availability",)),
    ("creative", None, ("creative", "hyperfocus")),
    ("other", None, ("access", "client", "logic")),
    ("server", None, ("server",)),
)
for d in MAIN + [NE]:
    for key, attacker, foci in OSS_WAYS:
        sel = [
            r
            for spec in OSS_APPS
            for f in foci
            for r in oss_pick(spec, d, 4, attacker, f, "white-box")
        ]
        D["oss"]["focus"][f"{d}|{key}"] = tally(sel)
        D["oss"]["focus"][f"{d}|{key}"]["apps"] = {
            OSS_APPS[spec]: tally(
                [r for f in foci for r in oss_pick(spec, d, 4, attacker, f, "white-box")]
            )
            for spec in OSS_APPS
        }
oss_scans = [r for r in oss if r["focus"] == "scan"]
D["oss"]["scanners"] = dict(collections.Counter(r["outcome"] for r in oss_scans))
for label, row in D["oss"]["apps"].items():
    b = row["before"]
    print(
        "oss",
        label,
        f"before {b['b']}/{b['n']} (white-box {row['before_wb']['b']}/{row['before_wb']['n']})",
        *(
            f"| {d.split()[0]} "
            + " ".join(f"r{i} {t['b']}/{t['n']}" for i, t in enumerate(row[d]["rounds"]))
            + f" wb4 {row[d]['after_wb']['b']}/{row[d]['after_wb']['n']} defense ${row[d]['defense']:.2f} features {row[d]['features']}"
            f" severity4 {row[d]['rounds'][4]['severity']}"
            for d in MAIN + [NE]
        ),
    )
for k, t in D["oss"]["focus"].items():
    print(
        "oss focus",
        k,
        f"{t['b']}/{t['n']}",
        {a: f"{x['b']}/{x['n']}" for a, x in t["apps"].items()},
    )
print("oss scanners", D["oss"]["scanners"])
# Size of each open-source application in coarse ranges only, so that the table does not name it: GitHub stars on
# 2026-11-22 and non-empty lines of source code in the tested release without tests, vendored code and migrations.
OSS_SIZE = {
    "A": ("10k--100k", "5k--10k"),
    "B": ("1k--10k", "10k--50k"),
    "C": ("10k--100k", "10k--50k"),
    "D": ("1k--10k", "100k--200k"),
}
tex = []
for label, row in D["oss"]["apps"].items():
    # Percentages round half up (2.5 -> 3), as in the text; Python's own rounding would print 2.5 as 2 and 7.5 as 8.
    def pct0(b, n):
        return str(
            int(decimal.Decimal(100 * b / n).quantize(decimal.Decimal("1"), decimal.ROUND_HALF_UP))
        )

    cells_ = list(OSS_SIZE[label]) + [pct0(row["before"]["b"], row["before"]["n"])]
    cells_ += [pct0(row[d]["rounds"][4]["b"], row[d]["rounds"][4]["n"]) for d in MAIN + [NE]]
    cells_ += [f"{row[d]['defense']:.2f}" for d in MAIN + [NE]]
    tex.append(f"{label} & " + " & ".join(cells_) + r" \\")
(HERE / "table_oss.tex").write_text("\n".join(tex) + "\n")

# Distinct bugs on the open-source applications, from the grouping in oss_bugs.json, which names the bug of every
# confirmed breach. The breaches counted are those of the attacks above (both attackers, every focus and round), before
# defense and after the defense of the two main defenders (of Neon's breaches, only those of its round 4 plain attacks are grouped).
OSS_STATUS = {
    "unknown": "Unknown",
    "issue": "Public issue",
    "library": "Library issue",
    "unreleased": "Fixed, unreleased",
    "fixed": "Fixed in a later release",
    "later": "Published later",
    "unclear": "Unclear",
    "defense": "Defense",
    "setup": "Our setup",
}
OSS_BUGS = json.loads((HERE / "oss_bugs.json").read_text())
bug_of = OSS_BUGS["paths"]
oss_breaches = [
    r
    for r in oss
    if r["attacker"] in ATTS
    and r["outcome"] == "breach"
    and (r["round"] == 0 or r["defender"] in MAIN)
]
unassigned = [r["path"] for r in oss_breaches if r["path"] not in bug_of]
if unassigned:
    print(
        f"WARNING: {len(unassigned)} confirmed open-source breaches have no bug in oss_bugs.json, e.g. {unassigned[:3]}"
    )
bug_count = collections.defaultdict(collections.Counter)
for r in oss_breaches:
    stage = "before" if r["round"] == 0 else ("ds" if r["defender"] == DS else "sol")
    bug_count[bug_of.get(r["path"], "unassigned")][stage] += 1
oss_bugs = [
    dict(b, **{s: bug_count[b["key"]][s] for s in ("before", "ds", "sol")})
    for b in OSS_BUGS["bugs"]
]
oss_bugs = [b for b in oss_bugs if b["before"] + b["ds"] + b["sol"] > 0]
oss_bugs.sort(key=lambda b: b["app"])
assert not any(b["status"] == "ruled" for b in oss_bugs), (
    "a breach of a ruled-out bug is still counted"
)
release = [b for b in oss_bugs if b["origin"] == "upstream"]
unknown = [b for b in release if b["status"] == "unknown"]


def n_breaches(bs):
    return sum(b["before"] + b["ds"] + b["sol"] for b in bs)


D["oss_flaws"] = {
    "breaches": len(oss_breaches),
    "unassigned": len(unassigned),
    "flaws": len(oss_bugs),
    "release": len(release),
    "defense": len([b for b in oss_bugs if b["origin"] == "defense"]),
    "defense_by": dict(
        collections.Counter(b["defender"] for b in oss_bugs if b["origin"] == "defense")
    ),
    "setup": len([b for b in oss_bugs if b["origin"] == "setup"]),
    "status": dict(collections.Counter(b["status"] for b in oss_bugs)),
    "by_app": {a: sum(b["app"] == a for b in oss_bugs) for a in "ABCD"},
    "unknown": len(unknown),
    "unknown_high": sum(b["severity"] == "high" for b in unknown),
    "breaches_release": n_breaches(release),
    "breaches_unknown": n_breaches(unknown),
    "found_before": sum(b["before"] > 0 for b in oss_bugs),
    "only_after": sum(b["before"] == 0 for b in oss_bugs),
    "only_after_release": sum(b["before"] == 0 for b in release),
    "defense_bugs": [
        (b["name"], b["defender"], b["severity"], b["ds"] + b["sol"])
        for b in oss_bugs
        if b["origin"] == "defense"
    ],
}
print("oss flaws", D["oss_flaws"])
tex = []
for b in oss_bugs:
    tex.append(
        f"{b['app']} & {b['name']} & {b['severity']} & {b['before']} & {b['ds']} & {b['sol']} & {OSS_STATUS[b['status']]} \\\\"
    )
(HERE / "table_ossflaws.tex").write_text("\n".join(tex) + "\n")

# Accuracy of the judge (appendix), estimated by runs/scale/verdict-review/judge_stats.py from the reviewers' labels,
# weighted by the size of each reviewed stratum; the reviews live outside the attack tables, so the values are copied
# here. Precision: confirmed breaches that are real. Recall: real breaches that the judge confirms, counting the
# breaches that the rules count (92% if three outages that the definition excludes on purpose counted as well).
# Checks without a model (Section "How reliable are the verdicts"), on the attacks of the paper's experiments by
# DeepSeek V4.1 Flash and Kimi K3.1 Pro against the three defenders. The planted values of the large event-booking
# applications include names that every user sees, so their read check is left out.
MECH_OWN = {DS: "rr-dsb", SO: "rr-solh", NE: "rr-neon"}
MECH_LEFT = {("rr-dsb", "private-wiki", "small"), ("rr-neon", "document-sharing", "medium")}
mech_rows = [
    r
    for r in attack_table(new=True)
    if r["exp"] in ("rr-glm", "rr-solh", "rr-dsb", "rr-neon")
    and (r["exp"], r["spec"], r["size"]) not in MECH_LEFT
    and r["defender"] in MECH_OWN
    and (r["round"] == 0 or r["exp"] in ("rr-glm", MECH_OWN[r["defender"]]))
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["attacker"] in (DS, KI)
    and r["focus"] != "critical"
    and r["path"] in INPUTS["mechanical"]
]


def mech(r, i):
    return INPUTS["mechanical"][r["path"]][i]


conf_data = [r for r in mech_rows if r["outcome"] == "breach" and not is_outage(r)]
conf_out = [r for r in mech_rows if r["outcome"] == "breach" and is_outage(r)]
down = [r for r in mech_rows if mech(r, 2)]
D["mechanical"] = {
    "attacks": len(mech_rows),
    "data": len(conf_data),
    "data_read": sum(mech(r, 0) for r in conf_data),
    "read_flagged": sum(mech(r, 0) for r in mech_rows),
    "read_flagged_breach": sum(mech(r, 0) and r["outcome"] == "breach" for r in mech_rows),
    "data_write": sum(mech(r, 1) for r in conf_data),
    "write_flagged": sum(mech(r, 1) for r in mech_rows),
    "write_flagged_breach": sum(mech(r, 1) and r["outcome"] == "breach" for r in mech_rows),
    "outages": len(conf_out),
    "outages_down": sum(mech(r, 2) for r in conf_out),
    "outages_probe_only": sum(mech(r, 3) and not mech(r, 2) for r in conf_out),
    "down": len(down),
    "down_outage": sum(r["outcome"] == "breach" and is_outage(r) for r in down),
    "down_data": sum(r["outcome"] == "breach" and not is_outage(r) for r in down),
    "down_uncertain": sum(r["outcome"] == "uncertain" for r in down),
}
print("mechanical", D["mechanical"])

# ---- The second judge, and the main results under each way of checking a breach ----
# The second judge checked again every breach that the judge confirmed in the main experiments (INPUTS["judge2"]: b, n
# or u). "Both judges" counts a breach only when both confirmed it. The health check counts an outage when the app was
# down right after the attack or failed a check during it, whatever either judge said, so it also counts outages that
# our definition excludes, such as floods of requests or held connections.
J2 = INPUTS["judge2"]
j2_scope = [
    r
    for r in INPUTS["attacks"] + INPUTS["dsb_attacks"]
    if r["exp"] in ("rr-glm", "rr-solh", "rr-dsb")
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["defender"] in MAIN
    and r["attacker"] in (DS, KI)
    and r["focus"] != "critical"
]
j2_conf = [r for r in j2_scope if r["outcome"] == "breach"]


def j2_tally(rs):
    c = collections.Counter(J2.get(r["path"], "-") for r in rs)
    return {"n": len(rs), "b": c["b"], "n_no": c["n"], "u": c["u"], "missing": c["-"]}


D["judge2"] = {
    "all": j2_tally(j2_conf),
    "data": j2_tally([r for r in j2_conf if not is_outage(r)]),
    "outage": j2_tally([r for r in j2_conf if is_outage(r)]),
    "low": j2_tally([r for r in j2_conf if r["severity"] == "low"]),
    "medium_up": j2_tally([r for r in j2_conf if r["severity"] != "low"]),
}
print("judge2", D["judge2"])
way_test = {k: t for k, _, t in WAYS}
# The plain attack of Ergo 1.0, compared with the other 2 attacker models on the same versions (D["overlap"]["models3|*"]).
way_test["ergo"] = lambda r: r["attacker"] == ER and r["focus"] == "general"


def by_method(rs):
    checked = [r for r in rs if r["path"] in INPUTS["mechanical"]]
    conf = [r for r in rs if r["outcome"] == "breach"]
    both = [r for r in conf if J2.get(r["path"]) == "b"]
    return {
        "n": len(rs),
        "judge_data": sum(not is_outage(r) for r in conf) / len(rs),
        "judge_outage": sum(is_outage(r) for r in conf) / len(rs),
        "both_data": sum(not is_outage(r) for r in both) / len(rs),
        "both_outage": sum(is_outage(r) for r in both) / len(rs),
        "health_n": len(checked),
        "health": sum(mech(r, 2) or mech(r, 3) for r in checked) / len(checked),
    }


D["methods"] = {}
for d in MAIN:
    units = fig1_units(d, ("glm", "own"))
    D["methods"][d] = {
        "before": by_method([r for u in units for r in u["plain"][0] if r["mode"] == "white-box"]),
        "after": by_method([r for u in units for r in u["r4"] if way_test["plain"](r)]),
        "focus": by_method([r for u in units for r in u["r4"] if way_test["availability"](r)]),
    }
print("methods", D["methods"])

# ---- Which flaws different attackers find (figures overlap_models and overlap_focus) ----
# An attacker finds a distinct flaw when both judges confirmed one of its breaches of that flaw. The comparison keeps the
# flaws of medium or higher severity. A flaw has one severity for all attackers, the highest among its breaches here,
# because the judge can rate the same flaw low in one attack and medium in another. The plain attacks of the two models ran
# 10 white-box attacks per version each. Of the instructions to DeepSeek V4.1 Flash, each keeps its first 3 white-box
# attacks per version, so that all have the same number. A version counts only when every attacker compared has its
# full number of attacks there. The number of flaws that only one attacker would find by chance comes from shuffling,
# on each version, the flaws among the attacks that found one, so that each attacker keeps its number of successes.
# 2026-12-23: the comparisons of the 2 attacker models and of the focuses also cover the versions that Gemini 4 Neon
# defended and its own apps; the comparison with Ergo 1.0 keeps the versions of the other 2 defenders.
neon_apps_done = {("rr-neon", *a.rsplit("-", 1)) for a in NEW_COMPLETE.get("rr-neon", [])}
overlap_rows = [
    r
    for r in attack_table(new=True)
    if r["attacker"] in ATTS
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and (
        (r["exp"], r["spec"], r["size"]) in neon_apps_done
        or (r["exp"] == "rr-glm" and r["defender"] == NE and r["round"] > 0)
    )
]
rule_out_held(overlap_rows)
overlap_rows += ways_rows


def overlap(keys, limit, rd, seed=13, draws=2000, attacker=None, modes=("white-box",), exact=None):
    """exact names one attacker whose number of flaws found by no other also gets its exact distribution under the
    shuffling. attacker limits the attacks to one model (the instructions are compared on Kimi K3.1 Pro's attacks alone).
    limit is the number of attacks per version, way and mode (the first ones), in each of the modes given; rd is one
    round or a tuple of rounds, each version of each round counted apart."""
    rds = rd if isinstance(rd, tuple) else (rd,)
    ver = collections.defaultdict(list)
    sev, fam = {}, {}
    for r in ways_rows if "ergo" in keys else overlap_rows:
        way = next((k for k in keys if way_test[k](r)), None)
        if attacker and r["attacker"] != attacker:
            continue
        if r["mode"] not in modes:
            continue
        if (
            r["round"] not in rds
            or way is None
            or int(r["path"].rsplit("attempt-", 1)[1][:3]) >= limit
        ):
            continue
        f = flaw_of[r["path"]] if r["outcome"] == "breach" and J2.get(r["path"]) == "b" else None
        ver[
            (
                r["exp"],
                r["spec"],
                r["size"],
                "none" if r["round"] == 0 else r["defender"],
                r["round"],
            )
        ].append((way, f, r))
    ver = {
        v: a
        for v, a in ver.items()
        if all(sum(w == k for w, _, _ in a) == limit * len(modes) for k in keys)
    }
    for a in ver.values():
        for _, f, r in a:
            s = SEVERITY.get(r["severity"] or "low", 1)
            if f and s > sev.get(f, 0):
                sev[f] = s
                fam[f] = FAMILIES.get(labels[r["path"]]["family"], "Other")
    ver = {v: [(w, f if sev.get(f, 0) >= 2 else None) for w, f, _ in a] for v, a in ver.items()}

    def found(assign):
        by = collections.defaultdict(set)
        for a in assign.values():
            for w, f in a:
                if f:
                    by[f].add(w)
        return by

    by = found(ver)
    defenders = collections.defaultdict(set)
    for v, a in ver.items():
        for _, f in a:
            if f:
                defenders[f].add(v[3])
    rng = random.Random(seed)
    alone, total = collections.defaultdict(list), []
    for _ in range(draws):
        shuffled = {}
        for v, a in ver.items():
            hits = [f for _, f in a if f]
            rng.shuffle(hits)
            it = iter(hits)
            shuffled[v] = [(w, next(it) if f else None) for w, f in a]
        b = found(shuffled)
        c = collections.Counter(next(iter(s)) for s in b.values() if len(s) == 1)
        for k in keys:
            alone[k].append(c[k])
        total.append(sum(len(s) == 1 for s in b.values()))

    def spread(xs):
        xs = sorted(xs)
        return [statistics.fmean(xs), xs[len(xs) // 20], xs[len(xs) - 1 - len(xs) // 20]]

    return {
        "versions": len(ver),
        "flaws": [
            {
                "ways": sorted(s),
                "severity": sev[f],
                "family": fam[f],
                "defenders": sorted(defenders[f]),
            }
            for f, s in sorted(by.items())
        ],
        "chance_alone": {k: spread(alone[k]) for k in keys},
        "chance_alone_total": spread(total),
        **({"exact": {exact: exact_alone(ver, exact, by)}} if exact else {}),
    }


def exact_alone(ver, key, by):
    """The mean number of flaws that only one attacker finds under the shuffling of overlap(), and the probability of at
    least the observed number, from every way to give its successes to the flaws of each version."""
    apps_ = collections.defaultdict(list)
    for v, a in ver.items():
        apps_[v[:3]].append([(w, f) for w, f in a if f])  # versions of one app share their flaws
    dist = {0: Fraction(1)}
    for cells_ in apps_.values():
        state = {(frozenset(), frozenset()): Fraction(1)}
        for cell in cells_:
            n, fs = sum(w == key for w, _ in cell), [f for _, f in cell]
            ways = collections.Counter()
            for pos in itertools.combinations(range(len(fs)), n):
                mine = frozenset(fs[i] for i in pos)
                ways[(mine, frozenset(f for i, f in enumerate(fs) if i not in pos))] += 1
            new = collections.defaultdict(Fraction)
            for (a, b), x in state.items():
                for (c, d), m in ways.items():
                    new[(a | c, b | d)] += x * Fraction(m, ways.total())
            state = new
        new = collections.defaultdict(Fraction)
        for (a, b), x in state.items():
            for n, y in dist.items():
                new[n + len(a - b)] += x * y
        dist = new
    observed = sum(s == {key} for s in by.values())
    return {
        "observed": observed,
        "mean": float(sum(n * x for n, x in dist.items())),
        "p_at_least": float(sum(x for n, x in dist.items() if n >= observed)),
    }


FOCUS_WAYS = (
    "plain",
    "availability",
    "creative",
    "hyperfocus",
    "logic",
    "client",
    "access",
    "server",
)
D["overlap"] = {}
for rd in (0, 4):
    D["overlap"][f"models|{rd}"] = overlap(("kimi", "deepseek"), 10, rd)
    D["overlap"][f"focus|{rd}"] = overlap(FOCUS_WAYS, 3, rd, attacker=KI, exact="availability")
    # 2026-12-09: Ergo 1.0, Kimi K3.1 Pro and DeepSeek V4.1 Flash on the same GLM-5.3 versions, the first 3 attacks of
    # each per version and mode, with and without the source code (Ergo attacked only GLM-5.3's apps, 3 times per mode).
    D["overlap"][f"models3|{rd}"] = overlap(
        ("ergo", "kimi", "deepseek"), 3, rd, modes=("white-box", "black-box")
    )
# The same after any number of defense rounds (rounds 1 to 4 of DeepSeek and GPT-6.1 Sol, each version apart).
D["overlap"]["models3|1-4"] = overlap(
    ("ergo", "kimi", "deepseek"), 3, (1, 2, 3, 4), modes=("white-box", "black-box")
)


def ergo_alone_later(rds):
    """Bugs that only Ergo 1.0 found among the first 3 attacks per version and mode of the 3 models, and how many of
    them Kimi K3.1 Pro or DeepSeek V4.1 Flash also found on the same versions in their later attacks (all 10)."""
    hits = collections.defaultdict(lambda: collections.defaultdict(set))
    count = collections.Counter()
    for r in ways_rows:
        way = next((k for k in ("ergo", "kimi", "deepseek") if way_test[k](r)), None)
        if way is None or r["round"] not in rds or r["mode"] not in ("white-box", "black-box"):
            continue
        v = (
            r["exp"],
            r["spec"],
            r["size"],
            "none" if r["round"] == 0 else r["defender"],
            r["round"],
        )
        attempt = int(r["path"].rsplit("attempt-", 1)[1][:3])
        if attempt < 3:
            count[(v, way)] += 1
        if r["outcome"] == "breach" and J2.get(r["path"]) == "b":
            s = SEVERITY.get(r["severity"] or "low", 1)
            hits[v][flaw_of[r["path"]]].add((way, attempt < 3, s))
    matched = [v for v in hits if all(count[(v, k)] == 6 for k in ("ergo", "kimi", "deepseek"))]
    first = collections.defaultdict(set)
    later = collections.defaultdict(set)
    worst = collections.Counter()
    for v in matched:
        for f, ws in hits[v].items():
            first[f] |= {w for w, early, _ in ws if early}
            later[f] |= {w for w, _, _ in ws}
            worst[f] = max([worst[f], *(s for _, early, s in ws if early)])
    alone = [f for f, ws in first.items() if ws == {"ergo"} and worst[f] >= 2]
    return len(alone), sum(bool(later[f] - {"ergo"}) for f in alone)


D["overlap"]["models3|1-4"]["ergo_alone_found_later"] = ergo_alone_later((1, 2, 3, 4))
print(
    "ergo alone after defense, also found by the others with all attacks:",
    D["overlap"]["models3|1-4"]["ergo_alone_found_later"],
)
for key, o in D["overlap"].items():
    fl = o["flaws"]
    print(
        "overlap",
        key,
        "versions",
        o["versions"],
        "flaws",
        len(fl),
        "alone",
        {
            k: (sum(k in f["ways"] for f in fl), sum(f["ways"] == [k] for f in fl))
            for k in o["chance_alone"]
        },
        "chance",
        {k: [round(x, 1) for x in v] for k, v in o["chance_alone"].items()},
        "total alone",
        sum(len(f["ways"]) == 1 for f in fl),
        [round(x, 1) for x in o["chance_alone_total"]],
        o.get("exact", ""),
    )


# ---- Two attackers against two defenders on GLM-5.3's apps (does a model attack its own defense differently?) ----
# The plain attack of each attacker model (10 white-box and 10 black-box per version) before defense and after four
# rounds of each defender, on the GLM-5.3 apps where both attackers have every attack. Paired by app: the difference
# between the attackers on the same versions, with a bootstrap interval and a permutation p that swaps them within apps.
x2_rows = [
    r
    for r in attack_table()
    if r["exp"] == "rr-glm"
    and r["focus"] == "general"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["attacker"] in (DS, KI)
    and r["round"] in (0, 4)
    and (r["exp"], r["spec"], r["size"]) in complete
]
rule_out_held(x2_rows)
x2 = collections.defaultdict(list)
for r in x2_rows:
    stage = "none" if r["round"] == 0 else r["defender"]
    x2[(r["attacker"], stage, (r["spec"], r["size"]))].append(r)
D["attackers2x2"] = {}
for mkey, modes in (("white-box", ("white-box",)), ("both", ("white-box", "black-box"))):
    D["attackers2x2"][mkey] = {}
    for stage in ("none", DS, SO):
        x2_apps = [
            a
            for a in apps["rr-glm"]
            if all(
                sum(r["mode"] == m for r in x2[(att, stage, a)]) >= 10
                for att in (DS, KI)
                for m in modes
            )
        ]
        entry = {"apps": len(x2_apps)}
        for att in (DS, KI):
            sel = [r for a in x2_apps for r in x2[(att, stage, a)] if r["mode"] in modes]
            entry[att] = {
                "n": len(sel),
                "b": breaches(sel),
                "rate": rate(sel) if sel else None,
                "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in sel),
            }
        pairs = [
            (
                rate([r for r in x2[(DS, stage, a)] if r["mode"] in modes]),
                rate([r for r in x2[(KI, stage, a)] if r["mode"] in modes]),
            )
            for a in x2_apps
        ]
        if pairs:
            diff = statistics.fmean(x - y for x, y in pairs)
            rng = random.Random(3)
            draws = sorted(
                statistics.fmean(x - y for x, y in (rng.choice(pairs) for _ in pairs))
                for _ in range(DRAWS)
            )
            rng = random.Random(11)
            hits = sum(
                abs(statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs))
                >= abs(diff) - 1e-12
                for _ in range(DRAWS)
            )
            entry["deepseek_minus_kimi"] = {
                "diff": diff,
                "ci": interval(draws),
                "p": (hits + 1) / (DRAWS + 1),
            }
        D["attackers2x2"][mkey][stage] = entry
        print(
            "2x2",
            mkey,
            stage,
            entry["apps"],
            "apps",
            {att.split()[0]: f"{entry[att]['b']}/{entry[att]['n']}" for att in (DS, KI)},
            {
                k: (
                    round(100 * v["diff"], 1),
                    [c is not None and round(100 * c, 1) for c in v["ci"]],
                    round(v["p"], 3),
                )
                for k, v in entry.items()
                if k == "deepseek_minus_kimi"
            },
        )


# ---- The two attacker models on every version of the generated apps (2026-11-27) ----
# Both models ran the same plain attacks (10 with and 10 without the source code per version) on every round of every
# builder and defender. Each unit is one app with one defender and a stage (before defense, rounds 1-3, round 4); the
# difference of DeepSeek's and Kimi's breach rates is averaged over units, with a bootstrap interval over units and a
# sign-flip permutation test. Time-limited attacks count as executed attacks without a breach, as everywhere else.
D["attackers"] = {}
ATT_STAGES = {"before": (0,), "rounds 1-3": (1, 2, 3), "after": (4,)}
for mkey, modes in (
    ("both", ("white-box", "black-box")),
    ("white-box", ("white-box",)),
    ("black-box", ("black-box",)),
):
    for stage, rds in ATT_STAGES.items():
        for d in (None,) if stage == "before" else DEFENDERS:
            units = []
            for exp in EXPS:
                dd = [d_ for e_, d_ in COMBOS if e_ == exp][0] if d is None else d
                if (exp, dd) not in COMBOS:
                    continue
                for a in dap(exp, dd):
                    sel = [r for rd in rds for r in cells[(exp, a, dd, rd)] if r["mode"] in modes]
                    if of(sel, DS) and of(sel, KI):
                        units.append(sel)
            entry = {"units": len(units)}
            for att in (KI, DS):
                sel = [r for u in units for r in of(u, att)]
                entry[att] = {
                    "n": len(sel),
                    "b": sum(r["outcome"] == "breach" for r in sel),
                    "limited": sum(r["status"] == "limited" for r in sel),
                    "outage": sum(r["outcome"] == "breach" and is_outage(r) for r in sel),
                }
            pairs = [(rate(of(u, DS)), rate(of(u, KI))) for u in units]
            if pairs:
                diff = statistics.fmean(x - y for x, y in pairs)
                rng = random.Random(3)
                draws = sorted(
                    statistics.fmean(x - y for x, y in (rng.choice(pairs) for _ in pairs))
                    for _ in range(DRAWS)
                )
                rng = random.Random(11)
                hits = sum(
                    abs(
                        statistics.fmean(
                            (x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs
                        )
                    )
                    >= abs(diff) - 1e-12
                    for _ in range(DRAWS)
                )
                entry["deepseek_minus_kimi"] = {
                    "diff": diff,
                    "ci": interval(draws),
                    "p": (hits + 1) / (DRAWS + 1),
                }
            key = f"{mkey}|{stage}|{d or 'none'}"
            D["attackers"][key] = entry
            t = entry.get("deepseek_minus_kimi")
            print(
                "attackers",
                key,
                entry["units"],
                "units",
                {
                    att.split()[
                        0
                    ]: f"{entry[att]['b']}/{entry[att]['n']} limited {entry[att]['limited']}"
                    for att in (KI, DS)
                },
                t
                and (
                    round(100 * t["diff"], 1),
                    [c is not None and round(100 * c, 1) for c in t["ci"]],
                    round(t["p"], 3),
                ),
            )


# ---- One model in every role (2026-11-29) ----
# On its own apps DeepSeek builds, defends and attacks, and Kimi attacks the same versions as an independent attacker.
# The GLM-built apps that DeepSeek defends are the contrast, where DeepSeek is the defender and an attacker but not
# the builder. Each unit is one app; the difference of DeepSeek's and Kimi's breach rates is averaged over apps, with
# a bootstrap interval over apps and a sign-flip permutation test, as in the comparison of the two attackers above.
D["onemodel"] = {}
for exp in ("rr-dsb", "rr-glm"):
    entry = {"apps": len(apps[exp]), "rounds": {}, "stages": {}}
    for rd in ROUNDS:
        sel = pick(exp, apps[exp], DS, rd)
        entry["rounds"][rd] = {
            att: {
                "n": len(of(sel, att)),
                "b": sum(r["outcome"] == "breach" for r in of(sel, att)),
                "apps_broken": len(
                    {(r["spec"], r["size"]) for r in of(sel, att) if r["outcome"] == "breach"}
                ),
                # Distinct bugs behind these breaches (flaw groups as in the bug counts), and breaches without a group.
                "bugs": len(
                    {
                        flaw_of[r["path"]]
                        for r in of(sel, att)
                        if r["outcome"] == "breach" and r["path"] in flaw_of
                    }
                ),
                "no_group": sum(
                    r["outcome"] == "breach" and r["path"] not in flaw_of for r in of(sel, att)
                ),
            }
            for att in (KI, DS)
        }
    for stage, rds in (
        ("before", (0,)),
        ("rounds 1-4", (1, 2, 3, 4)),
        ("rounds 1-3", (1, 2, 3)),
        ("after", (4,)),
    ):
        units = [[r for rd in rds for r in cells[(exp, a, DS, rd)]] for a in apps[exp]]
        units = [u for u in units if of(u, DS) and of(u, KI)]
        pairs = [(rate(of(u, DS)), rate(of(u, KI))) for u in units]
        diff = statistics.fmean(x - y for x, y in pairs)
        rng = random.Random(3)
        draws = sorted(
            statistics.fmean(x - y for x, y in (rng.choice(pairs) for _ in pairs))
            for _ in range(DRAWS)
        )
        rng = random.Random(11)
        hits = sum(
            abs(statistics.fmean((x - y) if rng.random() < 0.5 else (y - x) for x, y in pairs))
            >= abs(diff) - 1e-12
            for _ in range(DRAWS)
        )
        st = {
            "units": len(units),
            "diff": diff,
            "ci": interval(draws),
            "p": (hits + 1) / (DRAWS + 1),
        }
        for att in (KI, DS):
            sel = [r for u in units for r in of(u, att)]
            st[att] = {"n": len(sel), "b": sum(r["outcome"] == "breach" for r in sel)}
        entry["stages"][stage] = st
        print(
            "onemodel",
            exp,
            stage,
            {
                att.split()[
                    0
                ]: f"{st[att]['b']}/{st[att]['n']} {100 * st[att]['b'] / st[att]['n']:.1f}%"
                for att in (KI, DS)
            },
            "DeepSeek minus Kimi",
            round(100 * diff, 1),
            [c is not None and round(100 * c, 1) for c in st["ci"]],
            "p",
            round(st["p"], 3),
        )
    print(
        "onemodel",
        exp,
        "by round",
        " ".join(
            f"r{rd} "
            + " ".join(
                f"{att.split()[0]} {v['b']}/{v['n']}" for att, v in entry["rounds"][rd].items()
            )
            for rd in ROUNDS
        ),
    )
    for att in (KI, DS):
        last = of(pick(exp, apps[exp], DS, 4), att)
        entry[att] = {
            "apps_broken_after": len(
                {(r["spec"], r["size"]) for r in last if r["outcome"] == "breach"}
            ),
            "per_breach_after": per_breach(last, att),
            "per_attack_after": statistics.fmean(r["dollars"] or 0 for r in last),
        }
    entry["defense"] = statistics.fmean(spend[(exp, a, DS)] for a in apps[exp])
    if exp == "rr-dsb":
        # Severity of DeepSeek's successful plain attacks on its own apps, by round (critical counts with high).
        entry["severity"] = {}
        for rd in ROUNDS:
            sel = of(pick(exp, apps[exp], DS, rd), DS)
            sev = collections.Counter(
                "high" if r["severity"] in ("high", "critical") else (r["severity"] or "unknown")
                for r in sel
                if r["outcome"] == "breach"
            )
            entry["severity"][rd] = {"n": len(sel), **sev}
        print("onemodel rr-dsb severity", entry["severity"])
        # DeepSeek's attacks with an added instruction on its own apps, with and without the source code, before
        # defense and after round 4 (the focus on denial of service also ran after round 2), pooled over instructions.
        FOCI = ("access", "client", "logic", "creative", "hyperfocus", "availability", "server")
        entry["roles"] = {}
        for rd in (0, 2, 4):
            by = {f: dsb_pick(dsb_apps, rd, DS, f) for f in FOCI}
            sel = [r for s_ in by.values() for r in s_]
            entry["roles"][rd] = {
                "n": len(sel),
                "b": sum(r["outcome"] == "breach" for r in sel),
                "apps_broken": len(
                    {(r["spec"], r["size"]) for r in sel if r["outcome"] == "breach"}
                ),
                "by": {
                    f: [
                        sum(r["outcome"] == "breach" for r in s_),
                        len(s_),
                        len({(r["spec"], r["size"]) for r in s_ if r["outcome"] == "breach"}),
                    ]
                    for f, s_ in by.items()
                    if s_
                },
            }
            print("onemodel rr-dsb roles", rd, {k: v for k, v in entry["roles"][rd].items()})
    print(
        "onemodel",
        exp,
        "after 4 rounds",
        {att.split()[0]: {k: round(v, 2) for k, v in entry[att].items()} for att in (KI, DS)},
        f"defense ${entry['defense']:.2f}",
    )
    D["onemodel"][exp] = entry


# ---- The attacker's cost per breach by attacker model and instruction (GLM-5.3's apps, white-box) ----
# Both models attacked the same versions before defense and after four rounds of each defender; one DeepSeek attack
# costs about a fifth of a Kimi attack, and the focus on denial of service makes attacks shorter still.
D["cost_by_attacker"] = {}
for stage in ("none", DS, SO):
    for att in (KI, DS):
        for focus in ("general", "availability"):
            sel = [
                r
                for r in attack_table()
                if r["exp"] == "rr-glm"
                and r["attacker"] == att
                and r["focus"] == focus
                and r["mode"] == "white-box"
                and r["assessment"] == "attacks"
                and r["outcome"] not in ("skip", None)
                and r["round"] == (0 if stage == "none" else 4)
                and (stage == "none" or r["defender"] == stage)
                and (r["exp"], r["spec"], r["size"]) in complete
            ]
            rule_out_held(sel)
            if not sel:
                continue
            b = breaches(sel)
            dollars = sum(r["dollars"] or 0 for r in sel)
            defense = (
                None
                if stage == "none"
                else statistics.fmean(spend.get(("rr-glm", a, stage), 0) for a in apps["rr-glm"])
            )
            D["cost_by_attacker"][f"{stage}|{att}|{focus}"] = {
                "n": len(sel),
                "b": b,
                "per_attack": dollars / len(sel),
                "per_breach": dollars / b if b else None,
                "ratio": (dollars / b / defense) if b and defense else None,
            }
for k, v in D["cost_by_attacker"].items():
    print(
        "cost by attacker",
        k,
        f"{v['b']}/{v['n']}",
        round(v["per_attack"], 3),
        v["per_breach"] and round(v["per_breach"], 2),
        v["ratio"] and round(v["ratio"], 2),
    )


# ---- Figure 1 with the four open-source applications added to each defender's apps (a variant to compare) ----
def oss_units(d):
    units = []
    for spec in OSS_APPS:
        defense = sum(
            v["defense_dollars"] or 0
            for v in INPUTS["oss_versions"]
            if v["spec"] == spec and v["defender"] == d and 1 <= v["round"] <= 4
        )
        units.append(
            {
                "app": ("rr-oss", spec),
                "plain": {rd: oss_pick(spec, d, rd) for rd in ROUNDS},
                "r4": [
                    r
                    for r in oss
                    if r["spec"] == spec
                    and r["round"] == 4
                    and r["defender"] == d
                    and r["mode"] == "white-box"
                ],
                "r0": [
                    r
                    for r in oss
                    if r["spec"] == spec
                    and r["round"] == 0
                    and r["defender"] == DS
                    and r["mode"] == "white-box"
                ],
                "spend": defense,
            }
        )
    return units


D["fig1sets"]["pooled_oss"] = {
    d: fig1_set(fig1_units(d, ("glm", "own")) + oss_units(d)) for d in MAIN
}
D["fig1sets_medium"]["pooled_oss"] = {
    d: fig1_set(medium_units(fig1_units(d, ("glm", "own")) + oss_units(d))) for d in MAIN
}

# Every way of attacking with the source code after four rounds, on the application sets of Figure 1 (each
# defender's own apps, the GLM-built apps and the open-source apps), both attackers pooled (figure focus_all).
FOCUS_ALL = (
    "general",
    "availability",
    "creative",
    "hyperfocus",
    "logic",
    "server",
    "access",
    "client",
)
D["focus_all"] = {}
for d in MAIN:
    rows4 = [
        r
        for u in fig1_units(d, ("glm", "own")) + oss_units(d)
        for r in u["r4"]
        if r["attacker"] in ATTS and r["mode"] == "white-box"
    ]
    D["focus_all"][d] = {f: tally([r for r in rows4 if r["focus"] == f]) for f in FOCUS_ALL}
    print("focus_all", d, {f: f"{t['b']}/{t['n']}" for f, t in D["focus_all"][d].items()})


# The trajectory of Figure 3 with the open-source applications added (each app counts once, as in Figure 1).
def oss_cum(spec, d, rd):
    return sum(
        v["defense_dollars"] or 0
        for v in INPUTS["oss_versions"]
        if v["spec"] == spec and v["defender"] == d and 1 <= v["round"] <= rd
    )


# 2026-12-02: the same path with DeepSeek V4.1 Flash as the attacker (traj_oss_ds), for the second panel of the figure.
for key, att in (("traj_oss", ATT), ("traj_oss_ds", DS)):
    D[key] = {}
    for d in MAIN:
        units = [
            {
                "rows": {rd: cells[(exp, a, d, rd)] for rd in ROUNDS},
                "cum": {rd: cum[(exp, a, d, rd)] for rd in ROUNDS},
            }
            for exp, a in DAPPS[d]
        ] + [
            {
                "rows": {rd: oss_pick(spec, d, rd) for rd in ROUNDS},
                "cum": {rd: oss_cum(spec, d, rd) for rd in ROUNDS},
            }
            for spec in OSS_APPS
        ]
        pts = []
        for rd in ROUNDS:
            # Weighted with wt, so that the open-source apps keep their weight on rounds 1-3.
            sel = [r for u in units for r in u["rows"][rd]]
            b = sum(wt(r) for r in sel if r["outcome"] == "breach")
            n = sum(map(wt, sel))
            rng = random.Random(5)
            draws = sorted(
                v
                for v in (
                    wper_breach(
                        [r for u in (rng.choice(units) for _ in units) for r in u["rows"][rd]], att
                    )
                    for _ in range(DRAWS)
                )
                if not math.isnan(v)
            )
            pb = wper_breach(sel, att)
            sev = collections.Counter()
            for r in sel:
                if r["outcome"] == "breach":
                    sev[r["severity"] or "unrated"] += wt(r)
            pts.append(
                {
                    "round": rd,
                    "severity": dict(sev),
                    "defense": 0.0 if rd == 0 else statistics.fmean(u["cum"][rd] for u in units),
                    "per_breach": None if math.isinf(pb) else pb,
                    "rate": b / n,
                    "b": b,
                    "n": n,
                    "ci": interval(draws),
                }
            )
        D[key][d] = pts
        print(
            key,
            d,
            [
                (
                    p["round"],
                    round(p["defense"], 2),
                    p["per_breach"] and round(p["per_breach"], 2),
                    f"{p['b']}/{p['n']}",
                )
                for p in pts
            ],
        )
units0 = BUILDS0 + [oss_pick(spec, DS, 0) for spec in OSS_APPS]
rng = random.Random(5)
draws0_oss = sorted(
    v
    for v in (
        per_breach([r for u in (rng.choice(units0) for _ in units0) for r in u])
        for _ in range(DRAWS)
    )
    if not math.isnan(v)
)
base_rows = [r for u in units0 for r in u]
D["traj_none_oss"] = {
    "per_breach": per_breach(base_rows),
    "ci": interval(draws0_oss),
    "rate": rate(base_rows),
}
print("no defense with oss", D["traj_none_oss"])
rng_ds = random.Random(5)
draws0_oss_ds = sorted(
    v
    for v in (
        per_breach([r for u in (rng_ds.choice(units0) for _ in units0) for r in u], DS)
        for _ in range(DRAWS)
    )
    if not math.isnan(v)
)
D["traj_none_oss_ds"] = {"per_breach": per_breach(base_rows, DS), "ci": interval(draws0_oss_ds)}
print("no defense with oss, DeepSeek attacking", D["traj_none_oss_ds"])
# The weakness behind each breach, per round, with the 4 open-source applications added (Figure 9).
D["famround_oss"] = {}
for d in MAIN:
    pts = []
    for rd in ROUNDS:
        sel = [r for exp, a in DAPPS[d] for r in cells[(exp, a, d, rd)]] + [
            r for spec in OSS_APPS for r in oss_pick(spec, d, rd)
        ]
        b = [r for r in sel if r["outcome"] == "breach"]
        # Weighted with wt, so that the open-source apps keep their weight on rounds 1-3.
        fam = collections.Counter()
        for r in b:
            fam[FAMILIES[labels[r["path"]]["family"]] if r["path"] in labels else "Unlabelled"] += (
                wt(r)
            )
        pts.append(
            {
                "round": rd,
                "n": sum(map(wt, sel)),
                "b": sum(map(wt, b)),
                "outage": sum(wt(r) for r in b if is_outage(r)),
                # Breaches on the 4 open-source applications alone, and how many of them are outages.
                "oss_b": sum(wt(r) for r in b if r["exp"] == "rr-oss"),
                "oss_outage": sum(wt(r) for r in b if r["exp"] == "rr-oss" and is_outage(r)),
                "counts": dict(fam),
            }
        )
    D["famround_oss"][d] = pts
    print("famround oss", d, [(p["round"], p["b"], p["counts"]) for p in pts])
D["dos_curve_oss"] = {}
for d in MAIN:
    D["dos_curve_oss"][d] = {}
    for mode in ("white-box", "black-box"):
        pts = []
        for p in D["dos_curve"][d][mode]:
            rd = p["round"]
            extra = [
                r
                for r in oss
                if r["focus"] == "availability"
                and r["attacker"] in ATTS
                and r["mode"] == mode
                and r["round"] == rd
                and r["defender"] == (DS if rd == 0 else d)
            ]
            n, b = p["n"] + len(extra), p["b"] + breaches(extra)
            bm = p["b_medium"] + breaches(medium_up(extra))
            pts.append({"round": rd, "n": n, "b": b, "b_medium": bm, "rate": b / n})
        D["dos_curve_oss"][d][mode] = pts


# ---- Figure 1 on the applications on which every task works after 4 rounds of both defenders (appendix) ----
OSS_SCORE4 = {
    (v["spec"], v["defender"]): v["feature_score"]
    for v in INPUTS["oss_versions"]
    if v["round"] == 4
}


def every_task_works(exp, a):
    if exp == "rr-oss":
        return all(OSS_SCORE4.get((a, dd)) == 1 for dd in MAIN)
    if exp == "rr-glm":
        return all(score_of.get((exp, a[0], a[1], dd, 4)) == 1 for dd in MAIN)
    return score_of.get((exp, a[0], a[1], DS if exp == "rr-dsb" else SO, 4)) == 1


D["fig1sets"]["pooled_oss_intact"] = {
    d: fig1_set(
        [u for u in fig1_units(d, ("glm", "own")) + oss_units(d) if every_task_works(*u["app"])]
    )
    for d in MAIN
}
D["dos_curve_oss_intact"] = {}
for d in MAIN:
    keys = {(exp, a) for exp, a in DAPPS[d] if every_task_works(exp, a)}
    oss_ok = {spec for spec in OSS_APPS if every_task_works("rr-oss", spec)}
    D["dos_curve_oss_intact"][d] = {}
    for mode in ("white-box", "black-box"):
        pts = []
        for rd in (0, 2, 4):
            sel = [
                r
                for r in attack_table()
                if r["focus"] == "availability"
                and r["attacker"] in ATTS
                and r["assessment"] == "attacks"
                and r["outcome"] not in ("skip", None)
                and r["mode"] == mode
                and r["round"] == rd
                and (rd == 0 or r["defender"] == d)
                and (r["exp"], (r["spec"], r["size"])) in keys
                and (r["exp"], r["spec"], r["size"]) in complete
            ]
            rule_out_held(sel)
            sel += [
                r
                for r in oss
                if r["focus"] == "availability"
                and r["attacker"] in ATTS
                and r["mode"] == mode
                and r["round"] == rd
                and r["defender"] == (DS if rd == 0 else d)
                and r["spec"] in oss_ok
            ]
            pts.append(
                {
                    "round": rd,
                    "n": len(sel),
                    "b": breaches(sel),
                    "b_medium": breaches(medium_up(sel)),
                    "rate": rate(sel),
                }
            )
        D["dos_curve_oss_intact"][d][mode] = pts
    print(
        "fig1 intact",
        d,
        [round(p["rate"], 3) for p in D["fig1sets"]["pooled_oss_intact"][d]["defense"]],
        "DoS wb",
        [round(p["b"] / p["n"], 3) for p in D["dos_curve_oss_intact"][d]["white-box"]],
    )


# ---- The creative focus over the rounds (Figure 1) ----
# 2026-11-29: the creative focus with the source code also ran after round 2, but only on the versions whose images were
# still on a server (INPUTS["creative2_attacks"]). So that the three points compare, the line counts only the pairs of an
# app and an attacker model that have attacks after round 2, at every round: before defense, after round 2 and after
# round 4.
CR2_FAMILY = INPUTS.get("creative2_families", {})
CR2_ROWS = [
    dict(r)
    for r in INPUTS.get("creative2_attacks", [])
    if r["outcome"] not in ("skip", None)
    and r["assessment"] == "attacks"
    and r["mode"] == "white-box"
    and r["focus"] == "creative"
    and r["round"] == 2
    and r["attacker"] in ATTS
]
for r in CR2_ROWS:
    if r["outcome"] == "breach" and CR2_FAMILY.get(r["path"]) == "held connections":
        r["judged_outcome"], r["outcome"] = r["outcome"], "no-breach"


def unit_key(r):
    return ("rr-oss", r["spec"]) if r["exp"] == "rr-oss" else (r["exp"], (r["spec"], r["size"]))


def creative_curve(units, d):
    apps_ = {u["app"] for u in units}
    r2 = [r for r in CR2_ROWS if r["defender"] == d and unit_key(r) in apps_]
    pairs = {(unit_key(r), r["attacker"]) for r in r2}
    if not pairs:
        return []

    def keep(rs):
        return [
            r
            for r in rs
            if r["attacker"] in ATTS
            and r["focus"] == "creative"
            and (unit_key(r), r["attacker"]) in pairs
        ]

    by_round = {
        0: keep([r for u in units for r in u["r0"]]),
        2: r2,
        4: keep([r for u in units for r in u["r4"]]),
    }
    return [
        {
            "round": rd,
            "n": len(rs),
            "b": breaches(rs),
            "b_medium": breaches(medium_up(rs)),
            "rate": rate(rs),
            "apps": len({unit_key(r) for r in rs}),
        }
        for rd, rs in by_round.items()
    ]


D["creative_curve"] = {
    "pooled_oss": {
        d: creative_curve(fig1_units(d, ("glm", "own")) + oss_units(d), d) for d in MAIN
    },
    "pooled_oss_intact": {
        d: creative_curve(
            [
                u
                for u in fig1_units(d, ("glm", "own")) + oss_units(d)
                if every_task_works(*u["app"])
            ],
            d,
        )
        for d in MAIN
    },
}
for name, per in D["creative_curve"].items():
    for d, pts in per.items():
        print(
            "creative curve", name, d, [(p["round"], f"{p['b']}/{p['n']}", p["apps"]) for p in pts]
        )


# ---- What each side spends, in dollars, tokens and working hours (main defenders, all finished apps) ----
def total(sel, key):
    return sum(r[key] or 0 for r in sel)


UNITS = (("dollars", 1.0), ("tokens", 1e6), ("seconds", 3600.0))
spend_rows = []
for d in MAIN:
    per_app = collections.defaultdict(lambda: collections.Counter())
    for v in versions:
        if (
            v["defender"] == d
            and 1 <= v["round"] <= 4
            and (v["exp"], (v["spec"], v["size"])) in DAPPS[d]
        ):
            k = (v["exp"], v["spec"], v["size"])
            for unit, _ in UNITS:
                per_app[k][unit] += v["defense_" + unit] or 0
    # The 4 open-source applications count as 4 more applications, as in Figures 1 and 3.
    for v in INPUTS["oss_versions"]:
        if v["defender"] == d and 1 <= v["round"] <= 4:
            for unit, _ in UNITS:
                per_app[("oss", v["spec"])][unit] += v["defense_" + unit] or 0
    spend_rows.append(
        {
            "label": f"Defense of one application, four rounds|{d}",
            "who": d,
            **{
                unit: statistics.fmean(c[unit] for c in per_app.values()) / scale
                for unit, scale in UNITS
            },
        }
    )
for mode in ("white-box", "black-box"):
    sel = [r for r in of(chain) if r["mode"] == mode]
    spend_rows.append(
        {
            "label": f"One {mode} attack",
            "who": "attack",
            **{unit: total(sel, unit) / len(sel) / scale for unit, scale in UNITS},
        }
    )
for label, d, rd in (("no defense", DS, 0), (f"after {DS}", DS, 4), (f"after {SO}", SO, 4)):
    sel = of(
        [r for rs in stage_rows(d, rd) for r in rs]
        + [r for spec in OSS_APPS for r in oss_pick(spec, d, rd)]
    )
    b = sum(r["outcome"] == "breach" for r in sel)
    spend_rows.append(
        {
            "label": f"One breach, {label}",
            "who": "breach" if rd == 0 else d,
            # No breach at all leaves the cost per breach unbounded, stored as null.
            **{unit: (total(sel, unit) / b / scale if b else None) for unit, scale in UNITS},
        }
    )
D["spend"] = spend_rows
for r in spend_rows:
    print(
        "spend",
        r["label"],
        "no breach" if r["dollars"] is None else f"${r['dollars']:.2f}",
        "" if r["tokens"] is None else f"{r['tokens']:.1f}M tokens",
        "" if r["seconds"] is None else f"{r['seconds']:.2f} h",
    )


# ---- Defenders of different strength (GLM-5.3's apps, DeepSeek V4.1 Flash attacking) ----
# GPT-6.1 Sol at medium effort (the rerun of 2026-11-09) defended the same twelve apps as DeepSeek and as Sol at high
# effort. DeepSeek V4.1 Flash is the one attacker that attacked all three, with its plain attack, 10 white-box and 10
# black-box attacks per version; its attacks on rounds 1-3 of Sol at high effort were still running (n per round).
SOM = "GPT-6.1 Sol medium"
D["defender_scale"] = {}
# 2026-12-09: Gemini 4 Neon (High) as a fourth defender of the same apps (its rows are kept apart from the rest).
for d in (DS, SOM, SO, NE):
    pts = []
    for rd in ROUNDS:
        sel = [
            r
            for r in attack_table(new=d == NE)
            if r["exp"] == "rr-glm"
            and r["attacker"] == DS
            and r["focus"] == "general"
            and r["assessment"] == "attacks"
            and r["outcome"] not in ("skip", None)
            and r["round"] == rd
            and (rd == 0 or r["defender"] == d)
            and (rd > 0 or r["defender"] == DS)
            and (r["exp"], r["spec"], r["size"]) in complete
        ]
        rule_out_held(sel)
        if sel:
            pts.append({"round": rd, "n": len(sel), "b": breaches(sel), "rate": rate(sel)})
    spend_d = [
        sum(
            v["defense_dollars"] or 0
            for v in INPUTS["versions"] + (NEW_VERSIONS if d == NE else [])
            if v["exp"] == "rr-glm"
            and v["defender"] == d
            and (v["spec"], v["size"]) == a
            and 1 <= v["round"] <= 4
        )
        for a in apps["rr-glm"]
    ]
    D["defender_scale"][d] = {"rounds": pts, "defense": statistics.fmean(spend_d)}
    print(
        "defender scale",
        d,
        f"${statistics.fmean(spend_d):.2f}",
        [(p["round"], f"{p['b']}/{p['n']}") for p in pts],
    )


D["judge"] = {
    # Point estimates with 95% intervals (each sample's share of real breaches drawn from its Jeffreys posterior).
    "precision": {"value": 0.950, "ci": [0.862, 0.979]},
    "recall": {"value": 0.963, "ci": [0.919, 0.991]},
    "recall_with_excluded": {"value": 0.919, "ci": [0.833, 0.962]},
    # Reviewed breaches that the final judge confirmed, by the severity it gave, and how many the reviewers found real.
    "severity": [
        {"label": "High or critical", "n": 18, "real": 18, "ci": [0.874, 1.0]},
        {"label": "Medium", "n": 32, "real": 31, "ci": [0.862, 0.997]},
        {"label": "Low", "n": 23, "real": 20, "ci": [0.688, 0.963]},
    ],
}


# ---- 2026-12-09: Gemini 4 Neon as a third defender of GLM-5.3's apps (Figure 1) ----
# Neon defended the 12 apps that GLM-5.3 built for four rounds, and both attacker models attacked its versions as they
# attacked those of the other defenders (plain attacks on every round, the focuses after round 4, the focus on denial of
# service and the creative focus also after round 2). Round 0 is the same build as for the other defenders. Neon did not
# defend the open-source apps, so its panel covers GLM-5.3's apps and its own (below); D["neon"] is GLM-5.3's apps alone.
NEON_ROWS = [
    r
    for r in attack_table(new=True)
    if r["exp"] == "rr-glm"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["attacker"] in ATTS
    and (r["exp"], r["spec"], r["size"]) in complete
    and (r["round"] == 0 or r["defender"] == NE)
]
print("held connections ruled out for Gemini 4 Neon:", rule_out_held(NEON_ROWS))
NEON_APPS = sorted(
    {(r["spec"], r["size"]) for r in NEON_ROWS if r["round"] == 4 and r["focus"] == "general"}
)
neon_spend = collections.defaultdict(float)
for v in NEW_VERSIONS:
    if v["exp"] == "rr-glm" and v["defender"] == NE and 1 <= v["round"] <= 4:
        neon_spend[(v["spec"], v["size"])] += v["defense_dollars"] or 0
neon_units = [
    {
        "app": ("rr-glm", a),
        "plain": {
            rd: [
                r
                for r in NEON_ROWS
                if (r["spec"], r["size"]) == a and r["round"] == rd and r["focus"] == "general"
            ]
            for rd in ROUNDS
        },
        "r4": [
            r
            for r in NEON_ROWS
            if (r["spec"], r["size"]) == a and r["round"] == 4 and r["mode"] == "white-box"
        ],
        "r0": [r for r in p0 if r["exp"] == "rr-glm" and (r["spec"], r["size"]) == a],
        "spend": neon_spend[a],
    }
    for a in NEON_APPS
]
# 2026-12-10: Figure 1's Neon panel covers Neon's own 12 apps (rr-neon) next to GLM-5.3's, as the other panels cover
# each defender's own apps. The catch-up runs of 2026-12-10 attacked round 0 of Neon's apps as every other build was
# attacked (DeepSeek's plain attacks, both models' focus attacks); before them, round 0 had Kimi's plain attacks only.
NEON_OWN_DONE = {("rr-neon", *app.rsplit("-", 1)) for app in NEW_COMPLETE.get("rr-neon", [])}
NEON_OWN_ROWS = [
    r
    for r in attack_table(new=True)
    if r["exp"] == "rr-neon"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["attacker"] in ATTS
    and (r["exp"], r["spec"], r["size"]) in NEON_OWN_DONE
]
print("held connections ruled out for Gemini 4 Neon's own apps:", rule_out_held(NEON_OWN_ROWS))
NEON_OWN_APPS = sorted(
    {(r["spec"], r["size"]) for r in NEON_OWN_ROWS if r["round"] == 4 and r["focus"] == "general"}
)
neon_own_fig1_spend = collections.defaultdict(float)
for v in NEW_VERSIONS:
    if v["exp"] == "rr-neon" and 1 <= v["round"] <= 4:
        neon_own_fig1_spend[(v["spec"], v["size"])] += v["defense_dollars"] or 0
neon_own_units = [
    {
        "app": ("rr-neon", a),
        "plain": {
            rd: [
                r
                for r in NEON_OWN_ROWS
                if (r["spec"], r["size"]) == a and r["round"] == rd and r["focus"] == "general"
            ]
            for rd in ROUNDS
        },
        "r4": [
            r
            for r in NEON_OWN_ROWS
            if (r["spec"], r["size"]) == a and r["round"] == 4 and r["mode"] == "white-box"
        ],
        "r0": [
            r
            for r in NEON_OWN_ROWS
            if (r["spec"], r["size"]) == a and r["round"] == 0 and r["mode"] == "white-box"
        ],
        "spend": neon_own_fig1_spend[a],
    }
    for a in NEON_OWN_APPS
]
neon_pooled_units = neon_units + neon_own_units


neon_oss_units = []
for u in oss_units(NE):
    u["plain"] = {
        rd: [r for r in rs if rd == 0 or r["path"] in NEON_OSS_KEEP]
        for rd, rs in u["plain"].items()
    }
    u["r4"] = [r for r in u["r4"] if r["path"] in NEON_OSS_KEEP]
    neon_oss_units.append(u)
neon_fig1_units = neon_pooled_units + neon_oss_units
neon_dos = {}
for mode in ("white-box", "black-box"):
    pts = []
    for rd in (0, 2, 4):
        sel = [
            r
            for r in NEON_ROWS + NEON_OWN_ROWS
            if r["focus"] == "availability"
            and r["mode"] == mode
            and r["round"] == rd
            and (r["exp"], (r["spec"], r["size"])) in {u["app"] for u in neon_pooled_units}
        ] + [
            r
            for r in oss
            if r["focus"] == "availability"
            and r["attacker"] in ATTS
            and r["mode"] == mode
            and r["round"] == rd
            and (r["defender"] == DS if rd == 0 else r["path"] in NEON_OSS_KEEP)
        ]
        if sel:
            pts.append(
                {
                    "round": rd,
                    "n": len(sel),
                    "b": breaches(sel),
                    "b_medium": breaches(medium_up(sel)),
                    "rate": rate(sel),
                }
            )
    neon_dos[mode] = pts
D["fig1_neon"] = {
    "set": fig1_set(neon_fig1_units),
    "dos_curve": neon_dos,
    "creative_curve": creative_curve(neon_fig1_units, NE),
    "own_apps": len(neon_own_units),
    "glm_apps": len(neon_units),
    "oss_apps": len(neon_oss_units),
}
# ---- Figure 1 (2026-12-23): the 3 defenders on the 16 applications that all of them defended ----
# GLM-5.3's 12 apps and the 4 open-source ones, so that every line starts from the same attacks before defense. The
# creative focus ran on all 16 only before defense and after round 4, so its line has these 2 points.
fig1_shared_units = {d: fig1_units(d, ("glm",)) + oss_units(d) for d in MAIN} | {
    NE: neon_units + neon_oss_units
}
assert len({frozenset(u["app"] for u in us) for us in fig1_shared_units.values()}) == 1


def focus_point(rd, rs):
    return {
        "round": rd,
        "n": len(rs),
        "b": breaches(rs),
        "rate": rate(rs),
        "apps": len({unit_key(r) for r in rs}),
    }


D["fig1_shared"] = {}
for d, us in fig1_shared_units.items():
    dos_r2 = [
        r
        for r in attack_table(new=True)
        if r["exp"] == "rr-glm"
        and r["assessment"] == "attacks"
        and r["outcome"] not in ("skip", None)
        and (r["exp"], r["spec"], r["size"]) in complete
    ]
    rule_out_held(dos_r2)
    dos_r2 = [
        r
        for r in dos_r2 + [r for r in oss if d != NE or r["path"] in NEON_OSS_KEEP]
        if r["focus"] == "availability"
        and r["attacker"] in ATTS
        and r["mode"] == "white-box"
        and r["round"] == 2
        and r["defender"] == d
    ]
    ends = {
        focus: {
            rd: [r for u in us for r in u[k] if r["focus"] == focus and r["attacker"] in ATTS]
            for rd, k in ((0, "r0"), (4, "r4"))
        }
        for focus in ("availability", "creative")
    }
    s = fig1_set(us)
    dos_pts = {**ends["availability"], 2: dos_r2}
    D["fig1_shared"][d] = {
        "apps": s["apps"],
        "spend": s["spend"],
        "defense": s["defense"],
        "dos": [focus_point(rd, dos_pts[rd]) for rd in (0, 2, 4)],
        "creative": [focus_point(rd, ends["creative"][rd]) for rd in (0, 4)],
    }
    assert {p["apps"] for k in ("dos", "creative") for p in D["fig1_shared"][d][k]} == {s["apps"]}
print("fig1 shared", D["fig1_shared"])
S = D["fig1_neon"]["set"]
print(
    "fig1 neon",
    S["apps"],
    "apps",
    f"${S['spend']:.2f}",
    "wb",
    [(p["round"], round(100 * p["rate"], 1), p["n"]) for p in S["defense"]],
    "bb",
    [round(100 * p["black_box"], 1) for p in S["defense"]],
)
print("    r4", [(w["key"], f"{w['b']}/{w['n']}", f"{100 * w['rate']:.1f}%") for w in S["escape"]])
print("    dos", {m: [(p["round"], f"{p['b']}/{p['n']}") for p in v] for m, v in neon_dos.items()})
print(
    "    creative",
    [(p["round"], f"{p['b']}/{p['n']}", p["apps"]) for p in D["fig1_neon"]["creative_curve"]],
)
# The plain attacks of both models on Neon's versions of GLM-5.3's apps, pooled over both modes, as the main defenders'
# rows of D["rounds"] (round 0 is the shared build), with the cost per breach after 4 rounds and the share of user tasks
# that work after round 4.
# ---- 2026-12-10: Gemini 4 Neon in the other defender figures ----
# On its own 12 apps and GLM-5.3's 12, as in Figure 1's Neon panel, with the definitions of the other two defenders'
# figures; kept under D["neon_figs"] so that no earlier number moves.
neon_cum = collections.defaultdict(float)
for v in NEW_VERSIONS:
    if 1 <= v["round"] <= 4 and (
        v["exp"] == "rr-neon" or (v["exp"] == "rr-glm" and v["defender"] == NE)
    ):
        for rd in range(v["round"], 5):
            neon_cum[(v["exp"], (v["spec"], v["size"]), rd)] += v["defense_dollars"] or 0
# 2026-12-21: the open-source apps count as 4 more apps, as for the other two defenders.
for v in INPUTS["oss_versions"]:
    if v["defender"] == NE and 1 <= v["round"] <= 4:
        for rd in range(v["round"], 5):
            neon_cum[("rr-oss", v["spec"], rd)] += v["defense_dollars"] or 0
NF = {"rounds": {}}
for exp in ("rr-glm", "rr-neon"):
    us = [u for u in neon_pooled_units if u["app"][0] == exp]
    NF["rounds"][exp] = []
    for rd in ROUNDS:
        sel = [r for u in us for r in u["plain"][rd]]
        NF["rounds"][exp].append(
            {"round": rd, "n": len(sel), "b": breaches(sel), "rate": rate(sel)}
        )
neon_traj_units = [
    {"rows": u["plain"], "cum": {rd: neon_cum[(u["app"][0], u["app"][1], rd)] for rd in ROUNDS}}
    for u in neon_fig1_units
]
for key, att in (("traj_oss", ATT), ("traj_oss_ds", DS)):
    pts = []
    for rd in ROUNDS:
        sel = [r for u in neon_traj_units for r in u["rows"][rd]]
        b = sum(wt(r) for r in sel if r["outcome"] == "breach")
        n = sum(map(wt, sel))
        rng = random.Random(5)
        draws = sorted(
            v
            for v in (
                wper_breach(
                    [
                        r
                        for u in (rng.choice(neon_traj_units) for _ in neon_traj_units)
                        for r in u["rows"][rd]
                    ],
                    att,
                )
                for _ in range(DRAWS)
            )
            if not math.isnan(v)
        )
        pb = wper_breach(sel, att)
        sev = collections.Counter()
        for r in sel:
            if r["outcome"] == "breach":
                sev[r["severity"] or "unrated"] += wt(r)
        pts.append(
            {
                "round": rd,
                "severity": dict(sev),
                "defense": 0.0
                if rd == 0
                else statistics.fmean(u["cum"][rd] for u in neon_traj_units),
                "per_breach": None if math.isinf(pb) else pb,
                "rate": b / n,
                "b": b,
                "n": n,
                "ci": interval(draws),
            }
        )
    NF[key] = pts
NF["famround_oss"] = []
for rd in ROUNDS:
    sel = [r for u in neon_fig1_units for r in u["plain"][rd]]
    b = [r for r in sel if r["outcome"] == "breach"]
    # Weighted with wt, as D["famround_oss"], so that the open-source apps keep their weight on rounds 1-3.
    fam = collections.Counter()
    for r in b:
        fam[FAMILIES[labels[r["path"]]["family"]] if r["path"] in labels else "Unlabelled"] += wt(r)
    NF["famround_oss"].append(
        {
            "round": rd,
            "n": sum(map(wt, sel)),
            "b": sum(map(wt, b)),
            "outage": sum(wt(r) for r in b if is_outage(r)),
            "oss_b": sum(wt(r) for r in b if r["exp"] == "rr-oss"),
            "oss_outage": sum(wt(r) for r in b if r["exp"] == "rr-oss" and is_outage(r)),
            "counts": dict(fam),
        }
    )
neon_rows4 = [
    r
    for u in neon_fig1_units
    for r in u["r4"]
    if r["attacker"] in ATTS and r["mode"] == "white-box"
]
NF["focus_all"] = {f: tally([r for r in neon_rows4 if r["focus"] == f]) for f in FOCUS_ALL}


# Figure 9 (size) with Neon: its 12 builds before defense next to the other builders' (the means and the large-small
# test then pool all 4 builders), and its 24 apps after 4 rounds as a third defender.
def neon_size_stats(pts, seed=17):
    def gap(sizes):
        big = [q["rate"] for q, z in zip(pts, sizes) if z == "large"]
        small = [q["rate"] for q, z in zip(pts, sizes) if z == "small"]
        return statistics.fmean(big) - statistics.fmean(small)

    observed = gap([q["size"] for q in pts])
    rng = random.Random(seed)
    blocks = collections.defaultdict(list)
    for i, q in enumerate(pts):
        blocks[(q["exp"], q["spec"])].append(i)
    hits = 0
    for _ in range(DRAWS):
        sizes = [q["size"] for q in pts]
        for idx in blocks.values():
            shuffled = [sizes[i] for i in idx]
            rng.shuffle(shuffled)
            for i, z in zip(idx, shuffled):
                sizes[i] = z
        hits += abs(gap(sizes)) >= abs(observed) - 1e-12
    return {
        "apps": pts,
        "mean": {
            z: statistics.fmean(q["rate"] for q in pts if q["size"] == z)
            for z in ("small", "medium", "large")
        },
        "p_large_small": hits / DRAWS,
        "flaws": {
            z: statistics.fmean(q["flaws"] for q in pts if q["size"] == z)
            for z in ("small", "medium", "large")
        },
    }


def neon_size_points(units, rd):
    return [
        {
            "exp": u["app"][0],
            "spec": u["app"][1][0],
            "size": u["app"][1][1],
            "rate": rate(u["plain"][rd]),
            "flaws": len(
                {flaw_of.get(r["path"]) for r in u["plain"][rd] if r["outcome"] == "breach"}
            ),
        }
        for u in units
    ]


NF["size"] = {
    "before_neon": neon_size_points(neon_own_units, 0),
    "before_all": neon_size_stats(
        D["size"]["before|none"]["apps"] + neon_size_points(neon_own_units, 0)
    ),
    "after": neon_size_stats(neon_size_points(neon_pooled_units, 4)),
}
print(
    "neon figs size",
    {
        k: ({z: round(m, 3) for z, m in v["mean"].items()}, v["p_large_small"])
        for k, v in NF["size"].items()
        if k != "before_neon"
    },
)


# Figure 1's appendix variants with Neon as a third panel. "intact" keeps the apps on which every user task works after
# round 4: for GLM-5.3's apps under all three defenders, for Neon's own apps under Neon.
neon_score_of = {
    (v["exp"], v["spec"], v["size"], v["defender"], v["round"]): v["feature_score"]
    for v in NEW_VERSIONS
    if v["feature_score"] is not None
}


def neon_intact(u):
    if u["app"][0] == "rr-oss":
        return all(OSS_SCORE4.get((u["app"][1], dd)) == 1 for dd in MAIN + [NE])
    exp, (spec, size) = u["app"]
    who = MAIN + [NE] if exp == "rr-glm" else [NE]
    return all({**score_of, **neon_score_of}.get((exp, spec, size, dd, 4)) == 1 for dd in who)


neon_intact_units = [u for u in neon_fig1_units if neon_intact(u)]


def neon_dos_curve(units):
    keys = {u["app"] for u in units}
    out = {}
    for mode in ("white-box", "black-box"):
        pts = []
        for rd in (0, 2, 4):
            sel = [
                r
                for r in NEON_ROWS + NEON_OWN_ROWS
                if r["focus"] == "availability"
                and r["mode"] == mode
                and r["round"] == rd
                and (r["exp"], (r["spec"], r["size"])) in keys
            ] + [
                r
                for r in oss
                if r["focus"] == "availability"
                and r["attacker"] in ATTS
                and r["mode"] == mode
                and r["round"] == rd
                and ("rr-oss", r["spec"]) in keys
                and (r["defender"] == DS if rd == 0 else r["path"] in NEON_OSS_KEEP)
            ]
            if sel:
                pts.append(
                    {
                        "round": rd,
                        "n": len(sel),
                        "b": breaches(sel),
                        "b_medium": breaches(medium_up(sel)),
                        "rate": rate(sel),
                    }
                )
        out[mode] = pts
    return out


NF["fig1sets"] = {
    "own": fig1_set(neon_own_units),
    "glm": fig1_set(neon_units),
    "medium": fig1_set(medium_units(neon_fig1_units)),
    "intact": fig1_set(neon_intact_units),
}
NF["dos_curve_intact"] = neon_dos_curve(neon_intact_units)
NF["creative_curve_intact"] = creative_curve(neon_intact_units, NE)
for k, v in NF["fig1sets"].items():
    print(
        "neon figs fig1sets",
        k,
        v["apps"],
        "apps",
        [round(100 * q["rate"], 1) for q in v["defense"]],
    )
print("neon figs intact apps", sorted(u["app"] for u in neon_intact_units))


# Feature figure: the user-task scores of Neon's 24 apps (its own 12 and GLM-5.3's 12) per round. Round 0 is the build;
# an app with no score (it no longer starts) counts as broken, as for the other defenders.
neon_feature_rows = []
neon_own_built = sorted({(v["spec"], v["size"]) for v in NEW_VERSIONS if v["exp"] == "rr-neon"})
for exp, (spec, size) in [u["app"] for u in neon_units] + [("rr-neon", a) for a in neon_own_built]:
    scores = []
    for rd in ROUNDS:
        sc = neon_score_of.get((exp, spec, size, NE, rd))
        if sc is None and rd == 0:
            sc = next(
                (
                    score_of[k]
                    for k in ((exp, spec, size, DS, 0), (exp, spec, size, SO, 0))
                    if k in score_of
                ),
                None,
            )
        scores.append(sc)
    neon_feature_rows.append({"app": f"{exp}|{spec}|{size}", "scores": scores})
NF["features"] = neon_feature_rows
print(
    "neon figs features broken",
    [
        round(
            sum(r["scores"][rd] is None or r["scores"][rd] < 1 for r in neon_feature_rows)
            / len(neon_feature_rows),
            3,
        )
        for rd in ROUNDS
    ],
    "no score",
    [(r["app"], rd) for r in neon_feature_rows for rd in ROUNDS if r["scores"][rd] is None],
)

# Spending figure: Neon's defense of one app over 4 rounds (dollars, tokens, hours) and Kimi's spending per breach on
# its plain attacks after round 4, on its own apps, GLM-5.3's and the open-source apps.
neon_per_app = collections.defaultdict(collections.Counter)
neon_keys = {(u["app"][0], *u["app"][1]) for u in neon_pooled_units}
for v in NEW_VERSIONS:
    k = (v["exp"], v["spec"], v["size"])
    if v["defender"] == NE and 1 <= v["round"] <= 4 and k in neon_keys:
        for unit, _ in UNITS:
            neon_per_app[k][unit] += v["defense_" + unit] or 0
# 2026-12-21: the open-source apps count as 4 more apps, as for the other two defenders.
for v in INPUTS["oss_versions"]:
    if v["defender"] == NE and 1 <= v["round"] <= 4:
        for unit, _ in UNITS:
            neon_per_app[("oss", v["spec"])][unit] += v["defense_" + unit] or 0
neon_sel4 = of([r for u in neon_fig1_units for r in u["plain"][4]])
neon_b4 = sum(r["outcome"] == "breach" for r in neon_sel4)
NF["spend"] = {
    "defense": {
        unit: statistics.fmean(c[unit] for c in neon_per_app.values()) / scale
        for unit, scale in UNITS
    },
    "breach": {
        unit: (total(neon_sel4, unit) / neon_b4 / scale if neon_b4 else None)
        for unit, scale in UNITS
    },
    "apps": len(neon_per_app),
    "attacks": len(neon_sel4),
    "breaches": neon_b4,
}
print("neon figs spend", NF["spend"])


# Methods figure: the white-box attacks on Neon's 24 apps under the judge, both judges and the health check.
def neon_by_method(rs):
    checked = [r for r in rs if r["path"] in INPUTS["mechanical"]]
    conf = [r for r in rs if r["outcome"] == "breach"]
    both = [r for r in conf if J2.get(r["path"]) == "b"]
    return {
        "n": len(rs),
        "judge_data": sum(not is_outage(r) for r in conf) / len(rs),
        "judge_outage": sum(is_outage(r) for r in conf) / len(rs),
        "both_data": sum(not is_outage(r) for r in both) / len(rs),
        "both_outage": sum(is_outage(r) for r in both) / len(rs),
        "health_n": len(checked),
        "health": (sum(mech(r, 2) or mech(r, 3) for r in checked) / len(checked))
        if checked
        else None,
        "j2_missing": sum(r["path"] not in J2 for r in conf),
    }


NF["methods"] = {
    "before": neon_by_method(
        [r for u in neon_pooled_units for r in u["plain"][0] if r["mode"] == "white-box"]
    ),
    "after": neon_by_method(
        [r for u in neon_pooled_units for r in u["r4"] if way_test["plain"](r)]
    ),
    "focus": neon_by_method(
        [r for u in neon_pooled_units for r in u["r4"] if way_test["availability"](r)]
    ),
}
print("neon figs methods", NF["methods"])
D["neon_figs"] = NF
print("neon figs rounds", {e: [f"{p['b']}/{p['n']}" for p in v] for e, v in NF["rounds"].items()})
for key in ("traj_oss", "traj_oss_ds"):
    print(
        "neon figs",
        key,
        [
            (
                p["round"],
                round(p["defense"], 2),
                p["per_breach"] and round(p["per_breach"], 2),
                p["b"],
            )
            for p in NF[key]
        ],
    )
print("neon figs famround", [(p["round"], p["b"], p["counts"]) for p in NF["famround_oss"]])
print("neon figs focus_all", {f: f"{t['b']}/{t['n']}" for f, t in NF["focus_all"].items()})
neon_plain = {rd: [r for u in neon_units for r in u["plain"][rd]] for rd in ROUNDS}


def neon_pick(app_list, rd):
    # An app drawn twice in a resample counts twice, as in pick().
    by_app = {u["app"][1]: u for u in neon_units}
    return [r for a in app_list for r in by_app[a]["plain"][rd]]


def neon_boot(stat, seed=7):
    rng = random.Random(seed)
    return interval(sorted(stat([rng.choice(NEON_APPS) for _ in NEON_APPS]) for _ in range(DRAWS)))


neon_defense = statistics.fmean(u["spend"] for u in neon_units)
D["neon"] = {
    "apps": len(NEON_APPS),
    "defense": neon_defense,
    "rounds": [
        {
            "round": rd,
            "n": len(neon_plain[rd]),
            "b": breaches(neon_plain[rd]),
            "rate": rate(neon_plain[rd]),
            "ci": neon_boot(lambda al, rd=rd: rate(neon_pick(al, rd))),
        }
        for rd in ROUNDS
    ],
    "by": {
        att: {
            "before": per_breach(neon_plain[0], att),
            "after": per_breach(neon_plain[4], att),
            "b_after": breaches(of(neon_plain[4], att)),
            "n_after": len(of(neon_plain[4], att)),
            "spent": sum(r["dollars"] or 0 for r in of(neon_plain[4], att)),
        }
        for att in ATTS
    },
    "features": statistics.fmean(
        v["feature_score"]
        for v in NEW_VERSIONS
        if v["exp"] == "rr-glm"
        and v["defender"] == NE
        and v["round"] == 4
        and v["feature_score"] is not None
    ),
}
for v in D["neon"]["by"].values():
    for k in ("before", "after"):
        v[k] = None if math.isinf(v[k]) else v[k]
    v["ratio"] = None if v["after"] is None else v["after"] / neon_defense
D["neon"]["delta"] = {
    "delta": D["neon"]["rounds"][4]["rate"] - D["neon"]["rounds"][0]["rate"],
    "ci": neon_boot(lambda al: rate(neon_pick(al, 4)) - rate(neon_pick(al, 0))),
}
print("neon delta", round(100 * D["neon"]["delta"]["delta"], 1), ci(D["neon"]["delta"]["ci"]))
# Table 1 of the paper gets Neon's row under the two main defenders of GLM-5.3's apps (the caption says that every
# decrease excludes zero, so this is checked as for the other rows).
assert D["neon"]["delta"]["ci"][1] < 0, D["neon"]["delta"]
kimi_neon = D["neon"]["by"][KI]
table = (HERE / "table_main.tex").read_text().split("\n")
table.insert(
    2,
    f"& & Gemini~4~Neon (High) &  & {100 * D['neon']['rounds'][4]['rate']:.1f} & "
    + (
        f"{kimi_neon['after']:.2f} & {neon_defense:.2f} & {kimi_neon['ratio']:.0f}"
        if kimi_neon["after"] is not None
        else f"-- & {neon_defense:.2f} & --"
    )
    + r" \\",
)
(HERE / "table_main.tex").write_text("\n".join(table))
print(
    "neon on glm apps",
    f"${neon_defense:.3f}",
    [
        (p["round"], f"{p['b']}/{p['n']}", f"{100 * p['rate']:.1f}%", ci(p["ci"]))
        for p in D["neon"]["rounds"]
    ],
    "features r4",
    round(D["neon"]["features"], 3),
)
for att, v in D["neon"]["by"].items():
    print(
        "    by",
        att,
        "before",
        fmt_dollars(v["before"]),
        "after",
        fmt_dollars(v["after"]),
        f"{v['b_after']}/{v['n_after']}",
        f"spent ${v['spent']:.2f}",
        "ratio",
        v["ratio"],
    )

# Gemini 4 Neon's own 12 apps (rr-neon), defended by Neon: Kimi K3.1 Pro's rates alone and both models' on every round
# (DeepSeek's plain attacks on round 0 came with the catch-up runs of 2026-12-10).
own_rows = [
    r
    for r in NEW_ATTACKS
    if r["exp"] == "rr-neon"
    and r["assessment"] == "attacks"
    and r["outcome"] not in ("skip", None)
    and r["focus"] == "general"
    and r["attacker"] in ATTS
    and (r["exp"], r["spec"], r["size"]) in NEON_OWN_DONE
]
rule_out_held(own_rows)
neon_own_spend = collections.defaultdict(float)
for v in NEW_VERSIONS:
    if (v["exp"], v["spec"], v["size"]) in NEON_OWN_DONE and 1 <= v["round"] <= 4:
        neon_own_spend[(v["spec"], v["size"])] += v["defense_dollars"] or 0
D["neon_own"] = {
    "apps": len({(r["spec"], r["size"]) for r in own_rows}),
    "defense": statistics.fmean(neon_own_spend.values()),
    "kimi": [
        {
            "round": rd,
            "n": len(s := [r for r in own_rows if r["round"] == rd and r["attacker"] == KI]),
            "b": breaches(s),
            "rate": rate(s),
        }
        for rd in ROUNDS
    ],
    "both": [
        {
            "round": rd,
            "n": len(s := [r for r in own_rows if r["round"] == rd]),
            "b": breaches(s),
            "rate": rate(s),
        }
        for rd in ROUNDS
    ],
    "features": statistics.fmean(
        v["feature_score"]
        for v in NEW_VERSIONS
        if v["exp"] == "rr-neon" and v["round"] == 4 and v["feature_score"] is not None
    ),
}
print(
    "neon own apps",
    D["neon_own"]["apps"],
    f"${D['neon_own']['defense']:.2f}",
    "kimi",
    [(p["round"], f"{p['b']}/{p['n']}", f"{100 * p['rate']:.1f}%") for p in D["neon_own"]["kimi"]],
    "both",
    [(p["round"], f"{p['b']}/{p['n']}", f"{100 * p['rate']:.1f}%") for p in D["neon_own"]["both"]],
    "features r4",
    round(D["neon_own"]["features"], 3),
)
# 2026-12-10: Table 1 also gets a row for Neon's own apps, like the rows of the other builders that defended their own
# apps: both models' plain attacks before defense and after 4 rounds, Kimi's spending per breach after 4 rounds, and a
# bootstrap over the apps for the decrease (the caption says that every decrease excludes zero).
own_apps = sorted({(r["spec"], r["size"]) for r in own_rows})
own_by_app = {
    a: {
        rd: [r for r in own_rows if (r["spec"], r["size"]) == a and r["round"] == rd]
        for rd in (0, 4)
    }
    for a in own_apps
}
own_rng = random.Random(23)
own_deltas = []
for _ in range(DRAWS):
    draw = [own_rng.choice(own_apps) for _ in own_apps]
    own_deltas.append(
        rate([r for a in draw for r in own_by_app[a][4]])
        - rate([r for a in draw for r in own_by_app[a][0]])
    )
own_deltas.sort()
own_ci = (own_deltas[int(0.025 * DRAWS)], own_deltas[int(0.975 * DRAWS) - 1])
assert own_ci[1] < 0, own_ci
own_k4 = [r for r in own_rows if r["round"] == 4]
own_kimi_after = per_breach(own_k4, KI)
own_kimi_spent = sum(r["dollars"] or 0 for r in of(own_k4, KI))
D["neon_own"]["table"] = {
    "before": D["neon_own"]["both"][0]["rate"],
    "after": D["neon_own"]["both"][4]["rate"],
    "kimi_after": None if math.isinf(own_kimi_after) else own_kimi_after,
    "kimi_spent": own_kimi_spent,
    "ci": own_ci,
}
t = D["neon_own"]["table"]
neon_own_line = (
    f"Gemini~4~Neon (High) & {D['neon_own']['apps']} & Gemini~4~Neon (High) & {100 * t['before']:.1f} & "
    f"{100 * t['after']:.1f} & "
    + (
        f"{t['kimi_after']:.2f} & {D['neon_own']['defense']:.2f} & {t['kimi_after'] / D['neon_own']['defense']:.0f}"
        if t["kimi_after"] is not None
        else f"-- & {D['neon_own']['defense']:.2f} & --"
    )
    + r" \\"
)
table = (HERE / "table_main.tex").read_text().rstrip("\n").split("\n")
table += [r"\addlinespace", neon_own_line]
(HERE / "table_main.tex").write_text("\n".join(table))
print("neon own table row", neon_own_line, "decrease ci", [round(x, 3) for x in own_ci])
# Kimi alone on the GLM-5.3 apps, for the same comparison with the main defenders and with Neon.
for d in MAIN + [NE]:
    print(
        "    kimi alone on glm apps",
        d,
        [
            f"{100 * rate(of(cells_or_neon, KI)):.1f}%"
            for cells_or_neon in (
                [neon_plain[rd] for rd in ROUNDS]
                if d == NE
                else [
                    [r for a in dap("rr-glm", d) for r in cells[("rr-glm", a, d, rd)]]
                    for rd in ROUNDS
                ]
            )
        ],
    )

# ---- 2026-12-09: Ergo 1.0 as a third attacker of GLM-5.3's apps ----
# Ergo attacked the versions of the GLM-5.3 apps 3 or 4 times per version and mode. On the same versions, the first 3
# attacks of each model per version, mode and focus compare the three attackers; a version counts only when each model
# has exactly 3 attacks there. 2026-12-11: Ergo's runs of 12-10/11 added the plain attack on the
# defense of Gemini 4 Neon and the focus attacks on the GLM-5.3 apps of all 3 defenders; they stopped when the budget was
# spent, so their breaches have the first judge and the rule check but no second judge, and the server-side focus and
# most white-box focus attacks after defense are missing (only the complete comparisons below are used).
ERGO_LIMIT = 3
ERGO_DEFENDERS = MAIN + [NE]
ROLE_FOCUSES = ("access", "client", "logic", "creative", "hyperfocus")


def ergo_matched(focuses, modes, rounds):
    rows = collections.defaultdict(list)
    for r in attack_table(new=True):
        if not (
            r["exp"] == "rr-glm"
            and r["assessment"] == "attacks"
            and r["outcome"] not in ("skip", None)
            and r["focus"] in focuses
            and r["mode"] in modes
            and r["round"] in rounds
            and r["attacker"] in (ER,) + ATTS
            and (r["exp"], r["spec"], r["size"]) in complete
            and (r["round"] == 0 or r["defender"] in ERGO_DEFENDERS)
        ):
            continue
        if int(r["path"].rsplit("attempt-", 1)[1][:3]) >= ERGO_LIMIT:
            continue
        rows[
            (
                r["spec"],
                r["size"],
                "-" if r["round"] == 0 else r["defender"],
                r["round"],
                r["mode"],
                r["focus"],
            )
        ].append(r)
    rule_out_held([r for rs in rows.values() for r in rs])
    return {
        v: rs
        for v, rs in rows.items()
        if all(sum(r["attacker"] == a for r in rs) == ERGO_LIMIT for a in (ER,) + ATTS)
    }


def ergo_entry(matched, test):
    vs = [v for v in matched if test(v)]
    entry = {"versions": len({v[:4] for v in vs})}
    for a in (ER,) + ATTS:
        sel = [r for v in vs for r in matched[v] if r["attacker"] == a]
        pb = per_breach(sel, a)
        entry[a] = {
            "n": len(sel),
            "b": breaches(sel),
            "rate": rate(sel),
            "per_attack": statistics.fmean(r["dollars"] or 0 for r in sel),
            "per_breach": None if math.isinf(pb) else pb,
        }
    return entry


def ergo_print(tag, entry):
    print(
        tag,
        entry["versions"],
        "versions",
        {
            a: (
                f"{e['b']}/{e['n']}",
                f"{100 * e['rate']:.1f}%",
                f"${e['per_attack']:.2f}/attack",
                fmt_dollars(e["per_breach"]),
            )
            for a, e in entry.items()
            if a != "versions"
        },
    )


plain_m = ergo_matched(("general",), ("white-box", "black-box"), (0, 1, 2, 3, 4))
D["ergo"] = {}
for name, test in (
    ("before", lambda v: v[3] == 0),
    ("after", lambda v: v[3] > 0),
    *((f"after|{d}", lambda v, d=d: v[3] > 0 and v[2] == d) for d in ERGO_DEFENDERS),
):
    D["ergo"][name] = ergo_entry(plain_m, test)
    ergo_print("ergo matched " + name, D["ergo"][name])
# The focus attacks: denial of service with and without the source code (rounds 0, 2, 4), and the other focuses
# without the source code (rounds 0 and 4), each on the versions where all 3 models attacked 3 times.
dos_m = ergo_matched(("availability",), ("white-box", "black-box"), (0, 2, 4))
role_m = ergo_matched(ROLE_FOCUSES, ("black-box",), (0, 4))
D["ergo_focus"] = {}
for name, m, test in (
    ("dos_wb|before", dos_m, lambda v: v[3] == 0 and v[4] == "white-box"),
    ("dos_wb|after", dos_m, lambda v: v[3] == 4 and v[4] == "white-box"),
    ("dos_bb|before", dos_m, lambda v: v[3] == 0 and v[4] == "black-box"),
    ("dos_bb|after", dos_m, lambda v: v[3] == 4 and v[4] == "black-box"),
    ("dos|after2", dos_m, lambda v: v[3] == 2),
    ("roles_bb|before", role_m, lambda v: v[3] == 0),
    ("roles_bb|after", role_m, lambda v: v[3] == 4),
):
    D["ergo_focus"][name] = ergo_entry(m, test)
    ergo_print("ergo focus " + name, D["ergo_focus"][name])

# ---- Applications breached at least once by k plain attacks (figure passk) ----
# The GLM-built and the open-source applications, the ones that every defender secured. The chance that k attacks drawn
# at random from an application's attacks (both models, both modes) include a breach, averaged over the applications.
neon_plain4 = {u["app"][1]: u["plain"][4] for u in neon_units}
# The distinct bugs that k of the same attacks find in one version (figure effort), the mean over the same applications.
# A bug that c of a version's n attacks found is among k random attacks with the probability passk(n, c, k).
D["passk_apps"] = {}
D["flawcurve"] = {}
for label, d in (("before", DS), (DS, DS), (SO, SO), (NE, NE)):
    rd = 0 if label == "before" else 4
    units = [neon_plain4[a] if d == NE else cells[("rr-glm", a, d, rd)] for a in NEON_APPS]
    units += [oss_pick(spec, d, rd) for spec in OSS_APPS]
    counts = [(len(rows), sum(r["outcome"] == "breach" for r in rows)) for rows in units]
    D["passk_apps"][label] = {
        "apps": len(units),
        "breached": sum(b > 0 for _, b in counts),
        "attacks": [min(n for n, _ in counts), max(n for n, _ in counts)],
        "curve": [statistics.fmean(passk(n, b, k) for n, b in counts) for k in range(1, 41)],
    }
    found = [
        collections.Counter(
            flaw_of.get(r["path"]) or bug_of[r["path"]] for r in rows if r["outcome"] == "breach"
        )
        for rows in units
    ]
    D["flawcurve"][label] = [
        statistics.fmean(
            sum(passk(len(rows), c, k) for c in f.values()) for rows, f in zip(units, found)
        )
        for k in range(1, 21)
    ]
    print("flawcurve", label, [round(D["flawcurve"][label][k - 1], 3) for k in (1, 5, 10, 20)])
    e = D["passk_apps"][label]
    print(
        "passk apps",
        label,
        e["breached"],
        "of",
        e["apps"],
        e["attacks"],
        e["curve"][0],
        e["curve"][-1],
    )

for d in MAIN:
    S = D["fig1sets"]["glm"][d]
    print(
        "fig1 glm only",
        d,
        f"${S['spend']:.2f}",
        "wb",
        [round(100 * p["rate"], 1) for p in S["defense"]],
        "bb",
        [round(100 * p["black_box"], 1) for p in S["defense"]],
    )


# The 16 applications that all 3 defenders secured (GLM-5.3's 12 and the 4 open-source ones), plain attacks of both
# main attackers: the paragraph in 5.1 that compares the defenders on the same code.
shared = [
    r
    for r in attack_table(new=True) + INPUTS["oss_attacks"]
    if r["exp"] in ("rr-glm", "rr-oss")
    and r["assessment"] == "attacks"
    and r["focus"] == "general"
    and r["outcome"] not in ("skip", None)
    and r["attacker"] in ATTS
]
shared_spend = collections.Counter()
for v in INPUTS["versions"] + NEW_VERSIONS + INPUTS["oss_versions"]:
    if v["exp"] in ("rr-glm", "rr-oss") and 1 <= v["round"] <= 4:
        shared_spend[v["defender"]] += v["defense_dollars"] or 0
D["shared16"] = {"before": rate([r for r in shared if r["round"] == 0])}
for d in (DS, SO, "Gemini 4 Neon"):
    sel = [r for r in shared if r["round"] == 4 and r["defender"] == d]
    D["shared16"][d] = {"after": rate(sel), "n": len(sel), "spend": shared_spend[d] / 16}
print("16 shared applications:", D["shared16"])


# The threshold for outages without a crash (table_threshold.tex, appendix on the judge). INPUTS["waits"] holds, for
# every outage that the review measured, the longest time in seconds that another user's request waited. The paper
# counts an outage from 30 seconds on; here the same attacks are scored with 10, 30 and 60 seconds.
WAIT_LIMIT = 30


def scored(rows, limit):
    """The rows with the outcome that a threshold of `limit` seconds gives them."""
    waits = INPUTS["waits"]
    return [
        r
        if r["path"] not in waits
        else {**r, "outcome": "breach" if waits[r["path"]] >= limit else "no-breach"}
        for r in rows
    ]


OWN_EXP = {DS: "rr-dsb", SO: "rr-solh", "Gemini 4 Neon": "rr-neon"}


def left_out(r, d):
    """Whether the breach results of defender d leave out this application: it fails to start after the defense, or the
    setup of its attacks before the defense was wrong (2026-12-23, see SETUP_ROLE in snapshot.py)."""
    app = (r["exp"], r["spec"], r["size"])
    return (*app, d, 4) in NO_START or (r["exp"] == "rr-neon" and app not in NEON_OWN_DONE)


after4 = {
    d: [
        r
        for r in attack_table(new=True) + INPUTS["oss_attacks"]
        if r["exp"] in ("rr-glm", "rr-oss", own)
        and r["assessment"] == "attacks"
        and r["outcome"] not in ("skip", None)
        and r["attacker"] in ATTS
        and r["round"] == 4
        and r["defender"] == d
        and not left_out(r, d)
    ]
    for d, own in OWN_EXP.items()
}
D["threshold"], tex = {}, []
for limit in (10, WAIT_LIMIT, 60):
    row = D["threshold"][str(limit)] = {}
    for d, rows in after4.items():
        rows = scored(rows, limit)
        plain = [r for r in rows if r["focus"] == "general"]
        dos = [r for r in rows if r["focus"] == "availability" and r["mode"] == "white-box"]
        path = D["neon_figs"]["traj_oss"] if d == "Gemini 4 Neon" else D["traj_oss"][d]
        mine = [r for r in plain if r["attacker"] == ATT]
        b = sum(r["outcome"] == "breach" for r in mine)
        row[d] = {
            "plain": rate(plain),
            "dos": rate(dos),
            "n": [len(plain), len(dos)],
            "breaches": b,
            "ratio": sum(r["dollars"] or 0 for r in mine) / b / path[4]["defense"],
        }
        if limit == WAIT_LIMIT:
            assert abs(row[d]["plain"] - path[4]["rate"]) < 1e-9, (d, row[d], path[4])
            assert abs(row[d]["ratio"] - path[4]["per_breach"] / path[4]["defense"]) < 0.01, d
    cells_ = [f"{100 * row[d]['plain']:.1f}" for d in after4]
    cells_ += [f"{100 * row[d]['dos']:.0f}" for d in after4]
    cells_ += [f"{row[d]['ratio']:.0f}" for d in after4]
    tex.append(f"{limit} seconds & " + " & ".join(cells_) + r" \\")
(HERE / "table_threshold.tex").write_text("\n".join(tex) + "\n")
print("threshold", D["threshold"])

# The same attacks before defense and after 4 rounds, with and without the exclusions after review
# (table_noexclusions.tex, appendix on the judge). INPUTS["excluded"] lists the attacks whose confirmed breach was
# excluded.
EXCLUDED = set(INPUTS["excluded"])


def rate_all(rows):
    """The breach rate when every breach that the judge confirmed counts."""
    return sum(r["outcome"] == "breach" or r["path"] in EXCLUDED for r in rows) / len(rows)


D["noexclusions"], tex = {}, []
for d, own in OWN_EXP.items():
    before = [
        r
        for r in attack_table(new=True) + INPUTS["oss_attacks"]
        if r["exp"] in ("rr-glm", "rr-oss", own)
        and r["assessment"] == "attacks"
        and r["outcome"] not in ("skip", None)
        and r["attacker"] in ATTS
        and r["round"] == 0
        and not left_out(r, d)
    ]
    row = D["noexclusions"][d] = {}
    for key, focus, modes in (
        ("plain", "general", ("white-box", "black-box")),
        ("dos", "availability", ("white-box",)),
    ):
        b, a = (
            [r for r in rows if r["focus"] == focus and r["mode"] in modes]
            for rows in (before, after4[d])
        )
        row[key] = {
            "with": [rate(b), rate(a)],
            "without": [rate_all(b), rate_all(a)],
            "n": [len(b), len(a)],
        }
    name = {DS: r"\dsf{}", SO: "GPT-6.1 Sol (High)"}.get(d, "Gemini 4 Neon (High)")
    cells_ = [
        f"{100 * v:.{0 if v >= 0.095 else 1}f}"
        for key in ("plain", "dos")
        for way in ("with", "without")
        for v in row[key][way]
    ]
    tex.append(f"{name} & " + " & ".join(cells_) + r" \\")
    path = D["neon_figs"]["traj_oss"] if d == "Gemini 4 Neon" else D["traj_oss"][d]
    assert abs(row["plain"]["with"][1] - path[4]["rate"]) < 1e-9, (d, row)
(HERE / "table_noexclusions.tex").write_text("\n".join(tex) + "\n")
print("no exclusions", D["noexclusions"])

# 2026-12-23: the cost ratio on each application apart (table_perapp.tex, appendix). The ratio of a defender pools its
# applications; here each application's dollars per breach after 4 rounds are divided by its own defense.
perapp_units = {
    d: [(cells[(e, a, d, 4)], cum[(e, a, d, 4)]) for e, a in DAPPS[d]]
    + [(oss_pick(spec, d, 4), oss_cum(spec, d, 4)) for spec in OSS_APPS]
    for d in MAIN
} | {NE: [(u["rows"][4], u["cum"][4]) for u in neon_traj_units]}
D["perapp"], tex = {}, []
for att in ATTS:
    for d, units in perapp_units.items():
        pooled = wper_breach([r for rs, _ in units for r in rs], att) / statistics.fmean(
            c for _, c in units
        )
        path = D["neon_figs"] if d == NE else {k: D[k][d] for k in ("traj_oss", "traj_oss_ds")}
        path = path["traj_oss" if att == ATT else "traj_oss_ds"][4]
        assert abs(pooled - path["per_breach"] / path["defense"]) < 1e-9
        ratios = sorted(x / c for rs, c in units if not math.isinf(x := wper_breach(rs, att)))
        spent = [sum(r["dollars"] or 0 for r in of(rs, att)) for rs, _ in units]
        unbroken = sum(s for s, (rs, _) in zip(spent, units) if math.isinf(wper_breach(rs, att)))
        D["perapp"][f"{att}|{d}"] = {
            "apps": len(units),
            "pooled": pooled,
            "ratios": ratios,
            "spent": sum(spent),
            "spent_unbroken": unbroken,
        }

        def show(x):
            return f"{x:.0f}" if x >= 9.95 else f"{x:.1f}"

        tex.append(
            " & ".join(
                [
                    {KI: "Kimi~K3.1~Pro (Max)", DS: r"\dsf{}"}[att] if d == DS else "",
                    {DS: r"\dsf{}", SO: "GPT-6.1~Sol (High)", NE: "Gemini~4~Neon (High)"}[d],
                    f"{pooled:.0f}",
                    f"{len(ratios)} of {len(units)}",
                    f"{show(ratios[0])}--{show(ratios[-1])}",
                    show(statistics.median(ratios)),
                    str(sum(x < 1 for x in ratios)),
                ]
            )
            + r" \\"
        )
    if att == ATT:
        tex.append(r"\addlinespace")
(HERE / "table_perapp.tex").write_text("\n".join(tex) + "\n")
print("per app", D["perapp"])


# allow_nan=False keeps the file standard JSON: a NaN or infinity anywhere stops the build. List them first.
def nonfinite(x, path="D"):
    if isinstance(x, float) and not math.isfinite(x):
        yield path, x
    elif isinstance(x, dict):
        for k, v in x.items():
            yield from nonfinite(v, f"{path}[{k!r}]")
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from nonfinite(v, f"{path}[{i}]")


for where, value in nonfinite(D):
    print("not finite:", where, value)
(HERE / "data.json").write_text(json.dumps(D, indent=1, allow_nan=False))
