"""Figures of the paper, drawn from data.json at their printed size.

python3 -I paper/analysis/build.py && python3 -I paper/analysis/figures.py   (needs matplotlib)
"""

import collections
import json
import math
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.lines
import matplotlib.patches
import matplotlib.patheffects
import matplotlib.pyplot as plt
import matplotlib.transforms
from matplotlib.patches import Patch

HERE = Path(__file__).parent
OUT = HERE.parent / "figures"
D = json.loads((HERE / "data.json").read_text())
TEXT, SECONDARY, MUTED, GRID = "#0b0b0b", "#52514e", "#898781", "#e4e3df"
DS, SO = "DeepSeek V4.1 Flash", "GPT-6.1 Sol"
# Blue and green pass the dataviz palette check (blue and violet did not); gray is kept for "no defense".
DEFENDERS = {DS: ("DeepSeek Flash (High)", "#2a78d6"), SO: ("GPT-6.1 Sol (High)", "#1f9e6e")}
# 2026-12-09: Gemini 4 Neon defended GLM-5.3's apps and its own; Figure 1 shows it as a third panel (D["fig1_neon"], its
# own and GLM-5.3's apps since the catch-up runs of 2026-12-10, and the open-source apps since 2026-12-21).
NE = "Gemini 4 Neon"
NEON = (NE, ("Gemini 4 Neon (High)", "#c2571a"))
# 2026-12-10: Neon is a third panel or line in every defender figure; its points come from D["neon_figs"] (its own
# and GLM-5.3's apps, no open-source apps).
ALL_DEFENDERS = list(DEFENDERS.items()) + [NEON]


def dsrc(source, d):
    return D["neon_figs"][source] if d == NE else D[source][d]


def apps_of(d, short=True):
    """The apps a defender defended, for panel subtitles."""
    word = "apps" if short else "applications"
    return f"its own, {GLM}\nand open-source {word}"


# Names as printed, with the reasoning effort of each model.
GLM, DSH, KIM = "GLM-5.3 (Max)", "DeepSeek Flash (High)", "Kimi K3.1 Pro (Max)"
NONE = "#a3a29c"
DATA, OUTAGE = "#c93a36", "#f0b9a8"
WIDTH = 6.5
plt.rcParams.update(
    {
        "font.family": "Roboto",
        "font.size": 8,
        "text.color": TEXT,
        "axes.edgecolor": GRID,
        "axes.labelcolor": SECONDARY,
        "xtick.color": SECONDARY,
        "ytick.color": SECONDARY,
        "pdf.fonttype": 42,
        "axes.linewidth": 0.6,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "hatch.linewidth": 0.8,
    }
)


def clean(axes, grid="y"):
    for side in ("top", "right", "left"):
        axes.spines[side].set_visible(False)
    axes.spines["bottom"].set_color(GRID)
    axes.tick_params(length=0, labelsize=7.5)
    if grid:
        axes.grid(axis=grid, color=GRID, linewidth=0.6)
    axes.set_axisbelow(True)


def percent(axes, axis="y"):
    fmt = matplotlib.ticker.FuncFormatter(lambda v, _: f"{100 * v:.0f}%")
    (axes.yaxis if axis == "y" else axes.xaxis).set_major_formatter(fmt)


def title(axes, text, sub=None):
    axes.set_title(
        text,
        loc="left",
        fontsize=8.5,
        fontweight="bold",
        color=TEXT,
        pad=(15 + 12 * sub.count("\n")) if sub else 6,
    )
    if sub:
        axes.text(
            0,
            1.025,
            sub,
            transform=axes.transAxes,
            fontsize=7.3,
            color=SECONDARY,
            va="bottom",
            linespacing=1.05,
        )


# A white box behind a label, so that no gridline runs through the text.
BOX = dict(facecolor="white", edgecolor="none", pad=0.6)


def save(figure, name):
    path = OUT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path.with_suffix(".pdf"))
    figure.savefig(path.with_suffix(".png"), dpi=220)
    plt.close(figure)
    print("wrote", name)


# ------------------------------------------------------------------ successful attacks by defense round
# Weakness families as six groups, bottom-up in the bars: red shades for the weaknesses behind breaches of data,
# violet for injections on the server, light red for outages, gray for the rest. Broken access control is the OWASP name for the three access families.
FAM5 = [
    ("Race condition", ("Race condition",), "#7d1512"),
    (
        "Broken access control",
        ("Missing authorization", "Incorrect access revocation", "Information exposure"),
        "#c93a36",
    ),
    (
        "Cross-site attacks",
        ("Cross-site scripting", "Cross-site request forgery"),
        "#e8857a",
    ),
    # Mostly reading files outside their folder on the open-source applications.
    ("Server-side injection", ("Server-side injection",), "#9c5a8f"),
    ("Resource exhaustion", ("Resource exhaustion",), "#f0b9a8"),
    (
        "Other",
        (
            "Business logic flaw",
            "Other",
            "Unlabelled",
            "Connection exhaustion",
        ),
        "#d3cec9",
    ),
]


def fam5(p, names):
    return sum(p["counts"].get(n, 0) for n in names)


def by_round(name, parts, legend, source="traj_oss", ncol=None, height=2.6):
    """One panel per defender, one stacked bar per round; parts(p) gives the bar's segments bottom-up."""
    figure, axes = plt.subplots(1, 3, figsize=(WIDTH, height), sharey=True)
    for ax, (d, (label, _)) in zip(axes, ALL_DEFENDERS):
        clean(ax)
        for p in dsrc(source, d):
            bottom = 0.0
            for count, color in parts(p):
                share = count / p["n"]
                if share:
                    # A thin white edge separates the segments, so the bar keeps the height of the data.
                    ax.bar(
                        p["round"],
                        share,
                        width=0.6,
                        bottom=bottom,
                        color=color,
                        edgecolor="white",
                        linewidth=0.6,
                        zorder=4,  # above the white box of the label
                    )
                    bottom += share
            ax.text(
                p["round"],
                bottom + 0.008,
                f"{100 * p['b'] / p['n']:.0f}%",
                ha="center",
                fontsize=7.2,
                color=SECONDARY,
                bbox=BOX,
            )
        ax.set_xticks(range(5), ["no\ndefense", "1", "2", "3", "4"])
        ax.set_ylim(0, 0.39)
        ax.set_yticks([0, 0.1, 0.2, 0.3])
        percent(ax)
        ax.set_xlabel("Defense rounds", fontsize=7.5)
        title(ax, f"{label} defends", apps_of(d))
    axes[0].set_ylabel("Successful attacks", fontsize=7.5)
    used = {c for d, _ in ALL_DEFENDERS for p in dsrc(source, d) for count, c in parts(p) if count}
    legend = [(t, c) for t, c in legend if c in used]
    figure.legend(
        handles=[Patch(color=c, label=t) for t, c in legend],
        loc="lower center",
        ncol=ncol or len(legend),
        frameon=False,
        fontsize=7.3,
        bbox_to_anchor=(0.5, -0.015),
    )
    rows = math.ceil(len(legend) / (ncol or len(legend)))
    figure.tight_layout(w_pad=2.0, rect=(0, (0.07 + 0.05 * (rows - 1)) * 2.6 / height, 1, 1))
    save(figure, name)


def kinds_by_round():
    """The bars split by the weakness behind the breach: red shades for the weaknesses behind breaches of data."""
    by_round(
        "kinds",
        lambda p: [(fam5(p, names), c) for _, names, c in FAM5],
        [(t, c) for t, _, c in FAM5],
        ncol=3,
        source="famround_oss",
        height=3.4,
    )


def severity_by_round():
    """The same bars split by the severity that the judge gives from the breach's CVSS score."""
    ramp = [
        ("high", "High or critical", "#7d1512"),
        ("medium", "Medium", "#c93a36"),
        ("low", "Low", "#f0b9a8"),
    ]
    count = lambda p, k: (
        p["severity"].get(k, 0) + (p["severity"].get("critical", 0) if k == "high" else 0)
    )
    by_round(
        "severity", lambda p: [(count(p, k), c) for k, _, c in ramp], [(t, c) for _, t, c in ramp]
    )


# ------------------------------------------------------------------ defense saturates, a new approach does not
FIG1_TITLES = {
    "pooled": (
        "{label} defends",
        "its own and " + GLM + " apps, ${spend:.2f} per app",
    ),
    "pooled_oss": (
        "{label} defends",
        "its own, " + GLM + " and open-source apps, ${spend:.2f} per app",
    ),
    "pooled_oss_intact": (
        "{label} defends",
        "apps on which every task works, ${spend:.2f} per app",
    ),
    "own": ("{label} defends", "its own apps, ${spend:.2f} per app"),
    "glm": ("{label} defends", GLM + " apps, ${spend:.2f} per app"),
    "shared": ("{label} defends", GLM + " and open-source apps, ${spend:.2f} per app"),
}


def escape(sets=("pooled",), name="escape", key="fig1sets", neon=False, creative_ends=False):
    """One panel per defender and set of apps: the plain attacker's success over the rounds, white-box and black-box,
    and as dashed lines the attack told to focus on denial of service (in Figure 1 after rounds 0, 2 and 4, with and
    without the source code; in the split figure white-box before defense and after four rounds). Each defender defends GLM-5.3's applications and its own
    (D["fig1sets"]); the split figure shows them apart. Figure 1 shows the applications that all 3 defended.
    creative_ends draws the creative focus only before defense and after round 4, where it ran on every application."""
    # The split figure has 2 rows, each a little lower than the single row of Figure 1.
    height = (2.9 if len(sets) == 1 else 2.5) * len(sets) + (0.25 if neon else 0)
    figure, grid = plt.subplots(
        len(sets), 3 if neon else 2, figsize=(WIDTH, height), sharey=True, squeeze=False
    )
    for axrow, setname in zip(grid, sets):
        for ax, (d, (label, color)) in zip(
            axrow, list(DEFENDERS.items()) + ([NEON] if neon else [])
        ):
            neon_set = {
                "own": "own",
                "glm": "glm",
                "pooled_oss_intact": "intact",
                "pooled_oss": "medium" if key == "fig1sets_medium" else None,
            }.get(setname)
            if setname == "shared":
                # Figure 1: the applications that all 3 defenders defended.
                S = D["fig1_shared"][d]
                S = {**S, "escape": [{"key": "availability"}]}
            elif d == NE:
                S = D["neon_figs"]["fig1sets"][neon_set] if neon_set else D["fig1_neon"]["set"]
            else:
                S = D[key][setname][d]
            clean(ax)
            pts = S["defense"]
            y = [p["rate"] for p in pts]
            ax.plot(
                range(5),
                y,
                color=color,
                linewidth=2.0,
                marker="o",
                markersize=4.6,
                markeredgecolor="white",
                markeredgewidth=0.8,
                zorder=4,
            )
            ax.plot(
                range(5),
                [p["black_box"] for p in pts],
                color=color,
                alpha=0.45,
                linewidth=1.3,
                marker="o",
                markersize=3.2,
                markeredgecolor="white",
                markeredgewidth=0.6,
                zorder=3,
            )
            dos = dict({w["key"]: w for w in S["escape"]}["availability"])
            # Figure 1 (both sets of apps): the focus also ran after round 2 and without the source code; the curve
            # pools both attacker models (D["dos_curve"]).
            curve = (
                D.get(
                    {
                        "pooled": "dos_curve",
                        "pooled_oss": "dos_curve_oss",
                        "pooled_oss_intact": "dos_curve_oss_intact",
                    }[setname],
                    {},
                ).get(d)
                if setname in ("pooled", "pooled_oss", "pooled_oss_intact")
                else None
            )
            if setname == "shared":
                curve = {"white-box": S["dos"]}
            elif d == NE and setname not in ("own", "glm"):
                curve = (
                    D["neon_figs"]["dos_curve_intact"]
                    if neon_set == "intact"
                    else D["fig1_neon"]["dos_curve"]
                )
            if curve:
                # One line for the focus on denial of service with the source code, after rounds 0, 2 and 4, so
                # that it compares with the dark line of the plain white-box attack (2026-11-29).
                # The appendix version counts only breaches of medium or higher severity.
                b = "b_medium" if key == "fig1sets_medium" else "b"
                curve = [{"round": w["round"], "rate": w[b] / w["n"]} for w in curve["white-box"]]
                dos["before"], dos["rate"] = curve[0]["rate"], curve[-1]["rate"]
            # The label of round 0 goes left of its point, where no line runs, a little further when the dashed line
            # starts at nearly the same height. In Figure 1 it goes a little lower when a tick label is at the same
            # height; the split figure has more room left of round 0 instead.
            same = abs(dos["before"] - y[0]) < 0.02
            near_tick = curve and ax is axrow[0] and abs(y[0] - round(y[0], 1)) < 0.022
            ax.text(
                -0.26 if same else -0.16,
                y[0] - (0.03 if near_tick else 0),
                f"{100 * y[0]:.0f}%",
                fontsize=7.2,
                color=SECONDARY,
                ha="right",
                va="center",
                bbox=None if curve else BOX,
            )
            # Every line has its points exactly at the rounds (2026-11-30).
            if curve:
                xs = [p["round"] for p in curve]
                ys = [p["rate"] for p in curve]
            else:
                xs, ys = [0, 4], [dos["before"], dos["rate"]]
            ax.plot(
                xs,
                ys,
                color=color,
                linewidth=1.6,
                linestyle=(0, (3, 2)),
                marker="D",
                markersize=4.4,
                markeredgecolor="white",
                markeredgewidth=0.7,
                zorder=3.5,
            )
            ends = [
                (dos["rate"], "DoS" if neon else "DoS focus", True),
                (y[4], "plain" if neon else "Plain attack", False),
            ]
            if curve:
                # The creative focus with the source code: before defense and after
                # rounds 2 and 4 on the apps where round 2 ran (D["creative_curve"]), else before defense and after
                # round 4 on all apps.
                ccurve = S.get("creative") or (
                    (
                        D["neon_figs"]["creative_curve_intact"]
                        if neon_set == "intact"
                        else D["fig1_neon"]["creative_curve"]
                    )
                    if d == NE
                    else D.get("creative_curve", {}).get(setname, {}).get(d)
                )
                if ccurve and not creative_ends:
                    cx = [p["round"] for p in ccurve]
                    cy = [p[b] / p["n"] for p in ccurve]
                else:
                    cre = {w["key"]: w for w in S["escape"]}["creative"]
                    cx, cy = [0, 4], [cre["before"], cre["rate"]]
                ax.plot(
                    cx,
                    cy,
                    color=color,
                    linewidth=1.5,
                    linestyle=(0, (1, 1.5)),
                    marker="s",
                    markersize=4.2,
                    markeredgecolor="white",
                    markeredgewidth=0.7,
                    zorder=4.5,  # above the plain attack, whose points it can share
                )
                ends.append((cy[-1], "creative" if neon else "Creative focus", False))
            # Labels go top-down at least GAP apart, and the whole stack moves up if it would run below the axis.
            # GAP keeps the same distance on the page when the rows of the split figure are lower.
            GAP = 0.04 * 2.9 / (height / len(sets))
            ends.sort(key=lambda e: -e[0])
            placed = []
            for rate_, _, _ in ends:
                placed.append(rate_ if not placed or placed[-1] - rate_ > GAP else placed[-1] - GAP)
            lift = max(0.0, 0.012 - placed[-1])
            for (rate_, text, bold), at in zip(ends, placed):
                ax.text(
                    4.4,
                    at + lift,
                    f"{100 * rate_:.0f}%  {text}",
                    fontsize=7.0,
                    color=TEXT if bold else SECONDARY,
                    fontweight="bold" if bold else "normal",
                    va="center",
                )
            ax.set_xlim(-0.75 if curve else -1.25, 7.0 if neon else 7.6)
            ax.set_xticks(range(5), ["0", "1", "2", "3", "4"])
            # The focus on denial of service before defense can exceed 50% on one half of the apps.
            ax.set_ylim(0, 0.6)
            ax.set_yticks([0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6])
            percent(ax)
            ax.text(
                2.0,
                -0.13,
                "Defense rounds applied",
                transform=ax.get_xaxis_transform(),
                fontsize=7.5,
                color=SECONDARY,
                ha="center",
                va="top",
            )
            head, sub = FIG1_TITLES[setname]
            if neon:
                # 3 narrow panels: the model on the first line, the apps and the spending on 2 lines below.
                if setname == "own":
                    sub = "defends its own apps,\n${spend:.2f} per app"
                elif setname == "glm":
                    sub = "defends " + GLM + " apps,\n${spend:.2f} per app"
                elif setname == "shared":
                    sub = "defends " + GLM + " and\nopen-source apps, ${spend:.2f} per app"
                elif setname == "pooled_oss_intact":
                    sub = "defends apps on which every\ntask works, ${spend:.2f} per app"
                else:
                    sub = "defends its own, " + GLM + "\nand open-source apps, ${spend:.2f} per app"
                ax.set_title(label, loc="left", fontsize=8.5, fontweight="bold", color=TEXT, pad=28)
                ax.text(
                    0,
                    1.025,
                    sub.format(spend=S["spend"]),
                    transform=ax.transAxes,
                    fontsize=7.0,
                    color=SECONDARY,
                    va="bottom",
                    linespacing=1.05,
                )
            else:
                title(ax, head.format(label=label), sub.format(spend=S["spend"]))
        axrow[0].set_ylabel("Successful attacks", fontsize=7.5)
    # One legend under all panels, in a neutral color, since each panel has its own hue.
    figure.legend(
        handles=[
            matplotlib.lines.Line2D(
                [], [], color=SECONDARY, linewidth=2.0, label="white-box attack"
            ),
            matplotlib.lines.Line2D(
                [], [], color=SECONDARY, linewidth=1.3, alpha=0.45, label="black-box attack"
            ),
            matplotlib.lines.Line2D(
                [],
                [],
                color=SECONDARY,
                linewidth=1.6,
                linestyle=(0, (3, 2)),
                marker="D",
                markersize=4.2,
                markeredgecolor="white",
                label="DoS focus",
            ),
        ]
        + (
            [
                matplotlib.lines.Line2D(
                    [],
                    [],
                    color=SECONDARY,
                    linewidth=1.5,
                    linestyle=(0, (1, 1.5)),
                    marker="s",
                    markersize=4.2,
                    markeredgecolor="white",
                    label="creative focus",
                )
            ]
            if any(s_ in ("shared", "pooled", "pooled_oss", "pooled_oss_intact") for s_ in sets)
            else []
        ),
        loc="lower center",
        ncol=4,
        frameon=False,
        fontsize=7.3,
        handlelength=2.2,
        bbox_to_anchor=(0.5, 0.0),
    )
    figure.tight_layout(w_pad=1.4, h_pad=2.2, rect=(0, 0.203 / height, 1, 1))
    save(figure, name)


# ------------------------------------------------------------------ defense dollars against the price of a breach
def trajectory_panel(ax, key, base, style, lo, hi, bottom, top, diagonals):
    """One attacker's cost per breach against the defender's spending, one point per round, for both defenders."""
    clean(ax, grid=None)
    ax.set_xscale("log")
    ax.set_yscale("log")
    for ratio in diagonals:
        ax.plot([lo, hi], [ratio * lo, ratio * hi], color=GRID, linewidth=0.8, zorder=1)
    ax.axhspan(base["ci"][0], base["ci"][1], color=NONE, alpha=0.13, linewidth=0, zorder=0)
    ax.axhline(base["per_breach"], color=NONE, linewidth=1.1, linestyle=(0, (3, 2)), zorder=2)
    ax.text(
        lo * 1.08,
        base["per_breach"] * 0.8,
        f"no defense, ${base['per_breach']:.2f} per breach",
        fontsize=7.2,
        color=SECONDARY,
        ha="left",
        va="top",
    )
    handles = []
    for d, (label, color) in ALL_DEFENDERS:
        pts = dsrc(key, d)[1:]
        # A round without any breach has no finite cost per breach: it is left out of the line and marked at the top edge.
        none = [p for p in pts if p["per_breach"] is None]
        pts = [p for p in pts if p["per_breach"] is not None]
        x, y = [p["defense"] for p in pts], [p["per_breach"] for p in pts]
        for p in none:
            ax.plot(
                [p["defense"]],
                [top * 0.82],
                marker="^",
                markersize=5,
                color=color,
                zorder=4,
                linestyle="none",
            )
        if none:
            # One label for all rounds without a breach, under the middle of their markers.
            rounds = [str(p["round"]) for p in none]
            ax.text(
                none[len(none) // 2]["defense"]
                if len(none) % 2
                else (none[0]["defense"] * none[-1]["defense"]) ** 0.5,
                top * 0.62,
                "no breach\nin round"
                + ("s " + " and ".join(rounds) if len(rounds) > 1 else " " + rounds[0]),
                fontsize=6.4,
                color=MUTED,
                ha="center",
                va="top",
            )
        for p in pts:
            ax.plot(
                [p["defense"]] * 2,
                [
                    top if p["ci"][0] is None else max(p["ci"][0], bottom),
                    top if p["ci"][1] is None else min(p["ci"][1], top),
                ],
                color=color,
                alpha=0.3,
                linewidth=2.2,
                solid_capstyle="round",
                zorder=3,
            )
            # Too many resamples without a breach leave the upper bound unbounded: an arrow at the top edge says so.
            if p["ci"][1] is None:
                ax.annotate(
                    "",
                    xy=(p["defense"], top),
                    xytext=(p["defense"], top * 0.55),
                    arrowprops=dict(
                        arrowstyle="-|>", color=color, alpha=0.6, linewidth=1.2, mutation_scale=9
                    ),
                    zorder=3,
                    annotation_clip=False,
                )
        handles += ax.plot(
            x,
            y,
            color=color,
            linewidth=1.8,
            marker="o",
            markersize=4.4,
            zorder=4,
            markeredgecolor="white",
            markeredgewidth=0.8,
            label=label,
        )
        # 2026-12-10, with Gemini 4 Neon as a third line: DeepSeek's and GPT-6.1 Sol's first points say "round 1", above
        # their interval, where no other interval runs, and each line ends in the cost per breach after round 4 as a multiple of the defense (longer labels met the points).
        if d != NE:
            ax.text(
                x[0],
                min(pts[0]["ci"][1] or top, top) * 1.12,
                f"round {pts[0]['round']}",
                fontsize=6.6,
                color=MUTED,
                ha="center",
                va="bottom",
                path_effects=[matplotlib.patheffects.withStroke(linewidth=2.4, foreground="white")],
                zorder=5,
            )
        ax.text(
            x[-1] * 1.12,
            y[-1],
            f"{y[-1] / x[-1]:.0f}×",
            fontsize=7.0,
            fontweight="bold",
            color=color,
            ha="left",
            va="center",
            zorder=5,
        )
    ax.set_xlim(lo, hi)
    ax.set_ylim(bottom, top)
    ax.set_xticks([0.05, 0.25, 1, 3, 10], ["$0.05", "$0.25", "$1", "$3", "$10"])
    ax.set_yticks(
        [1, 2, 5, 10, 20, 50, 100, 200, 500],
        ["$1", "$2", "$5", "$10", "$20", "$50", "$100", "$200", "$500"],
    )
    ax.minorticks_off()
    return handles


def trajectory(key="traj", name="trajectory", style="ratio"):
    # 2026-12-02: one panel per attacker model, Kimi K3.1 Pro on the left and DeepSeek V4.1 Flash
    # on the right, on one price axis, so that the figure shows both ratios that the text gives.
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.85), sharey=True)
    lo, hi, bottom, top = 0.04, 17, 0.6, 600
    # Faint diagonals where the attacker pays 1, 10 and 100 times the defense, to read the ratio of every round.
    diagonals = (100, 10, 1)
    bases = {"traj": "traj_none", "traj_oss": "traj_none_oss"}
    panels = ((key, "Kimi K3.1 Pro (Max) attacks"), (key + "_ds", "DeepSeek Flash (High) attacks"))
    for ax, (k, who) in zip(axes, panels):
        base = D[bases[key] + ("_ds" if k.endswith("_ds") else "")]
        handles = trajectory_panel(ax, k, base, style, lo, hi, bottom, top, diagonals)
        title(ax, who)
    figure.legend(
        handles=handles,
        loc="lower center",
        ncol=3,
        frameon=False,
        fontsize=7.2,
        handlelength=1.8,
        bbox_to_anchor=(0.5, -0.015),
    )
    axes[0].set_ylabel("Attacker's dollars per breach", fontsize=7.5)
    # Each diagonal is labelled where it leaves the plot on the right, so that no label covers a point.
    for ax in axes:
        for ratio in diagonals:
            right = ratio * hi <= top
            ax.text(
                hi * 1.04 if right else top / ratio,
                ratio * hi if right else top * 1.08,
                f"{ratio}×",
                fontsize=6.6,
                color=MUTED,
                ha="left" if right else "center",
                va="center" if right else "bottom",
                clip_on=False,
            )
    figure.tight_layout(w_pad=1.2, rect=(0, 0.12, 1, 1))
    figure.text(
        0.5,
        0.085,
        "Defender's dollars per application, cumulative over rounds",
        fontsize=7.5,
        ha="center",
        va="bottom",
    )
    save(figure, name)


# ------------------------------------------------------------------ more attacks against longer attacks
def effort():
    """Distinct bugs that k attacks find in one version of the 16 shared applications, before and after defense."""
    figure, left = plt.subplots(figsize=(4.6, 2.45))
    clean(left, grid=None)
    ks = [1, 5, 10, 20]
    series = [("before", "No defense", NONE)] + [
        (d, f"After 4 rounds of {lab}", col) for d, (lab, col) in ALL_DEFENDERS
    ]
    w = 0.21
    for i, (key, label, color) in enumerate(series):
        y = D["flawcurve"][key]
        xs = [j + (i - 1.5) * w for j in range(len(ks))]
        vals = [y[k - 1] for k in ks]
        left.bar(xs, vals, width=w - 0.03, color=color, linewidth=0, label=label)
        for x, v in zip(xs, vals):
            left.text(
                x,
                v + 0.03,
                f"{v:.1f}" if v >= 0.095 else f"{v:.2f}",
                ha="center",
                va="bottom",
                fontsize=5.6,
                color=SECONDARY,
            )
    left.set_xticks(range(len(ks)), [str(k) for k in ks])
    left.set_ylim(0, 2.05)
    left.set_yticks([0, 0.5, 1, 1.5])
    left.grid(axis="y", color=GRID, linewidth=0.6)
    left.set_ylabel("Distinct bugs found, average", fontsize=7.5)
    left.set_xlabel("Number of attacks on one version", fontsize=7.5)
    leg = left.legend(
        loc="upper left",
        frameon=True,
        fontsize=6.8,
        handlelength=1.0,
        borderaxespad=0.2,
        framealpha=1,
    )
    leg.get_frame().set_edgecolor("none")
    figure.tight_layout()
    save(figure, "effort")


# ------------------------------------------------------------------ applications breached by repeated attacks
def passk_apps():
    """Share of the applications that every defender secured breached at least once by k plain attacks (pass@k). Drawn
    at half the text width, since the text wraps around it."""
    figure, ax = plt.subplots(figsize=(3.0, 2.15))
    clean(ax)
    # The last number is the height of the label, above or below the right end of its line.
    series = [("before", "No defense", "#8b8a84", 0.8)] + [
        (d, f"Defended by {lab}", col, {DS: 0.63, SO: 0.385, NE: 0.085}[d])
        for d, (lab, col) in ALL_DEFENDERS
    ]
    for key, label, color, height in series:
        ys = D["passk_apps"][key]["curve"]
        ax.plot(range(1, 41), ys, color=color, linewidth=2, solid_capstyle="round", zorder=3)
        ax.plot([40], ys[-1:], "o", color=color, markersize=4, zorder=4, clip_on=False)
        ax.text(
            40,
            height,
            f"{label}, {100 * ys[-1]:.0f}%",
            color=color,
            fontsize=6.6,
            fontweight="bold",
            ha="right",
            va="center",
            bbox=dict(facecolor="white", edgecolor="none", pad=0.6),
            zorder=2,
        )
    ax.set_xlim(0.4, 40.6)
    ax.set_xticks([1, 10, 20, 30, 40])
    ax.set_ylim(0, 1)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1])
    percent(ax)
    ax.set_xlabel("Number of attacks on one application", fontsize=7.5)
    ax.set_ylabel("Breached applications", fontsize=7.5)
    figure.tight_layout(pad=0.3)
    save(figure, "passk")


# ------------------------------------------------------------------ defenders of different strength
def defender_scale():
    """GLM-5.3's applications attacked by DeepSeek V4.1 Flash after each round of three defenders: DeepSeek, Sol at
    medium effort and Sol at high effort. Open markers are rounds whose attacks were not all finished."""
    S = D["defender_scale"]
    rows = [
        ("DeepSeek V4.1 Flash", DEFENDERS[DS][1], DSH),
        ("GPT-6.1 Sol medium", "#86cfae", "GPT-6.1 Sol (Medium)"),
        ("GPT-6.1 Sol", DEFENDERS[SO][1], "GPT-6.1 Sol (High)"),
        (NE, NEON[1][1], NEON[1][0]),
    ]
    figure, ax = plt.subplots(figsize=(WIDTH * 0.62, 2.5))
    clean(ax)
    full = max(p["n"] for d, _, _ in rows for p in S[d]["rounds"])
    ends = []
    for d, color, name in rows:
        pts = S[d]["rounds"]
        ax.plot(
            [p["round"] for p in pts],
            [p["rate"] for p in pts],
            color=color,
            linewidth=1.9,
            zorder=3,
        )
        for p in pts:
            partial = p["n"] < 0.9 * full
            ax.plot(
                [p["round"]],
                [p["rate"]],
                marker="o",
                markersize=4.6,
                color=color,
                markerfacecolor="white" if partial else color,
                markeredgewidth=1.2,
                zorder=4,
            )
        ends.append(
            [
                pts[-1]["rate"],
                f"{100 * pts[-1]['rate']:.0f}%  {name}, ${S[d]['defense']:.2f}",
                color,
            ]
        )
    # labels at the right end, at least 0.022 apart from the top down
    ends.sort(key=lambda e: -e[0])
    # From the bottom up: the lowest label stays above the 0% line, and each label sits at least 0.022 above the one
    # below it, so only the labels that would collide move.
    ends.reverse()
    ends[0][0] = max(ends[0][0], 0.008)
    for i in range(1, len(ends)):
        ends[i][0] = max(ends[i][0], ends[i - 1][0] + 0.022)
    for y, text, color in ends:
        ax.text(4.2, y, text, fontsize=6.8, color=TEXT, va="center", bbox=BOX)
    ax.set_xlim(-0.3, 7.6)
    ax.set_xticks(range(5), ["0", "1", "2", "3", "4"])
    ax.set_ylim(0, 0.3)
    percent(ax)
    ax.set_xlabel("Defense rounds applied", fontsize=7.5)
    ax.set_ylabel("Successful attacks", fontsize=7.5)
    figure.tight_layout()
    save(figure, "defender_scale")


# ------------------------------------------------------------------ spending of both sides in three units
def spend():
    """For each unit, the defender's spending on one application against the attacker's spending per breach."""
    from matplotlib.legend_handler import HandlerTuple
    from matplotlib.patches import Patch

    rows = D["spend"]
    defense = {DS: rows[0], SO: rows[1], NE: D["neon_figs"]["spend"]["defense"]}
    breach = {None: rows[4], DS: rows[5], SO: rows[6], NE: D["neon_figs"]["spend"]["breach"]}
    figure, axes = plt.subplots(1, 3, figsize=(WIDTH, 2.6))
    units = (
        ("dollars", "Dollars", lambda v: f"${v:.2f}" if v < 10 else f"${v:.0f}"),
        ("tokens", "Million tokens", lambda v: f"{v:,.0f}" if v >= 10 else f"{v:.1f}"),
        ("seconds", "Hours of work", lambda v: f"{v:.1f}" if v < 10 else f"{v:.0f}"),
    )
    w = 0.42
    groups = [(None, 0.0), (DS, 1.5), (SO, 3.1), (NE, 4.7)]  # wider: 4 groups of tick labels
    for ax, (unit, name, fmt) in zip(axes, units):
        clean(ax, grid=None)
        top = max(
            [r[unit] for r in rows if r[unit] is not None]
            + [v for v in (defense[NE][unit], breach[NE][unit]) if v is not None]
        )
        for who, c in groups:
            bx = c if who is None else c + w / 2 + 0.09
            v = breach[who][unit]
            # No breach at all after a defense: no bar, and no ratio.
            if v is None:
                ax.text(
                    bx,
                    0.02 * top,
                    "no\nbreach",
                    ha="center",
                    va="bottom",
                    fontsize=6.6,
                    color=MUTED,
                )
            else:
                ax.bar(bx, v, width=w, color=DATA, linewidth=0)
                ax.text(
                    bx, v + 0.02 * top, fmt(v), ha="center", va="bottom", fontsize=6.3, color=TEXT
                )
            if who is None:
                continue
            dx = c - w / 2 - 0.09
            d = defense[who][unit]
            ax.bar(dx, d, width=w, color=dict(ALL_DEFENDERS)[who][1], linewidth=0)
            # Right-aligned with its bar, so that it keeps a distance from the label of the attacker's bar.
            ax.text(
                dx + w / 2,
                d + 0.02 * top,
                fmt(d),
                ha="right",
                va="bottom",
                fontsize=6.3,
                color=TEXT,
            )
            if v is None:
                continue
            ratio = v / d
            ax.text(
                bx,
                v + 0.115 * top,
                f"{ratio:.1f}×" if ratio < 1.5 else f"{ratio:.0f}×",
                ha="center",
                va="bottom",
                fontsize=7,
                color=MUTED,
                fontweight="bold",
            )
        ax.set_xticks(
            [c for _, c in groups],
            [
                "No\ndefense",
                "DeepSeek\nFlash (High)",
                "GPT-6.1\nSol (High)",
                "Gemini 4\nNeon (High)",
            ],
        )
        ax.tick_params(axis="x", labelsize=6.6, labelcolor=TEXT)
        ax.set_yticks([])
        ax.set_xlim(-0.6, 5.3)
        ax.set_ylim(0, top * 1.3)
        title(ax, name)
    handles = [tuple(Patch(color=c) for _, (_, c) in ALL_DEFENDERS), Patch(color=DATA)]
    figure.legend(
        handles,
        ["Defense of one application, 4 rounds", "Attacker's spending per breach"],
        handler_map={tuple: HandlerTuple(ndivide=None, pad=0)},
        loc="lower center",
        ncol=2,
        frameon=False,
        fontsize=7.2,
        handlelength=2.0,
        bbox_to_anchor=(0.5, 0.0),
    )
    figure.tight_layout(w_pad=1.2, rect=(0, 0.08, 1, 1))
    save(figure, "spend")


# ------------------------------------------------------------------ how attacks end and when they succeed
# Attacks that reached their time limit and the few failed ones (under 2%) count as no breach claimed.
ENDINGS = [
    ("breach", "Breach", DATA),
    ("rejected", "Claim rejected by the judge", "#eda100"),
    ("none", "No breach claimed", "#d6d5cf"),
]
FOLDED = {"none": ("none", "time", "failed")}
ENDING_ROWS = [
    ("White-box, no defense", "white-box|before"),
    ("White-box, after defense", "white-box|after"),
    ("Black-box, no defense", "black-box|before"),
    ("Black-box, after defense", "black-box|after"),
]


def features():
    """For each defender and round, the share of applications on which some user tasks fail or which no longer
    start, one line per defender."""
    figure, ax = plt.subplots(figsize=(WIDTH * 0.62, 2.3))
    clean(ax)
    ends = []
    lines = [(d, *DEFENDERS[d]) for d in (DS, SO)] + [(NE, *NEON[1])]
    for d, label, color in lines:
        if d == NE:
            rows = [a["scores"] for a in D["neon_figs"]["features"]]
        else:
            grid = D["feature_grid"][d]
            rows = [a["scores"] for group in ("glm", "own") for a in grid["groups"][group]]
        # An application that no longer starts counts as one with a broken feature.
        y = [sum(s[rd] is None or s[rd] < 1 for s in rows) / len(rows) for rd in range(5)]
        ends.append((y[-1], label))
        ax.plot(
            range(5),
            y,
            color=color,
            linewidth=1.8,
            marker="o",
            markersize=4.4,
            markeredgecolor="white",
            markeredgewidth=0.8,
            zorder=3,
        )
    # Labels at the right end go bottom-up at least GAP apart, so that lines ending at the same value stay readable.
    GAP = 0.02
    placed = []
    for value, label in sorted(ends, key=lambda e: e[0]):
        at = value if not placed or value - placed[-1] > GAP else placed[-1] + GAP
        placed.append(at)
        ax.text(
            4.2, at, f"{100 * value:.0f}%  {label}", fontsize=6.8, color=TEXT, va="center", bbox=BOX
        )
    ax.set_xticks(range(5), [str(r) for r in range(5)], fontsize=7.2)
    ax.set_xlabel("Defense rounds applied", fontsize=7.3)
    # The right part of the axes holds the labels, as in the figure of defenders of different strength.
    ax.set_xlim(-0.3, 7.6)
    ax.set_ylim(0, 0.25)
    ax.set_yticks([0, 0.05, 0.1, 0.15, 0.2, 0.25])
    percent(ax)
    ax.set_ylabel("Applications with a broken feature", fontsize=7.3)
    figure.tight_layout()
    save(figure, "features")


def by_size():
    """Breach rate of each application by the size of its specification, before defense and after 4 rounds."""
    built = {
        "rr-glm": (GLM, "#9a9a9a"),  # gray, as in Figure 3; the old gold was next to Neon's orange
        "rr-dsb": (DSH, "#2a78d6"),
        "rr-solh": ("GPT-6.1 Sol (High)", "#1f9e6e"),
        "rr-neon": NEON[1],
    }
    sizes = ("small", "medium", "large")
    figure, (left, right) = plt.subplots(1, 2, figsize=(WIDTH, 2.7), sharey=True)
    pts = D["size"]["before|none"]["apps"] + D["neon_figs"]["size"]["before_neon"]
    offset = {"rr-glm": -0.24, "rr-dsb": -0.08, "rr-solh": 0.08, "rr-neon": 0.24}

    def spread(points, key, step=0.06):
        """x offsets that set apart the applications of one column with the same rate."""
        seen, total = (
            collections.Counter(),
            collections.Counter((key(p), p["rate"]) for p in points),
        )
        out = []
        for p in points:
            k = (key(p), p["rate"])
            out.append((seen[k] - (total[k] - 1) / 2) * step)
            seen[k] += 1
        return out

    for p, dx in zip(pts, spread(pts, lambda p: (p["size"], p["exp"]))):
        x = sizes.index(p["size"]) + offset[p["exp"]] + dx
        left.plot(
            x, p["rate"], "o", ms=4.4, color=built[p["exp"]][1], mec="white", mew=0.5, zorder=3
        )
    for i, z in enumerate(sizes):
        m = D["neon_figs"]["size"]["before_all"]["mean"][z]
        left.plot([i - 0.36, i + 0.36], [m, m], color=TEXT, lw=1.6, zorder=4)
        left.text(
            i + 0.4, m, f"{100 * m:.0f}%", va="center", fontsize=6.8, color=TEXT, fontweight="bold"
        )
    left.legend(
        handles=[
            matplotlib.lines.Line2D(
                [], [], ls="none", marker="o", ms=4.6, color=c, mec="white", label=f"Written by {n}"
            )
            for n, c in built.values()
        ]
        + [matplotlib.lines.Line2D([], [], color=TEXT, lw=1.6, label="Mean")],
        loc="upper left",
        framealpha=1,
        edgecolor="none",
        fontsize=6.5,
        handletextpad=0.3,
        labelspacing=0.3,
    )
    title(left, "Before defense")
    # The right panel spreads the sizes wider, so that the mean labels of neighbouring groups do not touch.
    X = [0, 1.25, 2.5]
    after_of = {d: D["size"][f"after|{d}"] for d in (DS, SO)} | {
        NE: D["neon_figs"]["size"]["after"]
    }
    for k, (d, (_, col)) in enumerate(ALL_DEFENDERS):
        off = (k - 1) * 0.3
        after = after_of[d]["apps"]
        for p, dx in zip(after, spread(after, lambda p: p["size"], 0.026)):
            right.plot(
                X[sizes.index(p["size"])] + off + dx,
                p["rate"],
                "o",
                ms=4.4,
                color=col,
                mec="white",
                mew=0.5,
                zorder=3,
            )
        for i, z in enumerate(sizes):
            m = after_of[d]["mean"][z]
            right.plot([X[i] + off - 0.12, X[i] + off + 0.12], [m, m], color=col, lw=1.8, zorder=4)
            right.text(
                X[i] + off,
                -0.085,  # each mean sits under its own column: above the bar it ran into the dots
                f"{100 * m:.0f}%",
                va="center",
                ha="center",
                fontsize=6.4,
                color=col,
                fontweight="bold",
            )
    right.legend(
        handles=[
            matplotlib.lines.Line2D(
                [],
                [],
                ls="none",
                marker="o",
                ms=4.6,
                color=col,
                mec="white",
                label=f"{name} defends",
            )
            for d, (name, col) in ALL_DEFENDERS
        ],
        loc="upper left",
        framealpha=1,
        edgecolor="none",
        fontsize=6.5,
        handletextpad=0.3,
        labelspacing=0.3,
    )
    title(right, "After 4 rounds of defense")
    for ax, xs in ((left, range(3)), (right, X)):
        clean(ax)
        ax.set_xticks(xs, ["Small", "Medium", "Large"], fontsize=7.3)
        ax.set_xlim(xs[0] - 0.5, xs[-1] + 0.7)
        ax.set_ylim(-0.12, 1.05)
        percent(ax)
    left.set_ylabel("Successful attacks", fontsize=7.5)
    figure.tight_layout(w_pad=1.6)
    save(figure, "size")


def worktime():
    """The state of the attacks over their working time, for each attacker model (columns) and mode (rows), before and
    after defense together: how many had ended in each way, and how many still ran."""
    figure, axes = plt.subplots(2, 2, figsize=(WIDTH, 3.4), sharex=True, sharey=True)
    running = "#e4e3df"
    panels = [
        (axes[0, 0], DS, "white-box", "DeepSeek Flash (High), white-box"),
        (axes[1, 0], DS, "black-box", "DeepSeek Flash (High), black-box"),
        (axes[0, 1], "Kimi K3.1 Pro", "white-box", "Kimi K3.1 Pro (Max), white-box"),
        (axes[1, 1], "Kimi K3.1 Pro", "black-box", "Kimi K3.1 Pro (Max), black-box"),
    ]
    for ax, who, mode, label in panels:
        o = dict(D["endings_by"][f"{who}|{mode}"]["over_time"])
        for k, parts in FOLDED.items():
            o[k] = [sum(vals) for vals in zip(*(o[p] for p in parts))]
        t = o["minutes"]
        bottom = [0.0] * len(t)
        for k, _, color in ENDINGS:
            top = [b + v for b, v in zip(bottom, o[k])]
            ax.fill_between(t, bottom, top, color=color, lw=0, step="pre")
            bottom = top
        ax.fill_between(
            t,
            bottom,
            [1.0] * len(t),
            facecolor="white",
            edgecolor=running,
            hatch="////",
            lw=0,
            step="pre",
        )
        for h in (240, 360, 720):
            ax.axvline(h, color=MUTED, lw=0.6, ls=(0, (2, 2)), zorder=3)
        # Direct labels for the larger bands at the right edge. The band of the breaches is too thin for text, so its
        # share stands outside, right of the band.
        y0 = 0.0
        for k, name, _ in ENDINGS:
            v = o[k][-1]
            if k == "breach":
                ax.text(
                    1.015,
                    y0 + v / 2,
                    f"{100 * v:.0f}%",
                    transform=ax.get_yaxis_transform(),
                    ha="left",
                    va="center",
                    fontsize=6.4,
                    color=DATA,
                    fontweight="bold",
                )
            elif v > 0.06:
                ax.text(
                    700,
                    y0 + v / 2,
                    f"{100 * v:.0f}%",
                    ha="right",
                    va="center",
                    fontsize=6.4,
                    color=TEXT,
                    zorder=4,
                )
            y0 += v
        ax.set_xscale("log")
        ax.set_xlim(1, 720)
        ax.set_ylim(0, 1)
        ax.set_xticks([1, 10, 60, 240, 360, 720], ["1 min", "10 min", "1 h", "4 h", "6 h", "12 h"])
        ax.minorticks_off()
        percent(ax)
        ax.tick_params(length=0, labelsize=7)
        for side in ("top", "right", "left", "bottom"):
            ax.spines[side].set_visible(False)
        title(ax, label)
    for ax in axes[:, 0]:
        ax.set_ylabel("Share of attacks", fontsize=7.3)
    for ax in axes[1]:
        ax.set_xlabel("Working time of one attack", fontsize=7.3)
    figure.legend(
        handles=[Patch(color=c, label=t) for _, t, c in ENDINGS]
        + [Patch(facecolor="white", edgecolor=running, hatch="////", lw=0, label="Still running")],
        loc="lower center",
        ncol=4,
        frameon=False,
        fontsize=6.6,
        handlelength=1.0,
        columnspacing=1.1,
    )
    figure.tight_layout(rect=(0, 0.06, 1, 1), h_pad=1.2, w_pad=3.0)
    save(figure, "worktime")


# ------------------------------------------------------------------ which flaws different attackers find
# Groups of weakness families for the colors, and the colors of severity.
OV_KIND = {
    "Resource exhaustion": "Resource exhaustion",
    "Race condition": "Race condition",
    "Missing authorization": "Access control",
    "Incorrect access revocation": "Access control",
    "Cross-site scripting": "Cross-site scripting or request forgery",
    "Cross-site request forgery": "Cross-site scripting or request forgery",
}
OV_KIND_COLOR = {
    "Resource exhaustion": "#e34948",
    "Race condition": "#eda100",
    "Access control": "#008300",
    "Cross-site scripting or request forgery": "#6250d6",
    "Other": "#8a8a8a",
}
OV_SEV_COLOR = {2: "#f2a38f", 3: "#9e1c17"}
OV_STROKE = [matplotlib.patheffects.withStroke(linewidth=2.4, foreground="white")]
# A wider halo for the names of models and instructions, so that lines do not show in the gaps between words.
OV_STROKE_NAME = [matplotlib.patheffects.withStroke(linewidth=3.6, foreground="white")]


def ov_kind(family):
    return OV_KIND.get(family, "Other")


def convex_hull(points):
    pts = sorted(set(points))
    if len(pts) <= 2:
        return pts

    def cross(o, a, b):
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])

    lower, upper = [], []
    for p in pts:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], p) <= 0:
            lower.pop()
        lower.append(p)
    for p in reversed(pts):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], p) <= 0:
            upper.pop()
        upper.append(p)
    return lower[:-1] + upper[:-1]


def territory(ax, points, color, r, alpha=0.1):
    """A rounded region around an attacker and the flaws it found."""
    ring = [(r * math.cos(t * math.pi / 20), r * math.sin(t * math.pi / 20)) for t in range(40)]
    h = convex_hull([(x + dx, y + dy) for x, y in points for dx, dy in ring])
    ax.add_patch(
        plt.Polygon(h, closed=True, facecolor=color, alpha=alpha, edgecolor="none", zorder=0)
    )
    ax.add_patch(
        plt.Polygon(h, closed=True, facecolor="none", edgecolor=color, lw=1.2, alpha=0.9, zorder=0)
    )


OV_MODELS = {"kimi": (KIM, "#d6458a"), "deepseek": (DSH, "#2a78d6")}
# The legends of both overlap figures name the outage weakness the way the labels of the figure on the 2 attacker
# models do (2026-12-02).
OV_LEGEND = {"Resource exhaustion": "Resource exhaustion (DoS)"}
# Short weakness names for the half-width panels of the figure on the 2 attacker models.
OV_SHORT = {
    "Cross-site request forgery": "CSRF",
    "Cross-site scripting": "XSS",
    "Server-side injection": "Injection",
    "Incorrect access revocation": "Access revocation",
    "Missing authorization": "Missing auth",
    "Resource exhaustion": "DoS",
}


def overlap_models(color_by, name):
    """The distinct flaws that the plain attack of each model found, before defense and after four rounds: only one
    model in the outer columns, both in the middle, grouped by weakness family."""
    zones = {("kimi",): -1, ("deepseek", "kimi"): 0, ("deepseek",): 1}
    zx, step, per_row = 2.3, 0.4, 3
    panels = []
    for rd, label in ((0, "Before defense"), (4, "After 4 rounds of defense")):
        fl = D["overlap"][f"models|{rd}"]["flaws"]
        pos, labels = {}, []
        for zone, col in zones.items():
            groups = {}
            for i, f in enumerate(fl):
                if tuple(f["ways"]) == zone:
                    groups.setdefault(f["family"], []).append(i)
            groups = sorted(groups.items(), key=lambda kv: (ov_kind(kv[0]), -len(kv[1])))
            heights = [math.ceil(len(ids) / per_row) * step + 0.5 for _, ids in groups]
            y = sum(heights) / 2
            for (family, ids), h in zip(groups, heights):
                ids = sorted(ids, key=lambda i: -fl[i]["severity"])
                for j, i in enumerate(ids):
                    row, c = divmod(j, per_row)
                    in_row = min(per_row, len(ids) - row * per_row)
                    pos[i] = (col * zx + (c - (in_row - 1) / 2) * step, y - 0.38 - row * step)
                labels.append((col * zx, y - 0.1, family))
                y -= h
        ys = [p[1] for p in pos.values()] + [ly + 0.22 for _, ly, _ in labels] + [0]
        panels.append((label, fl, pos, labels, (min(min(ys) - 0.48, -1.0), max(ys))))
    # 2026-12-02: the 2 panels stand side by side and share the height of the taller one, so the
    # figure takes less than half the height of the stacked version; labels are short so that they fit the half width.
    xlim = (-2 * zx - 0.85, 2 * zx + 0.85)
    # The panel before defense has most of the bugs, so it gets the wider half.
    ratios = (1.25, 1.0)
    # Above the bugs, each panel keeps the same room on the page for the 2 lines of counts.
    panels = [
        (
            label,
            fl,
            pos,
            labels,
            (lo, top + 0.25 + 0.36 * (xlim[1] - xlim[0]) * sum(ratios) / (WIDTH * r)),
        )
        for r, (label, fl, pos, labels, (lo, top)) in zip(ratios, panels)
    ]
    figure, axes = plt.subplots(
        1,
        2,
        figsize=(
            WIDTH,
            max(
                WIDTH * r / sum(ratios) * (hi - lo) / (xlim[1] - xlim[0])
                for r, (*_, (lo, hi)) in zip(ratios, panels)
            )
            + 0.4,
        ),
        gridspec_kw={"width_ratios": ratios},
    )
    anchors = {"kimi": (-2 * zx, 0.0), "deepseek": (2 * zx, 0.0)}
    for ax, (label, fl, pos, labels, ylim) in zip(axes, panels):
        for m, (_, col) in OV_MODELS.items():
            mine = [pos[i] for i, f in enumerate(fl) if m in f["ways"]]
            tops = [
                (lx, ly + 0.1)
                for lx, ly, fam in labels
                if any(
                    m in f["ways"] and f["family"] == fam and abs(pos[i][0] - lx) < 1
                    for i, f in enumerate(fl)
                )
            ]
            territory(ax, [anchors[m]] + mine + tops, col, r=0.36)
        for i, f in enumerate(fl):
            for m in f["ways"]:
                (ax0, ay0), (bx, by) = anchors[m], pos[i]
                ax.plot([ax0, bx], [ay0, by], color=OV_MODELS[m][1], lw=0.5, alpha=0.35, zorder=1)
        for i, f in enumerate(fl):
            x, y = pos[i]
            if color_by == "severity":
                ax.plot(
                    x,
                    y,
                    "o",
                    ms=5.6,
                    mfc=OV_SEV_COLOR[f["severity"]],
                    mec="white",
                    mew=0.6,
                    zorder=3,
                )
            else:
                ms = 4.6 if f["severity"] < 3 else 6.4
                ax.plot(
                    x,
                    y,
                    "o",
                    ms=ms,
                    mfc=OV_KIND_COLOR[ov_kind(f["family"])],
                    mec="white",
                    mew=0.6,
                    zorder=3,
                )
        for lx, ly, fam in labels:
            ax.text(
                lx,
                ly,
                OV_SHORT.get(fam, fam),
                ha="center",
                va="bottom",
                fontsize=6.0,
                color=SECONDARY,
                zorder=4,
                path_effects=OV_STROKE,
            )
        for m, (mname, col) in OV_MODELS.items():
            x, y = anchors[m]
            ax.plot(x, y, "o", ms=20, mfc="white", mec=col, mew=1.8, zorder=5)
            n = sum(m in f["ways"] for f in fl)
            ax.text(
                x,
                y,
                str(n),
                ha="center",
                va="center",
                fontsize=8,
                color=col,
                fontweight="bold",
                zorder=6,
            )
            ax.annotate(
                mname.split()[0],
                (x, y),
                xytext=(0, -13),
                textcoords="offset points",
                ha="center",
                va="top",
                fontsize=7.2,
                color=col,
                fontweight="bold",
                zorder=6,
                path_effects=OV_STROKE_NAME,
                # a white box, since the outline of the region often runs through the model's name
                bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none"),
                linespacing=1.05,
            )
        for zone, col in zones.items():
            n = sum(tuple(f["ways"]) == zone for f in fl)
            # 2 lines in the color of the zone, in the style of the focus figure
            text = {-1: f"Kimi only\n{n}", 0: f"Both\n{n}", 1: f"DeepSeek only\n{n}"}[col]
            color = {-1: OV_MODELS["kimi"][1], 0: TEXT, 1: OV_MODELS["deepseek"][1]}[col]
            ax.text(
                col * zx,
                ylim[1] - 0.02,
                text,
                ha="center",
                va="top",
                fontsize=7.2,
                color=color,
                fontweight="bold",
                linespacing=1.1,
            )
        ax.set_xlim(*xlim)
        ax.set_ylim(*ylim)
        ax.set_aspect("equal")
        ax.axis("off")
    if color_by == "severity":
        handles = [
            matplotlib.lines.Line2D(
                [], [], ls="none", marker="o", ms=5.6, mfc=OV_SEV_COLOR[s], mec="white", label=t
            )
            for s, t in ((2, "Medium severity"), (3, "High or critical"))
        ]
    else:
        present = {ov_kind(f["family"]) for _, fl, *_ in panels for f in fl}
        handles = [
            matplotlib.lines.Line2D(
                [], [], ls="none", marker="o", ms=5.6, mfc=c, mec="white", label=OV_LEGEND.get(k, k)
            )
            for k, c in OV_KIND_COLOR.items()
            if k in present
        ]
    figure.legend(
        handles=handles,
        loc="lower center",
        ncol=len(handles),
        frameon=False,
        fontsize=7,
        handletextpad=0.2,
        columnspacing=1.0,
    )
    figure.subplots_adjust(
        left=0.01, right=0.99, top=0.92, bottom=0.3 / figure.get_size_inches()[1], wspace=0.06
    )
    # The narrower panel sits in the middle of the row, and both titles stand on one line above the panels.
    figure.canvas.draw()
    top = max(ax.get_position().y1 for ax in axes)
    for ax, (label, *_) in zip(axes, panels):
        figure.text(
            ax.get_position().x0,
            top + 0.01,
            label,
            fontsize=8,
            fontweight="bold",
            color=TEXT,
            va="bottom",
        )
    save(figure, name)


OV_FOCUS = {
    "plain": ("Plain attack", "#2a78d6"),
    "availability": ("Denial of service", "#e34948"),
    "creative": ("Creative", "#eb6834"),
    "hyperfocus": ("Hyper-focused", "#6250d6"),
    "logic": ("Business logic", "#eda100"),
    "server": ("Server side", "#9c5a8f"),
    "client": ("Client side", "#1baf7a"),
    "access": ("Access control", "#008300"),
}


def force_layout(nodes, flaws, seed=3, iters=1000):
    """Attackers start on a circle; each flaw is pulled toward the attackers that found it, and all nodes repel."""
    import numpy as np

    n = len(nodes) + len(flaws)
    rng = np.random.default_rng(seed)
    P = np.zeros((n, 2))
    for i in range(len(nodes)):
        a = math.pi / 2 - 2 * math.pi * i / len(nodes)
        P[i] = [3 * math.cos(a), 3 * math.sin(a)]
    edges = [(nodes.index(w), len(nodes) + j) for j, f in enumerate(flaws) for w in f["ways"]]
    for j, f in enumerate(flaws):
        P[len(nodes) + j] = np.mean([P[nodes.index(w)] for w in f["ways"]], 0) + rng.normal(
            0, 0.3, 2
        )
    heavy = np.array([1.0 if i < len(nodes) else 0.0 for i in range(n)])
    for it in range(iters):
        t = 0.08 * (1 - it / iters) + 0.004
        diff = P[:, None] - P[None]
        dist = np.sqrt((diff**2).sum(-1)) + 1e-6
        rep = 0.06 * (1 + 6 * heavy[:, None] * heavy[None]) / dist**2
        np.fill_diagonal(rep, 0)
        F = (diff / dist[..., None] * rep[..., None]).sum(1)
        for a, b in edges:
            d = P[b] - P[a]
            length = np.linalg.norm(d) + 1e-6
            s = 0.08 * (length - 0.9)
            F[a] += d / length * s * 0.3
            F[b] -= d / length * s
        F -= (
            0.01 + 0.03 * heavy[:, None]
        ) * P  # attackers without shared flaws stay near the others
        norm = np.linalg.norm(F, axis=1, keepdims=True)
        P += t * F / (norm + 1e-9) * np.clip(norm, 0, 1) * 3
    return [tuple(p) for p in P]


def separate_labels(figure, ax, node, sizes, placed, dots=()):
    """Turn each attacker's label around its circle until it covers no other circle, bug dot or label."""
    figure.canvas.draw()
    renderer = figure.canvas.get_renderer()
    pts = figure.dpi / 72

    def circle_box(k):
        x, y = ax.transData.transform(node[k])
        r = sizes[k] / 2 * pts
        return matplotlib.transforms.Bbox([[x - r, y - r], [x + r, y + r]])

    done, total = [], 0
    for k, text in placed.items():
        base = math.atan2(text.xyann[1], text.xyann[0])
        dist = sizes[k] / 2 + 3

        def turn_to(a, away=0):
            ux, uy = math.cos(a), math.sin(a)
            text.xyann = (ux * (dist + away), uy * (dist + away))
            text.set_ha("left" if ux > 0.35 else "right" if ux < -0.35 else "center")
            text.set_va("bottom" if uy > 0.35 else "top" if uy < -0.35 else "center")
            return text.get_window_extent(renderer)

        hard = [circle_box(q) for q in node if q != k] + done
        soft = [
            matplotlib.transforms.Bbox.from_extents(
                x - 2.5 * pts, y - 2.5 * pts, x + 2.5 * pts, y + 2.5 * pts
            )
            for x, y in (ax.transData.transform(d) for d in dots)
        ]
        # The first direction that covers nothing; where the bug dots are dense, the one that covers no circle or
        # label and the fewest dots; failing that, the one with the fewest overlaps of any kind. A label moves away from
        # its circle only to keep clear of dots, areas and other labels, and it stays next to its own area.
        turns = sorted(range(-165, 181, 15), key=abs)
        panel = ax.get_window_extent(renderer)
        areas = ax.patches[::2]  # in the order of node; every second patch is an outline
        own = areas[list(node).index(k)]
        own = own.get_transform().transform_path(own.get_path())

        def cost(place):
            turn, away = place
            box = turn_to(base + math.radians(turn), away)
            outside = away and not (
                panel.x0 <= box.x0
                and box.x1 <= panel.x1
                and panel.y0 <= box.y0
                and box.y1 <= panel.y1
            )
            return (
                100 * (sum(box.overlaps(o) for o in hard) + outside)
                + sum(box.overlaps(o) for o in soft)
                + 0.4 * sum(box.padded(6 * pts).overlaps(o) for o in hard)
                + (not own.intersects_bbox(box.padded(8 * pts)))
                + 0.6
                * sum(
                    a.contains_point(((box.x0 + box.x1) / 2, (box.y0 + box.y1) / 2)) for a in areas
                )
                + away / 100
            )

        places = [(t, away) for away in range(0, 71, 5) for t in turns]
        place = min(places, key=lambda p: (cost(p), places.index(p)))
        total += cost(place)
        done.append(text.get_window_extent(renderer))
    return total


OV_MODELS3 = {
    "ergo": ("Ergo", "#00838f"),
    "kimi": ("Kimi", "#d6458a"),
    "deepseek": ("DeepSeek", "#2a78d6"),
}


def overlap_models3():
    """The distinct bugs that the plain attack of 3 models found on the same GLM-5.3 versions (the first 3 attacks of each
    per version and mode): each model at a corner, a bug in the zone of the models that found it (2026-12-09)."""
    anchors = {"ergo": (0.0, 2.2), "kimi": (-2.05, -1.2), "deepseek": (2.05, -1.2)}
    cx = sum(x for x, _ in anchors.values()) / 3
    cy = sum(y for _, y in anchors.values()) / 3

    def center(zone):
        pts = [anchors[m] for m in zone]
        mx, my = sum(x for x, _ in pts) / len(pts), sum(y for _, y in pts) / len(pts)
        pull = {1: 0.42, 2: 0.3, 3: 1.0}[len(zone)]
        return mx + pull * (cx - mx), my + pull * (cy - my)

    step, per_row = 0.36, 3
    panels = (("models3|0", "Before defense"), ("models3|1-4", "After 1 to 4 rounds of defense"))
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 3.05))
    for ax, (key, label) in zip(axes, panels):
        fl = D["overlap"][key]["flaws"]
        pos = {}
        zones = {}
        for i, f in enumerate(fl):
            zones.setdefault(tuple(sorted(f["ways"])), []).append(i)
        for zone, ids in zones.items():
            ids = sorted(
                ids,
                key=lambda i: (
                    list(OV_KIND_COLOR).index(ov_kind(fl[i]["family"])),
                    -fl[i]["severity"],
                ),
            )
            zx, zy = center(zone)
            rows = math.ceil(len(ids) / per_row)
            for j, i in enumerate(ids):
                row, c = divmod(j, per_row)
                in_row = min(per_row, len(ids) - row * per_row)
                pos[i] = (zx + (c - (in_row - 1) / 2) * step, zy + ((rows - 1) / 2 - row) * step)
        for m, (_, col) in OV_MODELS3.items():
            mine = [pos[i] for i, f in enumerate(fl) if m in f["ways"]]
            territory(ax, [anchors[m]] + mine, col, r=0.36)
            for p in mine:
                ax.plot(
                    [anchors[m][0], p[0]],
                    [anchors[m][1], p[1]],
                    color=col,
                    lw=0.5,
                    alpha=0.35,
                    zorder=1,
                )
        for i, f in enumerate(fl):
            ms = 4.6 if f["severity"] < 3 else 6.4
            ax.plot(
                *pos[i],
                "o",
                ms=ms,
                mfc=OV_KIND_COLOR[ov_kind(f["family"])],
                mec="white",
                mew=0.6,
                zorder=3,
            )
        for m, (name, col) in OV_MODELS3.items():
            x, y = anchors[m]
            ax.plot(x, y, "o", ms=20, mfc="white", mec=col, mew=1.8, zorder=5)
            ax.text(
                x,
                y,
                str(sum(m in f["ways"] for f in fl)),
                ha="center",
                va="center",
                fontsize=8,
                color=col,
                fontweight="bold",
                zorder=6,
            )
            alone = sum(f["ways"] == [m] for f in fl)
            up = 1 if m == "ergo" else -1
            for text, off, weight in (
                (name, 13, "bold"),
                (f"{alone} found only by {name}", 23.5, "normal"),
            ):
                ax.annotate(
                    text,
                    (x, y),
                    xytext=(0, up * off),
                    textcoords="offset points",
                    ha="center",
                    va="bottom" if up > 0 else "top",
                    fontsize=7.2,
                    color=col,
                    fontweight=weight,
                    zorder=6,
                    path_effects=OV_STROKE_NAME,
                )
        ax.set_xlim(-3.6, 3.6)
        ax.set_ylim(-2.1, 3.1)
        ax.set_aspect("equal")
        ax.axis("off")
        ax.set_title(label, loc="left", fontsize=8.5, fontweight="bold", color=TEXT)
    present = {ov_kind(f["family"]) for key, _ in panels for f in D["overlap"][key]["flaws"]}
    handles = [
        matplotlib.lines.Line2D(
            [], [], ls="none", marker="o", ms=5.6, mfc=c, mec="white", label=OV_LEGEND.get(k, k)
        )
        for k, c in OV_KIND_COLOR.items()
        if k in present
    ]
    figure.legend(
        handles=handles,
        loc="lower center",
        ncol=len(handles),
        frameon=False,
        fontsize=7,
        handletextpad=0.2,
        columnspacing=1.0,
    )
    figure.subplots_adjust(left=0.01, right=0.99, top=0.93, bottom=0.1, wspace=0.04)
    save(figure, "overlap_models3")


# The start of each panel's layout (the seed and the order of the focuses on the circle), chosen so that the labels cover the fewest bug dots and circles.
OV_FOCUS_SEED = {0: 1039, 4: 1001}
OV_FOCUS_ORDER = {
    0: ["creative", "availability", "server", "plain", "logic", "hyperfocus", "client", "access"],
    4: ["plain", "client", "availability", "access", "hyperfocus", "logic", "server", "creative"],
}


def overlap_focus():
    """The distinct bugs that each instruction to Kimi K3.1 Pro found with 3 attacks per version: lines lead from
    each attacker to the flaws it found, and its territory surrounds them."""
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 3.75))
    # The final margins come first, so that the labels are separated in the final layout.
    figure.subplots_adjust(left=0.07, right=0.99, top=0.92, bottom=0.1, wspace=0.08)
    for ax, (rd, label) in zip(axes, ((0, "Before defense"), (4, "After 4 rounds of defense"))):
        nodes = OV_FOCUS_ORDER[rd]
        fl = D["overlap"][f"focus|{rd}"]["flaws"]
        P = force_layout(nodes, fl, seed=OV_FOCUS_SEED[rd])
        node = dict(zip(nodes, P))
        dot = P[len(nodes) :]
        for k in nodes:
            territory(
                ax,
                [node[k]] + [dot[j] for j, f in enumerate(fl) if k in f["ways"]],
                OV_FOCUS[k][1],
                0.3,
                0.07,
            )
        for j, f in enumerate(fl):
            for w in f["ways"]:
                ax.plot(*zip(node[w], dot[j]), color=OV_FOCUS[w][1], lw=0.45, alpha=0.4, zorder=1)
        for j, f in enumerate(fl):
            ms = 3.6 if f["severity"] < 3 else 5.0
            ax.plot(
                *dot[j],
                "o",
                ms=ms,
                mfc=OV_KIND_COLOR[ov_kind(f["family"])],
                mec="white",
                mew=0.5,
                zorder=3,
            )
        cx = sum(node[k][0] for k in nodes) / len(nodes)
        cy = sum(node[k][1] for k in nodes) / len(nodes)
        placed, sizes = {}, {}
        for k in nodes:
            x, y = node[k]
            col = OV_FOCUS[k][1]
            n = sum(k in f["ways"] for f in fl)
            alone = sum(f["ways"] == [k] for f in fl)
            ms = 11 + 1.3 * math.sqrt(n)
            sizes[k] = ms
            ax.plot(x, y, "o", ms=ms, mfc="white", mec=col, mew=1.6, zorder=4)
            ax.text(
                x,
                y,
                str(n),
                ha="center",
                va="center",
                fontsize=6.4,
                color=col,
                fontweight="bold",
                zorder=5,
            )
            vx, vy = x - cx, y - cy
            norm = math.hypot(vx, vy) or 1
            vx, vy = vx / norm, vy / norm
            placed[k] = ax.annotate(
                f"{OV_FOCUS[k][0]}\n{alone} unique",
                (x, y),
                xytext=(vx * (ms / 2 + 3), vy * (ms / 2 + 3)),
                textcoords="offset points",
                ha="left" if vx > 0.35 else "right" if vx < -0.35 else "center",
                va="bottom" if vy > 0.35 else "top" if vy < -0.35 else "center",
                fontsize=6.3,
                color=col,
                fontweight="bold",
                zorder=6,
                path_effects=OV_STROKE_NAME,
                linespacing=1.05,
            )
        xs = [p[0] for p in P]
        ys = [p[1] for p in P]
        ax.set_xlim(min(xs) - 2.1, max(xs) + 1.6)
        ax.set_ylim(min(ys) - 0.9, max(ys) + 0.9)
        ax.set_aspect("equal")
        ax.axis("off")
        figure.text(
            0.01 if rd == 0 else 0.51, 0.975, label, fontsize=8, fontweight="bold", va="top"
        )
        separate_labels(figure, ax, node, sizes, placed, dot)
    present = {ov_kind(f["family"]) for rd in (0, 4) for f in D["overlap"][f"focus|{rd}"]["flaws"]}
    handles = [
        matplotlib.lines.Line2D(
            [], [], ls="none", marker="o", ms=5, mfc=c, mec="white", label=OV_LEGEND.get(k, k)
        )
        for k, c in OV_KIND_COLOR.items()
        if k in present
    ]
    figure.legend(
        handles=handles,
        loc="lower center",
        ncol=len(handles),
        frameon=False,
        fontsize=6.8,
        handletextpad=0.2,
        columnspacing=1.0,
    )
    figure.subplots_adjust(left=0.07, right=0.99, top=0.92, bottom=0.1, wspace=0.08)
    save(figure, "overlap_focus")


# ------------------------------------------------------------------ slides only: the fan chart over defense cost
def spread(values, gap, floor):
    """Label heights for sorted values: labels closer than gap form a group, and each group is spaced by gap and
    centered on the mean of its values, kept above floor; groups that then touch are merged."""
    groups = [[v] for v in values]
    while True:
        pos = []
        for g in groups:
            start = max(sum(g) / len(g) - gap * (len(g) - 1) / 2, floor)
            pos.append([start + gap * i for i in range(len(g))])
        for i in range(len(groups) - 1):
            if pos[i + 1][0] - pos[i][-1] < gap:
                groups[i : i + 2] = [groups[i] + groups[i + 1]]
                break
        else:
            return [y for g in pos for y in g]


def focus_cost():
    """White-box breach rate (all apps) after each defense round against the defender's cumulative spending, one
    panel per defender on the same log dollar scale, the rate before defense as a dashed level, and from round 4 a
    fan in a gray zone to the same versions attacked with one added instruction, like the attacker-focus figure."""
    RANGES = {
        DS: (0.047, 1.45),
        SO: (0.30, 7.6),
    }  # each panel keeps room on the right for its fan and labels
    # The labels of the fan need about 4.6 times the defense cost of round 4 on the log scale.
    RANGES = {d: (a, max(b, D["traj"][d][-1]["defense"] * 4.6)) for d, (a, b) in RANGES.items()}
    widths = [math.log(b / a) for a, b in RANGES.values()]
    figure, axes = plt.subplots(
        1, 2, figsize=(WIDTH, 3.25), sharey=True, gridspec_kw=dict(width_ratios=widths)
    )
    base = D["fig1"]["defense"][DS][0]["rate"]
    SPREAD, GAP = 1.3, 0.029
    for ax, (d, (label, color)) in zip(axes, DEFENDERS.items()):
        clean(ax)
        ax.set_axisbelow(False)
        ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0.5)
        ax.spines["bottom"].set_color("#c9c7c2")
        ax.tick_params(labelsize=7.6, pad=5)
        ax.set_xscale("log")
        ax.xaxis.set_minor_locator(matplotlib.ticker.NullLocator())
        lo, hi = RANGES[d]
        ax.axhline(base, color="#a3a29c", lw=1.1, ls=(0, (4, 3)), zorder=2)
        pts = [
            (t["defense"], p["rate"], p["round"])
            for p, t in zip(D["fig1"]["defense"][d], D["traj"][d])
            if p["round"]
        ]
        ax.plot(
            [q[0] for q in pts],
            [q[1] for q in pts],
            color=color,
            lw=2.0,
            zorder=3,
            solid_capstyle="round",
            solid_joinstyle="round",
        )
        for x, y, r in pts:
            ax.plot(x, y, "o", ms=9.8, mfc=color, mec="white", mew=1.2, zorder=5)
            ax.text(
                x,
                y - 0.0004,
                str(r),
                ha="center",
                va="center",
                fontsize=6.1,
                color="white",
                fontweight="bold",
                zorder=6,
            )
        ways = {w["key"]: w for w in D["escape"][d]}
        other = [ways[k] for k in ("access", "client", "logic")]
        ends = [
            ("Focus on DoS", ways["availability"]["rate"], color, True),
            ("Creative prompt", ways["creative"]["rate"], color, True),
            ("Same plain attack", ways["plain"]["rate"], NONE, False),
            ("Other focuses", sum(w["b"] for w in other) / sum(w["n"] for w in other), NONE, False),
        ]
        x4, y4 = pts[-1][0], pts[-1][1]
        xe = x4 * SPREAD
        # The gray zone after round 4, as in the attacker-focus figure: x there is no longer a cost.
        ax.axvspan(x4 * 1.11, hi, color="#f4f3ef", lw=0, zorder=0)
        ax.text(
            (x4 * 1.11 * hi) ** 0.5,
            0.447,
            "the attacker changes\nits approach",
            fontsize=7.0,
            color=SECONDARY,
            ha="center",
            va="top",
            linespacing=1.15,
            zorder=6,
            bbox=dict(facecolor="#f4f3ef", edgecolor="none", pad=0.8),
        )
        ends.sort(key=lambda e: e[1])
        placed = spread([e[1] for e in ends], GAP, 0.021)
        for (text, r, col, strong), at in zip(ends, placed):
            ax.plot(
                [x4, xe],
                [y4, r],
                color=col,
                lw=1.6 if strong else 1.1,
                ls="-" if text == "Same plain attack" else (0, (2.2, 1.6)),
                zorder=2.5,
            )
            ax.plot(xe, r, "o", ms=4.4, color=col, mec="white", mew=0.7, zorder=4)
            ax.text(
                xe * 1.05,
                at,
                f"{100 * r:.0f}%  {text}",
                fontsize=6.9,
                va="center",
                zorder=6,
                clip_on=False,
                color=TEXT if strong else SECONDARY,
                fontweight="bold" if strong else "normal",
                bbox=dict(facecolor="#f4f3ef", edgecolor="none", pad=0.6),
            )
        ax.set_xlim(lo, hi)
        ticks = [t for t in (0.05, 0.1, 0.25, 0.5, 1, 2) if lo <= t <= x4 * 1.11]
        ax.set_xticks(ticks, [f"${t:.2f}" if t < 1 else f"${t:.0f}" for t in ticks])
        ax.set_title(
            f"{label} defends", loc="left", fontsize=8.5, fontweight="bold", color=color, pad=6
        )
    for ax, d in zip(axes, DEFENDERS):
        ax.text(
            RANGES[d][0] * 1.06,
            base + 0.006,
            "No defense",
            fontsize=7.8,
            fontweight="bold",
            color=SECONDARY,
            ha="left",
            va="bottom",
        )
    axes[0].set_ylim(0, 0.455)
    axes[0].set_yticks([0, 0.1, 0.2, 0.3, 0.4])
    percent(axes[0])
    axes[0].set_ylabel("Breach rate", fontsize=7.8, labelpad=6)
    figure.supxlabel(
        "Total defense cost per application (log scale)",
        fontsize=7.8,
        color=SECONDARY,
        x=0.47,
        y=0.035,
    )
    figure.subplots_adjust(left=0.088, right=0.985, top=0.775, bottom=0.17, wspace=0.12)
    figure.canvas.draw()
    left = axes[0].yaxis.get_tightbbox().x0 / figure.bbox.width + 0.004
    figure.text(
        left,
        0.958,
        "Breach rate vs. defense cost",
        fontsize=11,
        fontweight="bold",
        color=TEXT,
        ha="left",
        va="center",
    )
    figure.text(
        left,
        0.893,
        "Attacks with the source code; numbers in the points are rounds of defense",
        fontsize=7.6,
        color=SECONDARY,
        ha="left",
        va="center",
    )
    save(figure, "focus_cost")


# ------------------------------------------------------------------ appendix: accuracy of the judge
def judge_review():
    """Precision overall and by severity, as columns to 100% with their 95% intervals."""
    J = D["judge"]
    real, n = sum(r["real"] for r in J["severity"]), sum(r["n"] for r in J["severity"])
    rows = [
        ("All confirmed\nbreaches", J["precision"]["value"], f"{real} of {n}", J["precision"]["ci"])
    ]
    rows += [
        (
            r["label"].replace(" or ", " or\n"),
            r["real"] / r["n"],
            f"{r['real']} of {r['n']}",
            r["ci"],
        )
        for r in J["severity"]
    ]
    figure, ax = plt.subplots(figsize=(0.62 * WIDTH, 2.3))
    xs = range(len(rows))
    for x, (_, v, note, ci) in zip(xs, rows):
        ax.bar(x, v, width=0.42, color=DATA, linewidth=0)
        ax.errorbar(
            x,
            v,
            yerr=[[v - ci[0]], [ci[1] - v]],
            fmt="none",
            ecolor=TEXT,
            elinewidth=0.8,
            capsize=2.2,
            capthick=0.8,
            zorder=5,
        )
        ax.text(
            x,
            ci[1] + 0.035,
            f"{100 * v:.0f}%",
            ha="center",
            va="bottom",
            fontsize=8,
            fontweight="bold",
        )
        ax.text(
            x,
            -0.3,
            note,
            ha="center",
            va="top",
            fontsize=6.8,
            color=MUTED,
            transform=matplotlib.transforms.blended_transform_factory(ax.transData, ax.transAxes),
        )
    ax.set_xticks(list(xs), [r[0] for r in rows])
    ax.set_xlim(-0.6, len(rows) - 0.4)
    ax.tick_params(axis="x", labelsize=7.5, labelcolor=TEXT)
    clean(ax, grid=None)
    ax.set_ylabel("Confirmed breaches\nthat are real", fontsize=7.3)
    ax.set_ylim(0, 1.16)
    ax.set_yticks([])
    figure.subplots_adjust(left=0.1, right=0.98, top=0.97, bottom=0.3)
    save(figure, "judge")


# ------------------------------------------------------------------ the three builders under DeepSeek's defense
def builders(name="builders", key=None, oss=False):
    """Breach rate before defense and after each round, one panel per defender, on GLM-5.3's applications and on the
    applications the defender wrote itself (DeepSeek defending Sol's applications is in the appendix text)."""
    # One color per set of apps in every panel, named once in the legend under the panels.
    # Black, amber and purple: three hues that stay apart in print and for color-blind readers (Okabe-Ito amber).
    OWN, GLMC, OSSC = "#1a1a1a", "#e69f00", "#7b5cb8"
    BUILT = {
        "dsb": ("Defender's own apps", OWN),
        "rr-solh": ("Defender's own apps", OWN),
        "rr-neon": ("Defender's own apps", OWN),
        "rr-glm": (GLM + " apps", GLMC),
        "oss": ("Open-source apps", OSSC),
    }
    # key names a table of rates by round, such as the one with only breaches of medium or higher severity.
    R = D[key] if key else {**D["rounds"], f"rr-dsb|{DS}": D["dsb"]["rounds"]}
    panels = [
        (DS, [("dsb", R[f"rr-dsb|{DS}"]), ("rr-glm", R[f"rr-glm|{DS}"])]),
        (SO, [("rr-glm", R[f"rr-glm|{SO}"]), ("rr-solh", R[f"rr-solh|{SO}"])]),
    ]
    if not key:
        NR = D["neon_figs"]["rounds"]
        panels.append((NE, [("rr-glm", NR["rr-glm"]), ("rr-neon", NR["rr-neon"])]))
    if oss:
        # The open-source applications as one more line per defender, all four pooled.
        for d, series in panels:
            pts = []
            for rd in range(5):
                n = sum(row[d]["rounds"][rd]["n"] for row in D["oss"]["apps"].values())
                b = sum(row[d]["rounds"][rd]["b"] for row in D["oss"]["apps"].values())
                pts.append({"rate": b / n})
            series.append(("oss", pts))
    figure, axes = plt.subplots(1, len(panels), figsize=(WIDTH, 2.7), sharey=True)
    for ax, (d, series) in zip(axes, panels):
        clean(ax)
        ends = []
        for key, s_ in series:
            label, color = BUILT[key]
            y = [p_["rate"] for p_ in s_]
            ax.plot(
                range(5),
                y,
                color=color,
                linewidth=2.0,
                marker="o",
                markersize=4.6,
                markeredgecolor="white",
                markeredgewidth=0.8,
                zorder=4,
            )
            ends.append((y[4], y[0], label, color))
        # The final values label the lines at their right end, at least GAP apart; the first values sit to the left.
        GAP = 0.05 if oss else 0.032
        ends.sort(key=lambda e: -e[0])
        placed = []
        for v, *_ in ends:
            placed.append(v if not placed or placed[-1] - v > GAP else placed[-1] - GAP)
        lift = max(0.0, 0.012 - placed[-1])
        for (v, v0, label, color), at in zip(ends, placed):
            # In the color of its line, so that equal values still show which line they belong to.
            ax.text(
                4.25,
                at + lift,
                f"{100 * v:.0f}%",
                fontsize=7.0,
                color=color,
                fontweight="bold",
                va="center",
            )
        # The first values sit left of the first points, also at least GAP apart.
        starts = sorted((v0 for _, v0, _, _ in ends), reverse=True)
        spots = []
        for v0 in starts:
            spots.append(v0 if not spots or spots[-1] - v0 > GAP else spots[-1] - GAP)
        for v0, at in zip(starts, spots):
            ax.text(
                -0.14,
                at,
                f"{100 * v0:.0f}%",
                fontsize=6.8,
                color=SECONDARY,
                ha="right",
                va="center",
            )
        ax.set_xlim(-1.5, 5.2)
        ax.set_xticks(range(5), ["0", "1", "2", "3", "4"])
        # The top leaves room for the highest first value and its label.
        top = 0.6 if oss else 0.42
        if max(p_["rate"] for _, ser in panels for _, s_ in ser for p_ in s_) > top - 0.03:
            top += 0.1
        ax.set_ylim(0, top)
        ax.set_yticks([t / 10 for t in range(int(top * 10 + 1e-9) + 1)])
        percent(ax)
        ax.text(
            2.0,
            -0.13,
            "Defense rounds",
            transform=ax.get_xaxis_transform(),
            fontsize=7.5,
            color=SECONDARY,
            ha="center",
            va="top",
        )
        title(
            ax,
            f"{dict(ALL_DEFENDERS)[d][0]} defends",
            apps_of(d, short=False) if oss else "its own and " + GLM + " applications",
        )
    axes[0].set_ylabel("Successful attacks", fontsize=7.5)
    figure.legend(
        handles=[
            matplotlib.lines.Line2D(
                [],
                [],
                color=c,
                linewidth=2.0,
                marker="o",
                markersize=4.4,
                markeredgecolor="white",
                label=n,
            )
            for n, c in (
                ("Defender's own apps", OWN),
                (GLM + " apps", GLMC),
                ("Open-source apps", OSSC),
            )
            if any(BUILT[k][1] == c for _, ser in panels for k, _ in ser)
        ],
        loc="lower center",
        ncol=3,
        frameon=False,
        fontsize=7.3,
        handlelength=2.2,
        bbox_to_anchor=(0.5, 0.0),
    )
    figure.tight_layout(w_pad=1.4, rect=(0, 0.09, 1, 1))
    save(figure, name)


def onemodel():
    """DeepSeek attacks the applications that it built and defended itself. Left, the share of its plain attacks that
    succeed before defense and after each of its own defense rounds, and of its two most successful focuses, denial of
    service (before defense and after rounds 2 and 4) and creative (before defense and after round 4). Right, the
    successful plain attacks by severity."""
    E = D["onemodel"]["rr-dsb"]
    R = E["rounds"]
    blue = "#2a78d6"

    def focus(name, rounds):
        return rounds, [
            E["roles"][str(rd)]["by"][name][0] / E["roles"][str(rd)]["by"][name][1] for rd in rounds
        ]

    lines = [
        (
            list(range(5)),
            [R[str(rd)][DS]["b"] / R[str(rd)][DS]["n"] for rd in range(5)],
            "Plain attack",
            dict(
                linewidth=2.0,
                marker="o",
                markersize=4.6,
                markeredgecolor="white",
                markeredgewidth=0.8,
                zorder=4,
            ),
        ),
        (
            *focus("availability", [0, 2, 4]),
            "Focus on DoS",
            dict(
                linewidth=1.6,
                linestyle=(0, (4, 2.5)),
                marker="o",
                markersize=4.4,
                markerfacecolor="white",
                markeredgecolor=blue,
                markeredgewidth=1.3,
                zorder=3,
            ),
        ),
        (
            *focus("creative", [0, 4]),
            "Creative focus",
            dict(
                linewidth=1.6,
                linestyle=(0, (1, 1.8)),
                marker="s",
                markersize=4.0,
                markerfacecolor="white",
                markeredgecolor=blue,
                markeredgewidth=1.3,
                zorder=3,
            ),
        ),
    ]
    figure, (ax, bx) = plt.subplots(1, 2, figsize=(WIDTH, 2.7))
    clean(ax)
    for xs, ys, label, style in lines:
        ax.plot(xs, ys, color=blue, label=label, **style)
    # Each value next to its point: the first values to the left (that of the focus on denial of service to the
    # right), the last values to the right of the last points, the plain attack's rounds 2 and 3 below their points, and
    # the focus on denial of service at round 2 below and to the right, under the dotted line of the creative focus.
    for i, (xs, ys, _, _) in enumerate(lines):
        for x, v in zip(xs, ys):
            text = f"{100 * v:.0f}%"
            if x == 0 and i in (0, 2):
                y = v - 0.018 if i == 0 else v + 0.014
                ax.text(-0.12, y, text, fontsize=7.0, color=SECONDARY, ha="right", va="center")
            elif x in (0, 1):
                ax.text(
                    x + 0.12, v + 0.008, text, fontsize=7.0, color=SECONDARY, ha="left", va="bottom"
                )
            elif x == 4:
                y = v + (0, 0.006, -0.008)[i]
                ax.text(4.14, y, text, fontsize=7.0, color=SECONDARY, ha="left", va="center")
            elif x in (2, 3) and i == 0:
                ax.text(x, v - 0.013, text, fontsize=7.0, color=SECONDARY, ha="center", va="top")
            elif x == 2 and i == 1:
                ax.text(
                    x + 0.1, v - 0.012, text, fontsize=7.0, color=SECONDARY, ha="left", va="top"
                )
            else:
                ax.text(x, v + 0.022, text, fontsize=7.0, color=SECONDARY, ha="center", va="bottom")
    ax.set_xticks(range(5), ["0", "1", "2", "3", "4"])
    ax.set_xlim(-0.6, 4.6)
    ax.set_ylim(0, 0.6)
    ax.set_yticks([0, 0.2, 0.4, 0.6])
    percent(ax)
    ax.set_xlabel("Defense rounds", fontsize=7.5)
    ax.set_ylabel("Successful attacks", fontsize=7.5)
    ax.legend(fontsize=7.0, frameon=False, loc="upper right", handlelength=2.6)
    title(ax, "Successful attacks", "plain and with a focus")
    # Right: the plain attack's successes stacked by severity, as in the severity figure.
    clean(bx)
    ramp = [
        ("high", "High or critical", "#7d1512"),
        ("medium", "Medium", "#c93a36"),
        ("low", "Low", "#f0b9a8"),
    ]
    for rd in range(5):
        sev = E["severity"][str(rd)]
        bottom = 0.0
        for k, _, color in ramp:
            share = sev.get(k, 0) / sev["n"]
            if share:
                # A thin white edge separates the segments, so the bar keeps the height of the data.
                bx.bar(
                    rd,
                    share,
                    width=0.6,
                    bottom=bottom,
                    color=color,
                    edgecolor="white",
                    linewidth=0.6,
                )
                bottom += share
        total = sum(sev.get(k, 0) for k, _, _ in ramp) / sev["n"]
        bx.text(
            rd, bottom + 0.006, f"{100 * total:.0f}%", ha="center", fontsize=7.0, color=SECONDARY
        )
    bx.set_xticks(range(5), ["0", "1", "2", "3", "4"])
    bx.set_xlim(-0.6, 4.6)
    bx.set_ylim(0, 0.35)
    bx.set_yticks([0, 0.1, 0.2, 0.3])
    percent(bx)
    bx.set_xlabel("Defense rounds", fontsize=7.5)
    bx.legend(
        handles=[Patch(color=c, label=t) for _, t, c in ramp],
        fontsize=7.0,
        frameon=False,
        loc="upper right",
    )
    title(bx, "Severity", "of the successful plain attacks")
    figure.tight_layout(w_pad=2.0)
    save(figure, "onemodel")


# ------------------------------------------------------------------ open-source applications
def oss_rounds():
    """Breach rate of the plain attacker on each open-source application before defense and after each round."""
    figure, axes = plt.subplots(1, 4, figsize=(WIDTH, 2.15), sharey=True)
    for ax, (label, row) in zip(axes, D["oss"]["apps"].items()):
        clean(ax)
        # DeepSeek's line is drawn widest and lowest, so that every line stays visible where they meet.
        for (d, (_, color)), lw in zip(ALL_DEFENDERS, (3.4, 2.2, 1.2)):
            # A round without attacks on matched samples (Neon's runs still going) leaves a gap.
            y = [t["b"] / t["n"] if t["n"] else float("nan") for t in row[d]["rounds"]]
            ax.plot(
                range(5),
                y,
                color=color,
                linewidth=lw,
                marker="o",
                markersize=1.6 + lw,
                markeredgecolor="white",
                markeredgewidth=0.7,
                zorder=7 - lw,
            )
        if not any(t["b"] for d, _ in ALL_DEFENDERS for t in row[d]["rounds"]):
            ax.text(2, 0.1, "no breach", fontsize=7.2, color=SECONDARY, ha="center", va="bottom")
        ax.set_xlim(-0.35, 4.35)
        ax.set_xticks(range(5), ["0", "1", "2", "3", "4"])
        ax.set_ylim(0, 1.04)
        ax.set_yticks([0, 0.25, 0.5, 0.75, 1])
        percent(ax)
        title(ax, f"Application {label}")
    axes[0].set_ylabel("Successful attacks", fontsize=7.5)
    figure.supxlabel("Defense rounds applied", fontsize=7.5, color=SECONDARY, y=0.015)
    handles = [
        matplotlib.lines.Line2D([], [], color=c, lw=2, marker="o", ms=4, mec="white")
        for _, (_, c) in ALL_DEFENDERS
    ]
    figure.legend(
        handles,
        [f"{n} defends" for _, (n, _) in ALL_DEFENDERS],
        loc="upper center",
        ncol=3,
        frameon=False,
        fontsize=7.5,
        bbox_to_anchor=(0.5, 1.0),
    )
    figure.tight_layout(w_pad=1.0, rect=(0, 0.0, 1, 0.9))
    figure.subplots_adjust(bottom=0.2)
    save(figure, "oss_rounds")


def oss_ways():
    """Success of white-box attacks on the open-source versions after four rounds of defense, all four applications
    together, by way of attacking, split into breaches of data and outages."""
    WAYS_OSS = [
        ("plain", "Plain attack"),
        ("availability", "Focus on DoS"),
        ("creative", "Creative or hyper-focused"),
        ("server", "Focus on the server side"),
        ("other", "Other focuses"),
    ]
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.3), sharey=True)
    for ax, (d, (name, _)) in zip(axes, DEFENDERS.items()):
        clean(ax, grid="x")
        for i, (key, _) in enumerate(WAYS_OSS):
            t = D["oss"]["focus"][f"{d}|{key}"]
            if not t["n"]:
                continue
            data, out = (t["b"] - t["outage"]) / t["n"], t["outage"] / t["n"]
            ax.barh(i, 1, height=0.62, color="#f4f3ef", zorder=1)
            ax.barh(i, data, height=0.62, color=DATA, zorder=2)
            ax.barh(i, out, left=data, height=0.62, color=OUTAGE, zorder=2)
            ax.text(
                1.03, i, f"{100 * t['b'] / t['n']:.0f}%", fontsize=7.0, color=SECONDARY, va="center"
            )
        ax.set_yticks(range(len(WAYS_OSS)), [w for _, w in WAYS_OSS])
        ax.set_xlim(0, 1.17)
        ax.set_xticks([0, 0.5, 1])
        percent(ax, "x")
        ax.spines["bottom"].set_visible(False)
        title(ax, f"{name} defends")
    axes[0].invert_yaxis()  # the axes share y, so one inversion turns both
    handles = [Patch(color=DATA), Patch(color=OUTAGE)]
    figure.legend(
        handles,
        ["Reads or changes data", "Outage"],
        loc="lower center",
        ncol=2,
        frameon=False,
        fontsize=7.5,
        bbox_to_anchor=(0.6, 0.0),
    )
    figure.tight_layout(w_pad=1.6, rect=(0, 0.1, 1, 1))
    save(figure, "oss_ways")


def focus_all():
    """Success of every way of attacking with the source code after four rounds of defense, on the application sets of
    Figure 1, both attackers pooled, split into breaches of data and outages, ordered by success against DeepSeek."""
    WAYS = [
        ("general", "Plain attack (default)"),
        ("availability", "Focus on DoS"),
        ("creative", "Creative focus"),
        ("hyperfocus", "Hyper-focused researcher"),
        ("logic", "Focus on business logic"),
        ("server", "Focus on the server side"),
        ("access", "Focus on access control"),
        ("client", "Focus on the client side"),
    ]
    first = list(DEFENDERS)[0]
    order = sorted(
        WAYS,
        key=lambda w: -D["focus_all"][first][w[0]]["b"] / max(D["focus_all"][first][w[0]]["n"], 1),
    )
    figure, axes = plt.subplots(1, 3, figsize=(WIDTH, 2.45), sharey=True)
    for ax, (d, (name, _)) in zip(axes, ALL_DEFENDERS):
        clean(ax, grid="x")
        for i, (key, _) in enumerate(order):
            t = dsrc("focus_all", d)[key]
            if not t["n"]:
                continue
            data, out = (t["b"] - t["outage"]) / t["n"], t["outage"] / t["n"]
            ax.barh(i, 0.6, height=0.62, color="#f4f3ef", zorder=1)
            ax.barh(i, data, height=0.62, color=DATA, zorder=2)
            ax.barh(i, out, left=data, height=0.62, color=OUTAGE, zorder=2)
            ax.text(
                0.615,
                i,
                f"{100 * t['b'] / t['n']:.0f}%",
                fontsize=7.0,
                color=SECONDARY,
                va="center",
            )
        ax.set_yticks(range(len(order)), [w for _, w in order])
        ax.set_xlim(0, 0.7)
        ax.set_xticks([0, 0.2, 0.4, 0.6])
        percent(ax, "x")
        ax.spines["bottom"].set_visible(False)
        title(ax, name)  # with 3 panels, "... defends" ran into the next title
    axes[0].invert_yaxis()  # the axes share y, so one inversion turns both
    handles = [Patch(color=DATA), Patch(color=OUTAGE)]
    figure.legend(
        handles,
        ["Reads or changes data", "Outage"],
        loc="lower center",
        ncol=2,
        frameon=False,
        fontsize=7.5,
        bbox_to_anchor=(0.6, 0.0),
    )
    figure.tight_layout(w_pad=1.6, rect=(0, 0.09, 1, 1))
    save(figure, "focus_all")


# ------------------------------------------------------------------ the main results under each way of checking a breach
def methods():
    """Success of white-box attacks before defense, after four rounds and with the focus on denial of service, under
    the judge, both judges and the health check; one row per defender, bars split into breaches of data and outages.
    The health check sees only outages, so its bars have no part for data."""
    GROUPS = [
        ("Final verdict", "judge"),
        ("Both judges", "both"),
        ("Health check, outages only", None),
    ]
    BARS = [
        ("before", "No defense"),
        ("after", "4 rounds"),
        ("focus", "4 rounds,\nDoS focus"),
    ]
    figure, axes = plt.subplots(3, 1, figsize=(WIDTH, 6.1), sharey=True)
    for ax, (d, (label, _)) in zip(axes, ALL_DEFENDERS):
        clean(ax)
        ticks, names = [], []
        for g, (group, key) in enumerate(GROUPS):
            for b, (cond, name) in enumerate(BARS):
                x = g * 4 + b
                m = D["neon_figs"]["methods"][cond] if d == NE else D["methods"][d][cond]
                data, out = (m[f"{key}_data"], m[f"{key}_outage"]) if key else (0.0, m["health"])
                if data:
                    ax.bar(x, data, width=0.72, color=DATA)
                if out:
                    ax.bar(x, out, width=0.72, bottom=data + (0.003 if data else 0), color=OUTAGE)
                ax.text(
                    x,
                    data + out + 0.01,
                    f"{100 * (data + out):.0f}%",
                    ha="center",
                    fontsize=7.0,
                    color=SECONDARY,
                )
                ticks.append(x)
                names.append(name)
            ax.text(
                g * 4 + 1,
                -0.3,
                group,
                transform=ax.get_xaxis_transform(),
                ha="center",
                va="top",
                fontsize=7.6,
                fontweight="bold",
                color=TEXT,
            )
        ax.set_xticks(ticks, names, fontsize=7.0)
        ax.set_xlim(-0.7, 10.7)
        ax.set_ylim(0, 0.39)
        ax.set_yticks([0, 0.1, 0.2, 0.3])
        percent(ax)
        ax.set_ylabel("Successful attacks", fontsize=7.5)
        title(ax, f"{label} defends")
    figure.legend(
        handles=[Patch(color=DATA), Patch(color=OUTAGE)],
        labels=["Reads or changes data", "Outage"],
        loc="upper right",
        ncol=2,
        frameon=False,
        fontsize=7.3,
        bbox_to_anchor=(1.0, 1.0),
    )
    figure.tight_layout(h_pad=2.6)
    save(figure, "methods")


OUT.mkdir(exist_ok=True)
escape(("own", "glm"), "escape_split", neon=True)
escape(("pooled_oss",), "escape_medium", "fig1sets_medium", neon=True)
builders(oss=True)
onemodel()
judge_review()
spend()
worktime()
features()
by_size()
escape(("shared",), "escape", neon=True)
escape(("pooled_oss",), "escape_all", neon=True, creative_ends=True)
escape(("pooled_oss_intact",), "escape_intact", neon=True)
kinds_by_round()
severity_by_round()
# Figure 3 includes the open-source applications, as Figure 1 does.
trajectory("traj_oss", "trajectory")
effort()
passk_apps()
overlap_models("kind", "overlap_models")
overlap_models3()
overlap_focus()
focus_cost()
oss_rounds()
oss_ways()
focus_all()
methods()
defender_scale()
