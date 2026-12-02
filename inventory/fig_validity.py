#!/usr/bin/env python3
"""Figure: validity end of the unique valid service certificates of granted services, by year and service type.

Usage: fig_validity.py <inventory.json> <out.pdf>
Each unique certificate (SHA-256) is assigned to one type: CA/QC if any granted CA/QC service lists it, else TSA/QTST
if any granted TSA/QTST service lists it, else "other". The counts behind the figure are printed as JSON.
"""
import collections
import datetime as dt
import json
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

INK, INK2, GRID, AXIS, SURF = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#ffffff"
SERIES = [  # fixed categorical order of the reference palette; hatch carries identity in grayscale print
    ("CA/QC", "Qualified certificate CAs", "#257de0", None, "#1757ac"),
    ("TSA/QTST", "Qualified time-stamping", "#f47230", "////", "#a84a17"),
    ("other", "Other qualified services", "#00b894", "\\\\\\\\", "#007a62"),
]


def main(src, out):
    r = json.load(open(src, encoding="utf-8"))
    T = dt.datetime.fromisoformat(r["snapshot"]).replace(tzinfo=dt.timezone.utc, hour=12)
    best = {}
    rank = {"CA/QC": 0, "TSA/QTST": 1}
    for s in r["services"]:
        if s["status"] != "granted":
            continue
        t = s["type"] if s["type"] in rank else "other"
        for c in s["certs"]:
            if not c.get("not_after"):
                continue
            nb, na = dt.datetime.fromisoformat(c["not_before"]), dt.datetime.fromisoformat(c["not_after"])
            if not (nb <= T <= na):
                continue
            prev = best.get(c["sha256"])
            if prev is None or rank.get(t, 2) < rank.get(prev[0], 2):
                best[c["sha256"]] = (t, na)
    years = list(range(2026, 2055))
    counts = {k: collections.Counter() for k, *_ in SERIES}
    for t, na in best.values():
        counts[t][na.year] += 1
    total = len(best)
    after30 = sum(1 for _, na in best.values() if na > dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc))
    after35 = sum(1 for _, na in best.values() if na > dt.datetime(2035, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc))
    by_type = {k: sum(v.values()) for k, v in counts.items()}
    by_type_after30 = {k: sum(n for y, n in v.items() if y > 2030) for k, v in counts.items()}
    print(json.dumps({"total": total, "after_2030": after30, "after_2035": after35, "by_type": by_type,
                      "by_type_after_2030": by_type_after30,
                      "years": {k: {y: counts[k][y] for y in years if counts[k][y]} for k in counts}}, indent=1))

    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7.5, "hatch.linewidth": 0.6,
                         "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2})
    fig, ax = plt.subplots(figsize=(3.5, 2.4), dpi=300)
    bottom = [0] * len(years)
    for key, label, color, hatch, ink in SERIES:
        vals = [counts[key][y] for y in years]
        ax.bar(years, vals, bottom=bottom, width=0.78, color=color, edgecolor=SURF, linewidth=0.6, label=label,
               zorder=3)
        if hatch:  # tone-on-tone texture drawn as a second layer, so the white gap between segments stays
            ax.bar(years, vals, bottom=bottom, width=0.78, color="none", edgecolor=ink, hatch=hatch, linewidth=0,
                   zorder=4)
        bottom = [b + v for b, v in zip(bottom, vals)]
    ymax = max(bottom)
    top = ymax * 1.45
    for x, h in ((2030.5, 1.38), (2035.5, 1.17)):  # each line ends at its own label, so no label crosses a line
        ax.vlines(x, 0, ymax * h, color=INK, linewidth=0.8, linestyle=(0, (3, 2)), zorder=5)
    ax.text(2030.75, ymax * 1.36, "Valid after 2030: {:,} of {:,} ({:.0f}%)".format(after30, total, 100 * after30 / total),
            color=INK, fontsize=7, va="top", ha="left")
    ax.text(2035.75, ymax * 1.15, "Valid after 2035: {:,} ({:.0f}%)".format(after35, 100 * after35 / total),
            color=INK, fontsize=7, va="top", ha="left")
    ax.set_xlim(2025.4, 2054.6)
    ax.set_ylim(0, top)
    ax.set_xticks([2026, 2030, 2035, 2040, 2045, 2050, 2054])
    ax.set_ylabel("Certificates")
    ax.set_xlabel("Year in which the certificate expires")
    ax.grid(axis="y", color=GRID, linewidth=0.5, zorder=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(length=0)
    ax.legend(frameon=False, fontsize=7, loc="upper right", bbox_to_anchor=(1.0, 0.64), handlelength=1.4,
              labelcolor=INK)
    fig.tight_layout(pad=0.3)
    fig.savefig(out)
    fig.savefig(out.rsplit(".", 1)[0] + ".png")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
