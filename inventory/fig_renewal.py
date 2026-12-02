#!/usr/bin/env python3
"""Figure: expiry dates of the certificates that must be renewed first (renewal calendar).

Usage: fig_renewal.py <snapshot_dir> <inventory.json> <summary.txt> <list-counts.txt> <out.pdf>
Rows:
  * the six LOTL-signing certificates of OJ notice C/2026/1944 (as named by the LOTL pointer to itself, summary.txt
    lotl_self_pointer_signers; their SHA-256 digests match the notice);
  * the signer certificates of the 29 retrieved national lists (list-counts.txt block 1, list_signers, UK excluded);
  * CA/QC certificates of granted services that were issued (notBefore) in the 12 months before the snapshot
    and are valid on the snapshot day (same counting rules as counts_keys.py).
Prints the dates and the counts after 2030 as JSON.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import sys
import warnings
import xml.etree.ElementTree as ET

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from cryptography import x509  # noqa: E402

warnings.filterwarnings("ignore")
NS = {"tsl": "http://uri.etsi.org/02231/v2#"}
UTC = dt.timezone.utc
Y2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=UTC)
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
DOT, DOT_EDGE = "#257de0", "#1757ac"


def blocks(path):
    t = open(path, encoding="utf-8", errors="replace").read()
    dec, i, out = json.JSONDecoder(), 0, []
    while i < len(t):
        while i < len(t) and t[i].isspace():
            i += 1
        if i >= len(t):
            break
        o, i = dec.raw_decode(t, i)
        out.append(o)
    return out


def new_ca_certs(snap, inv):
    r = json.load(open(inv, encoding="utf-8"))
    T = dt.datetime.fromisoformat(r["snapshot"]).replace(tzinfo=UTC, hour=12)
    since = T - dt.timedelta(days=365)
    found = {}
    for terr in sorted(k for k in r["lists"] if k not in ("LOTL", "UK")):
        root = ET.parse(os.path.join(snap, terr + ".xml")).getroot()
        for svc in root.findall("tsl:TrustServiceProviderList/tsl:TrustServiceProvider/tsl:TSPServices/tsl:TSPService", NS):
            inf = svc.find("tsl:ServiceInformation", NS)
            if not (inf.findtext("tsl:ServiceStatus", namespaces=NS) or "").endswith("/granted"):
                continue
            if not (inf.findtext("tsl:ServiceTypeIdentifier", namespaces=NS) or "").endswith("/Svctype/CA/QC"):
                continue
            for cc in inf.findall("tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate", NS):
                der = base64.b64decode("".join(cc.text.split()))
                try:
                    c = x509.load_der_x509_certificate(der)
                except Exception:
                    continue
                nb, na = c.not_valid_before_utc, c.not_valid_after_utc
                if nb <= T <= na and nb > since:
                    found[hashlib.sha256(der).hexdigest()] = na
    return sorted(found.values())


def main(snap, inv, ozet, ek, out):
    anchors = sorted(dt.datetime.fromisoformat(s["not_after"]) for s in blocks(ozet)[0]["lotl_self_pointer_signers"])
    signers = sorted(dt.datetime.fromisoformat(v["not_after"]).replace(tzinfo=UTC)
                     for k, v in blocks(ek)[0]["list_signers"].items() if k != "UK")
    cas = new_ca_certs(snap, inv)
    rows = [("OJ anchor certificates", anchors), ("National list signers", signers),
            ("New CA certificates", cas)]
    print(json.dumps({name.replace("\n", " "): {"n": len(d), "after_2030": sum(x > Y2030 for x in d),
                                                 "dates": [x.date().isoformat() for x in d]} for name, d in rows}, indent=1))

    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7.5, "axes.edgecolor": AXIS,
                         "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK})
    fig, ax = plt.subplots(figsize=(3.5, 1.75), dpi=300)
    yr = lambda d: d.year + (d.timetuple().tm_yday - 0.5) / 365.25  # noqa: E731
    for i, (name, d) in enumerate(rows):
        y0 = len(rows) - 1 - i
        for j, x in enumerate(d):
            off = ((j % 5) - 2) * 0.085
            ax.plot(yr(x), y0 + off, "o", ms=3.4, mfc=DOT, mec=DOT_EDGE, mew=0.4, zorder=3)
    for x, lab, ha, dx in ((2031.0, "end of 2030", "right", -0.3), (2036.0, "end of 2035", "left", 0.3)):
        ax.vlines(x, -0.45, len(rows) - 0.55, color=INK, linewidth=0.8, linestyle=(0, (3, 2)), zorder=2)
        ax.text(x + dx, len(rows) - 0.5, lab, fontsize=7, color=INK, va="bottom", ha=ha)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(["{}\n{} of {} after 2030".format(n, sum(x > Y2030 for x in d), len(d)) for n, d in rows][::-1],
                       fontsize=7)
    ax.set_ylim(-0.6, len(rows) - 0.15)
    ax.set_xlim(2026.0, 2052.5)
    ax.set_xticks([2026, 2030, 2035, 2040, 2045, 2050])
    ax.set_xlabel("Expiry date")
    ax.grid(axis="x", color=GRID, linewidth=0.5, zorder=0)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(length=0)
    fig.tight_layout(pad=0.3)
    fig.savefig(out)
    fig.savefig(out.rsplit(".", 1)[0] + ".png")


if __name__ == "__main__":
    main(*sys.argv[1:6])
