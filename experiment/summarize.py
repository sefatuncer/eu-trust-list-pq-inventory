"""Summarize the outputs of the PQ signing experiment in one table.

Usage: python -I experiment/summarize.py <results dir>

The results dir holds sizes.csv and the outputs of verify_signxml.py (signxml.txt), check_schema.py (schema.txt),
run_xmlsec.sh with the default and the experimental xmlsec1 build (xmlsec-default.txt, xmlsec-ml-dsa.txt),
ValidateLists (dss.txt) and ValidateTLJob with the default and the strict synchronization strategy (dss-tl-default.txt,
dss-tl-strict.txt). Each cell counts the lists, out of 30, for which the check succeeded.
"""
import collections
import csv
import pathlib
import sys

VARIANTS = ["classical", "pq", "pq-xmlsec-uri", "hybrid", "hybrid-xmlsec-uri", "counter-control", "stripped",
            "tampered"]


def lines(path):
    return [line.rstrip("\n").split("\t") for line in path.read_text(encoding="utf-8").splitlines()]


def main():
    r = pathlib.Path(sys.argv[1])
    ok = collections.defaultdict(collections.Counter)
    total = collections.Counter()
    notes = collections.defaultdict(set)

    for f in lines(r / "signxml.txt"):
        if len(f) == 3 and f[0] in VARIANTS:
            total[f[0]] += 1
            ok[("signxml 5.3.1", "main")][f[0]] += f[2] == "valid"
            if f[2] != "valid":
                notes[("signxml 5.3.1", f[0])].add(f[2])
    for build, name in (("default", "xmlsec1 1.3.13"), ("ml-dsa", "xmlsec1 1.3.13 --enable-ml-dsa")):
        for f in lines(r / f"xmlsec-{build}.txt"):
            if len(f) >= 4 and f[0] in VARIANTS:
                ok[(name, f[1])][f[0]] += f[3] == "0"
    for f in lines(r / "dss.txt"):
        if len(f) >= 3 and "/" in f[0]:
            variant = f[0].split("/")[0]
            if variant not in VARIANTS:
                continue
            if f[1] == "-":
                notes[("DSS 6.5.1", variant)].add(f[2][:140])
                ok[("DSS 6.5.1", "main")][variant] += 0
            else:
                ok[("DSS 6.5.1", f[1])][variant] += f[5] == "TOTAL_PASSED"
    schema = {}
    for f in lines(r / "schema.txt"):
        if f[0] == "summary":
            schema.setdefault(f[1], []).append(f"{f[2]} {f[3][:70]}")

    print("Lists re-signed per variant:", dict(total))
    header = ["check"] + VARIANTS
    print("\t".join(header))
    for key in sorted(ok):
        row = [f"{key[0]} ({key[1]} signature)"]
        for v in VARIANTS:
            row.append(str(ok[key][v]) if v in ok[key] else "-")
        print("\t".join(row))
    print()
    print("Schema of ETSI TS 119 612 V2.4.1 with the XAdES schema:")
    for label, values in schema.items():
        print(f"  {label}: {'; '.join(values)}")
    print()
    print("Reasons for rejection:")
    for (verifier, variant), reasons in sorted(notes.items()):
        for reason in sorted(reasons):
            print(f"  {verifier}, {variant}: {reason}")
    print()
    print("DSS 6.5.1 trusted-list job (TLValidationJob), lists out of 30 with a valid signature, and national lists\n"
          "out of 29 whose service certificates reached the trust store:")
    for strategy in ("default", "strict"):
        valid, loaded, reasons = collections.Counter(), collections.Counter(), collections.defaultdict(set)
        for f in lines(r / f"dss-tl-{strategy}.txt"):
            variant, name = f[1].split("/")
            valid[variant] += f[2] == "true"
            loaded[variant] += name != "eu-lotl.xml" and int(f[4]) > 0
            reasons[variant].add(f[3][:110])
        for variant in valid:
            print(f"  {strategy}, {variant}: signature valid {valid[variant]}, services loaded {loaded[variant]}, "
                  f"{'; '.join(sorted(reasons[variant]))}")
    print()
    print("JAdES, cross-check with the cryptography package:")
    for f in lines(r / "signxml.txt"):
        if f[0] == "jws":
            print("  " + " ".join(f[1:]))
    print()
    print("JAdES (DSS 6.5.1):")
    for f in lines(r / "dss.txt"):
        if f[0].startswith("jades/"):
            print("  " + " ".join(f[:7]))
    print()
    with open(r / "sizes.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for variant in ("pq", "hybrid"):
        added = [int(x[variant]) - int(x["classical"]) for x in rows]
        pct = [100 * a / int(x["classical"]) for a, x in zip(added, rows)]
        print(f"Bytes added by the {variant} signature relative to the classical one: {min(added)} to {max(added)}, "
              f"{min(pct):.2f}% to {max(pct):.2f}% of a list")


if __name__ == "__main__":
    main()
