#!/usr/bin/env python3
"""Compares two versions of the LOTL: the signer certificates that each names for the national XML lists.

Usage: compare_lotl.py <snapshot_dir> <newer LOTL>
<snapshot_dir> holds the older LOTL (eu-lotl.xml) and the national lists of the snapshot. Only the territories
whose list the snapshot retrieved are compared, without the UK, as in counts_lists.py block 2. Prints JSON:
sequence numbers and dates, the certificates added and removed per list, and the certificates named for the
retrieved lists that are valid after the end of 2030, per version.
"""
import base64
import datetime as dt
import hashlib
import json
import pathlib
import sys
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

T = "{http://uri.etsi.org/02231/v2#}"
Y2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)


def key_name(c):
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA-%d" % k.key_size
    if isinstance(k, ec.EllipticCurvePublicKey):
        return "EC-" + k.curve.name
    return type(k).__name__


def load(path, territories):
    raw = pathlib.Path(path).read_bytes()
    root = ET.fromstring(raw)
    si = root.find(T + "SchemeInformation")
    info = {"file_sha256": hashlib.sha256(raw).hexdigest(),
            "sequence_number": int(si.findtext(T + "TSLSequenceNumber")),
            "issued": si.findtext(T + "ListIssueDateTime"),
            "next_update": si.findtext(T + "NextUpdate/" + T + "dateTime")}
    named = {}
    for p in si.iter(T + "OtherTSLPointer"):
        terr = next((e.text for e in p.iter() if e.tag.endswith("SchemeTerritory")), "")
        mime = next((e.text for e in p.iter() if e.tag.endswith("MimeType")), "")
        if mime != "application/vnd.etsi.tsl+xml" or terr not in territories:
            continue
        for e in p.iter(T + "X509Certificate"):
            der = base64.b64decode("".join(e.text.split()))
            c = x509.load_der_x509_certificate(der)
            named.setdefault(terr, {})[hashlib.sha256(der).hexdigest()] = {
                "key": key_name(c), "not_before": c.not_valid_before_utc.isoformat(),
                "not_after": c.not_valid_after_utc.isoformat()}
    return info, named


def after_2030(named):
    certs = {h: (t, v) for t, d in named.items() for h, v in d.items()}
    late = {h: t for h, (t, v) in certs.items() if dt.datetime.fromisoformat(v["not_after"]) > Y2030}
    return {"named": len(certs), "after_2030": len(late), "lists_with_one_after_2030": sorted(set(late.values()))}


def main(snap, newer):
    snap = pathlib.Path(snap)
    terr = sorted(p.stem for p in snap.glob("*.xml") if p.stem not in ("eu-lotl", "UK"))
    i_old, n_old = load(snap / "eu-lotl.xml", terr)
    i_new, n_new = load(newer, terr)
    changes = {}
    for t in terr:
        a, b = n_old.get(t, {}), n_new.get(t, {})
        add = [dict(sha256=h[:16], **b[h]) for h in sorted(set(b) - set(a))]
        rem = [dict(sha256=h[:16], **a[h]) for h in sorted(set(a) - set(b))]
        if add or rem:
            changes[t] = {"added": add, "removed": rem}
    print(json.dumps({"territories_compared": len(terr), "older": i_old, "newer": i_new, "changes": changes,
                      "older_named_signers": after_2030(n_old), "newer_named_signers": after_2030(n_new)}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
