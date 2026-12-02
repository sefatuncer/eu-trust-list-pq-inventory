#!/usr/bin/env python3
"""Counts of distinct keys, recent issuance, granted services without certificates and list growth.

Usage: counts_keys.py <snapshot_dir> <inventory.json>
Computes, over the unique valid certificates of granted services in the national lists (UK excluded):
  * distinct public keys (SHA-256 of the SubjectPublicKeyInfo) and how many outlive 2030 / 2035
    (a key outlives a date if any of its counted certificates does);
  * certificates issued (notBefore) in the 12 and 24 months before the snapshot, and how many of them outlive
    2030 / 2035, overall and for CA/QC (type assignment as in fig_validity.py: CA/QC > TSA/QTST > other);
  * granted services without any certificate, by type (from the inventory JSON);
  * list growth with ML-DSA-87 instead of ML-DSA-65 (FIPS 204 / RFC 9964 sizes: pk 2,592, sig 4,627 bytes),
    and the median list size before and after the ML-DSA-65 projection of size_projection.py.
"""
import base64
import collections
import datetime as dt
import hashlib
import json
import os
import statistics
import sys
import warnings
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import size_projection as boyut  # noqa: E402

warnings.filterwarnings("ignore")
NS = {"tsl": "http://uri.etsi.org/02231/v2#"}
UTC = dt.timezone.utc
Y2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=UTC)
Y2035 = dt.datetime(2035, 12, 31, 23, 59, 59, tzinfo=UTC)
RANK = {"CA/QC": 0, "TSA/QTST": 1}
SPKI87 = boyut.tlv(boyut.ALG_ID + boyut.tlv(1 + 2592))
SIG87 = boyut.tlv(1 + 4627)


def main(snap, inv):
    r = json.load(open(inv, encoding="utf-8"))
    T = dt.datetime.fromisoformat(r["snapshot"]).replace(tzinfo=UTC, hour=12)
    m12 = T - dt.timedelta(days=365)
    m24 = T - dt.timedelta(days=730)
    certs = {}  # sha256(der) -> dict
    sizes65, sizes87, lsize = {}, {}, {}
    for terr in sorted(k for k in r["lists"] if k not in ("LOTL", "UK")):
        path = os.path.join(snap, terr + ".xml")
        lsize[terr] = os.path.getsize(path)
        root = ET.parse(path).getroot()
        seen = set()
        a65 = a87 = 0
        for svc in root.findall("tsl:TrustServiceProviderList/tsl:TrustServiceProvider/tsl:TSPServices/tsl:TSPService", NS):
            inf = svc.find("tsl:ServiceInformation", NS)
            if not (inf.findtext("tsl:ServiceStatus", namespaces=NS) or "").endswith("/granted"):
                continue
            typ = (inf.findtext("tsl:ServiceTypeIdentifier", namespaces=NS) or "").split("/Svctype/")[-1]
            typ = typ if typ in RANK else "other"
            for cc in inf.findall("tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate", NS):
                der = base64.b64decode("".join(cc.text.split()))
                try:
                    c = x509.load_der_x509_certificate(der)
                    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
                    if not (nb <= T <= na):
                        continue
                    spki = c.public_key().public_bytes(serialization.Encoding.DER,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)
                    sig = boyut.tlv(1 + len(c.signature))
                except Exception:
                    continue
                h = hashlib.sha256(der).hexdigest()
                e = certs.setdefault(h, {"nb": nb, "na": na, "key": hashlib.sha256(spki).hexdigest(), "type": typ})
                if RANK.get(typ, 2) < RANK.get(e["type"], 2):
                    e["type"] = typ
                if der in seen:
                    continue
                seen.add(der)
                tbs = len(c.tbs_certificate_bytes)
                n65 = boyut.new_der_len(len(der), tbs, len(spki), sig, boyut.SPKI_NEW, boyut.SIG_NEW)
                n87 = boyut.new_der_len(len(der), tbs, len(spki), sig, SPKI87, SIG87)
                a65 += (n65 + 2) // 3 * 4
                a87 += (n87 + 2) // 3 * 4
        sizes65[terr], sizes87[terr] = a65, a87
    out = {"certs": len(certs)}
    keys = collections.defaultdict(list)
    for e in certs.values():
        keys[e["key"]].append(e["na"])
    out["keys"] = len(keys)
    out["keys_in_several_certs"] = sum(1 for v in keys.values() if len(v) > 1)
    out["keys_after_2030"] = sum(1 for v in keys.values() if max(v) > Y2030)
    out["keys_after_2035"] = sum(1 for v in keys.values() if max(v) > Y2035)
    for label, since in (("12m", m12), ("24m", m24)):
        new = [e for e in certs.values() if e["nb"] > since]
        ca = [e for e in new if e["type"] == "CA/QC"]
        out["issued_" + label] = {
            "all": len(new), "after_2030": sum(e["na"] > Y2030 for e in new), "after_2035": sum(e["na"] > Y2035 for e in new),
            "ca": len(ca), "ca_after_2030": sum(e["na"] > Y2030 for e in ca), "ca_after_2035": sum(e["na"] > Y2035 for e in ca),
            "latest_expiry_year": max((e["na"].year for e in new), default=None)}
    nocert = collections.Counter(s["type"] for s in r["services"]
                                 if s["territory"] not in ("UK",) and s["status"] == "granted" and not s["certs"])
    out["granted_without_cert"] = {"total": sum(nocert.values()), "by_type": dict(nocert)}
    tot = sum(lsize.values())
    out["growth_mldsa65_pct"] = round(100 * sum(sizes65.values()) / tot, 1)
    out["growth_mldsa87_pct"] = round(100 * sum(sizes87.values()) / tot, 1)
    nonempty = [k for k in lsize if sizes65[k]]
    out["median_list_mb_before_after65"] = [round(statistics.median(lsize[k] for k in nonempty) / 1e6, 2),
                                            round(statistics.median(lsize[k] + sizes65[k] for k in nonempty) / 1e6, 2)]
    print(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
