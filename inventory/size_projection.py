#!/usr/bin/env python3
"""Projected growth of the national trusted lists when PQ certificates are added during coexistence.

Usage: size_projection.py <snapshot_dir> <inventory.json>
       size_projection.py stats <size.json>   growth statistics over lists with counted certificates
Projection: for every unique valid certificate of a granted service, the list gains one
certificate of the same content in which the subject public key is ML-DSA-65 and the signature is ML-DSA-65.
The certificate is re-encoded exactly: the SubjectPublicKeyInfo, both copies of the signature AlgorithmIdentifier
and the signature value are replaced by their ML-DSA-65 counterparts, and the DER lengths are recomputed.
The XML around the certificate (a new service entry) is not counted, so the result is a lower bound.
Sizes of ML-DSA-65 (FIPS 204, RFC 9964 table): public key 1,952 bytes, signature 3,309 bytes.
"""
import base64
import collections
import datetime as dt
import json
import os
import sys
import warnings
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives import serialization

warnings.filterwarnings("ignore")
NS = {"tsl": "http://uri.etsi.org/02231/v2#"}


def der_len(n):  # length of a DER length field
    return 1 if n < 128 else 1 + (n.bit_length() + 7) // 8


def tlv(n):
    return 1 + der_len(n) + n


MLDSA65_PK, MLDSA65_SIG = 1952, 3309
ALG_ID = tlv(tlv(9))                       # SEQUENCE { OID 2.16.840.1.101.3.4.3.18 }, no parameters
SPKI_NEW = tlv(ALG_ID + tlv(1 + MLDSA65_PK))   # SEQUENCE { AlgorithmIdentifier, BIT STRING }
SIG_NEW = tlv(1 + MLDSA65_SIG)             # BIT STRING with the unused-bits octet


def content_len(n_tlv):
    """Length of the contents of a DER TLV whose total length is n_tlv (short-form tag)."""
    c = n_tlv - 2
    while 1 + der_len(c) + c != n_tlv:
        c -= 1
    return c


def new_der_len(der, tbs, spki_old, sig_old, spki_new, sig_new):
    """Exact DER length of the certificate with an ML-DSA key and signature.

    Certificate = SEQUENCE { tbs, signatureAlgorithm, signatureValue }. The signature AlgorithmIdentifier
    appears twice, in the TBS and outside; both become the 13-byte ML-DSA AlgorithmIdentifier.
    """
    alg_old = content_len(der) - tbs - sig_old
    tbs_new = tlv(content_len(tbs) - spki_old - alg_old + spki_new + ALG_ID)
    return tlv(tbs_new + ALG_ID + sig_new)


def main(snap, inv):
    r = json.load(open(inv, encoding="utf-8"))
    T = dt.datetime.fromisoformat(r["snapshot"]).replace(tzinfo=dt.timezone.utc, hour=12)
    out = {"per_list": {}}
    tot_now = tot_add = 0
    n_certs = 0
    for terr in sorted(k for k in r["lists"] if k not in ("LOTL", "UK")):
        path = os.path.join(snap, terr + ".xml")
        size = os.path.getsize(path)
        root = ET.parse(path).getroot()
        seen = set()
        add = 0
        for svc in root.findall("tsl:TrustServiceProviderList/tsl:TrustServiceProvider/tsl:TSPServices/tsl:TSPService", NS):
            inf = svc.find("tsl:ServiceInformation", NS)
            if not (inf.findtext("tsl:ServiceStatus", namespaces=NS) or "").endswith("/granted"):
                continue
            for cc in inf.findall("tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate", NS):
                der = base64.b64decode("".join(cc.text.split()))
                try:
                    c = x509.load_der_x509_certificate(der)
                    if not (c.not_valid_before_utc <= T <= c.not_valid_after_utc):
                        continue
                    spki = len(c.public_key().public_bytes(serialization.Encoding.DER,
                                                           serialization.PublicFormat.SubjectPublicKeyInfo))
                    tbs = len(c.tbs_certificate_bytes)
                    sig = tlv(1 + len(c.signature))
                except Exception:
                    continue
                if der in seen:
                    continue
                seen.add(der)
                add += (new_der_len(len(der), tbs, spki, sig, SPKI_NEW, SIG_NEW) + 2) // 3 * 4   # base64 in the XML
        out["per_list"][terr] = {"bytes": size, "added_bytes": add, "certs": len(seen),
                                 "growth_pct": round(100 * add / size, 1)}
        tot_now += size
        tot_add += add
        n_certs += len(seen)
    out["certs"] = n_certs
    out["total_bytes_now"] = tot_now
    out["total_added_bytes"] = tot_add
    out["total_growth_pct"] = round(100 * tot_add / tot_now, 1)
    g = sorted(v["growth_pct"] for v in out["per_list"].values())
    out["growth_pct_min_median_max"] = [g[0], g[len(g) // 2], g[-1]]
    out["largest_lists"] = sorted(((v["bytes"], k) for k, v in out["per_list"].items()), reverse=True)[:3]
    out["spki_new"], out["sig_new"] = SPKI_NEW, SIG_NEW
    print(json.dumps(out, indent=1))


def stats_nonempty(path):
    """Growth statistics over the lists that contain at least one counted certificate."""
    d = json.load(open(path, encoding="utf-8"))
    g = sorted(v["growth_pct"] for v in d["per_list"].values() if v["certs"])
    n = len(g)
    med = g[n // 2] if n % 2 else round((g[n // 2 - 1] + g[n // 2]) / 2, 1)
    return {"lists_with_certs": n, "min": g[0], "median": med, "max": g[-1]}


if __name__ == "__main__":
    if sys.argv[1] == "stats":
        print(stats_nonempty(sys.argv[2]))
    else:
        main(sys.argv[1], sys.argv[2])
