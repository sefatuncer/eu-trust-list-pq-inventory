"""Projection of classical renewals of the LOTL-signing certificates (anchors) and the national list signers.

Assumptions:
- a certificate is renewed when it expires, or at the end of 2028 if its key is RSA with 1,900 to 2,999 bits
  (ETSI TS 119 312 V2.1.1, clause 8.4: such certificates shall have a validity period ending no later than
  2028-12-31, and the same key pair shall not be used to obtain a new certificate);
- the renewed certificate keeps the validity period of the current one (notAfter - notBefore).
The UK list is left out.

Usage: python -I inventory/project_renewals.py <snapshot dir>
"""
import base64
import datetime as dt
import pathlib
import statistics
import sys
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

NS = {"t": "http://uri.etsi.org/02231/v2#", "ds": "http://www.w3.org/2000/09/xmldsig#"}
UTC = dt.timezone.utc
END_2028 = dt.datetime(2028, 12, 31, 23, 59, 59, tzinfo=UTC)
END_2029 = dt.datetime(2029, 12, 31, 23, 59, 59, tzinfo=UTC)
END_2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=UTC)
END_2035 = dt.datetime(2035, 12, 31, 23, 59, 59, tzinfo=UTC)


def load(b64):
    return x509.load_der_x509_certificate(base64.b64decode("".join(b64.split())))


def short_rsa(cert):
    key = cert.public_key()
    return isinstance(key, rsa.RSAPublicKey) and 1900 <= key.key_size < 3000


def project(title, certs):
    rows = []
    for label, cert in certs:
        period = cert.not_valid_after_utc - cert.not_valid_before_utc
        renewal = min(cert.not_valid_after_utc, END_2028) if short_rsa(cert) else cert.not_valid_after_utc
        rows.append((label, renewal, period, renewal + period, short_rsa(cert)))
    years = [r[2].days / 365.25 for r in rows]
    due = [r for r in rows if r[1] <= END_2029]
    print(f"{title}: {len(rows)}")
    print(f"  validity period in years: min {min(years):.2f}, median {statistics.median(years):.2f}, max {max(years):.2f}")
    print(f"  renewal due by 2029-12-31: {len(due)}, of which with a new key because of the RSA dates: {sum(r[4] for r in due)}")
    print(f"  renewals due by 2029 that would stay valid beyond 2030-12-31: {sum(r[3] > END_2030 for r in due)},"
          f" beyond 2035-12-31: {sum(r[3] > END_2035 for r in due)}")
    for label, renewal, period, end, is_short in sorted(rows, key=lambda r: r[1]):
        note = "  RSA 1,900-2,999 bits" if is_short else ""
        print(f"    {label:8s} renewal {renewal.date()}  period {period.days / 365.25:5.2f} y  ->  {end.date()}{note}")


def main():
    snapshot = pathlib.Path(sys.argv[1])
    lotl = ET.parse(snapshot / "eu-lotl.xml").getroot()
    anchors = []
    for ptr in lotl.iterfind(".//t:OtherTSLPointer", NS):
        if ptr.find("t:TSLLocation", NS).text.strip().endswith("eu-lotl.xml"):
            anchors = [(f"anchor{i}", load(x.text)) for i, x in enumerate(ptr.iterfind(".//t:X509Certificate", NS), 1)]
    signers = []
    for path in sorted(snapshot.glob("*.xml")):
        if path.stem in ("eu-lotl", "UK"):
            continue
        root = ET.parse(path).getroot()
        signers.append((path.stem, load(root.find("ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS).text)))
    project("LOTL-signing certificates (anchors)", anchors)
    project("national list signer certificates", signers)


if __name__ == "__main__":
    main()
