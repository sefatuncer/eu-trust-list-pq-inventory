"""Counts for the RSA key-size dates of ETSI TS 119 312 V2.1.1, clause 8.4 (RSA keys of at least 1,900 and fewer
than 3,000 bits: end of 2026 for new certificates, end of 2028 for the validity of earlier ones), and for the
history that the lists keep (expired certificates of granted services, withdrawn services).

Counting rules as in the README: current service information only, unique certificates by the SHA-256 of their
DER encoding, validity at 12:00 UTC on the snapshot date, the UK list left out.

Usage: python -I inventory/counts_rsa_dates.py <snapshot dir>
"""
import base64
import collections
import datetime as dt
import hashlib
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding

NS = {"t": "http://uri.etsi.org/02231/v2#", "ds": "http://www.w3.org/2000/09/xmldsig#"}
GRANTED = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
CA_QC = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
END_2028 = dt.datetime(2028, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)


def load(b64):
    return x509.load_der_x509_certificate(base64.b64decode("".join(b64.split())))


def short_rsa(cert):
    key = cert.public_key()
    return isinstance(key, rsa.RSAPublicKey) and 1900 <= key.key_size < 3000


def main():
    snapshot = pathlib.Path(sys.argv[1])
    day = re.search(r"(\d{4}-\d{2}-\d{2})$", snapshot.name).group(1)
    t = dt.datetime.fromisoformat(day + "T12:00:00+00:00")
    valid, expired, signers = {}, set(), []
    statuses = collections.Counter()
    for path in sorted(snapshot.glob("*.xml")):
        if path.stem in ("eu-lotl", "UK"):
            continue
        root = ET.parse(path).getroot()
        signers.append((path.stem, load(root.find("ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS).text)))
        for info in root.iterfind(".//t:TSPService/t:ServiceInformation", NS):
            status = info.find("t:ServiceStatus", NS).text.strip()
            statuses[status.rsplit("/", 1)[-1]] += 1
            if status != GRANTED:
                continue
            is_ca = info.find("t:ServiceTypeIdentifier", NS).text.strip() == CA_QC
            for x in info.findall("t:ServiceDigitalIdentity/t:DigitalId/t:X509Certificate", NS):
                try:
                    cert = load(x.text)
                except ValueError:
                    continue
                digest = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
                if cert.not_valid_before_utc <= t <= cert.not_valid_after_utc:
                    entry = valid.setdefault(digest, [cert, False])
                    entry[1] = entry[1] or is_ca
                elif cert.not_valid_after_utc < t:
                    expired.add(digest)

    print("service statuses (current, national lists):", dict(sorted(statuses.items())))
    print("expired unique certificates of granted services:", len(expired))
    short = [(c, ca) for c, ca in valid.values() if short_rsa(c)]
    print("valid unique service certificates with RSA keys of 1,900 to 2,999 bits:", len(short),
          dict(collections.Counter(c.public_key().key_size for c, _ in short)))
    print("  of which valid beyond 2028-12-31:", sum(c.not_valid_after_utc > END_2028 for c, _ in short),
          "| listed by a CA/QC service:", sum(c.not_valid_after_utc > END_2028 for c, ca in short if ca))
    listed = [(n, c) for n, c in signers if short_rsa(c)]
    print("national list signers with such keys:", len(listed), [n for n, _ in listed])
    print("  of which valid beyond 2028-12-31:",
          [(n, c.not_valid_after_utc.date().isoformat()) for n, c in listed if c.not_valid_after_utc > END_2028])
    lotl = ET.parse(snapshot / "eu-lotl.xml").getroot()
    for ptr in lotl.iterfind(".//t:OtherTSLPointer", NS):
        if ptr.find("t:TSLLocation", NS).text.strip().endswith("eu-lotl.xml"):
            for x in ptr.iterfind(".//t:X509Certificate", NS):
                cert = load(x.text)
                print("LOTL signing certificate:", type(cert.public_key()).__name__.replace("PublicKey", ""),
                      cert.public_key().key_size, "bits, valid until", cert.not_valid_after_utc.date().isoformat())


if __name__ == "__main__":
    main()
