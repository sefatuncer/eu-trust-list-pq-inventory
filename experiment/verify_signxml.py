"""Verify the re-signed lists with signxml. Usage: python -I experiment/verify_signxml.py <output dir of resign_lists.py>

The two JAdES signatures in jades/ are checked independently with the cryptography package, as RFC 7515 and
RFC 9964 specify (ES256 as raw r||s, ML-DSA-65 over the JWS signing input with the key of the x5c certificate).

The main signature of each list is verified against the certificate of its algorithm (ML-DSA-65 for pq*/,
ECDSA P-256 otherwise), with the default signxml configuration and two expected references. signxml verifies the first
signature in document order, so the countersignature of a hybrid list is not checked here.
"""
import base64
import collections
import json
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier

PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True)
CONFIG = SignatureConfiguration(expect_references=2)


def main():
    out = pathlib.Path(sys.argv[1])
    from importlib.metadata import version
    print("signxml", version("signxml"), "lxml", version("lxml"), "cryptography", version("cryptography"))
    for variant in ("classical", "pq", "pq-xmlsec-uri", "hybrid", "hybrid-xmlsec-uri", "counter-control", "stripped",
                    "tampered"):
        pem = (out / "certs" / ("ml-dsa-65.pem" if variant.startswith("pq") else "ecdsa-p256.pem")).read_text()
        outcomes = collections.Counter()
        for path in sorted((out / variant).glob("*.xml")):
            root = etree.parse(str(path), PARSER).getroot()
            try:
                XMLVerifier().verify(root, x509_cert=pem, expect_config=CONFIG)
                outcome = "valid"
            except Exception as exc:
                outcome = f"rejected, {type(exc).__name__}: {str(exc)[:100]}"
            outcomes[outcome] += 1
            print(f"{variant}\t{path.stem}\t{outcome}")
        for outcome, n in outcomes.items():
            print(f"summary\t{variant}\t{n}\t{outcome}")
    for path in sorted((out / "jades").glob("*.jws")):
        print(f"jws\t{path.name}\t{check_jws(path.read_text(encoding='ascii').strip())}")


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def check_jws(token):
    header_b64, payload_b64, sig_b64 = token.split(".")
    header = json.loads(b64url_decode(header_b64))
    cert = x509.load_der_x509_certificate(base64.b64decode(header["x5c"][0]))
    data, sig = (header_b64 + "." + payload_b64).encode("ascii"), b64url_decode(sig_b64)
    try:
        if header["alg"] == "ES256":
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            cert.public_key().verify(der, data, ec.ECDSA(hashes.SHA256()))
        else:
            cert.public_key().verify(sig, data)
        return f"{header['alg']} valid, {len(sig)}-byte signature"
    except Exception as exc:
        return f"{header['alg']} rejected, {type(exc).__name__}"


if __name__ == "__main__":
    main()
