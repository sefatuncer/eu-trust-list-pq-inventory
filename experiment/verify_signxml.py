"""Verify the re-signed lists with signxml. Usage: python -I experiment/verify_signxml.py <output dir of resign_lists.py>

The main signature of each list is verified against the certificate of its algorithm (ML-DSA-65 for pq*/,
ECDSA P-256 otherwise), with the default signxml configuration and two expected references. signxml verifies the first
signature in document order, so the countersignature of a hybrid list is not checked here.
"""
import collections
import pathlib
import sys

from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier

PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True)
CONFIG = SignatureConfiguration(expect_references=2)


def main():
    out = pathlib.Path(sys.argv[1])
    from importlib.metadata import version
    print("signxml", version("signxml"), "lxml", version("lxml"), "cryptography", version("cryptography"))
    for variant in ("classical", "pq", "pq-xmlsec-uri", "hybrid", "hybrid-xmlsec-uri", "counter-control", "stripped"):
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


if __name__ == "__main__":
    main()
