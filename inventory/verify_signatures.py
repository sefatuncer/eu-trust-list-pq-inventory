"""Verify the XML signature of every list in a snapshot.

The LOTL is verified against the signing certificates that its own pointer to itself names (the certificates of
the Official Journal notice). Each national list is verified against the signer certificates that the LOTL names
for its territory. The UK list is skipped. The check covers the signature value and both references (the list and
the XAdES signed properties); it does not build or validate certificate paths.

Usage: python -I inventory/verify_signatures.py <snapshot dir>
"""
import base64
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier
from signxml.algorithms import SignatureMethod

NS = {"t": "http://uri.etsi.org/02231/v2#", "ds": "http://www.w3.org/2000/09/xmldsig#"}
PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True)
CONFIG = SignatureConfiguration(expect_references=2, signature_methods=frozenset(SignatureMethod))


def load(b64):
    cert = x509.load_der_x509_certificate(base64.b64decode("".join(b64.split())))
    return cert, cert.public_bytes(Encoding.PEM).decode()


def named_certificates(lotl):
    named = {}
    for ptr in lotl.iterfind(".//t:OtherTSLPointer", NS):
        location = ptr.find("t:TSLLocation", NS).text.strip()
        territory = ptr.find(".//t:SchemeTerritory", NS)
        key = "eu-lotl" if location.endswith("eu-lotl.xml") else (territory.text.strip() if territory is not None else None)
        if key:
            # The XML and PDF pointers of a territory name the same signer certificates.
            named.setdefault(key, []).extend(load(x.text) for x in ptr.iterfind(".//t:ServiceDigitalIdentity//t:X509Certificate", NS))
    return named


def verify(path, candidates):
    root = etree.parse(str(path), PARSER).getroot()
    signer, _ = load(root.find("ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS).text)
    is_named = any(cert == signer for cert, _ in candidates)
    error = "no certificate named for this list"
    for _, pem in candidates:
        try:
            result = XMLVerifier().verify(root, x509_cert=pem, expect_config=CONFIG)
            method = result[0].signature_xml.find("ds:SignedInfo/ds:SignatureMethod", NS).get("Algorithm")
            return "valid", method.rsplit("#", 1)[-1], is_named
        except Exception as exc:  # try the next named certificate
            error = f"{type(exc).__name__}: {str(exc)[:80]}"
    return "INVALID " + error, "", is_named


def main():
    snapshot = pathlib.Path(sys.argv[1])
    named = named_certificates(etree.parse(str(snapshot / "eu-lotl.xml"), PARSER).getroot())
    valid = total = 0
    for path in sorted(snapshot.glob("*.xml")):
        if path.stem == "UK":
            continue
        status, method, is_named = verify(path, named.get(path.stem, []))
        total += 1
        valid += status == "valid"
        print(f"{path.stem}\t{status}\t{method}\tsigner named: {is_named}")
    print(f"valid signatures: {valid} of {total}")


if __name__ == "__main__":
    main()
