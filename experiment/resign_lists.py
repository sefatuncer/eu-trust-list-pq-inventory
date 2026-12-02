"""Re-sign the trusted lists of a snapshot with test keys, classically, with ML-DSA-65 and as a hybrid.

Usage: python -I experiment/resign_lists.py <snapshot dir> <output dir>

The lists keep their content. Only the enveloped XAdES signature is replaced, because the private keys of the
scheme operators are not available. Eight variants of every list are written:

  classical/  XAdES baseline B-B signature with ECDSA P-256 and SHA-256
  pq/         the same construction signed with ML-DSA-65 under the URI of draft-eastlake-rfc9231bis-xmlsec-uris-11
  pq-xmlsec-uri/, hybrid-xmlsec-uri/  the ML-DSA-65 signature and countersignature under the experimental URI of
              the released xmlsec1 1.3.13, as a cross-check of the construction
  counter-control/  the classical signature with a countersignature that is also ECDSA P-256, to separate the
              effect of the countersignature structure from that of its algorithm
  hybrid/     the classical signature with an ML-DSA-65 XAdES countersignature in its unsigned properties
  stripped/   the hybrid with the countersignature removed
  tampered/   the classical variant with its sequence number changed after signing, a negative control that
              every verifier must reject

Two compact JAdES signatures over a small JSON payload (ES256 and ML-DSA-65, RFC 9964) are written to jades/.
The test certificates are self-signed and are written to certs/. A verifier that trusts them plays the role of a
relying party that received them through the LOTL. The private keys exist only in memory.
Every signature is checked once with the cryptography package before it is written (self-check).
"""
import base64
import copy
import csv
import datetime
import hashlib
import json
import pathlib
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID, ObjectIdentifier
from lxml import etree

DS = "http://www.w3.org/2000/09/xmldsig#"
XADES = "http://uri.etsi.org/01903/v1.3.2#"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
ECDSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
ML_DSA_65 = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
# The URI under which the released xmlsec1 1.3.13 implements ML-DSA-65 when built with --enable-ml-dsa (src/strings.c)
ML_DSA_65_XMLSEC = "http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#ml-dsa-65"
SIGNED_PROPS_TYPE = "http://uri.etsi.org/01903#SignedProperties"
COUNTERSIGNED_TYPE = "http://uri.etsi.org/01903#CountersignedSignature"
TSL = "http://uri.etsi.org/02231/v2#"
TSL_SIGNING_EKU = ObjectIdentifier("0.4.0.2231.3.0")  # id-tsl-kp-tslSigning, ETSI TS 119 612

PARSER = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True, remove_blank_text=False)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def c14n(node):
    return etree.tostring(node, method="c14n", exclusive=True, with_comments=False)


def sha256(data):
    return hashlib.sha256(data).digest()


class Signer:
    def __init__(self, kind, now):
        self.kind = kind
        if kind == "ecdsa":
            self.key = ec.generate_private_key(ec.SECP256R1())
            self.uri, cn, algo = ECDSA_SHA256, "Test list signer ECDSA P-256", hashes.SHA256()
        else:
            self.key = mldsa.MLDSA65PrivateKey.generate()
            self.uri, cn, algo = ML_DSA_65, "Test list signer ML-DSA-65", None
        name = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "EU"),
                          x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PQ trust-list experiment"),
                          x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - datetime.timedelta(days=1))
                     .not_valid_after(now + datetime.timedelta(days=365))
                     .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                     .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False,
                                                  data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                                  crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                     .add_extension(x509.ExtendedKeyUsage([TSL_SIGNING_EKU]), critical=False)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                     .sign(self.key, algo))
        self.der = self.cert.public_bytes(serialization.Encoding.DER)

    def sign(self, data):
        if self.kind == "ecdsa":
            r, s = decode_dss_signature(self.key.sign(data, ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return self.key.sign(data)

    def verify(self, sig, data):
        if self.kind == "ecdsa":
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            self.key.public_key().verify(der, data, ec.ECDSA(hashes.SHA256()))
        else:
            self.key.public_key().verify(sig, data)


def el(parent, ns, tag, attrib=None, text=None):
    e = etree.SubElement(parent, "{%s}%s" % (ns, tag), attrib or {})
    if text is not None:
        e.text = text
    return e


def reference(signed_info, uri, transforms, ref_id=None, ref_type=None):
    attrib = {"URI": uri}
    if ref_id:
        attrib["Id"] = ref_id
    if ref_type:
        attrib["Type"] = ref_type
    ref = el(signed_info, DS, "Reference", attrib)
    tr = el(ref, DS, "Transforms")
    for t in transforms:
        el(tr, DS, "Transform", {"Algorithm": t})
    el(ref, DS, "DigestMethod", {"Algorithm": SHA256})
    return el(ref, DS, "DigestValue")


def signature_skeleton(parent, signer, sig_id, signing_time, data_ref_uri, data_ref_transforms, data_ref_type,
                       method_uri=None):
    """Build a XAdES baseline B-B signature element under parent. Returns the pieces that still need values."""
    sig = el(parent, DS, "Signature", {"Id": sig_id})
    si = el(sig, DS, "SignedInfo")
    el(si, DS, "CanonicalizationMethod", {"Algorithm": EXC_C14N})
    el(si, DS, "SignatureMethod", {"Algorithm": method_uri or signer.uri})
    data_digest = reference(si, data_ref_uri, data_ref_transforms, ref_id=sig_id + "-ref-data", ref_type=data_ref_type)
    props_digest = reference(si, "#" + sig_id + "-signed-props", [EXC_C14N], ref_type=SIGNED_PROPS_TYPE)
    value = el(sig, DS, "SignatureValue", {"Id": sig_id + "-value"})
    xd = el(el(sig, DS, "KeyInfo"), DS, "X509Data")
    el(xd, DS, "X509Certificate", text=b64(signer.der))
    qp = el(el(sig, DS, "Object"), XADES, "QualifyingProperties", {"Target": "#" + sig_id})
    sp = el(qp, XADES, "SignedProperties", {"Id": sig_id + "-signed-props"})
    ssp = el(sp, XADES, "SignedSignatureProperties")
    el(ssp, XADES, "SigningTime", text=signing_time)
    cd = el(el(el(ssp, XADES, "SigningCertificateV2"), XADES, "Cert"), XADES, "CertDigest")
    el(cd, DS, "DigestMethod", {"Algorithm": SHA256})
    el(cd, DS, "DigestValue", text=b64(sha256(signer.der)))
    if data_ref_type is None:
        dof = el(el(sp, XADES, "SignedDataObjectProperties"), XADES, "DataObjectFormat",
                 {"ObjectReference": "#" + sig_id + "-ref-data"})
        el(dof, XADES, "MimeType", text="text/xml")
    return sig, si, data_digest, props_digest, value, qp, sp


def finish(signer, si, props_digest, value, sp):
    props_digest.text = b64(sha256(c14n(sp)))
    data = c14n(si)
    sv = signer.sign(data)
    signer.verify(sv, data)  # self-check
    value.text = b64(sv)


def sign_list(tree, signer, signing_time, method_uri=None):
    """Replace the signature of a list with an enveloped XAdES B-B signature. Returns the signature pieces."""
    root = tree.getroot()
    for old in root.findall("{%s}Signature" % DS):
        root.remove(old)
    doc_digest = b64(sha256(c14n(tree)))  # URI="" without comments, enveloped transform, exclusive c14n
    sig, si, data_digest, props_digest, value, qp, sp = signature_skeleton(
        root, signer, "sig", signing_time, "", [ENVELOPED, EXC_C14N], None, method_uri)
    data_digest.text = doc_digest
    finish(signer, si, props_digest, value, sp)
    return sig, value, qp


def add_countersignature(value, qp, signer, signing_time, method_uri=None):
    usp = el(el(qp, XADES, "UnsignedProperties"), XADES, "UnsignedSignatureProperties")
    holder = el(usp, XADES, "CounterSignature")
    csig, si, data_digest, props_digest, cvalue, cqp, csp = signature_skeleton(
        holder, signer, "csig", signing_time, "#" + value.get("Id"), [EXC_C14N], COUNTERSIGNED_TYPE, method_uri)
    data_digest.text = b64(sha256(c14n(value)))
    finish(signer, si, props_digest, cvalue, csp)


def write(tree, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(str(path), xml_declaration=True, encoding="UTF-8")
    return path.stat().st_size


def jades(signer, alg, signing_time):
    header = {"alg": alg, "x5t#S256": b64url(sha256(signer.der)), "x5c": [b64(signer.der)],
              "sigT": signing_time, "crit": ["sigT"]}
    payload = json.dumps({"note": "test payload for an ML-DSA support check"}, separators=(",", ":")).encode()
    signing_input = (b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + b64url(payload)).encode()
    sig = signer.sign(signing_input)
    signer.verify(sig, signing_input)
    return signing_input.decode() + "." + b64url(sig)


def main():
    src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    signing_time = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    ecdsa, pq = Signer("ecdsa", now), Signer("ml-dsa", now)
    (out / "certs").mkdir(parents=True, exist_ok=True)
    for name, s in (("ecdsa-p256", ecdsa), ("ml-dsa-65", pq)):
        (out / "certs" / (name + ".pem")).write_bytes(s.cert.public_bytes(serialization.Encoding.PEM))
    (out / "jades").mkdir(exist_ok=True)
    (out / "jades" / "es256.jws").write_text(jades(ecdsa, "ES256", signing_time), encoding="ascii")
    (out / "jades" / "ml-dsa-65.jws").write_text(jades(pq, "ML-DSA-65", signing_time), encoding="ascii")

    names = sorted(p.name for p in src.glob("*.xml") if p.name != "UK.xml")  # LOTL and the 29 national lists
    rows = []
    for name in names:
        original = (src / name).stat().st_size
        base = etree.parse(str(src / name), PARSER)
        sizes = {}
        t = copy.deepcopy(base)
        sign_list(t, ecdsa, signing_time)
        sizes["classical"] = write(t, out / "classical" / name)
        seq = t.getroot().find(".//{%s}TSLSequenceNumber" % TSL)
        seq.text = str(int(seq.text) + 1)
        write(t, out / "tampered" / name)
        t = copy.deepcopy(base)
        sign_list(t, pq, signing_time)
        sizes["pq"] = write(t, out / "pq" / name)
        t = copy.deepcopy(base)
        sign_list(t, pq, signing_time, ML_DSA_65_XMLSEC)
        write(t, out / "pq-xmlsec-uri" / name)
        t = copy.deepcopy(base)
        sig, value, qp = sign_list(t, ecdsa, signing_time)
        add_countersignature(value, qp, pq, signing_time)
        sizes["hybrid"] = write(t, out / "hybrid" / name)
        up = qp.find("{%s}UnsignedProperties" % XADES)
        qp.remove(up)
        sizes["stripped"] = write(t, out / "stripped" / name)
        t = copy.deepcopy(base)
        sig, value, qp = sign_list(t, ecdsa, signing_time)
        add_countersignature(value, qp, pq, signing_time, ML_DSA_65_XMLSEC)
        write(t, out / "hybrid-xmlsec-uri" / name)
        t = copy.deepcopy(base)
        sig, value, qp = sign_list(t, ecdsa, signing_time)
        add_countersignature(value, qp, ecdsa, signing_time)
        write(t, out / "counter-control" / name)
        rows.append([name, original, sizes["classical"], sizes["pq"], sizes["hybrid"], sizes["stripped"]])
        print(name, original, sizes, flush=True)
    with open(out / "sizes.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["list", "original", "classical", "pq", "hybrid", "stripped"])
        w.writerows(rows)
    print("signing time", signing_time, "lists", len(rows))


if __name__ == "__main__":
    main()
