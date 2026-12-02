#!/usr/bin/env python3
"""Cryptographic inventory of the EU trusted-list infrastructure.

Usage:
  inventory.py fetch   <snapshot_dir>              download the LOTL and every XML list it points to
  inventory.py measure <snapshot_dir> <out.json>   measure a snapshot (prints the summary)

fetch records, for every download, the HTTP status, the SHA-256 of the body and the TLS server certificate of the
connection that delivered the body. No other connection is made: the server certificate is the one any client sees
when it downloads the list.

Definitions used by measure (all dates in UTC, T = snapshot date taken from the folder name, tl-YYYY-MM-DD):
  list             the LOTL and every list that a LOTL pointer with MIME type application/vnd.etsi.tsl+xml names
  service cert     an X509Certificate in ServiceDigitalIdentity of the current information of a TSPService
                   (history instances are not counted)
  occurrence       one service cert in one service; the same certificate in two services counts twice
  unique cert      a service cert identified by the SHA-256 of its DER encoding, across all lists
  granted          current service status .../Svcstatus/granted
  valid at T       notBefore <= T <= notAfter
  beyond 2030      notAfter > 2030-12-31T23:59:59Z (likewise 2035)
"""
import base64
import collections
import datetime as dt
import hashlib
import http.client
import json
import os
import ssl
import sys
import urllib.parse
import warnings
import xml.etree.ElementTree as ET

warnings.filterwarnings("ignore")

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
UA = "tl-inventory/1.0"
NS = {
    "tsl": "http://uri.etsi.org/02231/v2#",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
    "tslx": "http://uri.etsi.org/02231/v2/additionaltypes#",
}
XML_MIME = "application/vnd.etsi.tsl+xml"
PQ_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
SIG_OIDS = {
    "1.2.840.113549.1.1.5": "RSA-SHA1",
    "1.2.840.113549.1.1.11": "RSA-SHA256",
    "1.2.840.113549.1.1.12": "RSA-SHA384",
    "1.2.840.113549.1.1.13": "RSA-SHA512",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256",
    "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512",
    "1.2.840.10045.4.1": "ECDSA-SHA1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
SIG_OIDS.update(PQ_OIDS)
Y2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)
Y2035 = dt.datetime(2035, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)


# ----------------------------------------------------------------------------------------------- fetch
def _get(url, verify=True, depth=0):
    if depth > 5:
        raise RuntimeError("too many redirects")
    u = urllib.parse.urlsplit(url)
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    tls = None
    if u.scheme == "https":
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=60, context=ctx)
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        tls = {
            "host": u.hostname,
            "verified": verify,
            "version": conn.sock.version(),
            "cipher": conn.sock.cipher()[0],
            "cert_der_b64": base64.b64encode(der).decode() if der else None,
        }
    else:
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=60)
    conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*"})
    r = conn.getresponse()
    body = r.read()
    conn.close()
    if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
        nxt = urllib.parse.urljoin(url, r.getheader("Location"))
        res = _get(nxt, verify, depth + 1)
        res["hops"].insert(0, {"url": url, "status": r.status, "tls": tls})
        return res
    return {"url": url, "status": r.status, "body": body, "tls": tls, "hops": []}


def get(url):
    try:
        return _get(url, True)
    except ssl.SSLError as e:
        res = _get(url, False)
        res["tls_error"] = repr(e)
        return res


def lotl_pointers(root):
    out = []
    for p in root.findall("tsl:SchemeInformation/tsl:PointersToOtherTSL/tsl:OtherTSLPointer", NS):
        info = {}
        for oi in p.findall("tsl:AdditionalInformation/tsl:OtherInformation", NS):
            for child in oi:
                tag = child.tag.split("}")[-1]
                info[tag] = (child.text or "").strip()
        certs = [c.text for c in p.findall(
            "tsl:ServiceDigitalIdentities/tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate", NS)]
        out.append({
            "location": (p.findtext("tsl:TSLLocation", namespaces=NS) or "").strip(),
            "territory": info.get("SchemeTerritory"),
            "type": info.get("TSLType", "").rstrip("/").split("/")[-1],
            "mime": info.get("MimeType"),
            "certs": [b64clean(c) for c in certs if c],
        })
    return out


def fetch(snap):
    os.makedirs(snap, exist_ok=False)
    manifest = {"fetched_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "items": []}

    def save(name, res):
        item = {k: v for k, v in res.items() if k != "body"}
        item["file"] = name
        item["bytes"] = len(res["body"])
        item["sha256"] = hashlib.sha256(res["body"]).hexdigest()
        with open(os.path.join(snap, name), "wb") as f:
            f.write(res["body"])
        manifest["items"].append(item)
        print(res["status"], name, item["bytes"], (res.get("tls") or {}).get("host"), "ERR" if res.get("tls_error") else "")

    lotl = get(LOTL_URL)
    save("eu-lotl.xml", lotl)
    root = ET.fromstring(lotl["body"])
    for p in lotl_pointers(root):
        if p["mime"] != XML_MIME or p["type"] == "EUlistofthelists":
            continue
        try:
            res = get(p["location"])
        except Exception as e:
            manifest["items"].append({"url": p["location"], "territory": p["territory"], "error": repr(e)})
            print("FAIL", p["territory"], p["location"], repr(e))
            continue
        res["territory"] = p["territory"]
        save(p["territory"] + ".xml", res)
    with open(os.path.join(snap, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)


# --------------------------------------------------------------------------------------------- measure
def b64clean(txt):
    return "".join((txt or "").split())


def name_attr(name, oid):
    try:
        v = name.get_attributes_for_oid(oid)
        return v[0].value if v else None
    except Exception:
        return None


def cert_desc(der):
    d = {"sha256": hashlib.sha256(der).hexdigest()}
    try:
        c = x509.load_der_x509_certificate(der)
    except Exception as e:
        d["key"] = "parse-error"
        d["error"] = repr(e)
        return d, None
    def safe(fn, default=None):
        try:
            return fn()
        except x509.ExtensionNotFound:
            return default
        except ValueError as e:  # malformed field; cryptography parses fields lazily
            d.setdefault("field_errors", []).append(str(e)[:100])
            return default

    d["sig"] = safe(lambda: SIG_OIDS.get(c.signature_algorithm_oid.dotted_string, c.signature_algorithm_oid.dotted_string))
    d["not_before"] = c.not_valid_before_utc.isoformat()
    d["not_after"] = c.not_valid_after_utc.isoformat()
    d["self_issued"] = safe(lambda: c.subject == c.issuer)
    d["ca"] = safe(lambda: c.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    d["subject_cn"] = safe(lambda: name_attr(c.subject, NameOID.COMMON_NAME))
    d["issuer_o"] = safe(lambda: name_attr(c.issuer, NameOID.ORGANIZATION_NAME))
    try:
        pk = c.public_key()
    except Exception:
        oid = c.public_key_algorithm_oid.dotted_string
        d["key"] = PQ_OIDS.get(oid, "unknown:" + oid)
        d["family"] = "PQ" if oid in PQ_OIDS else "other"
        return d, c
    if isinstance(pk, rsa.RSAPublicKey):
        d["key"], d["family"] = "RSA-%d" % pk.key_size, "RSA"
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        d["key"], d["family"] = "EC-" + pk.curve.name, "EC"
    elif isinstance(pk, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        d["key"], d["family"] = type(pk).__name__.replace("PublicKey", ""), "EdDSA"
    elif isinstance(pk, dsa.DSAPublicKey):
        d["key"], d["family"] = "DSA-%d" % pk.key_size, "DSA"
    else:
        name = type(pk).__name__
        d["key"] = name
        d["family"] = "PQ" if ("MLDSA" in name.upper() or "SLHDSA" in name.upper()) else "other"
    return d, c


def short(uri):
    return (uri or "").rstrip("/").split("/")[-1]


def parse_time(s):
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    t = dt.datetime.fromisoformat(s)
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def list_info(root):
    si = root.find("tsl:SchemeInformation", NS)
    issued = parse_time(si.findtext("tsl:ListIssueDateTime", namespaces=NS))
    nxt = parse_time(si.findtext("tsl:NextUpdate/tsl:dateTime", namespaces=NS))
    sig = root.find("ds:Signature", NS)
    r = {
        "territory": si.findtext("tsl:SchemeTerritory", namespaces=NS),
        "version": si.findtext("tsl:TSLVersionIdentifier", namespaces=NS),
        "seq": int(si.findtext("tsl:TSLSequenceNumber", namespaces=NS)),
        "issued": issued.isoformat() if issued else None,
        "next_update": nxt.isoformat() if nxt else None,
        "interval_days": round((nxt - issued).total_seconds() / 86400, 2) if issued and nxt else None,
        "sig_method": None,
        "signer": None,
    }
    if sig is not None:
        sm = sig.find("ds:SignedInfo/ds:SignatureMethod", NS)
        r["sig_method"] = sm.get("Algorithm") if sm is not None else None
        c = sig.find("ds:KeyInfo/ds:X509Data/ds:X509Certificate", NS)
        if c is None:
            c = sig.find(".//ds:X509Certificate", NS)
        if c is not None:
            r["signer"], _ = cert_desc(base64.b64decode(b64clean(c.text)))
    return r


def services(root, territory):
    out = []
    for tsp in root.findall("tsl:TrustServiceProviderList/tsl:TrustServiceProvider", NS):
        tsp_name = tsp.findtext("tsl:TSPInformation/tsl:TSPName/tsl:Name", namespaces=NS)
        for svc in tsp.findall("tsl:TSPServices/tsl:TSPService", NS):
            inf = svc.find("tsl:ServiceInformation", NS)
            certs = []
            for cc in inf.findall("tsl:ServiceDigitalIdentity/tsl:DigitalId/tsl:X509Certificate", NS):
                d, _ = cert_desc(base64.b64decode(b64clean(cc.text)))
                certs.append(d)
            out.append({
                "territory": territory,
                "tsp": tsp_name,
                "type": (inf.findtext("tsl:ServiceTypeIdentifier", namespaces=NS) or "").split("/Svctype/")[-1],
                "type_uri": inf.findtext("tsl:ServiceTypeIdentifier", namespaces=NS),
                "status": short(inf.findtext("tsl:ServiceStatus", namespaces=NS)),
                "status_start": inf.findtext("tsl:StatusStartingTime", namespaces=NS),
                "history": len(svc.findall("tsl:ServiceHistory/tsl:ServiceHistoryInstance", NS)),
                "certs": certs,
            })
    return out


def tls_desc(tls):
    if not tls:
        return None
    d = {k: tls.get(k) for k in ("host", "verified", "version", "cipher")}
    if tls.get("cert_der_b64"):
        cd, _ = cert_desc(base64.b64decode(tls["cert_der_b64"]))
        d.update({"key": cd.get("key"), "family": cd.get("family"), "sig": cd.get("sig"),
                  "not_after": cd.get("not_after"), "issuer_o": cd.get("issuer_o")})
    return d


def measure(snap, out):
    T = dt.datetime.fromisoformat(os.path.basename(os.path.normpath(snap))[-10:]).replace(
        tzinfo=dt.timezone.utc, hour=12)
    manifest = json.load(open(os.path.join(snap, "manifest.json"), encoding="utf-8"))
    lotl_root = ET.parse(os.path.join(snap, "eu-lotl.xml")).getroot()
    pointers = lotl_pointers(lotl_root)
    res = {"snapshot": T.date().isoformat(), "fetched_utc": manifest["fetched_utc"], "lists": {}, "services": [],
           "pointers": [], "transport": []}

    # LOTL and its pointers
    res["lists"]["LOTL"] = list_info(lotl_root)
    for p in pointers:
        res["pointers"].append({
            "territory": p["territory"], "type": p["type"], "mime": p["mime"], "location": p["location"],
            "signers": [cert_desc(base64.b64decode(c))[0] for c in p["certs"]],
        })

    # national lists
    for item in manifest["items"]:
        if "file" not in item:
            res["transport"].append({"url": item.get("url"), "territory": item.get("territory"),
                                     "error": item.get("error")})
            continue
        res["transport"].append({
            "file": item["file"], "url": item["url"], "status": item["status"], "bytes": item["bytes"],
            "scheme": urllib.parse.urlsplit(item["url"]).scheme,
            "redirect_from": [h["url"] for h in item.get("hops", [])],
            "tls": tls_desc(item.get("tls")), "tls_error": item.get("tls_error"),
        })
        if item["file"] == "eu-lotl.xml" or item["status"] != 200:
            continue
        try:
            root = ET.parse(os.path.join(snap, item["file"])).getroot()
        except ET.ParseError as e:
            res["lists"][item["file"]] = {"error": repr(e)}
            continue
        li = list_info(root)
        # is the signer one of the certificates that the LOTL pointer of this territory names?
        names = {c["sha256"] for p in res["pointers"] if p["territory"] == li["territory"] and p["mime"] == XML_MIME
                 for c in p["signers"]}
        li["signer_in_lotl_pointer"] = bool(li["signer"] and li["signer"]["sha256"] in names)
        res["lists"][li["territory"]] = li
        res["services"].extend(services(root, li["territory"]))

    res["summary"] = summarise(res, T)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    print(json.dumps(res["summary"], indent=1, ensure_ascii=False))


def summarise(res, T):
    s = {}
    nat = {k: v for k, v in res["lists"].items() if k != "LOTL" and "error" not in v}
    s["lists_measured"] = len(nat)
    s["lists_territories"] = sorted(nat)
    s["lotl"] = {k: res["lists"]["LOTL"][k] for k in ("seq", "issued", "next_update", "interval_days", "sig_method")}
    s["lotl"]["signer_key"] = (res["lists"]["LOTL"]["signer"] or {}).get("key")
    s["lotl"]["signer_not_after"] = (res["lists"]["LOTL"]["signer"] or {}).get("not_after")
    s["pointer_types"] = dict(collections.Counter((p["type"], p["mime"]) and p["type"] for p in res["pointers"]))
    s["pointer_mimes"] = dict(collections.Counter(p["mime"] for p in res["pointers"]))

    # list signatures
    s["list_sig_methods"] = dict(collections.Counter(short(v["sig_method"]).split("#")[-1] for v in nat.values()))
    s["list_signer_keys"] = dict(collections.Counter((v["signer"] or {}).get("key") for v in nat.values()))
    s["list_signer_in_lotl"] = sum(1 for v in nat.values() if v.get("signer_in_lotl_pointer"))
    s["list_signer_not_after_years"] = dict(sorted(collections.Counter(
        (v["signer"] or {}).get("not_after", "")[:4] for v in nat.values()).items()))
    lotl_ptr_signers = {}
    for p in res["pointers"]:
        if p["mime"] == XML_MIME or p["type"] == "EUlistofthelists":
            for c in p["signers"]:
                lotl_ptr_signers[c["sha256"]] = (p["type"], c)
    s["pointer_signer_certs_unique"] = len(lotl_ptr_signers)
    s["pointer_signer_keys"] = dict(collections.Counter(c.get("key") for _, c in lotl_ptr_signers.values()))
    s["pointer_signer_beyond_2030"] = sum(1 for _, c in lotl_ptr_signers.values()
                                          if c.get("not_after") and parse_time(c["not_after"]) > Y2030)
    s["lotl_self_pointer_signers"] = [
        {"key": c.get("key"), "not_after": c.get("not_after")} for p in res["pointers"]
        if p["type"] == "EUlistofthelists" for c in p["signers"]]
    iv = sorted(v["interval_days"] for v in nat.values() if v["interval_days"] is not None)
    s["next_update_interval_days"] = {"min": iv[0], "median": iv[len(iv) // 2], "max": iv[-1],
                                      "le_31": sum(1 for x in iv if x <= 31.5),
                                      "gt_93": sum(1 for x in iv if x > 93), "n": len(iv)}

    # services
    svc = res["services"]
    s["services"] = len(svc)
    s["tsps"] = len({(x["territory"], x["tsp"]) for x in svc})
    s["status"] = dict(collections.Counter(x["status"] for x in svc))
    s["services_granted_by_territory"] = dict(sorted(collections.Counter(x["territory"] for x in svc if x["status"] == "granted").items()))
    s["services_granted_without_cert"] = sum(1 for x in svc if x["status"] == "granted" and not x["certs"])
    s["lists_without_interval"] = [k for k, v in nat.items() if v["interval_days"] is None]
    s["types_granted"] = dict(collections.Counter(x["type"] for x in svc if x["status"] == "granted").most_common())
    s["eaa_services"] = [{"territory": x["territory"], "type": x["type_uri"], "status": x["status"],
                          "certs": len(x["certs"])} for x in svc if "/EAA" in (x["type_uri"] or "")]

    def block(selector, label):
        occ = [(x, c) for x in svc if selector(x) for c in x["certs"]]
        uniq = {}
        for x, c in occ:
            uniq.setdefault(c["sha256"], c)
        out = {}
        for name, items in (("occurrences", [c for _, c in occ]), ("unique", list(uniq.values()))):
            valid = [c for c in items if c.get("not_after") and parse_time(c["not_before"]) <= T <= parse_time(c["not_after"])]
            b30 = [c for c in valid if parse_time(c["not_after"]) > Y2030]
            b35 = [c for c in valid if parse_time(c["not_after"]) > Y2035]
            out[name] = {
                "all": len(items), "valid": len(valid), "beyond_2030": len(b30), "beyond_2035": len(b35),
                "families_valid": dict(collections.Counter(c.get("family") for c in valid)),
                "keys_valid": dict(collections.Counter(c.get("key") for c in valid).most_common()),
                "keys_beyond_2030": dict(collections.Counter(c.get("key") for c in b30).most_common()),
                "sig_valid": dict(collections.Counter(c.get("sig") for c in valid).most_common()),
                "not_after_year_valid": dict(sorted(collections.Counter(
                    (c["not_after"][:4], c.get("family")) and c["not_after"][:4] for c in valid).items())),
                "not_after_year_family_valid": {
                    f: dict(sorted(collections.Counter(c["not_after"][:4] for c in valid if c.get("family") == f).items()))
                    for f in sorted({c.get("family") for c in valid})},
                "pq": sum(1 for c in items if c.get("family") == "PQ"),
                "unparsed": sum(1 for c in items if c.get("key") == "parse-error"),
                "other_keys": sorted({c.get("key") for c in items if c.get("family") not in ("RSA", "EC")}),
            }
        s[label] = out

    block(lambda x: x["status"] == "granted", "certs_granted")
    block(lambda x: x["status"] == "granted" and x["territory"] != "UK", "certs_granted_without_UK")
    block(lambda x: x["status"] == "granted" and x["type"] == "CA/QC", "certs_granted_CA_QC")
    block(lambda x: x["status"] == "granted" and x["type"] == "TSA/QTST", "certs_granted_QTST")
    block(lambda x: x["status"] == "granted" and x["type"] not in ("CA/QC", "TSA/QTST"), "certs_granted_other_types")
    block(lambda x: True, "certs_any_status")

    # transport
    tr = [t for t in res["transport"] if t.get("file")]
    s["transport"] = {
        "downloads": len(tr),
        "failed": [t for t in res["transport"] if not t.get("file")],
        "non_200": [(t["file"], t["status"]) for t in tr if t["status"] != 200],
        "http_only": [t["url"] for t in tr if t["scheme"] == "http"],
        "http_redirect_start": [t["redirect_from"][0] for t in tr if t["redirect_from"] and t["redirect_from"][0].startswith("http:")],
        "tls_unverified": [t["url"] for t in tr if t.get("tls_error")],
        "hosts": len({(t.get("tls") or {}).get("host") for t in tr if t.get("tls")}),
        "tls_keys": dict(collections.Counter((t.get("tls") or {}).get("key") for t in tr if t.get("tls"))),
        "tls_versions": dict(collections.Counter((t.get("tls") or {}).get("version") for t in tr if t.get("tls"))),
    }
    return s


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "fetch":
        fetch(sys.argv[2])
    elif len(sys.argv) >= 4 and sys.argv[1] == "measure":
        measure(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
