#!/usr/bin/env python3
"""Counts of list signers, LOTL pointers, services and transport, from the measured inventory.

Usage: counts_lists.py <inventory.json>
Prints three JSON blocks: (1) all retrieved lists, (2) national lists without UK, (3) national services
and transport without UK.
"""
import collections
import datetime as dt
import json
import sys

Y2030 = dt.datetime(2030, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)
r = json.load(open(sys.argv[1], encoding="utf-8"))
T = dt.datetime.fromisoformat(r["snapshot"]).replace(tzinfo=dt.timezone.utc, hour=12)
out = {}

xml_ptr = [p for p in r["pointers"] if p["mime"] == "application/vnd.etsi.tsl+xml" and p["type"] == "EUgeneric"]
uniq = {c["sha256"]: c for p in xml_ptr for c in p["signers"]}
out["national_xml_pointers"] = len(xml_ptr)
out["national_pointer_signers_unique"] = len(uniq)
out["national_pointer_signer_keys"] = dict(collections.Counter(c["key"] for c in uniq.values()))
out["national_pointer_signers_valid"] = sum(1 for c in uniq.values() if dt.datetime.fromisoformat(c["not_before"]) <= T <= dt.datetime.fromisoformat(c["not_after"]))
out["national_pointer_signers_after_2030"] = sum(1 for c in uniq.values() if dt.datetime.fromisoformat(c["not_after"]) > Y2030)
all_ptr = {c["sha256"]: c for p in r["pointers"] for c in p["signers"]}
out["all_pointer_signers_unique"] = len(all_ptr)
out["all_pointers"] = len(r["pointers"])

lists = {k: v for k, v in r["lists"].items() if k != "LOTL"}
out["list_signers"] = {k: {"key": v["signer"]["key"], "sig": v["sig_method"].split("#")[-1], "not_after": v["signer"]["not_after"][:10],
                           "interval": v["interval_days"]} for k, v in sorted(lists.items())}
out["list_signers_after_2030"] = sorted(k for k, v in lists.items() if dt.datetime.fromisoformat(v["signer"]["not_after"]) > Y2030)
out["list_signers_expire_before_2028"] = sorted(k for k, v in lists.items() if v["signer"]["not_after"][:4] <= "2027")
out["list_versions"] = dict(collections.Counter(v["version"] for v in lists.values()))

svc = r["services"]
out["tsps_with_granted"] = len({(s["territory"], s["tsp"]) for s in svc if s["status"] == "granted"})
out["tsps_all"] = len({(s["territory"], s["tsp"]) for s in svc})
out["granted_services"] = sum(1 for s in svc if s["status"] == "granted")

tls = [t for t in r["transport"] if t.get("file")]
out["tls_connections"] = sum(1 for t in tls if t.get("tls"))
out["tls_hosts"] = sorted({t["tls"]["host"] for t in tls if t.get("tls")})
out["tls_hosts_n"] = len(out["tls_hosts"])
out["tls_by_host"] = {t["tls"]["host"]: {"key": t["tls"]["key"], "version": t["tls"]["version"], "not_after": (t["tls"].get("not_after") or "")[:10]} for t in tls if t.get("tls")}
out["tls_host_keys"] = dict(collections.Counter(v["key"] for v in out["tls_by_host"].values()))
out["tls_host_versions"] = dict(collections.Counter(v["version"] for v in out["tls_by_host"].values()))
out["plain_http"] = [t["url"] for t in tls if t["scheme"] == "http"]
out["no_tls_record"] = [t["file"] for t in tls if not t.get("tls") and t["scheme"] == "https"]
print(json.dumps(out, indent=1))

# national lists only: the UK list in the LOTL is signed by the Commission with the LOTL keys and lists no granted service
nat = {k: v for k, v in lists.items() if k != "UK"}
o2 = {}
o2["national_lists_retrieved"] = len(nat)
o2["national_sig_methods"] = dict(collections.Counter(v["sig_method"].split("#")[-1] for v in nat.values()))
o2["national_signer_keys"] = dict(collections.Counter(v["signer"]["key"] for v in nat.values()))
o2["national_signer_expiry_years"] = dict(sorted(collections.Counter(v["signer"]["not_after"][:4] for v in nat.values()).items()))
ptr_nat = [p for p in xml_ptr if p["territory"] != "UK"]
un = {c["sha256"]: c for p in ptr_nat for c in p["signers"]}
o2["national_pointers_incl_unretrieved"] = sorted(p["territory"] for p in ptr_nat)
o2["national_pointer_signers"] = len(un)
o2["national_pointer_signer_families"] = dict(collections.Counter(c["key"].split("-")[0] for c in un.values()))
o2["national_pointer_signers_valid"] = sum(1 for c in un.values() if dt.datetime.fromisoformat(c["not_before"]) <= T <= dt.datetime.fromisoformat(c["not_after"]))
o2["national_pointer_signers_after_2030"] = sum(1 for c in un.values() if dt.datetime.fromisoformat(c["not_after"]) > Y2030)
# the certificates that the LOTL names for each retrieved national list, any of which may sign it (TS 119 612, 5.3.13)
ptr_ret = [p for p in ptr_nat if p["territory"] in nat]
un_ret = {c["sha256"]: c for p in ptr_ret for c in p["signers"]}
o2["retrieved_lists_named_signers"] = len(un_ret)
o2["retrieved_lists_named_signers_valid"] = sum(1 for c in un_ret.values() if dt.datetime.fromisoformat(c["not_before"]) <= T <= dt.datetime.fromisoformat(c["not_after"]))
o2["retrieved_lists_named_signers_after_2030"] = sum(1 for c in un_ret.values() if dt.datetime.fromisoformat(c["not_after"]) > Y2030)
o2["retrieved_lists_named_signers_per_list_min_max"] = [min(len(p["signers"]) for p in ptr_ret), max(len(p["signers"]) for p in ptr_ret)]
o2["retrieved_lists_with_a_named_signer_after_2030"] = sorted(p["territory"] for p in ptr_ret if any(dt.datetime.fromisoformat(c["not_after"]) > Y2030 for c in p["signers"]))
o2["uk_services_granted"] = sum(1 for s in svc if s["territory"] == "UK" and s["status"] == "granted")
print(json.dumps(o2, indent=1))

o3 = {}
nsvc = [s for s in svc if s["territory"] != "UK"]
o3["national_services"] = len(nsvc)
o3["national_tsps"] = len({(s["territory"], s["tsp"]) for s in nsvc})
o3["national_granted"] = sum(1 for s in nsvc if s["status"] == "granted")
o3["national_tsps_with_granted"] = len({(s["territory"], s["tsp"]) for s in nsvc if s["status"] == "granted"})
o3["national_status"] = dict(collections.Counter(s["status"] for s in nsvc))
ntls = [t for t in tls if t["file"] not in ("eu-lotl.xml", "UK.xml")]
o3["national_downloads"] = len(ntls)
o3["national_https_with_tls_record"] = sum(1 for t in ntls if t.get("tls"))
o3["national_tls_keys"] = dict(collections.Counter(t["tls"]["key"] for t in ntls if t.get("tls")))
o3["national_tls_versions"] = dict(collections.Counter(t["tls"]["version"] for t in ntls if t.get("tls")))
o3["national_tls_hosts"] = len({t["tls"]["host"] for t in ntls if t.get("tls")})
o3["lotl_tls"] = [t["tls"] for t in tls if t["file"] == "eu-lotl.xml"]
eaa = [s for s in nsvc if "/EAA" in (s["type_uri"] or "")]
o3["eaa"] = [{"territory": s["territory"], "type": s["type"], "status": s["status"], "key": [c.get("key") for c in s["certs"]]} for s in eaa]
print(json.dumps(o3, indent=1))
