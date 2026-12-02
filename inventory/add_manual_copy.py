#!/usr/bin/env python3
"""Add to a snapshot a list that the inventory script could not download itself.

Usage: add_manual_copy.py <file> <snapshot_dir> <territory> <url> <how>
Copies <file> to <snapshot_dir>/<territory>.xml and records it in manifest.json with its size, SHA-256 and a note
<how> on the client that retrieved it. A failed direct download of the same list is kept in the manifest under
"file_direct_403". No TLS record exists for such a copy.
"""
import hashlib
import json
import os
import shutil
import sys

src, snap, terr, url, how = sys.argv[1:6]
body = open(src, "rb").read()
assert body.lstrip().startswith(b"<?xml") and b"</TrustServiceStatusList>" in body[-200:]
shutil.copyfile(src, os.path.join(snap, terr + ".xml"))
mp = os.path.join(snap, "manifest.json")
m = json.load(open(mp, encoding="utf-8"))
for it in m["items"]:
    if it.get("file") == terr + ".xml":
        it["file_direct_403"] = it.pop("file")
m["items"].append({"url": url, "status": 200, "territory": terr, "file": terr + ".xml", "bytes": len(body),
                   "sha256": hashlib.sha256(body).hexdigest(), "tls": None, "hops": [], "via": how})
json.dump(m, open(mp, "w", encoding="utf-8"), indent=1)
print("ok", len(body))
