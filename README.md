# Post-quantum inventory of the EU trusted lists

This repository holds a small tool that records which signature algorithms and keys the EU trust-list infrastructure uses and how long its certificates stay valid, together with one snapshot of the lists and the counts derived from it. It accompanies an article in preparation on the migration of this infrastructure to post-quantum signatures.

The tool downloads the EU list of trusted lists (LOTL) and every XML trusted list that it points to. It records the signature and signer of each list, the certificates that the LOTL names for each list, the certificates of every listed trust service, and the TLS server certificate of each download.

## Contents

| Path | What it is |
|---|---|
| `inventory/inventory.py` | `fetch` downloads a snapshot. `measure` parses it into one JSON file and prints a summary |
| `inventory/counts_lists.py` | List signers, certificates named in LOTL pointers, providers and services, transport |
| `inventory/counts_keys.py` | Distinct keys, certificates issued in the 12 and 24 months before the snapshot, granted services without a certificate, list growth with ML-DSA-87 |
| `inventory/size_projection.py` | Lower bound of list growth if every counted certificate gains an ML-DSA-65 counterpart, with exact DER re-encoding |
| `inventory/fig_validity.py`, `inventory/fig_renewal.py` | Expiry-year chart and renewal calendar. They print the counts behind each chart and write the chart to a PDF and a PNG |
| `inventory/counts_rsa_dates.py` | RSA keys of 1,900 to 2,999 bits against the dates of ETSI TS 119 312 V2.1.1 clause 8.4, expired certificates of granted services, service statuses |
| `inventory/project_renewals.py` | Projects the classical renewals of the anchors and the national list signers if they keep their present validity periods |
| `inventory/verify_signatures.py` | Verifies the XML signature of the LOTL and of every national list against the certificates that the LOTL names for it |
| `inventory/add_manual_copy.py` | Adds a list that another client retrieved to a snapshot and records it in the manifest |
| `data/tl-2026-12-02/` | Snapshot of 2 December 2026: the LOTL, 30 XML lists (29 national lists and the UK list) and `manifest.json` |
| `results/` | Outputs of the commands below for this snapshot |

## Counting rules

All dates are in UTC. The snapshot date T comes from the folder name, and validity is evaluated at 12:00 on that day.

- A service certificate is an `X509Certificate` in the `ServiceDigitalIdentity` of the current information of a `TSPService`. Earlier states in the service history are not counted.
- A unique certificate is identified by the SHA-256 of its DER encoding across all lists. An occurrence is one certificate in one service.
- Granted means that the current status is `.../Svcstatus/granted`. Valid at T means notBefore ≤ T ≤ notAfter.
- "After 2030" means notAfter later than 2030-12-31T23:59:59Z, and likewise for 2035.
- For the charts and per-type counts, a certificate listed by several services is assigned to CA/QC if any granted CA/QC service lists it, otherwise to TSA/QTST, otherwise to "other".
- National counts leave out the UK list, which the LOTL still points to but which lists no granted service.

A trusted list anchors trust in the public key and name of a service rather than in the validity period of its certificate. Expiry dates are therefore a proxy for how long a key remains relevant.

## Snapshot of 2 December 2026

- Downloaded on 2026-12-02 from 05:55 UTC. LOTL sequence number 398.
- Cyprus: the server did not respond (timeout), so the snapshot has no list for Cyprus.
- Estonia: the server returned 403 to the inventory script. The list was retrieved with a second HTTP client and added with the logic of `add_manual_copy.py`. The manifest records it as "bridge plain HTTP fetch".
  - The stored copy has LF line endings.
  - Converting them to CRLF gives the SHA-256 that the operator publishes at `https://sr.riik.ee/tsl/estonian-tsl.sha2` (`0b59035b9936fbbdafa2d8b47cc6b76a0fe08f00b99375e207fbd06efe3317a4`).
  - No TLS record exists for this copy. The TLS certificate of the server is recorded with the refused request.
  - Its XML signature verifies against the signer certificates that the LOTL names for Estonia (`verify_signatures.py`).
- `manifest.json` lists every download with its HTTP status, size, SHA-256, redirects and TLS server certificate.
- `inventory.py` falls back to an unverified TLS connection only if certificate verification fails, and it reports such downloads under `tls_unverified`. No download of this snapshot used it (`tls_unverified` is empty in `results/summary-2026-12-02.txt`). Independently of the transport, the XML signature of every list verifies against the certificates that the LOTL names for it (`verify_signatures.py`).

The XML files are the lists as published by the European Commission and the Member States. They are included only so that the counts can be reproduced, and they remain subject to the terms of their publishers.

## Reproducing the results

Python 3.11 and the packages in `requirements.txt`. Run Python with `-I` when it reads downloaded lists.

```sh
pip install -r requirements.txt
D=data/tl-2026-12-02; R=results
python -I inventory/inventory.py measure $D $R/inventory-2026-12-02.json > $R/summary-2026-12-02.txt
python -I inventory/counts_lists.py $R/inventory-2026-12-02.json > $R/list-counts-2026-12-02.txt
python -I inventory/size_projection.py $D $R/inventory-2026-12-02.json > $R/size-2026-12-02.json
python -I inventory/size_projection.py stats $R/size-2026-12-02.json > $R/size-stats-2026-12-02.txt
python -I inventory/counts_keys.py $D $R/inventory-2026-12-02.json > $R/key-counts-2026-12-02.json
python -I inventory/counts_rsa_dates.py $D > $R/rsa-dates-2026-12-02.txt
python -I inventory/verify_signatures.py $D > $R/signatures-2026-12-02.txt
python -I inventory/project_renewals.py $D > $R/renewals-2026-12-02.txt
mkdir -p figures
python -I inventory/fig_validity.py $R/inventory-2026-12-02.json figures/fig-validity.pdf > $R/fig-validity-counts.json
python -I inventory/fig_renewal.py $D $R/inventory-2026-12-02.json $R/summary-2026-12-02.txt $R/list-counts-2026-12-02.txt figures/fig-renewal.pdf > $R/fig-renewal-counts.json
```

With the pinned packages these commands reproduce the files in `results/` byte for byte.

A new snapshot is taken with `python -I inventory/inventory.py fetch data/tl-YYYY-MM-DD`. The script sends a generic user agent and no other identifying data.

## Size projection

`size_projection.py` assumes that every unique valid certificate of a granted service gains a counterpart with the same content but an ML-DSA-65 public key (1,952 bytes) and signature (3,309 bytes), the sizes in RFC 9964.

- The SubjectPublicKeyInfo, both signature AlgorithmIdentifiers and the signature value are replaced, and the DER lengths are recomputed.
- The added certificate is counted in base64, as it appears in the XML.
- The XML of the new service entry around it is not counted, so the result is a lower bound.

`counts_keys.py` repeats the projection for ML-DSA-87 (2,592 and 4,627 bytes).

## Licence

The code in `inventory/` is under the MIT licence (`LICENSE`). The lists in `data/`, and the data that `results/` extracts from them, remain subject to the terms of their publishers.
