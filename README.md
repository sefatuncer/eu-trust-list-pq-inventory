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
| `experiment/` | Post-quantum signing experiment: re-signs the lists with test keys and checks them with three verifiers, xmlsec1 in two builds, and with the trusted-list job of DSS (see below) |
| `data/tl-2026-12-02/` | Snapshot of 2 December 2026: the LOTL, 30 XML lists (29 national lists and the UK list) and `manifest.json` |
| `data/lotl-399/` | The next version of the LOTL, retrieved later on 2 December 2026, with `manifest.json` |
| `inventory/compare_lotl.py` | Signer certificates that two LOTL versions name for the retrieved national lists |
| `results/` | Outputs of the commands below for this snapshot. `results/pq-signing-2026-12-02/` holds the outputs of the experiment |

## Counting rules

All dates are in UTC. The snapshot date T comes from the folder name, and validity is evaluated at 12:00 on that day.

- A service certificate is an `X509Certificate` in the `ServiceDigitalIdentity` of the current information of a `TSPService`. Earlier states in the service history are not counted.
- A unique certificate is identified by the SHA-256 of its DER encoding across all lists. An occurrence is one certificate in one service.
- Granted means that the current status is `.../Svcstatus/granted`. Valid at T means notBefore ≤ T ≤ notAfter.
- "After 2030" means notAfter later than 2030-12-31T23:59:59Z, and likewise for 2035.
- For the charts and per-type counts, a certificate listed by several services is assigned to CA/QC if any granted CA/QC service lists it, otherwise to TSA/QTST, otherwise to "other".
- National counts leave out the UK list, which the LOTL still points to but which lists no granted service.
- Counted per occurrence instead, the granted services list 1,899 valid certificates, and counted per distinct public key 1,710 (`results/summary-2026-12-02.txt`, `results/key-counts-2026-12-02.json`), against 1,757 unique certificates. Inventories of the same lists can differ through these rules alone.
- List signers are the certificates that signed the retrieved lists. The LOTL names two to eight certificates for each of these lists, any of which may sign it: 99 in all, 73 valid at T and 10 after 2030, all of the latter for EL, IT, LT and SK, the four lists whose current signer is valid after 2030 (`results/list-counts-2026-12-02.txt`, block 2).

Trust in a listed service rests on its public key and name, not on how long its certificate is valid (TS 119 612). Expiry dates are therefore a proxy for how long a key remains relevant.

## Snapshot of 2 December 2026

- Downloaded on 2026-12-02 from 05:55 UTC. LOTL sequence number 398.
- LOTL 399, issued 2026-12-01T15:50:51Z, was retrieved at 19:56 UTC the same day (`data/lotl-399/`). It adds one RSA-3072 signer certificate for Denmark and two ECDSA P-384 certificates for Estonia, valid until 2031 and 2032, and removes one for Lithuania. The certificates named for the 29 retrieved lists that stay valid after 2030 thus grow from 10 in four lists to 12 in five (`results/lotl-398-399.json`). All other counts use LOTL 398.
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
python -I inventory/compare_lotl.py $D data/lotl-399/eu-lotl.xml > $R/lotl-398-399.json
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

## Post-quantum signing experiment

The experiment asks how today's verifiers treat a trusted list that carries an ML-DSA signature. The private keys of the scheme operators are not available, so `experiment/resign_lists.py` replaces the enveloped XAdES signature of the LOTL and of the 29 national lists with test signatures and leaves the content of the lists unchanged. The test certificates are self-signed and every verifier trusts them directly, as a relying party trusts the signer certificates that the LOTL names. Their subject names do not follow the naming rule of TS 119 612 clause 5.7.1, which none of the verifiers checks. Each list is written in eight variants.

| Variant | Signature |
|---|---|
| `classical` | XAdES baseline B-B, ECDSA P-256 with SHA-256 |
| `pq` | the same construction with ML-DSA-65 under `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65`, the URI of draft-eastlake-rfc9231bis-xmlsec-uris-11 |
| `pq-xmlsec-uri` | ML-DSA-65 under `http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#ml-dsa-65`, the URI of the released xmlsec1 1.3.13 |
| `hybrid` | the classical signature with an ML-DSA-65 XAdES countersignature (draft URI) in its unsigned properties |
| `hybrid-xmlsec-uri` | the same with the xmlsec1 URI |
| `counter-control` | the classical signature with an ECDSA P-256 countersignature |
| `stripped` | the hybrid with the countersignature removed |
| `tampered` | the classical variant with its sequence number changed after signing, a negative control |

Two compact JAdES signatures over a small JSON payload, ES256 and ML-DSA-65 (RFC 9964), test the JSON side. `verify_signxml.py` checks both independently with the cryptography package.

The verifiers are signxml 5.3.1 (Python), xmlsec1 1.3.13 against OpenSSL 3.5.9 in its default build and with `--enable-ml-dsa`, and DSS 6.5.1 (Java 21, Santuario 3.0.6, Bouncy Castle 1.86) with its default validation policy. signxml and xmlsec1 are libraries for XML signatures. They verify the signature that they are pointed to and ignore the unsigned XAdES properties, where a countersignature lies, by design. DSS validates every signature that it finds. `ValidateTLJob` also loads the lists through `TLValidationJob`, the component of DSS that builds a trust store from trusted lists, once with its default synchronization strategy and once with `ExpirationAndSignatureCheckStrategy`, which keeps only lists whose signature is valid. `experiment/Dockerfile` builds xmlsec1 from the release tarball, whose SHA-256 it pins, and DSS from Maven Central. The containers run without network access. Each cell counts the lists, out of 30, whose signature the verifier accepts (`results/pq-signing-2026-12-02/summary.txt`).

| Verifier | classical | pq | pq-xmlsec-uri | hybrid | hybrid-xmlsec-uri | counter-control | stripped | tampered |
|---|---|---|---|---|---|---|---|---|
| signxml 5.3.1 | 30 | 0 | 0 | 30 | 30 | 30 | 30 | 0 |
| xmlsec1 1.3.13, default | 30 | 0 | 0 | 30 (countersignature 0) | 30 (countersignature 0) | 30 (30) | 30 | 0 |
| xmlsec1 1.3.13, `--enable-ml-dsa` | 30 | 0 | 30 | 30 (countersignature 0) | 30 (countersignature 30) | 30 (30) | 30 | 0 |
| DSS 6.5.1 | 30 | 0 | 0 | 0 | 0 | 30 (30) | 30 | 0 |
| DSS 6.5.1 `TLValidationJob`, signature valid | 30 | | | 0 | | 0 | 30 | 0 |
| the same, national lists loaded with the default strategy (of 29) | 29 | | | 29 | | 29 | 29 | 29 |
| the same, national lists loaded with `ExpirationAndSignatureCheckStrategy` (of 29) | 29 | | | 0 | | 0 | 29 | 0 |

- signxml reports an unrecognized signature method for both ML-DSA URIs. xmlsec1 1.3.13 implements ML-DSA only in its experimental build and only under its own URI. Under that URI it verifies all ML-DSA signatures and countersignatures, which cross-checks the construction.
- DSS stops with an error for every list that contains an ML-DSA signature (`The requested algorithm ... does not exist`), including the hybrid lists, whose classical signature it accepts when the countersignature is classical (`counter-control`). It also fails to load the ML-DSA test certificate, which Bouncy Castle and the JDK parse. It reports the ML-DSA JAdES signature as INDETERMINATE, NO_SIGNING_CERTIFICATE_FOUND, and the ES256 one as TOTAL_PASSED.
- signxml and xmlsec1 verify the first signature in the document and do not look at the countersignature unless asked to, so removing it (`stripped`) changes nothing for them.
- `TLValidationJob` requires a list to hold exactly one signature (`TLValidatorTask`) and fails for every countersigned list, `Number of signatures must be equal to 1 (currently : 2)` for `counter-control` and the algorithm error for `hybrid`. With its default strategy it still loads the services of every list, including the `tampered` ones. With `ExpirationAndSignatureCheckStrategy` it drops the lists whose signature fails. The LOTL is loaded without following its pointers, and its own signature behaves like those of the national lists.
- Every verifier rejects all 30 `tampered` lists. The cryptography package verifies both JAdES signatures, so DSS fails on the ML-DSA one for lack of support, not because of the token.
- xmlsec1 1.3.13 is the latest release (26 October 2026). Its development branch adopted the URIs of the draft on 29 October 2026 (commit 74e9c1d), so a later release may verify the `pq` variant.
- All variants are valid against the schema of ETSI TS 119 612 V2.4.1 with the XAdES schema loaded. A second `ds:Signature` element, as two parallel signatures would need, is not, because the schema admits one signature per list. An undeclared element inside the countersignature is reported as an error, which shows that the XAdES content is validated.
- An ML-DSA-65 signature makes a list 11,149 bytes larger than an ECDSA P-256 one. The hybrid adds 13,754 bytes, between 0.21% and 20.69% of a list.

```sh
O=<new empty directory>; S=<directory with the four schemas named in check_schema.py>
python -I experiment/resign_lists.py data/tl-2026-12-02 $O > $O/resign.txt
python -I experiment/verify_signxml.py $O > $O/signxml.txt
python -I experiment/check_schema.py $S $O data/tl-2026-12-02 > $O/schema.txt
docker build -t pqtl-verifiers experiment
docker run --rm --network none -v "$O:/work:ro" -v "$PWD/experiment:/exp:ro" pqtl-verifiers sh /exp/run_xmlsec.sh /work > $O/xmlsec-default.txt
docker run --rm --network none -v "$O:/work:ro" -v "$PWD/experiment:/exp:ro" pqtl-verifiers sh -c "LD_LIBRARY_PATH=/opt/xmlsec1-ml-dsa/lib sh /exp/run_xmlsec.sh /work /opt/xmlsec1-ml-dsa/bin/xmlsec1" > $O/xmlsec-ml-dsa.txt
docker run --rm --network none -v "$O:/work:ro" pqtl-verifiers sh -c 'cd /work && java -cp "/opt/dss/target/classes:/opt/dss/target/lib/*" ValidateLists /work/certs classical/*.xml pq/*.xml pq-xmlsec-uri/*.xml hybrid/*.xml hybrid-xmlsec-uri/*.xml counter-control/*.xml stripped/*.xml tampered/*.xml jades/*.jws' > $O/dss.txt
for st in default strict; do docker run --rm --network none -v "$O:/work:ro" pqtl-verifiers sh -c "cd /work && java -cp '/opt/dss/target/classes:/opt/dss/target/lib/*' ValidateTLJob /work/certs/ecdsa-p256.pem $st classical counter-control hybrid stripped tampered" > $O/dss-tl-$st.txt; done
python -I experiment/summarize.py $O
```

The keys and the signing time are new in every run, so the signed files differ from run to run while the outcomes and sizes repeat. The signed lists are not stored in this repository.

## Licence

The code in `inventory/` and `experiment/` is under the MIT licence (`LICENSE`). The lists in `data/`, and the data that `results/` extracts from them, remain subject to the terms of their publishers.
