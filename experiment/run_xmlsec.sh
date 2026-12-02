#!/bin/sh
# Verify the re-signed lists with xmlsec1. Usage: sh run_xmlsec.sh <output dir of resign_lists.py> [xmlsec1 binary]
# The main signature is verified against the certificate of its algorithm, the countersignature of a hybrid list
# against the ML-DSA-65 certificate and that of counter-control against the ECDSA certificate. Prints one line per
# check with the exit status of xmlsec1 (0 means valid).
O=$1
X=${2:-xmlsec1}
IDS="--id-attr:Id http://www.w3.org/2000/09/xmldsig#:Signature --id-attr:Id http://www.w3.org/2000/09/xmldsig#:SignatureValue --id-attr:Id http://uri.etsi.org/01903/v1.3.2#:SignedProperties"
$X --version
for v in classical pq pq-xmlsec-uri hybrid hybrid-xmlsec-uri counter-control stripped tampered; do
  case "$v" in pq*) c=ml-dsa-65 ;; *) c=ecdsa-p256 ;; esac
  for f in "$O/$v"/*.xml; do
    msg=$($X --verify $IDS --node-id sig --trusted-pem "$O/certs/$c.pem" "$f" 2>&1); rc=$?
    echo "$v	main	$(basename "$f")	$rc	$(echo "$msg" | grep -i -m1 'status')"
    if [ "$v" = counter-control ]; then cc=ecdsa-p256; else cc=ml-dsa-65; fi
    case "$v" in hybrid*|counter-control)
      msg=$($X --verify $IDS --node-id csig --trusted-pem "$O/certs/$cc.pem" "$f" 2>&1); rc=$?
      echo "$v	counter	$(basename "$f")	$rc	$(echo "$msg" | grep -i -m1 'status')" ;;
    esac
  done
done
