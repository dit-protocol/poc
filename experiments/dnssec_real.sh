#!/bin/bash
# Collect and verify DNSSEC chain proofs for real domains (needs Internet
# access; the result depends on the date, the Tranco list and the resolver).
#   experiments/dnssec_real.sh [TOP] [SAMPLE]
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT"
TOP=${1:-5000}; SAMPLE=${2:-15000}
mkdir -p results/dnssec
curl -sS -o results/dnssec/root-anchors.xml https://data.iana.org/root-anchors/root-anchors.xml
curl -sS -L -o /tmp/tranco.zip https://tranco-list.eu/top-1m.csv.zip
ID=$(curl -sS https://tranco-list.eu/top-1m-id)
unzip -p /tmp/tranco.zip > /tmp/top-1m.csv
go run ./cmd/dnsreal -anchors results/dnssec/root-anchors.xml -tranco /tmp/top-1m.csv -tranco-id "$ID" \
  -top "$TOP" -sample "$SAMPLE" -out results/dnssec/dnssec_real.json -proofs results/dnssec/dnssec_real_proofs.bin.gz
