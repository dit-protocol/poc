#!/bin/bash
# Run every experiment reported in the paper, one after another (they would
# otherwise compete for the same cores), writing into results/.
#
#   sudo experiments/run_all.sh            (needs root: network namespaces, TUN)
#
# Requirements: Go (see go.mod), Python 3 with `cryptography` and `pyOpenSSL`
# (for the OpenSSL measurements; set PY to that interpreter), iproute2, curl.
# The real-DNSSEC collection needs Internet access and is run separately by
# experiments/dnssec_real.sh, because its result depends on the date.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
export BIN=${BIN:-$ROOT/bin}
export PY=${PY:-python3}
FROM=${FROM:-1}   # FROM=3 resumes at step 3, keeping earlier results
mkdir -p "$BIN" results
for c in ditbench ditnet ditwitness ditlog ditload ditverify dnsreal; do go build -o "$BIN/$c" ./cmd/$c; done
[ "$FROM" -gt 1 ] || date -u +%FT%TZ > results/started
if [ "$FROM" -le 1 ]; then
echo "== 1/5 local benchmarks (primitives, map proofs, witness re-execution, Go TLS bytes and CPU)"
"$BIN"/ditbench all -out results/bench > results/bench.log 2>&1
fi
if [ "$FROM" -le 2 ]; then
echo "== 2/5 OpenSSL: handshake bytes and server CPU per handshake"
mkdir -p results/openssl
rm -rf results/openssl/ox
"$BIN"/ditbench serve -map 1048576 -trust results/openssl/trust-go.json -export results/openssl/ox < /dev/null > results/openssl/export.log 2>&1
for c in ecdsa mldsa44 mldsa65 ditc; do
  $PY -I experiments/ossl.py bytes --dir results/openssl/ox --config $c --reps 50 --ditverify "$BIN"/ditverify
done > results/openssl/bytes.jsonl
for c in ecdsa mldsa44 mldsa65 ditc; do
  $PY -I experiments/ossl.py cpu --dir results/openssl/ox --config $c --seconds 10 --warmup 3 --workers 3 --ditverify "$BIN"/ditverify
done > results/openssl/cpu.jsonl
cp results/openssl/ox/ditc-carriage.json results/openssl/
fi
if [ "$FROM" -le 3 ]; then
echo "== 3/5 handshakes under emulated round-trip time and loss"
experiments/handshake_net.sh results/net 200 4 > results/net.log 2>&1
fi
if [ "$FROM" -le 4 ]; then
echo "== 4/5 distributed witnesses: batch size x loss"
for PER in 10 100 1000; do
  case $PER in 10) IV=3s;; 100) IV=4s;; 1000) IV=12s;; esac
  for LOSS in 0 0.01 0.05; do
    experiments/witnessnet.sh results/witnessnet/per${PER}_loss${LOSS} $PER 12 $LOSS $IV normal > /dev/null 2>&1
  done
done
fi
if [ "$FROM" -le 5 ]; then
echo "== 5/5 distributed witnesses: faults"
for SC in down2 down3 crash fork; do
  experiments/witnessnet.sh results/witnessnet/fault_$SC 100 16 0 4s $SC > /dev/null 2>&1
done
fi
# Keys and witness state files are not results.
find results/witnessnet -name '*.key' -o -name '*.state' -o -name '*.sock' | xargs rm -f
rm -rf results/openssl/ox/*-key.pem results/net/ox/*-key.pem
date -u +%FT%TZ > results/finished
echo "== analysis"
$PY -I experiments/analyze.py results paper/generated
echo "all experiments done"
