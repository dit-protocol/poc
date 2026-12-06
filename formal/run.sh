#!/bin/sh
# Re-run the symbolic analysis. Requires ProVerif (tested with 2.05):
#   opam install proverif
set -e
cd "$(dirname "$0")"
for f in dit_exporter dit_nobinding; do
  echo "== $f.pv"
  proverif "$f.pv" | grep -E '^Query|^Verification summary'
done
