#!/bin/sh
# Build the Scientific Reports manuscript and its Supplementary Information.
# Numbers come from generated/ (experiments/analyze.py). The two documents reference each other (xr-hyper), so each is compiled
# twice; references are written by tools/nature_bib.py into *-refs.tex.
set -e
cd "$(dirname "$0")"
python3 tools/build_si.py >/dev/null
[ -f main-refs.tex ] || printf '\\begin{thebibliography}{0}\\end{thebibliography}\n' > main-refs.tex
run() { pdflatex -interaction=nonstopmode -halt-on-error "$1" >"$1.build.log" 2>&1 || { tail -30 "$1.build.log"; exit 1; }; }
run supplementary
run main
python3 tools/nature_bib.py main
if grep -q '\\citation' supplementary.aux; then python3 tools/nature_bib.py supplementary; fi
run supplementary
run main
run supplementary
run main
grep -h 'Warning: Reference\|Warning: Citation\|undefined' main.log supplementary.log | grep -v 'Font shape' | sort -u || true
echo "built main.pdf ($(pdfinfo main.pdf | awk '/Pages/{print $2}') pages) and supplementary.pdf ($(pdfinfo supplementary.pdf | awk '/Pages/{print $2}') pages)"
pdflatex -interaction=nonstopmode -halt-on-error response >response.build.log 2>&1 || { tail -20 response.build.log; exit 1; }
echo "built response.pdf ($(pdfinfo response.pdf | awk '/Pages/{print $2}') pages)"
