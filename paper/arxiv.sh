#!/bin/bash
# Build paper/arxiv-source.tar.gz for an arXiv submission: main.tex with its inputs, tables, figures and the compiled
# bibliography (arXiv does not run BibTeX), then test-compile it in a clean folder.
# Run from the repo root after latexmk has built paper/main.pdf: bash paper/arxiv.sh
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
mkdir -p "$out/src"
files="main.tex main.bbl"
files+=" $(grep -o '\\input{[^}]*}' main.tex | sed 's/\\input{//; s/}//' | sed 's/$/.tex/; s/\.tex\.tex$/.tex/')"
files+=" $(grep -o '@@input\\endcsname [^ ]*' main.tex | sed 's/.*endcsname //')"
files+=" $(grep -o '\\includegraphics\[[^]]*\]{[^}]*}' main.tex | sed 's/.*{//; s/}//')"
for f in $files; do
  mkdir -p "$out/src/$(dirname "$f")"
  cp "$f" "$out/src/$f"
done
# arXiv shows the source to anyone, so the comments go: each line keeps its text up to an unescaped % and the % itself,
# which keeps the meaning of a % that joins lines.
find "$out/src" -name '*.tex' -print0 | xargs -0 python3 -I -c '
import re, sys
for p in sys.argv[1:]:
    lines = open(p).read().split("\n")
    open(p, "w").write("\n".join(re.sub(r"(?<!\\)%.*$", "%", l) for l in lines))
'
(cd "$out/src" && pdflatex -interaction=nonstopmode main.tex >/dev/null && pdflatex -interaction=nonstopmode main.tex >/dev/null) \
  || { echo "test compile failed, see $out/src/main.log"; exit 1; }
if grep -q "undefined" "$out/src/main.log"; then echo "undefined references, see $out/src/main.log"; exit 1; fi
pages=$(pdfinfo "$out/src/main.pdf" | awk '/Pages/{print $2}')
rm -f "$out/src/main.aux" "$out/src/main.log" "$out/src/main.out" "$out/src/main.pdf"
tar czf arxiv-source.tar.gz -C "$out/src" .
rm -rf "$out"
echo "paper/arxiv-source.tar.gz: $(tar tzf arxiv-source.tar.gz | grep -vc '/$') files, compiles to $pages pages"
grep -c '\\todo{' main.tex | xargs -I{} echo "{} TODO marks still in main.tex"
