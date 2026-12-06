# Blossom v2 whitepaper source

The paper entry point is `main_v2.tex`. It includes `sections/lean_proofs_appendix.tex`, which reads the exact Lean listings from `appendix/lean/`. The source and figures started from the previously checked `blossom-source-r3.tar.gz` bundle, SHA-256 `ff3936addef29b5b058d8436df7cb66fa5db2719fbdd2210620da201335c78a3`. All 61 source files in that bundle matched its manifest before import. The updated `SOURCE.SHA256` covers the current files.

The archive signing reservation listing matches `proofs/ArchiveSigningReservation.lean` at Blossom commit `0238b9f4375c841da9bed57106053ac93aa8a32c`. Its model corresponds to the background verified-epoch archive and confirmed-only signing marker at `c9ddbb2a49bcefcfe0d8c9315f15aedb1139d276`. `PlannedRestartDrain.lean` models the drain ceiling in Blossom `3e04948b61689bbd96230ec8991842e9495c4fbd` and readiness in Eroica `6686a128a496d5946cd399c6a4aaaa2df96c055f`. Adam checked the three quorum modules and both signing models with Lean 4.28.0-rc1. The cargo-anneal listings retain the scope of the selected Rust threshold body in their existing receipt.

## Verify the source and Lean modules

Run from this directory with Lean 4.28.0-rc1 on `PATH`.

```sh
sha256sum -c SOURCE.SHA256
proof_build=$(mktemp -d)
lean -j1 -E warning -o "$proof_build/QuorumStructure.olean" appendix/lean/QuorumStructure.lean
LEAN_PATH="$proof_build" lean -j1 -E warning appendix/lean/ConsensusSafety.lean
LEAN_PATH="$proof_build" lean -j1 -E warning appendix/lean/TopologyRoundSafety.lean
lean -j1 -E warning appendix/lean/ArchiveSigningReservation.lean
lean -j1 -E warning appendix/lean/PlannedRestartDrain.lean
```

The three cargo-anneal listings are publication copies. Rechecking that selected-unit claim uses the original Anneal request, captured MIR dependency, and pinned checker from the verified artifact bundle.

## Check LaTeX in draft mode

From this directory with TeX Live 2024 on `PATH`, run the draft passes in a separate output directory. The recorder lists the eight Lean sources read by the paper.

```sh
set -e
paper_dir=$PWD
output_dir=$(mktemp -d)
compile_pass() {
    pdflatex -draftmode -halt-on-error -file-line-error -interaction=nonstopmode \
      -no-shell-escape -recorder -jobname=main_v2 -output-directory="$output_dir" \
      '\tracinglostchars=3 \input{main_v2.tex}'
}
compile_pass
(cd "$output_dir" && BIBINPUTS="$paper_dir:" bibtex main_v2)
compile_pass
compile_pass
awk '$1 == "INPUT" && $2 ~ /\.lean$/ { sub(/^\.\//, "", $2); print $2 }' \
    "$output_dir/main_v2.fls" | LC_ALL=C sort -u
test -z "$(find "$output_dir" -type f -iname '*.pdf' -print -quit)"
```
