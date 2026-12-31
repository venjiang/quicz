#!/bin/bash
set -euo pipefail
result=${1:?Expected the probe output directory}

if [[ ! -d "$result/baseline" ]]; then
    mkdir "$result/baseline"
    git --no-lazy-fetch archive 7beeffa2728b77165be7f99ec3a33a79ec57ab89 | tar -xf - -C "$result/baseline"
fi

# The pinned baseline predates the Zig 0.17 migration.
mkdir -p "$result/baseline-bin/bin"
"${ZIG_016:-zig-0.16.0}" build-exe -lc --dep quicz -Mroot=examples/mons_nat_mvp.zig \
    -Mquicz="$result/baseline/src/lib.zig" -femit-bin="$result/baseline-bin/bin/mons-nat-mvp" \
    >"$result/build-baseline.log" 2>&1
"${ZIG:-zig}" build build-mons-nat-mvp --prefix "$result/probe-bin" >"$result/build-probe.log" 2>&1
