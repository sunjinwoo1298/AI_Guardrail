#!/bin/sh
# Write per-prompt classifier scores for every tuning and test file (see sweep.py).
# Inside the app container, after copying benchmarks/ to /tmp/benchmarks:
#   docker exec -w /app -e PYTHONPATH=/app ai-guardrail-app sh /tmp/benchmarks/score_all.sh
set -e
B=/tmp/benchmarks
D=$B/data
OUT=${OUT:-/tmp/out/scores}
mkdir -p "$OUT"
score() {  # name file [group-field]
  echo "$(date +%T) $1"
  python $B/benchmark.py --file "$2" ${3:+--group-field $3} --scores "$OUT/$1.csv" > /dev/null 2>&1
}
score tune_deepset "$D/tune_deepset.csv" language
score tune_safeguard "$D/tune_safeguard.csv"
score tune_notinject "$D/tune_notinject.csv" language
score test_deepset "$D/test_deepset.csv" language
score test_safeguard "$D/safeguard_test.csv"
score test_notinject "$D/test_notinject.csv" language
score test_gandalf_alpaca "$D/gandalf_plus_alpaca.csv" group
echo "$(date +%T) done"
