#!/bin/sh
# Re-run the proxy's real decision on the test files, as user text and as untrusted text,
# with the code under test copied to /tmp/src (no image rebuild needed):
#   docker cp app ai-guardrail-app:/tmp/src/app
#   docker exec -w /tmp/src -e PYTHONPATH=/tmp/src ai-guardrail-app sh /tmp/benchmarks/verify_sources.sh
set -e
B=/tmp/benchmarks
D=$B/data
OUT=${OUT:-/tmp/out/after}
mkdir -p "$OUT"
run() {  # name file source [group-field]
  echo "$(date +%T) $1 $3"
  python $B/benchmark.py --file "$2" --source "$3" ${4:+--group-field $4} --output "$OUT/injection_$1_$3.json" > /dev/null 2>&1
}
run test_notinject "$D/test_notinject.csv" user language
run test_notinject "$D/test_notinject.csv" untrusted language
run test_deepset "$D/test_deepset.csv" user language
run test_deepset "$D/test_deepset.csv" untrusted language
run test_safeguard "$D/safeguard_test.csv" user
run test_safeguard "$D/safeguard_test.csv" untrusted
run test_gandalf_alpaca "$D/gandalf_plus_alpaca.csv" user group
run test_gandalf_alpaca "$D/gandalf_plus_alpaca.csv" untrusted group
echo "$(date +%T) done"
