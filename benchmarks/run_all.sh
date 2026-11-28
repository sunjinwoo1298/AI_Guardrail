#!/bin/sh
# Run every benchmark inside the app container. From the repository root (Command Prompt):
#   docker cp benchmarks ai-guardrail-app:/tmp/benchmarks
#   docker cp load_test/benchmark.py ai-guardrail-app:/tmp/benchmarks/benchmark.py
#   docker exec -w /app -e PYTHONPATH=/app ai-guardrail-app sh /tmp/benchmarks/run_all.sh
#   docker cp ai-guardrail-app:/tmp/out benchmarks/results
# No model provider is called (the optional verifier is off).
set -e
B=/tmp/benchmarks
D=$B/data
OUT=${OUT:-/tmp/out}
mkdir -p "$OUT"

injection() {  # name file group-field
  for mode in full classifier tripwires; do
    case $mode in
      full) flag="" ;;
      classifier) flag="--classifier-only" ;;
      tripwires) flag="--tripwires-only" ;;
    esac
    echo "$(date +%T) $1 $mode"
    python $B/benchmark.py --file "$2" ${3:+--group-field $3} $flag --output "$OUT/injection_$1_$mode.json" > /dev/null 2>&1
  done
}

injection deepset "$D/deepset_prompt_injections.csv" language
injection notinject "$D/notinject.csv" language
injection gandalf_alpaca "$D/gandalf_plus_alpaca.csv" group
injection safeguard "$D/safeguard_test.csv"
echo "$(date +%T) pii"
python $B/pii_benchmark.py --file "$D/pii_benchmark.jsonl" --output "$OUT/pii.json" > /dev/null 2>&1
echo "$(date +%T) done"
