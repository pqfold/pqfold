#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RESULT_FILE="$SCRIPT_DIR/PROVERIF_RESULTS.txt"
FILES=(
  01a_init_auth.pv
  01b_init_pfs.pv
  01c_duplex_fold_pcs.pv
  02a_hybrid_break_ecc.pv
  02b_hybrid_break_lattice.pv
  02c_hybrid_deep_hqc.pv
  03a_fork_nondos.pv
  03b_fork_vm_clone.pv
  04_authenticated_roaming.pv
)
REACH_COUNTS=(3 2 2 3 3 2 2 1 3)
SECURITY_COUNTS=(3 2 2 5 5 2 1 1 5)
PROVERIF_TIMEOUT_SECONDS="${PROVERIF_TIMEOUT_SECONDS:-60}"

if ! command -v proverif >/dev/null 2>&1; then
  echo "ProVerif 2.05 is required." >&2
  exit 2
fi

cd "$SCRIPT_DIR"
help_output="$(proverif -help 2>&1 || true)"
version="$(printf '%s\n' "$help_output" | awk '/^Proverif / { print; exit }')"
if [[ "$version" != "Proverif 2.05."* ]]; then
  echo "Expected ProVerif 2.05; detected: ${version:-unknown}" >&2
  exit 2
fi

input_tmp="$(mktemp --suffix=.pv)"
output_tmp="$(mktemp)"
table_tmp="$(mktemp)"
trap 'rm -f "$input_tmp" "$output_tmp" "$table_tmp"' EXIT

total_reach=0
total_security=0
passed_reach=0
passed_security=0
total_unproved=0
overall_status=0
SECONDS=0
printf 'PQ-Fold v2 formal verification\n' > "$RESULT_FILE"
printf 'ProVerif: %s\n' "$version" >> "$RESULT_FILE"
printf 'Per-model timeout: %s seconds\n' "$PROVERIF_TIMEOUT_SECONDS" >> "$RESULT_FILE"
printf 'Model: ideal symbolic primitives; encoding lengths and implementation side channels are abstracted.\n' >> "$RESULT_FILE"
printf '02c assumption: identity signatures remain uncompromised; exposed material is RKprev and X25519/ML-KEM ephemeral input.\n' >> "$RESULT_FILE"
printf 'Roaming: source address is outside AEAD AAD; challenge delivery is restricted to the honest destination. Timing and amplification are not modelled.\n\n' >> "$RESULT_FILE"
printf '| Model | Reachability | Security | Verdict |\n' > "$table_tmp"
printf '|---|---:|---:|---|\n' >> "$table_tmp"

for i in "${!FILES[@]}"; do
  model="${FILES[$i]}"
  expected_reach="${REACH_COUNTS[$i]}"
  expected_security="${SECURITY_COUNTS[$i]}"
  expected_total=$((expected_reach + expected_security))
  model_start=$SECONDS
  printf '===== %s =====\n' "$model" | tee -a "$RESULT_FILE"
  cat pqfold_v2_core.pvl "$model" > "$input_tmp"

  model_status=0
  if timeout "${PROVERIF_TIMEOUT_SECONDS}s" proverif "$input_tmp" >"$output_tmp" 2>&1; then
    :
  else
    run_status=$?
    model_status=1
    printf 'ProVerif terminated with exit %s.\n' "$run_status" | tee -a "$RESULT_FILE"
  fi
  sed -E 's/[[:blank:]]+$//' "$output_tmp" | tee -a "$RESULT_FILE"

  if grep -qi 'cannot be proved' "$output_tmp"; then
    echo "Unproved query in $model" | tee -a "$RESULT_FILE" >&2
    model_status=1
  fi
  unproved_count="$(grep -ci '^RESULT .*cannot be proved' "$output_tmp" || true)"
  total_unproved=$((total_unproved + unproved_count))

  stats="$(awk -v reach="$expected_reach" -v total="$expected_total" '
      /^RESULT / {
        n++
        if (n <= reach) {
          if ($0 !~ /^RESULT not (event|attacker)\(.*\) is false[.]?$/) {
            print "Reachability query did not report reachable: " $0 > "/dev/stderr"
            bad = 1
          } else reach_ok++
        } else if ($0 !~ / is true[.]?$/) {
          print "Security query did not return true: " $0 > "/dev/stderr"
          bad = 1
        } else security_ok++
      }
      END {
        if (n != total) {
          printf "Expected %d RESULT lines; got %d\n", total, n + 0 > "/dev/stderr"
          bad = 1
        }
        printf "%d %d %d\n", n, reach_ok, security_ok
        exit bad
      }
    ' "$output_tmp" 2>>"$RESULT_FILE")" || model_status=1
  read -r result_count reach_ok security_ok <<< "$stats"
  result_count="${result_count:-0}"
  reach_ok="${reach_ok:-0}"
  security_ok="${security_ok:-0}"

  if [[ "$model_status" -eq 0 ]]; then
    model_verdict=PASS
  else
    model_verdict=FAIL
    overall_status=1
  fi
  printf '| %s | %s/%s | %s/%s | %s |\n' \
    "$model" "$reach_ok" "$expected_reach" \
    "$security_ok" "$expected_security" "$model_verdict" >> "$table_tmp"
  total_reach=$((total_reach + expected_reach))
  total_security=$((total_security + expected_security))
  passed_reach=$((passed_reach + reach_ok))
  passed_security=$((passed_security + security_ok))
  printf 'MODEL_TIME_SECONDS: %s\n\n' "$((SECONDS - model_start))" | tee -a "$RESULT_FILE"
done

cat "$table_tmp" | tee -a "$RESULT_FILE"
printf '\nTOTAL: reachability %d/%d; security %d/%d; unproved=%d; elapsed_seconds=%d; runner_exit=%d.\n' \
  "$passed_reach" "$total_reach" "$passed_security" "$total_security" \
  "$total_unproved" "$SECONDS" "$overall_status" | tee -a "$RESULT_FILE"
exit "$overall_status"
