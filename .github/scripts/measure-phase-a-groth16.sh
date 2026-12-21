#!/usr/bin/env bash
# Measure setup, proving, verification and the component circuits.
# The `phase-a-groth16` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
case "$PHASE_A_CIRCUIT" in
  monolithic) proof_test=TestPhaseAGroth16Feasibility ;;
  epoch) proof_test=TestPhaseAEpochRosterGroth16 ;;
  checkpoint) proof_test=TestPhaseACheckpointQuorumGroth16 ;;
  epoch-segment-[0-3])
    proof_test=TestPhaseAEpochSegmentGroth16
    PHASE_A_SEGMENT="${PHASE_A_CIRCUIT#epoch-segment-}" ;;
  *) exit 1 ;;
esac
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test -f /sys/fs/cgroup/cgroup.controllers
free_bytes="$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 { print $4 }')"
[[ "$free_bytes" =~ ^[0-9]+$ ]]
(( free_bytes >= 12 * 1024 * 1024 * 1024 ))
work="$(mktemp -d "$RUNNER_TEMP/phase-a-groth16.XXXXXX")"
mkdir "$work/go-tmp"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/go-modules" GOTMPDIR="$work/go-tmp"
log="$work/measurement.log"
printf 'PHASE_A_GROTH16_LOG=%s\n' "$log" >> "$GITHUB_ENV"
measure() {
  local stage="$1" test_name="$2" duration="$3"
  sudo -n systemd-run --quiet --scope -p MemoryMax=14G -p MemorySwapMax=0 -- \
    runuser -u "$(id -un)" -- env PHASE_A_GROTH16=1 \
      PHASE_A_COMMITTEE_SIZE="$PHASE_A_COMMITTEE_SIZE" PHASE_A_SEGMENT="${PHASE_A_SEGMENT-}" GOMEMLIMIT=11GiB GOGC=50 \
      /usr/bin/time -f "PHASE_A_GROTH16_PROCESS circuit=$PHASE_A_CIRCUIT size=$PHASE_A_COMMITTEE_SIZE stage=$stage elapsed_s=%e peak_rss_kib=%M exit=%x" \
      timeout --kill-after=5s "$duration" "$work/committee.test" \
        -test.v -test.count=1 -test.run "^$test_name$" -test.timeout="$duration"
}
{
  printf 'PHASE_A_GROTH16_SOURCE source=%s run=%s attempt=%s memory_max=14GiB\n' \
    "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
  go version
  timeout --kill-after=5s 4m go test -mod=readonly -c -o "$work/committee.test" ./cmd/phase-a-qc-cost
  measure full "$proof_test" 52m
  if [[ "$PHASE_A_CIRCUIT" == monolithic ]]; then
    measure components TestPhaseAGroth16Components 5m
  fi
} 2>&1 | tee "$log"
grep -Eq "PHASE_A_GROTH16_PROCESS circuit=$PHASE_A_CIRCUIT size=$PHASE_A_COMMITTEE_SIZE stage=full .*exit=0$" "$log"
if [[ "$PHASE_A_CIRCUIT" == monolithic ]]; then
  grep -Eq "PHASE_A_GROTH16_PROCESS circuit=$PHASE_A_CIRCUIT size=$PHASE_A_COMMITTEE_SIZE stage=components .*exit=0$" "$log"
fi
