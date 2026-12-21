#!/usr/bin/env bash
# Measure a full-width committee circuit in its own process.
# The `phase-a-committee` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
case "$PHASE_A_CIRCUIT" in
  monolithic) test_name=TestPhaseACommittedCommitteeScale ;;
  epoch) test_name=TestPhaseAEpochRosterScale ;;
  checkpoint) test_name=TestPhaseACheckpointQuorumScale ;;
  epoch-segment-[0-3])
    test_name=TestPhaseAEpochSegmentScale
    export PHASE_A_SEGMENT="${PHASE_A_CIRCUIT#epoch-segment-}" ;;
  *) exit 1 ;;
esac
free_bytes="$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 { print $4 }')"
[[ "$free_bytes" =~ ^[0-9]+$ ]]
(( free_bytes >= 12 * 1024 * 1024 * 1024 ))
work="$(mktemp -d "$RUNNER_TEMP/phase-a-committee.XXXXXX")"
mkdir "$work/go-tmp"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/go-modules" GOTMPDIR="$work/go-tmp"
go version
timeout --kill-after=5s 4m go test -mod=readonly -c -o "$work/committee.test" ./cmd/phase-a-qc-cost
/usr/bin/time -f "PHASE_A_SCALE_PROCESS circuit=$PHASE_A_CIRCUIT size=$PHASE_A_COMMITTEE_SIZE elapsed_s=%e peak_rss_kib=%M exit=%x" \
  timeout --kill-after=5s 19m "$work/committee.test" \
    -test.v -test.count=1 -test.run "^$test_name\$" -test.timeout=18m
