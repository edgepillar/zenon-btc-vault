#!/usr/bin/env bash
# Measure Phase A pairing, headers, committees, the epoch split and the ParentQC link.
# The `release-proof` job of zeno-checks.yml runs this with the job's environment.
set -eo pipefail

umask 077
free_bytes="$(df -PB1 "$RUNNER_TEMP" | awk 'NR == 2 {print $4}')"
[[ "$free_bytes" =~ ^[0-9]+$ ]]
(( free_bytes >= 12 * 1024 * 1024 * 1024 ))
work="$(mktemp -d "$RUNNER_TEMP/phase-a-qc.XXXXXX")"
mkdir "$work/go-tmp"
export GOCACHE="$work/go-cache" GOMODCACHE="$work/go-modules" GOTMPDIR="$work/go-tmp"
export GOMEMLIMIT=4GiB
go version
timeout --kill-after=5s 4m go test -mod=readonly -c -o "$work/phase-a-qc.test" ./cmd/phase-a-qc-cost
for test_name in TestPhaseAPairingCost TestPhaseAHeaderBindingCost \
  TestPhaseAFixedCommitteeCost TestPhaseACommittedCommitteeCost TestPhaseAParentQCLinkCost \
  TestPhaseAEpochRosterCost TestPhaseAEpochSegmentCost TestPhaseACheckpointQuorumCost; do
  /usr/bin/time -f "PHASE_A_QC_PROCESS test=$test_name elapsed_s=%e peak_rss_kib=%M" \
    timeout --kill-after=5s 3m "$work/phase-a-qc.test" \
      -test.v -test.count=1 -test.run "^$test_name$" -test.timeout=170s
done
