#!/usr/bin/env bash

# The same attempt captured the pending batch and replayed it in the pinned guest.
export CAPTURE_RUN=47421673840 CAPTURE_ATTEMPT=1
export CAPTURE_SOURCE=4809e6ab884304940debee9951054d33b65b2c3d
export CAPTURE_ARTIFACT=15890746524 CAPTURE_NAME=payable-devnet-proposal-1 CAPTURE_BYTES=14935
export CAPTURE_SHA256=1b73cf13ab4d358406076050eb1ec50ee0184d9e80e1e44cb45de105dc9c3cfc
export CAPTURE_CHECKPOINT_ARTIFACT=15891466153 CAPTURE_CHECKPOINT_BYTES=8955002
export CAPTURE_CHECKPOINT_SHA256=fefe56c65aeef36ec51f52fdf1798df6dea87083964c99bfaa82497fe462988a
export CAPTURE_GUEST_KEY=0x00c06ba6d395193064d37dc4532633650cea85727adc972bf767575b88ee87da
export CAPTURE_GUEST_ELF=bede918cd3d285cd5cca9b6806f2767797a66df0a924e5a822b5eb47bc0616dd

verify_capture_producer() {
  local run="repos/$GITHUB_REPOSITORY/actions/runs/$CAPTURE_RUN/attempts/$CAPTURE_ATTEMPT"
  timeout 20s gh api "$run" | jq -e '
    .id == (env.CAPTURE_RUN | tonumber) and .run_attempt == (env.CAPTURE_ATTEMPT | tonumber) and
    .head_sha == env.CAPTURE_SOURCE and .event == "workflow_dispatch" and
    .path == ".github/workflows/research-replays.yml" and .status == "completed" and .conclusion == "success"
  ' >/dev/null
  timeout 20s gh api "$run/jobs?per_page=25" | jq -e '
    [.jobs[] | select(.head_sha == env.CAPTURE_SOURCE and .run_id == (env.CAPTURE_RUN | tonumber) and
      .run_attempt == (env.CAPTURE_ATTEMPT | tonumber) and .conclusion == "success")] as $jobs |
    any($jobs[]; .id == 145351540466 and .name == "payable-capture" and
      any(.steps[]; .name == "Bind the pending proposal to admitted devnet inputs" and .conclusion == "success")) and
    any($jobs[]; .id == 145373658988 and .name == "payable-guest" and
      any(.steps[]; .name == "Check the journal, guest key and refusal controls" and .conclusion == "success"))
  ' >/dev/null
}
