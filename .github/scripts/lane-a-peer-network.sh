#!/usr/bin/env bash
# Gives the Lane A counterparty a network namespace of its own, joined to the
# runner by one virtual link. The namespace has no other route, so the two
# parties share no loopback interface and the counterparty reaches nothing
# but the depositor. Later steps find the namespace through the job's
# environment.
set -euo pipefail

namespace=lane-a-peer
runner_address=10.77.0.1
peer_address=10.77.0.2

sudo ip netns add "$namespace"
sudo ip link add lane-a-runner type veth peer name lane-a-peer netns "$namespace"
sudo ip addr add "$runner_address/30" dev lane-a-runner
sudo ip link set lane-a-runner up
sudo ip netns exec "$namespace" ip addr add "$peer_address/30" dev lane-a-peer
sudo ip netns exec "$namespace" ip link set lane-a-peer up

test "$(sudo ip netns exec "$namespace" ip -o route | wc -l)" = 1
printf 'LANE_A_PEER_NETNS=%s\nLANE_A_PEER_HOST=%s\n' "$namespace" "$peer_address" >> "$GITHUB_ENV"
