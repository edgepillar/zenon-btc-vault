#!/usr/bin/env bash
# Gives the Lane A counterparty a host of its own, as far as one runner can:
#
# - a system user, whose private directory the runner's user cannot read and
#   who cannot read the runner's private directories;
# - its own copy of the signer, of the Zenon wallet, of the Python programs, of
#   Bitcoin Core and of the Zenon node;
# - a network namespace joined to the runner by one virtual link, with no
#   other route, so the parties share no loopback interface.
#
# With `--internet` the runner also forwards the party's own connections, as a
# home router does, so that its Bitcoin node can find peers for itself. Nobody
# can connect to it from outside.
#
# The two still share a kernel. Later steps find the host through the job's
# environment. LANE_A_ADAPTOR_CLI names the built signer, LANE_A_BITCOIND the
# installed node, and LANE_A_WALLET and LANE_A_ZNND the built Zenon wallet and
# node, if the job has them.
set -euo pipefail

internet="${1:-}"
[[ "$internet" =~ ^(--internet)?$ ]]
name=lane-a-peer
install_dir=/opt/$name
home=/var/lib/$name
link=lane-a-runner
runner_address=10.77.0.1
peer_address=10.77.0.2

sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$name"
sudo install -d -o "$name" -g "$name" -m 700 "$home"
sudo install -d -m 755 "$install_dir"
sudo install -m 755 "$LANE_A_ADAPTOR_CLI" "$install_dir/lane-a-adaptor"
sudo install -m 755 "$LANE_A_BITCOIND" "$install_dir/bitcoind"
if [[ -n "${LANE_A_WALLET:-}" ]]; then
  sudo install -m 755 "$LANE_A_WALLET" "$install_dir/lane-a-wallet"
fi
if [[ -n "${LANE_A_ZNND:-}" ]]; then
  sudo install -m 755 "$LANE_A_ZNND" "$install_dir/znnd"
fi
sudo cp -R lane_a vault_evidence ./*.py "$install_dir/"
sudo chmod -R u=rwX,go=rX "$install_dir"

sudo ip netns add "$name"
sudo ip link add "$link" type veth peer name lane-a-peer netns "$name"
sudo ip addr add "$runner_address/30" dev "$link"
sudo ip link set "$link" up
sudo ip netns exec "$name" ip addr add "$peer_address/30" dev lane-a-peer
sudo ip netns exec "$name" ip link set lane-a-peer up
sudo ip netns exec "$name" ip link set lo up
test "$(sudo ip netns exec "$name" ip -o route | wc -l)" = 1
if [[ -n "$internet" ]]; then
  sudo sysctl -q -w net.ipv4.ip_forward=1
  sudo iptables -t nat -A POSTROUTING -s "$peer_address" ! -o "$link" -j MASQUERADE
  # Docker's rules drop what they do not know, so these come first.
  sudo iptables -I FORWARD -i "$link" -j ACCEPT
  sudo iptables -I FORWARD -o "$link" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  sudo ip netns exec "$name" ip route add default via "$runner_address"
fi

{
  printf 'LANE_A_PEER_USER=%s\n' "$name"
  printf 'LANE_A_PEER_HOST=%s\n' "$peer_address"
  printf 'LANE_A_RUNNER_HOST=%s\n' "$runner_address"
  printf 'LANE_A_PEER_LINK=%s\n' "$link"
  printf 'LANE_A_PEER_INSTALL=%s\n' "$install_dir"
  printf 'LANE_A_PEER_HOME=%s\n' "$home"
} >> "$GITHUB_ENV"
