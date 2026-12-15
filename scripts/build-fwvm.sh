#!/usr/bin/env bash
# Builds the image of the firewall system VM (ARCHITECTURE.md 11.6.3) in
# bin/fwvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-fwvm-agent, with ip and nft
# (scripts/sysvm-image.sh).
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

sysvm_begin bin/fwvm ./agent/cmd/osixia-atoll-fwvm-agent
# ip routes each environment, nft filters and masks it (connection
# tracking, redirection of its DNS, masking by the uplink); virtio-rng
# gives the randomness of the host to its DNS. Debian ships virtio-net
# as a module, needed for every link before the agent sets up the rules.
# nf_conntrack_netlink lets the agent forget the connections of a link
# that enters or leaves the plan (package conntrack).
sysvm_packages iproute2 nftables
sysvm_tools /usr/sbin/ip /usr/sbin/nft
sysvm_modules virtio_net virtio-rng nft_ct nft_nat nft_chain_nat nft_masq nf_conntrack_netlink
sysvm_finish "Firewall VM"
