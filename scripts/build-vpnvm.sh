#!/usr/bin/env bash
# Builds the image of the VPN system VM (ARCHITECTURE.md 11.6.3) in
# bin/vpnvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-vpnvm-agent, with WireGuard, ip and wg, and
# strongSwan for IPsec/IKEv2 (scripts/sysvm-image.sh).
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

sysvm_begin bin/vpnvm ./agent/cmd/osixia-atoll-vpnvm-agent
# ip mounts the links, the tunnels and their routing, wg their keys and
# servers, nft masks the environments behind the address of each tunnel,
# which its server expects; virtio-rng gives the randomness of the host to
# the handshakes of WireGuard; virtio-net connects the two firewall links;
# nf_conntrack_netlink lets the agent forget the connections of an
# environment that starts or stops using the tunnels (package conntrack).
sysvm_packages iproute2 wireguard-tools nftables
sysvm_tools /usr/bin/ip /usr/bin/wg /usr/sbin/nft
sysvm_modules virtio_net wireguard virtio-rng nft_chain_nat nft_masq nf_conntrack_netlink
# IPsec/IKEv2 by strongSwan (ARCHITECTURE.md 9), validated on 17 November
# 2026: charon reads the IKE of the Internet, here and never on the host;
# swanctl loads what osixia-atoll-vpnvm-agent writes. Only the plugins of a client: the
# kernel, its sockets, its control (vici), why a tunnel fails
# (error-notify, of libcharon-extra-plugins), certificates and keys,
# OpenSSL for the crypto, and EAP for the account of a person. A tunnel per VTI
# interface, from its own address, as one per WireGuard interface: ip_vti
# needs IPv4 alone, where xfrm_interface asks for IPv6, absent from the
# kernel of the system VMs (decided on 17 November 2026); the ciphers of ESP that the kernel of the
# distribution does not build in, AES-GCM, which charon proposes first,
# included, chacha for ChaCha20-Poly1305 and authencesn for the long sequence
# numbers of the ciphers without their own integrity: the VM has no modprobe
# to load what is missing.
sysvm_packages strongswan-charon strongswan-libcharon libstrongswan strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins openssl-provider-legacy
sysvm_ipsec kernel-netlink socket-default vici error-notify nonce random openssl x509 pem pkcs1 pkcs8 pubkey constraints revocation eap-identity eap-mschapv2 eap-tls
sysvm_tools /usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so
sysvm_modules xfrm_user ip_vti esp4 authenc echainiv seqiv gcm ctr chacha chacha20poly1305 authencesn aesni_intel
sysvm_finish "VPN VM"
