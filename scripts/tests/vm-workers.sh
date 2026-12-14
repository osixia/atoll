#!/usr/bin/env bash
# Opt-in kernel tests: real WireGuard, DNS/TLS and worker recovery. Only
# disposable containers/netns, with no outside network. SYS_ADMIN and the
# AppArmor exception are for the fixture's nested network namespaces; the
# actual workers are checked to have zero capabilities and seccomp active.
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
docker image inspect debian:trixie-slim >/dev/null
CGO_ENABLED=0 go test -count=1 -run '^TestWorkerProtection$' ./agent/internal/vminit
for role in fw vpn; do
	CGO_ENABLED=0 go build -o "$work/$role-init" "./agent/cmd/osixia-atoll-${role}vm-agent"
	CGO_ENABLED=0 go test -c -o "$work/$role-test" "./agent/cmd/osixia-atoll-${role}vm-agent"
	test=TestGuestServicesKernel
	[[ "$role" == vpn ]] && test=TestProbeWorkerKernel
	docker run --rm --network none --sysctl net.ipv4.ip_forward=1 \
		--cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
		-e OSIXIA_ATOLL_WORKER_KERNEL_TEST=1 -v /usr:/usr:ro \
		-v "$work/$role-init:/init:ro" -v "$work/$role-init:/worker/init:ro" \
		-v "$work/$role-test:/test:ro" debian:trixie-slim \
		/test -test.run "^${test}$" -test.v -test.timeout 45s
done
