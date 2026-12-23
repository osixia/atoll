#!/usr/bin/env bash
# Prepares a test server of IPsec/IKEv2 for the VPN VM (ARCHITECTURE.md
# 9 and 11.6.3), to run on another machine with Docker: the VPN VM
# reaches its servers through the network card of the computer only, never
# a container of this computer. The server is strongSwan, taken from the
# image of the VPN VM (bin/vpnvm, make dev), with a test authority, a
# certificate for its address and an account, EAP-MSCHAPv2; behind it,
# 10.99.0.1, to ping through the tunnel. It also takes computers whose
# certificate its authority of computers signed: ./sign.sh REQUEST.csr signs
# the request Osixia Atoll writes on a key, as the administrator would.
# Development only: its keys are test keys, written in clear in the folder.
#
#   scripts/ikev2-test-server.sh ADDRESS [FOLDER]
#
# ADDRESS is how the computer reaches the other machine, a name or an IPv4
# address, put in the certificate of the server; FOLDER, bin/ikev2-test by
# default, is copied to that machine, where ./run.sh starts the server
# (UDP 500 and 4500) and ./run.sh stop ends it. ca.pem goes on a USB key,
# for « Certificat du serveur ».
set -euo pipefail
cd "$(dirname "$0")/.."

address=${1:?usage: scripts/ikev2-test-server.sh ADDRESS [FOLDER]}
out=${2:-bin/ikev2-test}
image=bin/vpnvm/initramfs.cpio
[[ -f $image ]] || { echo "no $image: make dev first" >&2; exit 1; }
[[ $address =~ ^[A-Za-z0-9.-]{1,253}$ ]] || { echo "address: a name or an IPv4 address" >&2; exit 1; }
if [[ $address =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then san="IP:$address"; else san="DNS:$address"; fi

rm -rf "$out"
mkdir -p "$out"/swanctl/{x509,x509ca,private} "$out/pki"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The file system of the VPN VM, charon and swanctl included, as an image
# Docker imports: it has no shell, charon is its entry point.
mkdir "$work/root"
zstd -qd -c <"$image" | (cd "$work/root" && cpio -idm --quiet --no-absolute-filenames)
tar -C "$work/root" -cf "$out/rootfs.tar" .

pki=$out/pki
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
	-keyout "$pki/ca.key" -out "$out/ca.pem" -subj "/CN=Osixia Atoll test" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-keyout "$pki/server.key" -out "$pki/server.csr" -subj "/CN=$address" 2>/dev/null
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.8.2.2\n' "$san" >"$pki/ext"
openssl x509 -req -in "$pki/server.csr" -CA "$out/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial \
	-days 30 -extfile "$pki/ext" -out "$out/swanctl/x509/server.pem" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$pki/server.key" -out "$out/swanctl/private/server.pem"
# The authority of the computers, which signs their requests (sign.sh).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
	-keyout "$pki/computers.key" -out "$out/swanctl/x509ca/computers.pem" -subj "/CN=Osixia Atoll test computers" 2>/dev/null
# A second authority, for « Ce serveur n'est pas celui attendu ».
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
	-keyout "$pki/other.key" -out "$out/other-ca.pem" -subj "/CN=Autre autorite" 2>/dev/null

password=$(openssl rand -base64 12 | tr -d '/+=')
cat >"$out/swanctl/swanctl.conf" <<EOF
connections {
	atoll {
		version = 2
		pools = atoll
		send_certreq = no
		local {
			auth = pubkey
			certs = server.pem
			id = $address
		}
		remote {
			auth = eap-mschapv2
			eap_id = %any
		}
		children {
			atoll {
				local_ts = 10.99.0.1/32
			}
		}
	}
	computer {
		version = 2
		pools = atoll
		send_certreq = no
		local {
			auth = pubkey
			certs = server.pem
			id = $address
		}
		# A computer gives the name of its certificate; an account, an
		# address: each finds its connection by it.
		remote {
			auth = pubkey
			id = "CN=*"
			cacerts = computers.pem
		}
		children {
			computer {
				local_ts = 10.99.0.1/32
			}
		}
	}
}
pools {
	atoll {
		addrs = 10.98.0.0/24
	}
}
secrets {
	eap-marie {
		id = marie
		secret = "$password"
	}
}
EOF
chmod -R go-rwx "$out/swanctl" "$pki"

cat >"$out/run.sh" <<'EOF'
#!/usr/bin/env bash
# Starts the test server of IKEv2 (UDP 500 and 4500), or ends it: ./run.sh stop.
set -euo pipefail
cd "$(dirname "$0")"
name=osixia-atoll-ikev2-test
docker rm -f "$name" >/dev/null 2>&1 || true
if [[ ${1:-} == stop ]]; then
	docker rmi "$name" >/dev/null 2>&1 || true
	exit 0
fi
docker import rootfs.tar "$name" >/dev/null
docker run -d --name "$name" --cap-add NET_ADMIN --tmpfs /run/strongswan \
	-p 500:500/udp -p 4500:4500/udp -v "$PWD/swanctl:/etc/swanctl:ro" \
	--entrypoint /usr/lib/ipsec/charon "$name" >/dev/null
for _ in $(seq 50); do
	docker exec "$name" /usr/sbin/swanctl --stats >/dev/null 2>&1 && break
	sleep 0.1
done
docker exec "$name" /usr/sbin/swanctl --load-all >/dev/null 2>&1 || { echo "the configuration was not loaded: docker logs $name" >&2; exit 1; }
# What the tunnel reaches, to ping.
docker exec "$name" /usr/bin/ip address add 10.99.0.1/32 dev lo
echo "Started; its journal: docker logs -f $name"
EOF
chmod +x "$out/run.sh"

cat >"$out/sign.sh" <<'EOF'
#!/usr/bin/env bash
# Signs the request of a computer, as its administrator: ./sign.sh REQUEST.csr
# writes REQUEST.crt, to put on a key for « Certificat rendu par
# l'administrateur ».
set -euo pipefail
cd "$(dirname "$0")"
request=${1:?usage: ./sign.sh REQUEST.csr}
openssl req -in "$request" -noout -verify >/dev/null 2>&1 || { echo "not a valid request" >&2; exit 1; }
openssl x509 -req -in "$request" -CA swanctl/x509ca/computers.pem -CAkey pki/computers.key -CAcreateserial \
	-days 30 -out "${request%.*}.crt" 2>/dev/null
echo "Signed: ${request%.*}.crt"
EOF
chmod +x "$out/sign.sh"

cat <<EOF
Prepared in $out: copy it to the machine at $address, then ./run.sh there.
In Osixia Atoll, « Ajouter » › « Un identifiant et un mot de passe »:
  Adresse du serveur   $address
  Identifiant          marie
  Mot de passe         $password
  Certificat           ca.pem, on a USB key (other-ca.pem: a wrong one)
  Ce qu'il joint       10.99.0.1/32 (ping 10.99.0.1 from an islet)
By computer: a policy with a network "type": "ikev2", "auth": "computer",
"endpoint": "$address:500", "serverId": "$address", "ca": ca.pem; its request,
written on a key, signed there by ./sign.sh, the .crt back on the key.
EOF
