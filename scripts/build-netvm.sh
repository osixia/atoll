#!/usr/bin/env bash
# Builds the image of the network system VM (ARCHITECTURE.md 11.6.3) in
# bin/netvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-netvm-agent, with NetworkManager, the D-Bus bus it
# is driven by, wpa_supplicant and the firmware of the network cards
# (scripts/sysvm-image.sh).
#
# For the general public, it serves the usual cards of any computer: images
# narrowed to a known fleet come with the clients who ask for them.
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

sysvm_begin bin/netvm ./agent/cmd/osixia-atoll-netvm-agent
# NetworkManager manages the cards and their connections, with its own DHCP
# client; wpa_supplicant signs in to the Wi-Fi networks; dbus-daemon is the
# bus NetworkManager, wpa_supplicant and osixia-atoll-netvm-agent talk over, inside the
# VM only; ip and nft set up and mask the links to the firewall VM and to
# the host.
# The legacy provider of OpenSSL holds RC4, by which wpa_supplicant
# decrypts the key of the networks still in WPA2 with TKIP: without it, they
# refuse a right password. tayga translates toward the NAT64 of a network
# that offers only IPv6 (ARCHITECTURE.md 11.6.3).
# pkcs11-provider and the client module of p11-kit let wpa_supplicant sign in
# by certificate with a key that stays out of the VM: osixia-atoll-netvm-agent
# answers the module (agent/internal/p11relay, ARCHITECTURE.md 9.5).
sysvm_packages network-manager wpasupplicant dbus-daemon iproute2 nftables openssl-provider-legacy tayga-core pkcs11-provider p11-kit-modules
plugins=("$work/tools"/usr/lib/x86_64-linux-gnu/NetworkManager/*/libnm-device-plugin-wifi.so)
sysvm_tools /usr/sbin/NetworkManager /usr/sbin/wpa_supplicant /usr/bin/dbus-daemon /usr/sbin/ip /usr/sbin/nft /usr/sbin/tayga /usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so \
	/usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so /usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-client.so "${plugins[@]#"$work/tools"}"
# The certificate authorities that check the authentication server of an
# enterprise network, and the radio rules of each country.
# The bundle is generated, not owned. Recreate it from the packaged
# certificates and check it against the one installed by Debian.
mkdir -p "$image/etc/ssl/certs"
mapfile -t certificates < <(sed -n 's|^mozilla/|/usr/share/ca-certificates/mozilla/|p' "$root/etc/ca-certificates.conf")
((${#certificates[@]}))
sysvm_tree_files "${certificates[@]}"
cat "${certificates[@]/#/$root}" >"$image/etc/ssl/certs/ca-certificates.crt"
cmp "$image/etc/ssl/certs/ca-certificates.crt" "$root/etc/ssl/certs/ca-certificates.crt"
mkdir -p "$image/lib/firmware"
for f in regulatory.db regulatory.db.p7s; do
	sysvm_install 0644 "/lib/firmware/$f" "$image/lib/firmware/$f"
done

# firmware_copy PATTERN... copies firmware files, followed through their
# links; a link of the package that leads nowhere is left out.
firmware_copy() {
	(
		cd "$root/lib/firmware"
		shopt -s nullglob
		# Unquoted: the patterns expand here, in the firmware of the tree.
		for f in $*; do
			if [[ -e "$f" ]]; then
				cp -rL --parents "$f" "$image/lib/firmware/" || echo "Firmware $f: partly copied." >&2
			fi
		done
	)
}

# The firmware of the Wi-Fi cards of Intel, one version per card: the newest
# the kernel of the image asks for that exists, as it looks for it. From the
# 7260 of 2013 on, the older ones being too rare for the memory they take.
modinfo -b "$base" -k "$release" -F firmware iwlwifi | while read -r name; do
	stem="${name%-*}"
	case "$stem" in
	iwlwifi-1[03]*|iwlwifi-2*|iwlwifi-5*|iwlwifi-6*) continue ;;
	esac
	asked="${name##*-}"
	asked="${asked%.ucode}"
	[[ "$asked" =~ ^[0-9]+$ ]] || continue
	for ((version = asked; version > 0 && version > asked - 40; version--)); do
		found=("$root/lib/firmware/$stem-$version".ucode*)
		if [[ -e "${found[0]}" ]]; then
			firmware_copy "$stem-$version.ucode*"
			break
		fi
	done
	firmware_copy "$stem.pnvm*"
done
# Those of the other usual Wi-Fi cards: Realtek, then for MediaTek
# and Qualcomm the chips of recent computers. The kernel holds the packed image
# beside what it unpacks: past that, 256 MiB no longer start, and Broadcom, Wi-Fi 7
# of Qualcomm and rarer chips wait for a way to keep firmware out of the memory of the VM.
firmware_copy rtw88 rtw89 \
	"mediatek/WIFI_*MT79*" "mediatek/mt7925/WIFI_*" \
	ath10k/QCA6174 ath11k/WCN6855
# Those of the Ethernet cards and USB adapters of Realtek and of Broadcom.
firmware_copy rtl_nic tigon
(cd "$image/lib/firmware" && find . -type f ! -name regulatory.db ! -name regulatory.db.p7s -printf '/lib/firmware/%P\0') >"$work/firmware"
mapfile -d '' -t firmware <"$work/firmware"
sysvm_tree_files "${firmware[@]}"
# The packed initramfs and its contents coexist at boot. Keep the firmware
# compressed until the kernel requests an individual file for a card.
grep -qx 'CONFIG_FW_LOADER_COMPRESS_ZSTD=y' "$base/lib/modules/$release/config" ||
	{ echo "The network VM kernel cannot load Zstandard firmware." >&2; exit 1; }
find "$image/lib/firmware" -type f \( -name '*.bin' -o -name '*.fw' -o -name '*.ucode' -o -name '*.pnvm' \) \
	-exec zstd -q -T1 --rm -- {} +

# Always there: ccm and cmac, the keys of WPA2 and WPA3, which mac80211 asks
# for once modules no longer load (vminit), so that a right password fails
# without them; the USB adapters of docks, plugged in after the VM started; the
# tracking of connections and the masking of nft; the interface of tayga.
# virtio-net reaches the firewall and xHCI serves redirected USB adapters.
# wpa_supplicant opens nl80211 at startup, even without a Wi-Fi card.
sysvm_modules virtio_net xhci_pci virtio-rng cfg80211 ccm cmac r8152 r8153_ecm cdc_ether cdc_ncm cdc_mbim ax88179_178a asix aqc111 nft_ct nft_nat nft_chain_nat nft_masq tun

# Loaded only when the computer has such a card. Each iwlwifi card asks for
# its own of two modules, and those of Qualcomm ask for theirs
# by name too.
sysvm_card iwlwifi iwlmvm iwlmld
sysvm_card mt7921e
sysvm_card mt7925e
sysvm_card ath9k
sysvm_card ath10k_pci
sysvm_card ath11k_pci qrtr_mhi
for chip in 8821ce 8822be 8822ce 8723de; do sysvm_card "rtw88_$chip"; done
for chip in 8851be 8852ae 8852be 8852ce 8922ae; do sysvm_card "rtw89_$chip"; done
for driver in e1000e r8169 igc igb ixgbe tg3 atlantic alx atl1c; do sysvm_card "$driver"; done

# What each driver needs of the firmware: the rest goes once the cards are known.
{
	echo "iwlwifi iwlwifi-"
	for driver in mt7921e mt7925e; do echo "$driver mediatek/"; done
	echo "ath10k_pci ath10k/"
	echo "ath11k_pci ath11k/"
	for chip in 8821ce 8822be 8822ce 8723de; do echo "rtw88_$chip rtw88/"; done
	for chip in 8851be 8852ae 8852be 8852ce 8922ae; do echo "rtw89_$chip rtw89/"; done
} >"$image/lib/modules/cards.firmware"

cut -d" " -f1 "$image/lib/modules/cards" >bin/netvm/cards
sysvm_finish "Network VM"
