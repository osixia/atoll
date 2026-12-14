// Package wifisec reads the security of a Wi-Fi network from the flags
// NetworkManager gives its access points, the same way in the network VM
// and on the computer that keeps its cards (ARCHITECTURE.md 11.6.3).
package wifisec

import netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"

// Access point security flags of NetworkManager.
const (
	apPrivacy  = 0x1
	keyPSK     = 0x100
	key8021X   = 0x200
	keySAE     = 0x400
	keyOWE     = 0x800
	keyOWETM   = 0x1000
	keyEAP3192 = 0x2000
	pairCCMP   = 0x8
	groupTKIP  = 0x40
)

// Security is the kind of a network from the Flags, WpaFlags and RsnFlags
// of its access point. WEP and OWE are unsupported: WEP is never joined,
// and NetworkManager joins OWE only with a connection of its own.
func Security(flags, wpa, rsn uint32) netvmv1.Security {
	switch {
	case rsn&(key8021X|keyEAP3192) != 0 || wpa&key8021X != 0:
		return netvmv1.Security_SECURITY_ENTERPRISE
	case rsn&(keySAE|keyPSK) != 0 || wpa&keyPSK != 0:
		return netvmv1.Security_SECURITY_PERSONAL
	case rsn&(keyOWE|keyOWETM) != 0:
		return netvmv1.Security_SECURITY_UNSUPPORTED
	case flags&apPrivacy != 0:
		return netvmv1.Security_SECURITY_UNSUPPORTED // WEP
	}
	return netvmv1.Security_SECURITY_OPEN
}

// WEP tells whether the access point offers WEP alone.
func WEP(flags, wpa, rsn uint32) bool {
	return flags&apPrivacy != 0 && wpa == 0 && rsn == 0
}

// Weak tells whether a personal network is of weak security: WPA, or WPA2
// whose pairwise cipher is TKIP only, or whose group cipher is TKIP.
func Weak(wpa, rsn uint32) bool {
	if rsn&(keyPSK|keySAE) == 0 {
		return wpa&keyPSK != 0
	}
	return rsn&pairCCMP == 0 || rsn&groupTKIP != 0
}
