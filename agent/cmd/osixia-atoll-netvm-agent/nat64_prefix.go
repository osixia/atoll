package main

import "net/netip"

// RFC 6052 section 2.2. The reserved octet at bit 64 is zero even
// when it belongs to a /96 prefix. A shorter prefix must not contain
// the VM's own addresses. Apply the same rules to DNS and PREF64.
func validNAT64Prefix(p netip.Prefix) bool {
	switch p.Bits() {
	case 32, 40, 48, 56, 64, 96:
	default:
		return false
	}
	a := p.Addr()
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() &&
		p == p.Masked() && !p.Overlaps(ownPrefix) && a.As16()[8] == 0
}

// nat64Prefix recognizes a synthesized ipv4only.arpa answer (RFC 7050).
// Only accept the canonical zero suffix to avoid mistaking a marker
// embedded in a longer prefix for the start of the IPv4 address.
func nat64Prefix(a netip.Addr) (netip.Prefix, bool) {
	if !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	b := a.As16()
	if b[8] != 0 {
		return netip.Prefix{}, false
	}
	// For short prefixes remove the reserved octet to make the
	// embedded IPv4 address contiguous, then skip the zero suffix.
	n := 12
	if b[15] == 0 {
		copy(b[8:], b[9:])
		n = 11
		for n > 4 && b[n+3] == 0 {
			n--
		}
	}
	if b[n] != 192 || b[n+1] != 0 || b[n+2] != 0 || (b[n+3] != 170 && b[n+3] != 171) {
		return netip.Prefix{}, false
	}
	p := netip.PrefixFrom(a, n*8).Masked()
	if !validNAT64Prefix(p) {
		return netip.Prefix{}, false
	}
	return p, true
}
