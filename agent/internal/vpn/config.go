// Package vpn owns local WireGuard configuration and environment assignments.
package vpn

import (
	"bufio"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/privatenet"
	"github.com/osixia/atoll/contracts/probesign"
)

const MaxVPNs = 16

func key(s string) bool { return privatenet.Key(s) }

// commands are the wg-quick shell hooks of a configuration: never run, they
// are left out of an import, which says so.
var commands = []string{"PreUp", "PostUp", "PreDown", "PostDown"}

// unused are the settings of wg-quick that osixia-atoll-agent decides itself, as
// the routing, or that a connection works without: left out of an import,
// which says so.
var unused = []string{"ListenPort", "MTU", "Table", "FwMark", "SaveConfig"}

// left is what an import left out.
type left struct {
	commands, settings []string
	ipv6               bool
}

// ParseImport accepts data, never wg-quick shell hooks or arbitrary options:
// the hooks, the settings osixia-atoll-agent decides and the IPv6 addresses, which
// the islets do not have, are left out, with a warning for the person; any
// other option is refused.
func ParseImport(text string) (*agentv1.Vpn, string, error) {
	v, l, err := parseImport(text)
	if err != nil {
		return nil, "", err
	}
	var warnings []string
	if len(l.commands) > 0 {
		warnings = append(warnings, fmt.Sprintf("Les commandes du fichier (%s) ont été ignorées : Osixia Atoll ne les exécute jamais.", strings.Join(l.commands, ", ")))
	}
	if len(l.settings) > 0 {
		warnings = append(warnings, fmt.Sprintf("Les réglages %s ont été ignorés : Osixia Atoll les décide lui-même.", strings.Join(l.settings, ", ")))
	}
	if l.ipv6 {
		warnings = append(warnings, "Les adresses IPv6 ont été ignorées : la connexion n’utilise que l’IPv4.")
	}
	if len(warnings) > 0 {
		warnings = append(warnings, "Si la connexion ne fonctionne pas, demandez une configuration sans eux à la personne qui gère le serveur.")
	}
	return v, strings.Join(warnings, " "), nil
}

// ipv4 keeps the IPv4 entries of values, addresses or prefixes, and tells
// whether it left an IPv6 one out.
func ipv4(values []string) (kept []string, ipv6 bool) {
	for _, value := range values {
		if p, err := netip.ParsePrefix(value); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() {
			ipv6 = true
			continue
		}
		if a, err := netip.ParseAddr(value); err == nil && a.Is6() && !a.Is4In6() {
			ipv6 = true
			continue
		}
		kept = append(kept, value)
	}
	return kept, ipv6
}

func parseImport(text string) (*agentv1.Vpn, left, error) {
	var ignored left
	if len(text) > 32768 {
		return nil, ignored, errors.New("Le fichier est trop volumineux.")
	}
	v := &agentv1.Vpn{Keepalive: 25}
	section := ""
	peer := false
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if line == "[Interface]" && section == "" {
				section = "Interface"
				continue
			}
			if line == "[Peer]" && section == "Interface" && !peer {
				section = "Peer"
				peer = true
				continue
			}
			return nil, ignored, errors.New("Le fichier doit contenir une connexion WireGuard avec un seul correspondant.")
		}
		name, value, ok := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		// A hook, which wg-quick allows several times, is only named, never
		// kept: its command goes nowhere.
		if ok && section == "Interface" && slices.Contains(commands, name) {
			if !slices.Contains(ignored.commands, name) {
				ignored.commands = append(ignored.commands, name)
			}
			continue
		}
		if ok && section == "Interface" && slices.Contains(unused, name) && !slices.Contains(ignored.settings, name) {
			ignored.settings = append(ignored.settings, name)
			continue
		}
		if !ok || section == "" || seen[section+name] {
			return nil, ignored, errors.New("Le fichier WireGuard contient un paramètre invalide ou répété.")
		}
		seen[section+name] = true
		list := func() []string {
			return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
		}
		switch section + "." + name {
		case "Interface.PrivateKey":
			v.PrivateKey = value
		case "Interface.Address":
			v.Addresses = list()
		case "Interface.DNS":
			for _, value := range list() {
				if _, err := netip.ParseAddr(value); err == nil {
					v.Dns = append(v.Dns, value)
				} else {
					v.DnsDomains = append(v.DnsDomains, value)
				}
			}
		case "Peer.PublicKey":
			v.PeerKey = value
		case "Peer.PresharedKey":
			v.PresharedKey = value
		case "Peer.Endpoint":
			v.Endpoint = value
		case "Peer.AllowedIPs":
			v.AllowedIps = list()
		case "Peer.PersistentKeepalive":
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				return nil, ignored, errors.New("Le délai WireGuard est invalide.")
			}
			v.Keepalive = uint32(n)
		default:
			return nil, ignored, fmt.Errorf("Le paramètre %s n’est pas pris en charge. Les commandes du fichier ne sont jamais exécutées.", name)
		}
	}
	if scanner.Err() != nil || !peer || !key(v.PrivateKey) {
		return nil, ignored, errors.New("Le fichier WireGuard est incomplet.")
	}
	// The islets have no IPv6: its addresses would be dropped later without
	// a word, and a first DNS server in IPv6 would answer nothing.
	var a, b, c bool
	v.Addresses, a = ipv4(v.Addresses)
	v.AllowedIps, b = ipv4(v.AllowedIps)
	v.Dns, c = ipv4(v.Dns)
	ignored.ipv6 = a || b || c
	return v, ignored, nil
}

func Validate(v *agentv1.Vpn) error {
	if v == nil || !privatenet.Name(v.Name) {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_NAME, "Donnez un nom de 64 caractères au plus à cette connexion.")
	}
	if v.Reach < agentv1.Reach_REACH_UNSPECIFIED || v.Reach > agentv1.Reach_REACH_OFFICE_ONLY {
		return errors.New("Choix inconnu pour l’endroit où la connexion fonctionne.")
	}
	// For the office only, no tunnel: its settings of WireGuard, kept for
	// the day it has one, are not checked.
	office := v.Reach == agentv1.Reach_REACH_OFFICE_ONLY
	// IKEv2: no key of WireGuard, the address from the server, the account
	// of the person as the VPN VM accepts it.
	ike := v.Ikev2 != nil
	if ike && (v.PrivateKey != "" || v.PeerKey != "" || v.PresharedKey != "" || len(v.Addresses) != 0 ||
		!policy.ValidIKEv2ID(v.Ikev2.ServerId) || v.Ikev2.Ca == "" || len(v.Ikev2.Ca) > MaxCA) {
		return errors.New("La configuration IKEv2 de cette connexion est invalide.")
	}
	if ike {
		if a := policyAlgorithms(v.Ikev2.Algorithms); a != nil && a.Check() != nil {
			return errors.New("Les algorithmes de chiffrement de cette connexion sont invalides.")
		}
	}
	// By this computer, of the organisation or of the computer itself alone,
	// its key and its certificate; otherwise by the account of the person.
	if ike && v.Ikev2.Computer && (v.Policy == "" && v.Id != ComputerVPNID || v.Ikev2.PrivateKey == "" || v.Ikev2.Certificate == "" || v.Ikev2.Identity != "" || v.Ikev2.Password != "") ||
		ike && !v.Ikev2.Computer && (!policy.ValidIKEv2ID(v.Ikev2.Identity) || v.Ikev2.Password == "" || len(v.Ikev2.Password) > MaxPassword || v.Ikev2.PrivateKey != "" || v.Ikev2.Certificate != "") {
		return errors.New("La configuration IKEv2 de cette connexion est invalide.")
	}
	if !office && !ike && (!key(v.PeerKey) || !key(v.PrivateKey) || (v.PresharedKey != "" && !key(v.PresharedKey))) {
		return errors.New("Une clé WireGuard est invalide.")
	}
	if !office && !ike && (len(v.Addresses) == 0 || len(v.Addresses) > 8) || len(v.AllowedIps) == 0 || len(v.AllowedIps) > privatenet.MaxDestinations || len(v.Dns) > privatenet.MaxDNS || v.Keepalive > privatenet.MaxKeepalive {
		return errors.New("La configuration de la connexion est incomplète ou trop volumineuse.")
	}
	for _, p := range append(slices.Clone(v.Addresses), v.AllowedIps...) {
		prefix, err := netip.ParsePrefix(p)
		if err != nil || prefix.Addr().Is4In6() || prefix.Addr().IsMulticast() || prefix.Addr().IsLoopback() {
			return errors.New("Une adresse ou une destination WireGuard est invalide.")
		}
	}
	if err := validateReach(v); err != nil {
		return err
	}
	if office {
		return validateNames(v)
	}
	if err := validateEndpoint(v.Endpoint); err != nil {
		return err
	}
	return validateNames(v)
}

// validateEndpoint checks the server of a connection, its name or address and
// its port.
func validateEndpoint(endpoint string) error {
	switch privatenet.Endpoint(endpoint) {
	case nil:
		return nil
	case privatenet.ErrAddress:
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ENDPOINT, "L’adresse du serveur WireGuard est invalide.")
	case privatenet.ErrHost:
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ENDPOINT, "Le nom du serveur WireGuard est invalide.")
	}
	return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_ENDPOINT, "Indiquez l’adresse du serveur suivie de son port, par exemple vpn.exemple.fr:51820.")
}

// validateNames checks the DNS of v, its domains and its page.
func validateNames(v *agentv1.Vpn) error {
	for _, d := range v.Dns {
		if !privatenet.DNS(d, v.AllowedIps) {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_DNS, "Chaque serveur DNS doit être une adresse accessible par cette connexion.")
		}
	}
	if len(v.DnsDomains) > privatenet.MaxDomains {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_DNS_DOMAINS, "Il y a trop de domaines DNS.")
	}
	for _, d := range v.DnsDomains {
		if !privatenet.SearchDomain(d) {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_DNS_DOMAINS, "Un domaine DNS est invalide.")
		}
	}
	if v.ProbeUrl != "" && !vpnvm.ValidProbe(v.ProbeUrl) {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "L’adresse à vérifier doit être une adresse web (http:// ou https://).")
	}
	if !vpnvm.ValidProbeText(v.ProbeText) {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_TEXT, "Le texte attendu doit tenir en une ligne de 256 caractères au plus.")
	}
	if v.ProbeUrl == "" && v.ProbeText != "" {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_TEXT, "Le texte attendu demande une page à vérifier.")
	}
	if v.ProbeSigner != "" {
		if v.ProbeUrl == "" {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_SIGNER, "La clé de vérification demande une page à vérifier.")
		}
		if v.ProbeText != "" {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_TEXT, "Avec une clé de vérification, la page n’a pas de texte attendu.")
		}
		if _, err := probesign.ParseKey(v.ProbeSigner); err != nil {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_SIGNER, "La clé de vérification de la page est invalide.")
		}
	}
	if key, err := hex.DecodeString(v.ProbeKey); err != nil || len(key) != 0 && len(key) != sha256.Size || v.ProbeKey != strings.ToLower(v.ProbeKey) {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_SIGNER, "Clé du serveur de la page invalide.")
	}
	return nil
}

func Covers(v *agentv1.Vpn, ip netip.Addr) bool {
	return slices.ContainsFunc(v.AllowedIps, func(s string) bool { p, err := netip.ParsePrefix(s); return err == nil && p.Contains(ip) })
}

func prepareKeys(v *agentv1.Vpn) error {
	// Without a tunnel, no key is made.
	if v.Reach == agentv1.Reach_REACH_OFFICE_ONLY && v.PrivateKey == "" {
		v.PublicKey = ""
		return nil
	}
	// The private key is given with the connection, by its file or typed
	// in: none is made on this computer.
	if v.PrivateKey == "" {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PRIVATE_KEY, "Renseignez la clé privée WireGuard de cette connexion.")
	}
	b, err := base64.StdEncoding.DecodeString(v.PrivateKey)
	if err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PRIVATE_KEY, "La clé privée WireGuard est invalide.")
	}
	private, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PRIVATE_KEY, "La clé privée WireGuard est invalide.")
	}
	v.PublicKey = base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	return nil
}

// ValidateUses checks that the connections of each environment go together.
func ValidateUses(vpns []*agentv1.Vpn, environments, tunnelsOnly []string) error {
	for _, v := range vpns {
		seen := map[string]bool{}
		for _, u := range v.Uses {
			if u == nil || !slices.Contains(environments, u.Environment) || seen[u.Environment] {
				return errors.New("Choix d’îlot invalide.")
			}
			seen[u.Environment] = true
		}
	}
	for _, env := range environments {
		if err := together(ForEnvironment(vpns, env), env, slices.Contains(tunnelsOnly, env)); err != nil {
			return err
		}
	}
	return nil
}

// errRoom refuses more than the firewall VM takes for an environment.
var errRoom = errors.New("Les réseaux privés de cet îlot ont en tout trop de destinations. Retirez-en un, ou attribuez-les à des îlots différents.")

// room is how many destinations v takes at most in the plan of the firewall
// VM for env (Plan), whatever the state of its tunnel: turned off, one is
// kept to its private parts.
func room(v *agentv1.Vpn, env string) (prefixes int) {
	for _, a := range v.AllowedIps {
		p, err := netip.ParsePrefix(a)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		n := 1
		if !Required(v, env) {
			n = max(n, len(PrivateParts(p)))
		}
		prefixes += n
	}
	return prefixes
}

// together checks that the connections vpns can all serve env, only when it
// is kept within its tunnels: the firewall VM refuses a plan too large
// whole, which would leave every environment without network. The names need
// no count: two connections with a server for them never go together, that
// server being among the destinations of each.
func together(vpns []*agentv1.Vpn, env string, only bool) error {
	prefixes := 0
	for _, v := range vpns {
		prefixes += room(v, env)
	}
	if prefixes > fwvm.MaxPrefixes {
		return errRoom
	}
	for i, a := range vpns {
		// Within its tunnels, an environment asks its names to them alone;
		// beside the Internet, without a server, to the resolvers of the
		// host. The computer has its own network as its configuration gives
		// it, its exceptions aside.
		if only && len(a.Dns) == 0 && a.Id != ComputerVPNID {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_DNS, "Renseignez les serveurs DNS de la connexion avant de la rendre seule sortie d’un îlot.")
		}
		for _, b := range vpns[i+1:] {
			for _, x := range a.AllowedIps {
				for _, y := range b.AllowedIps {
					p, _ := netip.ParsePrefix(x)
					q, _ := netip.ParsePrefix(y)
					if p.Overlaps(q) {
						return fmt.Errorf("%s et %s couvrent les mêmes destinations. Attribuez-les à des îlots différents.", a.Name, b.Name)
					}
				}
			}
			if len(a.Dns) > 0 && len(b.Dns) > 0 && !slices.Equal(a.Dns, b.Dns) {
				return fmt.Errorf("%s et %s demandent des serveurs DNS différents pour le même îlot.", a.Name, b.Name)
			}
		}
	}
	return nil
}

func ForEnvironment(vpns []*agentv1.Vpn, env string) []*agentv1.Vpn {
	var out []*agentv1.Vpn
	for _, v := range vpns {
		if slices.ContainsFunc(v.Uses, func(u *agentv1.Use) bool { return u.Environment == env }) {
			out = append(out, v)
		}
	}
	return out
}

// Required tells whether env, or any environment for an empty env, cannot
// turn v off ("Obligatoire").
func Required(v *agentv1.Vpn, env string) bool {
	return slices.ContainsFunc(v.Uses, func(u *agentv1.Use) bool { return u.Required && (env == "" || env == u.Environment) })
}

// Active tells whether env uses v now: required, or turned on.
func Active(v *agentv1.Vpn, env string) bool {
	return slices.ContainsFunc(v.Uses, func(u *agentv1.Use) bool { return (u.Required || u.On) && u.Environment == env })
}

// Wanted tells whether the tunnel of v is up: while one of its uses is
// active.
func Wanted(v *agentv1.Vpn) bool {
	return slices.ContainsFunc(v.Uses, func(u *agentv1.Use) bool { return u.Required || u.On })
}

// Full tells whether v carries every address, as a connection that hides
// where the environment goes: then it answers all its names too.
func Full(v *agentv1.Vpn) bool {
	return slices.ContainsFunc(v.AllowedIps, func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && p.Addr().Is4() && p.Bits() == 0
	})
}

// AllNames tells whether the environment env asks every name to v, not only
// those of its domains: while it uses v, within its tunnels, or when v
// carries every address or declares no domain of its own.
func AllNames(v *agentv1.Vpn, env string, only bool) bool {
	return Active(v, env) && (only || Full(v) || len(v.DnsDomains) == 0)
}

// privateRanges are the addresses of local networks (gate.Private).
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("192.0.0.0/24"),
}

// PrivateParts are the addresses of local networks within prefix. A
// connection turned off keeps them from any other way out, as those of an
// organisation, while its public addresses go directly to the Internet.
func PrivateParts(prefix netip.Prefix) []netip.Prefix {
	prefix = prefix.Masked()
	var parts []netip.Prefix
	for _, r := range privateRanges {
		switch {
		case !r.Overlaps(prefix):
		case prefix.Bits() >= r.Bits():
			return []netip.Prefix{prefix}
		default:
			parts = append(parts, r)
		}
	}
	return parts
}

// Routes are what the environment env does with the destinations of v, as
// IPv4 prefixes: open while it uses the tunnel and the tunnel is up; shut,
// with no other way out, while it uses the tunnel and the tunnel is not up,
// or, of a connection it has turned off, only its private addresses.
func Routes(v *agentv1.Vpn, env string) (open, shut []netip.Prefix) {
	active, up := Active(v, env), Up(v)
	for _, a := range v.AllowedIps {
		p, err := netip.ParsePrefix(a)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		switch {
		case active && up:
			open = append(open, p.Masked())
		case active:
			shut = append(shut, p.Masked())
		default:
			shut = append(shut, PrivateParts(p)...)
		}
	}
	return open, shut
}

// validateReach checks where v works (ARCHITECTURE.md 9.2): at the office,
// its page must be able to prove the presence, at a private address, never
// asked to the network the computer is on.
func validateReach(v *agentv1.Vpn) error {
	if v.ProbeAddress != "" {
		if a, err := netip.ParseAddr(v.ProbeAddress); err != nil || !fwvm.Private(netip.PrefixFrom(a, 32)) {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Adresse de la page invalide.")
		}
	}
	if v.ProbeFingerprint != "" {
		if key, err := hex.DecodeString(v.ProbeFingerprint); err != nil || len(key) != sha256.Size || v.ProbeFingerprint != strings.ToLower(v.ProbeFingerprint) {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_FINGERPRINT, "L’empreinte de la clé du certificat doit faire 64 caractères hexadécimaux.")
		}
		if !strings.HasPrefix(v.ProbeUrl, "https://") || v.ProbeSigner != "" {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_FINGERPRINT, "L’empreinte de la clé du certificat va avec une page en https, sans clé de vérification.")
		}
	}
	if v.Reach == agentv1.Reach_REACH_UNSPECIFIED {
		return nil
	}
	if v.ProbeUrl == "" {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Pour reconnaître le lieu, donnez la page qui le reconnaît.")
	}
	u, err := url.Parse(v.ProbeUrl)
	if err != nil {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "L’adresse à vérifier doit être une adresse web (http:// ou https://).")
	}
	address, err := netip.ParseAddr(u.Hostname())
	if err == nil && !fwvm.Private(netip.PrefixFrom(address, 32)) {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Pour reconnaître le lieu, sa page doit être sur une adresse privée, comme 10.1.2.3.")
	}
	https := u.Scheme == "https"
	// Signed, the office is asked at the root of the address of the page,
	// which says nothing of the organisation: the page must be there.
	if v.ProbeSigner != "" && (u.Path != "" && u.Path != "/" || u.RawQuery != "") {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Pour reconnaître le lieu, sa page signée doit être à la racine de son adresse, comme http://10.1.2.3:8080/.")
	}
	if v.Reach == agentv1.Reach_REACH_OFFICE_ONLY {
		// Nothing is learned without a tunnel: the address and the key
		// are given.
		if err != nil {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Pour un accès sur place, donnez la page du lieu par son adresse, comme https://10.1.2.3/.")
		}
		if v.ProbeSigner == "" && v.ProbeFingerprint == "" {
			return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_SIGNER, "Pour un accès sur place, donnez la clé de vérification de la page, ou l’empreinte de la clé de son certificat.")
		}
		return nil
	}
	if v.ProbeSigner == "" && !https {
		return agentipc.FieldError(agentv1.ErrorField_ERROR_FIELD_PROBE_URL, "Pour reconnaître le lieu, sa page doit être en https, ou avoir une clé de vérification.")
	}
	return nil
}
