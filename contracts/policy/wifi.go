package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The Wi-Fi networks of the organisation and its enterprise cable
// (ARCHITECTURE.md 9), of the person's policy, as its private networks:
// osixia-atoll-agent gives them to the network VM, the person needing nothing to
// type but her account on an enterprise network.
//
//   - Imposed, a network is joined as the policy says it, its password that
//     of the policy; the person neither changes nor forgets it.
//   - Proposed, it is added once, then the person's like any other: she may
//     forget it, and a later password of the policy does not replace hers.
//   - An enterprise network gives its method and the domain of its
//     authentication server, never an account: the person gives hers on
//     this computer, and osixia-atoll-agent keeps the method and domain of the
//     policy whatever the interface sends.
//
// The password of a personal network is the one secret of the policy, the
// same for every computer: osixia-atoll-agent keeps it and never gives it back to
// the interface (WithoutSecrets, KeepSecrets). Risk accepted
// (ARCHITECTURE.md 8): the file of an export holds it in clear.

// Kinds of security of a Wi-Fi network of the organisation.
const (
	WiFiOpen       = "open"
	WiFiPersonal   = "personal"
	WiFiEnterprise = "enterprise"
)

// Methods of an enterprise network, those of the network VM.
const (
	MethodPEAP = "peap"
	MethodTTLS = "ttls"
)

// MaxOrgWiFis bounds the Wi-Fi networks of the organisation.
const MaxOrgWiFis = 16

// OrgWiFi is a Wi-Fi network of the organisation.
type OrgWiFi struct {
	// SSID is its name, as broadcast, up to 32 bytes of text.
	SSID string `json:"ssid"`
	// Hidden: it does not broadcast its name.
	Hidden   bool   `json:"hidden,omitempty"`
	Security string `json:"security"`
	// Password of a personal network: 8 to 63 ASCII characters, or 64
	// hexadecimal digits.
	Password   string          `json:"password,omitempty"`
	Enterprise *EnterpriseAuth `json:"enterprise,omitempty"`
}

// EnterpriseAuth is how an enterprise network, Wi-Fi or cable (802.1X),
// signs in: its method, and the domain the certificate of its
// authentication server must be issued for, so that a fake access point
// never receives the password of the person.
type EnterpriseAuth struct {
	Method string `json:"method"`
	Domain string `json:"domain"`
}

var orgWiFiKey = orgVPNKey

func (p Policy) validateOrgWiFis() error {
	if len(p.WiFiNetworks) > MaxOrgWiFis {
		return fmt.Errorf("trop de Wi-Fi dans la politique : %d au plus", MaxOrgWiFis)
	}
	ssids := map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(p.WiFiNetworks)) {
		w := p.WiFiNetworks[key].Value
		if !orgWiFiKey.MatchString(key) {
			return fmt.Errorf("Wi-Fi %q inconnu : un nom en minuscules, chiffres et tirets", key)
		}
		if err := w.validate(); err != nil {
			return fmt.Errorf("Wi-Fi %s : %w", key, err)
		}
		if ssids[w.SSID] {
			return fmt.Errorf("Wi-Fi %s : un autre Wi-Fi de la politique porte ce nom", key)
		}
		ssids[w.SSID] = true
	}
	if p.CableAccount != nil {
		if err := p.CableAccount.Value.validate(); err != nil {
			return fmt.Errorf("câble d’entreprise : %w", err)
		}
	}
	return nil
}

func (w OrgWiFi) validate() error {
	if w.SSID == "" || len(w.SSID) > 32 || strings.ContainsFunc(w.SSID, func(r rune) bool { return r == unicode.ReplacementChar || unicode.IsControl(r) }) {
		return errors.New("nom invalide : 32 octets au plus, sans caractère de contrôle")
	}
	switch w.Security {
	case WiFiOpen:
		if w.Password != "" || w.Enterprise != nil {
			return errors.New("un Wi-Fi ouvert n’a ni mot de passe ni compte")
		}
	case WiFiPersonal:
		if w.Enterprise != nil || !ValidWiFiPassword(w.Password) {
			return errors.New("mot de passe invalide : de 8 à 63 caractères sans accents, ou 64 chiffres hexadécimaux")
		}
	case WiFiEnterprise:
		if w.Password != "" || w.Enterprise == nil {
			return errors.New("un Wi-Fi d’entreprise donne sa méthode et le domaine de son serveur, sans mot de passe")
		}
		return w.Enterprise.validate()
	default:
		return fmt.Errorf("sécurité %q inconnue : open, personal ou enterprise", w.Security)
	}
	return nil
}

var hexDigits = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// ValidWiFiPassword tells a password of a personal network the network VM
// accepts: 8 to 63 bytes of UTF-8, accents included, without control
// character, or 64 hexadecimal digits.
func ValidWiFiPassword(p string) bool {
	if len(p) == 64 {
		return hexDigits.MatchString(p)
	}
	return len(p) >= 8 && len(p) <= 63 && utf8.ValidString(p) && !strings.ContainsFunc(p, unicode.IsControl)
}

func (e EnterpriseAuth) validate() error {
	if e.Method != MethodPEAP && e.Method != MethodTTLS {
		return fmt.Errorf("méthode %q inconnue : peap ou ttls", e.Method)
	}
	if !validServerDomain(e.Domain) {
		return errors.New("domaine du serveur invalide, par exemple radius.exemple.fr")
	}
	return nil
}

// validServerDomain: a name of at least two labels of letters, digits and
// hyphens, as the network VM checks it.
func validServerDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, part := range strings.Split(d, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' ||
			strings.ContainsFunc(part, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
			}) {
			return false
		}
	}
	return true
}

// OrgWiFisNow gives the Wi-Fi networks of the organisation, by their key,
// always imposed (decided on 18 November 2026, ARCHITECTURE.md 8): a Wi-Fi
// the organisation gives follows its policy, its password changed there
// reaching every computer, and the person can still choose another network;
// « proposed », copied once, did not follow. Imposed false in a policy file
// counts for nothing.
func (p Policy) OrgWiFisNow() map[string]Setting[OrgWiFi] {
	if len(p.WiFiNetworks) == 0 {
		return nil
	}
	r := make(map[string]Setting[OrgWiFi], len(p.WiFiNetworks))
	for key, s := range p.WiFiNetworks {
		r[key] = Setting[OrgWiFi]{Value: s.Value, Imposed: true}
	}
	return r
}

// CableAccountNow gives the way the cables sign in, nil for none; always
// imposed, as the Wi-Fi networks of the organisation.
func (p Policy) CableAccountNow() *Setting[EnterpriseAuth] { return fold(p.CableAccount, true) }

// WithoutSecrets gives p without the passwords of its Wi-Fi networks, for
// the interface, which sees a personal network without its password: kept
// by osixia-atoll-agent.
func (p Policy) WithoutSecrets() Policy {
	if len(p.WiFiNetworks) == 0 {
		return p
	}
	p.WiFiNetworks = maps.Clone(p.WiFiNetworks)
	for key, s := range p.WiFiNetworks {
		if s.Value.Password != "" {
			s.Value.Password = ""
			p.WiFiNetworks[key] = s
		}
	}
	return p
}

// KeepSecrets gives p, sent by the interface, the passwords of former,
// the policy kept, where p leaves a personal network of the same key and
// name without one: the interface never had them.
func (p Policy) KeepSecrets(former Policy) Policy {
	if len(p.WiFiNetworks) == 0 {
		return p
	}
	p.WiFiNetworks = maps.Clone(p.WiFiNetworks)
	for key, s := range p.WiFiNetworks {
		f, ok := former.WiFiNetworks[key]
		if ok && s.Value.Security == WiFiPersonal && s.Value.Password == "" && f.Value.Security == WiFiPersonal && f.Value.SSID == s.Value.SSID {
			s.Value.Password = f.Value.Password
			p.WiFiNetworks[key] = s
		}
	}
	return p
}

// hidden stands for a password osixia-atoll-agent keeps, while a policy shown
// without them is checked.
const hidden = "osixia-atoll-agent garde ce mot de passe"

// shownPasswords gives every personal network of the policy data a
// password, for KeepSecrets to check the policy shown.
func shownPasswords(data []byte) map[string]Setting[OrgWiFi] {
	var p struct {
		WiFiNetworks map[string]Setting[OrgWiFi] `json:"wifiNetworks"`
	}
	if json.Unmarshal(data, &p) != nil {
		return nil
	}
	for key, s := range p.WiFiNetworks {
		s.Value.Password = hidden
		p.WiFiNetworks[key] = s
	}
	return p.WiFiNetworks
}

// accents gives the letters of French their plain letter.
var accents = strings.NewReplacer("à", "a", "â", "a", "ä", "a", "ç", "c", "é", "e", "è", "e", "ê", "e", "ë", "e", "î", "i", "ï", "i", "ô", "o", "ö", "o", "ù", "u", "û", "u", "ü", "u", "ÿ", "y", "œ", "oe", "æ", "ae")

// NewWiFiKey is a key for the Wi-Fi network named ssid, not yet in given.
func NewWiFiKey(ssid string, given map[string]Setting[OrgWiFi]) string {
	return newKey(ssid, func(key string) bool { _, taken := given[key]; return taken })
}

// NewVPNKey is a key for the private network named name, not yet in given.
func NewVPNKey(name string, given map[string]OrgVPN) string {
	return newKey(name, func(key string) bool { _, taken := given[key]; return taken })
}

// newKey is a key for the network named name, not taken: its name in
// lower case letters, digits and hyphens.
func newKey(name string, taken func(string) bool) string {
	return newKeyFrom(name, "reseau-", taken)
}

// newKeyFrom is newKey, prefix before a name that does not begin with a
// letter.
func newKeyFrom(name, prefix string, taken func(string) bool) string {
	var b strings.Builder
	for _, r := range accents.Replace(strings.ToLower(name)) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) > 24 {
		base = strings.Trim(base[:24], "-")
	}
	if base == "" || base[0] < 'a' || base[0] > 'z' {
		base = prefix + base
	}
	base = strings.Trim(base, "-")
	key := base
	for i := 2; ; i++ {
		if !taken(key) {
			return key
		}
		key = fmt.Sprintf("%s-%d", base, i)
	}
}
