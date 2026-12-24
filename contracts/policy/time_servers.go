package policy

import (
	_ "embed" // time_authority.pem
	"errors"
	"slices"
	"strings"
)

const MaxTimeServers = 4

// Public NTS sources of the ISO. Never appended to a configured list.
func DefaultTimeServers() []string {
	return []string{"sth1.nts.netnod.se", "gbg1.nts.netnod.se", "ntppool1.time.nl", "ntppool2.time.nl"}
}

// timeAuthority is the public root that certifies them, ISRG Root X1 of
// Let's Encrypt: given to the time client alone, no other program of the ISO
// trusts it (ARCHITECTURE.md 11.6.3, « Mise à l’heure »).
//
//go:embed time_authority.pem
var timeAuthority string

// TimeServers are the servers that give the time, with the authority that
// certifies them: one setting, neither goes without the other.
type TimeServers struct {
	Names []string `json:"names"`
	// Authority is the root of the organization, in PEM, that alone
	// certifies them then; empty, the one of the servers by default.
	Authority string `json:"authority,omitempty"`
}

// Root is the certificate, in PEM, that alone certifies the servers.
func (t TimeServers) Root() string {
	if t.Authority == "" {
		return timeAuthority
	}
	return t.Authority
}

func (t TimeServers) Validate() error {
	if err := ValidateTimeServers(t.Names); err != nil {
		return err
	}
	return EnterpriseAuth{CA: t.Authority}.validateAuthority()
}

// TimeSources are the servers in force.
func (c Computer) TimeSources() TimeServers {
	if c.TimeServers == nil {
		return TimeServers{Names: DefaultTimeServers()}
	}
	return TimeServers{Names: slices.Clone(c.TimeServers.Value.Names), Authority: c.TimeServers.Value.Authority}
}

func (c Computer) TimeServersImposed() bool {
	return c.Locked["timeServers"] != "" || Imposed(c.TimeServers, c.Imposed)
}

// Only canonical host names, never addresses, ports or chrony directives.
// A final label containing a letter also excludes legacy numeric IPv4 forms.
func ValidateTimeServers(names []string) error {
	if len(names) < 1 || len(names) > MaxTimeServers {
		return errors.New("Indiquez entre un et quatre serveurs d’heure.")
	}
	for i, n := range names {
		if !validServerDomain(n) || strings.ToLower(n) != n || !validTimeSuffix(n[strings.LastIndexByte(n, '.')+1:]) {
			return errors.New("Vérifiez le nom du serveur d’heure. Indiquez un nom comme heure.example.org, sans espace ni numéro de port.")
		}
		if slices.Contains(names[:i], n) {
			return errors.New("Chaque serveur d’heure ne doit apparaître qu’une fois.")
		}
	}
	return nil
}

// Exclude decimal and hexadecimal numeric addresses accepted by libc.
func validTimeSuffix(label string) bool {
	return strings.ContainsAny(label, "abcdefghijklmnopqrstuvwxyz") && !strings.HasPrefix(label, "0x")
}
