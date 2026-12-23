package policy

import (
	"errors"
	"slices"
	"strings"
)

const MaxTimeServers = 4

// Public NTS sources of the ISO. Never appended to a configured list.
func DefaultTimeServers() []string {
	return []string{"sth1.nts.netnod.se", "gbg1.nts.netnod.se", "ntppool1.time.nl", "ntppool2.time.nl"}
}

func (c Computer) TimeServerNames() []string {
	if c.TimeServers == nil {
		return DefaultTimeServers()
	}
	return slices.Clone(c.TimeServers.Value)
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
