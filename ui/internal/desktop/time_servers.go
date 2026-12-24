package desktop

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

type TimeServers struct {
	Names    []string `json:"names"`
	Defaults []string `json:"defaults"`
	Imposed  bool     `json:"imposed"`
	// Authority is the certificate of the organization for them, nil for
	// the one Atoll gives.
	Authority *AuthorityView `json:"authority,omitempty"`
}

// TimeServersInput are the servers a person gives, none for those by
// default. OwnAuthority: certified by the certificate of the organization,
// read from Certificate on a key, or the one kept without a file.
type TimeServersInput struct {
	Names        []string `json:"names"`
	OwnAuthority bool     `json:"ownAuthority"`
	Certificate  *USBFile `json:"certificate"`
}

func (a *App) timeServers() *TimeServers {
	if !a.onISO() {
		return nil
	}
	c := a.computer()
	t := c.TimeSources()
	return &TimeServers{Names: t.Names, Defaults: policy.DefaultTimeServers(), Imposed: c.TimeServersImposed(),
		Authority: authorityView(policy.EnterpriseAuth{CA: t.Authority})}
}

// SetTimeServers uses the reserved computer operation only for a change
// by the administrator. The agent checks both operations independently.
func (p *API) SetTimeServers(input TimeServersInput, imposed, administrator bool) error {
	a := p.app
	if !a.onISO() {
		return errors.New("Cet ordinateur gère lui-même sa mise à l’heure.")
	}
	t := policy.TimeServers{Names: slices.Clone(input.Names)}
	for i, n := range t.Names {
		t.Names[i] = strings.ToLower(strings.TrimSpace(n))
	}
	if len(t.Names) > 0 {
		if err := policy.ValidateTimeServers(t.Names); err != nil {
			return err
		}
		if input.OwnAuthority {
			var err error
			if t.Authority, err = a.timeAuthority(input.Certificate); err != nil {
				return err
			}
		}
	}
	if !administrator {
		if imposed {
			return errImposed
		}
		return a.editPolicyBy(func(ctx context.Context) error { return a.Agent.SetTimeServers(ctx, t) })
	}
	return a.editComputer(func(c *policy.Computer) error {
		*c = c.Normalized()
		c.TimeServers = nil
		if len(t.Names) > 0 || imposed {
			if len(t.Names) == 0 {
				t.Names = policy.DefaultTimeServers()
			}
			c.TimeServers = &policy.Setting[policy.TimeServers]{Value: t, Imposed: imposed}
		}
		return nil
	})
}

// timeAuthority is the certificate of the organization for its time
// servers: the one in file, valid now, or the one kept without a file.
func (a *App) timeAuthority(file *USBFile) (string, error) {
	if file == nil {
		if kept := a.computer().TimeSources().Authority; kept != "" {
			return kept, nil
		}
		return "", errors.New("Choisissez le certificat de l’organisation, sur une clé USB.")
	}
	ca, err := a.authority(ServerInput{OwnAuthority: true, Certificate: file})
	if err != nil {
		return "", err
	}
	return ca, policy.AuthorityInForce(policy.EnterpriseAuth{CA: ca}.Authority(), time.Now())
}
