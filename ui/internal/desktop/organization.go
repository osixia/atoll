package desktop

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// organizationEditable tells whether the organisation may be changed here
// (ARCHITECTURE.md 2.1): in the administrator mode, or on a computer
// without its code; osixia-atoll-agent decides.
func (a *App) organizationEditable() bool {
	s := a.admin()
	return !s.Protected || s.Open
}

// organization is the organisation of this computer, nil while nobody
// named it.
func (a *App) organization() *policy.Organization {
	o := a.organizationNow()
	if o.Name == "" {
		return nil
	}
	return &o
}

// SetOrganization names the organisation of this computer, with its logo,
// empty for none; its assistance and its public catalogs stay.
func (p *API) SetOrganization(name, logo string) error {
	name = strings.TrimSpace(name)
	return p.app.editOrganization(func(o *policy.Organization) error {
		if name == "" && (o.Support != nil || len(o.PublicCatalogs) != 0) {
			return errOrganizationKept
		}
		o.Name, o.Logo = name, logo
		if name == "" {
			o.Logo = ""
		}
		return nil
	})
}

// ImportOrganizationFile gives osixia-atoll-agent a new organization file
// chosen on a key, in the administrator mode, which it checks and takes
// with the export folder beside it, then the documents read again. It
// gives what changed, in the words of the person.
func (p *API) ImportOrganizationFile(file agentclient.USBFile) ([]string, error) {
	if p.app.Agent == nil {
		return nil, errors.New("Le service Osixia Atoll ne répond pas.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.TransferRequestTime)
	defer cancel()
	changes, err := p.app.Agent.ImportOrganizationFile(ctx, file)
	if err != nil {
		return nil, err
	}
	p.app.readDocumentsAgain(ctx)
	p.app.publishAll()
	return changes, nil
}

var errOrganizationKept = errors.New("L’organisation garde son nom tant qu’elle donne son assistance ou des catalogues.")

// publicName is the name of the computer, on its screens and for the
// network and the Bluetooth devices around (ARCHITECTURE.md 8.4), empty for
// the neutral one: that of the configuration of the computer.
func (a *App) publicName() string {
	if n := a.computer().PublicName; n != nil {
		return n.Value
	}
	return ""
}

// SetPublicName names the computer, for every person, in its configuration;
// empty, the neutral name. osixia-atoll-agent keeps it and applies it.
func (p *API) SetPublicName(name string) error {
	name = strings.TrimSpace(name)
	if err := policy.ValidatePublicName(name); err != nil {
		return err
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		c.PublicName = nil
		if name != "" {
			c.PublicName = &policy.Setting[string]{Value: name}
		}
		return nil
	})
}

// powerSaving tells that the energy profile saves energy: the waves then
// stand still, whatever the person chose, as moving they would keep the
// processor and the graphics busy for nothing.
func (a *App) powerSaving() bool { return a.power().ActiveProfile == "power-saver" }

// SetOrganizationSupport gives the assistance of the organisation, shown by
// the page À propos and on the start screen; all empty for none.
func (p *API) SetOrganizationSupport(name, hours, phone, email string) error {
	s := &policy.Support{Name: strings.TrimSpace(name), Hours: strings.TrimSpace(hours), Phone: strings.TrimSpace(phone), Email: strings.TrimSpace(email)}
	return p.app.editOrganization(func(o *policy.Organization) error {
		if *s == (policy.Support{}) {
			o.Support = nil
			return nil
		}
		if o.Name == "" {
			return errors.New("Indiquez d’abord le nom de l’organisation.")
		}
		if err := s.Validate(); err != nil {
			return err
		}
		o.Support = s
		return nil
	})
}

// BeforeOpening is what the computer lets in before a session opens
// (ARCHITECTURE.md 2.1): the keyboards and mice in USB and in Bluetooth.
type BeforeOpening struct {
	USB       bool `json:"usb"`
	Bluetooth bool `json:"bluetooth"`
}

func (a *App) beforeOpening() BeforeOpening {
	c := a.computer()
	return BeforeOpening{USB: c.USBBeforeOpening(), Bluetooth: c.BluetoothBeforeOpening()}
}

// SetBeforeOpening, in the administrator mode, lets the keyboards and mice
// in, or not, before a session opens.
func (p *API) SetBeforeOpening(usb, bluetooth bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.BeforeOpening = &policy.Setting[policy.BeforeOpening]{Value: policy.BeforeOpening{USBOff: !usb, BluetoothOff: !bluetooth}, Imposed: true}
		return nil
	})
}

// SetUSBFallback, in the administrator mode, lets the computer take back
// its USB plugs for its keyboards and mice when their protection keeps
// failing, or not (ARCHITECTURE.md 11.6.1, « Défaillance »).
func (p *API) SetUSBFallback(on bool) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		c.USBFallbackOff = &policy.Setting[bool]{Value: !on, Imposed: true}
		return nil
	})
}

// SetOrganizationBackground gives the organisation the picture f of a key,
// behind the waves and on the start screen.
func (p *API) SetOrganizationBackground(f USBFile) error {
	picture, err := p.readPicture(f)
	if err != nil {
		return err
	}
	return p.app.giveBackground(picture)
}

// RemoveOrganizationBackground takes the picture of the organisation away.
func (p *API) RemoveOrganizationBackground() error {
	return p.app.editOrganization(func(o *policy.Organization) error {
		o.Background = ""
		return nil
	})
}

// SetOwnBackgrounds lets each person choose her picture, or keeps that of
// the organisation for all.
func (p *API) SetOwnBackgrounds(own bool) error {
	return p.app.editOrganization(func(o *policy.Organization) error {
		o.BackgroundFixed = !own
		return nil
	})
}

// giveBackground hands picture to osixia-atoll-agent as a file, then names it in
// the organisation.
func (a *App) giveBackground(picture []byte) error {
	if a.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	print, err := a.Agent.PutPolicyFile(ctx, picture)
	if err != nil {
		return err
	}
	return a.editOrganization(func(o *policy.Organization) error {
		o.Background = policy.FileRef(print)
		return nil
	})
}

// OrganizationBackground is whether the organisation gives a picture, and
// whether each person may choose hers.
type OrganizationBackground struct {
	Given bool `json:"given"`
	Own   bool `json:"own"`
	// Version changes with the picture, for the pages to ask it again; 0
	// while it is not here.
	Version int64 `json:"version"`
	// Mine is whether the person shows hers, or none, instead.
	Mine bool `json:"mine"`
}

func (a *App) organizationBackground() OrganizationBackground {
	o := a.organizationNow()
	r := OrganizationBackground{Given: o.Background != "", Own: !o.BackgroundFixed, Mine: !o.BackgroundFixed && a.Preferences.Chosen(preferences.ChosenBackground)}
	if print, ok := policy.FilePrint(o.Background); ok && OrganizationBackgroundFile() != "" {
		r.Version, _ = strconv.ParseInt(print[:15], 16, 64)
	}
	return r
}

// UseOrganizationBackground forgets the picture of the person: that of the
// organisation shows again.
func (p *API) UseOrganizationBackground() error {
	err := p.app.Preferences.ForgetBackground()
	p.app.refreshBackground()
	p.app.publishAll()
	return err
}

// CheckSecurityKey tells, once it differs from seen or after a few
// seconds, whether a security key is plugged in and has a code, for the
// code asked when the space opens by it.
func (p *API) CheckSecurityKey(seen agentclient.KeyCheck) (agentclient.KeyCheck, error) {
	if p.app.Agent == nil {
		return seen, errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	return p.app.Agent.CheckSecurityKey(ctx, seen)
}

// ChangeSecret consumes the authorization of step one, then installs the
// new access. The ticket never substitutes for an agent-side verification.
func (p *API) ChangeSecret(ticket, secret string, useKey bool) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	err := p.app.Agent.FinishVaultChange(ctx, ticket, secret, useKey)
	p.app.publishAll()
	return err
}

// VerifySecret is step one: only the agent verifies the current access.
func (p *API) VerifySecret(current string) (string, error) {
	if p.app.Agent == nil {
		return "", errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	ticket, err := p.app.Agent.AuthorizeVaultChange(ctx, current)
	p.app.publishAll()
	return ticket, err
}
func (p *API) CancelSecretChange(ticket string) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	return p.app.Agent.CancelVaultChange(ctx, ticket)
}
