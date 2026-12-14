package desktop

import (
	"context"
	"errors"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/qrcode"
)

// The people of the computer (ARCHITECTURE.md 2.1, 6.0.1): osixia-atoll-agent keeps
// them, the interface shows them and passes what the administrator asks.
// Adding one is for our ISO alone: an added session has one person by
// account.

func (a *App) persons() []agentclient.Person {
	if a.Agent == nil {
		return nil
	}
	return a.Agent.Persons()
}

// personsAddable tells whether people may be added here: on our ISO.
func (a *App) personsAddable() bool {
	return a.onISO()
}

// onISO tells whether Osixia Atoll runs on our ISO, as osixia-atoll-agent says.
func (a *App) onISO() bool {
	return a.Agent != nil && a.Agent.Installation() == agentv1.Installation_INSTALLATION_ISO
}

// canLogout: the session of this computer, or that of development, may be
// closed, except on our ISO, which offers only to turn off, lock and
// restart (ARCHITECTURE.md 11.1.2).
func (a *App) canLogout() bool {
	return (os.Getenv("OSIXIA_ATOLL_SESSION") != "" || devSession()) && !a.onISO()
}

// usbFallback is the setting of the computer that keeps the keyboards and
// mice of rescue, shown on our ISO only (ARCHITECTURE.md 11.6.1): in an
// added session, the computer always takes the USB back.
func (a *App) usbFallback() *bool {
	if !a.personsAddable() {
		return nil
	}
	on := a.computer().USBFallback()
	return &on
}

// AddPerson adds a person named name, whose policy starts as that of from
// (empty for none), in the administrator mode; their identifier.
func (p *API) AddPerson(name, from string) (string, error) {
	var id string
	err := p.adminCall(func(ctx context.Context) error {
		var err error
		id, err = p.app.Agent.AddPerson(ctx, strings.TrimSpace(name), from)
		return err
	})
	return id, err
}

// RenamePerson names the person id, in the administrator mode.
func (p *API) RenamePerson(id, name string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.RenamePerson(ctx, id, strings.TrimSpace(name)) })
}

// StartPerson makes the next start that of id, « Commencer maintenant »: the
// page then restarts the computer (Shutdown).
func (p *API) StartPerson(id string) error {
	return p.adminCall(func(ctx context.Context) error { return p.app.Agent.StartPerson(ctx, id) })
}

// ActivationCode is a code for id to start with, « Plus tard », and the same
// as a QR code of the code alone, which a telephone copies as is, drawn on
// demand by the page.
type ActivationCode struct {
	Code string      `json:"code"`
	QR   qrcode.Code `json:"qr"`
}

// NewActivationCode draws an activation code for id, which replaces the one
// before; shown once.
func (p *API) NewActivationCode(id, administratorCode string) (ActivationCode, error) {
	var code string
	err := p.adminCall(func(ctx context.Context) error {
		var err error
		code, err = p.app.Agent.ActivationCode(ctx, id, administratorCode)
		return err
	})
	if err != nil {
		return ActivationCode{}, err
	}
	qr, _ := qrcode.Draw(codeGroups(code))
	return ActivationCode{Code: code, QR: qr}, nil
}

// codeGroups writes a code by groups of four, as it is shown and copied.
func codeGroups(code string) string {
	var groups []string
	for i := 0; i < len(code); i += 4 {
		groups = append(groups, code[i:min(i+4, len(code))])
	}
	return strings.Join(groups, "-")
}

// CodeQR draws, on demand, the QR code of a code the computer has just
// given (an export code, an activation code after an import): the code
// alone, by groups, of the 32 letters and digits these codes use, nothing
// else drawn.
func (p *API) CodeQR(code string) (qrcode.Code, error) {
	code = strings.ToUpper(strings.ReplaceAll(code, "-", ""))
	if code == "" || len(code) > 64 || strings.Trim(code, "0123456789ABCDEFGHJKMNPQRSTVWXYZ") != "" {
		return qrcode.Code{}, errors.New("Ce code ne peut pas s’afficher en QR code.")
	}
	return qrcode.Draw(codeGroups(code))
}

func (p *API) RemovePerson(id string) error {
	if p.app.Agent == nil {
		return errNoAgent
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	err := p.app.Agent.RemovePerson(ctx, id)
	p.app.publishAll()
	return err
}

// AccountName is the name of the Linux account of the session: its full
// name, as its login screen shows it, else its login. It names the person
// of a session added to a Linux, who is not renamed there: shown, never
// written (ARCHITECTURE.md 2.1). Empty on our ISO, where the account
// is common to all the persons and names none of them.
func (p *API) AccountName() string {
	if p.app.personsAddable() {
		return ""
	}
	return AccountName()
}

// AccountName is the name of the Linux account this program runs as: its
// full name, else its login, bounded as a name a person chooses; empty
// when unknown. Only for a session added to a Linux.
func AccountName() string {
	u, err := user.Current()
	if err != nil {
		return ""
	}
	full, _, _ := strings.Cut(u.Name, ",")
	name := strings.TrimSpace(full)
	if name == "" {
		name = u.Username
	}
	// As long as a name a person chooses, at most.
	if r := []rune(name); len(r) > 64 {
		name = string(r[:64])
	}
	return name
}

// agentDisplays keeps the copy of the screens at the computer by
// osixia-atoll-agent, on our ISO (display.ComputerCopy).
type agentDisplays struct{ a *App }

func (d agentDisplays) Kept() bool { return d.a.onISO() }

func (d agentDisplays) ReadDisplays() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.a.Agent.ReadDisplays(ctx)
}

func (d agentDisplays) SaveDisplays(layout []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.a.Agent.SaveDisplays(ctx, layout)
}
