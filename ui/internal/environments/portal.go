package environments

import (
	"context"

	"errors"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// portalID names the captive portal VM, osixia-atoll-portal of scripts/vm.sh.
const portalID = "portal"

// vmDir is the directory of the session where the window of a VM keeps its
// files, the banner of the portal page among them.
func vmDir(id string) string {
	return filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "osixia-atoll-vm", id)
}

// Portal opens the page of a captive portal in its VM (ARCHITECTURE.md 9.4):
// a component of the product, not an environment. Each opening restores the
// snapshot of the VM taken with Firefox alone started (scripts/vm.sh), in a
// few seconds, and has it open the address of the policy, in the window of
// osixia-atoll-viewer under a warning banner drawn by the host. The page closes
// with the button of the banner, at the policy deadline, or by Close;
// the VM then stops, and the next opening restores the snapshot again: what
// a session leaves goes away.
type Portal struct {
	// Policy, that of the person of the session, bounds the lifetime of
	// the window (portalMinutes). The agent independently
	// stops the VM and revokes its display, including on policy changes.
	Policy func() policy.Policy
	// OnClose follows the closing of the page, whatever closes it.
	OnClose func()
	// URL is the address the browser opens, that of the captive portal test
	// of the policy, which a portal redirects to its sign-in page; QEMU gives
	// it to the VM through fw_cfg (opt/net.osixia.atoll/url, scripts/vm.sh).
	URL string
	// Waves are the files of the waves of the banner, by name: banner.css,
	// the GTK stylesheet osixia-atoll-viewer reads, and the images it names, the
	// waves of the Osixia Atoll bar (frontend/src/banner.ts). Without
	// banner.css, the banner is plain.
	Waves map[string][]byte
	// WaveStyle tells how the waves show, as chosen in the personalization:
	// still, the banner takes banner-still.css in place of banner.css;
	// hidden, it is plain. Nil, they drift.
	WaveStyle func() (still, hidden bool)
	// Tap gives the tap of the agent the portal VM goes out on, behind its
	// firewall VM (ARCHITECTURE.md 9.4), and whether there is an agent:
	// with one, a VM not built on that tap does not open.
	Tap func() (tap string, agent bool)
	// AgentURL gives the address the agent decided, and whether it answers:
	// then it replaces URL, none opening nothing.
	AgentURL func() (url string, agent bool)
	// Refused tells that the agent keeps the page from opening, by the
	// policy (portalPages): it closes the network of the VM itself, this
	// only spares the person a step bound to fail.
	Refused func() bool
	// RefusedBy names the source of a refusal for the message only.
	RefusedBy func() string
	// Changed follows the answer of a check of Unavailable.
	Changed func()

	mu     sync.Mutex
	open   bool
	cancel context.CancelFunc
	// The last check of Unavailable, for the tap checkedKey.
	checking, checked, unavailable bool
	checkedKey                     string
}

// IsOpen tells whether the page is open.
func (p *Portal) IsOpen() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.open
}

// errUnavailable is what the person reads when this computer cannot show
// the page at all: what is missing goes to the log, for the assistance.
var errUnavailable = errors.New("Cet ordinateur ne peut pas afficher la page de connexion de ce réseau. Choisissez un autre réseau si vous le pouvez.")

// errRefused is what the person reads when the policy keeps the page from
// opening.
var errRefused = errors.New(portalRefusal(policy.SetByAdministrator))

func portalRefusal(by string) string {
	return "La page de connexion de ce réseau n’est pas autorisée " + by + ". Choisissez un autre réseau si vous le pouvez."
}

// IsRefused tells whether the policy keeps the page from opening.
func (p *Portal) IsRefused() bool { return p.Refused != nil && p.Refused() }

// check tells whether the page can open on this computer: the viewer, and
// osixia-atoll-agent, which pilots the VM in qemu:///system (ARCHITECTURE.md 9.4),
// telling its image installed and its tap given. Nothing here grants
// anything: it only spares the person a step bound to fail; the opening is
// checked again by osixia-atoll-agent.
func (p *Portal) check() error {
	if p.IsRefused() {
		if p.RefusedBy != nil {
			by := p.RefusedBy()
			if by == "" {
				return errors.New("Les pages de connexion sont désactivées dans vos réglages réseau.")
			}
			return policy.Refused(errRefused, by, portalRefusal(by))
		}
		return errRefused
	}
	// No test address, nothing to open: osixia-atoll-agent opens only that one.
	address := p.URL
	if p.AgentURL != nil {
		if u, agent := p.AgentURL(); agent {
			address = u
		}
	}
	if address == "" {
		log.Print("portal: no test address")
		return errUnavailable
	}
	if _, err := exec.LookPath("osixia-atoll-viewer"); err != nil {
		log.Printf("portal: osixia-atoll-viewer: %v", err)
		return errUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	r, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PORTAL_STATE})
	if err != nil {
		log.Printf("portal: %v", err)
		return errors.New("La page de connexion n’a pas pu s’ouvrir.")
	}
	if !r.PortalReady {
		log.Print("portal: osixia-atoll-agent cannot open it: no image (scripts/vm.sh image portal, then make dev), no firewall VM, or no test address")
		return errUnavailable
	}
	return nil
}

// Unavailable tells whether the page of a portal detected cannot open, so
// that the interface says so instead of offering a step bound to fail. The
// check runs in the background, once per portal detected and tap of the
// agent, and calls Changed with its answer: until then, the last answer
// holds, possible at first, its opening checking again.
func (p *Portal) Unavailable() bool {
	key := ""
	if p.Tap != nil {
		key, _ = p.Tap()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.checked && p.checkedKey == key {
		return p.unavailable
	}
	if !p.checking {
		p.checking = true
		go p.recheck(key)
	}
	return p.unavailable
}

func (p *Portal) recheck(key string) {
	err := p.check()
	// libvirt that does not answer now says nothing of what is built.
	unavailable := errors.Is(err, errUnavailable)
	p.mu.Lock()
	p.checking, p.checked, p.checkedKey, p.unavailable = false, true, key, unavailable
	p.mu.Unlock()
	if p.Changed != nil {
		p.Changed()
	}
}

// Forget drops the last check, once no portal asks anything any more: a VM
// built meanwhile is seen at the next portal.
func (p *Portal) Forget() {
	p.mu.Lock()
	p.checked, p.unavailable = false, false
	p.mu.Unlock()
}

func (p *Portal) windowTimeout() time.Duration {
	var applied policy.Policy
	if p.Policy != nil {
		applied = p.Policy()
	}
	return time.Duration(applied.PortalDurationMinutes()) * time.Minute
}

// Open shows the window of the page at once, titled title for the labwc
// rules of the interface, at width by height, and restores the VM in the
// background (restore). network names the network in the banner; the
// window takes width and height pixels of its screen, its banner at zoom,
// the size of that screen.
func (p *Portal) Open(network, title string, width, height int, zoom float64) error {
	p.mu.Lock()
	open := p.open
	p.mu.Unlock()
	if open {
		return nil
	}
	if err := p.check(); err != nil {
		return err
	}
	// The banner of the window, beside the files of the session.
	dir := vmDir(portalID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("portal: %v", err)
		return errors.New("La page de connexion n’a pas pu s’ouvrir.")
	}
	exe, _ := exec.LookPath("osixia-atoll-viewer")
	// The window shows at once and waits for the VM, which the snapshot
	// restores meanwhile.
	vctx, stop := context.WithTimeout(context.Background(), p.windowTimeout())
	args := []string{"--handoff", agentipc.PortalDisplaySocket, "--id", portalID,
		"--environment", "Portail captif", "--banner", portalBanner(network), "--title", title,
		"--width", strconv.Itoa(width), "--height", strconv.Itoa(height), "--zoom", strconv.FormatFloat(zoom, 'f', -1, 64)}

	waves, hidden := p.Waves, false
	if p.WaveStyle != nil {
		var still bool
		if still, hidden = p.WaveStyle(); still && waves["banner-still.css"] != nil {
			waves = maps.Clone(waves)
			waves["banner.css"] = waves["banner-still.css"]
		}
	}
	if err := writeWaves(dir, waves); err != nil {
		log.Printf("portal: %v", err)
	} else if waves["banner.css"] != nil && !hidden {
		args = append(args, "--waves", dir)
	}
	cmd := exec.CommandContext(vctx, exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		stop()
		return errors.New("L’affichage de la page de connexion a échoué.")
	}
	p.mu.Lock()
	p.open, p.cancel = true, stop
	p.mu.Unlock()
	go func() {
		if err := cmd.Wait(); err != nil && vctx.Err() == nil {
			log.Printf("portal: viewer: %v", err)
		}
		p.Close()
	}()
	go p.restore()
	return nil
}

// restore has osixia-atoll-agent open the page: its VM restored from its snapshot
// on the address of the policy, the first time after taking it. A page
// closed meanwhile stops the VM again.
func (p *Portal) restore() {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if _, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PORTAL_OPEN}); err != nil {
		log.Printf("portal: %v", err)
		p.Close()
		return
	}
	if !p.IsOpen() {
		p.destroy()
	}
}

// portalBanner is the warning above the page: it names the network and
// recalls that the page does not come from the organisation.
func portalBanner(network string) string {
	page := "Page de connexion de ce réseau"
	if network != "" {
		page = "Page de connexion du réseau « " + network + " »"
	}
	return page + " — elle vient de ce lieu. N’y saisissez que ce qu’il vous a donné, jamais le mot de passe de vos comptes."
}

// Close closes the page and stops the VM.
func (p *Portal) Close() {
	p.mu.Lock()
	open, cancel := p.open, p.cancel
	p.open, p.cancel = false, nil
	p.mu.Unlock()
	if !open {
		return
	}
	cancel()
	p.destroy()
	if p.OnClose != nil {
		p.OnClose()
	}
}

func (p *Portal) destroy() {
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.RequestTime)
	defer cancel()
	if _, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_PORTAL_CLOSE}); err != nil {
		log.Printf("portal: close: %v", err)
	}
}

// writeWaves writes the files of the waves of the banner in dir, where
// osixia-atoll-viewer reads them.
func writeWaves(dir string, files map[string][]byte) error {
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(name)), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
