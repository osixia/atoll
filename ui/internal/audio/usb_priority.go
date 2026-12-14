package audio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/ui/internal/oscommand"
)

const ReducedUSBPriority = 100
const usbPriorityFile = "90-osixia-atoll-usb-priority.conf"

// Only session selection changes, never graph-driver scheduling, capture
// authorization, routes, manual preferences or a model-specific exception.
const usbPriorityRules = `# Managed by Osixia Atoll: optional USB session priority.
monitor.alsa.rules = [
  {
    matches = [
      { node.name = "~alsa_output.usb.*" }
      { node.name = "~alsa_input.usb.*" }
    ]
    actions = { update-props = { priority.session = 100 } }
  }
]
`

type USBPriorityState struct {
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	Error     string `json:"error"`
}

type USBPriorityPolicy struct {
	mu    sync.Mutex
	path  string
	run   func(context.Context, string, ...string) (string, error)
	state USBPriorityState
}

func NewUSBPriorityPolicy() *USBPriorityPolicy {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = ""
	}
	path := ""
	if dir != "" {
		path = filepath.Join(dir, "wireplumber", "wireplumber.conf.d", usbPriorityFile)
	}
	return newUSBPriorityPolicy(path, oscommand.Run)
}

var wireplumberVersion = regexp.MustCompile(`(?:wireplumber|libwireplumber)[^0-9]*([0-9]+)\.([0-9]+)`)

func newUSBPriorityPolicy(path string, run func(context.Context, string, ...string) (string, error)) *USBPriorityPolicy {
	p := &USBPriorityPolicy{path: path, run: run}
	on, err := p.read()
	p.state.Enabled = on
	if err != nil {
		p.state.Error = "Ce réglage audio ne peut pas être lu. Vos réglages actuels sont conservés."
		return p
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	version, err := run(ctx, "/usr/bin/wireplumber", "--version")
	match := wireplumberVersion.FindStringSubmatch(version)
	if err == nil && len(match) == 3 {
		major, _ := strconv.Atoi(match[1])
		minor, _ := strconv.Atoi(match[2])
		p.state.Available = major > 0 || minor >= 5
	}
	if !p.state.Available {
		p.state.Error = "Ce réglage nécessite une version plus récente du service audio."
	}
	return p
}

func (p *USBPriorityPolicy) Current() USBPriorityState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

// Set writes/removes only our exact fragment. WirePlumber needs to recreate
// ALSA nodes to load it. PipeWire and the agent's capture gate remain running.
func (p *USBPriorityPolicy) Set(on bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	previous, err := p.read()
	if err != nil {
		return errors.New("Ce réglage audio a été modifié ailleurs. Il reste inchangé.")
	}
	if previous == on {
		p.state.Enabled = on
		return nil
	}
	if on && !p.state.Available {
		return errors.New(p.state.Error)
	}
	if err := p.write(on); err != nil {
		return errors.New("Le réglage audio n’a pas pu être enregistré.")
	}
	restart := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := p.run(ctx, "/usr/bin/systemctl", "--user", "restart", "wireplumber.service")
		return err
	}
	if err := restart(); err != nil {
		// Roll back the fragment and try to restore the previous session once.
		if restore := p.write(previous); restore != nil {
			p.state.Available = false
			p.state.Enabled = on
			p.state.Error = "Le réglage précédent n’a pas pu être rétabli. Relancez le service audio."
			return errors.New(p.state.Error)
		}
		p.state.Enabled = previous
		if err := restart(); err != nil {
			return errors.New("Le service audio ne répond pas. Le réglage précédent a été conservé.")
		}
		return errors.New("Le changement n’a pas pu être appliqué. Le réglage précédent a été rétabli.")
	}
	p.state.Enabled = on
	p.state.Error = ""
	return nil
}

func (p *USBPriorityPolicy) read() (bool, error) {
	if p.path == "" {
		return false, errors.New("no configuration directory")
	}
	file, err := os.OpenFile(p.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return false, errors.New("not an owned fragment")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || !bytes.Equal(data, []byte(usbPriorityRules)) {
		return false, errors.New("fragment changed outside Atoll")
	}
	return true, nil
}

func (p *USBPriorityPolicy) write(on bool) error {
	if !on {
		err := os.Remove(p.path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(p.path), ".osixia-atoll-usb-priority-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(usbPriorityRules); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), p.path)
}
