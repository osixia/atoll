package hostsettings

import (
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/osixia/atoll/ui/internal/settings"
)

// The captive portal test of the host (ARCHITECTURE.md 9.4). NetworkManager
// tests the connectivity with an address of the distribution; a portal that
// does not resolve it makes the network look limited, not behind a portal.
// On a limited network, the host then tests the address of the policy
// itself (Host.PortalCheck): an answer other than the one expected, such as
// a redirection to the sign-in page, tells a portal. The test only detects:
// no security decision depends on it.

// A test result is kept this long, then tested again at the next refresh.
const portalProbeFor = 15 * time.Second

// probe is the last test of a limited connection.
type probe struct {
	connection dbus.ObjectPath
	name       string
	at         time.Time
	portal     bool
	running    bool
}

// probePortal tests the connectivity with check, in plain HTTP, without
// following redirections.
func probePortal(check settings.PortalCheck) bool {
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(check.URL)
	if err != nil {
		// No answer at all: nothing to sign in to.
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	return resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != strings.TrimSpace(check.Answer)
}

// checkPortal marks the network behind a portal when the test of its limited
// connection found one, and tests it again in the background when the result
// is old or of another connection. The caller holds h.mu.
func (h *Host) checkPortal(conn *dbus.Conn) {
	h.checkLimited(conn, false)
}

func (h *Host) checkLimited(conn *dbus.Conn, repeat bool) {
	c := h.net.limited
	if c == "" || !repeat && h.net.Portal.Detected {
		return
	}
	if h.cards() != nil {
		return
	}
	check := h.PortalCheck
	if h.AgentPortal != nil {
		if agent, ok := h.AgentPortal(); ok {
			check = agent
		}
	}
	if check.URL == "" {
		return
	}
	p := h.probe
	if p.connection == c && !p.at.IsZero() {
		if p.portal {
			h.net.Portal = settings.Portal{Detected: true, Network: p.name}
		}
		if !repeat && time.Since(p.at) < portalProbeFor {
			return
		}
	}
	if p.running {
		return
	}
	h.probe.running = true
	// The refresh that follows applies the result, and reports it if it
	// changes what the interface shows.
	go func() {
		portal := probePortal(check)
		name := primaryName(conn, c)
		h.mu.Lock()
		h.probe = probe{connection: c, name: name, at: time.Now(), portal: portal}
		changed := h.changed
		h.mu.Unlock()
		h.refresh(conn, changed, readNM)
	}()
}

// ProbeLimited repeats only the supplementary HTTP test at the agent's
// request. No privileged process reads the response to this test.
func (h *Host) ProbeLimited() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conn != nil {
		h.checkLimited(h.conn, true)
	}
}

// retestPortal makes the next refresh test the limited connection again,
// keeping the last result until then.
func (h *Host) retestPortal() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.probe.at = h.probe.at.Add(-portalProbeFor)
}
