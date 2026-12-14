package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/netvm"
)

// connectivityConf is where the NetworkManager of the computer reads its
// captive portal test, in /run, never in /etc, which on our ISO only updates
// write: in an added session, only while the Osixia Atoll session counts,
// the Linux keeping its own test the rest of the time (ARCHITECTURE.md 9.4).
var connectivityConf = "/run/NetworkManager/conf.d/91-osixia-atoll-connectivity.conf"

// hostConnectivity gives the NetworkManager of the computer the captive
// portal test of the policy, the same the network VM and the interface use,
// never that of the distribution, which would tell the networks which
// system the computer runs; without test, it tests nothing.
type hostConnectivity struct {
	mu sync.Mutex
	// on: the test of the policy applies, always on our ISO, while the
	// Osixia Atoll session counts in an added session (setOn).
	on bool
	// written is the file last written, "" for none; known once a first
	// apply has set it, a file of an earlier osixia-atoll-agent taken away.
	written string
	known   bool
	// reload tells NetworkManager to read its configuration again.
	reload func(ctx context.Context) error
}

// setOn applies the test of r, or takes it away, as the Osixia Atoll
// session counts or not.
func (h *hostConnectivity) setOn(ctx context.Context, on bool, r netvm.Rules) error {
	h.mu.Lock()
	h.on = on
	h.mu.Unlock()
	return h.apply(ctx, r)
}

// apply writes the test of r when it changed and has NetworkManager read
// it, or takes the file away when off; a computer without NetworkManager is
// left as it is.
func (h *hostConnectivity) apply(ctx context.Context, r netvm.Rules) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	content := ""
	if h.on {
		content = "[connectivity]\nenabled=false\n"
		if r.PortalURL != "" {
			content = fmt.Sprintf("[connectivity]\nenabled=true\nuri=%s\nresponse=%s\ninterval=300\n", r.PortalURL, strings.TrimSpace(r.PortalAnswer))
		}
	}
	if h.known && content == h.written {
		return nil
	}
	if _, err := os.Stat(filepath.Dir(filepath.Dir(connectivityConf))); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if content == "" {
		// Off, as at the start: a file of an earlier osixia-atoll-agent too.
		err := os.Remove(connectivityConf)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		h.written, h.known = "", true
		if err != nil {
			return nil
		}
		return h.reloadNow(ctx)
	}
	if err := os.MkdirAll(filepath.Dir(connectivityConf), 0o755); err != nil {
		return err
	}
	temporary := connectivityConf + ".new"
	// Readable by all whatever the UMask of the agent: NetworkManager may
	// read it under another account.
	if err := os.WriteFile(temporary, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(temporary, 0o644); err != nil {
		return err
	}
	if err := os.Rename(temporary, connectivityConf); err != nil {
		return err
	}
	h.written, h.known = content, true
	return h.reloadNow(ctx)
}

func (h *hostConnectivity) reloadNow(ctx context.Context) error {
	if h.reload != nil {
		return h.reload(ctx)
	}
	return reloadNetworkManager(ctx)
}

func reloadNetworkManager(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "nmcli", "general", "reload", "conf").CombinedOutput(); err != nil {
		return fmt.Errorf("nmcli general reload conf: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
