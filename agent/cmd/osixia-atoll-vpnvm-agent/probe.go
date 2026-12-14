package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/probesign"
)

// Probes of the tunnels (ARCHITECTURE.md 9.1): every probeEvery, each
// tunnel up with a probe asks its address, within probeTime. A tunnel is up
// after a handshake of less than 3 minutes, as osixia-atoll-agent says. The text a
// probe expects is looked for in the first maxBody bytes of the answer.
const (
	probeEvery = 30 * time.Second
	probeTime  = 8 * time.Second
	upFor      = 3 * time.Minute
	maxBody    = 64 << 10
)

// probes keeps the latest result of the probe of each tunnel, and the key
// of its server.
type probes struct {
	mu      sync.Mutex
	worker  probeWorker
	epoch   uint64
	results map[string]vpnvmv1.Probe
	keys    map[string][]byte
	// addresses are the addresses the probes reached at their latest answer.
	addresses map[string]string
	// signed are the latest challenge of each signed probe and its answer,
	// empty without one; busy, the signed probes being asked.
	signed map[string][2][]byte
	busy   map[string]bool
	// asked is the probe each result answers, its address and its text: a
	// new one starts again from no result.
	asked map[string]string
}

func asked(t *vpnvmv1.Tunnel) string { return t.Probe + "\n" + t.ProbeText }

func (p *probes) result(t *vpnvmv1.Tunnel) (vpnvmv1.Probe, []byte, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t.Probe == "" || p.asked[t.Id] != asked(t) {
		return vpnvmv1.Probe_PROBE_UNSPECIFIED, nil, p.addresses[t.Id]
	}
	return p.results[t.Id], p.keys[t.Id], p.addresses[t.Id]
}

func (p *probes) set(epoch uint64, t *vpnvmv1.Tunnel, r vpnvmv1.Probe, key []byte, address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.epoch != epoch {
		return
	}
	if p.results == nil {
		p.results, p.keys, p.asked = map[string]vpnvmv1.Probe{}, map[string][]byte{}, map[string]string{}
	}
	p.results[t.Id], p.keys[t.Id], p.asked[t.Id] = r, key, asked(t)
	p.remember(t, address)
}

// remember keeps the address the probe of t reached, if it answered;
// the caller holds p.mu.
func (p *probes) remember(t *vpnvmv1.Tunnel, address string) {
	if address == "" {
		return
	}
	if p.addresses == nil {
		p.addresses = map[string]string{}
	}
	p.addresses[t.Id] = address
}

// answer asks the signed probe of tunnel with challenge, unless it is
// being asked already, and keeps its answer for osixia-atoll-agent, which checks it.
func (p *probes) answer(tunnel *vpnvmv1.Tunnel, challenge []byte) {
	p.mu.Lock()
	if p.busy == nil {
		p.busy, p.signed = map[string]bool{}, map[string][2][]byte{}
	}
	if p.busy[tunnel.Id] {
		p.mu.Unlock()
		return
	}
	p.busy[tunnel.Id] = true
	epoch := p.epoch
	p.mu.Unlock()
	go func() {
		_, answer, address, err := p.worker.ask(epoch, tunnel, challenge)
		if err != nil {
			answer, address = nil, ""
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.epoch != epoch {
			return
		}
		p.remember(tunnel, address)
		p.signed[tunnel.Id] = [2][]byte{challenge, answer}
		delete(p.busy, tunnel.Id)
	}()
}

// signedAnswer is the latest challenge of the signed probe of t and its
// answer.
func (p *probes) signedAnswer(t *vpnvmv1.Tunnel) (challenge, answer []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !t.ProbeSigned {
		return nil, nil
	}
	s := p.signed[t.Id]
	return s[0], s[1]
}

// run probes the tunnels of t until the end of the VM, one after the other:
// a tunnel down has no result.
func (p *probes) run(t *tunnels) {
	ticker := time.NewTicker(probeEvery)
	defer ticker.Stop()
	for {
		p.mu.Lock()
		epoch := p.epoch
		p.mu.Unlock()
		for _, tunnel := range t.probed() {
			if tunnel.handshake == 0 || time.Since(time.Unix(tunnel.handshake, 0)) > upFor {
				p.set(epoch, tunnel.Tunnel, vpnvmv1.Probe_PROBE_UNSPECIFIED, nil, "")
				continue
			}
			if tunnel.ProbeSigned {
				// Asked with the challenges of osixia-atoll-agent only.
				continue
			}
			key, _, address, err := p.worker.ask(epoch, tunnel.Tunnel, nil)
			result := vpnvmv1.Probe_PROBE_REACHABLE
			if err != nil {
				result = vpnvmv1.Probe_PROBE_UNREACHABLE
			}
			p.set(epoch, tunnel.Tunnel, result, key, address)
		}
		select {
		case <-ticker.C:
		case <-t.changed:
		}
	}
}

// reset cancels old exchanges before a routing/key change. A late result
// cannot become the result of a new configuration using the same ID.
func (p *probes) reset() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.epoch++
	p.results, p.keys, p.asked, p.addresses, p.signed, p.busy = nil, nil, nil, nil, nil, nil
	return p.worker.reset(p.epoch)
}

// ask runs in the web worker and asks the probe through its tunnel: from the
// address of the tunnel, bound to its interface, so that a destination
// outside the tunnel fails rather than going out in clear. An HTTP answer,
// containing the text of the probe if it has one, is reachable. The
// certificate is not checked here, the VM having no authorities and the
// server of the tunnel being authenticated by WireGuard: its key is told
// osixia-atoll-agent, which learns it (ARCHITECTURE.md 9.1). It gives the
// SHA-256 of the public key of its server for https, and the answer to the
// challenge for a signed probe.
func ask(t *vpnvmv1.Tunnel, challenge []byte) (key, answer []byte, reached string, err error) {
	source, ok := tunnelAddress(t)
	if !ok {
		return nil, nil, "", errors.New("no address")
	}
	u, err := url.Parse(t.Probe)
	if err != nil {
		return nil, nil, "", err
	}
	bind := func(_, _ string, c syscall.RawConn) error {
		var inner error
		if err := c.Control(func(fd uintptr) {
			inner = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, vpnvm.Interface(t.Id))
		}); err != nil {
			return err
		}
		return inner
	}
	dialer := &net.Dialer{Timeout: probeTime, Control: bind, LocalAddr: &net.TCPAddr{IP: source.AsSlice()}}
	if _, err := netip.ParseAddr(u.Hostname()); err != nil {
		// A name: asked to the first DNS of the tunnel, through it.
		if len(t.Dns) == 0 {
			return nil, nil, "", errors.New("no DNS")
		}
		server := net.JoinHostPort(t.Dns[0], "53")
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: probeTime, Control: bind}
			if network == "udp" || network == "udp4" {
				d.LocalAddr = &net.UDPAddr{IP: source.AsSlice()}
			} else {
				d.LocalAddr = &net.TCPAddr{IP: source.AsSlice()}
			}
			return probeConn(d.DialContext(ctx, network, server))
		}}
	}
	return fetch(t, challenge, func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", address)
	})
}

// Killing a worker must also discard buffered TCP requests: a FIN alone
// can leave retransmissions alive after a subsequent routing/key change.
func probeConn(conn net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		if err := tcp.SetLinger(0); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// fetch asks the probe of t by dial, with challenge for a signed one, and
// gives the SHA-256 of the public key of its server for https, and the
// answer to the challenge. A new TLS session each time, never resumed: the
// key is that of the server that answers now.
func fetch(t *vpnvmv1.Tunnel, challenge []byte, dial func(ctx context.Context, network, address string) (net.Conn, error)) (key, answer []byte, reached string, err error) {
	address := t.Probe
	if challenge != nil {
		if address, err = probesign.WithChallenge(t.Probe, challenge); err != nil {
			return nil, nil, "", err
		}
	}
	// The address reached, for osixia-atoll-agent, which asks it at the office.
	dialed := func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := probeConn(dial(ctx, network, address))
		if err == nil {
			if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
				reached = a.IP.String()
			}
		}
		return conn, err
	}
	client := &http.Client{
		Timeout: probeTime,
		Transport: &http.Transport{
			Proxy: nil, DialContext: dialed,
			// Without the name of the server (SNI), as osixia-atoll-agent asks it at
			// the office, where nothing of the organisation goes in clear:
			// the key is the same there (ARCHITECTURE.md 9.2).
			DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dialed(ctx, network, address)
				if err != nil {
					return nil, err
				}
				c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
					VerifyConnection: func(s tls.ConnectionState) error {
						if len(s.PeerCertificates) == 0 {
							return errors.New("no certificate")
						}
						sum := sha256.Sum256(s.PeerCertificates[0].RawSubjectPublicKeyInfo)
						key = sum[:]
						return nil
					}})
				if err := c.HandshakeContext(ctx); err != nil {
					conn.Close()
					return nil, err
				}
				return c, nil
			},
			DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
		},
		// The first answer is enough, even a redirection.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get(address)
	if err != nil {
		return nil, nil, "", err
	}
	defer response.Body.Close()
	if challenge != nil {
		// The answer, whole, for osixia-atoll-agent.
		if response.StatusCode != http.StatusOK {
			return nil, nil, "", errors.New(response.Status)
		}
		if answer, err = io.ReadAll(io.LimitReader(response.Body, probesign.MaxAnswer+1)); err != nil || len(answer) > probesign.MaxAnswer {
			return nil, nil, "", errors.New("no answer")
		}
	} else if t.ProbeText != "" {
		body, err := io.ReadAll(io.LimitReader(response.Body, maxBody))
		if err != nil {
			return nil, nil, "", err
		}
		if !bytes.Contains(body, []byte(t.ProbeText)) {
			return nil, nil, "", errors.New("another page")
		}
	}
	if !strings.HasPrefix(t.Probe, "https://") {
		key = nil
	}
	return key, answer, reached, nil
}

// tunnelAddress is the first IPv4 address of the interface of t.
func tunnelAddress(t *vpnvmv1.Tunnel) (netip.Addr, bool) {
	for _, a := range t.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return p.Addr(), true
		}
	}
	return netip.Addr{}, false
}
