package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	dnsv1 "github.com/osixia/atoll/agent/internal/dnsproto/v1"
	"github.com/osixia/atoll/agent/internal/fwvm"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/contracts/frame"
	"golang.org/x/sys/unix"
)

const (
	dnsSocket    = "/run/osixia-atoll-dns.sock"
	dnsFrame     = 512
	dnsAddresses = 32
	dnsTime      = 3 * time.Second
)

var errResolver = errors.New("invalid DNS worker exchange")

// Each Apply or Refresh uses one short-lived worker, opened lazily for
// all names in that operation. No worker survives a change of network.
type serverDNS struct {
	firewall bool
	resolve  func(context.Context, string) ([]netip.Addr, error)
	conn     net.Conn
	// asked counts the names asked on conn: the worker answers at most
	// MaxVPNs+maxTimeServers of them, then ends, so a new one is opened
	// before (failed names are not kept and may be asked again).
	asked   int
	answers map[string][]netip.Addr
	// dial opens a worker; nil for its socket.
	dial func(context.Context) (net.Conn, error)
}

func (l *Linux) serverDNS() *serverDNS {
	return &serverDNS{firewall: l.NetworkVM, resolve: l.Resolve}
}

func (s *serverDNS) close() {
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
}

func serverName(host string) bool {
	return len(host) <= 253 && gate.ValidDomain(strings.TrimSuffix(host, "."))
}

func (s *serverDNS) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if !serverName(host) {
		return nil, errResolver
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTime)
	defer cancel()
	if s.resolve != nil {
		return s.resolve(ctx, host)
	}
	if reply := s.answers[host]; reply != nil {
		return reply, nil
	}
	if s.conn != nil && s.asked >= MaxVPNs+maxTimeServers {
		s.close()
	}
	if s.conn == nil {
		dial := s.dial
		if dial == nil {
			dial = func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", dnsSocket)
			}
		}
		conn, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		s.conn, s.asked = conn, 0
	}
	conn := s.conn
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reply := &dnsv1.Answer{}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		s.close()
		return nil, err
	}
	s.asked++
	if err := frame.Write(conn, &dnsv1.Lookup{Host: host, BehindFirewall: s.firewall}, dnsFrame); err != nil {
		s.close()
		return nil, err
	}
	if err := frame.Read(conn, reply, dnsFrame, nil); err != nil {
		s.close()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		s.close()
		return nil, err
	}
	if reply.Host != host || len(reply.Ipv4) > dnsAddresses {
		s.close()
		return nil, errResolver
	}
	var out []netip.Addr
	for _, raw := range reply.Ipv4 {
		a, ok := netip.AddrFromSlice(raw)
		if !ok || !a.Is4() || !a.IsGlobalUnicast() || slices.Contains(out, a) {
			s.close()
			return nil, errResolver
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("no DNS answer")
	}
	if s.answers == nil {
		s.answers = make(map[string][]netip.Addr)
	}
	s.answers[host] = out
	return out, nil
}

// ServeServerDNS runs only under the unprivileged socket-activated unit.
// Only the agent, root, may provide the names. The worker knows neither
// keys nor the configuration of a tunnel.
func ServeServerDNS() error {
	peer, err := unix.GetsockoptUcred(int(os.Stdin.Fd()), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || peer.Uid != 0 || peer.Pid <= 0 || os.Geteuid() == 0 {
		return errResolver
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	return serveServerDNS(conn, lookupServer)
}

type lookupDNS func(context.Context, string, bool) ([]netip.Addr, error)

func serveServerDNS(conn net.Conn, resolve lookupDNS) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Also notice a disconnected caller while a lookup is in flight.
	queries := make(chan *dnsv1.Lookup)
	readErr := make(chan error, 1)
	go func() {
		defer cancel()
		defer close(queries)
		for {
			q := &dnsv1.Lookup{}
			err := frame.Read(conn, q, dnsFrame, nil)
			if err != nil {
				if err == io.EOF {
					err = nil
				}
				readErr <- err
				return
			}
			select {
			case queries <- q:
			case <-ctx.Done():
				return
			}
		}
	}()
	for i := 0; i < MaxVPNs+maxTimeServers; i++ {
		q, ok := <-queries
		if !ok {
			return <-readErr
		}
		if !serverName(q.Host) {
			return errResolver
		}
		timed, stop := context.WithTimeout(ctx, dnsTime)
		addresses, err := resolve(timed, q.Host, q.BehindFirewall)
		stop()
		if ctx.Err() != nil {
			return <-readErr
		}
		reply := &dnsv1.Answer{Host: q.Host}
		if err == nil {
			var seen []netip.Addr
			for _, a := range addresses {
				if a = a.Unmap(); a.Is4() && a.IsGlobalUnicast() && !slices.Contains(seen, a) {
					seen = append(seen, a)
					reply.Ipv4 = append(reply.Ipv4, a.AsSlice())
					if len(seen) == dnsAddresses {
						break
					}
				}
			}
		}
		if err := frame.Write(conn, reply, dnsFrame); err != nil {
			return err
		}
	}
	return nil
}

// Without the network VM, retain the host DNS settings including local
// stub resolvers. Behind the firewall only its own gateway is asked and
// the exact name is used, never a search suffix from the host.
func lookupServer(ctx context.Context, host string, firewall bool) ([]netip.Addr, error) {
	var d net.Dialer
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, server string) (net.Conn, error) {
		target, err := dnsTarget(network, server, firewall)
		if err != nil {
			return nil, err
		}
		return d.DialContext(ctx, network, target)
	}}
	if firewall {
		host = strings.TrimSuffix(host, ".") + "."
	}
	return resolver.LookupNetIP(ctx, "ip4", host)
}

func dnsTarget(network, server string, firewall bool) (string, error) {
	if network != "udp" && network != "tcp" {
		return "", errResolver
	}
	if firewall {
		return net.JoinHostPort(Gateway(fwvm.HostIndex), "53"), nil
	}
	addr, err := netip.ParseAddrPort(server)
	if err != nil || addr.Port() != 53 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
		return "", errResolver
	}
	return addr.String(), nil
}
