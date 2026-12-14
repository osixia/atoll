package gate

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/miekg/dns"
)

// The DHCP and the DNS of the environments come from tested libraries,
// insomniacslk/dhcp and miekg/dns (decision of 28 October 2026,
// ARCHITECTURE.md 11.6.3): what an environment sends is decoded by them,
// in Go; this file only decides what to answer, and where to ask a name.

// Route is where the name of a question of an environment is asked.
type Route func(name string) Upstream

// Upstream is where a name is asked: a resolver, the interface to ask it
// by, "" for the default routing, and the address to ask it from, "" for
// that of the interface, which says the tunnel to the VPN VM
// (vpnvm.DNSSource); no resolver refuses the name. Bootstrap marks an
// exact-name exception outside required tunnels.
type Upstream struct {
	Address, Device, Source string
	Bootstrap               bool
}

// Bounds of the DNS of an environment: questions in flight, TCP
// connections, and how long a resolver or a TCP client has.
const (
	maxQueries     = 32
	maxConnections = 16
	resolverTime   = 3 * time.Second
	clientTime     = 5 * time.Second
)

// leaseSeconds is the lease of the address of an environment, always the
// same one.
const leaseSeconds = 3600

// GuestSockets lets the VM init open the privileged listeners and hand only
// these sockets to the unprivileged DHCP/DNS process. The host fallback
// continues to use Serve above.
type GuestSockets struct {
	DHCP, UDP net.PacketConn
	TCP       net.Listener
}

func (s *GuestSockets) Close() {
	if s.DHCP != nil {
		_ = s.DHCP.Close()
	}
	if s.UDP != nil {
		_ = s.UDP.Close()
	}
	if s.TCP != nil {
		_ = s.TCP.Close()
	}
}

func OpenGuestSockets(ctx context.Context, index int) (_ *GuestSockets, err error) {
	s := &GuestSockets{}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	lc := net.ListenConfig{Control: BindDevice(Tap(index), true)}
	s.DHCP, err = lc.ListenPacket(ctx, "udp4", "0.0.0.0:67")
	if err != nil {
		return nil, err
	}
	s.UDP, err = lc.ListenPacket(ctx, "udp4", Gateway(index)+":53")
	if err != nil {
		return nil, err
	}
	s.TCP, err = lc.Listen(ctx, "tcp4", Gateway(index)+":53")
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Files duplicates the sockets for exec.ExtraFiles, in this fixed order.
func (s *GuestSockets) Files() ([]*os.File, error) {
	var files []*os.File
	for _, socket := range []interface{ File() (*os.File, error) }{s.DHCP.(*net.UDPConn), s.UDP.(*net.UDPConn), s.TCP.(*net.TCPListener)} {
		file, err := socket.File()
		if err != nil {
			for _, f := range files {
				_ = f.Close()
			}
			return nil, err
		}
		files = append(files, file)
	}
	return files, nil
}

func GuestSocketsFromFiles(files []*os.File) (_ *GuestSockets, err error) {
	s := &GuestSockets{}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	if s.DHCP, err = net.FilePacketConn(files[0]); err != nil {
		return nil, err
	}
	if s.UDP, err = net.FilePacketConn(files[1]); err != nil {
		return nil, err
	}
	if s.TCP, err = net.FileListener(files[2]); err != nil {
		return nil, err
	}
	return s, nil
}

func ServeGuestSockets(ctx context.Context, sockets *GuestSockets, index int, route Route, queries *DNSQueries) {
	go serveDHCP(sockets.DHCP, index)
	h := &resolver{route: route, queries: queries, port: "53", limit: make(chan struct{}, maxQueries)}
	servers := []*dns.Server{
		{PacketConn: sockets.UDP, Handler: h},
		{Listener: &limitListener{Listener: sockets.TCP, slots: make(chan struct{}, maxConnections)}, Handler: h,
			ReadTimeout: clientTime, WriteTimeout: clientTime, IdleTimeout: func() time.Duration { return clientTime }},
	}
	for _, s := range servers {
		go func() { _ = s.ActivateAndServe() }()
	}
	go func() {
		<-ctx.Done()
		_ = sockets.DHCP.Close()
		for _, s := range servers {
			_ = s.Shutdown()
		}
	}()
}

// BindDevice binds a socket to device.
func BindDevice(device string, broadcast bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var inner error
		err := raw.Control(func(fd uintptr) {
			inner = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
			if inner == nil {
				inner = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
			if inner == nil && broadcast {
				inner = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
			}
		})
		if err != nil {
			return err
		}
		return inner
	}
}

// serveDHCP answers the DHCP of the environment index, one message at a
// time.
func serveDHCP(c net.PacketConn, index int) {
	b := make([]byte, 1500)
	for {
		n, peer, err := c.ReadFrom(b)
		if err != nil {
			return
		}
		request, err := dhcpv4.FromBytes(b[:n])
		if err != nil {
			continue
		}
		reply := dhcpReply(request, index)
		if reply == nil {
			continue
		}
		// A client without an address yet hears only a broadcast; one that
		// asks for its options only (INFORM) has its address.
		to := &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
		if request.MessageType() == dhcpv4.MessageTypeInform {
			if u, ok := peer.(*net.UDPAddr); ok && !u.IP.IsUnspecified() {
				to = u
			}
		}
		_, _ = c.WriteTo(reply.ToBytes(), to)
	}
}

// dhcpReply answers a request of the environment index, nil for none: its
// only address, Guest(index), on a link of four addresses, the gateway as
// its router and resolver.
func dhcpReply(request *dhcpv4.DHCPv4, index int) *dhcpv4.DHCPv4 {
	if request.OpCode != dhcpv4.OpcodeBootRequest {
		return nil
	}
	ip := net.ParseIP(Guest(index)).To4()
	gw := net.ParseIP(Gateway(index)).To4()
	// A request that names another server is not for this one.
	if id := request.ServerIdentifier(); id != nil && !id.Equal(gw) {
		return nil
	}
	var answer dhcpv4.MessageType
	switch request.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		answer = dhcpv4.MessageTypeOffer
	case dhcpv4.MessageTypeRequest:
		answer = dhcpv4.MessageTypeAck
		requested := request.RequestedIPAddress()
		if requested == nil {
			requested = request.ClientIPAddr
		}
		if requested != nil && !requested.IsUnspecified() && !requested.Equal(ip) {
			answer = dhcpv4.MessageTypeNak
		}
	case dhcpv4.MessageTypeInform:
		answer = dhcpv4.MessageTypeAck
	default:
		return nil
	}
	modifiers := []dhcpv4.Modifier{dhcpv4.WithMessageType(answer), dhcpv4.WithServerIP(gw),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(gw))}
	switch answer {
	case dhcpv4.MessageTypeNak:
	case dhcpv4.MessageTypeAck, dhcpv4.MessageTypeOffer:
		if request.MessageType() != dhcpv4.MessageTypeInform {
			modifiers = append(modifiers, dhcpv4.WithYourIP(ip), dhcpv4.WithLeaseTime(leaseSeconds))
		}
		modifiers = append(modifiers, dhcpv4.WithNetmask(net.CIDRMask(30, 32)), dhcpv4.WithRouter(gw), dhcpv4.WithDNS(gw))
	}
	reply, err := dhcpv4.NewReplyFromRequest(request, modifiers...)
	if err != nil {
		return nil
	}
	return reply
}

// resolver answers the DNS of an environment: each question is asked as
// is to the resolver its route gives, at most maxQueries at a time.
type resolver struct {
	route Route
	// queries is shared by the environments of the firewall VM; nil for
	// the legacy host fallback.
	queries *DNSQueries
	// port is the port of the resolvers.
	port  string
	limit chan struct{}
}

func (r *resolver) ServeDNS(w dns.ResponseWriter, query *dns.Msg) {
	select {
	case r.limit <- struct{}{}:
		defer func() { <-r.limit }()
	default:
		// Too many questions in flight: this one is dropped, as a lost
		// packet, which the client asks again.
		return
	}
	_ = w.WriteMsg(r.answer(w, query))
}

// answer asks query where its route says, or fails it.
func (r *resolver) answer(w dns.ResponseWriter, query *dns.Msg) *dns.Msg {
	fail := func(code int) *dns.Msg { m := new(dns.Msg); m.SetRcode(query, code); return m }
	if query.Opcode != dns.OpcodeQuery || len(query.Question) != 1 {
		return fail(dns.RcodeNotImplemented)
	}
	name := strings.TrimSuffix(query.Question[0].Name, ".")
	if name == "" {
		name = "."
	}
	// A label holding a dot or an unusual byte, which miekg/dns writes with
	// a backslash, would mislead the routes, which compare by suffix.
	if strings.Contains(name, `\`) {
		return fail(dns.RcodeRefused)
	}
	ctx := context.Background()
	if r.queries != nil {
		ctx = r.queries.current()
		if ctx == nil {
			return fail(dns.RcodeServerFailure)
		}
	}
	up := r.route(name)
	address, device, bootstrap := up.Address, up.Device, up.Bootstrap
	if address == "" {
		return fail(dns.RcodeServerFailure)
	}
	upstreamQuery := query
	if bootstrap {
		question := query.Question[0]
		if question.Qclass != dns.ClassINET || question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
			return fail(dns.RcodeRefused)
		}
		// Never forward caller data through a bootstrap exception: a fresh
		// ID, canonical name, fixed flags, no records or EDNS options.
		upstreamQuery = new(dns.Msg)
		upstreamQuery.SetQuestion(strings.ToLower(question.Name), question.Qtype)
	}
	_, tcp := w.RemoteAddr().(*net.TCPAddr)
	// Any answer of the resolver is read whole, then cut to what the client
	// takes.
	client := &dns.Client{Net: "udp", UDPSize: dns.MaxMsgSize, Timeout: resolverTime, Dialer: &net.Dialer{Timeout: resolverTime}}
	if tcp {
		client.Net = "tcp"
	}
	if device != "" {
		client.Dialer.Control = BindDevice(device, false)
	}
	// From the address of its tunnel, which the VPN VM routes into that
	// tunnel alone.
	if up.Source != "" {
		source := net.ParseIP(up.Source)
		if source == nil {
			return fail(dns.RcodeServerFailure)
		}
		client.Dialer.LocalAddr = &net.UDPAddr{IP: source}
		if tcp {
			client.Dialer.LocalAddr = &net.TCPAddr{IP: source}
		}
	}
	conn, err := client.DialContext(ctx, net.JoinHostPort(address, r.port))
	if err != nil {
		return fail(dns.RcodeServerFailure)
	}
	defer conn.Close()
	if r.queries != nil {
		// Abort TCP rather than leaving buffered questions to be retransmitted
		// after revocation. UDP has no transport retransmissions.
		if tcp, ok := conn.Conn.(*net.TCPConn); ok {
			if err := tcp.SetLinger(0); err != nil {
				return fail(dns.RcodeServerFailure)
			}
		}
		if !r.queries.track(ctx, conn.Conn) {
			return fail(dns.RcodeServerFailure)
		}
		defer r.queries.forget(conn.Conn)
	}
	reply, _, err := client.ExchangeWithConnContext(ctx, upstreamQuery, conn)
	if err != nil || ctx.Err() != nil {
		return fail(dns.RcodeServerFailure)
	}
	if bootstrap {
		reply.Id = query.Id
		reply.Question = append([]dns.Question(nil), query.Question...)
		reply.RecursionDesired = query.RecursionDesired
	}
	if !tcp {
		// What the client can take over UDP: beyond, it is told to ask
		// again over TCP.
		size := dns.MinMsgSize
		if opt := query.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		reply.Truncate(size)
	}
	return reply
}

// limitListener accepts at most cap(slots) connections at a time; those
// beyond are closed at once.
type limitListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &slotConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			c.Close()
		}
	}
}

// slotConn gives its slot back once closed.
type slotConn struct {
	net.Conn
	release func()
}

func (c *slotConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// ValidDomain tells whether d is a domain name of letters, digits and
// hyphens.
func ValidDomain(d string) bool {
	if d == "" {
		return false
	}
	for _, part := range strings.Split(d, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
