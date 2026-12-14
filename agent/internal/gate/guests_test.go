package gate

import (
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/miekg/dns"
)

func TestDHCPRejectsMalformedInput(t *testing.T) {
	for n := 0; n < 300; n++ {
		if _, err := dhcpv4.FromBytes(make([]byte, n)); err == nil {
			if m, _ := dhcpv4.FromBytes(make([]byte, n)); dhcpReply(m, 0) != nil {
				t.Fatalf("DHCP answered %d zero bytes", n)
			}
		}
	}
}

func TestDHCPGivesTheAddressOfTheEnvironment(t *testing.T) {
	mac, _ := net.ParseMAC("52:54:00:12:34:56")
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	offer := dhcpReply(discover, 3)
	if offer == nil || offer.MessageType() != dhcpv4.MessageTypeOffer || !offer.YourIPAddr.Equal(net.ParseIP("10.203.3.2")) ||
		!offer.Router()[0].Equal(net.ParseIP("10.203.3.1")) || !offer.DNS()[0].Equal(net.ParseIP("10.203.3.1")) ||
		offer.SubnetMask().String() != "fffffffc" || offer.TransactionID != discover.TransactionID {
		t.Fatalf("offer: %v", offer)
	}
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	if ack := dhcpReply(request, 3); ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck || ack.IPAddressLeaseTime(0) == 0 {
		t.Fatalf("acknowledgement: %v", ack)
	}
	// Another address, kept from another link, is refused.
	other, _ := dhcpv4.NewRequestFromOffer(offer, dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP("10.203.0.2"))))
	if nak := dhcpReply(other, 3); nak == nil || nak.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatalf("other address: %v", nak)
	}
	// A request for another server is not answered.
	elsewhere, _ := dhcpv4.NewRequestFromOffer(offer, dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.168.1.1"))))
	if r := dhcpReply(elsewhere, 3); r != nil {
		t.Fatalf("other server answered: %v", r)
	}
	// Windows asks its options only once it has its address.
	inform, _ := dhcpv4.New(dhcpv4.WithMessageType(dhcpv4.MessageTypeInform), dhcpv4.WithClientIP(net.ParseIP("10.203.3.2")))
	if ack := dhcpReply(inform, 3); ack == nil || ack.MessageType() != dhcpv4.MessageTypeAck || !ack.YourIPAddr.IsUnspecified() ||
		!ack.DNS()[0].Equal(net.ParseIP("10.203.3.1")) {
		t.Fatalf("inform: %v", ack)
	}
}

// TestDNSAsksWhereTheRouteSays serves the DNS of an environment on the
// loopback, before a resolver of the loopback.
func TestDNSAsksWhereTheRouteSays(t *testing.T) {
	asked := make(chan string, 10)
	upstream := serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		asked <- q.Question[0].Name
		m := new(dns.Msg)
		m.SetReply(q)
		// Enough addresses to go beyond a UDP answer of 512 bytes.
		for i := range 60 {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A: net.IPv4(192, 0, 2, byte(i))})
		}
		_ = w.WriteMsg(m)
	}))
	host, port, _ := net.SplitHostPort(upstream)
	front := serve(t, &resolver{port: port, limit: make(chan struct{}, maxQueries), route: func(name string) Upstream {
		if name == "refused.example" {
			return Upstream{}
		}
		return Upstream{Address: host}
	}})
	ask := func(name string, size uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		if size != 0 {
			q.SetEdns0(size, false)
		}
		m, _, err := (&dns.Client{UDPSize: 4096}).Exchange(q, front)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := ask("refused.example.", 0); m.Rcode != dns.RcodeServerFailure || len(asked) != 0 {
		t.Errorf("refused name: %v, asked %d", dns.RcodeToString[m.Rcode], len(asked))
	}
	if m := ask(`a\.b.example.`, 0); m.Rcode != dns.RcodeRefused || len(asked) != 0 {
		t.Errorf("escaped name: %v", dns.RcodeToString[m.Rcode])
	}
	// A client of 512 bytes is told to ask again over TCP.
	if m := ask("www.example.org.", 0); m.Rcode != dns.RcodeSuccess || !m.Truncated || <-asked != "www.example.org." {
		t.Errorf("small client: %v, truncated %v", dns.RcodeToString[m.Rcode], m.Truncated)
	}
	// One of 4096 bytes has every address.
	if m := ask("www.example.org.", 4096); m.Rcode != dns.RcodeSuccess || m.Truncated || len(m.Answer) != 60 {
		t.Errorf("large client: %v, truncated %v, %d addresses", dns.RcodeToString[m.Rcode], m.Truncated, len(m.Answer))
	}
}

func serve(t *testing.T, h dns.Handler) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: c, Handler: h}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return c.LocalAddr().String()
}

func TestBootstrapDNSStripsCallerData(t *testing.T) {
	queries := make(chan *dns.Msg, 4)
	upstream := serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		queries <- q.Copy()
		m := new(dns.Msg)
		m.SetReply(q)
		_ = w.WriteMsg(m)
	}))
	host, port, _ := net.SplitHostPort(upstream)
	front := serve(t, &resolver{port: port, limit: make(chan struct{}, maxQueries), route: func(name string) Upstream {
		if name == "VPN.Example.org" {
			return Upstream{Address: host, Bootstrap: true}
		}
		return Upstream{}
	}})
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion("VPN.Example.org.", kind)
		q.CheckingDisabled = true
		q.SetEdns0(1232, true)
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte("private-marker")}}
		q.Ns = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "secret.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"private-marker"}}}
		reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(q, front)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Id != q.Id || reply.Question[0] != q.Question[0] {
			t.Fatalf("reply does not match client: %v", reply)
		}
		sent := <-queries
		if sent.Question[0].Name != "vpn.example.org." || sent.Question[0].Qtype != kind || sent.CheckingDisabled || !sent.RecursionDesired || len(sent.Extra) != 0 || len(sent.Ns) != 0 || len(sent.Answer) != 0 {
			t.Fatalf("bootstrap forwards caller data: %v", sent)
		}
	}
	for _, c := range []struct{ kind, class uint16 }{{dns.TypeTXT, dns.ClassINET}, {dns.TypeA, dns.ClassCHAOS}} {
		q := new(dns.Msg)
		q.SetQuestion("VPN.Example.org.", c.kind)
		q.Question[0].Qclass = c.class
		reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(q, front)
		if err != nil || reply.Rcode != dns.RcodeRefused {
			t.Fatalf("bootstrap type not refused: %v %v", reply, err)
		}
	}
	if len(queries) != 0 {
		t.Fatal("unsupported bootstrap queries reached the resolver")
	}
}

// A name of a tunnel is asked from the address of that tunnel, which tells
// the VPN VM where to send it (ARCHITECTURE.md 11.6.3).
func TestDNSAsksFromTheAddressOfItsTunnel(t *testing.T) {
	from := make(chan string, 2)
	upstream := serve(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		host, _, _ := net.SplitHostPort(w.RemoteAddr().String())
		from <- host
		m := new(dns.Msg)
		m.SetReply(q)
		_ = w.WriteMsg(m)
	}))
	host, port, _ := net.SplitHostPort(upstream)
	front := serve(t, &resolver{port: port, limit: make(chan struct{}, maxQueries), route: func(name string) Upstream {
		return Upstream{Address: host, Source: "127.0.0.17"}
	}})
	q := new(dns.Msg)
	q.SetQuestion("intranet.example.", dns.TypeA)
	if _, err := dns.Exchange(q, front); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-from:
		if got != "127.0.0.17" {
			t.Fatalf("asked from %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not asked")
	}
}
