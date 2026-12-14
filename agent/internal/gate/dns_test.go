package gate

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A question selected on an old plan can finish dialing after a new plan
// opens. It must never register that connection or send its old question.
func TestDNSRejectsLateConnection(t *testing.T) {
	d := &DNSQueries{}
	if d.current() != nil {
		t.Fatal("DNS starts open")
	}
	d.Open()
	old := d.current()
	host, peer := net.Pipe()
	defer host.Close()
	defer peer.Close()
	if !d.track(old, host) {
		t.Fatal("current connection refused")
	}
	d.Close()
	if old.Err() == nil || d.current() != nil {
		t.Fatal("generation not cancelled")
	}
	if _, err := host.Write([]byte("secret")); err == nil {
		t.Fatal("closed connection can still send")
	}
	d.Open()
	defer d.Close()
	late, remote := net.Pipe()
	defer late.Close()
	defer remote.Close()
	if d.track(old, late) {
		t.Fatal("old generation revived by reopening")
	}
	if !d.track(d.current(), late) {
		t.Fatal("new generation refused")
	}
	d.forget(late)
	if len(d.conns) != 0 {
		t.Fatal("completed socket retained")
	}
}

// Both UDP and TCP exchanges waiting for their resolver are interrupted by
// revocation, not left until the three-second resolver deadline. Reopening
// serves fresh questions only, including after a delayed routing decision.
func TestDNSRevokesExchanges(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			asked := make(chan string, 8)
			release := make(chan struct{})
			releaseOld := sync.OnceFunc(func() { close(release) })
			var revoked atomic.Bool
			handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				asked <- q.Question[0].Name
				if strings.HasPrefix(q.Question[0].Name, "old.") {
					<-release
				}
				m := new(dns.Msg)
				m.SetReply(q)
				_ = w.WriteMsg(m)
			})
			upstream := serveNetwork(t, network, handler)
			host, port, _ := net.SplitHostPort(upstream)
			d := &DNSQueries{}
			d.Open()
			defer d.Close()
			selected, continueRoute := make(chan struct{}), make(chan struct{})
			resumeRoute := sync.OnceFunc(func() { close(continueRoute) })
			front := serveNetwork(t, network, &resolver{port: port, queries: d, limit: make(chan struct{}, maxQueries),
				route: func(name string) Upstream {
					if name == "late.example" {
						close(selected)
						<-continueRoute
					}
					if revoked.Load() {
						return Upstream{}
					}
					return Upstream{Address: host}
				}})
			t.Cleanup(releaseOld)
			t.Cleanup(resumeRoute)
			ask := func(name string) <-chan int {
				done := make(chan int, 1)
				go func() {
					q := new(dns.Msg)
					q.SetQuestion(name, dns.TypeA)
					m, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(q, front)
					if err != nil {
						done <- -1
					} else {
						done <- m.Rcode
					}
				}()
				return done
			}
			result := func(done <-chan int, want int) {
				t.Helper()
				select {
				case got := <-done:
					if got != want {
						t.Fatalf("rcode %d, want %d", got, want)
					}
				case <-time.After(time.Second):
					t.Fatal("question not interrupted promptly")
				}
			}
			old := ask("old.example.")
			select {
			case <-asked:
			case <-time.After(time.Second):
				t.Fatal("upstream never asked")
			}
			late := ask("late.example.")
			select {
			case <-selected:
			case <-time.After(time.Second):
				t.Fatal("late question never selected its route")
			}
			d.Close()
			result(old, dns.RcodeServerFailure)
			result(ask("closed.example."), dns.RcodeServerFailure)
			d.Open()
			resumeRoute()
			result(late, dns.RcodeServerFailure)
			if len(asked) != 0 {
				t.Fatal("revoked question sent upstream")
			}
			result(ask("new.example."), dns.RcodeSuccess)
			if name := <-asked; name != "new.example." {
				t.Fatal(name)
			}
			// A new plan rejecting a route cannot reuse an earlier connection.
			revoked.Store(true)
			d.Close()
			d.Open()
			result(ask("refused.example."), dns.RcodeServerFailure)
			if len(asked) != 0 {
				t.Fatal("refused name sent upstream")
			}
			releaseOld()
		})
	}
}

func serveNetwork(t *testing.T, network string, handler dns.Handler) string {
	t.Helper()
	if network == "udp" {
		return serve(t, handler)
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{Listener: l, Handler: handler, ReadTimeout: time.Second, WriteTimeout: time.Second}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return l.Addr().String()
}
