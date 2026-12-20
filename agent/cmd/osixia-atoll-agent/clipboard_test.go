package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/clipboardrelay"
	"github.com/osixia/atoll/contracts/clipboard"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	clipboardv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/clipboard/v1"
	"google.golang.org/protobuf/proto"
)

type clipFake struct {
	mu            sync.Mutex
	reads, writes int
	text          []byte
	peers         []*net.UnixConn
	workers       []*clipboardWorker
}

func clipPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialUnix("unix", nil, l.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); peer.Close() })
	return c, peer
}
func clipTest(t *testing.T) (*clipboardSends, *clipFake) {
	t.Helper()
	s, err := openClipboardSends(testFiles(t, filepath.Join(t.TempDir(), "clipboard.pb")), newEnvSet([]string{"internet", "travail", "perso"}), 1000)
	if err != nil {
		t.Fatal(err)
	}
	f := &clipFake{text: []byte("confidentiel")}
	s.dial = func(ctx context.Context, id string) (*net.UnixConn, error) {
		c, peer := clipPair(t)
		f.mu.Lock()
		f.peers = append(f.peers, peer)
		f.mu.Unlock()
		go func() {
			var req clipboardv1.Request
			if frame.Read(peer, &req, clipboard.MaxFrame, nil) != nil {
				return
			}
			f.mu.Lock()
			text := bytes.Clone(f.text)
			if req.Action == clipboardv1.Request_ACTION_READ {
				f.reads++
			} else {
				f.writes++
			}
			f.mu.Unlock()
			response := &clipboardv1.Response{Ok: true}
			if req.Action == clipboardv1.Request_ACTION_READ {
				response.Text = text
			} else {
				clear(text)
			}
			_ = frame.Write(peer, response, clipboard.MaxFrame)
		}()
		return c, nil
	}
	s.startMode = func(ctx context.Context, src *net.UnixConn, mode string) (*clipboardWorker, error) {
		control, p, err := clipboardrelay.Pair()
		if err != nil {
			return nil, err
		}
		peerConn, err := net.FileConn(p)
		p.Close()
		if err != nil {
			return nil, err
		}
		sourceFile, err := src.File()
		if err != nil {
			return nil, err
		}
		sourceConn, err := net.FileConn(sourceFile)
		sourceFile.Close()
		if err != nil {
			return nil, err
		}
		peer := peerConn.(*net.UnixConn)
		source := sourceConn.(*net.UnixConn)
		worker := &clipboardWorker{control: control, kill: func() { peer.Close(); source.Close() }}
		f.mu.Lock()
		f.workers = append(f.workers, worker)
		f.mu.Unlock()
		go func() { _ = clipboardrelay.RunMode(source, peer, mode) }()
		return worker, nil
	}
	s.start = func(ctx context.Context, src *net.UnixConn) (*clipboardWorker, error) {
		return s.startMode(ctx, src, "clipboard")
	}
	t.Cleanup(func() {
		s.mu.Lock()
		s.forget()
		for id, l := range s.leases {
			l.close()
			delete(s.leases, id)
		}
		s.mu.Unlock()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, p := range f.peers {
			p.Close()
		}
		for _, w := range f.workers {
			w.close()
		}
	})
	return s, f
}
func clipIntent() *agentv1.ClipboardSend {
	return &agentv1.ClipboardSend{Source: "internet", Destination: "travail"}
}
func clipPrepare(t *testing.T, s *clipboardSends) *agentv1.ClipboardSend {
	t.Helper()
	r := clipIntent()
	ticket, err := s.prepare(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	r.Ticket = ticket
	return r
}
func TestClipboardDefaultDenyAndRestrictions(t *testing.T) {
	s, f := clipTest(t)
	if _, err := s.prepare(context.Background(), clipIntent()); err == nil {
		t.Fatal("enabled by default")
	}
	if f.reads != 0 {
		t.Fatal("read while disabled")
	}
	for _, rules := range []*agentv1.FileSending{{Enabled: true, NoSend: []string{"internet"}}, {Enabled: true, NoReceive: []string{"travail"}}} {
		if err := s.setRules(rules); err != nil {
			t.Fatal(err)
		}
		if _, err := s.prepare(context.Background(), clipIntent()); err == nil {
			t.Fatal("restriction ignored")
		}
	}
	if s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"unknown"}}) == nil {
		t.Fatal("unknown rule accepted")
	}
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	for _, r := range []*agentv1.ClipboardSend{nil, {Source: "internet", Destination: "internet"}, {Source: "builder", Destination: "travail"}, {Source: "internet", Destination: "_host"}, {Source: "../internet", Destination: "travail"}, {Source: "internet", Destination: "travail", Ticket: make([]byte, 32)}} {
		if _, err := s.prepare(context.Background(), r); err == nil {
			t.Fatalf("accepted %v", r)
		}
	}
	if f.reads != 0 {
		t.Fatal("unauthorized read")
	}
	again, err := openClipboardSends(s.files, s.envs, s.uid)
	if err != nil || !proto.Equal(again.rules, s.rules) {
		t.Fatal("rules not persisted", err)
	}
}

// An islet no longer known keeps no rule, and the agent still starts: the
// rules of the Debian of scripts/vm.sh stopped it in a loop.
func TestClipboardRulesOfAnIsletNoLongerKnown(t *testing.T) {
	s, _ := clipTest(t)
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"internet", "perso"}, NoReceive: []string{"travail"}, OpenUrls: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	again, err := openClipboardSends(s.files, newEnvSet([]string{"travail", "perso"}), s.uid)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(again.rules.NoSend, []string{"perso"}) || !slices.Equal(again.rules.NoReceive, []string{"travail"}) || len(again.rules.OpenUrls) != 0 {
		t.Fatalf("rules %v", again.rules)
	}
}

func TestClipboardTicketSingleUseAndBoundDestination(t *testing.T) {
	s, f := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	forged := proto.Clone(r).(*agentv1.ClipboardSend)
	forged.Destination = "perso"
	if s.send(context.Background(), forged) == nil {
		t.Fatal("destination substitution")
	}
	forged = proto.Clone(r).(*agentv1.ClipboardSend)
	forged.Ticket[0] ^= 1
	if s.send(context.Background(), forged) == nil {
		t.Fatal("ticket guessed")
	}
	if f.writes != 0 {
		t.Fatal("forged send reached guest")
	}
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if s.send(context.Background(), r) == nil {
		t.Fatal("replayed ticket")
	}
	f.mu.Lock()
	reads, writes := f.reads, f.writes
	f.mu.Unlock()
	if reads != 1 || writes != 1 || s.stage != nil {
		t.Fatal("unexpected delivery count")
	}
}
func TestClipboardExpiredDroppedAndBadText(t *testing.T) {
	s, f := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	s.mu.Lock()
	s.stage.expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if s.send(context.Background(), r) == nil || s.stage != nil {
		t.Fatal("expired ticket retained")
	}
	r = clipPrepare(t, s)
	s.drop(r)
	if s.send(context.Background(), r) == nil {
		t.Fatal("dropped ticket accepted")
	}
	old := clipPrepare(t, s)
	r = clipPrepare(t, s)
	if bytes.Equal(old.Ticket, r.Ticket) {
		t.Fatal("ticket reused")
	}
	if s.send(context.Background(), old) == nil {
		t.Fatal("replaced ticket accepted")
	}
	s.drop(r)
	for _, b := range [][]byte{[]byte("a\x00b"), []byte("\u202e"), bytes.Repeat([]byte("x"), clipboard.MaxText+1)} {
		f.mu.Lock()
		f.text = b
		f.mu.Unlock()
		if _, err := s.prepare(context.Background(), clipIntent()); err == nil || s.stage != nil {
			t.Fatal("invalid text retained")
		}
	}
}
func TestClipboardTimerStopsStagedRelay(t *testing.T) {
	s, _ := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	_ = clipPrepare(t, s)
	s.mu.Lock()
	ticket := s.stage.ticket
	control := s.stage.worker.control
	s.stage.timer.Reset(time.Millisecond)
	s.mu.Unlock()
	deadline := time.After(time.Second)
	for {
		s.mu.Lock()
		gone := s.stage == nil
		s.mu.Unlock()
		if gone {
			break
		}
		select {
		case <-deadline:
			t.Fatal("expired relay retained")
		case <-time.After(time.Millisecond):
		}
	}
	if !bytes.Equal(ticket, make([]byte, len(ticket))) {
		t.Fatal("ticket not cleared")
	}
	if _, err := control.Write([]byte{1}); err == nil {
		t.Fatal("expired control open")
	}
}
func TestClipboardRulesRevokeStagedAndDeliveredText(t *testing.T) {
	s, f := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	_ = s.setRules(&agentv1.FileSending{})
	if s.stage != nil || s.send(context.Background(), r) == nil {
		t.Fatal("staged relay survived revocation")
	}
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r = clipPrepare(t, s)
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	// Keep another duplicated destination descriptor, simulating a worker
	// that ignores its control socket being closed and refuses to exit.
	s.mu.Lock()
	fcopy, err := s.leases[r.Destination].destination.File()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := net.FileConn(fcopy)
	fcopy.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer duplicate.Close()
	peer := f.peers[len(f.peers)-1]
	_ = s.setRules(&agentv1.FileSending{Enabled: true, NoReceive: []string{"travail"}})
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); err == nil {
		t.Fatal("delivered lease survived revocation")
	}
	if _, err := duplicate.Write([]byte("cannot pass")); err == nil {
		t.Fatal("duplicate descriptor bypassed revocation")
	}
}

func TestClipboardPolicySeparationRevokesStagedAndDeliveredText(t *testing.T) {
	s, _ := clipTest(t)
	together := true
	s.cohabit = func(_, _ string) bool { return together }
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r := clipPrepare(t, s)
	if err := s.send(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	clipPrepare(t, s)
	s.mu.Lock()
	if s.stage == nil || s.leases[r.Destination] == nil {
		s.mu.Unlock()
		t.Fatal("expected a staged offer and a delivered lease")
	}
	together = false
	s.mu.Unlock()
	s.recheck()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stage != nil || len(s.leases) != 0 {
		t.Fatal("text survived separation with unchanged sending rules")
	}
}

func TestClipboardRevocationCancelsInFlightRead(t *testing.T) {
	s, _ := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	entered := make(chan struct{})
	s.start = func(ctx context.Context, _ *net.UnixConn) (*clipboardWorker, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan error, 1)
	go func() { _, err := s.prepare(context.Background(), clipIntent()); done <- err }()
	<-entered
	if _, err := s.prepare(context.Background(), clipIntent()); err == nil {
		t.Fatal("concurrent capture")
	}
	if err := s.setRules(&agentv1.FileSending{}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("revoked read succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("revocation blocked")
	}
	if s.stage != nil {
		t.Fatal("revoked relay retained")
	}
}
func TestClipboardFailedDeliveryConsumesTicket(t *testing.T) {
	s, _ := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	s.dial = func(context.Context, string) (*net.UnixConn, error) { return nil, errors.New("lost") }
	if s.send(context.Background(), r) == nil || s.stage != nil {
		t.Fatal("failed delivery retained")
	}
	if s.send(context.Background(), r) == nil {
		t.Fatal("failed delivery replayed")
	}
}

func TestClipboardRevocationCutsBlockedGuestRead(t *testing.T) {
	s, _ := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	source, guest := clipPair(t)
	requested := make(chan struct{})
	s.dial = func(context.Context, string) (*net.UnixConn, error) { return source, nil }
	go func() {
		var req clipboardv1.Request
		if frame.Read(guest, &req, clipboard.MaxFrame, nil) == nil {
			close(requested)
		}
	}()
	done := make(chan error, 1)
	go func() { _, err := s.prepare(context.Background(), clipIntent()); done <- err }()
	<-requested
	if err := s.setRules(&agentv1.FileSending{}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked read survived revocation")
		}
	case <-time.After(time.Second):
		t.Fatal("waited for guest read timeout")
	}
	_ = guest.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := guest.Read(b[:]); err == nil {
		t.Fatal("source descriptor was not shut down")
	}
}
func TestClipboardRevocationCancelsInFlightWrite(t *testing.T) {
	s, _ := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	entered := make(chan struct{})
	s.dial = func(ctx context.Context, _ string) (*net.UnixConn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan error, 1)
	go func() { done <- s.send(context.Background(), r) }()
	<-entered
	_ = s.setRules(&agentv1.FileSending{})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("revoked write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("write not canceled")
	}
	if len(s.leases) != 0 {
		t.Fatal("revoked lease retained")
	}
}
func TestClipboardRelayCrashRevokesDelivery(t *testing.T) {
	s, f := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	f.workers[len(f.workers)-1].kill()
	peer := f.peers[len(f.peers)-1]
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); err == nil {
		t.Fatal("crashed relay lease open")
	}
}
func TestClipboardContentsNeverInAgentSnapshot(t *testing.T) {
	s, f := clipTest(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	call := withClipboardSends(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	res := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_CLIPBOARD, ClipboardSend: clipIntent()})
	if len(res.ClipboardTicket) != 32 {
		t.Fatal("missing opaque ticket")
	}
	b, _ := proto.Marshal(res)
	if bytes.Contains(b, f.text) {
		t.Fatal("text leaked into interface response")
	}
	res = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if len(res.ClipboardTicket) != 0 {
		t.Fatal("ticket published in snapshot")
	}
}
func TestClipboardAndFilesShareConfinement(t *testing.T) {
	a := relayProperties("test-relay", []string{"/osixia-atoll-file-relay", "--offer", "1"}, nil)
	b := relayProperties("test-relay", []string{"/osixia-atoll-file-relay", "--clipboard"}, nil)
	properties := func(in []relayProperty) map[string]string {
		m := map[string]string{}
		for _, p := range in {
			if p.Name != "ExecStart" && p.Name != "RuntimeMaxUSec" {
				m[p.Name] = p.Value.String()
			}
		}
		return m
	}
	first, second := properties(a), properties(b)
	for name, value := range first {
		if second[name] != value {
			t.Fatalf("different protection %s", name)
		}
	}
	if !strings.Contains(first["RootDirectory"], relayRoot) {
		t.Fatal("wrong empty root")
	}
	if len(b) != len(a)+1 {
		t.Fatal("text runtime not bounded")
	}
	for _, mode := range []string{"--clipboard-url", "--clipboard-inspect"} {
		p := relayProperties("test-relay", []string{"/osixia-atoll-file-relay", mode}, nil)
		other := properties(p)
		if len(p) != len(b) {
			t.Fatal("URL runtime not bounded")
		}
		for name, value := range second {
			if other[name] != value {
				t.Fatalf("different URL protection %s", name)
			}
		}
	}
}

// Opt-in only: requires the updated osixia-atoll-file-relay installed in its empty root
// and the real osixia-atoll-agent service active. Uses synthetic text and sockets.
func TestClipboardRealSystemdRelay(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("OSIXIA_ATOLL_TEST_SYSTEMD") != "1" {
		t.Skip("requires explicit systemd integration run as root")
	}
	s, f := clipTest(t)
	s.start = startClipboardRelay
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r := clipPrepare(t, s)
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	lease := s.leases[r.Destination]
	s.mu.Unlock()
	if lease == nil {
		t.Fatal("delivery lease missing")
	}
	if err := s.setRules(&agentv1.FileSending{}); err != nil {
		t.Fatal(err)
	}
	peer := f.peers[len(f.peers)-1]
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := peer.Read(b[:]); err == nil {
		t.Fatal("systemd relay survived revocation")
	}
}
