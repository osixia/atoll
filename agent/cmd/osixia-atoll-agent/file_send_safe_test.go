package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// fakeConverter stands for the conversion VM: started returns the end of
// its port, stops counts its destructions.
type fakeConverter struct {
	started, stops atomic.Int32
	fail           error
	// block holds the start until ctx ends, as a VM slow to boot.
	block bool
}

func (c *fakeConverter) install(s *fileSends) {
	s.convertible = func() bool { return true }
	s.convert = func(ctx context.Context) (*net.UnixConn, func(), error) {
		c.started.Add(1)
		if c.block {
			<-ctx.Done()
		}
		if c.fail != nil {
			return nil, nil, c.fail
		}
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			return nil, nil, err
		}
		syscall.Close(fds[1])
		f, err := net.FileConn(os.NewFile(uintptr(fds[0]), "conversion"))
		if err != nil {
			return nil, nil, err
		}
		return f.(*net.UnixConn), func() { c.stops.Add(1) }, nil
	}
}

func waitCount(t *testing.T, n *atomic.Int32, want int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if n.Load() == want {
			return
		}
	}
	t.Fatalf("count %d, want %d", n.Load(), want)
}

// The policy may impose that an islet receive only files made safe,
// whatever islet sends: osixia-atoll-agent makes every send to it safe, even
// one the interface did not ask so, the person may not loosen it, and
// without the conversion VM the send is refused rather than made as is.
func TestMakeSafeImposedByThePolicy(t *testing.T) {
	s, relays := testSends(t)
	islets := map[string]policy.Islet{"travail": {FileSending: &policy.Setting[policy.IsletSending]{
		Value: policy.IsletSending{Send: true, Receive: true, MakeSafe: true}, Imposed: true}}}
	s.islets = isletsOf(islets)
	if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != errImposedSending {
		t.Fatalf("rules dropping an imposed conversion: %v", err)
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, MakeSafe: []string{"travail"}, MakeSafeAvailable: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.snapshot(); !slices.Equal(r.MakeSafe, []string{"travail"}) || r.MakeSafeAvailable {
		t.Fatalf("rules %v", r)
	}
	s.convertible = func() bool { return false }
	var journal bytes.Buffer
	s.audit = log.New(&journal, "", 0)
	if err := s.send(offer("internet", "travail")); err == nil || !strings.Contains(journal.String(), "reason=make-safe-unavailable") {
		t.Fatalf("sent as is without conversion VM: %v %q", err, journal.String())
	}
	var c fakeConverter
	c.install(s)
	if r, _ := s.snapshot(); !r.MakeSafeAvailable {
		t.Fatal("conversion said unavailable")
	}
	if err := s.send(offer("internet", "travail")); err != nil {
		t.Fatal(err)
	}
	r := <-relays
	if st := waitState(t, s, func(st *agentv1.FileSendState) bool { return true }); !st.MakeSafe || c.started.Load() != 1 {
		t.Fatalf("not made safe: %v", st)
	}
	if !strings.Contains(journal.String(), "file-send-made-safe source=\"internet\" destination=\"travail\" offer=3 imposed=true") {
		t.Fatalf("journal %q", journal.String())
	}
	r.passFiles(t)
	r.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{Entries: 1, Bytes: 40, Page: 2, Pages: 5}}})
	waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Page == 2 && st.Pages == 5 })
	r.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Result{Result: &filerelayv1.Result{Outcome: filerelayv1.Result_OUTCOME_SENT, LeftOut: 9}}})
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_SENT || st.LeftOut != 2 {
		t.Fatalf("end %v: left out bounded by the files announced", st)
	}
	waitCount(t, &c.stops, 1)
}

// The conversion VM never outlives its send: destroyed after a failed
// start of the relay, after a stop from the bar while it starts, and after
// the relay ends; a VM that does not start ends the send.
func TestMakeSafeVMDestroyed(t *testing.T) {
	t.Run("relay not started", func(t *testing.T) {
		s, _ := testSends(t)
		_ = s.setRules(&agentv1.FileSending{Enabled: true})
		var c fakeConverter
		c.install(s)
		s.start = func(*net.UnixConn, *net.UnixConn, *net.UnixConn, *agentv1.FileSend, uint64) (relay, error) {
			return relay{}, io.EOF
		}
		send := offer("internet", "travail")
		send.MakeSafe = true
		if err := s.send(send); err != nil {
			t.Fatal(err)
		}
		st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
		if st.Outcome != agentv1.FileSendState_OUTCOME_CONVERSION_FAILED {
			t.Fatalf("outcome %v", st.Outcome)
		}
		waitCount(t, &c.stops, 1)
	})
	t.Run("VM not started", func(t *testing.T) {
		s, _ := testSends(t)
		_ = s.setRules(&agentv1.FileSending{Enabled: true})
		c := fakeConverter{fail: errors.New("no hello")}
		c.install(s)
		send := offer("internet", "travail")
		send.MakeSafe = true
		if err := s.send(send); err != nil {
			t.Fatal(err)
		}
		st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
		if st.Outcome != agentv1.FileSendState_OUTCOME_CONVERSION_FAILED {
			t.Fatalf("outcome %v", st.Outcome)
		}
	})
	t.Run("stopped while it starts", func(t *testing.T) {
		s, relays := testSends(t)
		_ = s.setRules(&agentv1.FileSending{Enabled: true})
		c := fakeConverter{block: true}
		c.install(s)
		send := offer("internet", "travail")
		send.MakeSafe = true
		if err := s.send(send); err != nil {
			t.Fatal(err)
		}
		waitCount(t, &c.started, 1)
		s.cancel(send)
		waitCount(t, &c.stops, 1)
		select {
		case <-relays:
			t.Fatal("relay started after the stop")
		case <-time.After(100 * time.Millisecond):
		}
		if st := waitState(t, s, func(*agentv1.FileSendState) bool { return true }); st.Outcome != agentv1.FileSendState_OUTCOME_CANCELED {
			t.Fatalf("outcome %v", st.Outcome)
		}
	})
	t.Run("relay broken", func(t *testing.T) {
		s, relays := testSends(t)
		_ = s.setRules(&agentv1.FileSending{Enabled: true})
		var c fakeConverter
		c.install(s)
		send := offer("internet", "travail")
		send.MakeSafe = true
		if err := s.send(send); err != nil {
			t.Fatal(err)
		}
		r := <-relays
		r.reports.Close()
		waitCount(t, &c.stops, 1)
	})
}

// A send running as is stops once the policy wants its destination to
// receive only files made safe.
func TestMakeSafeImposedStopsASendAsIs(t *testing.T) {
	s, relays := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	islets := map[string]policy.Islet{}
	s.islets = isletsOf(islets)
	if err := s.send(offer("internet", "travail")); err != nil {
		t.Fatal(err)
	}
	r := <-relays
	islets["travail"] = policy.Islet{FileSending: &policy.Setting[policy.IsletSending]{
		Value: policy.IsletSending{Send: true, Receive: true, MakeSafe: true}, Imposed: true}}
	s.recheck()
	select {
	case <-r.killed:
	case <-time.After(5 * time.Second):
		t.Fatal("send as is not stopped")
	}
}
