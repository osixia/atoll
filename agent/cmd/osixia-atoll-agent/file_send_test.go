package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// fakeRelay stands for cmd/osixia-atoll-file-relay: the test writes its reports.
type fakeRelay struct {
	reports *io.PipeWriter
	killed  chan struct{}
	src     string
}

func testSends(t *testing.T) (*fileSends, chan *fakeRelay) {
	t.Helper()
	dir := t.TempDir()
	s, err := openFileSends(testFiles(t, filepath.Join(dir, "state", "file-sending.pb")), []string{"internet", "travail", "perso"}, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	// Each islet has a files port QEMU listens on.
	for _, env := range s.envs.ids {
		path := filepath.Join(dir, env+".sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
			}
		}()
	}
	s.port = func(env string) string { return filepath.Join(dir, env+".sock") }
	relays := make(chan *fakeRelay, 4)
	s.start = func(src, dst *net.UnixConn, fs *agentv1.FileSend, limit uint64) (relay, error) {
		r, w := io.Pipe()
		f := &fakeRelay{reports: w, killed: make(chan struct{}), src: fs.Source}
		var closed bool
		relays <- f
		return relay{reports: r, kill: func() {
			if !closed {
				closed = true
				close(f.killed)
				w.Close()
			}
		}, wait: func() {}}, nil
	}
	return s, relays
}

func offer(src, dst string) *agentv1.FileSend {
	return &agentv1.FileSend{Source: src, Destination: dst, OfferId: 3, ItemCount: 1, FileCount: 2, FolderCount: 1, TotalSize: 100, SourceName: "Internet"}
}

func (f *fakeRelay) report(t *testing.T, r *filerelayv1.Report) {
	t.Helper()
	if err := frame.Write(f.reports, r, maxReport); err != nil {
		t.Fatal(err)
	}
}

func waitState(t *testing.T, s *fileSends, ok func(*agentv1.FileSendState) bool) *agentv1.FileSendState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, states := s.snapshot()
		if len(states) == 1 && ok(states[0]) {
			return states[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, states := s.snapshot()
	t.Fatalf("state %v", states)
	return nil
}

func TestFileSendAudit(t *testing.T) {
	for _, outcome := range []string{"NOT_STARTED", "OUTCOME_SENT", "OUTCOME_CANCELED", "OUTCOME_SOURCE_FAILED"} {
		t.Run(outcome, func(t *testing.T) {
			s, relays := testSends(t)
			var journal bytes.Buffer
			s.audit = log.New(&journal, "", 0)
			if err := s.send(offer("unknown\ninjected", "travail")); err == nil || journal.Len() != 0 {
				t.Fatal("untrusted identifier accepted or logged")
			}
			send := offer("internet", "travail")
			send.SourceName = "Nom privé"
			const prefix = "file-send source=\"internet\" destination=\"travail\" offer=3 items=1 files=2 folders=1 total_bytes=100 reported_bytes="
			if outcome == "NOT_STARTED" {
				if err := s.send(send); err == nil || journal.String() != prefix+"0 outcome=NOT_STARTED\n" {
					t.Fatalf("refusal: %v, %q", err, journal.String())
				}
				// Refused before the rules are read: logged too, never the name.
				journal.Reset()
				invalid := offer("internet", "travail")
				invalid.SourceName = "..\nprivé"
				if err := s.send(invalid); err == nil || journal.String() != prefix+"0 outcome=NOT_STARTED\n" {
					t.Fatalf("invalid name: %v, %q", err, journal.String())
				}
				return
			}
			if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
				t.Fatal(err)
			}
			if err := s.send(send); err != nil {
				t.Fatal(err)
			}
			relay := <-relays
			relay.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{Entries: 1, Bytes: 40}}})
			waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Bytes == 40 })
			progress := "40"
			switch outcome {
			case "OUTCOME_SENT":
				progress = "100"
				relay.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Result{Result: &filerelayv1.Result{Outcome: filerelayv1.Result_OUTCOME_SENT}}})
			case "OUTCOME_CANCELED":
				if err := s.setRules(&agentv1.FileSending{}); err != nil {
					t.Fatal(err)
				}
			case "OUTCOME_SOURCE_FAILED":
				relay.reports.Close()
			}
			waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
			s.cancel(send)
			if got, want := journal.String(), prefix+"0 outcome=STARTED\n"+prefix+progress+" outcome="+outcome+"\n"; got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}

func TestFileSendsClosedByDefault(t *testing.T) {
	s, _ := testSends(t)
	if err := s.send(offer("internet", "travail")); err == nil || !strings.Contains(err.Error(), "fermé") {
		t.Fatalf("send while closed: %v", err)
	}
}

func TestFileSendRules(t *testing.T) {
	s, _ := testSends(t)
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"inconnu"}}); err == nil {
		t.Fatal("unknown islet accepted")
	}
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"perso", "perso"}, NoReceive: []string{"internet"}}); err != nil {
		t.Fatal(err)
	}
	// Saved, and read again at the next start.
	again, err := openFileSends(s.files, s.envs.ids, s.session)
	if err != nil || !again.rules.Enabled || len(again.rules.NoSend) != 1 {
		t.Fatalf("%v %v", again.rules, err)
	}
	for _, c := range []struct{ src, dst string }{{"perso", "travail"}, {"travail", "internet"}, {"internet", "internet"}, {"internet", "builder"}} {
		if err := s.send(offer(c.src, c.dst)); err == nil {
			t.Errorf("%s → %s accepted", c.src, c.dst)
		}
	}
}

func TestFileSendChecks(t *testing.T) {
	s, _ := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	bad := []*agentv1.FileSend{
		nil,
		{Source: "internet", Destination: "travail", ItemCount: 1, FileCount: 1, SourceName: "Internet"},
		{Source: "internet", Destination: "travail", OfferId: 1, ItemCount: 1, FileCount: 1, TotalSize: 5 << 30, SourceName: "Internet"},
		{Source: "internet", Destination: "travail", OfferId: 1, ItemCount: 1, FileCount: 1, SourceName: "../x"},
	}
	for _, fs := range bad {
		if err := s.send(fs); err == nil {
			t.Errorf("%v accepted", fs)
		}
	}
	// A port answered by another account than the session is refused.
	s.session++
	if err := s.send(offer("internet", "travail")); err == nil {
		t.Fatal("port of another account accepted")
	}
}

func TestFileSendFollowsTheRelay(t *testing.T) {
	s, relays := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	if err := s.send(offer("internet", "travail")); err != nil {
		t.Fatal(err)
	}
	r := <-relays
	if err := s.send(offer("travail", "perso")); err == nil {
		t.Fatal("second send with a busy islet accepted")
	}
	r.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{Entries: 1, Bytes: 40}}})
	waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Bytes == 40 })
	// Beyond the totals: ignored.
	r.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{Entries: 1, Bytes: 4000}}})
	r.report(t, &filerelayv1.Report{Body: &filerelayv1.Report_Result{Result: &filerelayv1.Result{Outcome: filerelayv1.Result_OUTCOME_SENT, Renamed: 1}}})
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_SENT || st.Renamed != 1 || st.Bytes != 100 || st.Entries != 3 {
		t.Fatalf("%v", st)
	}
	// The islets are free again.
	if err := s.send(offer("travail", "perso")); err != nil {
		t.Fatal(err)
	}
}

func TestFileSendRelayGone(t *testing.T) {
	s, relays := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	_ = s.send(offer("internet", "travail"))
	r := <-relays
	r.reports.Write([]byte{0, 0, 0xff, 0xff})
	r.reports.Close()
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_SOURCE_FAILED {
		t.Fatalf("%v", st)
	}
}

func TestFileSendCanceled(t *testing.T) {
	s, relays := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	_ = s.send(offer("internet", "travail"))
	r := <-relays
	s.cancel(&agentv1.FileSend{Source: "internet", OfferId: 3})
	<-r.killed
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_CANCELED {
		t.Fatalf("%v", st)
	}
}

func TestFileSendRevoked(t *testing.T) {
	s, relays := testSends(t)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	_ = s.send(offer("internet", "travail"))
	r := <-relays
	if err := s.setRules(&agentv1.FileSending{Enabled: true, NoReceive: []string{"travail"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.killed:
	case <-time.After(5 * time.Second):
		t.Fatal("send kept after its rule was closed")
	}
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_CANCELED {
		t.Fatalf("%v", st)
	}
}

func TestFileSendsInTheAPI(t *testing.T) {
	s, _ := testSends(t)
	call := withFileSends(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	resp := call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SET_FILE_SENDING, FileSending: &agentv1.FileSending{Enabled: true}})
	if resp.Error != "" || !resp.FileSending.GetEnabled() {
		t.Fatalf("%v", resp)
	}
	resp = call(context.Background(), &agentv1.Request{Action: agentv1.Action_ACTION_SEND_FILES, FileSend: offer("internet", "travail")})
	if resp.Error != "" || len(resp.FileSends) != 1 {
		t.Fatalf("%v", resp)
	}
}

func TestPrepareFilesPorts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	for range 2 {
		if err := prepareFilesPorts(dir, os.Getuid()); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("folder %v %v", info, err)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if err := prepareFilesPorts(link, os.Getuid()); err == nil {
		t.Fatal("a link taken for the folder")
	}
}

func TestRelayDynamicAccount(t *testing.T) {
	account := relayAccount()
	if account == relayAccount() || len(account) != 31 || !strings.HasPrefix(account, "atoll-r") {
		t.Fatal("relay name is invalid or reused")
	}
	props := map[string]any{}
	for _, property := range relayProperties(account, nil, nil) {
		props[property.Name] = property.Value.Value()
	}
	if props["DynamicUser"] != true || props["User"] != account || props["Group"] != account {
		t.Fatal("missing dynamic relay account")
	}
	if props["RootDirectory"] != relayRoot || props["NoNewPrivileges"] != true || props["CapabilityBoundingSet"] != uint64(0) ||
		props["PrivateNetwork"] != true || props["PrivateIPC"] != true {
		t.Fatal("incomplete relay confinement")
	}
	if err := checkRelayAccount(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if err := checkRelayAccount(t.Context(), "root"); err == nil {
		t.Fatal("existing account accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := checkRelayAccount(ctx, account); err == nil {
		t.Fatal("lookup failure accepted")
	}
}

// Observe credentials on the first request, before either viewer answers.
// Both units must be alive at the same time: UID recycling later is fine.
func TestConcurrentRealSystemdRelays(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("OSIXIA_ATOLL_TEST_SYSTEMD") != "1" {
		t.Skip("requires explicit systemd integration run as root")
	}
	start := func() *net.UnixConn {
		t.Helper()
		src, peer := clipPair(t)
		raw, err := peer.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		}); err != nil || optionErr != nil {
			t.Fatalf("SO_PASSCRED: %v %v", err, optionErr)
		}
		w, err := startClipboardRelay(t.Context(), src)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(w.close)
		src.Close()
		return peer
	}
	credential := func(peer *net.UnixConn) *unix.Ucred {
		t.Helper()
		if err := peer.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
		_, n, _, _, err := peer.ReadMsgUnix(make([]byte, 1), oob)
		if err != nil {
			t.Fatal(err)
		}
		messages, err := unix.ParseSocketControlMessage(oob[:n])
		if err != nil || len(messages) != 1 {
			t.Fatalf("missing credentials: %v", err)
		}
		cred, err := unix.ParseUnixCredentials(&messages[0])
		if err != nil || cred.Uid < 61184 || cred.Uid > 65519 || cred.Gid != cred.Uid {
			t.Fatalf("invalid credentials: %v %v", cred, err)
		}
		return cred
	}
	first := start()
	second := start()
	a, b := credential(first), credential(second)
	if a.Uid == b.Uid || a.Pid == b.Pid {
		t.Fatal("two concurrent relays share an identity")
	}
}

// A policy that lowers the size of a send stops those it no longer admits
// (ARCHITECTURE.md 11.7), not only those of an islet it closes.
func TestFileSendStoppedByLowerLimit(t *testing.T) {
	s, relays := testSends(t)
	maxBytes := uint64(1000)
	s.applied = func() policy.Policy {
		return policy.Policy{FileSending: &policy.Setting[policy.Sending]{Value: policy.Sending{Enabled: true, MaxBytes: maxBytes}}}
	}
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	if err := s.send(offer("internet", "travail")); err != nil {
		t.Fatal(err)
	}
	r := <-relays
	s.recheck()
	select {
	case <-r.killed:
		t.Fatal("send within the limit stopped")
	default:
	}
	maxBytes = 50
	s.recheck()
	select {
	case <-r.killed:
	case <-time.After(5 * time.Second):
		t.Fatal("send kept over the new limit")
	}
	st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
	if st.Outcome != agentv1.FileSendState_OUTCOME_CANCELED {
		t.Fatalf("%v", st)
	}
}

func fileName(size uint64, path ...string) *filerelayv1.Report {
	return &filerelayv1.Report{Body: &filerelayv1.Report_FileName{FileName: &filerelayv1.FileName{Path: path, Size: size}}}
}

// The names of the files of each send enter the journal, each on its own
// line, quoted; a relay that reports too many names, sizes beyond the
// totals or a path the files contract refuses ends the send
// (ARCHITECTURE.md 11.7).
func TestFileSendAuditNames(t *testing.T) {
	const start = "file-send source=\"internet\" destination=\"travail\" offer=3 items=1 files=2 folders=1 total_bytes=100 reported_bytes=0 outcome=STARTED\n"
	run := func(t *testing.T, reports ...*filerelayv1.Report) (string, *agentv1.FileSendState) {
		t.Helper()
		s, relays := testSends(t)
		var journal bytes.Buffer
		s.audit = log.New(&journal, "", 0)
		if err := s.setRules(&agentv1.FileSending{Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.send(offer("internet", "travail")); err != nil {
			t.Fatal(err)
		}
		relay := <-relays
		// The agent stops reading at a report it refuses.
		for _, r := range reports {
			if frame.Write(relay.reports, r, maxReport) != nil {
				break
			}
		}
		st := waitState(t, s, func(st *agentv1.FileSendState) bool { return st.Outcome != agentv1.FileSendState_OUTCOME_UNSPECIFIED })
		return journal.String(), st
	}
	sent := &filerelayv1.Report{Body: &filerelayv1.Report_Result{Result: &filerelayv1.Result{Outcome: filerelayv1.Result_OUTCOME_SENT}}}
	end := func(outcome, bytes string) string {
		return "file-send source=\"internet\" destination=\"travail\" offer=3 items=1 files=2 folders=1 total_bytes=100 reported_bytes=" + bytes + " outcome=" + outcome + "\n"
	}
	line := func(size, path string) string {
		return "file-send-file source=\"internet\" destination=\"travail\" offer=3 bytes=" + size + " path=" + path + "\n"
	}

	t.Run("names", func(t *testing.T) {
		got, st := run(t, fileName(40, "Factures", "a.pdf"), fileName(60, "Factures", "« été » 2026.pdf"), sent)
		want := start + line("40", `"Factures/a.pdf"`) + line("60", `"Factures/« été » 2026.pdf"`) + end("OUTCOME_SENT", "100")
		if st.Outcome != agentv1.FileSendState_OUTCOME_SENT || got != want {
			t.Fatalf("%v, %q", st.Outcome, got)
		}
	})
	for name, report := range map[string]*filerelayv1.Report{
		"line feed":       fileName(1, "Factures", "a.pdf\nfile-send source=\"perso\""),
		"control":         fileName(1, "a\x1b[2Jb.pdf"),
		"bidirectional":   fileName(1, "facture\u202efdp.exe"),
		"separator":       fileName(1, "../../etc/passwd"),
		"empty":           fileName(1),
		"too deep":        fileName(1, strings.Split(strings.Repeat("a/", 40)+"b", "/")...),
		"too long":        fileName(1, strings.Repeat("a", 300)),
		"beyond the size": fileName(101, "a.pdf"),
	} {
		t.Run(name, func(t *testing.T) {
			got, st := run(t, report, sent)
			if st.Outcome != agentv1.FileSendState_OUTCOME_SOURCE_FAILED || got != start+end("OUTCOME_SOURCE_FAILED", "0") {
				t.Fatalf("%v, %q", st.Outcome, got)
			}
		})
	}
	t.Run("more than the files", func(t *testing.T) {
		got, st := run(t, fileName(1, "a"), fileName(1, "b"), fileName(1, "c"), sent)
		if want := start + line("1", `"a"`) + line("1", `"b"`) + end("OUTCOME_SOURCE_FAILED", "0"); st.Outcome != agentv1.FileSendState_OUTCOME_SOURCE_FAILED || got != want {
			t.Fatalf("%v, %q", st.Outcome, got)
		}
	})
	// Even a name the files contract accepts stays on its line, quoted.
	t.Run("quoted", func(t *testing.T) {
		got, _ := run(t, fileName(1, "a b=c d.txt"), sent)
		if !strings.Contains(got, line("1", `"a b=c d.txt"`)) || strings.Count(got, "\n") != 3 {
			t.Fatalf("%q", got)
		}
	})
}
