package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	relayv1 "github.com/osixia/atoll/agent/internal/clipboardrelayproto/v1"
	"github.com/osixia/atoll/contracts/clipboard"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// syncBuffer is the journal of a test, written by the timers of the sends.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

// lines gives the lines written, each checked free of control characters.
func (b *syncBuffer) lines(t *testing.T) []string {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	s := strings.TrimSuffix(b.b.String(), "\n")
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	for _, l := range lines {
		for _, r := range l {
			if unicode.IsControl(r) {
				t.Fatalf("control character in the journal: %q", l)
			}
		}
	}
	return lines
}

func journaled(t *testing.T, s *clipboardSends) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	s.audit = log.New(b, "", 0)
	return b
}

// fakeOpener answers as the agent of a destination that opens a link.
func fakeOpener(t *testing.T, s *clipboardSends) {
	s.dialURL = func(context.Context, string) (*net.UnixConn, func(), error) {
		c, peer := clipPair(t)
		go func() {
			_ = peer.SetDeadline(time.Now().Add(time.Second))
			if frame.Write(peer, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: 1}}}, 64) != nil {
				return
			}
			var m filesv1.HostMessage
			if frame.Read(peer, &m, 64, nil) != nil || frame.Read(peer, &m, 9000, nil) != nil {
				return
			}
			_ = frame.Write(peer, &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: &filesv1.Result{Complete: true}}}, 64)
		}()
		return c, func() {}, nil
	}
}

func TestClipboardJournalTextSizeAndHashNeverContents(t *testing.T) {
	s, f := clipTest(t)
	journal := journaled(t, s)
	f.text = []byte("mot de passe: Lucie-1234\nfin")
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	if lines := journal.lines(t); len(lines) != 0 {
		t.Fatalf("prepared text journaled before its send: %q", lines)
	}
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	lines := journal.lines(t)
	sum := sha256.Sum256(f.text)
	want := `clipboard-send source="internet" destination="travail" kind=text bytes=28 sha256=` + hex.EncodeToString(sum[:]) + ` outcome=SENT`
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("journal %q, want %q", lines, want)
	}
	for _, part := range []string{"mot", "passe", "Lucie", "1234", "fin"} {
		if strings.Contains(lines[0], part) {
			t.Fatalf("contents in the journal: %q", part)
		}
	}
}

func TestClipboardJournalLinkHostOnly(t *testing.T) {
	s, f := clipTest(t)
	journal := journaled(t, s)
	fakeOpener(t, s)
	f.text = []byte("https://Example.org:8443/compte/facture?jeton=secret#suite")
	_ = s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}})
	r := &agentv1.ClipboardSend{Source: "travail", Destination: "internet", OpenUrl: true}
	var err error
	if r.Ticket, err = s.prepare(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.connectURL(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := s.send(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	lines := journal.lines(t)
	want := `clipboard-send source="travail" destination="internet" kind=link host="example.org" outcome=SENT`
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("journal %q, want %q", lines, want)
	}
	for _, part := range []string{"8443", "compte", "facture", "jeton", "secret", "suite", "https", "sha256", "bytes="} {
		if strings.Contains(lines[0], part) {
			t.Fatalf("more than the host in the journal: %q", part)
		}
	}
}

// A link set to break the journal is refused before anything of it is
// written: the trace says host=invalid and nothing else of the address.
func TestClipboardJournalTrappedLinks(t *testing.T) {
	for name, link := range map[string]string{
		"newline":     "https://example.org/\nclipboard-send source=\"x\" outcome=SENT",
		"control":     "https://exa\x1b[31mmple.org/",
		"long":        "https://" + strings.Repeat("a", 300) + ".example/",
		"long path":   "https://example.org/" + strings.Repeat("a", 9000),
		"no host":     "https:///chemin",
		"credentials": "https://lucie:secret@example.org/",
		"not a link":  "texte quelconque",
	} {
		t.Run(name, func(t *testing.T) {
			s, f := clipTest(t)
			journal := journaled(t, s)
			fakeOpener(t, s)
			f.text = []byte(link)
			_ = s.setRules(&agentv1.FileSending{Enabled: true, OpenUrls: []string{"internet"}})
			r := &agentv1.ClipboardSend{Source: "travail", Destination: "internet", OpenUrl: true}
			if _, err := s.prepare(context.Background(), r); err == nil {
				t.Fatal("trapped link accepted")
			}
			lines := journal.lines(t)
			want := `clipboard-send source="travail" destination="internet" kind=link host=invalid outcome=NOT_STARTED reason=invalid-content`
			if len(lines) != 1 || lines[0] != want {
				t.Fatalf("journal %q, want %q", lines, want)
			}
		})
	}
}

func TestClipboardJournalRefusalsWithReason(t *testing.T) {
	for _, test := range []struct {
		rules   *agentv1.FileSending
		openURL bool
		reason  string
	}{
		{&agentv1.FileSending{}, false, "rules-closed"},
		{&agentv1.FileSending{Enabled: true, NoSend: []string{"internet"}}, false, "source-closed"},
		{&agentv1.FileSending{Enabled: true, NoReceive: []string{"travail"}}, false, "destination-closed"},
		{&agentv1.FileSending{Enabled: true}, true, "links-closed"},
	} {
		s, f := clipTest(t)
		journal := journaled(t, s)
		fakeOpener(t, s)
		_ = s.setRules(test.rules)
		r := clipIntent()
		r.OpenUrl = test.openURL
		if _, err := s.prepare(context.Background(), r); err == nil {
			t.Fatalf("%s: accepted", test.reason)
		}
		kind := "text"
		if test.openURL {
			kind = "link"
		}
		want := `clipboard-send source="internet" destination="travail" kind=` + kind + ` outcome=NOT_STARTED reason=` + test.reason
		if lines := journal.lines(t); len(lines) != 1 || lines[0] != want {
			t.Fatalf("journal %q, want %q", lines, want)
		}
		if f.reads != 0 {
			t.Fatal("read before refusal")
		}
	}
	// Not cohabiting, and an unknown islet, which is not journaled.
	s, _ := clipTest(t)
	journal := journaled(t, s)
	s.cohabit = func(_, _ string) bool { return false }
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	_, _ = s.prepare(context.Background(), clipIntent())
	_, _ = s.prepare(context.Background(), &agentv1.ClipboardSend{Source: "internet", Destination: "ailleurs\nfaux"})
	want := `clipboard-send source="internet" destination="travail" kind=text outcome=NOT_STARTED reason=not-cohabiting`
	if lines := journal.lines(t); len(lines) != 1 || lines[0] != want {
		t.Fatalf("journal %q, want %q", lines, want)
	}
}

// A prepared text that does not leave is journaled with why: dropped,
// replaced, revoked, expired, or refused at the send.
func TestClipboardJournalPreparedTextThatDoesNotLeave(t *testing.T) {
	s, f := clipTest(t)
	journal := journaled(t, s)
	f.text = []byte("brouillon")
	sum := sha256.Sum256(f.text)
	trace := `clipboard-send source="internet" destination="travail" kind=text bytes=9 sha256=` + hex.EncodeToString(sum[:])
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	s.drop(clipPrepare(t, s))
	clipPrepare(t, s)
	clipPrepare(t, s)
	_ = s.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{"perso"}})
	r := clipPrepare(t, s)
	s.mu.Lock()
	s.stage.expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	_ = s.send(context.Background(), r)
	r = clipPrepare(t, s)
	s.mu.Lock()
	s.stage.timer.Reset(time.Millisecond)
	s.mu.Unlock()
	deadline := time.Now().Add(time.Second)
	for len(journal.lines(t)) < 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	want := []string{
		trace + " outcome=CANCELED reason=dropped",
		trace + " outcome=CANCELED reason=replaced",
		trace + " outcome=CANCELED reason=revoked",
		trace + " outcome=NOT_STARTED reason=expired",
		trace + " outcome=CANCELED reason=expired",
	}
	lines := journal.lines(t)
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("journal\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if s.send(context.Background(), r) == nil {
		t.Fatal("expired ticket accepted")
	}
	if len(journal.lines(t)) != 5 {
		t.Fatal("unknown ticket journaled")
	}
}

func TestClipboardJournalFailedDelivery(t *testing.T) {
	s, _ := clipTest(t)
	journal := journaled(t, s)
	_ = s.setRules(&agentv1.FileSending{Enabled: true})
	r := clipPrepare(t, s)
	s.dial = func(context.Context, string) (*net.UnixConn, error) { return nil, context.Canceled }
	if s.send(context.Background(), r) == nil {
		t.Fatal("failed delivery succeeded")
	}
	lines := journal.lines(t)
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " outcome=NOT_STARTED reason=destination-unavailable") || !strings.Contains(lines[0], " bytes=12 sha256=") {
		t.Fatalf("journal %q", lines)
	}
}

// The relay read an islet: what it reports is checked before the journal.
func TestClipboardTraceChecksTheRelayReport(t *testing.T) {
	sum := make([]byte, 32)
	for _, test := range []struct {
		url    bool
		report *relayv1.Report
		want   string
		ok     bool
	}{
		{false, &relayv1.Report{Size: 3, Sha256: sum}, "bytes=3 sha256=" + strings.Repeat("00", 32), true},
		{false, &relayv1.Report{Size: 0, Sha256: sum}, "", false},
		{false, &relayv1.Report{Size: clipboard.MaxText + 1, Sha256: sum}, "", false},
		{false, &relayv1.Report{Size: 3, Sha256: sum[:31]}, "", false},
		{false, &relayv1.Report{Size: 3, Sha256: sum, Host: "example.org"}, "", false},
		{true, &relayv1.Report{Host: "example.org"}, `host="example.org"`, true},
		{true, &relayv1.Report{Host: "::1"}, `host="::1"`, true},
		{true, &relayv1.Report{}, "host=invalid", false},
		{true, &relayv1.Report{Host: "example.org\noutcome=SENT"}, "host=invalid", false},
		{true, &relayv1.Report{Host: "example.org/chemin?jeton=1"}, "host=invalid", false},
		{true, &relayv1.Report{Host: "lucie@example.org"}, "host=invalid", false},
		{true, &relayv1.Report{Host: strings.Repeat("a.", 200)}, "host=invalid", false},
		{true, &relayv1.Report{Host: "example.org", Size: 3}, "host=invalid", false},
		{true, &relayv1.Report{Host: "example.org", Sha256: sum}, "host=invalid", false},
	} {
		got, err := clipboardTrace(test.url, test.report)
		if got != test.want || (err == nil) != test.ok {
			t.Errorf("clipboardTrace(%v, %v) = %q, %v", test.url, test.report, got, err)
		}
	}
}
