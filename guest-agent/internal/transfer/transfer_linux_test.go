package transfer

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// tree lists the files and folders under dir with their contents.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		switch {
		case info.IsDir():
			out = append(out, rel+"/")
		case info.Mode()&os.ModeSymlink != 0:
			out = append(out, rel+"@")
		default:
			b, _ := os.ReadFile(path)
			if info.Mode()&0o111 != 0 {
				t.Errorf("%s is executable", rel)
			}
			out = append(out, rel+"="+string(b))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func sources(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	write(t, filepath.Join(src, "Factures", "2026", "janvier.pdf"), "pdf", 0o644)
	write(t, filepath.Join(src, "Factures", "vide.txt"), "", 0o644)
	write(t, filepath.Join(src, "Factures", "a:b.txt"), "colon", 0o644)
	write(t, filepath.Join(src, "Factures", "a_b.txt"), "underscore", 0o644)
	write(t, filepath.Join(src, "Factures", "script.sh"), "#!/bin/sh", 0o755)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "Factures", "lien")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(src, "Factures", "tube"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(src, "note.txt"), "note", 0o644)
	return src
}

func TestWalk(t *testing.T) {
	src := sources(t)
	p, err := Walk([]string{filepath.Join(src, "Factures"), filepath.Join(src, "note.txt"), filepath.Join(src, "absent")})
	if err != nil {
		t.Fatal(err)
	}
	want := files.Totals{Items: 2, Files: 6, Folders: 2, Size: uint64(len("pdf") + len("colon") + len("underscore") + len("#!/bin/sh") + len("note"))}
	if p.Totals != want || p.Skipped != 3 || p.Name != "Factures" {
		t.Fatalf("totals %+v skipped %d name %q", p.Totals, p.Skipped, p.Name)
	}
	var names []string
	for _, e := range p.entries {
		names = append(names, strings.Join(e.path, "/"))
	}
	for _, name := range []string{"Factures/a_b.txt", "Factures/a_b (2).txt"} {
		if !contains(names, name) {
			t.Errorf("%q missing from %v", name, names)
		}
	}
	if err := p.Totals.Check(files.DefaultMaxTotalSize); err != nil {
		t.Fatal(err)
	}
	if _, err := Walk([]string{"relative"}); err == nil {
		t.Error("relative path accepted")
	}
	if _, err := Walk([]string{filepath.Join(src, "Factures", "lien")}); !errors.Is(err, ErrNothing) {
		t.Errorf("only a link: %v", err)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// relay passes the stream of a source to a destination as the relay of the
// host does, and returns the Result of the destination.
func relay(t *testing.T, p *Plan, r *Receiver, source string, mutate func(*filesv1.GuestMessage) *filesv1.HostMessage) (*filesv1.Result, error) {
	t.Helper()
	srcGuest, srcHost := net.Pipe()
	dstGuest, dstHost := net.Pipe()
	defer srcHost.Close()
	defer dstHost.Close()
	deadline := time.Now().Add(10 * time.Second)
	for _, c := range []net.Conn{srcHost, dstHost} {
		_ = c.SetDeadline(deadline)
	}
	srcDone := make(chan error, 1)
	dstDone := make(chan error, 1)
	go func() {
		srcDone <- serve(srcGuest, func(id uint32) *Plan { return map[bool]*Plan{true: p}[id == 7] }, nil)
		srcGuest.Close()
	}()
	go func() { dstDone <- serve(dstGuest, nil, r); dstGuest.Close() }()

	greet := func(c net.Conn, then *filesv1.HostMessage) {
		var hello filesv1.GuestMessage
		if err := frame.Read(c, &hello, files.MaxFrame, nil); err != nil || hello.GetHello().GetProtocolVersion() != files.ProtocolVersion {
			t.Fatalf("hello %v %v", &hello, err)
		}
		for _, m := range []*filesv1.HostMessage{{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: files.ProtocolVersion}}}, then} {
			if err := frame.Write(c, m, files.MaxFrame); err != nil {
				t.Fatal(err)
			}
		}
	}
	greet(dstHost, &filesv1.HostMessage{Message: &filesv1.HostMessage_Incoming{Incoming: &filesv1.Incoming{
		SourceName: source, ItemCount: p.Totals.Items, FileCount: p.Totals.Files, FolderCount: p.Totals.Folders, TotalSize: p.Totals.Size}}})
	var answer filesv1.GuestMessage
	if err := frame.Read(dstHost, &answer, files.MaxFrame, nil); err != nil {
		t.Fatal(err)
	}
	if answer.GetReady() == nil {
		return nil, errors.New("not ready")
	}
	// The destination may answer at any time, refusing a stream: its Result
	// is read while the stream is written, as the relay must do.
	results := make(chan *filesv1.Result, 1)
	go func() {
		var result filesv1.GuestMessage
		if err := frame.Read(dstHost, &result, files.MaxFrame, nil); err != nil {
			results <- nil
			return
		}
		results <- result.GetResult()
		dstHost.Close()
	}()
	greet(srcHost, &filesv1.HostMessage{Message: &filesv1.HostMessage_Start{Start: &filesv1.Start{OfferId: 7}}})
	for {
		var m filesv1.GuestMessage
		if err := frame.Read(srcHost, &m, files.MaxFrame, nil); err != nil {
			// The source ended without Done: the relay cancels.
			m = filesv1.GuestMessage{Message: &filesv1.GuestMessage_Cancel{Cancel: &filesv1.Cancel{}}}
		}
		out := mutate(&m)
		if out == nil {
			// The relay goes away.
			dstHost.Close()
			break
		}
		if err := frame.Write(dstHost, out, files.MaxFrame); err != nil {
			break
		}
		if m.GetDone() != nil || m.GetCancel() != nil || out.GetCancel() != nil {
			break
		}
	}
	result := <-results
	srcHost.Close()
	<-srcDone
	dstErr := <-dstDone
	if result == nil {
		return nil, errors.Join(errors.New("no result"), dstErr)
	}
	return result, dstErr
}

// pass maps a message of the source to the destination unchanged.
func pass(m *filesv1.GuestMessage) *filesv1.HostMessage {
	switch {
	case m.GetEntry() != nil:
		return &filesv1.HostMessage{Message: &filesv1.HostMessage_Entry{Entry: m.GetEntry()}}
	case m.GetData() != nil:
		return &filesv1.HostMessage{Message: &filesv1.HostMessage_Data{Data: m.GetData()}}
	case m.GetDone() != nil:
		return &filesv1.HostMessage{Message: &filesv1.HostMessage_Done{Done: m.GetDone()}}
	default:
		return &filesv1.HostMessage{Message: &filesv1.HostMessage_Cancel{Cancel: &filesv1.Cancel{}}}
	}
}

func TestRoundTrip(t *testing.T) {
	src := sources(t)
	inbox := filepath.Join(t.TempDir(), "Reçus")
	// Already there: the new note takes the next name.
	write(t, filepath.Join(inbox, "Internet", "note.txt"), "ancienne", 0o644)
	p, err := Walk([]string{filepath.Join(src, "Factures"), filepath.Join(src, "note.txt")})
	if err != nil {
		t.Fatal(err)
	}
	res, err := relay(t, p, &Receiver{Dir: inbox}, "Internet", pass)
	if err != nil {
		t.Fatal(err)
	}
	if !res.GetComplete() || res.GetRenamed() != 1 {
		t.Fatalf("result %v", res)
	}
	got := tree(t, inbox)
	want := []string{
		"Internet/", "Internet/Factures/", "Internet/Factures/2026/", "Internet/Factures/2026/janvier.pdf=pdf",
		"Internet/Factures/a_b (2).txt=underscore", "Internet/Factures/a_b.txt=colon", "Internet/Factures/script.sh=#!/bin/sh",
		"Internet/Factures/vide.txt=", "Internet/note (2).txt=note", "Internet/note.txt=ancienne",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// A second send of the same folder takes the next name too.
	res, err = relay(t, p, &Receiver{Dir: inbox}, "Internet", pass)
	if err != nil || !res.GetComplete() {
		t.Fatalf("second send: %v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(inbox, "Internet", "Factures (2)", "2026", "janvier.pdf")); err != nil {
		t.Fatal(err)
	}
}

// noParts checks that nothing of a stopped send remains, temporary or not.
func noParts(t *testing.T, dir string, keep ...string) {
	t.Helper()
	got := tree(t, dir)
	if strings.Join(got, "\n") != strings.Join(keep, "\n") {
		t.Fatalf("left %v, want %v", got, keep)
	}
}

func TestCancelRemovesEverything(t *testing.T) {
	src := sources(t)
	inbox := t.TempDir()
	p, _ := Walk([]string{filepath.Join(src, "Factures")})
	n := 0
	res, _ := relay(t, p, &Receiver{Dir: inbox}, "Internet", func(m *filesv1.GuestMessage) *filesv1.HostMessage {
		if n++; n == 5 {
			return &filesv1.HostMessage{Message: &filesv1.HostMessage_Cancel{Cancel: &filesv1.Cancel{}}}
		}
		return pass(m)
	})
	if res.GetComplete() {
		t.Fatal("complete after a cancel")
	}
	noParts(t, inbox, "Internet/")
}

func TestHostileStreamsAreRefused(t *testing.T) {
	src := sources(t)
	p, _ := Walk([]string{filepath.Join(src, "note.txt")})
	cases := map[string]func(*filesv1.GuestMessage) *filesv1.HostMessage{
		"escape": func(m *filesv1.GuestMessage) *filesv1.HostMessage {
			if e := m.GetEntry(); e != nil {
				e.Path = []string{"..", "evil"}
			}
			return pass(m)
		},
		"longer": func(m *filesv1.GuestMessage) *filesv1.HostMessage {
			if d := m.GetData(); d != nil {
				d.Chunk = append(d.Chunk, 'x')
			}
			return pass(m)
		},
		"early done": func(m *filesv1.GuestMessage) *filesv1.HostMessage {
			if m.GetData() != nil {
				return &filesv1.HostMessage{Message: &filesv1.HostMessage_Done{Done: &filesv1.Done{}}}
			}
			return pass(m)
		},
		"source gone": func(m *filesv1.GuestMessage) *filesv1.HostMessage {
			if m.GetData() != nil {
				return nil
			}
			return pass(m)
		},
	}
	for name, mutate := range cases {
		inbox := t.TempDir()
		res, err := relay(t, p, &Receiver{Dir: inbox}, "Internet", mutate)
		if res.GetComplete() {
			t.Errorf("%s: complete (%v)", name, err)
		}
		noParts(t, inbox, "Internet/")
		if _, err := os.Stat(filepath.Join(filepath.Dir(inbox), "evil")); err == nil {
			t.Errorf("%s: wrote outside", name)
		}
	}
}

func TestLinksInTheInboxLeadNowhere(t *testing.T) {
	src := sources(t)
	outside := t.TempDir()
	p, _ := Walk([]string{filepath.Join(src, "note.txt")})

	// The folder of the source is a link to elsewhere.
	inbox := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(inbox, "Internet")); err != nil {
		t.Fatal(err)
	}
	if _, err := relay(t, p, &Receiver{Dir: inbox}, "Internet", pass); err == nil {
		t.Error("received through a link")
	}
	// The final name is a link to elsewhere: it is not followed.
	inbox = t.TempDir()
	write(t, filepath.Join(inbox, "Internet", "x"), "", 0o644)
	if err := os.Symlink(filepath.Join(outside, "note.txt"), filepath.Join(inbox, "Internet", "note.txt")); err != nil {
		t.Fatal(err)
	}
	res, err := relay(t, p, &Receiver{Dir: inbox}, "Internet", pass)
	if err != nil || !res.GetComplete() {
		t.Fatalf("%v %v", res, err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote outside: %v", entries)
	}
	if b, _ := os.ReadFile(filepath.Join(inbox, "Internet", "note (2).txt")); string(b) != "note" {
		t.Fatalf("note (2).txt = %q", b)
	}
}

func TestChangedFileCancels(t *testing.T) {
	src := sources(t)
	p, _ := Walk([]string{filepath.Join(src, "Factures")})
	write(t, filepath.Join(src, "Factures", "2026", "janvier.pdf"), "a longer pdf", 0o644)
	inbox := t.TempDir()
	res, _ := relay(t, p, &Receiver{Dir: inbox}, "Internet", pass)
	if res.GetComplete() {
		t.Fatal("complete with a changed file")
	}
	noParts(t, inbox, "Internet/")
}

func TestLeftoversRemovedAtNextSend(t *testing.T) {
	src := sources(t)
	inbox := t.TempDir()
	write(t, filepath.Join(inbox, "Internet", ".atoll-99.part", "x"), "old", 0o644)
	write(t, filepath.Join(inbox, "Internet", ".cache"), "kept", 0o644)
	p, _ := Walk([]string{filepath.Join(src, "note.txt")})
	if res, err := relay(t, p, &Receiver{Dir: inbox}, "Internet", pass); err != nil || !res.GetComplete() {
		t.Fatalf("%v %v", res, err)
	}
	noParts(t, inbox, "Internet/", "Internet/.cache=kept", "Internet/note.txt=note")
}

func TestRefusals(t *testing.T) {
	// A disk with less free space than the largest transfer, whatever the
	// one the tests run on has.
	spaceOf = func(string) (uint64, error) { return files.MaxTotalSize / 2, nil }
	t.Cleanup(func() { spaceOf = freeSpace })
	r := &Receiver{Dir: t.TempDir()}
	for name, in := range map[string]*filesv1.Incoming{
		"source path": {SourceName: "../x", ItemCount: 1, FileCount: 1},
		"no space":    {SourceName: "Internet", ItemCount: 1, FileCount: 1, TotalSize: files.MaxTotalSize},
	} {
		if _, reason, err := r.prepare(r.Dir, in); err == nil {
			t.Errorf("%s accepted", name)
		} else if name == "no space" && reason != filesv1.Refuse_REASON_NO_SPACE {
			t.Errorf("no space: %v", reason)
		}
	}
}

func TestStartOfAnotherOffer(t *testing.T) {
	guest, host := net.Pipe()
	defer host.Close()
	_ = host.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() { done <- serve(guest, func(uint32) *Plan { return nil }, nil) }()
	var hello filesv1.GuestMessage
	_ = frame.Read(host, &hello, files.MaxFrame, nil)
	_ = frame.Write(host, &filesv1.HostMessage{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: 1}}}, files.MaxFrame)
	_ = frame.Write(host, &filesv1.HostMessage{Message: &filesv1.HostMessage_Start{Start: &filesv1.Start{OfferId: 3}}}, files.MaxFrame)
	var m filesv1.GuestMessage
	if err := frame.Read(host, &m, files.MaxFrame, nil); err != nil || m.GetCancel() == nil {
		t.Fatalf("%v %v", &m, err)
	}
	if err := <-done; err == nil {
		t.Fatal("served an unknown offer")
	}
}

func TestManagerOffers(t *testing.T) {
	src := sources(t)
	var offers []*guestagentv1.SendOffer
	m := &Manager{Offer: func(o *guestagentv1.SendOffer) error { offers = append(offers, o); return nil }}
	if err := m.Request([]string{filepath.Join(src, "note.txt")}); err != nil {
		t.Fatal(err)
	}
	if err := m.Request([]string{filepath.Join(src, "note.txt")}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second request: %v", err)
	}
	id := offers[0].GetOfferId()
	if _, err := files.CheckOffer(offers[0], files.DefaultMaxTotalSize); err != nil {
		t.Fatal(err)
	}
	if m.pending(id) == nil || m.pending(id+1) != nil {
		t.Fatal("pending")
	}
	m.Closed(id + 1)
	if m.pending(id) == nil {
		t.Fatal("closed by another identifier")
	}
	m.Closed(id)
	if m.pending(id) != nil {
		t.Fatal("still open")
	}
	if err := m.Request([]string{filepath.Join(src, "note.txt")}); err != nil || offers[1].GetOfferId() == id {
		t.Fatalf("after close: %v", err)
	}
	m.Disconnected()
	if m.pending(offers[1].GetOfferId()) != nil {
		t.Fatal("kept after a disconnection")
	}
	m.Offer = func(*guestagentv1.SendOffer) error { return errors.New("host away") }
	if err := m.Request([]string{filepath.Join(src, "note.txt")}); err == nil {
		t.Fatal("offered without a host")
	}
	if err := m.Request([]string{filepath.Join(src, "note.txt")}); errors.Is(err, ErrBusy) {
		t.Fatal("a failed offer stays open")
	}
}

func TestOverLimitsTellsTheHost(t *testing.T) {
	p := &Plan{Name: "a", Totals: files.Totals{Items: 1, Files: 1}, over: true}
	if _, err := files.CheckOffer(p.Offer(1), files.DefaultMaxTotalSize); err == nil {
		t.Fatal("an offer over the limits passes")
	}
}

func TestLocalRequest(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	src := sources(t)
	got := make(chan *guestagentv1.SendOffer, 1)
	m := &Manager{Offer: func(o *guestagentv1.SendOffer) error { got <- o; return nil }}
	socket, err := SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Listen(ctx, socket) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v", info, err)
	}
	if err := Send([]string{filepath.Join(src, "note.txt")}); err != nil {
		t.Fatal(err)
	}
	if o := <-got; o.GetName() != "note.txt" || o.GetFileCount() != 1 {
		t.Fatalf("offer %v", o)
	}
	if err := Send([]string{filepath.Join(src, "note.txt")}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second send: %v", err)
	}
}

// The command tells the failures apart, to say them in the islet.
func TestLocalRequestFailures(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	src := sources(t)
	if err := Send([]string{filepath.Join(src, "note.txt")}); !errors.Is(err, ErrNoService) {
		t.Fatalf("no service: %v", err)
	}
	m := &Manager{Offer: func(*guestagentv1.SendOffer) error { return ErrUnavailable }}
	socket, _ := SocketPath()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Listen(ctx, socket) }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := Send([]string{filepath.Join(src, "note.txt")}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(src, "note.txt"), link); err != nil {
		t.Fatal(err)
	}
	if err := Send([]string{link}); !errors.Is(err, ErrNothing) {
		t.Fatalf("nothing: %v", err)
	}
}

func TestReplyError(t *testing.T) {
	for line, want := range map[string]error{
		"error busy: a send is already open": ErrBusy,
		"error nothing: nothing to send":     ErrNothing,
		"error unavailable: x":               ErrUnavailable,
	} {
		if err := replyError(line); !errors.Is(err, want) {
			t.Errorf("%q: %v", line, err)
		}
	}
	for _, line := range []string{"error failed: disk", "garbage", "error : "} {
		err := replyError(line)
		if err == nil || err.Error() == "" || errors.Is(err, ErrBusy) || errors.Is(err, ErrNothing) || errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: %v", line, err)
		}
	}
}

// person counts what is done with its rights, as the identity of the person
// on Windows.
type person struct {
	mu          sync.Mutex
	done, close int
}

func (p *person) Do(fn func() error) error {
	p.mu.Lock()
	p.done++
	p.mu.Unlock()
	return fn()
}

func (p *person) Close() {
	p.mu.Lock()
	p.close++
	p.mu.Unlock()
}

func (p *person) counts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.done, p.close
}

func TestIdentity(t *testing.T) {
	src := sources(t)
	m := &Manager{Offer: func(*guestagentv1.SendOffer) error { return nil }}
	sender := &person{}
	if err := m.RequestAs([]string{filepath.Join(src, "Factures")}, sender); err != nil {
		t.Fatal(err)
	}
	p := m.pending(m.offerID)
	inbox := t.TempDir()
	receiver := &person{}
	r := &Receiver{Session: func() (string, Identity, error) { return inbox, receiver, nil }}
	if res, err := relay(t, p, r, "Internet", pass); err != nil || !res.GetComplete() {
		t.Fatalf("%v %v", res, err)
	}
	// The walk, then each file opened, with the rights of the sender.
	if done, closed := sender.counts(); done != 1+5 || closed != 0 {
		t.Fatalf("sender: %d done, %d closed", done, closed)
	}
	if done, closed := receiver.counts(); done != 1 || closed != 1 {
		t.Fatalf("receiver: %d done, %d closed", done, closed)
	}
	m.Closed(m.offerID)
	if _, closed := sender.counts(); closed != 1 {
		t.Fatal("sender kept after the offer")
	}
	// Refused requests release their person too.
	busy := &person{}
	if err := m.RequestAs([]string{filepath.Join(src, "note.txt")}, &person{}); err != nil {
		t.Fatal(err)
	}
	if err := m.RequestAs([]string{filepath.Join(src, "note.txt")}, busy); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.Disconnected()
	nothing := &person{}
	if err := m.RequestAs([]string{filepath.Join(src, "Factures", "lien")}, nothing); !errors.Is(err, ErrNothing) {
		t.Fatal(err)
	}
	if _, c1 := busy.counts(); c1 != 1 {
		t.Fatal("busy request kept its person")
	}
	if _, c2 := nothing.counts(); c2 != 1 {
		t.Fatal("empty request kept its person")
	}
	// No session: refused.
	r = &Receiver{Session: func() (string, Identity, error) { return "", nil, errors.New("no session") }}
	if _, err := relay(t, p, r, "Internet", pass); err == nil {
		t.Fatal("received without a session")
	}
}
