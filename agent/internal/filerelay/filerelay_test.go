package filerelay

import (
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// pair returns the two ends of a Unix stream, buffered by the kernel as a
// virtio-serial port is.
func pair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) *net.UnixConn {
		f := os.NewFile(uintptr(fd), "end")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c.(*net.UnixConn)
	}
	a, b := conn(fds[0]), conn(fds[1])
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func guest(m *filesv1.GuestMessage, c net.Conn) error { return frame.Write(c, m, files.MaxFrame) }

func hostMessage(t *testing.T, c net.Conn) *filesv1.HostMessage {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var m filesv1.HostMessage
	if err := frame.Read(c, &m, files.MaxFrame, nil); err != nil {
		return nil
	}
	return &m
}

func sayHello(c net.Conn) {
	_ = guest(&filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: files.ProtocolVersion}}}, c)
}

var (
	totals = files.Totals{Items: 1, Files: 1, Folders: 1, Size: 5}
	folder = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Entry{Entry: &filesv1.Entry{Path: []string{"Factures"}, Kind: filesv1.Entry_KIND_FOLDER}}}
	file   = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Entry{Entry: &filesv1.Entry{Path: []string{"Factures", "a.pdf"}, Kind: filesv1.Entry_KIND_FILE, Size: 5}}}
	data   = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Data{Data: &filesv1.Data{Chunk: []byte("12345")}}}
	done   = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Done{Done: &filesv1.Done{}}}
	cancel = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Cancel{Cancel: &filesv1.Cancel{}}}
)

// source plays a source guest that sends steps once started; it reports
// whether it got Start for offer 7.
func source(t *testing.T, c net.Conn, steps ...*filesv1.GuestMessage) <-chan bool {
	started := make(chan bool, 1)
	go func() {
		sayHello(c)
		if m := hostMessage(t, c); m.GetWelcome() == nil {
			started <- false
			return
		}
		m := hostMessage(t, c)
		if m.GetStart().GetOfferId() != 7 {
			started <- false
			return
		}
		for _, s := range steps {
			if s == nil {
				c.Close()
				break
			}
			if err := guest(s, c); err != nil {
				break
			}
		}
		started <- true
	}()
	return started
}

// destination plays a destination guest: answer is its reply to Incoming,
// and it answers Result complete after Done, incomplete after Cancel, or
// after fail messages. It returns what it received.
func destination(t *testing.T, c net.Conn, answer *filesv1.GuestMessage, fail int) <-chan []*filesv1.HostMessage {
	got := make(chan []*filesv1.HostMessage, 1)
	go func() {
		var all []*filesv1.HostMessage
		defer func() { got <- all }()
		sayHello(c)
		if m := hostMessage(t, c); m.GetWelcome() == nil {
			return
		}
		in := hostMessage(t, c)
		all = append(all, in)
		if _ = guest(answer, c); answer.GetReady() == nil {
			return
		}
		for n := 1; ; n++ {
			m := hostMessage(t, c)
			if m == nil {
				return
			}
			all = append(all, m)
			complete := m.GetDone() != nil
			if complete || m.GetCancel() != nil || n == fail {
				_ = guest(&filesv1.GuestMessage{Message: &filesv1.GuestMessage_Result{Result: &filesv1.Result{Complete: complete && n != fail, Renamed: 1}}}, c)
				return
			}
		}
	}()
	return got
}

var ready = &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Ready{Ready: &filesv1.Ready{}}}

func run(t *testing.T, srcSteps []*filesv1.GuestMessage, answer *filesv1.GuestMessage, fail int) (*filerelayv1.Result, bool, []*filesv1.HostMessage, []*filerelayv1.Progress) {
	t.Helper()
	r, s, got, progress, _ := runNames(t, srcSteps, answer, fail)
	return r, s, got, progress
}

func runNames(t *testing.T, srcSteps []*filesv1.GuestMessage, answer *filesv1.GuestMessage, fail int) (*filerelayv1.Result, bool, []*filesv1.HostMessage, []*filerelayv1.Progress, []*filerelayv1.FileName) {
	t.Helper()
	srcHost, srcGuest := pair(t)
	dstHost, dstGuest := pair(t)
	started := source(t, srcGuest, srcSteps...)
	received := destination(t, dstGuest, answer, fail)
	var mu sync.Mutex
	var progress []*filerelayv1.Progress
	var fileNames []*filerelayv1.FileName
	r := Run(srcHost, dstHost, Send{OfferID: 7, SourceName: "Internet", Totals: totals}, func(r *filerelayv1.Report) {
		mu.Lock()
		if p := r.GetProgress(); p != nil {
			progress = append(progress, p)
		}
		if n := r.GetFileName(); n != nil {
			fileNames = append(fileNames, n)
		}
		mu.Unlock()
	})
	srcHost.Close()
	dstHost.Close()
	var s bool
	select {
	case s = <-started:
	case <-time.After(5 * time.Second):
	}
	return r, s, <-received, progress, fileNames
}

func TestSent(t *testing.T) {
	r, started, got, progress := run(t, []*filesv1.GuestMessage{folder, file, data, done}, ready, 0)
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_SENT || r.GetRenamed() != 1 || !started {
		t.Fatalf("result %v started %v", r, started)
	}
	in := got[0].GetIncoming()
	if in.GetSourceName() != "Internet" || in.GetTotalSize() != 5 || in.GetFolderCount() != 1 {
		t.Fatalf("incoming %v", in)
	}
	if len(got) != 5 || got[4].GetDone() == nil || string(got[3].GetData().GetChunk()) != "12345" {
		t.Fatalf("received %v", got)
	}
	if last := progress[len(progress)-1]; last.GetBytes() != 5 || last.GetEntries() != 2 {
		t.Fatalf("progress %v", progress)
	}
}

func TestRefusals(t *testing.T) {
	for reason, want := range map[filesv1.Refuse_Reason]filerelayv1.Result_Outcome{
		filesv1.Refuse_REASON_NO_SPACE: filerelayv1.Result_OUTCOME_NO_SPACE,
		filesv1.Refuse_REASON_BUSY:     filerelayv1.Result_OUTCOME_DESTINATION_BUSY,
		filesv1.Refuse_REASON_FAILED:   filerelayv1.Result_OUTCOME_DESTINATION_FAILED,
	} {
		refuse := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Refuse{Refuse: &filesv1.Refuse{Reason: reason}}}
		r, started, _, _ := run(t, []*filesv1.GuestMessage{folder}, refuse, 0)
		if r.GetOutcome() != want || started {
			t.Errorf("%v: %v, source started %v", reason, r, started)
		}
	}
}

func TestSourceFailures(t *testing.T) {
	escape := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Entry{Entry: &filesv1.Entry{Path: []string{".."}, Kind: filesv1.Entry_KIND_FOLDER}}}
	tooLong := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Data{Data: &filesv1.Data{Chunk: []byte("123456")}}}
	helloAgain := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Hello{Hello: &filesv1.Hello{ProtocolVersion: 1}}}
	cases := map[string]struct {
		steps []*filesv1.GuestMessage
		want  filerelayv1.Result_Outcome
	}{
		"escape":        {[]*filesv1.GuestMessage{escape}, filerelayv1.Result_OUTCOME_SOURCE_FAILED},
		"more bytes":    {[]*filesv1.GuestMessage{folder, file, tooLong}, filerelayv1.Result_OUTCOME_SOURCE_FAILED},
		"early done":    {[]*filesv1.GuestMessage{folder, done}, filerelayv1.Result_OUTCOME_SOURCE_FAILED},
		"gone":          {[]*filesv1.GuestMessage{folder, file, nil}, filerelayv1.Result_OUTCOME_SOURCE_FAILED},
		"other message": {[]*filesv1.GuestMessage{helloAgain}, filerelayv1.Result_OUTCOME_SOURCE_FAILED},
		"canceled":      {[]*filesv1.GuestMessage{folder, cancel}, filerelayv1.Result_OUTCOME_SOURCE_CANCELED},
	}
	for name, c := range cases {
		r, _, got, _ := run(t, c.steps, ready, 0)
		if r.GetOutcome() != c.want {
			t.Errorf("%s: %v", name, r)
		}
		if len(got) == 0 || got[len(got)-1].GetCancel() == nil {
			t.Errorf("%s: destination not canceled: %v", name, got)
		}
	}
}

func TestDestinationEndsEarly(t *testing.T) {
	r, _, _, _ := run(t, []*filesv1.GuestMessage{folder, file, data, done}, ready, 2)
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_DESTINATION_FAILED {
		t.Fatalf("%v", r)
	}
}

func TestSilentGuest(t *testing.T) {
	srcHost, _ := pair(t)
	dstHost, dstGuest := pair(t)
	sayHello(dstGuest)
	old := helloTimeout
	helloTimeout = 200 * time.Millisecond
	defer func() { helloTimeout = old }()
	start := time.Now()
	r := Run(srcHost, dstHost, Send{OfferID: 7, SourceName: "Internet", Totals: totals}, func(*filerelayv1.Report) {})
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_SOURCE_FAILED || time.Since(start) > helloTimeout+5*time.Second {
		t.Fatalf("%v after %v", r, time.Since(start))
	}
}

// The names of the files always go to osixia-atoll-agent, never those of
// folders, which their paths carry.
func TestFileNames(t *testing.T) {
	steps := []*filesv1.GuestMessage{folder, file, data, done}
	r, _, _, _, names := runNames(t, steps, ready, 0)
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_SENT || len(names) != 1 ||
		strings.Join(names[0].GetPath(), "/") != "Factures/a.pdf" || names[0].GetSize() != 5 {
		t.Fatalf("names: %v %v", r, names)
	}
	// A path the stream refuses is never reported.
	escape := &filesv1.GuestMessage{Message: &filesv1.GuestMessage_Entry{Entry: &filesv1.Entry{Path: []string{"a\nb"}, Kind: filesv1.Entry_KIND_FILE, Size: 5}}}
	if r, _, _, _, names := runNames(t, []*filesv1.GuestMessage{escape}, ready, 0); r.GetOutcome() != filerelayv1.Result_OUTCOME_SOURCE_FAILED || len(names) != 0 {
		t.Fatalf("refused path: %v %v", r, names)
	}
}
