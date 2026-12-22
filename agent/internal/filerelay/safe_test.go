package filerelay

import (
	"net"
	"sync"
	"testing"
	"time"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

func vmSend(c net.Conn, m *convertvmv1.VmMessage) { _ = frame.Write(c, m, files.MaxFrame) }

func pages(n uint32) *convertvmv1.VmMessage {
	return &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Pages{Pages: &convertvmv1.Pages{Count: n}}}
}

func page(w, h uint32) *convertvmv1.VmMessage {
	return &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Page{Page: &convertvmv1.Page{Width: w, Height: h}}}
}

func pixels(n int) *convertvmv1.VmMessage {
	return &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Pixels{Pixels: &convertvmv1.Pixels{Chunk: make([]byte, n)}}}
}

var failed = &convertvmv1.VmMessage{Body: &convertvmv1.VmMessage_Failed{Failed: &convertvmv1.Failed{Reason: convertvmv1.Failed_REASON_UNSUPPORTED}}}

// vm plays the conversion VM: it reads one document, checks that it is the
// bytes of the source, then answers with steps; a nil step closes its port.
func vm(t *testing.T, c net.Conn, steps ...*convertvmv1.VmMessage) <-chan string {
	got := make(chan string, 1)
	go func() {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var doc convertvmv1.HostMessage
		if err := frame.Read(c, &doc, files.MaxFrame, nil); err != nil || doc.GetDocument() == nil {
			got <- ""
			return
		}
		var body []byte
		for uint64(len(body)) < doc.GetDocument().GetSize() {
			var d convertvmv1.HostMessage
			if err := frame.Read(c, &d, files.MaxFrame, nil); err != nil {
				got <- ""
				return
			}
			body = append(body, d.GetData().GetChunk()...)
		}
		got <- string(body)
		for _, s := range steps {
			if s == nil {
				c.Close()
				return
			}
			vmSend(c, s)
		}
	}()
	return got
}

func runSafeSend(t *testing.T, steps ...*convertvmv1.VmMessage) (*filerelayv1.Result, string, []*filesv1.HostMessage, []*filerelayv1.Report) {
	t.Helper()
	srcHost, srcGuest := pair(t)
	dstHost, dstGuest := pair(t)
	convHost, convGuest := pair(t)
	source(t, srcGuest, folder, file, data, done)
	received := destination(t, dstGuest, ready, 0)
	document := vm(t, convGuest, steps...)
	var mu sync.Mutex
	var reports []*filerelayv1.Report
	r := Run(srcHost, dstHost, Send{OfferID: 7, SourceName: "Internet", Totals: totals, Convert: convHost}, func(r *filerelayv1.Report) {
		mu.Lock()
		reports = append(reports, r)
		mu.Unlock()
	})
	srcHost.Close()
	dstHost.Close()
	convHost.Close()
	return r, <-document, <-received, reports
}

// A send made safe gives the destination nothing of the source but its
// folders and, for each file, the pages the VM drew, under a name ending in
// .pdf; the journal still gets the name and hash of the file of the source.
func TestSafeSent(t *testing.T) {
	r, doc, got, reports := runSafeSend(t, pages(2), page(2, 1), pixels(6), page(1, 1), pixels(2), pixels(1))
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_SENT || r.GetLeftOut() != 0 || doc != "12345" {
		t.Fatalf("result %v, document %q", r, doc)
	}
	if !got[0].GetIncoming().GetConverted() {
		t.Fatalf("incoming %v", got[0])
	}
	entry := got[2].GetEntry()
	if entry.GetKind() != filesv1.Entry_KIND_PAGES || entry.GetSize() != 2 || len(entry.GetPath()) != 2 || entry.GetPath()[1] != "a.pdf" {
		t.Fatalf("entry %v", got[2])
	}
	if len(got) != 9 || got[3].GetPage().GetWidth() != 2 || len(got[4].GetData().GetChunk()) != 6 || got[8].GetDone() == nil {
		t.Fatalf("received %v", got)
	}
	var hashed, paged bool
	for _, rep := range reports {
		hashed = hashed || rep.GetFileHash() != nil
		paged = paged || rep.GetProgress().GetPages() == 2
	}
	if !hashed || !paged {
		t.Fatalf("reports %v", reports)
	}
}

// A file the VM does not convert is left out, counted; the rest goes.
func TestSafeLeftOut(t *testing.T) {
	r, _, got, _ := runSafeSend(t, failed)
	if r.GetOutcome() != filerelayv1.Result_OUTCOME_SENT || r.GetLeftOut() != 1 {
		t.Fatalf("result %v", r)
	}
	for _, m := range got {
		if m.GetEntry().GetKind() == filesv1.Entry_KIND_PAGES || m.GetEntry().GetKind() == filesv1.Entry_KIND_FILE || m.GetData() != nil {
			t.Fatalf("file passed: %v", got)
		}
	}
}

// A VM that breaks the contract, pages too large or too many, pixels cut
// or beyond their page, or silent, stops the send: the destination is told
// to drop everything, and never gets the pixels out of bounds.
func TestSafeBounds(t *testing.T) {
	convertTimeout = 200 * time.Millisecond
	defer func() { convertTimeout = 2 * time.Minute }()
	for name, steps := range map[string][]*convertvmv1.VmMessage{
		"too wide":            {pages(1), page(files.MaxPageSide+1, 1), pixels(3)},
		"too many pixels":     {pages(1), page(files.MaxPageSide, files.MaxPageSide)},
		"too many pages":      {pages(files.MaxPages + 1)},
		"no page":             {pages(0)},
		"cut":                 {pages(1), page(2, 1), pixels(3), nil},
		"beyond the page":     {pages(1), page(2, 1), pixels(7)},
		"pages then failed":   {pages(2), page(1, 1), pixels(3), failed},
		"silent":              {pages(1)},
		"pixels before pages": {pixels(3)},
		"empty pixels":        {pages(1), page(1, 1), pixels(0)},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, got, _ := runSafeSend(t, steps...)
			if r.GetOutcome() != filerelayv1.Result_OUTCOME_CONVERSION_FAILED {
				t.Fatalf("result %v", r)
			}
			last := got[len(got)-1]
			if last.GetCancel() == nil {
				t.Fatalf("destination not told to drop: %v", got)
			}
			for _, m := range got {
				if p := m.GetPage(); p != nil && files.CheckPage(p.GetWidth(), p.GetHeight()) != nil {
					t.Fatalf("page out of bounds passed: %v", p)
				}
			}
		})
	}
}

// Two documents whose names give the same PDF keep both, numbered.
func TestSafeNames(t *testing.T) {
	c := &safeSend{used: map[string]bool{"Factures": true, "Factures/a.pdf": true, "Factures/a (2).pdf": true}}
	if got := c.name([]string{"Factures", "a.png"}); got[1] != "a (3).pdf" {
		t.Fatalf("name %v", got)
	}
	if got := c.name([]string{"b"}); got[0] != "b.pdf" {
		t.Fatalf("name %v", got)
	}
}
