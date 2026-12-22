package filerelay

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"time"

	convertvmv1 "github.com/osixia/atoll/agent/internal/convertvmproto/v1"
	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// A send made safe (ARCHITECTURE.md 11.7, « Rendre sûr »), on the model of
// « Convert to trusted PDF » of Qubes OS and of Dangerzone: each file of the
// source goes to the disposable conversion VM, never to the destination; the
// VM sends back the pixels of its pages, which the relay bounds (width,
// height, pages, bytes: contracts/files, the same checks the destination
// runs) before passing them on; the destination rebuilds a PDF of one image
// per page. A file the VM does not convert is left out, counted for the
// person; a VM that breaks the contract stops the whole send, the
// destination keeping nothing.
//
// The folders pass as they are. The relay still reports the name and the
// SHA-256 of each file of the source, for the journal of osixia-atoll-agent.

// convertTimeout bounds the wait for each message of the conversion VM,
// which draws a page between two.
var convertTimeout = 2 * time.Minute

// errConversion is the conversion VM breaking the contract or silent.
var errConversion = errors.New("conversion failed")

func runSafe(src, dst Port, s Send, report func(*filerelayv1.Report), results chan *filesv1.Result,
	destination func(outcome) *filerelayv1.Result, cancel func(outcome) *filerelayv1.Result) *filerelayv1.Result {
	c := &safeSend{conv: s.Convert, dst: dst, in: files.NewStream(s.Totals), out: files.NewConvertedStream(s.Totals),
		used: map[string]bool{}, report: report, last: time.Now()}
	var sum hash.Hash
	var left uint64
	var path []string
	converting := false
	for {
		select {
		case r := <-results:
			results <- r
			return destination(filerelayv1.Result_OUTCOME_DESTINATION_FAILED)
		default:
		}
		m, err := read(src, idleTimeout)
		if err != nil {
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_FAILED)
		}
		switch {
		case m.GetEntry() != nil:
			e := m.GetEntry()
			if path, err = c.in.Entry(e); err != nil {
				break
			}
			if e.GetKind() == filesv1.Entry_KIND_FOLDER {
				if err := c.folder(path); err != nil {
					return destination(filerelayv1.Result_OUTCOME_DESTINATION_FAILED)
				}
				break
			}
			report(&filerelayv1.Report{Body: &filerelayv1.Report_FileName{FileName: &filerelayv1.FileName{Path: path, Size: e.GetSize()}}})
			sum, left = sha256.New(), e.GetSize()
			// An empty file, or one larger than the VM keeps, is left out.
			converting = left > 0 && left <= files.MaxDocumentSize
			if converting {
				if err := c.send(&convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Document{Document: &convertvmv1.Document{Size: left}}}); err != nil {
					return c.fail(cancel)
				}
			} else {
				c.leftOut++
			}
		case m.GetData() != nil:
			if err = c.in.Data(m.GetData()); err != nil {
				break
			}
			chunk := m.GetData().GetChunk()
			sum.Write(chunk)
			left -= uint64(len(chunk))
			if converting {
				if err := c.send(&convertvmv1.HostMessage{Body: &convertvmv1.HostMessage_Data{Data: &convertvmv1.Data{Chunk: chunk}}}); err != nil {
					return c.fail(cancel)
				}
			}
		case m.GetDone() != nil:
			if err = c.in.Done(); err != nil {
				break
			}
			if err := c.out.Done(); err != nil {
				return c.fail(cancel)
			}
			if err := write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Done{Done: &filesv1.Done{}}}); err != nil {
				return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
			}
			c.progress(true)
			r := destination(filerelayv1.Result_OUTCOME_SENT)
			if r.GetOutcome() == filerelayv1.Result_OUTCOME_SENT {
				r.LeftOut = c.leftOut
			}
			return r
		case m.GetCancel() != nil:
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_CANCELED)
		default:
			err = errors.New("unexpected source message")
		}
		if err != nil {
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_FAILED)
		}
		if sum != nil && left == 0 {
			report(&filerelayv1.Report{Body: &filerelayv1.Report_FileHash{FileHash: &filerelayv1.FileHash{Sha256: sum.Sum(nil)}}})
			sum = nil
			if converting {
				converting = false
				if err := c.convert(path); errors.Is(err, errDestination) {
					return destination(filerelayv1.Result_OUTCOME_DESTINATION_FAILED)
				} else if err != nil {
					return c.fail(cancel)
				}
			}
		}
		c.progress(false)
	}
}

func result(o outcome, renamed uint32) *filerelayv1.Result {
	return &filerelayv1.Result{Outcome: o, Renamed: renamed}
}

// errDestination is a write to the destination that failed.
var errDestination = errors.New("destination failed")

// safeSend follows a send made safe: in, what the source sends; out, what
// the destination receives, made of the pages of the VM.
type safeSend struct {
	conv, dst Port
	in, out   *files.Stream
	// used are the paths given to the destination, so that two documents
	// never take the same name once converted (a.png and a.jpg both a.pdf).
	used    map[string]bool
	leftOut uint32
	report  func(*filerelayv1.Report)
	last    time.Time
}

func (c *safeSend) fail(cancel func(outcome) *filerelayv1.Result) *filerelayv1.Result {
	return cancel(filerelayv1.Result_OUTCOME_CONVERSION_FAILED)
}

func (c *safeSend) send(m *convertvmv1.HostMessage) error {
	_ = c.conv.SetWriteDeadline(time.Now().Add(frameTimeout))
	return frame.Write(c.conv, m, files.MaxFrame)
}

func (c *safeSend) receive() (*convertvmv1.VmMessage, error) {
	_ = c.conv.SetReadDeadline(time.Now().Add(convertTimeout))
	var m convertvmv1.VmMessage
	if err := frame.Read(c.conv, &m, files.MaxFrame, func() { _ = c.conv.SetReadDeadline(time.Now().Add(frameTimeout)) }); err != nil {
		return nil, fmt.Errorf("%w: %v", errConversion, err)
	}
	return &m, nil
}

func (c *safeSend) folder(path []string) error {
	e := &filesv1.Entry{Path: path, Kind: filesv1.Entry_KIND_FOLDER}
	if _, err := c.out.Entry(e); err != nil {
		return err
	}
	c.used[strings.Join(path, "/")] = true
	if err := write(c.dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Entry{Entry: e}}); err != nil {
		return errDestination
	}
	return nil
}

// convert reads what the VM made of the file of path, just sent to it:
// Failed leaves it out; Pages, then each page, go to the destination as a
// document of that many pages, every page and every byte checked first.
func (c *safeSend) convert(path []string) error {
	m, err := c.receive()
	if err != nil {
		return err
	}
	if m.GetFailed() != nil {
		c.leftOut++
		return nil
	}
	if m.GetPages() == nil {
		return fmt.Errorf("%w: expected pages", errConversion)
	}
	pages := m.GetPages().GetCount()
	e := &filesv1.Entry{Path: c.name(path), Kind: filesv1.Entry_KIND_PAGES, Size: uint64(pages)}
	if _, err := c.out.Entry(e); err != nil {
		return fmt.Errorf("%w: %v", errConversion, err)
	}
	c.used[strings.Join(e.Path, "/")] = true
	if err := write(c.dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Entry{Entry: e}}); err != nil {
		return errDestination
	}
	for range pages {
		m, err := c.receive()
		if err != nil {
			return err
		}
		p := m.GetPage()
		if p == nil {
			return fmt.Errorf("%w: expected a page", errConversion)
		}
		page := &filesv1.Page{Width: p.GetWidth(), Height: p.GetHeight()}
		if err := c.out.NextPage(page); err != nil {
			return fmt.Errorf("%w: %v", errConversion, err)
		}
		c.progress(true)
		if err := write(c.dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Page{Page: page}}); err != nil {
			return errDestination
		}
		for left := files.PageBytes(p.GetWidth(), p.GetHeight()); left > 0; {
			m, err := c.receive()
			if err != nil {
				return err
			}
			if m.GetPixels() == nil {
				return fmt.Errorf("%w: expected pixels", errConversion)
			}
			d := &filesv1.Data{Chunk: m.GetPixels().GetChunk()}
			if err := c.out.Data(d); err != nil {
				return fmt.Errorf("%w: %v", errConversion, err)
			}
			if err := write(c.dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Data{Data: d}}); err != nil {
				return errDestination
			}
			left -= uint64(len(d.Chunk))
			c.progress(false)
		}
	}
	return nil
}

// name is the path a document of path takes in the destination: its name,
// its extension replaced by .pdf, numbered when taken.
func (c *safeSend) name(path []string) []string {
	parent := path[:len(path)-1]
	name := files.ConvertedName(path[len(path)-1])
	for n := 2; ; n++ {
		candidate := append(append([]string{}, parent...), name)
		if !c.used[strings.Join(candidate, "/")] || n > 10000 {
			return candidate
		}
		base := strings.TrimSuffix(files.ConvertedName(path[len(path)-1]), ".pdf")
		suffix := " (" + strconv.Itoa(n) + ").pdf"
		name = files.ConvertedName(truncateName(base, files.MaxNameBytes-len(suffix)) + suffix)
	}
}

func truncateName(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// progress reports what the source sent and the page being converted, at
// most every progressEvery unless now.
func (c *safeSend) progress(now bool) {
	if t := time.Now(); now || t.Sub(c.last) >= progressEvery {
		c.last = t
		sent := c.in.Sent()
		page, pages := c.out.Page()
		c.report(&filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{
			Entries: sent.Files + sent.Folders, Bytes: sent.Size, Page: uint32(page), Pages: uint32(pages)}}})
	}
}
