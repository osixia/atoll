// Package filerelay passes one send between islets from the files port of
// the source guest to that of the destination (ARCHITECTURE.md 11.7).
//
// Both guests are untrusted. The relay checks the stream with the files
// package of the contracts, the same checks the destination runs, and
// cancels at the first difference; it never writes the stream anywhere else.
// It runs in its own confined process, started by osixia-atoll-agent for a single
// send (cmd/osixia-atoll-file-relay).
package filerelay

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	filesv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/files/v1"
)

// helloTimeout bounds the wait for each guest to open its port once told so
// on its guest agent channel, and to answer the announce; a variable for the tests.
var helloTimeout = 30 * time.Second

const (
	// frameTimeout bounds a frame once started, and a write.
	frameTimeout = 30 * time.Second
	// idleTimeout bounds the wait between two messages of the source, which
	// reads its own disk, and for the Result of the destination, which
	// writes its files to its disk.
	idleTimeout = 2 * time.Minute
	// progressEvery spaces the progress reports.
	progressEvery = 250 * time.Millisecond
)

// Port is the host end of the files port of a guest.
type Port interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// Send describes the send osixia-atoll-agent allowed.
type Send struct {
	OfferID    uint32
	SourceName string
	Totals     files.Totals
	// Convert, for a send made safe (ARCHITECTURE.md 11.7, « Rendre sûr »),
	// is the port of its conversion VM: each file of the source goes there,
	// never to the destination, which receives only the pages the VM drew
	// (safe.go).
	Convert Port
}

type outcome = filerelayv1.Result_Outcome

// Run passes the send and returns its result; report receives the
// progress, the name of each file before its contents and its SHA-256 once
// its last byte passed, for the journal of osixia-atoll-agent
// (ARCHITECTURE.md 11.7), never blocking for long.
func Run(src, dst Port, s Send, report func(*filerelayv1.Report)) *filerelayv1.Result {
	result := func(o outcome, renamed uint32) *filerelayv1.Result {
		return &filerelayv1.Result{Outcome: o, Renamed: renamed}
	}
	// Both guests open their port at the same time.
	srcHello := make(chan error, 1)
	go func() { srcHello <- hello(src) }()
	if err := hello(dst); err != nil {
		return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
	}
	if err := <-srcHello; err != nil {
		return result(filerelayv1.Result_OUTCOME_SOURCE_FAILED, 0)
	}

	if err := write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Incoming{Incoming: &filesv1.Incoming{
		SourceName: s.SourceName, ItemCount: s.Totals.Items, FileCount: s.Totals.Files,
		FolderCount: s.Totals.Folders, TotalSize: s.Totals.Size, Converted: s.Convert != nil}}}); err != nil {
		return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
	}
	answer, err := read(dst, helloTimeout)
	switch {
	case err != nil:
		return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
	case answer.GetRefuse() != nil:
		switch answer.GetRefuse().GetReason() {
		case filesv1.Refuse_REASON_NO_SPACE:
			return result(filerelayv1.Result_OUTCOME_NO_SPACE, 0)
		case filesv1.Refuse_REASON_BUSY:
			return result(filerelayv1.Result_OUTCOME_DESTINATION_BUSY, 0)
		}
		return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
	case answer.GetReady() == nil:
		return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
	}

	// From now on the destination may end at any time with its Result, such
	// as on a full disk: it is read while the stream is written to it.
	results := make(chan *filesv1.Result, 1)
	go func() {
		m, err := read(dst, 0)
		if err != nil || m.GetResult() == nil {
			results <- nil
			return
		}
		results <- m.GetResult()
	}()
	destination := func(src outcome) *filerelayv1.Result {
		r := waitResult(results, idleTimeout)
		if r == nil {
			return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
		}
		if r.GetComplete() {
			if src == filerelayv1.Result_OUTCOME_CONVERSION_FAILED {
				// Canceled: nothing kept, whatever the destination says.
				return result(src, 0)
			}
			return result(src, r.GetRenamed())
		}
		if src == filerelayv1.Result_OUTCOME_SENT {
			return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, r.GetRenamed())
		}
		return result(src, 0)
	}
	cancel := func(o outcome) *filerelayv1.Result {
		_ = write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Cancel{Cancel: &filesv1.Cancel{}}})
		destination(o)
		return result(o, 0)
	}

	if err := write(src, &filesv1.HostMessage{Message: &filesv1.HostMessage_Start{Start: &filesv1.Start{OfferId: s.OfferID}}}); err != nil {
		return cancel(filerelayv1.Result_OUTCOME_SOURCE_FAILED)
	}
	if s.Convert != nil {
		return runSafe(src, dst, s, report, results, destination, cancel)
	}
	stream := files.NewStream(s.Totals)
	last := time.Now()
	// sum hashes the file in passage, whose left bytes are still due: the
	// chunks it sees are those written to the destination, never kept.
	var sum hash.Hash
	var left uint64
	for {
		select {
		case r := <-results:
			// The destination ended before the stream did.
			results <- r
			return destination(filerelayv1.Result_OUTCOME_DESTINATION_FAILED)
		default:
		}
		m, err := read(src, idleTimeout)
		if err != nil {
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_FAILED)
		}
		var out *filesv1.HostMessage
		switch {
		case m.GetEntry() != nil:
			var path []string
			if path, err = stream.Entry(m.GetEntry()); err == nil {
				out = &filesv1.HostMessage{Message: &filesv1.HostMessage_Entry{Entry: m.GetEntry()}}
				if m.GetEntry().GetKind() == filesv1.Entry_KIND_FILE {
					report(&filerelayv1.Report{Body: &filerelayv1.Report_FileName{FileName: &filerelayv1.FileName{Path: path, Size: m.GetEntry().GetSize()}}})
					sum, left = sha256.New(), m.GetEntry().GetSize()
				}
			}
		case m.GetData() != nil:
			// The stream refuses a chunk beyond the file: sum is set.
			if err = stream.Data(m.GetData()); err == nil {
				out = &filesv1.HostMessage{Message: &filesv1.HostMessage_Data{Data: m.GetData()}}
				sum.Write(m.GetData().GetChunk())
				left -= uint64(len(m.GetData().GetChunk()))
			}
		case m.GetDone() != nil:
			if err = stream.Done(); err == nil {
				if err := write(dst, &filesv1.HostMessage{Message: &filesv1.HostMessage_Done{Done: &filesv1.Done{}}}); err != nil {
					return result(filerelayv1.Result_OUTCOME_DESTINATION_FAILED, 0)
				}
				report(progress(stream))
				return destination(filerelayv1.Result_OUTCOME_SENT)
			}
		case m.GetCancel() != nil:
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_CANCELED)
		default:
			err = errors.New("unexpected source message")
		}
		if err != nil {
			return cancel(filerelayv1.Result_OUTCOME_SOURCE_FAILED)
		}
		if err := write(dst, out); err != nil {
			return destination(filerelayv1.Result_OUTCOME_DESTINATION_FAILED)
		}
		if sum != nil && left == 0 {
			report(&filerelayv1.Report{Body: &filerelayv1.Report_FileHash{FileHash: &filerelayv1.FileHash{Sha256: sum.Sum(nil)}}})
			sum = nil
		}
		if now := time.Now(); now.Sub(last) >= progressEvery {
			last = now
			report(progress(stream))
		}
	}
}

func progress(s *files.Stream) *filerelayv1.Report {
	sent := s.Sent()
	return &filerelayv1.Report{Body: &filerelayv1.Report_Progress{Progress: &filerelayv1.Progress{Entries: sent.Files + sent.Folders, Bytes: sent.Size}}}
}

func waitResult(results <-chan *filesv1.Result, limit time.Duration) *filesv1.Result {
	select {
	case r := <-results:
		return r
	case <-time.After(limit):
		return nil
	}
}

// hello waits for the Hello of a guest and welcomes it.
func hello(p Port) error {
	_ = p.SetReadDeadline(time.Now().Add(helloTimeout))
	var m filesv1.GuestMessage
	if err := frame.Read(p, &m, files.MaxFrame, nil); err != nil {
		return err
	}
	if m.GetHello().GetProtocolVersion() != files.ProtocolVersion {
		return fmt.Errorf("unexpected hello")
	}
	return write(p, &filesv1.HostMessage{Message: &filesv1.HostMessage_Welcome{Welcome: &filesv1.Welcome{ProtocolVersion: files.ProtocolVersion}}})
}

// read reads one guest message within limit, or without limit when zero;
// a started frame has frameTimeout to end.
func read(p Port, limit time.Duration) (*filesv1.GuestMessage, error) {
	if limit > 0 {
		_ = p.SetReadDeadline(time.Now().Add(limit))
	} else {
		_ = p.SetReadDeadline(time.Time{})
	}
	var m filesv1.GuestMessage
	err := frame.Read(p, &m, files.MaxFrame, func() { _ = p.SetReadDeadline(time.Now().Add(frameTimeout)) })
	return &m, err
}

func write(p Port, m *filesv1.HostMessage) error {
	_ = p.SetWriteDeadline(time.Now().Add(frameTimeout))
	return frame.Write(p, m, files.MaxFrame)
}
