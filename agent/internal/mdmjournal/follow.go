package mdmjournal

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"os/exec"
	"syscall"
	"time"
)

const noFollow = syscall.O_NOFOLLOW

// Bounds of the follow: maxEntryBytes an entry read, longer ones skipped;
// FlushDelay the most a record waits in memory before the queue is
// written, the queue written only after a change.
const (
	maxEntryBytes = 64 << 10
	FlushDelay    = 10 * time.Second
)

// Journalctl is the program that reads journald.
var Journalctl = "/usr/bin/journalctl"

// Follow reads journald from the cursor of q (from its end without one),
// one journalctl that waits for the entries rather than asking again, and
// keeps in q what Select takes, until ctx ends; then writes q. A
// journalctl that stops is started again after a pause, from the cursor.
func Follow(ctx context.Context, q *Queue, agentExe string) {
	pause := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		if err := follow(ctx, q, agentExe); err != nil && ctx.Err() == nil {
			log.Printf("secure journal: copy for the MDM: %v; again in %v", err, pause)
		}
		if err := q.Flush(); err != nil {
			log.Printf("secure journal: copy for the MDM not written: %v", err)
		}
		if time.Since(start) > time.Minute {
			pause = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		pause = min(2*pause, time.Minute)
	}
}

func follow(ctx context.Context, q *Queue, agentExe string) error {
	args := []string{"--follow", "--output=json", "--no-pager", "--quiet"}
	if c := q.Cursor(); c != "" {
		args = append(args, "--after-cursor="+c)
	} else {
		args = append(args, "--lines=0")
	}
	cmd := exec.CommandContext(ctx, Journalctl, append(args, Matches()...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	read := readEntries(ctx, out, q, agentExe)
	_ = out.Close()
	waitErr := cmd.Wait()
	if read != nil {
		return read
	}
	if ctx.Err() == nil && waitErr == nil {
		return errors.New("journalctl ended")
	}
	return waitErr
}

// readEntries keeps the entries of r in q, the queue written FlushDelay
// after the first change at most, no timer while nothing changes.
func readEntries(ctx context.Context, r io.Reader, q *Queue, agentExe string) error {
	lines := make(chan []byte)
	done := make(chan error, 1)
	go func() {
		reader := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := readLine(reader)
			if err != nil {
				done <- err
				close(lines)
				return
			}
			if line == nil {
				continue
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				done <- nil
				close(lines)
				return
			}
		}
	}()
	var flush <-chan time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				err := <-done
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			// An entry left out does not move the cursor, nor writes the
			// queue: after a stop, those read again are left out again.
			record, cursor, kept := Select(line, agentExe)
			if !kept {
				continue
			}
			q.Read(&record, cursor)
			if flush == nil {
				timer = time.NewTimer(FlushDelay)
				flush = timer.C
			}
		case <-flush:
			flush, timer = nil, nil
			if err := q.Flush(); err != nil {
				log.Printf("secure journal: copy for the MDM not written: %v", err)
			}
		case <-ctx.Done():
			return nil
		}
	}
}

// readLine gives one line of r without its end; nil for one longer than
// maxEntryBytes, skipped whole.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	tooLong := false
	for {
		part, err := r.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(part) > maxEntryBytes {
				tooLong, line = true, nil
			} else {
				line = append(line, part...)
			}
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return nil, err
	}
	if tooLong {
		return nil, nil
	}
	return line[:len(line)-1], nil
}
