package fetch

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// Program is osixia-atoll-fetch, next to osixia-atoll-ui or in its path.
const Program = "osixia-atoll-fetch"

// ErrReason is a failed download as osixia-atoll-ui tells it, one of the Reason
// values; any other word from osixia-atoll-fetch is ReasonNetwork.
type ErrReason string

func (e ErrReason) Error() string { return "fetch: " + string(e) }

// program finds osixia-atoll-fetch next to the running program first.
func program() (string, error) {
	if self, err := os.Executable(); err == nil {
		path := filepath.Join(filepath.Dir(self), Program)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return exec.LookPath(Program)
}

// Download downloads the file of r into path, resuming what it holds, by
// osixia-atoll-fetch: path is opened here and given to it, the only file it
// writes. report receives where it is, as osixia-atoll-fetch says, bounded; its
// words are never trusted beyond that, and the file never: the import
// checks it. On success the file has the size of r.
func Download(ctx context.Context, path string, r Request, report func(Report)) error {
	if err := r.Validate(); err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	request, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(request) > MaxRequest {
		return errors.New("fetch: request too large")
	}
	exe, err := program()
	if err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	out, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Env, cmd.Dir = []string{}, "/"
	cmd.Stdin = bytes.NewReader(request)
	cmd.ExtraFiles = []*os.File{out}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	var stderr bounded
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("fetch: %w", err)
	}
	total := r.Total()
	var last Report
	lines := bufio.NewReaderSize(io.LimitReader(stdout, 64<<20), MaxLine+1)
	for {
		line, err := lines.ReadSlice('\n')
		if err != nil {
			// A line too long, or the end: what is left is not read.
			_, _ = io.Copy(io.Discard, stdout)
			break
		}
		var rep Report
		decoder := json.NewDecoder(bytes.NewReader(line))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&rep) != nil || (rep.Reason == "" && rep.Total != total) || rep.Done < 0 || rep.Done > total {
			continue
		}
		switch rep.Phase {
		case PhaseChecking, PhaseDownloading, PhaseDone, "":
		default:
			continue
		}
		last = rep
		if rep.Reason == "" && report != nil {
			report(rep)
		}
	}
	waitErr := cmd.Wait()
	if stderr.Len() > 0 {
		log.Printf("fetch: %q", stderr.Bytes())
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if waitErr != nil || last.Phase != PhaseDone {
		switch last.Reason {
		case ReasonPrivate, ReasonIdentity, ReasonRefused, ReasonWrite, ReasonInvalid, ReasonTimedOut:
			return ErrReason(last.Reason)
		}
		return ErrReason(ReasonNetwork)
	}
	info, err := out.Stat()
	if err != nil {
		return err
	}
	if r.Index == nil && info.Size() != total {
		return ErrReason(ReasonRefused)
	}
	return nil
}

// bounded keeps the start of the error output of osixia-atoll-fetch.
type bounded struct{ bytes.Buffer }

func (b *bounded) Write(p []byte) (int, error) {
	if left := 4096 - b.Len(); left > 0 {
		b.Buffer.Write(p[:min(left, len(p))])
	}
	return len(p), nil
}
