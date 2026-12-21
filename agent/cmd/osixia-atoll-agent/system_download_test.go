package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/systemfetch"
)

func TestSystemDownloadScope(t *testing.T) {
	prepare := &agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE}
	if pace := newSystemDownloadPace(prepare, policy.Computer{}); pace == nil || pace.rate != 2<<20 {
		t.Fatalf("default: %+v", pace)
	}
	for _, req := range []*agentv1.Request{
		{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE, UsbFile: &agentv1.UsbFile{}},
		{Action: agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY},
		{Action: agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE},
	} {
		if newSystemDownloadPace(req, policy.Computer{}) != nil {
			t.Errorf("unexpected rate limit: %v", req)
		}
	}
	off := policy.Computer{UpdateDownloadMiB: &policy.Setting[int]{Value: 0, Imposed: true}}
	if newSystemDownloadPace(prepare, off) != nil {
		t.Fatal("zero must leave the transfer unlimited")
	}
}

func TestSystemDownloadPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const chunk = systemfetch.Chunk
		c := policy.Computer{UpdateDownloadMiB: &policy.Setting[int]{Value: 1}}
		pace := newSystemDownloadPace(&agentv1.Request{Action: agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE}, c)
		read := func(offset, start int64) {
			t.Helper()
			// A connection can change between objects. A server may
			// acknowledge the range or restart the complete file.
			get := pace.wrap(func(_ context.Context, _ string, limit, from int64) (io.ReadCloser, int64, error) {
				if from != offset || limit != 2*chunk {
					t.Fatal("range changed")
				}
				return io.NopCloser(bytes.NewReader(make([]byte, limit-start))), start, nil
			})
			in, actual, err := get(t.Context(), "object", 2*chunk, offset)
			if err != nil || actual != start {
				t.Fatalf("range: %d, %v", actual, err)
			}
			defer in.Close()
			if n, err := io.Copy(io.Discard, in); err != nil || n != 2*chunk-start {
				t.Fatalf("read: %d, %v", n, err)
			}
		}
		began := time.Now()
		read(chunk, chunk)
		time.Sleep(25 * time.Millisecond)
		read(chunk, 0)
		if elapsed := time.Since(began); elapsed != 375*time.Millisecond {
			t.Fatalf("expected a single clock for 384 KiB, took %v", elapsed)
		}
		time.Sleep(time.Minute)
		began = time.Now()
		read(0, 0)
		if elapsed := time.Since(began); elapsed != 250*time.Millisecond {
			t.Fatalf("idle time credited: %v", elapsed)
		}
	})
}

func TestSystemDownloadPaceCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pace := &systemDownloadPace{rate: 1 << 20}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		r := pacedSystemReader{io.NopCloser(bytes.NewReader(make([]byte, systemfetch.Chunk))), ctx, pace}
		done := make(chan error, 1)
		began := time.Now()
		go func() {
			_, err := r.Read(make([]byte, systemfetch.Chunk))
			done <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) || time.Since(began) != 0 {
			t.Fatalf("cancellation delayed: %v, %v", err, time.Since(began))
		}
	})
}

func TestSystemDownloadResumesOnlyMissingBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 128 << 10
		data := bytes.Repeat([]byte{42}, size)
		want := fmt.Sprintf("%x", sha256.Sum256(data))
		dir := t.TempDir()
		r := &systemResume{root: filepath.Join(t.TempDir(), "cache"), valid: func() bool { return true }}
		if err := r.start([]byte("release")); err != nil {
			t.Fatal(err)
		}
		calls := 0
		get := func(_ context.Context, _ string, limit, offset int64) (io.ReadCloser, int64, error) {
			calls++
			if calls > 2 || limit != size || offset != int64(calls-1)*32<<10 {
				t.Fatalf("unexpected request %d, offset %d", calls, offset)
			}
			return io.NopCloser(bytes.NewReader(data[offset:])), offset, nil
		}
		// Interrupt the wait for the second 32 KiB block.
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		r.get = (&systemDownloadPace{rate: 1 << 20}).wrap(get)
		if err := r.transfer(ctx, dir, "image", size, want); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("partial transfer: %v", err)
		}
		r.get = (&systemDownloadPace{rate: 1 << 20}).wrap(get)
		began := time.Now()
		if err := r.transfer(t.Context(), dir, "image", size, want); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(began); elapsed != 3*time.Second/32 {
			t.Fatalf("expected 96 KiB at 1 MiB/s: %v", elapsed)
		}
		if err := os.Remove(filepath.Join(dir, "image")); err != nil {
			t.Fatal(err)
		}
		began = time.Now()
		if err := r.transfer(t.Context(), dir, "image", size, want); err != nil || time.Since(began) != 0 || calls != 2 {
			t.Fatalf("cache hit: %v, %d requests, %v", err, calls, time.Since(began))
		}
	})
}
