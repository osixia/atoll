package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	sf "github.com/osixia/atoll/contracts/systemfetch"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func systemPipe(t *testing.T, transport roundTripFunc) net.Conn {
	t.Helper()
	local, remote := net.Pipe()
	if err := local.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSystem(t.Context(), remote, &http.Client{Transport: transport})
	}()
	t.Cleanup(func() {
		local.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("download worker did not exit")
		}
	})
	return local
}

func TestSystemDownloadSession(t *testing.T) {
	base, err := sf.Base("https://example.org/system/")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"uki/manifest.json": "manifest", "uki/manifest.sig": "signature", "repo/file": strings.Repeat("1234", sf.Chunk)}
	client := systemPipe(t, func(r *http.Request) (*http.Response, error) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/system/")]
		if !ok || r.Method != "GET" || r.Host != "example.org" || r.URL.Scheme != "https" || r.Header.Get("Authorization") != "" {
			return nil, sf.ErrInvalid
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data)), ContentLength: int64(len(data))}, nil
	})
	for name, want := range files {
		in, err := sf.Get(client, base, name, int64(len(want)))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(in)
		in.Close()
		if err != nil || !bytes.Equal(b, []byte(want)) {
			t.Fatalf("%s: %v, %d bytes", name, err, len(b))
		}
	}
}

func TestSystemDownloadRejectsInvalidContent(t *testing.T) {
	base, _ := sf.Base("https://example.org")
	for _, bad := range []string{"", "too large"} {
		client := systemPipe(t, func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(bad)), ContentLength: -1}, nil
		})
		in, err := sf.Get(client, base, "uki/manifest.sig", 4)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadAll(in); err == nil {
			t.Fatal("invalid content accepted")
		}
	}
}

func TestSystemDownloadStopsOnDisconnect(t *testing.T) {
	base, _ := sf.Base("https://example.org")
	started := make(chan struct{})
	canceled := make(chan struct{})
	conn := systemPipe(t, func(r *http.Request) (*http.Response, error) {
		close(started)
		<-r.Context().Done()
		close(canceled)
		return nil, context.Canceled
	})
	if _, err := sf.Get(conn, base, "uki/manifest.json", 4096); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("not started")
	}
	conn.Close()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("request not canceled")
	}
}
