package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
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

func TestSystemDownloadRange(t *testing.T) {
	base, _ := sf.Base("https://example.org")
	for _, tc := range []struct {
		name       string
		status     int
		span, body string
		offset     int64
	}{
		{"resume", 206, "bytes 3-5/6", "def", 3},
		{"ignored", 200, "", "abcdef", 0},
		{"wrong start", 206, "bytes 2-4/5", "def", -1},
		{"wrong end", 206, "bytes 3-4/6", "de", -1},
		{"too large", 206, "bytes 3-6/7", "defg", -1},
		{"short", 206, "bytes 3-5/6", "de", -1},
		{"unsolicited range", 200, "bytes 3-5/6", "def", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := systemPipe(t, func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Range") != "bytes=3-" || req.Header.Get("Accept-Encoding") != "identity" {
					return nil, sf.ErrInvalid
				}
				h := make(http.Header)
				if tc.span != "" {
					h.Set("Content-Range", tc.span)
				}
				return &http.Response{StatusCode: tc.status, Header: h, ContentLength: -1, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			in, start, err := sf.GetFrom(client, base, "repo/object", 6, 3)
			var got []byte
			if err == nil {
				got, err = io.ReadAll(in)
				in.Close()
			}
			if tc.offset < 0 {
				if err == nil {
					t.Fatal("invalid range accepted")
				}
			} else if err != nil || start != tc.offset || string(got) != tc.body {
				t.Fatal(start, string(got), err)
			}
		})
	}
}

func TestSystemDownloadRejectedOffset(t *testing.T) {
	base, _ := sf.Base("https://example.org")
	client := systemPipe(t, func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Range") != "" {
			return &http.Response{StatusCode: 416, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 200, ContentLength: 3, Body: io.NopCloser(strings.NewReader("abc"))}, nil
	})
	in, start, err := sf.GetFrom(client, base, "uki/boot", 32, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if b, err := io.ReadAll(in); err != nil || start != 0 || string(b) != "abc" {
		t.Fatal(start, string(b), err)
	}
}

func TestSystemTrustChannel(t *testing.T) {
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	const base = "https://updates.example.org/releases"
	for _, input := range [][]byte{nil, []byte("invalid"), der} {
		if err := sf.SendTrust(&wire, base, input); err != nil {
			t.Fatal(err)
		}
		client, err := systemClient(&wire)
		if !bytes.Equal(input, der) {
			if err == nil {
				t.Fatal("invalid trust accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		transport := client.Transport.(publicationTransport).RoundTripper.(*http.Transport)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		want := x509.NewCertPool()
		want.AddCert(cert)
		if transport.TLSClientConfig.InsecureSkipVerify || !want.Equal(transport.TLSClientConfig.RootCAs) {
			t.Fatal("unexpected HTTPS authority")
		}
		if _, err := client.Get("https://other.example.org/"); !errors.Is(err, sf.ErrInvalid) {
			t.Fatal("unexpected origin", err)
		}
		if client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
			t.Fatal("redirect allowed")
		}
	}
}
