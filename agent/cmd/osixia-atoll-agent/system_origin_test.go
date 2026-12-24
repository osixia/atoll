package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/systemfetch/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/policy/authoritytest"
	"github.com/osixia/atoll/contracts/systemfetch"
)

func testMirror(t *testing.T, address string) policy.UpdateSource {
	t.Helper()
	return policy.UpdateSource{URL: address, Authority: policy.AuthorityPEM(authoritytest.Root(t, time.Now(), nil))}
}

func TestChosenSystemOrigin(t *testing.T) {
	installed := filepath.Join(t.TempDir(), "system.url")
	if err := os.WriteFile(installed, []byte("https://updates.example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	publication := []byte("publication")
	o, err := chosenSystemOrigin(installed, policy.UpdateSource{}, publication)
	if err != nil || o.base.String() != "https://updates.example.org" || !bytes.Equal(o.authorities, publication) {
		t.Fatal(o, err)
	}
	mirror := testMirror(t, "https://miroir.example.org/atoll")
	o, err = chosenSystemOrigin(installed, mirror, publication)
	if err != nil || o.base.String() != mirror.URL || !bytes.Equal(o.authorities, mirror.Certificate()) {
		t.Fatal(o, err)
	}
	mirror.URL = "http://miroir.example.org"
	if _, err = chosenSystemOrigin(installed, mirror, publication); err == nil {
		t.Fatal("fell back from an invalid source")
	}
}

// mirrorSource reads files through the protocol of the downloader, which
// closes the connection at the first name it does not have.
func mirrorSource(t *testing.T, mirror policy.UpdateSource, files map[string][]byte) systemSource {
	t.Helper()
	agent, worker := net.Pipe()
	t.Cleanup(func() { agent.Close(); worker.Close() })
	go func() {
		defer worker.Close()
		var trust pb.Trust
		if frame.Read(worker, &trust, systemfetch.TrustSize, nil) != nil || trust.Base != mirror.URL || !bytes.Equal(trust.Authorities, mirror.Certificate()) {
			return
		}
		for {
			var r pb.Request
			if frame.Read(worker, &r, systemfetch.RequestSize, nil) != nil {
				return
			}
			data := files[strings.TrimPrefix(r.Url, mirror.URL+"/")]
			if len(data) == 0 || frame.Write(worker, &pb.Reply{Data: data}, systemfetch.ReplySize) != nil || frame.Write(worker, &pb.Reply{End: true}, systemfetch.ReplySize) != nil {
				return
			}
		}
	}()
	o, err := chosenSystemOrigin("", mirror, nil)
	if err != nil {
		t.Fatal(err)
	}
	get, done, err := o.over(t.Context(), agent, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(done)
	return func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
		f, _, err := get(ctx, name, limit, 0)
		return f, err
	}
}

// Whatever the mirror, only what the key of the installed system signed, and
// newer than it, is taken.
func TestMirrorProvesNothing(t *testing.T) {
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	const ref = "osixia-atoll/forky/x86_64"
	manifest := func(version string) []byte {
		m := installmedia.Manifest{Version: version, OS: "osixia-atoll", Ref: ref, Commit: strings.Repeat("c", 64), UKIs: map[string]installmedia.UKI{}}
		for _, s := range []string{"a", "b"} {
			m.UKIs[s] = installmedia.UKI{Name: installmedia.UKIName(version, s), SHA256: strings.Repeat(s, 64)}
		}
		doc, err := m.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	p := systemUpdatePolicy{trusted: public, authorizedRef: ref, currentVersion: "2026.12.2"}
	mirror := testMirror(t, "https://miroir.example.org/atoll")
	newer, same, older := manifest("2026.12.3"), manifest("2026.12.2"), manifest("2026.12.1")
	changed := bytes.Replace(newer, []byte("cccc"), []byte("dddd"), 1)
	failed := errors.New("any")
	for name, c := range map[string]struct {
		doc, sig []byte
		want     error
	}{
		"newer":       {newer, ed25519.Sign(key, newer), nil},
		"same":        {same, ed25519.Sign(key, same), errSystemCurrent},
		"older":       {older, ed25519.Sign(key, older), errSystemOlder},
		"signed anew": {newer, ed25519.Sign(other, newer), failed},
		"changed":     {changed, ed25519.Sign(key, newer), failed},
		"not signed":  {newer, nil, failed},
		"unreachable": {nil, nil, failed},
	} {
		src := mirrorSource(t, mirror, map[string][]byte{"uki/manifest.json": c.doc, "uki/manifest.sig": c.sig})
		m, err := p.checkSource(t.Context(), src)
		switch {
		case c.want == nil && (err != nil || m.Version != "2026.12.3"):
			t.Errorf("%s: %v %v", name, m, err)
		case c.want == failed && (err == nil || m.Version != ""):
			t.Errorf("%s: taken", name)
		case c.want != nil && c.want != failed && !errors.Is(err, c.want):
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The source removed or replaced stops what reads from it, even stalled;
// what is read whole goes on, and so does a key.
func TestSystemSourceChanged(t *testing.T) {
	one, two := testMirror(t, "https://un.example.org"), testMirror(t, "https://deux.example.org")
	for name, c := range map[string]struct {
		from, to policy.UpdateSource
		stops    bool
	}{
		"same": {one, one, false}, "replaced": {one, two, true}, "removed": {one, policy.UpdateSource{}, true}, "given": {policy.UpdateSource{}, one, true},
	} {
		t.Run(name, func(t *testing.T) {
			var ops systemOperations
			ops.sourceChanged(c.to)
			ctx, end, _ := ops.begin(t.Context(), time.Minute, true)
			defer end()
			if ops.sourceChanged(c.to); ctx.Err() != nil || ops.leaves(c.to) {
				t.Fatal("stopped without a source")
			}
			ops.readFrom(&c.from)
			agent, worker := net.Pipe()
			defer worker.Close()
			go io.Copy(io.Discard, worker)
			o, err := chosenSystemOrigin("", one, nil)
			if err != nil {
				t.Fatal(err)
			}
			get, done, err := o.over(ctx, agent, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			in, _, err := get(ctx, "repo/file", 10, 0)
			if err != nil {
				t.Fatal(err)
			}
			read := make(chan error, 1)
			go func() { _, err := in.Read(make([]byte, 1)); read <- err }()
			if ops.leaves(c.to) != c.stops {
				t.Fatal("leaves", !c.stops)
			}
			ops.sourceChanged(c.to)
			if !c.stops {
				if ctx.Err() != nil {
					t.Fatal("stopped")
				}
				return
			}
			select {
			case err := <-read:
				if err == nil {
					t.Fatal("read on")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still waits for the former source")
			}
		})
	}
	var ops systemOperations
	ctx, end, _ := ops.begin(t.Context(), time.Minute, true)
	ops.readFrom(&one)
	ops.readFrom(nil)
	if ops.sourceChanged(two); ctx.Err() != nil {
		t.Fatal("stopped once all is read")
	}
	ops.readFrom(&one)
	end()
	if ops.leaves(two) {
		t.Fatal("source kept after the operation")
	}
}
