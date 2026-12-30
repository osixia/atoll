package builder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/sysimage"
)

func TestCheckURL(t *testing.T) {
	if u, err := CheckURL("  https://software.download.prss.microsoft.com/dbazure/Win11_25H2_French_x64.iso?t=abc&e=1  "); err != nil || u.Host != "software.download.prss.microsoft.com" {
		t.Fatal(u, err)
	}
	for _, raw := range []string{"", "cdimage.debian.org/debian.iso", "http://cdimage.debian.org/debian.iso", "ftp://example.org/a.iso",
		"https://user:pass@example.org/a.iso", "https:///a.iso", "https://example.org/" + strings.Repeat("a", maxURL)} {
		if _, err := CheckURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestDownloadName(t *testing.T) {
	for raw, want := range map[string]string{
		"https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.1.0-amd64-netinst.iso": "debian-13.1.0-amd64-netinst.iso",
		"https://example.org/Win11_25H2_French_x64.ISO?t=1":                                         "Win11_25H2_French_x64.ISO",
		"https://example.org/get?id=3":                                                              "get.iso",
		"https://example.org/":                                                                      "installation.iso",
		"https://example.org/..%2F..%2Fetc%2Fpasswd":                                                "passwd.iso",
		"https://example.org/une%20image%20%C3%A9t%C3%A9.iso":                                       "une-image--t-.iso",
	} {
		u, _ := url.Parse(raw)
		if got := downloadName(u); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

// A file is published under its name, never over another.
func TestPublish(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "debian.iso"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	part := filepath.Join(dir, ".download-1.part")
	if err := os.WriteFile(part, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := publish(part, dir, "debian.iso")
	if err != nil || filepath.Base(got) != "debian-2.iso" {
		t.Fatal(got, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "debian.iso")); string(b) != "kept" {
		t.Fatal("overwritten")
	}
}

// buffer is a file being written.
type buffer struct{ b []byte }

func (d *buffer) WriteAt(p []byte, off int64) (int, error) {
	if end := int(off) + len(p); end > len(d.b) {
		d.b = append(d.b, make([]byte, end-len(d.b))...)
	}
	return copy(d.b[off:], p), nil
}

func get(t *testing.T, server *httptest.Server, path string, limit uint64) (uint64, []byte, error) {
	t.Helper()
	firstPause = time.Millisecond
	u, _ := url.Parse(server.URL + path)
	c := server.Client()
	c.CheckRedirect = client().CheckRedirect
	out := &buffer{}
	size, err := download(context.Background(), c, u, limit, out, func(p DownloadProgress) error {
		if p.Received > limit || p.Total > limit {
			t.Errorf("progress beyond the limit: %v", p)
		}
		return nil
	})
	return size, out.b, err
}

// A file, resumed where the connection was cut, and only where the server
// says it starts again.
func TestDownload(t *testing.T) {
	file := bytes.Repeat([]byte("atoll-"), 300_000)
	var cuts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/file.iso":
			w.Header().Set("ETag", `"v1"`)
			from := 0
			if v := r.Header.Get("Range"); v != "" {
				if r.Header.Get("If-Range") != `"v1"` {
					t.Errorf("If-Range: %q", r.Header.Get("If-Range"))
				}
				fmt.Sscanf(v, "bytes=%d-", &from)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(file)-1, len(file)))
				w.Header().Set("Content-Length", strconv.Itoa(len(file)-from))
				w.WriteHeader(http.StatusPartialContent)
			} else {
				w.Header().Set("Content-Length", strconv.Itoa(len(file)))
			}
			// Twice, the connection stops in the middle.
			end := len(file)
			if cuts.Add(1) <= 2 {
				end = from + (len(file)-from)/3
			}
			_, _ = w.Write(file[from:end])
			if end < len(file) {
				panic(http.ErrAbortHandler)
			}
		case "/page":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html></html>"))
		case "/gone":
			http.NotFound(w, r)
		case "/elsewhere":
			http.Redirect(w, r, "http://example.org/file.iso", http.StatusFound)
		case "/wrong-resume":
			// Always from the start, as 206: never trusted.
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-9/%d", len(file)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(file[:10])
		}
	}))
	defer server.Close()

	size, got, err := get(t, server, "/file.iso", 1<<30)
	if err != nil || size != uint64(len(file)) || !bytes.Equal(got, file) {
		t.Fatalf("file: %v, %d bytes", err, len(got))
	}
	for path, want := range map[string]string{"/page": "une page", "/gone": "n’existe pas", "/elsewhere": "https://", "/wrong-resume": "coupée"} {
		if _, _, err := get(t, server, path, 1<<30); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	cuts.Store(0)
	if _, _, err := get(t, server, "/file.iso", 1000); !errors.Is(err, errTooBig) {
		t.Errorf("limit: %v", err)
	}
}

// The certificate of the server is checked: one of no known authority stops
// at once.
func TestCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()
	u, _ := url.Parse(server.URL + "/file.iso")
	_, err := download(context.Background(), client(), u, 1<<30, &buffer{}, func(DownloadProgress) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "identité") {
		t.Fatal(err)
	}
}

func TestContentRange(t *testing.T) {
	for v, want := range map[string][3]uint64{"bytes 10-19/20": {10, 20, 1}, "bytes 0-0/*": {0, 0, 1}, "bytes 10-19/15": {0, 0, 0}, "bytes 19-10/40": {0, 0, 0}, "10-19/20": {0, 0, 0}, "bytes x-1/2": {0, 0, 0}} {
		from, size, ok := contentRange(v)
		if ok != (want[2] == 1) || ok && (from != want[0] || size != want[1]) {
			t.Errorf("%q: %d %d %v", v, from, size, ok)
		}
	}
}

// What the browser VM writes after the file is bounded before it is used.
func TestParseHeader(t *testing.T) {
	pad := func(s string) []byte { return append([]byte(s), make([]byte, headerSize-len(s))...) }
	size, name, err := parseHeader(pad("osixia-atoll-file 1\nsize=1234\nname=Win11_25H2_French_x64.iso-\n"))
	if err != nil || size != 1234 || fileName(name) != "Win11_25H2_French_x64.iso" {
		t.Fatal(size, name, err)
	}
	if size, _, err := parseHeader(make([]byte, headerSize)); size != 0 || err != nil {
		t.Fatal("no header", size, err)
	}
	if _, _, err := parseHeader(pad("osixia-atoll-file 1\nerror=too-big\n")); !errors.Is(err, errBrowserTooBig) {
		t.Fatal(err)
	}
	for _, h := range []string{"other 1\nsize=1\n", "osixia-atoll-file 1\n", "osixia-atoll-file 1\nsize=0\n", "osixia-atoll-file 1\nsize=-1\n",
		fmt.Sprintf("osixia-atoll-file 1\nsize=%d\n", uint64(downloadLimit)+1), "osixia-atoll-file 1\nsize=1\nsize=2\n",
		"osixia-atoll-file 1\nsize=1\npath=/etc/passwd\n", "osixia-atoll-file 1\nsize=1\nname=" + strings.Repeat("a", 300) + "\n"} {
		if _, _, err := parseHeader(pad(h)); err == nil {
			t.Errorf("accepted %q", h)
		}
	}
}

func TestBrowserVars(t *testing.T) {
	v, err := browserVars("7", map[string]string{"profile": "creation", "start_url": "https://www.microsoft.com/software-download/windows11"})
	if err != nil || len(v) != varsEntry || !bytes.HasPrefix(v, []byte("7\nprofile=creation\nstart_url=https://www.microsoft.com/software-download/windows11\n\n")) {
		t.Fatal(string(v[:120]), err)
	}
	if _, err := browserVars("7", map[string]string{"profile": "creation", "start_url": "https://a/\nprofile=internet"}); err == nil {
		t.Fatal("new line accepted")
	}
	if _, err := browserVars("7", map[string]string{"start_url": "https://a/" + strings.Repeat("a", varsEntry)}); err == nil {
		t.Fatal("too long")
	}
}

// The browser VM has its disks, the network of the agent and a screen, and
// nothing else.
func TestBrowserArguments(t *testing.T) {
	args := browserArguments(browserFiles{"/k", "/i", "/s,ys"}, "/d", "/f", "/v", "/run/spice.sock", "/c", "at-env3")
	for _, want := range []string{"tap,model=virtio-net-pci,ifname=at-env3,script=no,downscript=no", "virtio-blk-pci,drive=file,serial=osixia-atoll-file",
		"if=none,id=system,format=raw,readonly=on,file=/s,,ys", "virtio-blk-pci,drive=system,serial=atoll-system",
		"virtio-blk-pci,drive=downloads,serial=osixia-atoll-scratch", "/k", "/i", sysimage.KernelArgs, "none"} {
		if !slices.Contains(args, want) {
			t.Errorf("missing %q", want)
		}
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "disable-copy-paste=on") || strings.Contains(joined, "user,") || strings.Contains(joined, "usb") || strings.Contains(joined, "audio") {
		t.Fatal(joined)
	}
}

// The browser starts only from the image as built.
func TestCheckBrowser(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := checkBrowser(dir); err == nil {
		t.Fatal("no image accepted")
	}
	write("vmlinuz", "kernel")
	write("initramfs.cpio", "initramfs")
	write(sysimage.Manifest, fmt.Sprintf("%x  vmlinuz\n%x  initramfs.cpio\n", sha256.Sum256([]byte("kernel")), sha256.Sum256([]byte("initramfs"))))
	if _, err := checkBrowser(dir); err == nil {
		t.Fatal("an image without its disk accepted")
	}
	write("system.erofs", "system")
	if f, err := checkBrowser(dir); err != nil || f.system != filepath.Join(dir, "system.erofs") {
		t.Fatal(f, err)
	}
	write("initramfs.cpio", "another")
	if _, err := checkBrowser(dir); err == nil {
		t.Fatal("an altered image accepted")
	}
}
