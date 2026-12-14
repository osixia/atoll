package builder

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The installation file of an islet, from its address (ARCHITECTURE.md
// 12.8). Away from Atoll, this tool downloads it itself, as any program of
// the computer would. On an Atoll station, this computer reads nothing of
// the network: the page opens in the browser VM of creation (browser.go),
// which gives back the file it downloaded. Either way, the file is trusted
// no more than one chosen by the person.

const (
	downloadsDir = "downloads"
	// downloadLimit bounds a file: an installation of Windows is about 7 Go.
	downloadLimit = 16 << 30
	// maxURL bounds the address; the links of Microsoft carry a long
	// signature.
	maxURL = 4096
	// spare is the room left on this computer besides the file.
	spare = 512 << 20
	// attempts without going further before the download stops.
	attempts     = 8
	maxPause     = 30 * time.Second
	maxRedirects = 10
)

// firstPause is the first wait between attempts.
var firstPause = time.Second

var (
	ErrCanceled = errors.New("Téléchargement annulé.")
	errBadURL   = errors.New("Collez l’adresse complète du fichier, qui commence par https://.")
	errInsecure = errors.New("Seules les adresses sécurisées, qui commencent par https://, sont acceptées, y compris quand le site renvoie ailleurs.")
	errTooBig   = errors.New("Ce fichier est trop gros pour un fichier d’installation (plus de 16 Go).")
	errCut      = errors.New("La connexion a été coupée trop de fois. Réessayez.")
)

// DownloadProgress is what was received of total bytes, 0 while unknown.
type DownloadProgress struct {
	Received uint64 `json:"received"`
	Total    uint64 `json:"total"`
}

// CheckURL keeps an https address with a server and without an account.
func CheckURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURL {
		return nil, errBadURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return nil, errBadURL
	}
	return u, nil
}

// fileName is the name of a downloaded file on this computer: plain
// characters only, ending in .iso.
func fileName(base string) string {
	var b strings.Builder
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '+':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	name := strings.Trim(b.String(), ".-")
	if len(name) > 96 {
		name = name[:96]
	}
	if name == "" {
		name = "installation"
	}
	if !strings.EqualFold(filepath.Ext(name), ".iso") {
		name += ".iso"
	}
	return name
}

// downloadName is the name of the file of u: the last part of its path.
func downloadName(u *url.URL) string { return fileName(path.Base(u.Path)) }

// downloads makes the folder of the downloaded files, and a part file there.
func (s *Store) partFile() (*os.File, string, error) {
	folder := filepath.Join(s.Dir, downloadsDir)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, "", err
	}
	part, err := os.CreateTemp(folder, ".download-*.part")
	return part, folder, err
}

// Download fetches the file at raw in the downloads folder of the store, and
// returns its path; away from Atoll only. Cancelling ctx stops it and leaves
// nothing.
func (s *Store) Download(ctx context.Context, raw string, progress func(DownloadProgress)) (string, error) {
	u, err := CheckURL(raw)
	if err != nil {
		return "", err
	}
	if atoll, _, _ := Network(ctx); atoll {
		// This computer reads nothing of the network on Atoll.
		return "", errors.New("Sur cet ordinateur, le fichier se télécharge depuis le navigateur d’Atoll.")
	}
	part, folder, err := s.partFile()
	if err != nil {
		return "", err
	}
	defer os.Remove(part.Name())
	size, err := download(ctx, client(), u, downloadLimit, part, func(p DownloadProgress) error {
		if p.Total > 0 && p.Received == 0 {
			if err := room(folder, p.Total); err != nil {
				return err
			}
		}
		progress(p)
		return nil
	})
	if cerr := part.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ErrCanceled
		}
		return "", err
	}
	if err := os.Truncate(part.Name(), int64(size)); err != nil {
		return "", err
	}
	return publish(part.Name(), folder, downloadName(u))
}

func client() *http.Client {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, DialContext: dialer.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: time.Minute, IdleConnTimeout: time.Minute,
			// The bytes of the file as the server has them.
			DisableCompression: true,
			TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if r.URL.Scheme != "https" || r.URL.User != nil {
				return errInsecure
			}
			return nil
		},
	}
}

// download writes the file at u on out from its start, at most limit
// bytes, resuming after a cut where the server allows it, and returns its
// size. progress may stop it with an error.
func download(ctx context.Context, c *http.Client, u *url.URL, limit uint64, out io.WriterAt, progress func(DownloadProgress) error) (uint64, error) {
	var received, total, best uint64
	// What tells the same file on a resumption: a strong ETag, or the date.
	validator := ""
	last := time.Time{}
	tell := func(force bool) error {
		if !force && time.Since(last) < 500*time.Millisecond {
			return nil
		}
		last = time.Now()
		return progress(DownloadProgress{Received: received, Total: total})
	}
	failed, pause := 0, firstPause
	retry := func() error {
		failed++
		if failed >= attempts {
			return errCut
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
		pause = min(pause*2, maxPause)
		return nil
	}
	buf := make([]byte, 1<<20)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, errBadURL
		}
		req.Header.Set("User-Agent", "Osixia-Atoll-Islet")
		if received > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", received))
			if validator != "" {
				req.Header.Set("If-Range", validator)
			}
		}
		resp, err := c.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if fatal := fatalError(err); fatal != nil {
				return 0, fatal
			}
			log.Printf("download: %v", err)
			if err := retry(); err != nil {
				return 0, err
			}
			continue
		}
		start, length, err := accept(resp, received)
		if errors.Is(err, errResume) || errors.Is(err, errServer) {
			resp.Body.Close()
			if errors.Is(err, errResume) {
				received, total, validator = 0, 0, ""
			}
			if err := retry(); err != nil {
				return 0, err
			}
			continue
		}
		if err != nil {
			resp.Body.Close()
			return 0, err
		}
		if start == 0 {
			received, total, validator = 0, 0, ""
			if e := resp.Header.Get("ETag"); e != "" && !strings.HasPrefix(e, "W/") {
				validator = e
			} else if d := resp.Header.Get("Last-Modified"); d != "" {
				validator = d
			}
		}
		if length > 0 {
			total = start + length
		}
		if total > limit {
			resp.Body.Close()
			return 0, errTooBig
		}
		if err := tell(true); err != nil {
			resp.Body.Close()
			return 0, err
		}
		var readErr error
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				if received+uint64(n) > limit {
					resp.Body.Close()
					return 0, errTooBig
				}
				if _, werr := out.WriteAt(buf[:n], int64(received)); werr != nil {
					resp.Body.Close()
					log.Printf("download: %v", werr)
					return 0, errors.New("Le fichier n’a pas pu être écrit. Vérifiez la place libre sur cet ordinateur.")
				}
				received += uint64(n)
				if err := tell(false); err != nil {
					resp.Body.Close()
					return 0, err
				}
			}
			if err != nil {
				readErr = err
				break
			}
		}
		resp.Body.Close()
		if errors.Is(readErr, io.EOF) && (total == 0 || received == total) {
			if received == 0 {
				return 0, errors.New("Le site n’a rien envoyé. Vérifiez l’adresse.")
			}
			if err := tell(true); err != nil {
				return 0, err
			}
			return received, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		log.Printf("download: cut at %d: %v", received, readErr)
		// Only going further than ever counts as progress: a server that
		// always starts again from the beginning ends as cut.
		if received > best {
			best, failed, pause = received, 0, firstPause
		}
		if err := retry(); err != nil {
			return 0, err
		}
	}
}

var (
	// errResume: the server did not start again where the file stopped.
	errResume = errors.New("resume elsewhere")
	// errServer: the server failed, which trying again may help.
	errServer = errors.New("server error")
)

// accept reads the status and headers of an answer to a request from
// received: where it starts, how long it is (0 when unknown), or why not.
func accept(resp *http.Response, received uint64) (start, length uint64, err error) {
	if resp.Request != nil && resp.Request.URL.Scheme != "https" {
		return 0, 0, errInsecure
	}
	switch status := resp.StatusCode; {
	case status == http.StatusOK:
		if received == 0 && page(resp.Header.Get("Content-Type")) {
			return 0, 0, errors.New("Cette adresse mène à une page, pas à un fichier. Copiez le lien du téléchargement lui-même.")
		}
		if resp.ContentLength > 0 {
			length = uint64(resp.ContentLength)
		}
		return 0, length, nil
	case status == http.StatusPartialContent:
		from, size, ok := contentRange(resp.Header.Get("Content-Range"))
		if !ok || from != received {
			return 0, 0, errResume
		}
		if size > 0 {
			return from, size - from, nil
		}
		return from, 0, nil
	case status == 404 || status == 410:
		return 0, 0, errors.New("Ce fichier n’existe pas ou plus à cette adresse.")
	case status == 401 || status == 403:
		return 0, 0, errors.New("Ce site refuse le téléchargement. Le lien a peut-être expiré : reprenez-le sur sa page.")
	case status >= 500:
		return 0, 0, errServer
	default:
		return 0, 0, fmt.Errorf("Le site a répondu par une erreur (%d). Réessayez plus tard.", status)
	}
}

// page tells a web page rather than a file.
func page(contentType string) bool {
	t, _, err := mime.ParseMediaType(contentType)
	return err == nil && (t == "text/html" || t == "application/xhtml+xml")
}

// contentRange reads "bytes FROM-TO/SIZE"; SIZE may be "*", given as 0.
func contentRange(v string) (from, size uint64, ok bool) {
	v, found := strings.CutPrefix(v, "bytes ")
	if !found {
		return 0, 0, false
	}
	span, whole, found := strings.Cut(v, "/")
	if !found {
		return 0, 0, false
	}
	first, lastByte, found := strings.Cut(span, "-")
	if !found {
		return 0, 0, false
	}
	from, err := strconv.ParseUint(first, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	to, err := strconv.ParseUint(lastByte, 10, 64)
	if err != nil || to < from {
		return 0, 0, false
	}
	if whole == "*" {
		return from, 0, true
	}
	size, err = strconv.ParseUint(whole, 10, 64)
	if err != nil || size <= to {
		return 0, 0, false
	}
	return from, size, true
}

// fatalError is what the person reads of an error of a request that stops
// the download at once, nil when trying again may help.
func fatalError(err error) error {
	var dns *net.DNSError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.Is(err, errInsecure):
		return errInsecure
	case errors.As(err, &verification), errors.As(err, &unknown), errors.As(err, &hostname), errors.As(err, &invalid):
		return errors.New("L’identité de ce site n’a pas pu être vérifiée : le téléchargement est arrêté.")
	case errors.As(err, &dns) && dns.IsNotFound:
		return errors.New("Ce site est introuvable. Vérifiez l’adresse.")
	}
	return nil
}

// room checks that this computer has room for more bytes of a file.
func room(folder string, more uint64) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(folder, &st); err != nil {
		return nil
	}
	free := st.Bavail * uint64(st.Bsize)
	if free < more+spare {
		return fmt.Errorf("Pas assez de place sur cet ordinateur : ce fichier demande %s de plus.", gigabytes(more+spare-free))
	}
	return nil
}

// publish gives a downloaded file its name, never over another file.
func publish(part, folder, name string) (string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i < 100; i++ {
		candidate := name
		if i > 1 {
			candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		final := filepath.Join(folder, candidate)
		err := os.Link(part, final)
		if err == nil {
			return final, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("Trop de fichiers portent déjà ce nom dans les téléchargements.")
}
