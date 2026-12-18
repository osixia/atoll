// Package fetch downloads the files of a catalog (ARCHITECTURE.md 12.9) in
// a confined process, osixia-atoll-fetch, that osixia-atoll-ui starts for each file: it
// may reach HTTPS servers and nothing else, not the disk, not a local
// service, not another program. It writes into the one file osixia-atoll-ui opens
// for it, part after part, each checked against its print before the next;
// it resumes what an earlier download left, which it checks again first,
// and tries the addresses of a part in order. What it writes stays
// untrusted: the import checks the signature and prints of the file.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/systemfetch"
)

const (
	// MaxRequest bounds what osixia-atoll-ui writes to osixia-atoll-fetch.
	MaxRequest = 1 << 20
	// MaxParts, MaxURLs and MaxPart bound a file, as a catalog does.
	MaxParts = 256
	MaxURLs  = 4
	MaxPart  = 1 << 30
	// MaxLine bounds a line osixia-atoll-fetch writes back.
	MaxLine = 256

	// Stalled is how long a download may receive nothing before the address
	// is given up; Within bounds a whole file.
	Stalled = time.Minute
	Within  = 24 * time.Hour

	// rounds over every address of a part before giving up, and the waits
	// between them.
	rounds = 3
)

var waits = [rounds - 1]time.Duration{5 * time.Second, 30 * time.Second}

// Part is a piece of the file, in order, as the catalog gives it, its
// addresses absolute.
type Part struct {
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
	URLs   []string `json:"urls"`
}

// Request is what osixia-atoll-ui asks of osixia-atoll-fetch on its standard input: the
// parts of a file, or a small file whose print nobody knows yet, as a
// catalog and its signature, at most Max bytes.
type Request struct {
	Authorities []byte `json:"authorities,omitempty"`
	Peer        *Peer  `json:"peer,omitempty"`
	Parts       []Part `json:"parts,omitempty"`
	Index       *Index `json:"index,omitempty"`
	Auth        *Auth  `json:"auth,omitempty"`
	// Rate bounds a download in the background, in bytes per second, so
	// that it leaves the connection to the islets; 0 for none.
	Rate int64 `json:"rate,omitempty"`
}

// The bounds of Request.Rate.
const (
	MinRate = 16 << 10
	MaxRate = 1 << 30
)

// Auth is the access to a private catalog: HTTP Basic, given to Host
// alone, never to a server a redirect leads to.
type Auth struct {
	Host   string `json:"host"`
	User   string `json:"user"`
	Secret string `json:"secret"`
}

// validSecret admits printable characters without space, bounded.
func validSecret(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// Validate bounds an access: a server name, a user and a secret of one
// line, the user without colon.
func (a Auth) Validate() error {
	if !validSecret(a.Host, 255) || strings.ContainsAny(a.Host, "/@") || !validSecret(a.User, 128) || strings.Contains(a.User, ":") || !validSecret(a.Secret, 512) {
		return errors.New("auth")
	}
	return nil
}

// Index is a small file to download whole, from one address.
type Index struct {
	URL string `json:"url"`
	Max int64  `json:"max"`
}

// MaxIndex bounds an Index.
const MaxIndex = 1 << 20

// Phases of a download.
const (
	PhaseChecking    = "checking"
	PhaseDownloading = "downloading"
	PhaseDone        = "done"
)

// Report is a line osixia-atoll-fetch writes back: where it is, or, at the end,
// done or the reason it stopped, one of the Reason values.
type Report struct {
	Pin    string `json:"pin,omitempty"`
	Phase  string `json:"phase,omitempty"`
	Done   int64  `json:"done"`
	Total  int64  `json:"total"`
	Reason string `json:"reason,omitempty"`
}

// Reasons of a failed download, the only words osixia-atoll-fetch may say.
const (
	ReasonIdentity = "identity"
	ReasonPrivate  = "private"
	ReasonNetwork  = "network"  // no address answered
	ReasonRefused  = "refused"  // what came is not what the catalog says
	ReasonWrite    = "write"    // the file could not be written
	ReasonInvalid  = "invalid"  // the request is not valid
	ReasonTimedOut = "timedout" // beyond Within
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate bounds the request: only absolute HTTPS addresses, on port 443,
// without credentials.
func (r Request) Validate() error {
	if r.Authorities != nil {
		if r.Auth != nil || len(r.Authorities) == 0 || len(r.Authorities) > systemfetch.TrustSize || (r.Peer != nil && r.Peer.Host != PublicationHost) {
			return errIdentity
		}
		if r.Index != nil && !PublicationURL(r.Index.URL) {
			return errIdentity
		}
		for _, part := range r.Parts {
			for _, address := range part.URLs {
				if !PublicationURL(address) {
					return errIdentity
				}
			}
		}
	}
	if p := r.Peer; p != nil {
		u, err := url.Parse("https://" + p.Host)
		if err != nil || u.Host != p.Host || u.Hostname() == "" || ValidURL(u.String()) != nil || (r.Auth != nil && r.Auth.Host != p.Host) {
			return errors.New("peer")
		}
		if p.Pin == "" {
			if r.Auth != nil || r.Index == nil {
				return errors.New("discovery")
			}
		} else if !ValidPin(p.Pin) {
			return errors.New("pin")
		}
		if r.Index != nil {
			target, e := url.Parse(r.Index.URL)
			if e != nil || target.Host != p.Host {
				return errors.New("index host")
			}
		}
	}
	if r.Rate != 0 && (r.Rate < MinRate || r.Rate > MaxRate) {
		return errors.New("rate")
	}
	if r.Auth != nil {
		if err := r.Auth.Validate(); err != nil {
			return err
		}
	}
	if r.Index != nil {
		if len(r.Parts) > 0 || r.Index.Max <= 0 || r.Index.Max > MaxIndex {
			return errors.New("index")
		}
		return ValidURL(r.Index.URL)
	}
	if len(r.Parts) == 0 || len(r.Parts) > MaxParts {
		return errors.New("parts")
	}
	for _, p := range r.Parts {
		if p.Size <= 0 || p.Size > MaxPart || !sha256Pattern.MatchString(p.SHA256) || len(p.URLs) == 0 || len(p.URLs) > MaxURLs {
			return errors.New("part")
		}
		for _, s := range p.URLs {
			if err := ValidURL(s); err != nil {
				return err
			}
		}
	}
	return nil
}

// Total is the size of the whole file, at most for an Index.
func (r Request) Total() int64 {
	if r.Index != nil {
		return r.Index.Max
	}
	var n int64
	for _, p := range r.Parts {
		n += p.Size
	}
	return n
}

// ValidURL admits an absolute HTTPS address on port 443, the only one
// osixia-atoll-fetch may reach.
func ValidURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || len(s) > 2048 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(s, " \\") {
		return fmt.Errorf("address %q", s)
	}
	if p := u.Port(); p != "" && p != "443" {
		return fmt.Errorf("address %q: only port 443", s)
	}
	return nil
}

// Error is a failed download, with its Reason.
type Error struct {
	Reason string
	Err    error
}

func (e *Error) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Run downloads the file of r into out, opened for reading and writing,
// resuming what it holds: each part already there is checked again, the
// first that is not whole continues. report says where it is, at most
// every interval; logf tells what failed, for the log of osixia-atoll-ui.
func Run(ctx context.Context, client *http.Client, out *os.File, r Request, report func(Report), logf func(string, ...any)) error {
	if r.Index != nil {
		return index(ctx, client, out, *r.Index, r.Peer, report)
	}
	ctx, cancel := context.WithTimeout(ctx, Within)
	defer cancel()
	info, err := out.Stat()
	if err != nil {
		return &Error{ReasonWrite, err}
	}
	total, have := r.Total(), info.Size()
	if have > total {
		have = total
		if err := out.Truncate(total); err != nil {
			return &Error{ReasonWrite, err}
		}
	}
	progress := newProgress(report, total)
	var start int64
	for i, p := range r.Parts {
		end := start + p.Size
		sum := sha256.New()
		// What an earlier download left of this part.
		kept := min(max(have-start, 0), p.Size)
		if kept > 0 {
			progress.phase(PhaseChecking)
			if _, err := io.Copy(sum, io.NewSectionReader(out, start, kept)); err != nil {
				return &Error{ReasonWrite, err}
			}
			progress.set(start + kept)
		}
		if kept == p.Size {
			if hex.EncodeToString(sum.Sum(nil)) == p.SHA256 {
				start = end
				continue
			}
			logf("part %d: what was kept does not match, downloaded again", i)
			kept, sum = 0, sha256.New()
		}
		if err := out.Truncate(start + kept); err != nil {
			return &Error{ReasonWrite, err}
		}
		have = start + kept
		progress.phase(PhaseDownloading)
		if err := part(ctx, client, out, start, kept, sum, p, i, progress, r.Rate, logf); err != nil {
			return err
		}
		have, start = end, end
	}
	progress.done()
	return nil
}

// part downloads the part p at start in out, kept bytes of it already
// there and in sum, trying its addresses in order, each round after a wait;
// one that sent what does not match is not asked again.
func part(ctx context.Context, client *http.Client, out *os.File, start, kept int64, sum hashState, p Part, index int, progress *progress, rate int64, logf func(string, ...any)) error {
	var last error
	// An address that sent what does not match is not asked again.
	wrong := map[string]bool{}
	for round := 0; round < rounds; round++ {
		if len(wrong) == len(p.URLs) {
			break
		}
		if round > 0 {
			select {
			case <-ctx.Done():
				return timedOut(ctx)
			case <-time.After(waits[round-1]):
			}
		}
		for _, address := range p.URLs {
			if wrong[address] {
				continue
			}
			var err error
			kept, err = get(ctx, client, address, out, start, kept, p.Size, sum, progress, rate)
			if err == nil && kept == p.Size {
				if hex.EncodeToString(sum.Sum(nil)) == p.SHA256 {
					return nil
				}
				err = &Error{ReasonRefused, errors.New("the part does not match its print")}
			} else if err == nil {
				err = errors.New("shorter than the part")
			}
			if ctx.Err() != nil {
				return timedOut(ctx)
			}
			if errors.Is(err, errIdentity) {
				return &Error{ReasonIdentity, err}
			}
			var e *Error
			if errors.As(err, &e) && e.Reason == ReasonWrite {
				return err
			}
			logf("part %d from %s: %v", index, host(address), err)
			last = err
			if errors.As(err, &e) && e.Reason == ReasonRefused {
				wrong[address] = true
				// Another address starts the part again: what this one gave
				// may be what is wrong.
				if kept, err = restart(out, start, sum, progress); err != nil {
					return err
				}
			}
		}
	}
	var e *Error
	if errors.As(last, &e) {
		return last
	}
	return &Error{ReasonNetwork, last}
}

type hashState interface {
	io.Writer
	Sum([]byte) []byte
	Reset()
}

// restart drops what out holds of the part at start.
func restart(out *os.File, start int64, sum hashState, progress *progress) (int64, error) {
	if err := out.Truncate(start); err != nil {
		return 0, &Error{ReasonWrite, err}
	}
	sum.Reset()
	progress.set(start)
	return 0, nil
}

// get receives the part at address from kept on, written at start+kept,
// and gives how much of the part out now holds. A server that ignores the
// range sends the part again from its start.
func get(ctx context.Context, client *http.Client, address string, out *os.File, start, kept, size int64, sum hashState, progress *progress, rate int64) (int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return kept, &Error{ReasonInvalid, err}
	}
	request.Header.Set("User-Agent", "osixia-atoll")
	request.Header.Set("Accept-Encoding", "identity")
	if kept > 0 {
		request.Header.Set("Range", "bytes="+strconv.FormatInt(kept, 10)+"-")
	}
	stall := time.AfterFunc(Stalled, cancel)
	defer stall.Stop()
	response, err := client.Do(request)
	if err != nil {
		return kept, err
	}
	defer response.Body.Close()
	switch {
	case kept > 0 && response.StatusCode == http.StatusPartialContent:
		if first, ok := rangeStart(response.Header.Get("Content-Range")); !ok || first != kept {
			return kept, &Error{ReasonRefused, errors.New("another range")}
		}
	case response.StatusCode == http.StatusOK:
		if kept > 0 {
			if kept, err = restart(out, start, sum, progress); err != nil {
				return kept, err
			}
		}
	default:
		return kept, fmt.Errorf("status %d", response.StatusCode)
	}
	if response.ContentLength >= 0 && response.ContentLength != size-kept {
		return kept, &Error{ReasonRefused, fmt.Errorf("%d bytes announced, %d expected", response.ContentLength, size-kept)}
	}
	buffer := make([]byte, 256<<10)
	// Bounded, smaller reads, a quarter of a second each at most: no burst.
	if rate > 0 {
		buffer = buffer[:min(len(buffer), max(int(rate/4), 4<<10))]
	}
	pace := newPace(rate)
	body := io.LimitReader(response.Body, size-kept+1)
	for {
		n, err := body.Read(buffer)
		if n > 0 && pace != nil {
			if werr := pace.wait(ctx, n); werr != nil {
				return kept, werr
			}
		}
		if n > 0 {
			stall.Reset(Stalled)
			if kept+int64(n) > size {
				return kept, &Error{ReasonRefused, errors.New("longer than the part")}
			}
			if _, werr := out.WriteAt(buffer[:n], start+kept); werr != nil {
				return kept, &Error{ReasonWrite, werr}
			}
			sum.Write(buffer[:n])
			kept += int64(n)
			progress.set(start + kept)
		}
		if err == io.EOF {
			return kept, nil
		}
		if err != nil {
			return kept, err
		}
	}
}

// pace keeps a download under a rate, in bytes per second, on average since
// it began: it waits when ahead of it.
type pace struct {
	rate  int64
	start time.Time
	done  int64
}

func newPace(rate int64) *pace {
	if rate <= 0 {
		return nil
	}
	return &pace{rate: rate, start: time.Now()}
}

func (p *pace) wait(ctx context.Context, n int) error {
	p.done += int64(n)
	due := p.start.Add(time.Duration(float64(p.done) / float64(p.rate) * float64(time.Second)))
	ahead := time.Until(due)
	if ahead <= 0 {
		return nil
	}
	timer := time.NewTimer(ahead)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// rangeStart reads the first byte of "bytes FIRST-LAST/SIZE".
func rangeStart(s string) (int64, bool) {
	rest, ok := strings.CutPrefix(s, "bytes ")
	if !ok {
		return 0, false
	}
	first, _, ok := strings.Cut(rest, "-")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(first, 10, 64)
	return n, err == nil && n >= 0
}

func timedOut(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &Error{ReasonTimedOut, ctx.Err()}
	}
	return ctx.Err()
}

// host names a server for the log, without the rest of its address.
func host(address string) string {
	if u, err := url.Parse(address); err == nil {
		return u.Host
	}
	return "?"
}

// progress reports at most every reportEvery, and each change of phase.
type progress struct {
	report func(Report)
	total  int64
	now    Report
	last   time.Time
}

const reportEvery = 500 * time.Millisecond

func newProgress(report func(Report), total int64) *progress {
	return &progress{report: report, total: total, now: Report{Total: total}}
}

func (p *progress) phase(phase string) {
	if p.now.Phase != phase {
		p.now.Phase = phase
		p.send()
	}
}

func (p *progress) set(done int64) {
	p.now.Done = done
	if time.Since(p.last) >= reportEvery {
		p.send()
	}
}

func (p *progress) done() {
	p.now.Phase, p.now.Done = PhaseDone, p.total
	p.send()
}

func (p *progress) send() {
	p.last = time.Now()
	p.report(p.now)
}

// Encode writes r as a line, as osixia-atoll-fetch reports.
func Encode(w io.Writer, r Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// indexWithin bounds the download of an Index.
const indexWithin = 2 * time.Minute

// index downloads the small file ix whole into out, refused beyond its Max.
func index(ctx context.Context, client *http.Client, out *os.File, ix Index, peer *Peer, report func(Report)) error {
	ctx, cancel := context.WithTimeout(ctx, indexWithin)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, ix.URL, nil)
	if err != nil {
		return &Error{ReasonInvalid, err}
	}
	request.Header.Set("User-Agent", "osixia-atoll")
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, errIdentity) {
			return &Error{ReasonIdentity, err}
		}
		if ctx.Err() != nil {
			return timedOut(ctx)
		}
		return &Error{ReasonNetwork, err}
	}
	defer response.Body.Close()
	if peer != nil && peer.Pin == "" {
		if response.TLS == nil || len(response.TLS.PeerCertificates) == 0 {
			return &Error{ReasonIdentity, errIdentity}
		}
		report(Report{Total: ix.Max, Pin: serverPin(response.TLS.PeerCertificates[0])})
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return &Error{ReasonPrivate, errors.New("access required")}
	}
	if response.StatusCode != http.StatusOK {
		return &Error{ReasonNetwork, fmt.Errorf("status %d", response.StatusCode)}
	}
	b, err := io.ReadAll(io.LimitReader(response.Body, ix.Max+1))
	if err != nil {
		return &Error{ReasonNetwork, err}
	}
	if int64(len(b)) > ix.Max {
		return &Error{ReasonRefused, errors.New("larger than allowed")}
	}
	if err := out.Truncate(0); err != nil {
		return &Error{ReasonWrite, err}
	}
	if _, err := out.WriteAt(b, 0); err != nil {
		return &Error{ReasonWrite, err}
	}
	report(Report{Phase: PhaseDone, Done: int64(len(b)), Total: ix.Max})
	return nil
}
