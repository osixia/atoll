package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/systemfetch/v1"
	sf "github.com/osixia/atoll/contracts/systemfetch"
	"github.com/osixia/atoll/ui/internal/fetch"
)

// systemd accepts a single connection for the operation. Only the agent
// may supply addresses. The server sends bytes, never instructions.
func runSystem() error {
	if os.Geteuid() == 0 || !agentChannel(0) {
		return errors.New("invalid system download channel")
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return err
	}
	defer conn.Close()
	confined, err := fetch.Confine(0)
	if err != nil {
		return err
	}
	if !confined.Network {
		return errors.New("network confinement unavailable")
	}
	client, err := systemClient(conn)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return serveSystem(context.Background(), conn, client)
}

func systemClient(conn io.Reader) (*http.Client, error) {
	var trust pb.Trust
	if err := frame.Read(conn, &trust, sf.TrustSize, nil); err != nil {
		return nil, err
	}
	base, err := sf.Base(trust.Base)
	if err != nil {
		return nil, err
	}
	roots, err := sf.ServerAuthorities(trust.Authorities, time.Now())
	if err != nil {
		return nil, err
	}
	client := fetch.Client(roots, nil)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Transport = publicationTransport{client.Transport, base}
	return client, nil
}

type publicationTransport struct {
	http.RoundTripper
	base *url.URL
}

func (p publicationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != p.base.Scheme || r.URL.Host != p.base.Host {
		return nil, sf.ErrInvalid
	}
	return p.RoundTripper.RoundTrip(r)
}
func (p publicationTransport) CloseIdleConnections() {
	if c, ok := p.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func serveSystem(ctx context.Context, conn net.Conn, client *http.Client) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer conn.Close()
	requests := make(chan *pb.Request)
	// Observe a disconnect even while waiting for an HTTPS response.
	go func() {
		defer cancel()
		for {
			var r pb.Request
			if frame.Read(conn, &r, sf.RequestSize, nil) != nil || r.Offset < 0 || r.Offset >= r.Limit || r.Limit > sf.MaxFile || fetch.ValidURL(r.Url) != nil {
				return
			}
			select {
			case requests <- &r:
			case <-ctx.Done():
				return
			}
		}
	}()
	buf := make([]byte, sf.Chunk)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case r := <-requests:
			if err := downloadSystem(ctx, client, conn, r, buf); err != nil {
				return err
			}
		}
	}
}

func downloadSystem(ctx context.Context, client *http.Client, out io.Writer, r *pb.Request, buf []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if r.Offset > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(r.Offset, 10)+"-")
	}
	timer := time.AfterFunc(fetch.Stalled, cancel)
	defer timer.Stop()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	// The previous stream may have ended just before its final marker.
	// Retry a rejected offset once, without the Range header.
	if r.Offset > 0 && resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		resp.Body.Close()
		full := req.Clone(ctx)
		full.Header.Del("Range")
		resp, err = client.Do(full)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return sf.ErrInvalid
		}
	}
	defer resp.Body.Close()
	if len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength == 0 {
		return sf.ErrInvalid
	}
	limit := r.Limit
	restart := false
	switch resp.StatusCode {
	case http.StatusOK:
		if len(resp.Header.Values("Content-Range")) != 0 {
			return sf.ErrInvalid
		}
		restart = r.Offset > 0
	case http.StatusPartialContent:
		ranges := resp.Header.Values("Content-Range")
		if r.Offset == 0 || len(ranges) != 1 {
			return sf.ErrInvalid
		}
		_, raw, ok := strings.Cut(ranges[0], "/")
		size, err := strconv.ParseInt(raw, 10, 64)
		if !ok || err != nil || size <= r.Offset || size > limit || ranges[0] != "bytes "+strconv.FormatInt(r.Offset, 10)+"-"+strconv.FormatInt(size-1, 10)+"/"+strconv.FormatInt(size, 10) {
			return sf.ErrInvalid
		}
		limit = size - r.Offset
		if resp.ContentLength >= 0 && resp.ContentLength != limit {
			return sf.ErrInvalid
		}
	default:
		return sf.ErrInvalid
	}
	if resp.ContentLength > limit {
		return sf.ErrInvalid
	}
	var total int64
	in := io.LimitReader(resp.Body, limit+1)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return sf.ErrInvalid
			}
			timer.Reset(fetch.Stalled)
			if e := frame.Write(out, &pb.Reply{Data: buf[:n], Restart: restart}, sf.ReplySize); e != nil {
				return e
			}
			restart = false
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if total == 0 || resp.StatusCode == http.StatusPartialContent && total != limit || resp.ContentLength >= 0 && total != resp.ContentLength {
		return sf.ErrInvalid
	}
	return frame.Write(out, &pb.Reply{End: true}, sf.ReplySize)
}
