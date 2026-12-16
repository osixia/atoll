package main

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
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
	roots, err := x509.SystemCertPool()
	if err != nil {
		return err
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
	client := fetch.Client(roots, nil)
	defer client.CloseIdleConnections()
	return serveSystem(context.Background(), conn, client)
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
			if frame.Read(conn, &r, sf.RequestSize, nil) != nil || r.Limit <= 0 || r.Limit > sf.MaxFile || fetch.ValidURL(r.Url) != nil {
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
	timer := time.AfterFunc(fetch.Stalled, cancel)
	defer timer.Stop()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > r.Limit || resp.ContentLength == 0 || resp.Header.Get("Content-Encoding") != "" {
		return sf.ErrInvalid
	}
	var total int64
	in := io.LimitReader(resp.Body, r.Limit+1)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > r.Limit {
				return sf.ErrInvalid
			}
			timer.Reset(fetch.Stalled)
			if e := frame.Write(out, &pb.Reply{Data: buf[:n]}, sf.ReplySize); e != nil {
				return e
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if total == 0 {
		return sf.ErrInvalid
	}
	return frame.Write(out, &pb.Reply{End: true}, sf.ReplySize)
}
