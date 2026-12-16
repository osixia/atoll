// Package systemfetch carries one system update over a private stream.
// The downloader never receives a destination path or a signing key.
package systemfetch

import (
	"errors"
	"io"
	"net/url"
	"path"
	"strings"

	"github.com/osixia/atoll/contracts/frame"
	pb "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/systemfetch/v1"
)

const (
	Socket      = "/run/osixia-atoll-system-fetch.sock"
	RequestSize = 4096
	Chunk       = 128 << 10
	ReplySize   = Chunk + 16
	MaxFile     = 1 << 32
)

var ErrInvalid = errors.New("invalid system download")

// Base is a publication directory, without credentials or URL parameters.
func Base(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || len(s) > 1536 || !strings.HasPrefix(s, "https://") || u.Hostname() == "" || u.User != nil || strings.ContainsAny(s, "?#% \\") || (u.Port() != "" && u.Port() != "443") || strings.HasSuffix(u.Host, ":") || u.String() != s || (u.Path != "" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") && u.Path != "/") {
		return nil, ErrInvalid
	}
	return u, nil
}

// Get is sequential. Close the connection on any error or incomplete read.
func Get(rw io.ReadWriter, base *url.URL, name string, limit int64) (io.ReadCloser, error) {
	if name == "" || name == "." || name == ".." || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") || path.Clean(name) != name || strings.ContainsAny(name, "?#% \\") || limit <= 0 || limit > MaxFile {
		return nil, ErrInvalid
	}
	req := &pb.Request{Url: base.JoinPath(name).String(), Limit: limit}
	if err := frame.Write(rw, req, RequestSize); err != nil {
		return nil, err
	}
	return io.NopCloser(&body{r: rw, left: limit}), nil
}

type body struct {
	r    io.Reader
	left int64
	data []byte
	done bool
}

func (b *body) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	if len(b.data) == 0 {
		var reply pb.Reply
		if err := frame.Read(b.r, &reply, ReplySize, nil); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		n := len(reply.Data)
		if reply.End != (n == 0) || n > Chunk || int64(n) > b.left {
			return 0, ErrInvalid
		}
		if reply.End {
			b.done = true
			return 0, io.EOF
		}
		b.left -= int64(n)
		b.data = reply.Data
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}
