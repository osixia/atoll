package main

import (
	"context"
	"io"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/systemfetch"
)

// The system transfer reads objects sequentially. One clock covers all the
// responses, including a resumed range and a change of publication authorities.
// Only bytes coming from the network count, never the existing cache.
type systemDownloadPace struct {
	rate  int64
	due   time.Time
	timer *time.Timer
}

func newSystemDownloadPace(r *agentv1.Request, computer policy.Computer) *systemDownloadPace {
	if r.Action != agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE || r.UsbFile != nil {
		return nil
	}
	rate := computer.DownloadMiBPerSecond()
	if rate == 0 {
		return nil
	}
	return &systemDownloadPace{rate: int64(rate) << 20}
}

func (p *systemDownloadPace) wrap(get systemRange) systemRange {
	if p == nil {
		return get
	}
	return func(ctx context.Context, name string, limit, offset int64) (io.ReadCloser, int64, error) {
		f, start, err := get(ctx, name, limit, offset)
		if err != nil {
			return nil, 0, err
		}
		return pacedSystemReader{f, ctx, p}, start, nil
	}
}

type pacedSystemReader struct {
	io.ReadCloser
	ctx  context.Context
	pace *systemDownloadPace
}

// The downloader streams bounded frames through a socket. Delay the next
// read to exert backpressure, without accumulating credit while idle.
func (r pacedSystemReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	p := r.pace
	now := time.Now()
	if p.due.IsZero() || now.Sub(p.due) > time.Second*systemfetch.Chunk/time.Duration(p.rate) {
		p.due = now
	}
	n, err := r.ReadCloser.Read(b)
	if n == 0 {
		return n, err
	}
	// A frame is at most 128 KiB. At the lowest rate the maximum wait
	// is 125 ms, and closing the space interrupts it immediately.
	p.due = p.due.Add(time.Duration(n) * time.Second / time.Duration(p.rate))
	if delay := time.Until(p.due); delay > 0 {
		if p.timer == nil {
			p.timer = time.NewTimer(delay)
		} else {
			p.timer.Reset(delay)
		}
		select {
		case <-r.ctx.Done():
			p.timer.Stop()
			return 0, r.ctx.Err()
		case <-p.timer.C:
		}
	}
	return n, err
}
