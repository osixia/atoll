package main

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/agent/internal/vpnvm"
	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
	"github.com/osixia/atoll/contracts/frame"
	"github.com/osixia/atoll/contracts/probesign"
)

const probeMode = "--web-probes"
const probeFrame = 4096

type probeResult struct {
	reply *vpnvmv1.ProbeReply
	err   error
}

// probeWorker multiplexes bounded concurrent requests over one persistent
// child. This child never receives WireGuard keys or configuration powers.
// A failed request affects its probe only; a dead child is recreated on
// demand without restarting WireGuard or the VM.
type probeWorker struct {
	mu       sync.Mutex
	writer   sysvm.Writer
	worker   *vminit.Worker
	stopping *vminit.Worker
	epoch    uint64
	next     uint64
	pending  map[uint64]chan probeResult
}

func probeRequest(t *vpnvmv1.Tunnel, challenge []byte) (*vpnvmv1.ProbeRequest, error) {
	source, ok := tunnelAddress(t)
	if !ok {
		return nil, errors.New("no probe source")
	}
	return &vpnvmv1.ProbeRequest{Tunnel: t.Id, Source: source.String(), Dns: t.Dns,
		Address: t.Probe, Text: t.ProbeText, Challenge: challenge}, nil
}

func (p *probeWorker) ask(epoch uint64, t *vpnvmv1.Tunnel, challenge []byte) (key, answer []byte, reached string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), probeTime+2*time.Second)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		var retry bool
		key, answer, reached, retry, err = p.exchange(ctx, epoch, t, challenge)
		if !retry || ctx.Err() != nil {
			return key, answer, reached, err
		}
	}
	return key, answer, reached, err
}

func (p *probeWorker) exchange(ctx context.Context, epoch uint64, t *vpnvmv1.Tunnel, challenge []byte) (key, answer []byte, reached string, retry bool, err error) {
	request, err := probeRequest(t, challenge)
	if err != nil {
		return nil, nil, "", false, err
	}
	p.mu.Lock()
	if p.stopping != nil {
		stopping := p.stopping
		p.mu.Unlock()
		select {
		case <-stopping.Done:
			p.mu.Lock()
			if p.stopping == stopping {
				p.stopping = nil
			}
			p.mu.Unlock()
			return p.exchange(ctx, epoch, t, challenge)
		case <-ctx.Done():
			return nil, nil, "", false, ctx.Err()
		}
	}
	if epoch != p.epoch {
		p.mu.Unlock()
		return nil, nil, "", false, errors.New("probe configuration changed")
	}
	if len(p.pending) >= 2*vpnvm.MaxTunnels {
		p.mu.Unlock()
		return nil, nil, "", false, errors.New("too many probes")
	}
	if p.worker == nil {
		p.worker, err = vminit.StartWorker(ctx, probeMode, nil, nil)
		if err != nil {
			p.mu.Unlock()
			return nil, nil, "", false, err
		}
		go p.read(p.worker)
	}
	w := p.worker
	p.next++
	request.Id = p.next
	if p.pending == nil {
		p.pending = map[uint64]chan probeResult{}
	}
	result := make(chan probeResult, 1)
	p.pending[request.Id] = result
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.pending, request.Id); p.mu.Unlock() }()
	if err := p.writer.Write(ctx, w.Port, request, probeFrame); err != nil {
		p.failed(w, err)
		return nil, nil, "", true, err
	}
	select {
	case <-ctx.Done():
		return nil, nil, "", false, ctx.Err()
	case r := <-result:
		if r.err != nil {
			return nil, nil, "", true, r.err
		}
		if r.reply.Failed {
			return nil, nil, "", false, errors.New("probe unreachable: " + r.reply.FailureReason)
		}
		return r.reply.Key, r.reply.Answer, r.reply.Reached, false, nil
	}
}

func (p *probeWorker) read(w *vminit.Worker) {
	for {
		var reply vpnvmv1.ProbeReply
		// No idle timeout: an unused worker must not wake or restart. Once
		// a frame begins, even a compromised child cannot dribble it forever.
		err := frame.Read(w.Port, &reply, probeFrame, func() { _ = w.Port.SetReadDeadline(time.Now().Add(2 * time.Second)) })
		_ = w.Port.SetReadDeadline(time.Time{})
		if err == nil {
			err = validateProbeReply(&reply)
		}
		if err != nil {
			p.failed(w, err)
			return
		}
		p.mu.Lock()
		if p.worker != w {
			p.mu.Unlock()
			return
		}
		if response := p.pending[reply.Id]; response != nil {
			// A duplicate or a timed-out answer cannot block the reader.
			select {
			case response <- probeResult{reply: &reply}:
			default:
			}
		}
		p.mu.Unlock()
	}
}

func validateProbeReply(r *vpnvmv1.ProbeReply) error {
	if r.Id == 0 || len(r.Key) != 0 && len(r.Key) != 32 || len(r.Answer) > probesign.MaxAnswer || len(r.FailureReason) > 512 {
		return errors.New("invalid probe reply")
	}
	if r.Reached != "" {
		a, err := netip.ParseAddr(r.Reached)
		if err != nil || !a.Is4() || a.String() != r.Reached {
			return errors.New("invalid probe address")
		}
	}
	return nil
}

func (p *probeWorker) failed(w *vminit.Worker, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.worker != w {
		return
	}
	p.worker = nil
	p.stopping = w
	w.Stop()
	for id, response := range p.pending {
		select {
		case response <- probeResult{err: err}:
		default:
		}
		delete(p.pending, id)
	}
}

func (p *probeWorker) reset(epoch uint64) error {
	p.mu.Lock()
	p.epoch = epoch
	w := p.worker
	if w == nil {
		w = p.stopping
	}
	p.mu.Unlock()
	if w != nil {
		p.failed(w, errors.New("probe configuration changed"))
		p.mu.Lock()
		p.stopping = w
		p.mu.Unlock()
		select {
		case <-w.Done:
			p.mu.Lock()
			if p.stopping == w {
				p.stopping = nil
			}
			p.mu.Unlock()
		case <-time.After(2 * time.Second):
			return errors.New("old probe worker did not stop")
		}
	}
	return nil
}

func serveProbeWorker() error {
	port, err := vminit.WorkerPort()
	if err != nil {
		return err
	}
	defer port.Close()
	debug.SetMemoryLimit(24 << 20)
	if err := vminit.RestrictWorker(); err != nil {
		return err
	}
	var writer sysvm.Writer
	slots := make(chan struct{}, 2*vpnvm.MaxTunnels)
	for {
		var request vpnvmv1.ProbeRequest
		if err := frame.Read(port, &request, probeFrame, nil); err != nil {
			return err
		}
		if request.Id == 0 || len(request.Challenge) != 0 && len(request.Challenge) != probesign.ChallengeSize {
			return errors.New("invalid probe request")
		}
		select {
		case slots <- struct{}{}:
		default:
			return errors.New("too many probe requests")
		}
		go func() {
			defer func() { <-slots }()
			t := &vpnvmv1.Tunnel{Id: request.Tunnel, Addresses: []string{request.Source + "/32"}, Dns: request.Dns,
				Probe: request.Address, ProbeText: request.Text, ProbeSigned: len(request.Challenge) != 0}
			key, answer, address, err := ask(t, request.Challenge)
			reply := &vpnvmv1.ProbeReply{Id: request.Id, Failed: err != nil, Key: key, Answer: answer, Reached: address}
			if err != nil {
				reply.FailureReason = strings.ToValidUTF8(err.Error(), "")
				if len(reply.FailureReason) > 512 {
					reply.FailureReason = strings.ToValidUTF8(reply.FailureReason[:512], "")
				}
			}
			if err := writer.Write(context.Background(), port, reply, probeFrame); err != nil {
				// Only this child exits; the VPN init and kernel tunnels stay.
				log.Print(err)
				os.Exit(1)
			}
		}()
	}
}
