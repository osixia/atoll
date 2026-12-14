package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/agent/internal/fwvm"
	fwvmv1 "github.com/osixia/atoll/agent/internal/fwvmproto/v1"
	"github.com/osixia/atoll/agent/internal/gate"
	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/agent/internal/vminit"
	"github.com/osixia/atoll/contracts/frame"
)

const servicesMode = "--guest-services"

// guestServices owns listeners, not packets. Only the child parses guest
// DHCP/DNS. A child failure restarts that child, preserving the VM's packet
// gate and every tunnel. Plans and recovery share the same serial lock.
type guestServices struct {
	control sysvm.Serial
	files   []*os.File
	links   []int
	worker  *vminit.Worker
	plan    *fwvmv1.Plan
}

func startGuestServices(links []int) (*guestServices, error) {
	s := &guestServices{links: links, plan: &fwvmv1.Plan{Closed: true}}
	for _, i := range links {
		sockets, err := gate.OpenGuestSockets(context.Background(), i)
		if err != nil {
			s.closeFiles()
			return nil, err
		}
		files, err := sockets.Files()
		sockets.Close()
		if err != nil {
			s.closeFiles()
			return nil, err
		}
		s.files = append(s.files, files...)
	}
	if err := s.Apply(context.Background(), s.plan); err != nil {
		s.closeFiles()
		return nil, err
	}
	go s.follow()
	return s, nil
}

func (s *guestServices) closeFiles() {
	for _, f := range s.files {
		_ = f.Close()
	}
}

func (s *guestServices) Apply(ctx context.Context, plan *fwvmv1.Plan) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	unlock, err := s.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	s.plan = plan
	return s.exchange(ctx)
}

func (s *guestServices) exchange(ctx context.Context) (err error) {
	if s.worker == nil {
		s.worker, err = vminit.StartWorker(ctx, servicesMode, []string{joinLinks(s.links)}, s.files)
		if err != nil {
			return err
		}
	}
	w := s.worker
	defer func() {
		if err != nil {
			s.worker = nil
			w.Stop()
		}
	}()
	clear := w.Deadline(ctx, 2*time.Second)
	defer clear()
	if err = frame.Write(w.Port, &fwvmv1.HostMessage{Body: &fwvmv1.HostMessage_Plan{Plan: s.plan}}, fwvm.MaxFrame); err != nil {
		return err
	}
	var reply fwvmv1.VmMessage
	if err = frame.Read(w.Port, &reply, fwvm.MaxFrame, nil); err != nil {
		return err
	}
	if status := reply.GetStatus(); status == nil || status.Generation != s.plan.Generation || status.Failed {
		return errors.New("guest services did not confirm their plan")
	}
	return nil
}

func (s *guestServices) follow() {
	backoff := time.Second
	for {
		unlock, _ := s.control.Lock(context.Background())
		w := s.worker
		if w == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := s.exchange(ctx)
			cancel()
			if err != nil {
				log.Printf("guest services: %v; retry in %v", err, backoff)
				unlock()
				time.Sleep(backoff)
				backoff = min(30*time.Second, backoff*2)
				continue
			}
			w = s.worker
		}
		unlock()
		started := time.Now()
		<-w.Done
		unlock, _ = s.control.Lock(context.Background())
		if s.worker == w {
			s.worker = nil
		}
		unlock()
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		// A broken image must not respawn continuously. No timer or polling
		// at all while the worker is healthy.
		if time.Since(started) < time.Second {
			time.Sleep(backoff)
			backoff = min(30*time.Second, backoff*2)
		}
	}
}

// serveGuestServices runs inside /worker with a dedicated UID. All low
// ports were opened by init; no CAP_NET_BIND_SERVICE or CAP_NET_ADMIN.
func serveGuestServices() error {
	if len(os.Args) != 3 {
		return errors.New("guest services arguments")
	}
	links, err := parseLinks(os.Args[2])
	if err != nil {
		return errors.New("guest services links")
	}
	count := len(links)
	port, err := vminit.WorkerPort()
	if err != nil {
		return err
	}
	defer port.Close()
	files := vminit.WorkerFiles(3 * count)
	var sockets []*gate.GuestSockets
	for i := range count {
		s, err := gate.GuestSocketsFromFiles(files[3*i : 3*i+3])
		if err != nil {
			return err
		}
		sockets = append(sockets, s)
	}
	for _, f := range files {
		_ = f.Close()
	}
	debug.SetMemoryLimit(32 << 20)
	if err := vminit.RestrictWorker(); err != nil {
		return err
	}
	var plan atomic.Pointer[fwvmv1.Plan]
	var queries gate.DNSQueries
	for n, s := range sockets {
		i := links[n]
		gate.ServeGuestSockets(context.Background(), s, i, gate.PlanRoute(plan.Load, i), &queries)
	}
	for {
		var message fwvmv1.HostMessage
		if err := frame.Read(port, &message, fwvm.MaxFrame, nil); err != nil {
			return err
		}
		next := message.GetPlan()
		if next == nil {
			return errors.New("no guest services plan")
		}
		if err := fwvm.Validate(next); err != nil {
			return fmt.Errorf("guest services plan: %w", err)
		}
		former := plan.Load()
		widening := former != nil && !former.Closed && fwvm.Widens(former, next)
		if !widening {
			plan.Store(nil)
			queries.Close()
		}
		plan.Store(next)
		if !next.Closed && !widening {
			queries.Open()
		}
		reply := &fwvmv1.VmMessage{Body: &fwvmv1.VmMessage_Status{Status: &fwvmv1.Status{Generation: next.Generation}}}
		if err := frame.Write(port, reply, fwvm.MaxFrame); err != nil {
			return err
		}
	}
}

// joinLinks and parseLinks pass the indices of the links of the
// environments to the worker, as « 0,1,4 »: ascending, each once, within
// the bound.
func joinLinks(links []int) string {
	words := make([]string, len(links))
	for i, l := range links {
		words[i] = strconv.Itoa(l)
	}
	return strings.Join(words, ",")
}

func parseLinks(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	var links []int
	for _, word := range strings.Split(s, ",") {
		l, err := strconv.Atoi(word)
		if err != nil || l < 0 || l >= fwvm.MaxEnvironments || len(links) > 0 && l <= links[len(links)-1] {
			return nil, errors.New("invalid links")
		}
		links = append(links, l)
	}
	return links, nil
}

// setLinks serves the environments of index links, ascending: the sockets
// of a link added are opened here, by init, those of a link gone closed,
// those kept passed as they are; the worker starts again with them, a few
// milliseconds without DHCP and DNS for every environment.
func (s *guestServices) setLinks(ctx context.Context, links []int) error {
	unlock, err := s.control.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// The sockets of the links added, closed again if one cannot open.
	var files, opened []*os.File
	fail := func(err error) error {
		for _, f := range opened {
			_ = f.Close()
		}
		return err
	}
	for _, i := range links {
		if n := slices.Index(s.links, i); n >= 0 {
			files = append(files, s.files[3*n:3*n+3]...)
			continue
		}
		sockets, err := gate.OpenGuestSockets(ctx, i)
		if err != nil {
			return fail(err)
		}
		new, err := sockets.Files()
		sockets.Close()
		if err != nil {
			return fail(err)
		}
		files, opened = append(files, new...), append(opened, new...)
	}
	for n, i := range s.links {
		if !slices.Contains(links, i) {
			for _, f := range s.files[3*n : 3*n+3] {
				_ = f.Close()
			}
		}
	}
	s.links, s.files = slices.Clone(links), files
	if s.worker != nil {
		s.worker.Stop()
		s.worker = nil
	}
	return s.exchange(ctx)
}
