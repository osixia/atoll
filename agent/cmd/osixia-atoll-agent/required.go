package main

import (
	"context"
	"sync"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// Required islets are installed in the open person's space. Only the
// agent observes connectivity and schedules a retry. A return during
// the first minute is remembered, even if the network then stays quiet.
type requiredRetries struct {
	mu       sync.Mutex
	person   string
	after    time.Time
	timer    *time.Timer
	sequence uint64
	changed  func()
}

func (r *requiredRetries) started(person string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.person, r.after = person, now.Add(time.Minute)
}

func (r *requiredRetries) online() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.person == "" || r.after.IsZero() || r.timer != nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(r.after), func() {
		r.mu.Lock()
		if r.timer != timer {
			r.mu.Unlock()
			return
		}
		r.timer, r.after = nil, time.Time{}
		r.sequence++
		r.mu.Unlock()
		r.changed()
	})
	r.timer = timer
}

func (r *requiredRetries) follow(call func(context.Context, *agentv1.Request) *agentv1.Response, person func() string) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, req *agentv1.Request) *agentv1.Response {
		switch req.Action {
		case agentv1.Action_ACTION_REQUIRED_ISLETS_STARTED:
			r.started(person(), time.Now())
			return call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
		case agentv1.Action_ACTION_SNAPSHOT:
			response := call(ctx, req)
			id := person()
			r.mu.Lock()
			if id == r.person && r.after.IsZero() {
				response.RequiredIsletsRetry = r.sequence
			}
			r.mu.Unlock()
			return response
		default:
			return call(ctx, req)
		}
	}
}
