package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// watchLimit is how long ACTION_WATCH waits without a change: the
// interface learns then that the agent is still there. maxWatchers bounds
// the watches waiting at once.
const (
	watchLimit  = 5 * time.Second
	maxWatchers = 8
)

// changes counts the changes of the state the responses give, so the
// interface follows the agent without polling it (ARCHITECTURE.md 11.3):
// each part that changes calls bump, every action that changes something
// too, and the watches waiting wake up.
type changes struct {
	mu       sync.Mutex
	revision uint64
	changed  chan struct{}
	instance uint64
	waiting  int
}

func newChanges() *changes {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &changes{changed: make(chan struct{}), instance: binary.LittleEndian.Uint64(b[:]) | 1}
}

// bump tells a change; safe from any goroutine, without lock held by the
// caller that the watches need.
func (c *changes) bump() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.revision++
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
}

func (c *changes) now() (uint64, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revision, c.changed
}

// readOnly are the actions that change nothing the responses give.
var readOnly = map[agentv1.Action]bool{
	agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP: true,
	agentv1.Action_ACTION_SNAPSHOT:              true, agentv1.Action_ACTION_POLICY: true, agentv1.Action_ACTION_DIAGNOSTICS: true,
	agentv1.Action_ACTION_USB_READ: true, agentv1.Action_ACTION_USB_FILES: true, agentv1.Action_ACTION_USB_LOGO: true,
	agentv1.Action_ACTION_USB_AUTHORITY:         true,
	agentv1.Action_ACTION_INSPECT_CLIPBOARD_URL: true,
	// Asking where the copy of an image is; the copy tells its own changes.
	agentv1.Action_ACTION_KEEP_ISLET_IMAGE: true,
	// What it changes for a response tells itself (roomHolds.changed).
	agentv1.Action_ACTION_HOLD_ROOM: true,
}

// withWatch waits before calling the session guard, so a watch cannot
// return a snapshot after the session has left the screen. It stamps each
// response with the revision read before the call.
func withWatch(call func(context.Context, *agentv1.Request) *agentv1.Response, c *changes) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_WATCH {
			c.wait(ctx, r.Instance, r.Revision)
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		revision, _ := c.now()
		response := call(ctx, r)
		if !readOnly[r.Action] && response.Error != errNotOnScreen && response.Error != errStartOver && response.Error != errStartRefused {
			c.bump()
		}
		response.Revision, response.Instance = revision, c.instance
		return response
	}
}

// wait returns at once when the interface missed a change, or read
// another instance; else at the next change, at watchLimit, or when it
// leaves. Beyond maxWatchers waiting, it returns at once.
func (c *changes) wait(ctx context.Context, instance, revision uint64) {
	c.mu.Lock()
	if instance != c.instance || revision != c.revision || c.waiting >= maxWatchers {
		c.mu.Unlock()
		return
	}
	c.waiting++
	changed := c.changed
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.waiting--; c.mu.Unlock() }()
	timer := time.NewTimer(watchLimit)
	defer timer.Stop()
	select {
	case <-changed:
	case <-timer.C:
	case <-ctx.Done():
	}
}

// stateChanges are those of this agent.
var stateChanges = newChanges()
