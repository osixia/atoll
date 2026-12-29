package sysvm

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// reply is what the list of the VMs answers.
type reply struct{ err error }

// Libvirt is said frozen only once the list of the VMs is twice without an
// answer, and no longer as soon as it answers; never asked without a doubt.
func TestFrozen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		asked := make(chan struct{}, 1)
		var answer atomic.Value
		answer.Store(reply{})
		var lists, changes atomic.Int32
		f := &Frozen{Changed: func() { changes.Add(1) }, asked: asked, pause: time.Second,
			list: func(context.Context) error { lists.Add(1); return answer.Load().(reply).err }}
		go f.Follow(ctx)

		time.Sleep(time.Hour)
		synctest.Wait()
		if lists.Load() != 0 {
			t.Fatal("asked without a doubt", lists.Load())
		}
		// One command too slow, libvirt answering: nothing.
		asked <- struct{}{}
		synctest.Wait()
		if lists.Load() != 1 || f.Now() || changes.Load() != 0 {
			t.Fatal("a slow command alone", lists.Load(), f.Now(), changes.Load())
		}
		// Not running, or refusing: an answer.
		answer.Store(reply{errors.New("exit status 1")})
		asked <- struct{}{}
		synctest.Wait()
		if lists.Load() != 2 || f.Now() {
			t.Fatal("a refusal", lists.Load(), f.Now())
		}

		answer.Store(reply{context.DeadlineExceeded})
		asked <- struct{}{}
		synctest.Wait()
		if f.Now() {
			t.Fatal("frozen at the first silence")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if !f.Now() || changes.Load() != 1 {
			t.Fatal("not frozen at the second", changes.Load())
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if !f.Now() || changes.Load() != 1 {
			t.Fatal("told again", changes.Load())
		}
		answer.Store(reply{nil})
		time.Sleep(time.Second)
		synctest.Wait()
		if f.Now() || changes.Load() != 2 {
			t.Fatal("still frozen", changes.Load())
		}
		before := lists.Load()
		time.Sleep(time.Hour)
		synctest.Wait()
		if lists.Load() != before {
			t.Fatal("still asked once it answers")
		}
	})
}

// One silence, then an answer: never told.
func TestFrozenOneSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		asked := make(chan struct{}, 1)
		var lists atomic.Int32
		f := &Frozen{Changed: func() { t.Error("told") }, asked: asked, pause: time.Second,
			list: func(context.Context) error {
				if lists.Add(1) == 1 {
					return context.DeadlineExceeded
				}
				return nil
			}}
		go f.Follow(ctx)
		asked <- struct{}{}
		time.Sleep(time.Minute)
		synctest.Wait()
		if lists.Load() != 2 || f.Now() {
			t.Fatal(lists.Load(), f.Now())
		}
	})
}

// A command left to expire raises the question, one given up does not.
func TestRunVirshUnanswered(t *testing.T) {
	doubt := func() bool {
		select {
		case <-unanswered:
			return true
		default:
			return false
		}
	}
	doubt()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _ = RunVirsh(ctx, nil, "list")
	if doubt() {
		t.Error("given up")
	}
	ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := RunVirsh(ctx, nil, "list"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if !doubt() {
		t.Error("expired")
	}
}
