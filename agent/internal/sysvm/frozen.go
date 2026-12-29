package sysvm

import (
	"context"
	"errors"
	"log"
	"sync/atomic"
	"time"
)

// unanswered receives each command libvirt let expire, from RunVirsh.
var unanswered = make(chan struct{}, 1)

func noteUnanswered() {
	select {
	case unanswered <- struct{}{}:
	default:
	}
}

// Frozen tells whether libvirt no longer answers at all, no system VM nor
// islet then starting or stopping until the computer restarts
// (ARCHITECTURE.md 10.7, « Ordinateur bloqué »). A command that expires,
// maybe slow by itself, only raises the question; the list of the running
// VMs, which libvirt gives at once, left twice without an answer settles
// it. Nothing is asked while the commands get their answer.
type Frozen struct {
	frozen atomic.Bool
	// Changed is told each change.
	Changed func()

	// list asks for the running VMs, asked receives the doubts, pause goes
	// between two questions; those of libvirt by default.
	list  func(context.Context) error
	asked <-chan struct{}
	pause time.Duration
}

// Now tells whether libvirt is frozen.
func (f *Frozen) Now() bool { return f.frozen.Load() }

// Follow runs until ctx ends.
func (f *Frozen) Follow(ctx context.Context) {
	if f.list == nil {
		f.list = func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, VirshTime)
			defer cancel()
			_, err := runVirsh(ctx, nil, "list", "--name")
			return err
		}
	}
	if f.asked == nil {
		f.asked = unanswered
	}
	if f.pause == 0 {
		f.pause = 5 * time.Second
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.asked:
		}
		for missed := 0; ; {
			// Any answer counts, a refusal too: libvirt stopped starts again.
			err := f.list(ctx)
			if ctx.Err() != nil {
				return
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				break
			}
			if missed++; missed == 2 {
				f.set(true)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(f.pause):
			}
		}
		f.set(false)
	}
}

func (f *Frozen) set(frozen bool) {
	if f.frozen.Swap(frozen) == frozen {
		return
	}
	if frozen {
		log.Print("libvirt: no longer answers, no VM starts nor stops until the computer restarts")
	} else {
		log.Print("libvirt: answers again")
	}
	if f.Changed != nil {
		f.Changed()
	}
}
