package updater

import (
	"context"
	"time"
)

// The administrator-installed task runs this fixed supervisor as SYSTEM;
// signed updates replace its child, never its own running executable.
func Supervise(ctx context.Context) error {
	store := &Store{Base: DefaultBase}
	serverCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	serverError := make(chan error, 1)
	ready := make(chan struct{})
	go func() { serverError <- serveWindows(serverCtx, store, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-serverError:
		return err
	case <-ctx.Done():
		return nil
	}
	for ctx.Err() == nil {
		child, err := startGuestAgent(ctx, store)
		if err != nil {
			return err
		}
		done := child.done
		// One timer for the unconfirmed startup, then no periodic work.
		due := store.Expire()
		if due.IsZero() {
			due = time.Now().Add(35 * time.Second)
		}
		timer := time.NewTimer(time.Until(due) + time.Second)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			store.Expire()
			// A healthy version is not interrupted; failed startup is
			// detected by the durable pending flag, not guest assertions.
			store.mu.Lock()
			key, e := store.key()
			var awaiting bool
			if e == nil {
				st, e := store.state(key)
				awaiting = e == nil && awaitingHealth(st)
			}
			store.mu.Unlock()
			if awaiting {
				child.kill()
				<-done
				store.Expire()
			} else {
				select {
				case <-done:
				case <-ctx.Done():
					<-done
					return nil
				case err := <-serverError:
					child.kill()
					<-done
					return err
				}
			}
		case <-ctx.Done():
			timer.Stop()
			<-done
			return nil
		case err := <-serverError:
			timer.Stop()
			child.kill()
			<-done
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}

func NotifyHealthy() {}
