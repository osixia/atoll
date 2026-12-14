package updater

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// The stable, unprivileged session launcher survives replacing the guest agent.
// It never restarts the desktop or the person's applications.
func Supervise(ctx context.Context) error {
	for ctx.Err() == nil {
		startup, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = Control(startup, recoverRequest())
		cancel()
		r, w, err := os.Pipe()
		if err != nil {
			return err
		}
		cmd := exec.Command((&Store{Base: DefaultBase}).Path())
		cmd.ExtraFiles = []*os.File{w}
		cmd.Env = append(os.Environ(), "OSIXIA_ATOLL_TRAY_HEALTH_FD=3")
		if err := cmd.Start(); err != nil {
			r.Close()
			w.Close()
			return err
		}
		w.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		health := make(chan bool, 1)
		go func() { var b [1]byte; n, e := r.Read(b[:]); health <- e == nil && n == 1 && b[0] == 1; r.Close() }()
		timer := time.NewTimer(35 * time.Second)
		select {
		case healthy := <-health:
			timer.Stop()
			if !healthy {
				_ = cmd.Process.Kill()
				<-done
				break
			}
			select {
			case <-done:
			case <-ctx.Done():
				_ = cmd.Process.Signal(os.Interrupt)
				<-done
				return nil
			}
		case <-done:
			timer.Stop()
			r.Close()
		case <-timer.C:
			_ = cmd.Process.Kill()
			<-done
			r.Close()
			rollback, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = Control(rollback, rollbackRequest())
			cancel()
		case <-ctx.Done():
			timer.Stop()
			r.Close()
			_ = cmd.Process.Signal(os.Interrupt)
			<-done
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}

func NotifyHealthy() {
	if os.Getenv("OSIXIA_ATOLL_TRAY_HEALTH_FD") == "3" {
		f := os.NewFile(3, "supervisor-health")
		_, _ = f.Write([]byte{1})
		f.Close()
		_ = os.Unsetenv("OSIXIA_ATOLL_TRAY_HEALTH_FD")
	}
}
