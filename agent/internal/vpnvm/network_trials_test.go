package vpnvm

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	vpnvmv1 "github.com/osixia/atoll/agent/internal/vpnvmproto/v1"
)

func TestNetworkTrialsLastTunnelRearmsShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{}
		run, cancel := context.WithCancel(t.Context())
		defer cancel()
		set := func(on bool) {
			conf := &vpnvmv1.Config{}
			if on {
				conf.Tunnels = []*vpnvmv1.Tunnel{tunnel()}
			}
			if err := m.Configure(t.Context(), conf); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if needed, _ := m.neededLocked(time.Now()); needed {
			t.Fatal("needed at rest")
		}
		set(true)
		go m.stopUnneeded(run, cancel)
		synctest.Wait()
		set(false)
		time.Sleep(119 * time.Second)
		synctest.Wait()
		if run.Err() != nil {
			t.Fatal("stopped early")
		}
		set(true)
		time.Sleep(time.Minute)
		synctest.Wait()
		if run.Err() != nil {
			t.Fatal("stopped during second tunnel")
		}
		set(false)
		time.Sleep(120*time.Second - time.Millisecond)
		synctest.Wait()
		if run.Err() != nil {
			t.Fatal("stopped before 120 seconds")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if run.Err() == nil {
			t.Fatal("still running")
		}
	})
}
