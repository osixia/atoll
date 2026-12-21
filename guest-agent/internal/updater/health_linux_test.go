package updater

import (
	"bytes"
	"testing"
	"time"

	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
)

func TestLinuxHealthIndependentOfCivilClock(t *testing.T) {
	for _, scenario := range []string{"expired", "reboot"} {
		t.Run(scenario, func(t *testing.T) {
			f := testStore(t)
			old, next := []byte("old"), []byte("new")
			if f.install(t, 1, old) != updatev1.Reply_STATUS_INSTALLED || f.store.Activate() != nil || f.install(t, 2, next) != updatev1.Reply_STATUS_INSTALLED || f.store.Activate() != nil {
				t.Fatal("setup failed")
			}
			st, err := f.store.state(f.pub)
			if err != nil {
				t.Fatal(err)
			}
			if st.HealthBootId == "" || st.HealthDeadlineMonotonicNs == 0 || st.HealthDeadlineUnix != 0 {
				t.Fatal("missing monotonic deadline")
			}
			// A civil deadline already in the past cannot allow an early rollback,
			// even after systemd restarts the updater.
			st.HealthDeadlineUnix = 1
			if err := f.store.save(st); err != nil {
				t.Fatal(err)
			}
			f.store = &Store{Base: f.store.Base, checkMetadata: f.store.checkMetadata}
			if f.exchange(t, rollbackRequest(), nil) != updatev1.Reply_STATUS_REFUSED {
				t.Fatal("early rollback")
			}
			if wait := time.Until(f.store.Expire()); wait <= 0 || wait > healthWindow {
				t.Fatalf("invalid remaining time %v", wait)
			}
			// Conversely, a far future civil deadline cannot keep an expired
			// startup alive or legitimize a late confirmation.
			st.HealthDeadlineUnix = time.Now().Add(24 * time.Hour).Unix()
			if scenario == "expired" {
				st.HealthDeadlineMonotonicNs = 1
			} else {
				st.HealthBootId = "previous-boot"
			}
			if err := f.store.save(st); err != nil {
				t.Fatal(err)
			}
			if f.healthy(t, next) != updatev1.Reply_STATUS_REFUSED {
				t.Fatal("late confirmation")
			}
			if !f.store.Expire().IsZero() || !bytes.Equal(f.read(t), old) {
				t.Fatal("expired version retained")
			}
		})
	}
}
