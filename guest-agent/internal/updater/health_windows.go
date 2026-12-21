package updater

import (
	"time"

	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
)

func beginHealth(st *updatev1.State) error {
	st.HealthDeadlineUnix = time.Now().Add(healthWindow).Unix()
	return nil
}

func healthDeadline(st *updatev1.State) (time.Time, error) {
	return time.Unix(st.HealthDeadlineUnix, 0), nil
}
