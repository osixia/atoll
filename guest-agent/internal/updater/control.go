package updater

import (
	"time"

	updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"
)

// Drift is the difference from the time of the computer under which the
// clock stays as it is: the message took a moment to arrive.
const Drift = time.Second

func recoverRequest() *updatev1.Request {
	return &updatev1.Request{Body: &updatev1.Request_Recover{Recover: true}}
}
func rollbackRequest() *updatev1.Request {
	return &updatev1.Request{Body: &updatev1.Request_Rollback{Rollback: true}}
}
func timeZoneRequest(zone string) *updatev1.Request {
	return &updatev1.Request{Body: &updatev1.Request_TimeZone{TimeZone: zone}}
}
func timeRequest(unixMillis int64) *updatev1.Request {
	return &updatev1.Request{Body: &updatev1.Request_TimeUnixMillis{TimeUnixMillis: unixMillis}}
}
