package updater

import updatev1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/update/v1"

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
