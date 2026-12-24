package main

import "time"

// mdmSyncStatus is where the exchanges with the MDM are (ARCHITECTURE.md
// 7.3, « Échange régulier »): Last, the last one that succeeded, zero for
// none yet; Problem, why the last one failed, mdmSyncNone once one
// succeeds.
type mdmSyncStatus struct {
	Managed bool
	Last    time.Time
	Running bool
	Problem mdmSyncProblem
}

type mdmSyncProblem int

const (
	mdmSyncNone mdmSyncProblem = iota
	// mdmSyncUnreachable: no answer.
	mdmSyncUnreachable
	// mdmSyncServer: a server refused, or whose answer is.
	mdmSyncServer
	// mdmSyncClock: the clock of the computer is wrong.
	mdmSyncClock
	// mdmSyncEnrollment: the MDM does not know this enrollment.
	mdmSyncEnrollment
	// mdmSyncRemoved: the computer was removed from the MDM.
	mdmSyncRemoved
	// mdmSyncVersion: the MDM does not speak this version of the protocol.
	mdmSyncVersion
)

// mdmSyncer is the client of the MDM, as the local API sees it.
type mdmSyncer interface {
	// Status is read for every response: it never waits for an exchange.
	Status() mdmSyncStatus
	// Sync asks for an exchange and returns at once; the client spaces
	// those the person asks for.
	Sync()
	// Changed gives what to call, no lock held, when Status changes.
	Changed(func())
}
