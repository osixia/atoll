package main

import (
	"errors"
	"io"
	"log"
	"os"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
)

// maxPlannedSource bounds the source of the updates the installation left:
// an address and a certificate.
const maxPlannedSource = 32 << 10

// unreadPlannedSource stands for a source of the installation plan that no
// longer reads: no address, so that nothing is downloaded from it
// (chosenSystemOrigin), rather than from the server of the system, which
// may publish what the organisation did not want yet. A USB key still
// updates the computer, and the MDM may name another source.
var unreadPlannedSource = policy.UpdateSource{URL: "unread"}

// plannedSource reads where the updates of the system come from as the
// installation plan of the organisation says (ARCHITECTURE.md 6.0, « Plan
// d’installation »), left at path by the installer and never written since;
// empty without one.
func plannedSource(path string) policy.UpdateSource {
	source, err := readPlannedSource(path)
	if errors.Is(err, os.ErrNotExist) {
		return policy.UpdateSource{}
	}
	if err != nil {
		log.Printf("update: source of the installation plan not read, no download of the system: %v", err)
		return unreadPlannedSource
	}
	return source
}

func readPlannedSource(path string) (policy.UpdateSource, error) {
	var source policy.UpdateSource
	f, err := os.Open(path)
	if err != nil {
		return source, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPlannedSource+1))
	if err != nil {
		return source, err
	}
	if len(data) > maxPlannedSource {
		return source, errors.New("too large")
	}
	if err := strictjson.Unmarshal(data, &source); err != nil {
		return source, err
	}
	return source, source.Validate()
}

// chosen is the source in force under c: that of the MDM, else that of the
// installation plan; empty, that of the installed system.
func (s *systemOperations) chosen(c policy.Computer) policy.UpdateSource {
	if source := c.SystemSource(); source != (policy.UpdateSource{}) {
		return source
	}
	return s.planned
}
