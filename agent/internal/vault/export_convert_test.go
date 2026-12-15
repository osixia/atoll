package vault

import (
	"path/filepath"
	"syscall"
	"testing"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

func TestExportConversionRefusesRootAndSessionIdentity(t *testing.T) {
	v, f := newFake(t)
	w := who{uid: testUID, person: "alice"}
	v.ExportWork = filepath.Join(filepath.Dir(v.Images), "work")
	f.mounts[filepath.Join(v.ExportWork, w.person)] = true
	f.opened[exportWorkMapper(w.person)] = true
	for _, uid := range []uint32{0, w.uid} {
		v.WorkCredential = func() (*syscall.Credential, error) {
			return &syscall.Credential{Uid: uid, Gid: 987}, nil
		}
		outcome, err := v.convertExportDisk(t.Context(), w, "islet-00000001")
		if outcome != vaultv1.Outcome_OUTCOME_FAILED || err == nil ||
			err.Error() != "conversion requires a separate unprivileged account" {
			t.Fatalf("conversion admitted identity %d: %v %v", uid, outcome, err)
		}
	}
}
