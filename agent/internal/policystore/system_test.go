package policystore

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/policy"
)

func TestReadSystem(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := ReadSystem(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing policy directory accepted")
	}
	if _, _, err := ReadSystem(dir); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) > 0 {
		t.Fatal("system reader initialized the store")
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	if _, err = s.SetOrganization(policy.Organization{Name: "Exemple", RevokedKeys: []string{local}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetComputer(policy.Computer{UpdateBootMinutes: &policy.Setting[int]{Value: 3, Imposed: true}}); err != nil {
		t.Fatal(err)
	}
	c, keys, err := ReadSystem(dir)
	if err != nil || c.BootMinutes() != 3 || !slices.Equal(keys, []string{local}) {
		t.Fatalf("local settings: %v %v", c, err)
	}
	if _, err = s.InstallMDM(testAnchor, [][]byte{
		signed(t, policy.MDMOrganization, "", 1, nil, policy.Organization{Name: "Exemple", RevokedKeys: []string{remote}}),
		signed(t, policy.MDMComputer, "", 1, map[string]policy.Lock{"updateBootMinutes": policy.LockAll, "updateDownloadDeferral": policy.LockPerson}, policy.Computer{UpdateBootMinutes: &policy.Setting[int]{Value: 12}, UpdateDownloadDeferral: &policy.Setting[int]{Value: 0}}),
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	c, keys, err = ReadSystem(dir)
	if err != nil || c.BootMinutes() != 12 || c.Updates().DownloadDeferral != 0 || !slices.Equal(keys, s.Organization().RevokedKeys) || !slices.Contains(keys, local) || !slices.Contains(keys, remote) {
		t.Fatalf("effective settings: %v %v", c, err)
	}
	if err = os.WriteFile(s.mdmPath(policy.MDMOrganization, ""), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = ReadSystem(dir); err == nil {
		t.Fatal("altered MDM document ignored")
	}
}
