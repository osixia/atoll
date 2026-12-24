package main

import (
	"crypto/sha256"
	"encoding/hex"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/sysvm"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// systemImageFixture is the directory of an image of a system VM whose
// versions file the manifest lists.
func systemImageFixture(t *testing.T, version string) string {
	dir := t.TempDir()
	content := "osixia-atoll " + version + "\nlinux:amd64 7.0.0-38.38\n"
	sum := sha256.Sum256([]byte(content))
	os.WriteFile(filepath.Join(dir, sysvm.Versions), []byte(content), 0o600)
	os.WriteFile(filepath.Join(dir, sysvm.Manifest), []byte(hex.EncodeToString(sum[:])+"  "+sysvm.Versions+"\n"), 0o600)
	return dir
}

// testBootID is that of this start of the computer, as the kernel tells it.
const testBootID = "0f3c2a1e-6b7d-4e8f-9a0b-1c2d3e4f5a6b"

// mdmStateFixture: a computer an MDM manages, with a person of the MDM who
// started, her islets one added by her and one unverified, and a person
// added here, not started, with an islet her policy imposes; the texts of
// « Jamais » slipped in the names.
func mdmStateFixture(t *testing.T) (mdmStateSources, string, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy"))
	if err != nil {
		t.Fatal(err)
	}
	people, err := openPersonsWith(filepath.Join(dir, "persons.json"), filepath.Join(dir, "ticket"), func() string { return "boot" }, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	managedID, err := people.Add("Wifi Maison")
	if err != nil {
		t.Fatal(err)
	}
	localID, err := people.Add("Contenu du coffre")
	if err != nil {
		t.Fatal(err)
	}
	people.mu.Lock()
	people.find(managedID).Start = &startChoice{Welcomed: true}
	people.mu.Unlock()
	installPersonMDM(t, store, managedID)
	if _, err := store.Set(localID, policy.Policy{Islets: map[string]policy.Islet{
		"travail": {Image: "osixia/debian", Installed: &policy.Setting[bool]{Value: true, Imposed: true}},
	}}); err != nil {
		t.Fatal(err)
	}
	islets := []envlist.Entry{
		{ID: "windows", Index: 0},
		{ID: "islet-a", Islet: true, Person: managedID, Publisher: "osixia", PublisherIslet: "windows", Instance: "mes-impots", Version: "11"},
		{ID: "islet-b", Islet: true, Person: managedID, Instance: "photos-de-lucie", Version: "1.0"},
		{ID: "islet-c", Islet: true, Person: localID, Publisher: "osixia", PublisherIslet: "debian", Instance: "travail", Version: "13.2", Withdraw: envlist.ByAdministrator},
	}
	release := filepath.Join(dir, "os-release")
	os.WriteFile(release, []byte("ID=osixia-atoll\nVERSION_ID=13\nIMAGE_VERSION=\"2026.12.1\"\n"), 0o644)
	encrypted := withData(t, 1)
	now := time.Unix(1790000000, 0)
	return mdmStateSources{
		iso: true, policies: store, people: people,
		islets: func() []envlist.Entry { return islets },
		waits: func(id, person string) mdmreportv1.WithdrawalWait {
			return mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_SPACE
		},
		erased: func() []envlist.Erased {
			return []envlist.Erased{{Person: localID, Instance: "web", Publisher: "osixia", PublisherIslet: "internet", Version: "3", Forbidden: true, ErasedUnix: 1790000001}}
		},
		adminCode: func() bool { return true },
		seal:      encrypted, firmware: factsFirmware(t, "2"), osRelease: release,
		systemImages: map[mdmreportv1.SystemVm]string{
			mdmreportv1.SystemVm_SYSTEM_VM_NETWORK: systemImageFixture(t, "2026.12.2"),
			mdmreportv1.SystemVm_SYSTEM_VM_USB:     t.TempDir(),
		},
		returned:     &stateReturned{From: "2026.12.2", To: "2026.12.1", AtUnix: 1790000000, Parts: []string{"people", "mdm", "Lucie"}},
		bootID:       func() string { return testBootID },
		disk:         dir,
		lastExchange: func() time.Time { return now },
		now:          func() time.Time { return now },
	}, managedID, localID
}

// The state holds everything « Son état » names, assembled when asked:
// versions, revisions, protections, every person and every islet she
// has, the free space; nothing of « Jamais ».
func TestMDMState(t *testing.T) {
	sources, managedID, localID := mdmStateFixture(t)
	s := sources.mdmState()
	if s.Versions.System != "2026.12.1" || len(s.Versions.SystemImages) != 1 || s.Versions.SystemImages[0].Vm != mdmreportv1.SystemVm_SYSTEM_VM_NETWORK || s.Versions.SystemImages[0].Version != "2026.12.2" {
		t.Fatalf("versions: %v", s.Versions)
	}
	if p := s.Protections; !p.AdministratorCode || !p.Tpm || !p.DiskEncrypted || !p.HardenedChain || p.SecureBoot {
		t.Fatalf("protections: %v", p)
	}
	if s.ComputerRevision != 0 || s.OrganizationRevision != 0 || s.FreeDiskBytes == 0 || s.LastExchangeUnix != 1790000000 || s.Update != nil {
		t.Fatalf("state: %v", s)
	}
	// A part of the state it does not know is left out.
	if r := s.StateReturn; r.GetFrom() != "2026.12.2" || r.GetTo() != "2026.12.1" || r.GetAtUnix() != 1790000000 ||
		!slices.Equal(r.GetParts(), []mdmreportv1.StatePart{mdmreportv1.StatePart_STATE_PART_PEOPLE, mdmreportv1.StatePart_STATE_PART_MDM}) {
		t.Fatalf("return: %v", s.StateReturn)
	}
	people := map[string]*mdmreportv1.Person{}
	for _, p := range s.People {
		people[p.Id] = p
	}
	managed, local := people[managedID], people[localID]
	if managed == nil || local == nil {
		t.Fatalf("people: %v", s.People)
	}
	// Three people: the one without a name the computer starts with.
	if len(s.People) != 3 {
		t.Fatalf("people: %v", s.People)
	}
	// The islet without a verified image is given unverified, with its
	// version, without the name the person gave it.
	if !managed.Started || managed.Local || managed.PolicyRevision != 1 || len(managed.Islets) != 2 ||
		!managed.Islets[0].Unverified || managed.Islets[0].Key != "" || managed.Islets[0].Image != "" || managed.Islets[0].Version != "1.0" ||
		managed.Islets[1].Image != "osixia/windows" || managed.Islets[1].Key != "" || managed.Islets[1].Version != "11" || managed.Islets[1].Imposed || managed.Islets[1].Unverified {
		t.Fatalf("person of the MDM: %v", managed)
	}
	if local.Started || !local.Local || local.PolicyRevision != 0 || local.CopiedFrom != "" || len(local.Islets) != 1 ||
		local.Islets[0].Key != "travail" || !local.Islets[0].Imposed || local.Islets[0].Version != "13.2" {
		t.Fatalf("person added here: %v", local)
	}
	if w := local.Islets[0].Withdrawal; w.GetReason() != mdmreportv1.WithdrawalReason_WITHDRAWAL_REASON_NO_LONGER_IMPOSED || w.GetWaits() != mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_SPACE || managed.Islets[1].Withdrawal != nil {
		t.Fatalf("withdrawals: %v, %v", w, managed.Islets)
	}
	if e := local.ErasedIslets; len(managed.ErasedIslets) != 0 || len(e) != 1 || e[0].Key != "web" || e[0].Image != "osixia/internet" || e[0].Reason != mdmreportv1.WithdrawalReason_WITHDRAWAL_REASON_FORBIDDEN || e[0].ErasedUnix != 1790000001 {
		t.Fatalf("erased: %v", e)
	}
	b, err := proto.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"Wifi Maison", "Contenu du coffre", "photos-de-lucie", "mes-impots", "motdepasse", "Maison"} {
		if strings.Contains(string(b), n) {
			t.Errorf("%q given", n)
		}
	}
}

// In an added session: neither the disk nor the chain of Atoll, nor its
// updates.
func TestMDMStateAddedSession(t *testing.T) {
	sources, _, _ := mdmStateFixture(t)
	sources.iso = false
	s := sources.mdmState()
	if s.Protections.DiskEncrypted || s.Protections.HardenedChain || s.Update != nil {
		t.Fatalf("state: %v", s)
	}
}

// The update of the system, as its state tells it: an offer, available;
// prepared, downloaded; published for the next start, pending; a start on
// it that failed, failed.
func TestMDMStateUpdate(t *testing.T) {
	sources, _, _ := mdmStateFixture(t)
	now := sources.now()
	updates := isletupdate.OpenState(filepath.Join(t.TempDir(), "islet-updates.json"))
	sources.updates = updates
	if s := sources.mdmState(); s.Update != nil || s.SystemUpdatedUnix != 0 || s.SystemOutdatedSinceUnix != 0 || s.UpdatesSearchedUnix != 0 {
		t.Fatalf("up to date: %v", s)
	}
	if err := updates.SetSystem(now, "2027.1.1"); err != nil {
		t.Fatal(err)
	}
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_AVAILABLE || u.Version != "2027.1.1" {
		t.Fatalf("available: %v", u)
	}
	commit := strings.Repeat("ab", 32)
	if err := updates.Installed(now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Prepared, not published yet: downloaded, a restart would not try it.
	if err := updates.Ready("2027.1.1", commit, "b"); err != nil {
		t.Fatal(err)
	}
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_DOWNLOADED || u.Version != "2027.1.1" || u.ReadySinceUnix != 0 || u.RestartUntilUnix != 0 {
		t.Fatalf("downloaded: %v", u)
	}
	// Published, always tried at the next start: pending, since when it is
	// ready, and the delay to restart when there is one.
	if err := updates.Published(now, testBootID); err != nil {
		t.Fatal(err)
	}
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_PENDING || u.ReadySinceUnix != now.Unix() || u.RestartUntilUnix != 0 || u.OpeningsBlocked {
		t.Fatalf("ready: %v", u)
	}
	// A later version takes its place, its date kept: downloaded until its
	// own image is published.
	published := false
	sources.published = func(isletupdate.Boot) bool { return published }
	if err := updates.Ready("2027.1.2", commit, "b"); err != nil {
		t.Fatal(err)
	}
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_DOWNLOADED || u.Version != "2027.1.2" || u.ReadySinceUnix != 0 {
		t.Fatalf("replaced: %v", u)
	}
	// Tried by this start, not confirmed yet: its image has another name.
	release := sources.osRelease
	sources.osRelease = filepath.Join(t.TempDir(), "os-release")
	os.WriteFile(sources.osRelease, []byte("IMAGE_VERSION=2027.1.2\n"), 0o644)
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_PENDING {
		t.Fatalf("on trial: %v", u)
	}
	sources.osRelease, published = release, true
	if err := updates.Ready("2027.1.1", commit, "b"); err != nil {
		t.Fatal(err)
	}
	sources.install = func() *agentv1.SystemInstall {
		return &agentv1.SystemInstall{UntilUnix: now.Unix() + 60, Soon: true, Blocked: true}
	}
	if u := sources.mdmState().Update; u.RestartUntilUnix != now.Unix()+60 || !u.OpeningsBlocked {
		t.Fatalf("restart asked: %v", u)
	}
	if err := updates.BootResult(now, commit, false); err != nil {
		t.Fatal(err)
	}
	// A failed update leaves its ages: the MDM sees since when it lacks one.
	if s := sources.mdmState(); s.SystemUpdatedUnix != now.Add(-time.Hour).Unix() || s.SystemOutdatedSinceUnix != now.Unix() {
		t.Fatalf("ages: %v", s)
	}
	if u := sources.mdmState().Update; u.GetStatus() != mdmreportv1.UpdateStatus_UPDATE_STATUS_FAILED || u.Version != "2027.1.1" {
		t.Fatalf("failed: %v", u)
	}
}

// The version of the system: that of our image, else the distribution's.
func TestSystemVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "os-release")
	os.WriteFile(path, []byte("ID=debian\nVERSION_ID=\"13\"\n"), 0o644)
	if v := systemVersion(path); v != "13" {
		t.Fatalf("distribution: %q", v)
	}
	if v := systemVersion(filepath.Join(t.TempDir(), "none")); v != "" {
		t.Fatalf("none: %q", v)
	}
}
