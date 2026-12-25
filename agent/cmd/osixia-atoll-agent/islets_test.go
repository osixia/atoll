package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	"github.com/osixia/atoll/agent/internal/isletupdate"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

type networkDriver struct {
	links map[int]string
	fail  bool
}

func (d *networkDriver) Apply(context.Context, []*agentv1.Vpn) error {
	if d.fail {
		return errors.New("plan refused")
	}
	return nil
}
func (d *networkDriver) Refresh(context.Context, []*agentv1.Vpn) error { return nil }
func (d *networkDriver) Block(context.Context) error                   { return nil }
func (d *networkDriver) Device(string) string                          { return "" }
func (d *networkDriver) Source(string) string                          { return "" }
func (d *networkDriver) SetLocal([]string)                             {}
func (d *networkDriver) SetTunnelsOnly([]string)                       {}
func (d *networkDriver) SetCut([]string)                               {}
func (d *networkDriver) SetMedia([]string, []string)                   {}
func (d *networkDriver) SetEnvironment(index int, id string)           { d.links[index] = id }
func (d *networkDriver) Retry()                                        {}
func (d *networkDriver) Moved()                                        {}

func testIslets(t *testing.T, allowed bool) (*islets, *networkDriver, *[]int) {
	t.Helper()
	dir := t.TempDir()
	trusted, err := envlist.Open(filepath.Join(dir, "environments.json"), []string{"debian", "internet"})
	if err != nil {
		t.Fatal(err)
	}
	d := &networkDriver{links: map[int]string{}}
	network, err := vpn.Open(filepath.Join(dir, "vpns.pb"), trusted.IDs(), d)
	if err != nil {
		t.Fatal(err)
	}
	files, err := openFileSends(testFiles(t, filepath.Join(dir, "files.pb")), trusted.IDs(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	clipboard, err := openClipboardSends(testFiles(t, filepath.Join(dir, "clipboard.pb")), files.envs, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var deleted []int
	return &islets{callVault: imagesAccepted, person: func() string { return "p1" }, allowed: func() bool { return allowed }, trusted: trusted, network: network, files: files, clipboard: clipboard,
		deleteTap: func(_ context.Context, index int) error { deleted = append(deleted, index); return nil }}, d, &deleted
}

// An islet added is trusted everywhere at the index chosen; removed, it is
// forgotten everywhere and its index freed.
func TestAddAndRemoveIslet(t *testing.T) {
	s, d, deleted := testIslets(t, true)
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, nil, "")
	if err != nil || !agentipc.ValidIsletID(id) || d.links[2] != id || !s.files.envs.contains(id) {
		t.Fatalf("added %q %v %v", id, err, d.links)
	}
	if err := s.files.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{id}}); err != nil {
		t.Fatal(err)
	}
	if err := s.remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	rules, _ := s.files.snapshot()
	if _, ok := s.trusted.Index(id); ok || s.files.envs.contains(id) || slices.Contains(rules.NoSend, id) || d.links[2] != "" || !slices.Equal(*deleted, []int{2}) {
		t.Fatalf("not forgotten: %v %v %v %v", d.links, rules.NoSend, *deleted, s.trusted.IDs())
	}
	if s.remove(ctx, "debian") == nil {
		t.Fatal("removed an environment of base")
	}
}

// An islet leaves even when the policy imposes its share of the sends, and
// takes only its own rules with it: nothing the policy gives becomes a choice
// of the person.
func TestRemoveIsletWithImposedSending(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := t.Context()
	id, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	closed := share(false, false, false, true)
	closed.Value.MakeSafe = true
	given := isletsOf(map[string]policy.Islet{id: {FileSending: closed, ClipboardSending: share(false, false, false, true)}})
	s.files.islets, s.clipboard.islets = given, given
	if err := s.files.setRules(&agentv1.FileSending{NoSend: []string{"debian", id}, NoReceive: []string{id}, MakeSafe: []string{id}}); err != nil {
		t.Fatal(err)
	}
	if err := s.remove(ctx, id); err != nil {
		t.Fatalf("not removed: %v", err)
	}
	if r := s.files.rules; !slices.Equal(r.NoSend, []string{"debian"}) || len(r.NoReceive) != 0 || len(r.MakeSafe) != 0 {
		t.Fatalf("rules of the person %v", r)
	}
	if r := s.files.rules; !slices.Equal(r.ChosenIslets, []string{"debian"}) || r.EnabledChosen {
		t.Fatalf("choices of the person %v", r)
	}
	if !proto.Equal(s.clipboard.rules, &agentv1.FileSending{}) {
		t.Fatalf("a removal made a choice: %v", s.clipboard.rules)
	}
}

// Not allowed, nothing is added; a plan refused undoes the islet.
func TestAddIsletRefused(t *testing.T) {
	s, _, _ := testIslets(t, false)
	if _, err := s.add(context.Background(), testManifest, nil, ""); err == nil {
		t.Fatal("added without permission")
	}
	// The policy refuses files without a trusted publisher: an unsigned one
	// is not added, removing stays possible.
	s, _, _ = testIslets(t, true)
	unsigned := true
	s.verifiedOnly = func() bool { return !unsigned }
	id, err := s.add(context.Background(), testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	unsigned = false
	if _, err := s.add(context.Background(), testManifest, nil, ""); err == nil || len(s.trusted.IDs()) != 3 {
		t.Fatalf("added against the policy: %v %v", err, s.trusted.IDs())
	}
	if err := s.remove(context.Background(), id); err != nil {
		t.Fatalf("removal refused: %v", err)
	}
	s, d, _ := testIslets(t, true)
	d.fail = true
	if _, err := s.add(context.Background(), testManifest, nil, ""); err == nil || len(s.trusted.IDs()) != 2 || s.files.envs.contains("islet-00000001") {
		t.Fatalf("half added: %v %v", err, s.trusted.IDs())
	}
}

var resetManifest = []byte(strings.Replace(string(testManifest), `"screens":1`, `"screens":1,"backups":true`, 1))

func TestResetNeedsBackupsEvenWhenRemovalIsAllowed(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := t.Context()
	call := withIslets(func(context.Context, *agentv1.Request) *agentv1.Response { return &agentv1.Response{} }, s)
	public, key, _ := ed25519.GenerateKey(nil)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	for _, signed := range []bool{false, true} {
		for _, raw := range [][]byte{testManifest, resetManifest} {
			var sig []byte
			if signed {
				sig = isletfile.Sign(raw, key)
			}
			id, err := s.add(ctx, raw, sig, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.trusted.SetReference(id, "p1", strings.Repeat("a", 64)); err != nil {
				t.Fatal(err)
			}
			if err := s.trusted.Opened([]string{id}); err != nil {
				t.Fatal(err)
			}
			r := &agentv1.Request{Action: agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET, Environment: id}
			if reply := call(ctx, r); reply.Error != "" {
				t.Fatalf("removal blocked: %s", reply.Error)
			}
			want := string(raw) == string(resetManifest)
			r.ConfirmIsletReset = true
			if reply := call(ctx, r); (reply.Error == "") != want {
				t.Fatalf("signed=%v backups=%v: preflight %q", signed, want, reply.Error)
			}
			if (s.authorizeReset(id) == nil) != want {
				t.Fatalf("signed=%v backups=%v: wrong reset authorization", signed, want)
			}
			if !want {
				r.Action = agentv1.Action_ACTION_COMPLETE_ISLET_RESET
				if reply := call(ctx, r); reply.Error == "" {
					t.Fatal("completion accepted without backups")
				}
				if e, _ := s.entry(id); e.InBaseState() {
					t.Fatal("denied completion discarded the used state")
				}
			}
		}
	}
}

func TestResetAuthorizationKeepsPermissionsAndRequiresTrustedIslet(t *testing.T) {
	ctx := context.Background()
	s, d, deleted := testIslets(t, true)
	id, err := s.add(ctx, resetManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.files.setRules(&agentv1.FileSending{Enabled: true, NoSend: []string{id}}); err != nil {
		t.Fatal(err)
	}
	if err := s.authorizeReset(id); err != nil {
		t.Fatal(err)
	}
	rules, _ := s.files.snapshot()
	if !slices.Contains(rules.NoSend, id) || d.links[2] != id || len(*deleted) != 0 {
		t.Fatal("authorizing reset changed permissions or the slot")
	}
	if s.authorizeReset("debian") == nil || s.authorizeReset("islet-00000999") == nil {
		t.Fatal("unknown or built-in islet authorized")
	}
	// Its removal only: an islet not here at all, nothing guarded for it.
	if s.authorizeRemoval("islet-00000999") != nil || s.authorizeRemoval("debian") == nil || s.authorizeRemoval("../islet-00000009") == nil {
		t.Fatal("removal of an islet not here wrongly decided")
	}
	s.allowed = func() bool { return false }
	if s.authorizeReset(id) == nil || s.authorizeRemoval(id) == nil || s.authorizeRemoval("islet-00000999") == nil {
		t.Fatal("reset or removal authorized against policy")
	}
}

// testManifest is a manifest an islet file could hold, unsigned.
var testManifest = []byte(`{"format":3,"name":"Internet","version":"1","system":"linux","architecture":"amd64","created":"2026-11-01T10:00:00Z","publisher":{"id":"osixia","islet":"internet"},"disk":{"size":1,"capacity":1073741824,"sha256":"` + strings.Repeat("0", 64) + `"},"wishes":{"memoryMiB":1024,"cpus":1,"screens":1}}`)

// The publisher and the islet of a manifest osixia-atoll-agent verified are kept
// with the islet; an unsigned one names nobody, refused on a computer of
// an organisation, as a manifest whose signature does not hold anywhere.
func TestAddIsletVerifiesItsManifest(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), "")
	if e, ok := s.entry(id); err != nil || !ok || e.Publisher != "osixia" || e.PublisherIslet != "internet" {
		t.Fatalf("signed: %+v, %v", e, err)
	}
	id, err = s.add(ctx, testManifest, nil, "")
	if e, ok := s.entry(id); err != nil || !ok || e.Publisher != "" {
		t.Fatalf("unsigned: %+v, %v", e, err)
	}
	bad := isletfile.Sign(testManifest, private)
	bad[len(bad)-1] ^= 1
	if _, err := s.add(ctx, testManifest, bad, ""); err == nil {
		t.Fatal("bad signature accepted")
	}
	if _, err := s.add(ctx, []byte(`{}`), nil, ""); err == nil {
		t.Fatal("invalid manifest accepted")
	}
	s.verifiedOnly = func() bool { return true }
	if _, err := s.add(ctx, testManifest, nil, ""); err == nil {
		t.Fatal("unsigned accepted on a computer of an organisation")
	}
	if _, err := s.add(ctx, testManifest, isletfile.Sign(testManifest, private), ""); err != nil {
		t.Fatalf("signed refused on a computer of an organisation: %v", err)
	}
	if got := len(s.trusted.IDs()); got != 5 {
		t.Fatalf("%d environments, a refused islet kept", got)
	}
}

// An instance of the policy is made only for its entry, of its image, from
// a verified islet, once; the policy keeps it from being made, or from
// being removed. An islet under no instance name follows the computer.
func TestIsletInstalledByThePolicy(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	installed := &policy.Setting[bool]{Value: false, Imposed: true}
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{
			"travail": {Image: "osixia/internet", Installed: installed},
			"autre":   {Image: "osixia/debian", Installed: &policy.Setting[bool]{Value: true, Imposed: true}},
		}}
	}
	ctx := context.Background()
	signed := isletfile.Sign(testManifest, private)
	if _, err := s.add(ctx, testManifest, signed, "travail"); err == nil {
		t.Fatal("an instance the policy refuses added")
	}
	for name, try := range map[string]func() error{
		"no entry":      func() error { _, err := s.add(ctx, testManifest, signed, "perso"); return err },
		"another image": func() error { _, err := s.add(ctx, testManifest, signed, "autre"); return err },
		"not verified":  func() error { _, err := s.add(ctx, testManifest, nil, "travail"); return err },
	} {
		if try() == nil {
			t.Errorf("%s: added", name)
		}
	}
	other, err := s.add(ctx, testManifest, signed, "")
	if err != nil {
		t.Fatalf("an islet the person makes refused: %v", err)
	}
	installed.Value = true
	id, err := s.add(ctx, testManifest, signed, "travail")
	if e, _ := s.entry(id); err != nil || e.Instance != "travail" {
		t.Fatalf("instance %+v, %v", e, err)
	}
	if _, err := s.add(ctx, testManifest, signed, "travail"); err == nil {
		t.Fatal("the same instance twice")
	}
	if err := s.remove(ctx, id); err == nil {
		t.Fatal("an instance the policy requires removed")
	}
	if err := s.remove(ctx, other); err != nil {
		t.Fatalf("an islet of the same image the person made not removed: %v", err)
	}
	installed.Imposed = false
	if err := s.remove(ctx, id); err != nil {
		t.Fatalf("a proposed instance not removed: %v", err)
	}
}

// Changes closed (administrator mode, or isletChanges imposed off): only the
// instance the policy requires is made, by the system.
func TestRequiredInstanceWhenChangesAreClosed(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	s, _, _ := testIslets(t, true)
	s.keys = func() []isletfile.Key { return []isletfile.Key{{Publisher: "osixia", Public: public}} }
	s.allowed = func() bool { return false }
	s.applied = func() policy.Policy {
		return policy.Policy{Islets: map[string]policy.Islet{"travail": {Image: "osixia/internet", Installed: &policy.Setting[bool]{Value: true, Imposed: true}}}}
	}
	ctx := context.Background()
	signed := isletfile.Sign(testManifest, private)
	if _, err := s.add(ctx, testManifest, signed, ""); err == nil {
		t.Fatal("an islet of the person added while changes are closed")
	}
	if _, err := s.add(ctx, testManifest, signed, "travail"); err != nil {
		t.Fatalf("the required instance refused: %v", err)
	}
}

// A managed islet is undefined before anything of it is forgotten: a failure
// keeps it whole, to be removed again.
func TestRemoveManagedIsletUndefinesFirst(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.trusted.BindDomain(id, "p1", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", 64001); err != nil {
		t.Fatal(err)
	}
	var asked []string
	fail := true
	s.removeManaged = func(_ context.Context, e envlist.Entry) error {
		asked = append(asked, e.DomainUUID)
		if fail {
			return errors.New("libvirt unavailable")
		}
		return nil
	}
	if err := s.remove(ctx, id); err == nil {
		t.Fatal("removed although its domain stayed")
	}
	if _, ok := s.trusted.Index(id); !ok || !s.files.envs.contains(id) {
		t.Fatal("forgotten although its domain stayed")
	}
	fail = false
	if err := s.remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.trusted.Index(id); ok || len(asked) != 2 {
		t.Fatalf("not removed: %v", asked)
	}
}

// An unreadable history of the updates stays untouched and no longer
// blocks an addition: the identifier is never given again anyway
// (ARCHITECTURE.md 11.2.4).
func TestRemoveAndAddWithUnreadableHistory(t *testing.T) {
	s, _, _ := testIslets(t, true)
	ctx := context.Background()
	id, err := s.add(ctx, testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "history")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	s.updates = &isletUpdates{state: isletupdate.OpenState(path)}
	if err := s.remove(ctx, id); err != nil {
		t.Fatal(err)
	}
	next, err := s.add(ctx, testManifest, nil, "")
	if err != nil || next == id || !agentipc.ValidIsletID(next) {
		t.Fatalf("addition: %q, %v", next, err)
	}
	if _, ok := s.trusted.Index(id); ok {
		t.Fatal("identifier reused")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "invalid" {
		t.Fatal("history changed")
	}
}

// What fails once the files of the islet are gone is told in plain words, the
// technical error staying in the log.
func TestRemoveIsletTellsNoTechnicalError(t *testing.T) {
	s, _, _ := testIslets(t, true)
	id, err := s.add(t.Context(), testManifest, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("virsh undefine: exit status 1")
	s.consumeInitial = func([]string) error { return failed }
	if err := s.remove(t.Context(), id); !errors.Is(err, failed) || err.Error() != "Cet îlot n’a pas pu être entièrement retiré. Réessayez." {
		t.Fatalf("removal: %v", err)
	}
}

// The checks of a new version that fail are told as one refusal.
func TestOfferRefusedTellsNoTechnicalError(t *testing.T) {
	for _, err := range []error{isletupdate.ErrDisk, isletupdate.ErrOtherIslet, errors.New("catalog: bad signature")} {
		if got := offerRefused(err); got.Error() != errIsletOffer.Error() || !errors.Is(got, err) {
			t.Errorf("%v told as %v", err, got)
		}
	}
	if got := offerRefused(isletupdate.ErrState); got != isletupdate.ErrState {
		t.Errorf("state told as %v", got)
	}
}
