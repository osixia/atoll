package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
)

// testOrg is the CA of an organization made for the tests alone, and
// testMDMKey the key of its MDM, which it certifies.
var (
	testOrg    = orgcatest.New()
	testMDMKey = testOrg.Signer
	testAnchor = MDMAnchor{Authorities: testOrg.Authorities(), Computer: "poste-01"}
)

// received is when a document comes, by the clock of the computer.
func received() orgca.At { return orgca.At{Now: time.Now()} }

func signedMDM(t *testing.T, kind, person string, revision uint64, locks map[string]Lock, document any) []byte {
	t.Helper()
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SignMDM(MDMDocument{Computer: testAnchor.Computer, Kind: kind, Person: person, Revision: revision, Locks: locks, Document: data}, testMDMKey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func on(imposed bool) *Setting[Permission] {
	return &Setting[Permission]{Value: Permission(false), Imposed: imposed}
}

func TestReadMDM(t *testing.T) {
	raw := signedMDM(t, MDMPerson, "p1", 3, map[string]Lock{"usb": LockAll, "camera": LockPerson}, Policy{USB: on(false), Camera: on(false)})
	c, err := ReadMDM(raw, testAnchor, received())
	if err != nil || c.Kind != MDMPerson || c.Person != "p1" || c.Revision != 3 || c.Locks["usb"] != LockAll || c.Policy.USB == nil {
		t.Fatalf("read: %+v %v", c, err)
	}
	var envelope mdmEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	tampered := envelope
	tampered.Payload = []byte(strings.Replace(string(envelope.Payload), `"revision":3`, `"revision":4`, 1))
	other := orgcatest.New()
	resign := func(d MDMDocument) []byte {
		payload, _ := json.Marshal(d)
		out, _ := json.Marshal(mdmEnvelope{Payload: payload, Signature: ed25519.Sign(testMDMKey.Key, mdmMessage(payload)), Certificate: testMDMKey.Certificate})
		return out
	}
	// Signed by one key, carrying the certificate of another of the same
	// CA.
	swapped := envelope
	swapped.Certificate = testOrg.NewSigner().Certificate
	swappedRaw, _ := json.Marshal(swapped)
	unsigned := envelope
	unsigned.Certificate = nil
	unsignedRaw, _ := json.Marshal(unsigned)
	tamperedRaw, _ := json.Marshal(tampered)
	for name, bad := range map[string][]byte{
		"tampered":       tamperedRaw,
		"swapped":        swappedRaw,
		"no certificate": unsignedRaw,
		"unknown field":  []byte(strings.Replace(string(raw), `{"payload"`, `{"extra":1,"payload"`, 1)),
		"too large":      make([]byte, MaxMDMDocument+1),
		"other computer": resign(MDMDocument{Computer: "poste-02", Kind: MDMComputer, Revision: 1, Document: []byte(`{}`)}),
		"no revision":    resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Document: []byte(`{}`)}),
		"unknown kind":   resign(MDMDocument{Computer: "poste-01", Kind: "other", Revision: 1, Document: []byte(`{}`)}),
		"person missing": resign(MDMDocument{Computer: "poste-01", Kind: MDMPerson, Revision: 1, Document: []byte(`{}`)}),
		"unknown lock":   resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Locks: map[string]Lock{"nothing": LockAll}, Document: []byte(`{}`)}),
		"lock level":     resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Locks: map[string]Lock{"export": "some"}, Document: []byte(`{}`)}),
		"mark as lock":   resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Locks: map[string]Lock{"lifted": LockAll}, Document: []byte(`{}`)}),
		"imposed":        resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Document: []byte(`{"export":{"value":false,"imposed":true}}`)}),
		"imposed all":    resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Document: []byte(`{"imposed":true}`)}),
		"lifted":         resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Document: []byte(`{"lifted":["export"]}`)}),
		"organization":   resign(MDMDocument{Computer: "poste-01", Kind: MDMOrganization, Revision: 1, Locks: map[string]Lock{"name": LockAll}, Document: []byte(`{"name":"Exemple"}`)}),
		"invalid value":  resign(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Document: []byte(`{"batteryWarning":{"value":900}}`)}),
	} {
		if _, err := ReadMDM(bad, testAnchor, received()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadMDM(raw, MDMAnchor{Authorities: other.Authorities(), Computer: "poste-01"}, received()); err == nil {
		t.Error("another CA accepted")
	}
	// Its certificate expired: refused on receipt, read again once kept.
	if _, err := ReadMDM(raw, testAnchor, orgca.At{Now: time.Date(2101, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Error("expired certificate accepted")
	}
	if _, err := ReadMDM(raw, testAnchor, orgca.Kept); err != nil {
		t.Errorf("kept document refused: %v", err)
	}
	if _, err := SignMDM(MDMDocument{Computer: "poste-01", Kind: MDMComputer, Revision: 1, Document: []byte(`{}`)}, orgca.Signer{Key: testMDMKey.Key, Certificate: other.Signer.Certificate}); err == nil {
		t.Error("signed with the certificate of another key")
	}
}

// The identifier of a person is bounded for the MDM that signs and on
// receipt; a document kept since before that bound is still read, for the
// computer to start.
func TestMDMPersonIDBound(t *testing.T) {
	long, longer := strings.Repeat("a", MaxPersonID), strings.Repeat("a", MaxPersonID+1)
	if _, err := ReadMDM(signedMDM(t, MDMPerson, long, 1, nil, Policy{}), testAnchor, received()); err != nil {
		t.Fatalf("%d characters: %v", len(long), err)
	}
	d := MDMDocument{Computer: "poste-01", Kind: MDMPerson, Person: longer, Revision: 1, Document: []byte(`{}`)}
	if _, err := SignMDM(d, testMDMKey); err == nil {
		t.Error("signed past the bound")
	}
	payload, _ := json.Marshal(d)
	raw, _ := json.Marshal(mdmEnvelope{Payload: payload, Signature: ed25519.Sign(testMDMKey.Key, mdmMessage(payload)), Certificate: testMDMKey.Certificate})
	if _, err := ReadMDM(raw, testAnchor, received()); err == nil {
		t.Error("received past the bound")
	}
	if _, err := ReadCopiedMDM(raw, testAnchor, received()); err == nil {
		t.Error("copy received past the bound")
	}
	if _, err := ReadKeptMDM(raw, testAnchor); err != nil {
		t.Errorf("kept, not read again: %v", err)
	}
	for _, bad := range []string{"", "P1", "p-1", "p1\n", longer} {
		if ValidMDMPerson(bad) {
			t.Errorf("%q valid", bad)
		}
	}
}

// The value in force, setting by setting (ARCHITECTURE.md 8.2).
func TestResolvePolicy(t *testing.T) {
	m := &MDMLayer[Policy]{
		Document: Policy{USB: on(false), Camera: on(false), Microphone: on(false), Speakers: on(false), WiFi: on(false), IsletFilesDisabled: true},
		Locks:    map[string]Lock{"usb": LockAll, "camera": LockPerson, "microphone": LockPerson, "isletFilesDisabled": LockPerson},
	}
	allowed := &Setting[Permission]{Value: Permission(true), Imposed: true}
	local := Policy{
		USB:      allowed,                                       // under a lock for everyone: the MDM's
		Camera:   allowed,                                       // imposed by the administrator over a lock for the person
		Speakers: &Setting[Permission]{Value: Permission(true)}, // a default of the administrator over the MDM's
		Lifted:   []string{"microphone"},                        // a lock for the person lifted, no value
	}
	p := ResolvePolicy(local, m)
	switch {
	case !reflect.DeepEqual(p.USB, on(true)):
		t.Errorf("usb %+v", p.USB)
	case !reflect.DeepEqual(p.Camera, allowed):
		t.Errorf("camera %+v", p.Camera)
	case p.Microphone != nil:
		t.Errorf("microphone lifted %+v", p.Microphone)
	case !reflect.DeepEqual(p.Speakers, &Setting[Permission]{Value: Permission(true)}):
		t.Errorf("speakers %+v", p.Speakers)
	case !reflect.DeepEqual(p.WiFi, on(false)):
		t.Errorf("free value of the MDM, a default: %+v", p.WiFi)
	case !p.IsletFilesDisabled:
		t.Error("rule locked for the person not applied")
	case !reflect.DeepEqual(p.Locked, map[string]Lock{"usb": LockAll, "isletFilesDisabled": LockPerson}):
		t.Errorf("locked %v", p.Locked)
	case p.Lifted != nil:
		t.Errorf("lifted shown %v", p.Lifted)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	// Without an MDM, the administrator's document as it is.
	if got := ResolvePolicy(Policy{USB: allowed, Lifted: []string{"usb"}}, nil); !reflect.DeepEqual(got, Policy{USB: allowed}) {
		t.Errorf("without MDM %+v", got)
	}
	// An administrator imposing all at once still yields to a lock for
	// everyone, and wins over one for the person.
	got := ResolvePolicy(Policy{Imposed: true, USB: &Setting[Permission]{Value: Permission(true)}, Camera: &Setting[Permission]{Value: Permission(true)}}, m)
	if !reflect.DeepEqual(got.USB, on(true)) || !reflect.DeepEqual(got.Camera, allowed) {
		t.Errorf("imposed all: %+v %+v", got.USB, got.Camera)
	}
}

func TestLocalizePolicy(t *testing.T) {
	m := &MDMLayer[Policy]{
		Document: Policy{USB: on(false), Camera: on(false), WiFi: on(false)},
		Locks:    map[string]Lock{"usb": LockAll, "camera": LockPerson},
	}
	allowed := &Setting[Permission]{Value: Permission(true), Imposed: true}
	former := Policy{KeyboardLayout: &Setting[string]{Value: "fr"}}
	shown := ResolvePolicy(former, m)
	// Read and written back: the same document of the administrator.
	if next, err := LocalizePolicy(former, shown, m, Administer); err != nil || !reflect.DeepEqual(next, former) {
		t.Fatalf("round trip %+v %v", next, err)
	}
	// A lock for everyone: refused to the administrator, kept at an import.
	asked := shown
	asked.USB = allowed
	if _, err := LocalizePolicy(former, asked, m, Administer); !errors.Is(err, ErrLockedByOrganization) {
		t.Fatalf("lock for everyone changed: %v", err)
	}
	if next, err := LocalizePolicy(former, asked, m, Import); err != nil || next.USB != nil {
		t.Fatalf("import over a lock for everyone %+v %v", next.USB, err)
	}
	// A lock for the person: lifted by a value proposed or none, replaced
	// by a value imposed; never by an import.
	asked = shown
	asked.Camera = &Setting[Permission]{Value: Permission(true)}
	next, err := LocalizePolicy(former, asked, m, Administer)
	if err != nil || !slices.Equal(next.Lifted, []string{"camera"}) || !reflect.DeepEqual(ResolvePolicy(next, m).Camera, asked.Camera) {
		t.Fatalf("lifted %+v %v", next, err)
	}
	asked.Camera = nil
	if next, err = LocalizePolicy(former, asked, m, Administer); err != nil || !slices.Equal(next.Lifted, []string{"camera"}) || ResolvePolicy(next, m).Camera != nil {
		t.Fatalf("lifted without value %+v %v", next, err)
	}
	// Locked again: the MDM's value imposed again.
	again := ResolvePolicy(next, m)
	again.Camera = on(true)
	if next, err = LocalizePolicy(next, again, m, Administer); err != nil || next.Lifted != nil || next.Camera != nil {
		t.Fatalf("locked again %+v %v", next, err)
	}
	asked = shown
	asked.Camera = allowed
	if next, err := LocalizePolicy(former, asked, m, Import); err != nil || next.Camera != nil {
		t.Fatalf("import over a lock for the person %+v %v", next.Camera, err)
	}
	// A free value: the administrator's replaces it, then imposes it.
	asked = shown
	asked.WiFi = allowed
	if next, err := LocalizePolicy(former, asked, m, Administer); err != nil || !reflect.DeepEqual(next.WiFi, allowed) || next.Lifted != nil {
		t.Fatalf("free value imposed %+v %v", next, err)
	}
	asked.WiFi = nil
	if next, err := LocalizePolicy(former, asked, m, Administer); err != nil || !slices.Equal(next.Lifted, []string{"wifi"}) || ResolvePolicy(next, m).WiFi != nil {
		t.Fatalf("free value removed %+v %v", next, err)
	}
	// Without an MDM, as asked, its marks aside.
	asked = Policy{USB: allowed, Lifted: []string{"usb"}, Locked: map[string]Lock{"usb": LockAll}}
	if next, err := LocalizePolicy(former, asked, nil, Administer); err != nil || !reflect.DeepEqual(next, Policy{USB: allowed}) {
		t.Fatalf("without MDM %+v %v", next, err)
	}
}

func TestLocalizeComputer(t *testing.T) {
	m := &MDMLayer[Computer]{
		Document: Computer{Export: &Setting[bool]{Value: false}, StartSound: &Setting[bool]{Value: false}, BlockedModules: &Setting[[]string]{Value: []string{"usb_storage"}}},
		Locks:    map[string]Lock{"export": LockPerson, "blockedModules": LockAll},
	}
	former := Computer{}
	shown := ResolveComputer(former, m)
	if shown.ExportAllowed() || shown.StartSoundOn() || !reflect.DeepEqual(shown.Locked, map[string]Lock{"export": LockPerson, "blockedModules": LockAll}) {
		t.Fatalf("in force %+v", shown)
	}
	asked := shown
	asked.BlockedModules = nil
	if _, err := LocalizeComputer(former, asked, m, Administer); !errors.Is(err, ErrLockedByOrganization) {
		t.Fatalf("modules locked for everyone: %v", err)
	}
	asked = shown
	asked.Export = &Setting[bool]{Value: true}
	asked.StartSound = &Setting[bool]{Value: true}
	next, err := LocalizeComputer(former, asked, m, Administer)
	if err != nil || !slices.Equal(next.Lifted, []string{"export"}) || next.StartSound == nil || !next.StartSound.Value {
		t.Fatalf("lifted %+v %v", next, err)
	}
	if now := ResolveComputer(next, m); !now.ExportAllowed() || !now.StartSoundOn() || now.Locked["export"] != "" {
		t.Fatalf("after lifting %+v", now)
	}
	// The administrator imposing all at once: folded, each setting its own.
	if got := (Computer{Imposed: true, Export: &Setting[bool]{Value: true}}).Normalized(); got.Imposed || !got.Export.Imposed {
		t.Fatalf("normalized %+v", got)
	}
}

func TestResolveOrganization(t *testing.T) {
	first, second := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	local := Organization{Name: "Maison", RevokedKeys: []string{first}}
	if got := ResolveOrganization(local, nil, false); !reflect.DeepEqual(got, local) {
		t.Fatalf("without MDM %+v", got)
	}
	got := ResolveOrganization(local, &Organization{Name: "Exemple", RevokedKeys: []string{second}}, true)
	if got.Name != "Exemple" || !slices.Equal(got.RevokedKeys, []string{second, first}) || got.Locked["name"] != LockAll || got.Locked["revokedKeys"] != LockAll {
		t.Fatalf("with MDM %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
	if SetBy(got.Locked, "name") != SetByOrganization || SetBy(nil, "name") != SetByAdministrator {
		t.Fatal("set by")
	}
}

// Every top-level setting of a policy is folded by Normalized, so that a
// policy imposing all at once meets the locks of the MDM setting by
// setting.
func TestNormalizedFoldsEverySetting(t *testing.T) {
	var p Policy
	v := reflect.ValueOf(&p).Elem()
	for _, f := range documentFields(v.Type()) {
		if f.setting {
			v.Field(f.index).Set(reflect.New(v.Field(f.index).Type().Elem()))
		}
	}
	p.Imposed = true
	n := reflect.ValueOf(p.Normalized())
	for _, f := range documentFields(v.Type()) {
		if f.setting && !n.Field(f.index).Interface().(settingValue).imposedMark() {
			t.Errorf("%s not folded", f.key)
		}
	}
}

// A policy of the MDM with settings inside its maps, read and written back
// unchanged: nothing refused.
func TestLocalizeNested(t *testing.T) {
	raw := signedMDM(t, MDMPerson, "p1", 1, map[string]Lock{"wifiNetworks": LockAll, "islets": LockAll}, json.RawMessage(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"open"}}},"islets":{"travail":{"image":"osixia/debian","usb":{"value":false}}}}`))
	c, err := ReadMDM(raw, testAnchor, received())
	if err != nil {
		t.Fatal(err)
	}
	m := &MDMLayer[Policy]{Document: c.Policy, Locks: c.Locks}
	shown := ResolvePolicy(Policy{}, m)
	data, err := json.Marshal(shown.WithoutSecrets())
	if err != nil {
		t.Fatal(err)
	}
	asked, err := ParseKeeping(data, shown)
	if err != nil {
		t.Fatal(err)
	}
	if next, err := LocalizePolicy(Policy{}, asked, m, Administer); err != nil || !reflect.DeepEqual(next, Policy{}) {
		t.Fatalf("round trip %+v %v", next, err)
	}
	asked.Islets = nil
	if _, err := LocalizePolicy(Policy{}, asked, m, Administer); !errors.Is(err, ErrLockedByOrganization) {
		t.Fatalf("islets locked for everyone removed: %v", err)
	}
}

// Documents of the MDM with empty maps and lists, which their JSON leaves
// out: read by the interface, written back with another setting changed,
// nothing refused nor lifted, for a lock for everyone and for the person.
func TestLocalizeAfterJSON(t *testing.T) {
	raw := signedMDM(t, MDMPerson, "p1", 1, map[string]Lock{"islets": LockAll, "fileSending": LockPerson},
		json.RawMessage(`{"islets":{},"fileSending":{"value":{"enabled":true,"noSend":[]}}}`))
	c, err := ReadMDM(raw, testAnchor, received())
	if err != nil {
		t.Fatal(err)
	}
	m := &MDMLayer[Policy]{Document: c.Policy, Locks: c.Locks}
	data, err := json.Marshal(ResolvePolicy(Policy{}, m).WithoutSecrets())
	if err != nil {
		t.Fatal(err)
	}
	asked, err := ParseShown(data)
	if err != nil {
		t.Fatal(err)
	}
	asked.KeyboardLayout = &Setting[string]{Value: "fr"}
	next, err := LocalizePolicy(Policy{}, asked, m, Administer)
	if err != nil || !reflect.DeepEqual(next, Policy{KeyboardLayout: asked.KeyboardLayout}) {
		t.Fatalf("policy %+v %v", next, err)
	}
	raw = signedMDM(t, MDMComputer, "", 1, map[string]Lock{"blockedModules": LockAll, "inventoryNumber": LockPerson},
		json.RawMessage(`{"blockedModules":{"value":[]},"inventoryNumber":{"value":"INV-1"}}`))
	if c, err = ReadMDM(raw, testAnchor, received()); err != nil {
		t.Fatal(err)
	}
	mc := &MDMLayer[Computer]{Document: c.Computer, Locks: c.Locks}
	if data, err = json.Marshal(ResolveComputer(Computer{}, mc)); err != nil {
		t.Fatal(err)
	}
	computer, err := ParseComputer(data)
	if err != nil {
		t.Fatal(err)
	}
	computer.PublicName = &Setting[string]{Value: "Portable de Lucie"}
	nextComputer, err := LocalizeComputer(Computer{}, computer, mc, Administer)
	if err != nil || !reflect.DeepEqual(nextComputer, Computer{PublicName: computer.PublicName}) {
		t.Fatalf("computer %+v %v", nextComputer, err)
	}
}

func TestCatalogTokenLocks(t *testing.T) {
	for _, c := range []struct {
		catalogs, tokens Lock
		valid            bool
	}{
		{"", "", true}, {LockAll, "", true}, {LockAll, LockAll, true}, {"", LockAll, false},
		{LockPerson, LockAll, false}, {LockPerson, LockPerson, true}, {LockAll, LockPerson, true}, {"", LockPerson, false},
	} {
		locks := map[string]Lock{}
		if c.catalogs != "" {
			locks["catalogs"] = c.catalogs
		}
		if c.tokens != "" {
			locks[CatalogTokensLock] = c.tokens
		}
		_, err := SignMDM(MDMDocument{Computer: testAnchor.Computer, Kind: MDMPerson, Person: "p1", Revision: 1, Locks: locks, Document: []byte(`{}`)}, testMDMKey)
		if (err == nil) != c.valid {
			t.Fatalf("locks %v: %v", locks, err)
		}
	}
	if _, err := Parse([]byte(`{"catalogTokens":"invalid"}`)); err == nil {
		t.Fatal("token accepted in policy")
	}
}

func TestNetworkLocks(t *testing.T) {
	for _, lock := range []Lock{"", LockPerson, LockAll} {
		locks := map[string]Lock{}
		if lock != "" {
			locks["wifiNetworks"], locks["cableAccount"] = lock, lock
		}
		raw := signedMDM(t, MDMPerson, "p1", 1, locks, json.RawMessage(`{"wifiNetworks":{"bureau":{"value":{"ssid":"Bureau","security":"open"}}},"cableAccount":{"value":{"method":"peap","domain":"radius.example.org"}}}`))
		doc, err := ReadMDM(raw, testAnchor, received())
		if err != nil {
			t.Fatal(err)
		}
		layer := &MDMLayer[Policy]{Document: doc.Policy, Locks: doc.Locks}
		effective := ResolvePolicy(Policy{}, layer)
		if effective.OrgWiFisNow()["bureau"].Imposed != (lock != "") || effective.CableAccountNow().Imposed != (lock != "") {
			t.Fatalf("lock %q ignored", lock)
		}
		if lock == "" {
			continue
		}
		asked := effective
		asked.WiFiNetworks = effective.OrgWiFisNow()
		w := asked.WiFiNetworks["bureau"]
		w.Imposed = false
		asked.WiFiNetworks["bureau"] = w
		asked.CableAccount = effective.CableAccountNow()
		asked.CableAccount.Imposed = false
		local, err := LocalizePolicy(Policy{}, asked, layer, Administer)
		if lock == LockAll {
			if !errors.Is(err, ErrLockedByOrganization) {
				t.Fatalf("lifted a lock for everyone: %v", err)
			}
			continue
		}
		again := ResolvePolicy(local, layer)
		if err != nil || again.OrgWiFisNow()["bureau"].Imposed || again.CableAccountNow().Imposed {
			t.Fatalf("administrator could not lift: %v", err)
		}
		if !ResolvePolicy(Policy{}, layer).OrgWiFisNow()["bureau"].Imposed {
			t.Fatal("modified MDM layer")
		}
	}
}

// Locked for everyone, what the administrator fixed or lifted goes; the
// rest stays, the value in force the same.
func TestWithoutLockedForAll(t *testing.T) {
	on := &Setting[Permission]{Value: true, Imposed: true}
	local := Policy{Camera: on, USB: on, WiFi: on, Lifted: []string{"bluetooth", "camera", "microphone"}}
	locks := map[string]Lock{"camera": LockAll, "microphone": LockAll, "usb": LockPerson}
	m := &MDMLayer[Policy]{Document: Policy{Camera: &Setting[Permission]{}, Microphone: &Setting[Permission]{}}, Locks: locks}
	got, cleared := WithoutLockedForAll(local, locks)
	if !slices.Equal(cleared, []string{"camera", "microphone"}) || got.Camera != nil || got.USB != on || got.WiFi != on || !slices.Equal(got.Lifted, []string{"bluetooth"}) {
		t.Fatalf("cleared %v: %+v", cleared, got)
	}
	if local.Camera != on || len(local.Lifted) != 3 {
		t.Fatal("the document given changed")
	}
	if !reflect.DeepEqual(ResolvePolicy(got, m), ResolvePolicy(local, m)) {
		t.Fatal("value in force changed")
	}
	if again, cleared := WithoutLockedForAll(got, locks); cleared != nil || !reflect.DeepEqual(again, got) {
		t.Fatalf("cleared twice: %v", cleared)
	}
	c, cleared := WithoutLockedForAll(Computer{Lifted: []string{"export"}}, map[string]Lock{"export": LockAll})
	if !slices.Equal(cleared, []string{"export"}) || c.Lifted != nil {
		t.Fatalf("computer %v %+v", cleared, c)
	}
}

// The rules of devices, only ever imposed, come from the MDM under a lock,
// which imposes them, for the person or for everyone; refused without it.
// Those of an islet say it themselves, the lock being that of the whole list.
func TestMDMDeviceRules(t *testing.T) {
	const parts = `"usbKindsOff":{"value":["usb/storage"]},"bluetoothKindsOff":{"value":["bluetooth/phone"]},"allowedDevices":{"value":[]},"deniedDevices":{"value":[]}`
	keys := []string{"usbKindsOff", "bluetoothKindsOff", "allowedDevices", "deniedDevices"}
	read := func(document string, locks map[string]Lock) (CheckedMDM, error) {
		raw, err := SignMDM(MDMDocument{Computer: testAnchor.Computer, Kind: MDMPerson, Person: "p1", Revision: 1, Locks: locks, Document: []byte(document)}, testMDMKey)
		if err != nil {
			return CheckedMDM{}, err
		}
		return ReadMDM(raw, testAnchor, received())
	}
	for _, lock := range []Lock{LockPerson, LockAll} {
		locks := map[string]Lock{}
		for _, key := range keys {
			locks[key] = lock
		}
		c, err := read("{"+parts+"}", locks)
		if err != nil {
			t.Fatalf("%s: %v", lock, err)
		}
		p := ResolvePolicy(Policy{}, &MDMLayer[Policy]{Document: c.Policy, Locks: c.Locks})
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: in force: %v", lock, err)
		}
		if r := p.DevicesNow(); r == nil || len(r.Value.Off) != 2 || p.Locked["usbKindsOff"] != lock {
			t.Fatalf("%s: rules in force %v, locks %v", lock, r, p.Locked)
		}
		for _, key := range keys {
			less := map[string]Lock{}
			for _, k := range keys {
				if k != key {
					less[k] = lock
				}
			}
			if _, err := read("{"+parts+"}", less); err == nil {
				t.Fatalf("%s without its lock accepted", key)
			}
		}
	}
	if _, err := read(`{"usbKindsOff":{"value":["bluetooth/phone"]}}`, map[string]Lock{"usbKindsOff": LockAll}); err == nil {
		t.Fatal("a kind of another bus accepted")
	}
	islet := func(imposed string) string {
		return `{"islets":{"bureau":{"image":"osixia/debian","usbKindsOff":{"value":["usb/storage"]` + imposed + `}}}}`
	}
	for _, locks := range []map[string]Lock{nil, {"islets": LockPerson}, {"islets": LockAll}} {
		c, err := read(islet(`,"imposed":true`), locks)
		if err != nil {
			t.Fatalf("islet, %v: %v", locks, err)
		}
		p := ResolvePolicy(Policy{}, &MDMLayer[Policy]{Document: c.Policy, Locks: c.Locks})
		if s := p.Islets["bureau"].USBKindsOff; s == nil || !s.Imposed {
			t.Fatalf("islet, %v: %v", locks, s)
		}
		if _, err := read(islet(""), locks); err == nil {
			t.Fatalf("islet, %v: a rule only proposed accepted", locks)
		}
	}
}
