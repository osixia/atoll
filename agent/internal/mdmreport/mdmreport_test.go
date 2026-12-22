package mdmreport

import (
	"slices"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Texts of « Jamais » (ARCHITECTURE.md 7.3) slipped into every input that
// takes a text: none may come out.
var never = []string{"MotDePasse-Secret", "Wifi Maison", "https://example.org/page", "48.85,2.35", "Contenu du coffre"}

func inputs() Inputs {
	return Inputs{
		Atoll:                "1.4.0",
		System:               never[0],
		SystemImages:         map[mdmreportv1.SystemVm]string{mdmreportv1.SystemVm_SYSTEM_VM_NETWORK: "2026.12.1", mdmreportv1.SystemVm_SYSTEM_VM_USB: never[1], 99: "1.0"},
		Update:               &Update{Status: mdmreportv1.UpdateStatus_UPDATE_STATUS_DEFERRED, Version: "1.5.0", DeferredUntil: time.Unix(1800000000, 0)},
		OrganizationRevision: 3, ComputerRevision: 2,
		Protections:   Protections{SecureBoot: true, TPM: true, AdministratorCode: true},
		FreeDiskBytes: 1 << 30,
		LastExchange:  time.Unix(1790000000, 0),
		People: []Person{
			{ID: "p2", Started: true, PolicyRevision: 7, Islets: []Islet{
				{Key: "travail", Image: "osixia/debian", Version: "13.2", Imposed: true},
				{Key: "mes-impots", Image: "osixia/windows", Version: "11"},
				{Key: never[2], Image: never[3], Version: never[4]},
			}},
			{ID: "p1"},
			{ID: "Lucie Martin", Started: true},
		},
	}
}

// Every islet, those added without their key, one without a verified
// image given unverified. A person without an
// identifier of the MDM, a version that does not read, a system VM
// unknown: left out.
func TestState(t *testing.T) {
	s := State(inputs())
	if s.Versions.Atoll != "1.4.0" || s.Versions.System != "" || len(s.Versions.SystemImages) != 1 || s.Versions.SystemImages[0].Version != "2026.12.1" {
		t.Fatalf("versions: %v", s.Versions)
	}
	if s.Update.Status != mdmreportv1.UpdateStatus_UPDATE_STATUS_DEFERRED || s.Update.DeferredUntilUnix != 1800000000 || s.Update.Version != "1.5.0" {
		t.Fatalf("update: %v", s.Update)
	}
	if !s.Protections.AdministratorCode || s.OrganizationRevision != 3 || s.ComputerRevision != 2 || s.FreeDiskBytes != 1<<30 || s.LastExchangeUnix != 1790000000 {
		t.Fatalf("state: %v", s)
	}
	if len(s.People) != 2 || s.People[0].Id != "p1" || s.People[1].Id != "p2" || !s.People[1].Started || s.People[1].PolicyRevision != 7 {
		t.Fatalf("people: %v", s.People)
	}
	got := s.People[1].Islets
	if len(got) != 3 || !got[0].Unverified || got[0].Key != "" || got[0].Image != "" || got[0].Version != "" ||
		got[1].Key != "travail" || got[1].Image != "osixia/debian" || got[1].Version != "13.2" || !got[1].Imposed || got[1].Unverified ||
		got[2].Image != "osixia/windows" || got[2].Key != "" || got[2].Version != "11" || got[2].Imposed || got[2].Unverified {
		t.Fatalf("islets: %v", got)
	}
	noneOfNever(t, s)
}

func TestEvents(t *testing.T) {
	at := time.Unix(1790000000, 0)
	send := Event{Time: at, FileSend: &FileSend{Files: 3, Bytes: 4096, Outcome: agentv1.FileSendState_OUTCOME_SENT,
		Paths: []string{"Documents/rapport.odt", "photo.jpg", "dossier/" + never[1] + "\x1b[2J"}}}
	e, ok := Convert(send)
	f := e.GetFileSend()
	if !ok || e.TimeUnix != 1790000000 || f.Files != 3 || f.Bytes != 4096 || f.Outcome != mdmreportv1.SendOutcome_SEND_OUTCOME_SENT ||
		!slices.Equal(f.Names, []string{"rapport.odt", "photo.jpg"}) || f.NamesOmitted != 1 {
		t.Fatalf("send: %v", e)
	}
	noneOfNever(t, e)
	if e, _ := Convert(Event{FileSend: &FileSend{Refused: true}}); e.GetFileSend().Outcome != mdmreportv1.SendOutcome_SEND_OUTCOME_REFUSED {
		t.Fatalf("refused: %v", e)
	}

	device := Event{Time: at, Device: &Device{Bus: "usb", Kind: "storage", Used: true, Serial: "AB12CD34"}}
	e, _ = Convert(device)
	d := e.GetDevice()
	if d.Bus != mdmreportv1.DeviceBus_DEVICE_BUS_USB || d.Kind != mdmreportv1.DeviceKind_DEVICE_KIND_STORAGE || d.Decision != mdmreportv1.Decision_DECISION_USED || d.Serial != "AB12CD34" {
		t.Fatalf("device: %v", d)
	}
	e, _ = Convert(Event{Device: &Device{Bus: "usb", Kind: "unknown", Serial: never[1]}})
	if d := e.GetDevice(); d.Serial != "" || d.Kind != mdmreportv1.DeviceKind_DEVICE_KIND_UNSPECIFIED || d.Decision != mdmreportv1.Decision_DECISION_REFUSED {
		t.Fatalf("serial with a space, kind unknown: %v", d)
	}
	if e, _ := Convert(Event{Device: &Device{Bus: "usb", Kind: "storage", Serial: strings.Repeat("A", MaxSerial+1)}}); e.GetDevice().Serial != "" {
		t.Fatal("serial too long")
	}

	e, ok = Convert(Event{Policy: &PolicyChange{Document: "person", Person: "p1", By: mdmreportv1.ChangedBy_CHANGED_BY_MDM}})
	if !ok || e.GetPolicyChange().Person != "p1" || e.GetPolicyChange().Document != mdmreportv1.DocumentKind_DOCUMENT_KIND_PERSON {
		t.Fatalf("policy: %v", e)
	}
	if e, _ := Convert(Event{Policy: &PolicyChange{Document: "person", Person: never[0]}}); e.GetPolicyChange().Person != "" {
		t.Fatal("a person not of the MDM given")
	}
	if _, ok := Convert(Event{Policy: &PolicyChange{Document: "other"}}); ok {
		t.Fatal("document unknown")
	}
	if e, ok := Convert(Event{Admin: mdmreportv1.AdminKind_ADMIN_KIND_CODE_REFUSED}); !ok || e.GetAdmin().Kind != mdmreportv1.AdminKind_ADMIN_KIND_CODE_REFUSED {
		t.Fatal("admin")
	}
	if _, ok := Convert(Event{Admin: 99}); ok {
		t.Fatal("admin kind unknown")
	}
	if _, ok := Convert(Event{}); ok {
		t.Fatal("event of no kind")
	}
}

// The names of one send are bounded in number and in bytes.
func TestNamesBounded(t *testing.T) {
	paths := make([]string, MaxNames+10)
	for i := range paths {
		paths[i] = "f.txt"
	}
	e, _ := Convert(Event{FileSend: &FileSend{Paths: paths}})
	if f := e.GetFileSend(); len(f.Names) != MaxNames || f.NamesOmitted != 10 {
		t.Fatalf("%d names, %d omitted", len(f.Names), f.NamesOmitted)
	}
	long := strings.Repeat("a", 250)
	paths = make([]string, MaxNamesBytes/250+5)
	for i := range paths {
		paths[i] = long
	}
	e, _ = Convert(Event{FileSend: &FileSend{Paths: paths}})
	size := 0
	for _, n := range e.GetFileSend().Names {
		size += len(n)
	}
	if size > MaxNamesBytes || e.GetFileSend().NamesOmitted == 0 {
		t.Fatalf("%d bytes of names", size)
	}
}

// The contract has no field for « Jamais »: no bytes, and the texts are
// only those reviewed here, each checked by a pattern or bounded in
// mdmreport.go. A new text field fails this test until reviewed.
func TestNoFieldForNever(t *testing.T) {
	want := []string{
		"osixia.atoll.mdmreport.v1.DeviceDecision.serial",
		"osixia.atoll.mdmreport.v1.FileSend.names",
		"osixia.atoll.mdmreport.v1.Islet.image",
		"osixia.atoll.mdmreport.v1.Islet.key",
		"osixia.atoll.mdmreport.v1.Islet.version",
		"osixia.atoll.mdmreport.v1.Person.copied_from",
		"osixia.atoll.mdmreport.v1.Person.id",
		"osixia.atoll.mdmreport.v1.PolicyChange.person",
		"osixia.atoll.mdmreport.v1.SystemImage.version",
		"osixia.atoll.mdmreport.v1.SystemUpdate.version",
		"osixia.atoll.mdmreport.v1.Versions.atoll",
		"osixia.atoll.mdmreport.v1.Versions.system",
	}
	var texts []string
	messages := mdmreportv1.File_osixia_atoll_mdmreport_v1_mdmreport_proto.Messages()
	for i := range messages.Len() {
		fields := messages.Get(i).Fields()
		for j := range fields.Len() {
			f := fields.Get(j)
			switch f.Kind() {
			case protoreflect.StringKind:
				texts = append(texts, string(f.FullName()))
			case protoreflect.BytesKind, protoreflect.GroupKind:
				t.Errorf("%s: %v", f.FullName(), f.Kind())
			case protoreflect.MessageKind:
				if f.Message().ParentFile() != messages.Get(i).ParentFile() {
					t.Errorf("%s: a message from elsewhere", f.FullName())
				}
			}
		}
	}
	slices.Sort(texts)
	if !slices.Equal(texts, want) {
		t.Fatalf("text fields:\n%s", strings.Join(texts, "\n"))
	}
}

func noneOfNever(t *testing.T, m proto.Message) {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range never {
		if strings.Contains(string(b), n) {
			t.Errorf("%q given", n)
		}
	}
}

// A person added on the computer is said local, with the person whose
// rules of the MDM she holds a copy of; a name that is not an identifier
// is left out, and a person of the MDM copies nothing.
func TestStateLocalPeople(t *testing.T) {
	s := State(Inputs{People: []Person{
		{ID: "p3", Local: true, CopiedFrom: "p1"},
		{ID: "p4", Local: true},
		{ID: "p5", Local: true, CopiedFrom: never[1]},
		{ID: "p6", CopiedFrom: "p1"},
	}})
	if len(s.People) != 4 {
		t.Fatalf("people: %v", s.People)
	}
	for i, want := range []struct {
		local bool
		from  string
	}{{true, "p1"}, {true, ""}, {true, ""}, {false, ""}} {
		if p := s.People[i]; p.Local != want.local || p.CopiedFrom != want.from {
			t.Fatalf("%s: %v", p.Id, p)
		}
	}
	noneOfNever(t, s)
}

// An islet without a verified image is given unverified, with its version
// if it reads, never with the name the person gave it nor its key, even
// imposed.
func TestStateUnverifiedIslet(t *testing.T) {
	s := State(Inputs{People: []Person{{ID: "p1", Islets: []Islet{
		{Key: "photos-de-lucie", Version: "2.1"},
		{Key: "compta-lucie", Image: "Compta de Lucie", Version: "1.0", Imposed: true},
		{Key: "brouillon-lucie"},
	}}}})
	got := s.People[0].Islets
	if len(got) != 3 {
		t.Fatalf("islets: %v", got)
	}
	versions := []string{}
	for _, i := range got {
		if !i.Unverified || i.Key != "" || i.Image != "" || i.Imposed {
			t.Fatalf("islet: %v", i)
		}
		versions = append(versions, i.Version)
	}
	if !slices.Equal(versions, []string{"", "1.0", "2.1"}) {
		t.Fatalf("versions: %v", versions)
	}
	b, err := proto.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "lucie") || strings.Contains(string(b), "Lucie") {
		t.Fatalf("a name of the person given: %q", b)
	}
}
