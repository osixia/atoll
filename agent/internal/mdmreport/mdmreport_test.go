package mdmreport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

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
// The outage of the journal: since when, until when once over, and how many
// lines are missing.
func TestStateJournalOutage(t *testing.T) {
	if s := State(Inputs{}); s.JournalOutage != nil {
		t.Fatal(s.JournalOutage)
	}
	since := time.Unix(1790000000, 0)
	if o := State(Inputs{Journal: &JournalOutage{Since: since, Missing: 3}}).JournalOutage; o.GetSinceUnix() != 1790000000 || o.UntilUnix != 0 || o.MissingLines != 3 {
		t.Fatal(o)
	}
	if o := State(Inputs{Journal: &JournalOutage{Since: since, Until: since.Add(time.Hour), Missing: -1}}).JournalOutage; o.GetUntilUnix() != 1790003600 || o.MissingLines != 0 {
		t.Fatal(o)
	}
}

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

// The contract has no field for « Jamais »: no bytes, and the texts are
// only those reviewed here, each checked by a pattern or bounded in
// mdmreport.go or in agent/internal/mdmjournal. A new text field fails this test until reviewed.
func TestNoFieldForNever(t *testing.T) {
	want := []string{
		"osixia.atoll.mdmreport.v1.AdminOperation.session",
		"osixia.atoll.mdmreport.v1.ClipboardSend.host",
		"osixia.atoll.mdmreport.v1.ClipboardSend.sha256",
		"osixia.atoll.mdmreport.v1.CodeTry.session",
		"osixia.atoll.mdmreport.v1.ComputerVpn.certificate_request",
		"osixia.atoll.mdmreport.v1.DeviceDecision.serial",
		"osixia.atoll.mdmreport.v1.ErasedIslet.image",
		"osixia.atoll.mdmreport.v1.ErasedIslet.key",
		"osixia.atoll.mdmreport.v1.ErasedIslet.version",
		"osixia.atoll.mdmreport.v1.Failure.subsystem",
		"osixia.atoll.mdmreport.v1.Failure.unit",
		"osixia.atoll.mdmreport.v1.FileSent.name",
		"osixia.atoll.mdmreport.v1.Islet.image",
		"osixia.atoll.mdmreport.v1.Islet.key",
		"osixia.atoll.mdmreport.v1.Islet.version",
		"osixia.atoll.mdmreport.v1.IsletRefused.version",
		"osixia.atoll.mdmreport.v1.JournalKey.key",
		"osixia.atoll.mdmreport.v1.NetworkCertificate.request",
		"osixia.atoll.mdmreport.v1.Person.copied_from",
		"osixia.atoll.mdmreport.v1.Person.id",
		"osixia.atoll.mdmreport.v1.PolicyChange.person",
		"osixia.atoll.mdmreport.v1.PolicyChange.session",
		"osixia.atoll.mdmreport.v1.Refusal.person",
		"osixia.atoll.mdmreport.v1.StateReturn.from",
		"osixia.atoll.mdmreport.v1.StateReturn.to",
		"osixia.atoll.mdmreport.v1.StateReturned.from",
		"osixia.atoll.mdmreport.v1.StateReturned.version",
		"osixia.atoll.mdmreport.v1.SystemAudit.program",
		"osixia.atoll.mdmreport.v1.SystemAudit.syscall",
		"osixia.atoll.mdmreport.v1.SystemImage.version",
		"osixia.atoll.mdmreport.v1.SystemUpdate.version",
		"osixia.atoll.mdmreport.v1.TunnelChange.id",
		"osixia.atoll.mdmreport.v1.UpdateResult.islet",
		"osixia.atoll.mdmreport.v1.UpdateResult.version",
		"osixia.atoll.mdmreport.v1.VaultChange.session",
		"osixia.atoll.mdmreport.v1.Versions.atoll",
		"osixia.atoll.mdmreport.v1.Versions.system",
	}
	// The bytes: the administrator code drawn, sealed for the MDM alone
	// (ARCHITECTURE.md 12.10), the identifiers of its changes, and those of
	// the queue and of the key of the journal, drawn at random; and the
	// public key of the computer for its own private network.
	sealed := []string{
		"osixia.atoll.mdmreport.v1.AdministratorCodeChange.id",
		"osixia.atoll.mdmreport.v1.AdministratorCodeChange.sealed",
		"osixia.atoll.mdmreport.v1.AdministratorCodeReceived.id",
		"osixia.atoll.mdmreport.v1.ComputerVpn.wireguard_public_key",
		"osixia.atoll.mdmreport.v1.JournalBatch.queue",
		"osixia.atoll.mdmreport.v1.JournalKey.id",
		"osixia.atoll.mdmreport.v1.JournalKeyReceived.id",
		"osixia.atoll.mdmreport.v1.JournalReceived.queue",
		"osixia.atoll.mdmreport.v1.Protections.administrator_code_id",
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
			case protoreflect.BytesKind:
				if !slices.Contains(sealed, string(f.FullName())) {
					t.Errorf("%s: %v", f.FullName(), f.Kind())
				}
			case protoreflect.GroupKind:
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

// A withdrawal is given with its reason and what it waits for, and an islet
// erased apart: by the key of the policy and the verified image, never by
// a name of the person; a value out of the enumeration is not given.
func TestStateWithdrawals(t *testing.T) {
	const forbidden, retry = mdmreportv1.WithdrawalReason_WITHDRAWAL_REASON_FORBIDDEN, mdmreportv1.WithdrawalWait_WITHDRAWAL_WAIT_RETRY
	s := State(Inputs{People: []Person{{ID: "p1",
		Islets: []Islet{
			{Key: "travail", Image: "osixia/debian", Version: "13", Withdrawal: &Withdrawal{Reason: forbidden, Waits: retry}},
			{Key: "photos-de-lucie", Withdrawal: &Withdrawal{Reason: 77, Waits: 77}},
		},
		Erased: []Erased{
			{Key: "web", Image: "osixia/internet", Version: "2", Reason: forbidden, At: time.Unix(1790000000, 0)},
			{Key: "compta-lucie", Image: "Compta de Lucie", Reason: forbidden, At: time.Unix(1790000000, 0)},
		}}}})
	p := s.People[0]
	if u := p.Islets[0]; !u.Unverified || u.Key != "" || u.Withdrawal == nil || u.Withdrawal.Reason != 0 || u.Withdrawal.Waits != 0 {
		t.Fatalf("unverified: %v", u)
	}
	if i := p.Islets[1]; i.Key != "travail" || i.Imposed || i.Withdrawal.GetReason() != forbidden || i.Withdrawal.GetWaits() != retry {
		t.Fatalf("withdrawn: %v", i)
	}
	if e := p.ErasedIslets; len(e) != 2 || e[0].Key != "web" || e[0].Image != "osixia/internet" || e[0].Version != "2" || e[0].Reason != forbidden || e[0].ErasedUnix != 1790000000 ||
		!e[1].Unverified || e[1].Key != "" || e[1].Image != "" {
		t.Fatalf("erased: %v", e)
	}
}

// The request of the certificate of the computer goes alone, never another
// text in its place.
func TestStateNetworkCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	request := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	missing := mdmreportv1.NetworkCertificateState_NETWORK_CERTIFICATE_STATE_MISSING
	for text, want := range map[string]string{request: request, request + "Lucie": "", "Lucie": "",
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})): ""} {
		in := inputs()
		in.NetworkCertificate = &NetworkCertificate{State: missing, Request: text, Until: time.Unix(1800000000, 0)}
		if c := State(in).NetworkCertificate; c.Request != want || c.State != missing || c.UntilUnix != 1800000000 {
			t.Fatalf("%q: %v", text, c)
		}
	}
	if State(inputs()).NetworkCertificate != nil {
		t.Fatal("given without use")
	}
}

// The key of the private network of the computer: a public key of 32 bytes
// or a request of certificate, never both nor anything else.
func TestStateComputerVPN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	request := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	public := make([]byte, 32)
	state := func(c *ComputerVPN) *mdmreportv1.ComputerVpn {
		in := inputs()
		in.ComputerVPN = c
		return State(in).ComputerVpn
	}
	if c := state(&ComputerVPN{PublicKey: public}); len(c.GetWireguardPublicKey()) != 32 || c.GetCertificateRequest() != "" {
		t.Fatalf("WireGuard: %v", c)
	}
	if c := state(&ComputerVPN{Request: request}); c.GetCertificateRequest() != request || c.GetWireguardPublicKey() != nil {
		t.Fatalf("IKEv2: %v", c)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	for _, c := range []*ComputerVPN{nil, {}, {PublicKey: public[:31]}, {PublicKey: public, Request: request}, {Request: private}, {Request: request + private}} {
		if got := state(c); got != nil {
			t.Fatalf("%+v given: %v", c, got)
		}
	}
}
