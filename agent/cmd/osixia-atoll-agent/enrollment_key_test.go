package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/usbvm"
	usbvmv1 "github.com/osixia/atoll/agent/internal/usbvmproto/v1"
	contract "github.com/osixia/atoll/contracts/enrollment"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// testKeys are keys plugged in: their files, by bus and path. removeOnWrite
// takes the key out while a file is written on it.
type testKeys struct {
	files         map[string]map[string][]byte
	removeOnWrite bool
}

func (k *testKeys) put(bus, path string, data []byte) {
	if k.files == nil {
		k.files = map[string]map[string][]byte{}
	}
	if k.files[bus] == nil {
		k.files[bus] = map[string][]byte{}
	}
	k.files[bus][path] = data
}

func (k *testKeys) Files(extensions []string, maxSize uint64) ([]*usbvmv1.File, []string, error) {
	var files []*usbvmv1.File
	for bus, paths := range k.files {
		for path, data := range paths {
			for _, e := range extensions {
				if strings.HasSuffix(path, e) && uint64(len(data)) <= maxSize {
					files = append(files, &usbvmv1.File{BusId: bus, Path: path, Size: uint64(len(data))})
				}
			}
		}
	}
	return files, nil, nil
}

// ReadFile reads a file whole, 512 KiB at most, as the USB VM.
func (k *testKeys) ReadFile(bus, path string, maxSize uint64) ([]byte, error) {
	data, ok := k.files[bus][path]
	if !ok || maxSize > usbvm.MaxFile-1024 || uint64(len(data)) > maxSize {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	return data, nil
}

func (k *testKeys) ReadPart(bus, path string, offset uint64, length uint32) ([]byte, error) {
	data, ok := k.files[bus][path]
	if !ok || uint64(length) > usbvm.MaxFile-1024 {
		return nil, errors.New("Ce fichier ne peut pas être lu.")
	}
	if offset >= uint64(len(data)) {
		return nil, nil
	}
	return data[offset:min(uint64(len(data)), offset+uint64(length))], nil
}

func (k *testKeys) NewWrite(bus, dir string) (*usbvm.Write, error) {
	send := func(part *usbvmv1.WriteFile) (*usbvmv1.FileWritten, error) {
		if k.removeOnWrite {
			delete(k.files, bus)
			return nil, errors.New("La clé n’a pas répondu.")
		}
		k.put(bus, "sda1/"+part.Name, append([]byte(nil), part.Data...))
		return &usbvmv1.FileWritten{Path: "sda1/" + part.Name, DiskSequence: 1}, nil
	}
	return usbvm.NewWrite(send, func() error { return nil }, bus, dir)
}

// testEnrollment is an organization whose file names an MDM, kept on a new
// computer, its enrollment begun, and its test key that signs responses.
type testEnrollment struct {
	key      *orgcatest.Org
	file     []byte
	o        *enrollment.Offline
	orgDir   string
	enrolDir string
}

func newTestEnrollment(t *testing.T) testEnrollment {
	t.Helper()
	// Without a TPM: the keys of the computer in software.
	former := enrollmentTPM
	enrollmentTPM = ""
	t.Cleanup(func() { enrollmentTPM = former })
	now := time.Now()
	mdmOrg := orgcatest.New()
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: mdmOrg.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, mdmOrg.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	agentDir, orgDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(orgDir, orgfile.Name), file, 0o600); err != nil {
		t.Fatal(err)
	}
	policies, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o := openOfflineEnrollment(context.Background(), agentDir, orgDir, enrollment.InstallDocuments(policies), true, true)
	if o == nil || o.Phase() != enrollment.PhasePending {
		t.Fatal("enrollment not begun")
	}
	return testEnrollment{key: mdmOrg, file: file, o: o, orgDir: orgDir, enrolDir: filepath.Join(agentDir, enrollmentDir)}
}

// respond is the MDM: the response to request, its configuration the
// documents of the organization for the computer poste-01.
func (e testEnrollment) respond(t *testing.T, request []byte) []byte {
	t.Helper()
	sign := func(kind, person string, document any) []byte {
		data, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := policy.SignMDM(policy.MDMDocument{Computer: "poste-01", Kind: kind, Person: person, Revision: 1, Document: data}, e.key.Signer)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	config, err := contract.NewConfiguration("poste-01", [][]byte{
		sign(policy.MDMOrganization, "", policy.Organization{}),
		sign(policy.MDMComputer, "", policy.Computer{}),
		sign(policy.MDMPerson, "p1", policy.Policy{}),
	}, e.key.Authorities(), time.Now(), enrolledPerson(t, "p1", "Lucie", luciesCode, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	response, err := contract.NewResponse(request, sha256.Sum256(e.file), e.key.Signer, e.key.Authorities(), nil, 1, "ATOLL-1", config, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return response
}

var (
	writeRequest = &agentv1.Request{Action: agentv1.Action_ACTION_ENROLLMENT_WRITE_REQUEST}
	readResponse = &agentv1.Request{Action: agentv1.Action_ACTION_ENROLLMENT_READ_RESPONSE}
)

// Both actions are refused but on a new computer that no MDM manages,
// whose request waits: nothing written nor read otherwise.
func TestEnrollmentKeyRefusedOutsideEnrollment(t *testing.T) {
	ctx := context.Background()
	e := newTestEnrollment(t)
	keys := &testKeys{}
	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	k := &enrollmentKeys{}
	k.setDir(e.enrolDir)
	for _, r := range []*agentv1.Request{writeRequest, readResponse} {
		if err := k.serve(ctx, r, keys, e.o, false, e.orgDir); err != errEnrollmentRefused {
			t.Fatalf("%v served on a computer not eligible: %v", r.Action, err)
		}
		if err := k.serve(ctx, r, keys, nil, true, e.orgDir); err != errEnrollmentRefused {
			t.Fatalf("%v served without an enrollment: %v", r.Action, err)
		}
	}
	if len(keys.files["1-1"]) != 1 {
		t.Fatal("written on the key")
	}
	if err := e.o.Abandon(); err != nil {
		t.Fatal(err)
	}
	if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != errEnrollmentRefused {
		t.Fatalf("read once abandoned: %v", err)
	}
	if k.view(e.o, func() bool { return true }) != nil {
		t.Fatal("a step shown without an enrollment")
	}
}

// The request goes on the key of the organization, the screen then waits
// for its response, after a restart too; a key taken out too early, or
// none, is said at its step.
func TestEnrollmentKeyWritesRequest(t *testing.T) {
	ctx := context.Background()
	e := newTestEnrollment(t)
	k := &enrollmentKeys{}
	k.setDir(e.enrolDir)
	newComputer := func() bool { return true }
	if v := k.view(e.o, newComputer); v.GetStep() != agentv1.EnrollmentStep_ENROLLMENT_STEP_WRITE || len(v.Code) != contract.CodeLength {
		t.Fatalf("view before writing: %v", v)
	}
	if k.view(e.o, func() bool { return false }) != nil {
		t.Fatal("a step shown once the computer is no longer new")
	}

	keys := &testKeys{}
	keys.put("1-2", "sda1/notes.txt", []byte("x"))
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != errEnrollmentNoKey {
		t.Fatalf("written without the key of the organization: %v", err)
	}
	if v := k.view(e.o, newComputer); v.Error != errEnrollmentNoKey.Error() {
		t.Fatalf("error not shown: %v", v)
	}

	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	keys.removeOnWrite = true
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != errEnrollmentRemoved {
		t.Fatalf("key taken out: %v", err)
	}
	keys.removeOnWrite = false
	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != nil {
		t.Fatal(err)
	}
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for path, data := range keys.files["1-1"] {
		found = found || strings.HasSuffix(path, contract.RequestExtension) && string(data) == string(request)
	}
	if !found {
		t.Fatal("request not on the key of the organization")
	}
	digest := sha256.Sum256(request)
	v := k.view(e.o, newComputer)
	if v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE || v.Code != contract.Code(digest) || v.Error != "" {
		t.Fatalf("view once written: %v", v)
	}
	again := &enrollmentKeys{}
	again.setDir(e.enrolDir)
	if again.view(e.o, newComputer).GetStep() != agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE {
		t.Fatal("written forgotten at a restart")
	}
}

// The responses of other computers on the key are passed over, said when
// none is for this one; the one of this computer, read by parts, is
// applied: the computer is ready, and nothing more is read.
func TestEnrollmentKeyReadsResponse(t *testing.T) {
	ctx := context.Background()
	e := newTestEnrollment(t)
	k := &enrollmentKeys{}
	k.setDir(e.enrolDir)
	keys := &testKeys{}
	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != nil {
		t.Fatal(err)
	}
	if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != errEnrollmentNone {
		t.Fatalf("no response: %v", err)
	}
	// Another computer, enrolled with the same organization file.
	otherDir := t.TempDir()
	if err := os.Chmod(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	policies, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := openOfflineEnrollment(ctx, otherDir, e.orgDir, enrollment.InstallDocuments(policies), true, true)
	_, otherRequest, err := other.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	// Signed by the MDM of this organization, for another computer.
	keys.put("1-1", "sda1/other.atollrsp", e.respond(t, otherRequest))
	keys.put("1-1", "sda1/junk.atollrsp", []byte("not a response"))
	if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != errEnrollmentForeign {
		t.Fatalf("response of another computer: %v", err)
	}
	if v := k.view(e.o, func() bool { return true }); v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE || v.Error != errEnrollmentForeign.Error() {
		t.Fatalf("view: %v", v)
	}
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	keys.put("1-1", "sda1/mine.atollrsp", e.respond(t, request))
	if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != nil {
		t.Fatalf("its response not applied: %v", err)
	}
	if v := k.view(e.o, func() bool { return true }); e.o.Phase() != enrollment.PhaseApplied || v.GetStep() != agentv1.EnrollmentStep_ENROLLMENT_STEP_READY || v.Error != "" {
		t.Fatalf("not ready: %v", v)
	}
	if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != errEnrollmentRefused {
		t.Fatalf("read again once applied: %v", err)
	}
}

// countedKeys counts the responses read, each in one part here.
type countedKeys struct {
	*testKeys
	read []string
}

func (k *countedKeys) ReadPart(bus, path string, offset uint64, length uint32) ([]byte, error) {
	if offset == 0 {
		k.read = append(k.read, path)
	}
	return k.testKeys.ReadPart(bus, path, offset, length)
}

// Past the most responses read at one try, the next goes on after them, and
// the screen says to try again; once all were read, it starts over.
func TestEnrollmentKeyManyResponses(t *testing.T) {
	ctx := context.Background()
	e := newTestEnrollment(t)
	k := &enrollmentKeys{}
	k.setDir(e.enrolDir)
	keys := &countedKeys{testKeys: &testKeys{}}
	keys.put("1-1", "sda1/"+orgfile.Name, e.file)
	if err := k.serve(ctx, writeRequest, keys, e.o, true, e.orgDir); err != nil {
		t.Fatal(err)
	}
	const others = 2*maxResponsesRead + 3
	for i := range others {
		keys.put("1-1", fmt.Sprintf("sda1/a%02d.atollrsp", i), []byte("not a response"))
	}
	try := func(want error, first, count int) {
		t.Helper()
		keys.read = nil
		if err := k.serve(ctx, readResponse, keys, e.o, true, e.orgDir); err != want {
			t.Fatalf("%v, want %v", err, want)
		}
		if len(keys.read) != count || keys.read[0] != fmt.Sprintf("sda1/a%02d.atollrsp", first) {
			t.Fatalf("read %v, want %d from %d", keys.read, count, first)
		}
	}
	for range 2 {
		try(errEnrollmentMore, 0, maxResponsesRead)
		try(errEnrollmentMore, maxResponsesRead, maxResponsesRead)
		try(enrollment.ErrResponse, 2*maxResponsesRead, 3)
	}
	// Its own, past all of them: found by trying again.
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	keys.put("1-1", "sda1/mine.atollrsp", e.respond(t, request))
	try(errEnrollmentMore, 0, maxResponsesRead)
	if v := k.view(e.o, func() bool { return true }); v.Step != agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE || v.Error != errEnrollmentMore.Error() {
		t.Fatalf("view: %v", v)
	}
	try(errEnrollmentMore, maxResponsesRead, maxResponsesRead)
	try(nil, 2*maxResponsesRead, 4)
	if e.o.Phase() != enrollment.PhaseApplied {
		t.Fatal("its response not applied")
	}
}

// The refusals are said in everyday words, the time of the computer with
// an error of time; anything else of the application is not told.
func TestEnrollmentWords(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 42, 0, 0, time.Local)
	for err, want := range map[error]string{
		contract.ErrExpired:                    "Cette réponse a expiré, refaites la demande. Cet ordinateur indique le 22/12/2026 à 10:42",
		contract.ErrClock:                      "L’heure de cet ordinateur est fausse : il indique le 22/12/2026 à 10:42.",
		contract.ErrForeign:                    errEnrollmentForeign.Error(),
		contract.ErrInvalid:                    enrollment.ErrResponse.Error(),
		errEnrollmentRemoved:                   errEnrollmentRemoved.Error(),
		keyReadError{errors.New("Illisible.")}: "Illisible.",
		errors.New("disk full"):                errEnrollmentApply.Error(),
	} {
		if got := enrollmentWords(err, now).Error(); !strings.HasPrefix(got, want) {
			t.Errorf("%v: %q", err, got)
		}
	}
}
