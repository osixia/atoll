package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/enrollment"
	"github.com/osixia/atoll/agent/internal/policystore"
	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
)

// The kept organization file decides the enrollment: one that names an
// MDM begins it, on an eligible computer only; one without abandons it.
func TestEnrollmentFollowsKeptOrganization(t *testing.T) {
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
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, public, key)
	if err != nil {
		t.Fatal(err)
	}
	withMDM, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: mdmOrg.Authorities(), Mdm: &enrollmentv1.Mdm{
		Origin: "https://mdm.example.org", EncryptionKey: encryption.PublicKey().Bytes(), ExchangeKey: exchange.PublicKey().Bytes(), TlsAuthorityDer: der,
	}}, mdmOrg.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	withoutMDM, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: mdmOrg.Authorities(), SignedUnix: now.Unix() + 1}, mdmOrg.Signer, now)
	if err != nil {
		t.Fatal(err)
	}
	agentDir, organizationDir := t.TempDir(), t.TempDir()
	if err := os.Chmod(agentDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(organizationDir, orgfile.Name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policies, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keep(withMDM)
	if o := openOfflineEnrollment(context.Background(), agentDir, organizationDir, enrollment.InstallDocuments(policies), false, true); o == nil || o.Enrolling() {
		t.Fatal("enrollment begun on a computer not eligible")
	}
	// In a session added to a Linux, none is opened nor begun, on a new
	// computer either (ARCHITECTURE.md 2.1, « Gestion par un MDM »).
	if o := openOfflineEnrollment(context.Background(), agentDir, organizationDir, enrollment.InstallDocuments(policies), true, false); o != nil {
		t.Fatal("enrollment opened in an added session")
	}
	o := openOfflineEnrollment(context.Background(), agentDir, organizationDir, enrollment.InstallDocuments(policies), true, true)
	if o == nil || o.Phase() != enrollment.PhasePending {
		t.Fatal("enrollment not begun by a file that names an MDM")
	}
	// A failed copy and a restart while waiting must keep the same request
	// and leave the start screen without a shutdown timer.
	name, request, err := o.RequestFile()
	if err != nil || len(request) == 0 {
		t.Fatalf("no request: %v", err)
	}
	if _, err := o.WriteRequest(func(string, []byte) (string, error) {
		return "", os.ErrClosed
	}); err == nil {
		t.Fatal("failed copy reported as successful")
	}
	o = openOfflineEnrollment(t.Context(), agentDir, organizationDir, enrollment.InstallDocuments(policies), true, true)
	if o == nil {
		t.Fatal("enrollment lost on restart")
	}
	open := false
	guard, timers, _ := testStartGuard(&open)
	guard.enrolling = o.Enrolling
	guard.Activity(false)
	if len(*timers) != 0 {
		t.Fatal("shutdown armed while waiting for the response")
	}
	media := t.TempDir()
	path, err := o.WriteRequest(func(file string, data []byte) (string, error) {
		if file != name || filepath.Base(file) != file {
			t.Fatal("unexpected request filename")
		}
		path := filepath.Join(media, file)
		return path, os.WriteFile(path, data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, request) {
		t.Fatalf("request changed on retry: %v", err)
	}
	keep(withoutMDM)
	if err := followKeptOrganization(o, organizationDir, true); err != nil || o.Enrolling() {
		t.Fatalf("enrollment kept after a file without an MDM: %v", err)
	}
	guard.Activity(false)
	if len(*timers) != 1 {
		t.Fatal("shutdown still suspended after abandoning enrollment")
	}
}

// An enrollment begun, its response accepted or not, goes no further in an
// added session: nothing of the MDM is installed, no one is made.
func TestEnrollmentNotAppliedInAddedSession(t *testing.T) {
	policies, err := policystore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEnrollment(t)
	_, request, err := e.o.RequestFile()
	if err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Dir(e.enrolDir)
	apply := enrolledPeople{documents: policies, iso: false}
	if o := openOfflineEnrollment(t.Context(), agentDir, e.orgDir, apply, true, false); o != nil {
		t.Fatal("enrollment taken up in an added session")
	}
	if err := apply.Apply(t.Context(), nil, nil); !errors.Is(err, errEnrollmentSession) {
		t.Fatalf("applied: %v", err)
	}
	if policies.Managed() || len(request) == 0 {
		t.Fatal("computer managed in an added session")
	}
}

// An organization file that names an MDM is refused whole in a session
// added to a Linux, at the welcome and in Administration, on a new computer
// or not: neither the file kept nor the settings change. On our ISO, a new
// computer takes it.
func TestOrganizationFileWithMDMOnlyOnISO(t *testing.T) {
	ctx, now := t.Context(), time.Now()
	org := orgcatest.New()
	raw := mdmFile(t, org, org.Signer, now)
	for _, newComputer := range []bool{true, false} {
		agent := t.TempDir()
		dir := keptOrganizationDir(agent)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		tr := keptTransfer(t, agent)
		keptFile(t, dir, &enrollmentv1.Organization{ExportManifest: writeKeptExport(t, dir, "Orga", 0, "")}, org, now.Add(-time.Hour))
		if _, err := applyKeptOrganization(ctx, dir, tr, true, now); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, orgfile.Name)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if newComputer {
			if err := useOrganizationFile(ctx, dir, raw, nil, nil, tr, true, now); !errors.Is(err, errFileSession) {
				t.Fatalf("welcome: %v", err)
			}
		}
		if _, err := importOrganizationFile(ctx, dir, raw, nil, nil, tr, newComputer, now); !errors.Is(err, errFileSession) {
			t.Fatalf("Administration, new computer %v: %v", newComputer, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) || tr.store.Organization().Name != "Orga" {
			t.Fatalf("the computer changed: %v", err)
		}
		// Without an MDM, a file still serves.
		if newComputer {
			if err := useOrganizationFile(ctx, dir, fileUnder(t, org.Authorities(), org.Signer, nil, now), nil, nil, tr, true, now); err != nil {
				t.Fatalf("file without an MDM: %v", err)
			}
		}
		tr.iso = true
		if _, err := importOrganizationFile(ctx, dir, raw, nil, nil, tr, false, now); !errors.Is(err, errFileNamesMDM) {
			t.Fatalf("our ISO, no longer new: %v", err)
		}
		if err := useOrganizationFile(ctx, dir, raw, nil, nil, tr, true, now); err != nil {
			t.Fatalf("our ISO, new computer: %v", err)
		}
		// Kept already, it is refused at the start of an added session.
		tr.iso = false
		if applied, err := applyKeptOrganization(ctx, dir, tr, true, now); applied || !errors.Is(err, errFileSession) {
			t.Fatalf("kept file: %v %v", applied, err)
		}
	}
}
