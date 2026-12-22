package admin

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osixia/atoll/contracts/orgfile"
)

// testMDMKey is the encryption key of an MDM, and its private key.
func testMDMKey(t *testing.T) ([]byte, hpke.PrivateKey) {
	t.Helper()
	private, err := orgfile.KEM.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return private.PublicKey().Bytes(), private
}

// After a use, a new code is drawn and sealed for the MDM alone; the code
// of now keeps opening all, across a restart, until the MDM confirms the
// new one, which then takes its place: the code of before opens nothing
// more. The uses that follow keep the change waiting.
func TestRotationWaitsForTheMDM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("first code"); err != nil {
		t.Fatal(err)
	}
	mdmKey, mdmPrivate := testMDMKey(t)
	var brought []byte
	var next string
	drawn, err := a.PrepareRotation("first code", mdmKey, func(public []byte, code string) error {
		brought, next = public, code
		return nil
	})
	if err != nil || !drawn || len(next) != DrawnLength || Canonical(next) != next {
		t.Fatalf("prepared: %v %v %q", drawn, err, next)
	}
	r, ok := a.Rotation()
	if !ok || !bytes.Equal(r.Public, brought) {
		t.Fatalf("rotation: %+v", r)
	}
	opened, err := orgfile.OpenAdministratorCode(mdmPrivate, r.ID, r.Sealed)
	if err != nil || string(opened) != next {
		t.Fatalf("sealed for the MDM: %v", err)
	}
	if bytes.Contains(r.Sealed, []byte(next)) {
		t.Fatal("the code drawn is in clear")
	}
	if _, err := orgfile.OpenAdministratorCode(mdmPrivate, make([]byte, orgfile.AdministratorCodeID), r.Sealed); err == nil {
		t.Fatal("opened for another change")
	}
	if err := a.Check("first code"); err != nil {
		t.Fatalf("code of now while waiting: %v", err)
	}
	if err := a.Check(next); !errors.Is(err, ErrWrong) {
		t.Fatalf("new code before the confirmation: %v", err)
	}
	// A second use keeps the change waiting.
	if drawn, err := a.PrepareRotation("first code", mdmKey, nil); err != nil || drawn {
		t.Fatalf("second use: %v %v", drawn, err)
	}
	// A restart keeps it too.
	a, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again, ok := a.Rotation(); !ok || !bytes.Equal(again.ID, r.ID) {
		t.Fatal("change lost at restart")
	}
	if done, err := a.ConfirmRotation(make([]byte, orgfile.AdministratorCodeID)); done || err != nil {
		t.Fatalf("another change confirmed: %v %v", done, err)
	}
	if err := a.Check("first code"); err != nil {
		t.Fatalf("code of now after a wrong confirmation: %v", err)
	}
	if done, err := a.ConfirmRotation(r.ID); !done || err != nil {
		t.Fatalf("confirmed: %v %v", done, err)
	}
	if err := a.Check("first code"); !errors.Is(err, ErrWrong) {
		t.Fatalf("code of before after the confirmation: %v", err)
	}
	// Typed as dictated: groups, lower case.
	typed := strings.ToLower(next[:5] + "-" + next[5:10] + " " + next[10:])
	if err := a.Check(typed); err != nil {
		t.Fatalf("new code: %v", err)
	}
	if !bytes.Equal(a.CodeID(), r.ID) {
		t.Fatal("identifier of the code of now")
	}
	if _, ok := a.Rotation(); ok {
		t.Fatal("change still waiting")
	}
	// The vaults sealed for the key of before stay recoverable.
	keys, err := a.RecoveryKeys(next)
	if err != nil || len(keys) != 2 {
		t.Fatalf("recovery keys: %d %v", len(keys), err)
	}
	if done, _ := a.ConfirmRotation(r.ID); done {
		t.Fatal("confirmation said again")
	}
	// A code chosen here has no identifier.
	if err := a.Unlock(next); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeCode(next, "third code", true); err != nil || a.CodeID() != nil {
		t.Fatalf("code changed here: %v", err)
	}
}

// A change of the code otherwise drops the change waiting, as dropping it
// does; a refusal of bring writes nothing.
func TestRotationDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetCode("first code"); err != nil {
		t.Fatal(err)
	}
	mdmKey, _ := testMDMKey(t)
	refused := errors.New("refused")
	if _, err := a.PrepareRotation("first code", mdmKey, func([]byte, string) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("bring refused: %v", err)
	}
	if _, ok := a.Rotation(); ok {
		t.Fatal("change written after bring refused")
	}
	if _, err := a.PrepareRotation("not the code", mdmKey, nil); !errors.Is(err, ErrWrong) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := a.PrepareRotation("first code", []byte("not a key"), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bad key of the MDM: %v", err)
	}
	if drawn, err := a.PrepareRotation("first code", mdmKey, nil); !drawn || err != nil {
		t.Fatal(err)
	}
	if err := a.DropRotation(); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Rotation(); ok {
		t.Fatal("change not dropped")
	}
	if drawn, err := a.PrepareRotation("first code", mdmKey, nil); !drawn || err != nil {
		t.Fatal(err)
	}
	r, _ := a.Rotation()
	if err := a.ChangeCode("first code", "second code", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Rotation(); ok {
		t.Fatal("change waiting kept by a change of the code")
	}
	if done, _ := a.ConfirmRotation(r.ID); done {
		t.Fatal("change dropped confirmed")
	}
	if err := a.Check("second code"); err != nil {
		t.Fatal(err)
	}
}

func TestCanonical(t *testing.T) {
	drawn := "0123456789ABCDEFGHJKMNPQR"
	for typed, want := range map[string]string{
		drawn:                           drawn,
		"o1234-56789-abcde-fghjk-mnpqr": drawn,
		"01234 56789 ABCDE FGHJK MNPQR": drawn,
		"0I234-56789-ABCDE-FGHJK-MNPQR": "01234" + drawn[5:],
		"first code":                    "first code",
		"0123456789ABCDEFGHJKMNPQ":      "0123456789ABCDEFGHJKMNPQ",
		"0123456789ABCDEFGHJKMNPQRS":    "0123456789ABCDEFGHJKMNPQRS",
		"0123456789ABCDEFGHJKMNPQU":     "0123456789ABCDEFGHJKMNPQU",
		"":                              "",
	} {
		if got := Canonical(typed); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", typed, got, want)
		}
	}
}

// The audit names the person of the session and the key that served, each
// checked, nothing without.
func TestImputation(t *testing.T) {
	a, err := Open(filepath.Join(t.TempDir(), "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Imputation("0123456789abcdef"); got != " key=0123456789abcdef" {
		t.Fatalf("without session: %q", got)
	}
	person := "lucie"
	a.Imputed(func() string { return person })
	if got := a.Imputation(""); got != " session=lucie" {
		t.Fatalf("without key: %q", got)
	}
	person = "Lucie Martin"
	if got := a.Imputation("not a key"); got != "" {
		t.Fatalf("out of the patterns: %q", got)
	}
}
