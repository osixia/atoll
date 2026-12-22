package main

import (
	"testing"
	"time"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgca/orgcatest"
	"github.com/osixia/atoll/contracts/orgfile"
)

// -previous: a change of CA in two files, each checked against the file
// the computers keep; the second without the first refused.
func TestFollowsChangeOfAuthority(t *testing.T) {
	now := time.Now()
	former, next := orgcatest.New(), orgcatest.New()
	sign := func(authorities [][]byte, signer orgca.Signer, at time.Time) []byte {
		t.Helper()
		raw, err := orgfile.Sign(&enrollmentv1.Organization{Authorities: authorities}, signer, at)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	read := func(raw []byte) *orgfile.File {
		t.Helper()
		f, err := orgfile.Read(raw, now)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	kept := read(sign(former.Authorities(), former.Signer, now.Add(-time.Hour)))
	both := sign(append(former.Authorities(), next.Authorities()...), former.Signer, now.Add(-30*time.Minute))
	only := sign(next.Authorities(), next.Signer, now)
	if err := follows(only, kept, now); err == nil {
		t.Fatal("second file without the first")
	}
	if err := follows(both, kept, now); err != nil {
		t.Fatal("first file:", err)
	}
	if err := follows(only, read(both), now); err != nil {
		t.Fatal("second file:", err)
	}
	if err := follows(sign(former.Authorities(), former.Signer, now.Add(-2*time.Hour)), kept, now); err == nil {
		t.Fatal("older file")
	}
}
