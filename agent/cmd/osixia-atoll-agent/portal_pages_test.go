package main

import (
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/policy"
)

func TestPortalPagesChoice(t *testing.T) {
	dir := t.TempDir()
	seal, err := personaldir.OpenSealer(filepath.Join(dir, "key"), filepath.Join(dir, "revs"))
	if err != nil {
		t.Fatal(err)
	}
	var pages portalPages
	var rules policy.Policy
	a, b := memFiles{}, memFiles{}
	pages.reload(a, seal, "p1")
	if pages.refused(rules) {
		t.Fatal("new person refused")
	}
	if err := pages.set(rules, false); err != nil {
		t.Fatal(err)
	}
	pages.reload(b, seal, "p2")
	if pages.refused(rules) {
		t.Fatal("choice crossed accounts")
	}
	pages.reload(a, seal, "p1")
	if !pages.refused(rules) {
		t.Fatal("choice lost")
	}
	blocked := policy.Policy{PortalPages: &policy.Setting[policy.Permission]{Imposed: true}}
	if pages.set(blocked, true) == nil || !pages.refused(rules) {
		t.Fatal("imposed refusal bypassed")
	}
	if err := pages.set(rules, true); err != nil || pages.refused(rules) || !pages.refused(blocked) {
		t.Fatal("policy change", err)
	}
	delete(a, pagesFile)
	pages.reload(a, seal, "p1")
	if !pages.refused(rules) {
		t.Fatal("missing choice opened pages")
	}
	pages.reload(personaldir.Closed{}, seal, "p1")
	if !pages.refused(rules) || pages.set(rules, true) == nil {
		t.Fatal("closed space")
	}
}
