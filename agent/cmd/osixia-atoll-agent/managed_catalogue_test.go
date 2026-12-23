package main

import (
	"testing"

	"github.com/osixia/atoll/agent/internal/envlist"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

func TestManagedRenderNodeFor(t *testing.T) {
	on, off := true, false
	for _, c := range []struct {
		system, arch string
		choice       *bool
		rule         string
		node, want   bool
	}{
		{"linux", "amd64", nil, "{}", true, true},
		{"linux", "amd64", &off, "{}", true, false},
		{"linux", "amd64", &on, "{}", false, false},
		{"windows", "amd64", &on, "{}", true, false},
		{"linux", "arm64", &on, "{}", true, false},
		{"linux", "amd64", &on, `{"isletGraphics3d":{"value":false,"imposed":true}}`, true, false},
		{"linux", "amd64", &on, `{"islets":{"work":{"graphics3d":{"value":false,"imposed":true}}}}`, true, false},
		{"linux", "amd64", &off, `{"isletGraphics3d":{"value":true,"imposed":true}}`, true, true},
	} {
		e := envlist.Entry{ID: "dev", Instance: "work", Islet: true, System: c.system, Architecture: c.arch}
		p, err := policy.Parse([]byte(c.rule))
		if err != nil {
			t.Fatal(err)
		}
		req := &agentv1.Request{Environment: e.ID, Graphics_3D: c.choice}
		if got := managedRenderNodeFor([]envlist.Entry{e}, req, p, c.node); (got == managedRenderNode) != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
