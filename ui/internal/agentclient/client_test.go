package agentclient

import (
	"context"
	"errors"
	"testing"
	"time"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/ui/internal/settings"
	"google.golang.org/protobuf/proto"
)

type stubIPC struct {
	response *agentv1.Response
	err      error
	request  *agentv1.Request
}

func (s *stubIPC) Call(_ context.Context, r *agentv1.Request) (*agentv1.Response, error) {
	s.request = r
	if s.response == nil {
		return nil, s.err
	}
	return proto.Clone(s.response).(*agentv1.Response), s.err
}

func TestResetConfirmationDoesNotApplyToRemoval(t *testing.T) {
	for _, reset := range []bool{false, true} {
		c, ipc := clientFixture()
		authorize := c.AuthorizeIsletRemoval
		if reset {
			authorize = c.AuthorizeIsletReset
		}
		if err := authorize(t.Context(), "islet-1"); err != nil {
			t.Fatal(err)
		}
		if r := ipc.request; r == nil || r.Action != agentv1.Action_ACTION_AUTHORIZE_ISLET_RESET || r.Environment != "islet-1" || r.ConfirmIsletReset != reset {
			t.Fatalf("reset %v, request %v", reset, r)
		}
	}
}

func clientFixture() (*Client, *stubIPC) {
	ipc := &stubIPC{response: &agentv1.Response{
		CanManage: true, CanAssign: true, CanConnect: true,
		TunnelsOnly:     []string{"debian"},
		EnvironmentTaps: map[string]string{"debian": "at-env0"},
		Vpns: []*agentv1.Vpn{{Id: "010203040506", Name: "Travail", Link: "on",
			Addresses: []string{"10.9.0.2/32"}, AllowedIps: []string{"10.9.0.0/24"},
			Dns: []string{"10.9.0.1"}, DnsDomains: []string{"example.org"},
			Uses: []*agentv1.Use{{Environment: "debian", Required: true}},
		}},
	}}
	return &Client{IPC: ipc}, ipc
}

func TestPollPublishesConnectionChanges(t *testing.T) {
	c, ipc := clientFixture()
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	// Only the connection state changes; the configuration is identical.
	ipc.response.Vpns[0].Link = "failed"
	ipc.response.Vpns[0].Failure = "Le serveur ne répond pas."
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		c.Run(ctx, func(bool) { cancel() })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("connection change did not notify the interface")
	}
	if c.Level("debian", settings.NetworkConnected) != settings.NetworkError {
		t.Fatal("required VPN failure not reflected in the bar")
	}
	if c.Level("ubuntu", settings.NetworkConnected) != settings.NetworkConnected {
		t.Fatal("unrelated environment affected by failure")
	}
	// Beside the Internet, a connection down leaves the network.
	ipc.response.TunnelsOnly = nil
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	if c.Level("debian", settings.NetworkConnected) != settings.NetworkConnected {
		t.Fatal("a connection down beside the Internet shown as no network")
	}
}

func TestSnapshotsDoNotShareMutableState(t *testing.T) {
	c, _ := clientFixture()
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	s, tunnels := c.Snapshot()
	s.Configs[0].Addresses[0] = "changed"
	s.Configs[0].AllowedIPs[0] = "changed"
	s.Configs[0].DNS[0] = "changed"
	s.Configs[0].DNSDomains[0] = "changed"
	s.Configs[0].Uses[0].Environment = "changed"
	tunnels[0].Uses[0].Required = false
	s, tunnels = c.Snapshot()
	v := s.Configs[0]
	if v.Addresses[0] != "10.9.0.2/32" || v.AllowedIPs[0] != "10.9.0.0/24" || v.DNS[0] != "10.9.0.1" || v.DNSDomains[0] != "example.org" || v.Uses[0].Environment != "debian" || !tunnels[0].Uses[0].Required {
		t.Fatal("a caller changed the client's saved state")
	}
}

func TestUnavailableAgentKeepsAssignmentsWithoutClaimingConnectivity(t *testing.T) {
	c, ipc := clientFixture()
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	ipc.response, ipc.err = nil, errors.New("indisponible")
	if err := c.call(context.Background(), &agentv1.Request{}); err == nil {
		t.Fatal("unavailable agent accepted")
	}
	s, tunnels := c.Snapshot()
	if s.Available || len(s.Configs) != 1 || len(tunnels) != 1 || c.Tap("debian") != "" || c.Level("debian", settings.NetworkConnected) != settings.NetworkUnknown {
		t.Fatal("unavailable agent lost assignments or claimed connectivity")
	}
}

// osixia-atoll-agent restarted faster than a poll, forgetting the session: the
// session is claimed again. Never counted, it is not claimed at each poll.
func TestSessionClaimedAgainAfterAgentRestart(t *testing.T) {
	ctx := context.Background()
	c, ipc := clientFixture()
	ipc.response.SessionKnown = true
	c.ClaimSession(ctx)
	if !c.sessionSent || !c.sessionKnown {
		t.Fatal("session not claimed")
	}
	ipc.response.SessionKnown = false
	_ = c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if c.sessionSent {
		t.Fatal("restart of osixia-atoll-agent not seen")
	}
	c.claimSession(ctx)
	_ = c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SNAPSHOT})
	if !c.sessionSent {
		t.Fatal("claimed again at each poll while never counted")
	}
}

// Kept from the cable and from the Wi-Fi, an islet has no network at all:
// no icon in its bar, as one whose network is off; kept from one way only,
// no icon either while the computer goes through that way.
func TestLevelWithoutAnyMedium(t *testing.T) {
	c, ipc := clientFixture()
	ipc.response.MediaChoice, ipc.response.Medium = true, "wifi"
	ipc.response.NoWired, ipc.response.NoWifi = []string{"ubuntu"}, []string{"ubuntu", "debian"}
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := c.Level("ubuntu", settings.NetworkConnected); got != settings.NetworkNone {
		t.Fatalf("no medium: %v", got)
	}
	if got := c.Level("debian", settings.NetworkConnected); got != settings.NetworkNone {
		t.Fatalf("kept from the Wi-Fi in use: %v", got)
	}
}

func TestIsletCleanupConfirmation(t *testing.T) {
	c, ipc := clientFixture()
	if _, err := c.IsletCleanup(t.Context(), false, ""); err == nil {
		t.Fatal("missing response treated as an empty cache")
	}
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ipc.response.IsletCleanup = &agentv1.IsletCleanup{Token: token, DiskBytes: 4096}
	preview, err := c.IsletCleanup(t.Context(), false, "")
	if err != nil || preview.Bytes != 4096 || ipc.request.Action != agentv1.Action_ACTION_PREVIEW_ISLET_CLEANUP {
		t.Fatal(preview, err)
	}
	ipc.response.IsletCleanup.Token = ""
	result, err := c.IsletCleanup(t.Context(), true, preview.Token)
	if err != nil || result.Bytes != 4096 || ipc.request.Action != agentv1.Action_ACTION_CLEAN_ISLET_IMAGES || ipc.request.IsletCleanupToken != token {
		t.Fatal(result, err)
	}
}

// The enrollment comes with each response, a watch included: a copy, gone
// once the agent is away or says none.
func TestEnrollmentFollowsResponses(t *testing.T) {
	c, ipc := clientFixture()
	ipc.response.Enrollment = &agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE, Code: "K7QM4XHP", Reading: true}
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	e := c.Enrollment()
	if e.GetCode() != "K7QM4XHP" || !e.GetReading() {
		t.Fatalf("enrollment %v", e)
	}
	e.Code = "changed"
	if c.Enrollment().GetCode() != "K7QM4XHP" {
		t.Fatal("a caller changed the client's enrollment")
	}
	ipc.response.Enrollment = nil
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	if c.Enrollment() != nil {
		t.Fatal("an enrollment kept once the agent says none")
	}
	ipc.response.Enrollment = &agentv1.Enrollment{Step: agentv1.EnrollmentStep_ENROLLMENT_STEP_RESPONSE}
	if err := c.call(context.Background(), &agentv1.Request{}); err != nil {
		t.Fatal(err)
	}
	ipc.response, ipc.err = nil, errors.New("indisponible")
	_ = c.call(context.Background(), &agentv1.Request{})
	if c.Enrollment() != nil {
		t.Fatal("an enrollment shown while the agent is away")
	}
}
