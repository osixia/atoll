package agentclient

import (
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"testing"
)

func TestIsletSpeakers(t *testing.T) {
	c := &Client{}
	c.state.Available = true
	c.deviceAccess = &agentv1.DeviceAccess{}
	if c.IsletSpeakers("a", true) {
		t.Fatal("older agent")
	}
	c.deviceAccess.SpeakerRelay = true
	c.deviceAccess.IsletSpeakers = map[string]bool{"a": false}
	if c.IsletSpeakers("a", true) || !c.IsletSpeakers("b", true) || c.IsletSpeakers("b", false) {
		t.Fatal("choice or default ignored")
	}
	c.deviceAccess.SpeakersDisabled = true
	if c.IsletSpeakers("b", true) {
		t.Fatal("global refusal ignored")
	}
	c.deviceAccess.SpeakersDisabled = false
	c.state.Available = false
	if c.IsletSpeakers("b", true) {
		t.Fatal("lost agent")
	}
}
