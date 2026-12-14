package agentclient

import (
	"context"
	"errors"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// KeyCheck is the security key plugged in for the vault of the person
// (ACTION_CHECK_SECURITY_KEY): Plugged is "", "none", "one" or "several";
// HasCode whether the one key has its code already, which is then asked,
// one to choose for it otherwise; Reading, the one key being read, before
// HasCode and Error; InIslets the devices, by their
// identifier, of the security keys an islet holds.
type KeyCheck struct {
	Plugged  string   `json:"plugged"`
	HasCode  bool     `json:"hasCode"`
	Reading  bool     `json:"reading"`
	Error    string   `json:"error"`
	InIslets []string `json:"inIslets"`
}

var pluggedNames = map[agentv1.SecurityKeyCheck_Plugged]string{
	agentv1.SecurityKeyCheck_PLUGGED_NONE:    "none",
	agentv1.SecurityKeyCheck_PLUGGED_ONE:     "one",
	agentv1.SecurityKeyCheck_PLUGGED_SEVERAL: "several",
}

func (k KeyCheck) proto() *agentv1.SecurityKeyCheck {
	c := &agentv1.SecurityKeyCheck{HasCode: k.HasCode, Reading: k.Reading, Error: k.Error, InIslets: k.InIslets}
	for value, name := range pluggedNames {
		if name == k.Plugged {
			c.Plugged = value
		}
	}
	return c
}

// CheckSecurityKey waits, at most a few seconds, for the security key to
// differ from seen. It does not hold callMu, as watch: the actions of the
// person go on while it waits.
func (c *Client) CheckSecurityKey(ctx context.Context, seen KeyCheck) (KeyCheck, error) {
	var ipc interface {
		Call(context.Context, *agentv1.Request) (*agentv1.Response, error)
	} = agentipc.Client{}
	if c.IPC != nil {
		ipc = c.IPC
	}
	response, err := ipc.Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_CHECK_SECURITY_KEY, SecurityKeySeen: seen.proto()})
	if err != nil {
		return seen, err
	}
	if response.Error != "" {
		return seen, errors.New(response.Error)
	}
	k := response.GetSecurityKey()
	return KeyCheck{Plugged: pluggedNames[k.GetPlugged()], HasCode: k.GetHasCode(), Reading: k.GetReading(), Error: k.GetError(), InIslets: append([]string{}, k.GetInIslets()...)}, nil
}
