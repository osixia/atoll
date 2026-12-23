package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// ComputerErase is the erasing of this computer, on our ISO alone
// (ARCHITECTURE.md 6.0, « Effacer cet ordinateur »): WholeDisk, it lasts for
// hours; UnderWay, asked, the computer turns off to erase itself.
type ComputerErase struct {
	WholeDisk bool `json:"wholeDisk"`
	UnderWay  bool `json:"underWay"`
}

func computerErase(e *agentv1.ComputerErase) *ComputerErase {
	if e == nil {
		return nil
	}
	return &ComputerErase{WholeDisk: e.WholeDisk, UnderWay: e.UnderWay}
}

// ComputerErase gives it; nil where the computer cannot be erased from here,
// or while the agent does not answer.
func (c *Client) ComputerErase() *ComputerErase {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available || c.erase == nil {
		return nil
	}
	e := *c.erase
	return &e
}

// EraseComputer erases this computer for good, then turns it off, in the
// administrator mode; code is the administrator code, asked again where
// there is one.
func (c *Client) EraseComputer(ctx context.Context, code string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ERASE_COMPUTER, AdminCode: code})
}
