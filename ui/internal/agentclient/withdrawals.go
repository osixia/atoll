package agentclient

import (
	"context"
	"encoding/json"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// maxWithdrawals bounds what is read of the islets the policy has erased.
const maxWithdrawals = 192

// IsletWithdrawal is an islet the policy refuses or no longer imposes and has erased
// (ARCHITECTURE.md 8.5): Organization, lifted by the MDM, otherwise by the
// administrator; Removed, once erased, otherwise under way.
type IsletWithdrawal struct {
	ID                    string
	Organization, Removed bool
}

// takeWithdrawals reads them in response, the lock held.
func (c *Client) takeWithdrawals(response *agentv1.Response) {
	c.isletWithdrawals, c.isletsByPolicy = nil, nil
	for _, w := range response.IsletWithdrawals {
		if len(c.isletWithdrawals) < maxWithdrawals && validIslet.MatchString(w.GetEnvironment()) {
			c.isletWithdrawals = append(c.isletWithdrawals, IsletWithdrawal{ID: w.Environment, Organization: w.Organization, Removed: w.Removed})
		}
	}
	for _, id := range response.IsletsByPolicy {
		if len(c.isletsByPolicy) < 64 && validIslet.MatchString(id) {
			c.isletsByPolicy = append(c.isletsByPolicy, id)
		}
	}
}

// IsletWithdrawals are the islets of the person the policy has erased, the
// last the agent said.
func (c *Client) IsletWithdrawals() []IsletWithdrawal {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.isletWithdrawals)
}

// IsletsByPolicy are the islets of the person the policy brought.
func (c *Client) IsletsByPolicy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.isletsByPolicy)
}

// IsletWithdrawalSeen tells the agent that the person has seen that the
// islet id is gone.
func (c *Client) IsletWithdrawalSeen(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_ISLET_WITHDRAWAL_SEEN, Environment: id})
}

// SetPolicyErasing is SetPolicy, the administrator having confirmed that
// the islets p no longer imposes are erased with their files.
func (c *Client) SetPolicyErasing(ctx context.Context, p policy.Policy) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_POLICY, Policy: data, ConfirmIsletWithdrawal: true})
}
