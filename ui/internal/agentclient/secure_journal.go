package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// JournalKeyWaiting tells that the verification key of the secure journal
// waits to be shown to the administrator (ARCHITECTURE.md 13.2).
func (c *Client) JournalKeyWaiting() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state.Available && c.journalKeyWaiting
}

// TakeJournalKey gives that key, once; never kept here.
func (c *Client) TakeJournalKey(ctx context.Context) (string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_TAKE_JOURNAL_KEY})
	if err != nil {
		return "", err
	}
	return response.JournalKey, nil
}
