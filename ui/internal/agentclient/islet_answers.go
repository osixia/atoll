package agentclient

import (
	"context"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// maxIsletAnswers bounds the islets kept of a response.
const maxIsletAnswers = 64

// isletAnswers keeps the valid identifiers the agent gives, each once: the
// islets whose system answered once, and among them alone the silent ones.
func isletAnswers(answering, silent []string) (known, quiet []string) {
	for _, id := range answering {
		if len(known) < maxIsletAnswers && validIslet.MatchString(id) && !slices.Contains(known, id) {
			known = append(known, id)
		}
	}
	for _, id := range silent {
		if slices.Contains(known, id) && !slices.Contains(quiet, id) {
			quiet = append(quiet, id)
		}
	}
	return known, quiet
}

// IsletAnswers gives the islets whose system answered once, and those of
// them that run without answering, without network nor USB devices
// (ARCHITECTURE.md 11.1); none while the agent does not answer.
func (c *Client) IsletAnswers() (answering, silent []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Available {
		return nil, nil
	}
	return slices.Clone(c.answering), slices.Clone(c.silent)
}

// ForgetGuestService makes the computer forget that the system of the islet
// answers, in the administrator mode.
func (c *Client) ForgetGuestService(ctx context.Context, id string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_FORGET_GUEST_SERVICE, Environment: id})
}
