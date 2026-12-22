package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// ImportOrganizationFile gives f, a new organization file on a key, to
// osixia-atoll-agent, in the administrator mode, which takes it, with the
// export folder beside it, only signed under a CA the computer knows and
// not older than its own (ARCHITECTURE.md 6.0, « Autorités »). It gives
// what changed, in the words of the person.
func (c *Client) ImportOrganizationFile(ctx context.Context, f USBFile) ([]string, error) {
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_IMPORT_ORGANIZATION_FILE, UsbFile: f.agent()})
	if err != nil {
		return nil, err
	}
	return response.OrganizationChanges, nil
}
