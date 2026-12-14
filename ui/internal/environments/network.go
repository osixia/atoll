package environments

import "context"

// GuestAgentOpen reports whether the service of the guest holds its end of the
// guest agent channel, as libvirt follows it (state of the virtio channel), told
// by osixia-atoll-agent. The end of the computer stays connected when the guest closes
// its own, at a logout for example: the gateway then still sees the former guest
// agent. The guest decides this state; it only tells when it can receive, never
// what it may.
func (l *Libvirt) GuestAgentOpen(ctx context.Context, id string) (bool, error) {
	r, err := l.managedResources(ctx, id)
	if err != nil {
		return false, err
	}
	return r.GuestAgentOpen, nil
}
