package environments

import "context"

// PrepareCapture prepares the microphone gate of the islet; osixia-atoll-agent
// checks that its QEMU records only through that gate before it starts.
func (l *Libvirt) PrepareCapture(ctx context.Context, id string) error {
	if l.Capture == nil {
		return nil
	}
	return l.Capture.Prepare(id)
}
