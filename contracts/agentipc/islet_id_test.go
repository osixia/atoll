package agentipc

import "testing"

func TestValidIsletID(t *testing.T) {
	for _, id := range []string{"islet-a1b2c3d4", "islet-00000000", "islet-zzzzzzzz"} {
		if !ValidIsletID(id) {
			t.Errorf("%s refused", id)
		}
	}
	for _, id := range []string{"islet-1", "islet-999", "islet-A1b2c3d4", "islet-a1b2c3d", "islet-a1b2c3d45", "islet-a1b2-3d4", "debian", "", "islet-a1b2c3d4\n"} {
		if ValidIsletID(id) {
			t.Errorf("%q accepted", id)
		}
	}
}

// The paths and names made from the identifier stay within their limits:
// a Unix socket path (108 bytes with its NUL), a libvirt machine name.
func TestIsletIDLengths(t *testing.T) {
	id := IsletIDPrefix + "abcdefgh"
	if !ValidIsletID(id) || len(id) != len(IsletIDPrefix)+IsletIDLength {
		t.Fatal(id)
	}
	for _, path := range []string{ManagedDisplaySocket(id), ManagedTPMSocket(id), ManagedGuestAgentSocket(id), ManagedFilesSocket(id), ManagedSpeakerSocket(id), ManagedMicrophoneSocket(id),
		ManagedAudioRuntime(id) + "/pipewire-0", ManagedAudioRuntime(id) + "/pipewire-0-manager"} {
		if len(path) >= 108 {
			t.Errorf("%s: %d bytes", path, len(path))
		}
	}
	// libvirt names the machine qemu-<id>-<name> within 64 characters.
	if name := "qemu-4294967295-" + EnvironmentDomain(id); len(name) > 64 {
		t.Errorf("%s: %d", name, len(name))
	}
}
