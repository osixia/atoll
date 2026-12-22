package main

import "testing"

func TestOnlyAtollAudioProfile(t *testing.T) {
	for _, label := range []string{"osixia-atoll-audio (enforce)\n", "osixia-atoll-audio (complain)\n"} {
		if !confined(label) {
			t.Errorf("refused %q", label)
		}
	}
	for _, label := range []string{
		"", "unconfined\n", "pipewire (enforce)\n", "osixia-atoll-swtpm (enforce)\n",
		"osixia-atoll-audio//&unconfined (enforce)\n", "osixia-atoll-audio (enforce)\nother\n",
	} {
		if confined(label) {
			t.Errorf("accepted %q", label)
		}
	}
}

func TestOnlyIsletSoundDirectory(t *testing.T) {
	if !runtime("/run/osixia-atoll/managed-islets/islet-0a1b2c3d/audio") {
		t.Fatal("refused the sound directory of an islet")
	}
	for _, dir := range []string{
		"", "/run/user/1000", "/run/osixia-atoll/managed-islets/islet-0a1b2c3d",
		"/run/osixia-atoll/managed-islets/islet-0a1b2c3d/tpm",
		"/run/osixia-atoll/managed-islets/islet-0a1b2c3d/../islet-4e5f6a7b/audio",
		"/run/osixia-atoll/managed-islets/islet-0a1b2c3d/x/audio",
		"/run/osixia-atoll/managed-islets/islet-0a1b2c3d/audio/",
	} {
		if runtime(dir) {
			t.Errorf("accepted %q", dir)
		}
	}
}
