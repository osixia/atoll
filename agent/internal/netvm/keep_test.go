package netvm

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Turned off while the computer holds the cards, the Wi-Fi and a cable stay
// off in the network VM, and on the computer when the cards come back.
func TestKeepAndHandBack(t *testing.T) {
	store := filepath.Join(t.TempDir(), "network.pb")
	// Settings of the person, in their space, beside the store in the tests.
	space := dirFiles{filepath.Dir(store)}
	if err := KeepWiFi(space, false); err != nil {
		t.Fatal(err)
	}
	if err := KeepEthernet(space, "52:54:00:12:34:56", false); err != nil {
		t.Fatal(err)
	}
	if err := KeepEthernet(space, "not a mac", false); err == nil {
		t.Fatal("a card without address kept")
	}
	if err := KeepWiFi(nil, false); err == nil {
		t.Fatal("kept without a space open")
	}
	m := &Manager{Config: Config{Store: store}}
	m.mu.Lock()
	m.load()
	wifi, off := m.config.WifiEnabled, slices.Clone(m.config.EthernetDisabled)
	m.mu.Unlock()
	if wifi || !slices.Equal(off, []string{"52:54:00:12:34:56"}) {
		t.Fatalf("network VM finds Wi-Fi %v, cables off %v", wifi, off)
	}
	// The cards come back: the Wi-Fi off first, the cable once its card is
	// there.
	root := t.TempDir()
	oldNet, oldBack := sysNet, cardsBack
	t.Cleanup(func() { sysNet, cardsBack = oldNet, oldBack })
	sysNet, cardsBack = root, 2*time.Second
	var mu sync.Mutex
	var ran []string
	m.Command = func(_ context.Context, path string, args ...string) error {
		mu.Lock()
		defer mu.Unlock()
		ran = append(ran, strings.Join(args, " "))
		return nil
	}
	m.handBack(context.Background())
	if err := os.MkdirAll(filepath.Join(root, "enp0s31f6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "enp0s31f6", "address"), []byte("52:54:00:12:34:56\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := []string{"radio wifi off", "device set enp0s31f6 autoconnect no", "device disconnect enp0s31f6"}
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		got := slices.Clone(ran)
		mu.Unlock()
		if slices.Equal(got, want) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("commands %q, want %q", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Turned on again on the computer: on in the store.
	if err := KeepWiFi(dirFiles{filepath.Dir(store)}, true); err != nil {
		t.Fatal(err)
	}
	if err := KeepEthernet(dirFiles{filepath.Dir(store)}, "52:54:00:12:34:56", true); err != nil {
		t.Fatal(err)
	}
	if c, err := readAll(store); err != nil || !c.WifiEnabled || len(c.EthernetDisabled) != 0 {
		t.Fatalf("store %v, %v", c, err)
	}
}
