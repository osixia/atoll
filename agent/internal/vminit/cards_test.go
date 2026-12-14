package vminit

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const (
	intelWiFi = "pci:v00008086d000006F0sv00008086sd00000244bc02sc80i00"
	realtek   = "pci:v000010ECd00008168sv00001043sd000085F7bc02sc00i00"
	unknown   = "pci:v00001234d00005678sv00000000sd00000000bc02sc00i00"
	bridge    = "pci:v00008086d000029C0sv00001AF4sd00001100bc06sc00i00"
	aliases   = "pci:v00008086d000006F0sv*sd*bc*sc*i* iwlwifi\npci:v000010ECd00008168sv*sd*bc*sc*i* r8169\n[broken r8169\n"
)

func TestWantedDrivers(t *testing.T) {
	wanted, missing := wantedDrivers(aliases, []pciCard{{"00:01.0", intelWiFi, false}, {"00:1f.0", bridge, false}})
	if !reflect.DeepEqual(wanted, map[string]bool{"iwlwifi": true}) || missing != nil {
		t.Fatalf("wanted %v, missing %v", wanted, missing)
	}
	wanted, missing = wantedDrivers(aliases, []pciCard{{"00:02.0", realtek, false}, {"00:03.0", unknown, false}, {"00:04.0", unknown, true}})
	if !reflect.DeepEqual(wanted, map[string]bool{"r8169": true}) {
		t.Fatalf("wanted %v", wanted)
	}
	// A network card without a driver is told, not one the kernel already
	// drives, such as virtio-net.
	if want := []string{"00:03.0 " + unknown}; !reflect.DeepEqual(missing, want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
}

func TestCardModules(t *testing.T) {
	table := "iwlwifi cfg80211.ko mac80211.ko iwlwifi.ko iwlmvm.ko\nmt7921e cfg80211.ko mac80211.ko mt76.ko\nr8169 r8169.ko\n"
	if got, want := cardModules(table, map[string]bool{"iwlwifi": true, "mt7921e": true}), []string{"cfg80211.ko", "mac80211.ko", "iwlwifi.ko", "iwlmvm.ko", "mt76.ko"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := cardModules(table, map[string]bool{}); got != nil {
		t.Fatalf("no card, got %v", got)
	}
	if got := cardModules(table, nil); len(got) != 6 {
		t.Fatalf("cards unread: every module should load, got %v", got)
	}
}

func TestUnusedFirmware(t *testing.T) {
	table := "iwlwifi iwlwifi-\nmt7921e mediatek/\nmt7925e mediatek/\nath11k_pci ath11k/\n"
	if got, want := unusedFirmware(table, map[string]bool{"mt7925e": true}), []string{"iwlwifi-", "ath11k/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, a shared firmware must stay", got)
	}
	if got := unusedFirmware(table, nil); got != nil {
		t.Fatalf("cards unread: nothing may go, got %v", got)
	}
}

func TestPCICards(t *testing.T) {
	sys := t.TempDir()
	dir := filepath.Join(sys, "bus/pci/devices/0000:00:01.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "modalias"), []byte(intelWiFi+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cards, err := pciCards(sys)
	if err != nil || len(cards) != 1 || cards[0].modalias != intelWiFi || cards[0].bound {
		t.Fatalf("%v, %v", cards, err)
	}
	if err := os.Symlink("x", filepath.Join(dir, "driver")); err != nil {
		t.Fatal(err)
	}
	if cards, _ = pciCards(sys); !cards[0].bound {
		t.Fatal("a driver not seen")
	}
}

func TestModuleRequest(t *testing.T) {
	if name, ok := moduleRequest([]string{"-q", "--", "crypto-ccm(aes)"}); !ok || name != "crypto-ccm(aes)" {
		t.Fatalf("%q, %v", name, ok)
	}
	if name, ok := moduleRequest([]string{"-q", "--", "evil\nname\x1b"}); !ok || name != "evil?name?" {
		t.Fatalf("%q, %v", name, ok)
	}
	if _, ok := moduleRequest([]string{"ccm"}); ok {
		t.Fatal("not what the kernel gives")
	}
}
