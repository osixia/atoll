package vminit

import (
	"strings"
	"testing"
)

const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// The parameters of the hash tree come from the initramfs, read strictly.
func TestParseVerity(t *testing.T) {
	good := "data-blocks 100\nhash-start 100\nroot-hash " + hash + "\nsalt " + hash + "\n"
	p, err := parseVerity([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if want := "1 /dev/vda /dev/vda 4096 4096 100 100 sha256 " + hash + " " + hash; p.table("/dev/vda") != want {
		t.Fatalf("table %q", p.table("/dev/vda"))
	}
	for name, bad := range map[string]string{
		"twice":          good + "salt " + hash + "\n",
		"unknown":        good + "ignore_corruption 1\n",
		"short hash":     strings.Replace(good, "root-hash "+hash, "root-hash 0123", 1),
		"no salt":        strings.Replace(good, "salt "+hash+"\n", "", 1),
		"hash in data":   strings.Replace(good, "hash-start 100", "hash-start 99", 1),
		"no blocks":      strings.Replace(good, "data-blocks 100", "data-blocks 0", 1),
		"not a number":   strings.Replace(good, "data-blocks 100", "data-blocks x", 1),
		"injected table": strings.Replace(good, "salt "+hash, "salt "+hash+" 1 ignore_corruption", 1),
	} {
		if _, err := parseVerity([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
