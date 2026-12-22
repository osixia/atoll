package sysvm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeSetting(path, value string) error { return os.WriteFile(path, []byte(value), 0o600) }

func TestDisableIPv6WithoutTheStack(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "ipv6", "conf")
	if err := disableIPv6(conf, "at-fw0", writeSetting); err != nil {
		t.Fatal(err)
	}
}

func TestDisableIPv6WritesTheLink(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "conf")
	for _, dir := range []string{"all", "at-fw0"} {
		if err := os.MkdirAll(filepath.Join(conf, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := disableIPv6(conf, "at-fw0", writeSetting); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(conf, "at-fw0", "disable_ipv6")); err != nil || string(got) != "1" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestDisableIPv6MissingLinkFails(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "conf")
	if err := os.MkdirAll(filepath.Join(conf, "all"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := disableIPv6(conf, "at-fw0", writeSetting); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestDisableIPv6OtherFailure(t *testing.T) {
	refused := errors.New("refused")
	// Stack absent or not, a failure other than a missing file stays.
	conf := filepath.Join(t.TempDir(), "conf")
	if err := disableIPv6(conf, "at-fw0", func(string, string) error { return refused }); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if err := disableIPv6(conf, "at-fw0", func(string, string) error { return os.ErrPermission }); !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
}
