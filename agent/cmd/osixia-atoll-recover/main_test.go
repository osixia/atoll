package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/osixia/atoll/agent/internal/holders"
)

func TestRecoverComputer(t *testing.T) {
	for _, tc := range []struct{ fail, want string }{
		{"preflight", "preflight"}, {"save", "preflight save"},
		{"stop", "preflight save stop"},
		{"resave", "preflight save stop resave list destroy verify devices"},
		{"list", "preflight save stop resave list"},
		{"destroy", "preflight save stop resave list destroy verify devices start"},
		{"verify", "preflight save stop resave list destroy verify"},
		{"still active", "preflight save stop resave list destroy verify"},
		{"devices", "preflight save stop resave list destroy verify devices"},
		{"start", "preflight save stop resave list destroy verify devices start"},
		{"", "preflight save stop resave list destroy verify devices start"},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			var calls []string
			record := func(step string) error {
				calls = append(calls, step)
				if tc.fail == step {
					return errors.New(step)
				}
				return nil
			}
			listed := false
			const name = "osixia-atoll-usb"
			err := recoverComputer(t.Context(), recovery{
				save: func() error {
					if slices.Contains(calls, "stop") {
						return record("resave")
					}
					return record("save")
				},
				run: func(_ context.Context, path string, args ...string) error {
					if path == virsh {
						if strings.Join(args, " ") != "-c qemu:///system destroy "+name {
							t.Fatalf("unexpected virsh %v", args)
						}
						return record("destroy")
					}
					return record(args[0])
				},
				active: func(context.Context) (map[string]bool, error) {
					if len(calls) == 0 {
						return nil, record("preflight")
					}
					step := "list"
					if listed {
						step = "verify"
					}
					running := map[string]bool{"unrelated": true, name: !listed || tc.fail == "still active"}
					listed = true
					return running, record(step)
				},
				devices: func(context.Context) error { return record("devices") },
			})
			if (err == nil) != (tc.fail == "") || strings.Join(calls, " ") != tc.want {
				t.Fatalf("steps %v, err %v", calls, err)
			}
		})
	}
}

// The agent still running writes over the first note what it holds in
// memory: the note it starts from again is that of after its stop.
func TestRecoverNoteOutlivesTheAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "holders.json")
	var started map[holders.Function]holders.Holder
	err := recoverComputer(t.Context(), recovery{
		save: func() error { return holders.GiveAllBack(path) },
		run: func(_ context.Context, _ string, args ...string) error {
			switch args[0] {
			case "stop":
				return os.WriteFile(path, []byte(`{"version":1,"confirmed":{"usb":"vm"}}`), 0o600)
			case "start":
				var err error
				started, err = holders.Confirmed(path)
				return err
			}
			return nil
		},
		active:  func(context.Context) (map[string]bool, error) { return nil, nil },
		devices: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range holders.Functions {
		if started[f] != holders.Computer {
			t.Errorf("%s: started again with %q", f, started[f])
		}
	}
}

func TestAuthorizeUSB(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"1-2", "1-2:1.0"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "authorized"), []byte("0"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := authorizeUSB(root, root); err == nil {
		t.Fatal("failed driver probe ignored")
	}
	for _, name := range []string{"1-2", "1-2:1.0"} {
		b, err := os.ReadFile(filepath.Join(root, name, "authorized"))
		if err != nil || string(b) != "1" {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}
}
