package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverComputer(t *testing.T) {
	for _, tc := range []struct{ fail, want string }{
		{"preflight", "preflight"}, {"save", "preflight save"},
		{"stop", "preflight save stop"},
		{"list", "preflight save stop list"},
		{"destroy", "preflight save stop list destroy verify devices start"},
		{"verify", "preflight save stop list destroy verify"},
		{"still active", "preflight save stop list destroy verify"},
		{"devices", "preflight save stop list destroy verify devices"},
		{"start", "preflight save stop list destroy verify devices start"},
		{"", "preflight save stop list destroy verify devices start"},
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
				save: func() error { return record("save") },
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
