package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/policy"
)

func TestPrepareClosedDisksReplacesCurrentDiskWithSnapshotFreeCopy(t *testing.T) {
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Skip("qemu-img unavailable")
	}
	qemuIO, err := exec.LookPath("qemu-io")
	if err != nil {
		t.Skip("qemu-io unavailable")
	}
	run := func(name string, args ...string) {
		t.Helper()
		if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, output)
		}
	}
	dir := t.TempDir()
	anchor := filepath.Join(dir, "anchor.qcow2")
	run(qemu, "create", "-f", "qcow2", anchor, "1G")
	raw, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, image := imageFile(t, string(raw), nil)
	images := filepath.Join(dir, "images")
	if err := os.MkdirAll(filepath.Join(images, image), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(images, image, "manifest.json"), manifest, 0444); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "source")
	const id = "islet-00000001"
	const logical = "islets/" + id + "/disk.qcow2"
	disk := filepath.Join(source, logical)
	if err := os.MkdirAll(filepath.Dir(disk), 0700); err != nil {
		t.Fatal(err)
	}
	run(qemu, "create", "-f", "qcow2", "-F", "qcow2", "-b", anchor, disk)
	run(qemuIO, "-f", "qcow2", "-c", "write -P 0xb3 0 4k", disk)
	run(qemu, "snapshot", "-c", "old-state", disk)
	run(qemuIO, "-f", "qcow2", "-c", "write -P 0xa5 0 4k", disk)
	tree, err := transferfiles.Open(source, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	files, err := tree.Scan(t.Context(), func(string, bool) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(dir, "workspace")
	tr := &policyTransfer{islets: &islets{images: images}, vaults: &vaults{uid: uint32(os.Getuid()) + 1,
		call: func(ctx context.Context, req *vaultv1.Request) (*vaultv1.Response, error) {
			if req.Uid != uint32(os.Getuid()) {
				t.Fatal("disk conversion uses the session account")
			}
			switch req.Operation {
			case vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK:
				if req.WorkBytes <= uint64(files[0].StoredSize()) {
					t.Fatal("workspace size leaves no room for conversion")
				}
				if err := os.Mkdir(workspace, 0700); err != nil {
					return nil, err
				}
			case vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK:
				job := filepath.Join(workspace, req.WorkIslet)
				input := filepath.Join(job, vault.ExportDiskInput)
				tools := diskimage.Tools{}
				size, err := tools.Rebase(ctx, input, anchor, 1<<30)
				if err != nil {
					return nil, err
				}
				if err := tools.Convert(ctx, input, filepath.Join(job, vault.ExportDiskOutput), anchor, []string{anchor}, size); err != nil {
					return nil, err
				}
			default:
				t.Fatalf("unexpected operation: %s", req.Operation)
			}
			return &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}, nil
		},
	}}
	person := policybundle.Person{Key: "alice", SourceIslets: map[string]string{"bureau": id},
		Policy: policy.Policy{Islets: map[string]policy.Islet{"bureau": {InitialImage: image}}}}
	work, converted, err := tr.prepareClosedDisks(t.Context(), &person, uint32(os.Getuid()), source, tree.Read, workspace, files)
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	output, ok := converted[logical]
	if !ok || output.Print == files[0].Print {
		t.Fatal("source was not replaced by the prepared output")
	}
	raw, err = os.ReadFile(filepath.Join(workspace, output.Path))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, bytes.Repeat([]byte{0xb3}, 4096)) || !bytes.Contains(raw, bytes.Repeat([]byte{0xa5}, 4096)) {
		t.Fatal("converted disk carried snapshot data or lost current data")
	}
}
