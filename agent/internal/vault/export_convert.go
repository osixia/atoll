package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"golang.org/x/sys/unix"
)

const ExportDiskJob = "job.json"
const ExportDiskInput = "input.qcow2"
const ExportDiskOutput = "current.qcow2"

// ExportJob is written by the agent, in a workspace owned by root.
// Image and Base are the exact manifest hashes; Layers are the private
// ancestors from nearest to furthest, stored under fixed names.
type ExportJob struct {
	Image string `json:"image"`
	// Parents are the common images under Image, its parent first
	// (ARCHITECTURE.md 12.9).
	Parents []string `json:"parents,omitempty"`
	// Carried is how many of Image then Parents are images of the person,
	// not kept in the common ones: copied in the workspace by the agent,
	// under the names of the layers. An image over a common one is never
	// under one, so they come first.
	Carried  int      `json:"carried,omitempty"`
	Capacity int64    `json:"capacity"`
	Layers   []string `json:"layers,omitempty"`
}

var exportIsletID = regexp.MustCompile(`^` + agentipc.IsletIDPattern + `$`)

func ExportLayerName(print string) string { return "layer-" + print + ".qcow2" }

func ExportCredential() (*syscall.Credential, error) {
	account, err := user.Lookup("osixia-atoll-disk")
	if err != nil {
		return nil, err
	}
	uid, uerr := strconv.ParseUint(account.Uid, 10, 31)
	gid, gerr := strconv.ParseUint(account.Gid, 10, 31)
	if uerr != nil || gerr != nil || uid == 0 || gid == 0 {
		return nil, errors.New("invalid conversion account")
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func readExportJob(path string) (ExportJob, error) {
	var job ExportJob
	invalid := errors.New("invalid export conversion job")
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return job, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return job, invalid
	}
	d := json.NewDecoder(io.LimitReader(f, 4097))
	d.DisallowUnknownFields()
	if d.Decode(&job) != nil || d.Decode(new(any)) != io.EOF ||
		!policy.ValidFilePrint(job.Image) || len(job.Parents) > isletfile.MaxChain ||
		job.Carried < 0 || job.Carried > len(job.Parents)+1 ||
		job.Capacity <= 0 || job.Capacity > diskimage.MaxPortableCapacity || len(job.Layers) > 32 {
		return job, invalid
	}
	seen := map[string]bool{job.Image: true}
	for _, parent := range job.Parents {
		if !policy.ValidFilePrint(parent) || seen[parent] {
			return job, invalid
		}
		seen[parent] = true
	}
	for _, layer := range job.Layers {
		if !policy.ValidFilePrint(layer) || seen[layer] {
			return job, invalid
		}
		seen[layer] = true
	}
	return job, nil
}

func (v *Vaults) convertExportDisk(ctx context.Context, w who, id string) (vaultv1.Outcome, error) {
	failed := vaultv1.Outcome_OUTCOME_FAILED
	if v.WorkCredential == nil || v.ExportWork == "" || !exportIsletID.MatchString(id) {
		return failed, errors.New("invalid export workspace")
	}
	workspace := filepath.Join(v.ExportWork, w.person)
	open, err := v.Mounted(workspace)
	if err != nil {
		return failed, err
	}
	if !open || !v.Opened(exportWorkMapper(w.person)) {
		return vaultv1.Outcome_OUTCOME_MISSING, nil
	}
	account, err := v.WorkCredential()
	if err != nil {
		return failed, err
	}
	if account == nil || account.Uid == 0 || account.Gid == 0 || account.Uid == w.uid {
		return failed, errors.New("conversion requires a separate unprivileged account")
	}
	dir := filepath.Join(workspace, id)
	job, err := readExportJob(filepath.Join(dir, ExportDiskJob))
	if err != nil {
		return failed, err
	}
	return flattenExport(ctx, diskimage.Tools{Credential: account}, agentipc.Images, dir, job)
}

// flattenExport writes the current state of the disk of the job in dir over
// its nearest layer. Every parent is set here, from the job of the agent:
// none the copies name is followed.
func flattenExport(ctx context.Context, tools diskimage.Tools, images, dir string, job ExportJob) (vaultv1.Outcome, error) {
	failed := vaultv1.Outcome_OUTCOME_FAILED
	parent := ""
	var parents []string
	chain := append([]string{job.Image}, job.Parents...)
	for i := len(chain) - 1; i >= 0; i-- {
		path := filepath.Join(images, chain[i], "reference.qcow2")
		if i < job.Carried {
			path = filepath.Join(dir, ExportLayerName(chain[i]))
			if parent != "" {
				if _, err := tools.Rebase(ctx, path, parent, 1); err != nil {
					return failed, err
				}
			}
		}
		parent = path
		parents = append(parents, path)
	}
	for i := len(job.Layers) - 1; i >= 0; i-- {
		layer := filepath.Join(dir, ExportLayerName(job.Layers[i]))
		if _, err := tools.Rebase(ctx, layer, parent, job.Capacity); err != nil {
			return failed, err
		}
		parent = layer
		parents = append(parents, layer)
	}
	input := filepath.Join(dir, ExportDiskInput)
	capacity, err := tools.Rebase(ctx, input, parent, job.Capacity)
	if err != nil {
		return failed, err
	}
	if err := tools.Convert(ctx, input, filepath.Join(dir, ExportDiskOutput), parent, parents, capacity); err != nil {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
			return vaultv1.Outcome_OUTCOME_NO_ROOM, err
		}
		return failed, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}
