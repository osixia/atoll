package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/osixia/atoll/contracts/installmedia"
	"golang.org/x/sys/unix"
)

// The transport only supplies streams. The agent determines every relative
// name, the size limit and where the result goes in its private directory.
type systemSource func(context.Context, string, int64) (io.ReadCloser, error)

const maxSystemUKI = 256 << 20

// Keep room for the deployment metadata and writes outside the update.
const systemSpaceMargin = 64 << 20

type systemStage struct {
	dir           string
	manifest      installmedia.Manifest
	slot          string
	composeDigest string
	keyObjects    []systemObject
	publication   []byte
}

// fetchTo writes a new file, never following an external name. The caller
// discards the whole staging directory on interruption or error.
func (src systemSource) fetchTo(ctx context.Context, dir, name string, limit int64, want string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !filepath.IsLocal(name) || limit <= 0 {
		return errors.New("invalid system object")
	}
	in, err := src(ctx, name, limit)
	if err != nil {
		return err
	}
	defer in.Close()
	dst := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	var out io.Writer = f
	if want != "" {
		out = io.MultiWriter(f, h)
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n == 0 || n > limit || (want != "" && hex.EncodeToString(h.Sum(nil)) != want) {
		return fmt.Errorf("invalid content for %s", name)
	}
	return ctx.Err()
}

// This output is only used for short scalar values of an authenticated
// commit, never for a listing.
func commitValue(ctx context.Context, repo, commit, key string) (string, error) {
	cmd := exec.CommandContext(ctx, "ostree", "show", "--repo="+repo, "--print-metadata-key="+key, "--print-hex", commit)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(out, 1025))
	out.Close()
	if err = errors.Join(err, cmd.Wait()); err != nil {
		return "", err
	}
	if len(b) > 1024 {
		return "", errors.New("oversized commit metadata")
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func verifySystemCommit(ctx context.Context, repo string, m installmedia.Manifest, public ed25519.PublicKey) (string, error) {
	key := base64.StdEncoding.EncodeToString(public)
	if err := exec.CommandContext(ctx, "ostree", "sign", "--verify", "--sign-type=ed25519", "--repo="+repo, m.Commit, key).Run(); err != nil {
		return "", fmt.Errorf("OSTree signature: %w", err)
	}
	for name, want := range map[string]string{"version": "'" + m.Version + "'", "ostree.ref-binding": "['" + m.Ref + "']"} {
		got, err := commitValue(ctx, repo, m.Commit, name)
		if err != nil {
			return "", err
		}
		if got != want {
			return "", fmt.Errorf("OSTree %s differs from manifest", name)
		}
	}
	digest, err := commitValue(ctx, repo, m.Commit, "ostree.composefs.digest.v0")
	if err != nil {
		return "", err
	}
	if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size {
		return "", errors.New("invalid composefs digest")
	}
	return digest, nil
}

// stageSystem builds a sparse archive of the new objects, beside the live
// repository. No deployment, boot slot or EFI entry is changed here.
// parent is private to the agent. installed is the current bare repository.
func (p systemUpdatePolicy) stageSystem(ctx context.Context, parent, installed, active string, src systemSource) (*systemStage, error) {
	return p.stage(ctx, parent, src, stageTarget{installed: installed, active: active})
}

type stageTarget struct {
	resume                      *systemResume
	installed, active, expected string
	forKey                      bool
}

func (p systemUpdatePolicy) stage(ctx context.Context, parent string, src systemSource, target stageTarget) (_ *systemStage, err error) {
	installed := target.installed
	slot := map[string]string{"a": "b", "b": "a"}[target.active]
	if !target.forKey && (slot == "" || installed == "") {
		return nil, errors.New("unknown running system slot")
	}
	dir, err := os.MkdirTemp(parent, "system-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	for name, limit := range map[string]int64{installmedia.ManifestName: installmedia.MaxManifestSize, installmedia.SignatureName: ed25519.SignatureSize} {
		if err := src.fetchTo(ctx, dir, installmedia.UKIDir+"/"+name, limit, ""); err != nil {
			return nil, err
		}
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, installmedia.UKIDir, name)) }
	doc, err := read(installmedia.ManifestName)
	if err != nil {
		return nil, err
	}
	sig, err := read(installmedia.SignatureName)
	if err != nil {
		return nil, err
	}
	m, err := p.verifyCandidate(ctx, bytes.NewReader(doc), bytes.NewReader(sig), target.forKey)
	if err != nil {
		return nil, err
	}
	if target.expected != "" && target.expected != m.Version {
		return nil, errSystemChanged
	}
	repo := filepath.Join(dir, installmedia.RepoDir)
	if err := exec.CommandContext(ctx, "ostree", "init", "--repo="+repo, "--mode=archive").Run(); err != nil {
		return nil, err
	}
	commit := installmedia.RepoDir + "/objects/" + m.Commit[:2] + "/" + m.Commit[2:] + ".commit"
	if err := src.fetchTo(ctx, dir, commit, 16<<20, m.Commit); err != nil {
		return nil, err
	}
	if err := src.fetchTo(ctx, dir, commit+"meta", 1<<20, ""); err != nil {
		return nil, err
	}
	digest, err := verifySystemCommit(ctx, repo, m, p.trusted)
	if err != nil {
		return nil, err
	}
	objects, err := signedInventory(ctx, repo, m.Commit)
	if err != nil {
		return nil, err
	}
	resume := target.resume
	transfer := src.fetchTo
	if resume != nil {
		if err := resume.start(doc); err != nil {
			return nil, err
		}
		transfer = resume.transfer
	}
	missing := objects[:0]
	var credits []int64
	if resume != nil && resume.reused {
		credits = make([]int64, 0, len(objects))
	}
	var download, unpacked int64
	for _, obj := range objects {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !target.forKey {
			info, err := os.Lstat(filepath.Join(installed, obj.installedName()))
			if err == nil {
				if !info.Mode().IsRegular() && !(obj.ext == "filez" && info.Mode()&os.ModeSymlink != 0) {
					return nil, errors.New("invalid installed object")
				}
				continue
			}
			if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		var credit int64
		if credits != nil {
			credit = resume.credit(installmedia.RepoDir+"/"+obj.relative(), obj.archived)
			credits = append(credits, credit)
		}
		download += obj.archived + 4096 - credit
		unpacked += obj.unpacked + 4096
		missing = append(missing, obj)
	}

	// The archive remains on disk while OSTree imports its contents.
	slots := []string{slot}
	if target.forKey {
		slots = []string{"a", "b"}
	} else {
		var archiveFS, repoFS unix.Stat_t
		if err := unix.Stat(dir, &archiveFS); err != nil {
			return nil, err
		}
		if err := unix.Stat(installed, &repoFS); err != nil {
			return nil, err
		}
		if archiveFS.Dev == repoFS.Dev {
			download += unpacked
		}
		if err := checkTransferSpace(installed, unpacked+systemSpaceMargin); err != nil {
			return nil, err
		}
	}
	download += systemSpaceMargin
	for _, s := range slots {
		download += maxSystemUKI - resume.credit(installmedia.UKIDir+"/"+m.UKIs[s].Name, maxSystemUKI)
	}
	// Downloaded on data, apart from root and its own rule above.
	needs := computerRoom.common(uint64(max(download, 0)))
	ctx, hold, err := computerRoom.take(ctx, needs...)
	if err != nil {
		if roomError(err) != nil {
			computerRoom.await(needs)
		}
		return nil, err
	}
	defer func() {
		if err = hold.end(err); err == errRoomGone && resume != nil {
			// What came gives its room back: nothing to resume.
			os.RemoveAll(resume.root)
		}
	}()
	var sinceCheck int64
	for i, obj := range missing {
		if i%256 == 0 || sinceCheck+obj.archived >= systemSpaceMargin {
			if err := checkTransferSpace(dir, download); err != nil {
				return nil, err
			}
			sinceCheck = 0
		}
		want := obj.sum
		if obj.ext == "filez" {
			want = ""
		}
		if err := transfer(ctx, dir, installmedia.RepoDir+"/"+obj.relative(), obj.archived, want); err != nil {
			return nil, err
		}
		needed := obj.archived
		if credits != nil {
			needed -= credits[i]
		}
		download -= needed + 4096
		hold.left(uint64(max(download, 0)))
		sinceCheck += needed
	}
	for _, s := range slots {
		if err := checkTransferSpace(dir, download); err != nil {
			return nil, err
		}
		u := m.UKIs[s]
		credit := resume.credit(installmedia.UKIDir+"/"+u.Name, maxSystemUKI)
		if err := transfer(ctx, dir, installmedia.UKIDir+"/"+u.Name, maxSystemUKI, u.SHA256); err != nil {
			return nil, err
		}
		download -= maxSystemUKI - credit
	}
	// Drop the extra links before the isolated importer checks link counts.
	// A key keeps its cache until written: a failure on the key side must
	// not restart the whole download.
	if resume != nil && !target.forKey {
		if err := os.RemoveAll(resume.root); err != nil {
			return nil, err
		}
	}
	stage := &systemStage{dir: dir, manifest: m, slot: slot, composeDigest: digest}
	if target.forKey {
		// In particular, check the decompressed content of every filez
		// against its OSTree checksum before writing anything to the key.
		if err := exec.CommandContext(ctx, "ostree", "fsck", "--quiet", "--repo="+repo).Run(); err != nil {
			// Never resume from content that failed verification.
			if resume != nil {
				os.RemoveAll(resume.root)
			}
			return nil, err
		}
		stage.keyObjects = objects
	} else if err := checkTransferSpace(installed, unpacked+systemSpaceMargin); err != nil {
		return nil, err
	}
	keep = true
	return stage, nil
}
