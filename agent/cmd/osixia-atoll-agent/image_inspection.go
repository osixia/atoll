package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/isletimages"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/isletfile"
)

// imageInspectionTime bounds the inspection of one disk, over that of
// diskimage.
const imageInspectionTime = 20 * time.Minute

// imageInspector inspects the disk of an image in the space of person, empty
// for a common one, by osixia-atoll-vault through call, callVault when nil: osixia-atoll-agent
// never parses a disk, nor can it start a process of another account
// (ARCHITECTURE.md 12.5).
func imageInspector(person string, call func(context.Context, *vaultv1.Request) (*vaultv1.Response, error)) isletimages.Inspect {
	if call == nil {
		call = callVault
	}
	return func(ctx context.Context, disk *os.File, m isletfile.Manifest) error {
		// Its path as it is now, through the descriptor of a space too.
		path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", disk.Fd()))
		if err != nil {
			return err
		}
		info, err := disk.Stat()
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return isletimages.ErrInspection
		}
		backing := ""
		if m.From != nil {
			backing = isletfile.LayerParent(m.From.SHA256)
		}
		ctx, cancel := context.WithTimeout(ctx, imageInspectionTime)
		defer cancel()
		response, err := call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_INSPECT_IMAGE, Person: person,
			ImageInspection: &vaultv1.ImageInspection{Path: path, Device: uint64(st.Dev), Inode: st.Ino, Capacity: m.Disk.Capacity, Backing: backing}})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case err == nil && response.GetOutcome() == vaultv1.Outcome_OUTCOME_DONE:
			return nil
		case err == nil && response.GetOutcome() == vaultv1.Outcome_OUTCOME_FAILED:
			log.Printf("islets: image %s refused by its inspection", m.Disk.SHA256)
			return isletimages.ErrInspection
		}
		log.Printf("islets: image %s not inspected: %s, %v", m.Disk.SHA256, response.GetOutcome(), err)
		return isletimages.ErrUninspected
	}
}

// trustedImage tells an image signed by one of keys: its publisher answers
// for its disk, which is not inspected here.
func trustedImage(keys []isletfile.Key) func(manifest, signature []byte) bool {
	return func(manifest, signature []byte) bool {
		_, verified, err := isletfile.VerifyManifest(manifest, signature, keys)
		return err == nil && verified
	}
}

// inspectImage makes sure that the image of print kept in dir, and those
// under it, may carry a new islet of person: signed by a publisher trusted
// now, or inspected, which an image whose publisher lost that trust is not
// yet.
func (s *islets) inspectImage(ctx context.Context, person, dir, print string) error {
	var keys []isletfile.Key
	if s.keys != nil {
		keys = s.keys()
	}
	return isletimages.InspectChain(ctx, dir, s.images, print, trustedImage(keys), imageInspector(person, s.callVault))
}
