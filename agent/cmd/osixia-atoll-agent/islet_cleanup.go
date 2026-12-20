package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"slices"
	"syscall"

	"github.com/osixia/atoll/agent/internal/isletimages"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

var (
	errCleanupBusy    = errors.New("Impossible de vérifier les fichiers inutilisés pour le moment. Réessayez plus tard.")
	errCleanupChanged = errors.New("Les fichiers à supprimer ont changé. Vérifiez à nouveau la place à libérer.")
)

// cleanupImages never takes paths or image names from the caller. The token
// binds confirmation to the exact preview, independently of access control.
func (s *islets) cleanupImages(ctx context.Context, remove bool, token string) (*agentv1.IsletCleanup, error) {
	if remove && len(token) != sha256.Size*2 || !remove && token != "" {
		return nil, errCleanupChanged
	}
	var result *agentv1.IsletCleanup
	err := errCleanupBusy
	s.withImageUsage(func(used map[string]bool, keepPortable bool) {
		if keepPortable { // No complete view of the initial images of all policies.
			return
		}
		// A copy can still need a parent before its child is registered.
		// Prevent a new copy starting between the check and the last removal.
		s.keeper.mu.Lock()
		defer s.keeper.mu.Unlock()
		for _, j := range s.keeper.jobs {
			if !j.finished {
				return
			}
		}
		result, err = s.cleanupUnused(ctx, used, remove, token)
	})
	return result, err
}

func (s *islets) cleanupUnused(ctx context.Context, used map[string]bool, remove bool, token string) (*agentv1.IsletCleanup, error) {
	type candidate struct {
		print string
		depth int
	}
	var files []candidate
	var total uint64
	h := sha256.New()
	// List returns only directories named by a disk digest, in lexical order.
	for _, print := range isletimages.List(s.images) {
		if used[print] {
			continue
		}
		if ctx.Err() != nil {
			return nil, errCleanupBusy
		}
		chain, err := isletimages.Chain(s.images, s.images, print)
		if err != nil {
			return nil, errCleanupBusy
		}
		f, err := isletimages.OpenReference(s.images, print)
		if err != nil {
			return nil, errCleanupBusy
		}
		var st syscall.Stat_t
		err = syscall.Fstat(int(f.Fd()), &st)
		f.Close()
		if err != nil || st.Blocks < 0 || uint64(st.Blocks) > (^uint64(0)-total)/512 {
			return nil, errCleanupBusy
		}
		// Sparse disks occupy their allocated blocks, not their apparent size.
		total += uint64(st.Blocks) * 512
		fmt.Fprintf(h, "%s:%d:%d\n", print, st.Ino, st.Blocks)
		files = append(files, candidate{print, len(chain)})
	}
	preview := &agentv1.IsletCleanup{DiskBytes: total, Token: fmt.Sprintf("%x", h.Sum(nil))}
	if !remove {
		return preview, nil
	}
	if token != preview.Token {
		return nil, errCleanupChanged
	}
	// Delete children first, so an interruption leaves usable parents.
	slices.SortFunc(files, func(a, b candidate) int { return b.depth - a.depth })
	for _, file := range files {
		if ctx.Err() != nil {
			return nil, errCleanupBusy
		}
		if err := isletimages.Remove(s.images, file.print); err != nil {
			log.Printf("islets: manual cleanup: %v", err)
			return nil, errors.New("Certains fichiers n’ont pas pu être supprimés. Vérifiez à nouveau la place à libérer.")
		}
	}
	return &agentv1.IsletCleanup{DiskBytes: total}, nil
}
