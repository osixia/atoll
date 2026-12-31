package desktop

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/ui/internal/creation"
	creationv1 "github.com/osixia/atoll/ui/internal/creationproto/v1"
	"github.com/osixia/atoll/ui/internal/islets"
	"github.com/osixia/atoll/ui/internal/personal"
)

// StartIsletCreator launches the same separately usable executable. No
// command, path, project, installation medium or network comes from the UI.
// The islets it adds go to the archipelago group, the last it was opened
// from (placeAdded).
func (p *API) StartIsletCreator(group string) error {
	if !p.app.policy().UnverifiedAccepted(p.app.organizationNow()) {
		return errIsletFilesDisabled
	}
	exe, err := os.Executable()
	if err != nil {
		return agentipc.Explain("creator", "L’outil de création n’a pas pu s’ouvrir. Réessayez.", err)
	}
	// Beside the interface in development; else that of its package,
	// osixia-atoll-islet-builder (ARCHITECTURE.md 13.3), never one the PATH
	// would give.
	tool := ""
	for _, candidate := range []string{filepath.Join(filepath.Dir(exe), "osixia-atoll-islet"), "/usr/bin/osixia-atoll-islet"} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			tool = candidate
			break
		}
	}
	if tool == "" {
		return errors.New("L’outil de création n’est pas installé sur cet ordinateur.")
	}
	cmd := exec.Command(tool)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	// The waves of its page as those of the interface (cmd/osixia-atoll-islet).
	cmd.Env = os.Environ()
	if w := p.app.Waves(); w.Hidden {
		cmd.Env = append(cmd.Env, "OSIXIA_ATOLL_WAVES=hidden")
	} else if w.Still {
		cmd.Env = append(cmd.Env, "OSIXIA_ATOLL_WAVES=still")
	}
	// The tool survives UI-only reloads. Its own close handling protects work.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		log.Printf("creation: %v", err)
		return errors.New("L’outil de création n’a pas pu s’ouvrir.")
	}
	go func() { _ = cmd.Wait() }()
	p.app.mu.Lock()
	p.app.creationGroup = group
	p.app.mu.Unlock()
	// Release the full-screen veil so the separate utility can be used.
	p.app.hide()
	return nil
}

func (a *App) serveCreation(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	a.mu.Lock()
	a.creationCancel = cancel
	a.mu.Unlock()
	defer cancel()
	p := &API{app: a}
	err := creation.Serve(ctx, func(ctx context.Context, req *creationv1.Request, report func(*creationv1.Response)) *creationv1.Response {
		status := a.creationStatus()
		if req.Action == creationv1.Action_ACTION_STATUS {
			return status
		}
		if !status.CanImport {
			return &creationv1.Response{Error: status.Reason}
		}
		id, err := p.addIslet(ctx, IsletFile{Local: true, Path: req.File, ParentOnly: req.ParentOnly}, func(p islets.Progress) {
			report(&creationv1.Response{Phase: string(p.Phase), Completed: uint64(max(p.Done, 0)), Total: uint64(max(p.Total, 0))})
		})
		if err != nil {
			return &creationv1.Response{Error: err.Error()}
		}
		a.mu.Lock()
		group := a.creationGroup
		a.mu.Unlock()
		a.placeAdded(id, group)
		return &creationv1.Response{Id: id}
	})
	if err != nil {
		log.Printf("creation importer: %v", err)
	}
}

func (a *App) creationStatus() *creationv1.Response {
	if !a.policy().UnverifiedAccepted(a.organizationNow()) {
		return &creationv1.Response{Reason: errIsletFilesDisabled.Error()}
	}
	if a.Islets == nil {
		return &creationv1.Response{Reason: "L’ajout d’un îlot n’est pas disponible ici."}
	}
	// Nothing received in the space of the person while the computer is
	// locked: the tool says why, to try again after the unlock.
	if personal.DoorClosed() {
		return &creationv1.Response{Reason: personal.ErrSetAside.Error()}
	}
	// A stale or stopped agent does not silently turn into a standalone host.
	if a.Agent == nil {
		return &creationv1.Response{Reason: "Le service Osixia Atoll n’est pas disponible."}
	}
	state, _ := a.Agent.Snapshot()
	if !state.Available {
		return &creationv1.Response{Reason: "Le service Osixia Atoll ne répond pas. Réessayez."}
	}
	return &creationv1.Response{CanImport: true}
}
