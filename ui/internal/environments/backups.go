package environments

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/backups"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

type BackupList struct {
	// Only the agent can grant permission, never the JSON report.
	canSaveRestore bool
	Available      bool            `json:"available"`
	Reason         string          `json:"reason"`
	Simulated      bool            `json:"simulated"`
	Points         []backups.Point `json:"points"`
	// Used estimates the space the points take, in bytes; 0 when unknown.
	Used int64 `json:"used"`
}

type backupEngine interface {
	Backups(context.Context, string) (BackupList, error)
	SaveBackup(context.Context, string, string) error
	RestoreBackup(context.Context, string, string) error
	DeleteBackup(context.Context, string, string) error
}

func (m *Manager) Backups(ctx context.Context, id string) (BackupList, error) {
	e, ok := Find(id)
	if !ok {
		return BackupList{}, errors.New(errUnknown)
	}
	if !e.Backupable {
		return BackupList{Reason: "Cet îlot ne conserve pas de sauvegardes.", Points: []backups.Point{}}, nil
	}
	engine, ok := m.Engine.(backupEngine)
	if !ok {
		return BackupList{Reason: "Les sauvegardes ne sont pas disponibles.", Points: []backups.Point{}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	return engine.Backups(ctx, id)
}

func (m *Manager) SaveBackup(ctx context.Context, id, label string) error {
	label, err := backups.Label(label)
	if err != nil {
		return err
	}
	return m.backupChange(ctx, id, OperationSaving, "", func(engine backupEngine) error { return engine.SaveBackup(ctx, id, label) })
}

func (m *Manager) RestoreBackup(ctx context.Context, id, point string) error {
	err := m.backupChange(ctx, id, OperationRestoring, point, func(engine backupEngine) error { return engine.RestoreBackup(ctx, id, point) })
	// Restored, it may open again: no longer offered to go back.
	if err == nil {
		m.setFailed(id, false)
	}
	return err
}

func (m *Manager) DeleteBackup(ctx context.Context, id, point string) error {
	return m.backupChange(ctx, id, OperationDeleting, point, func(engine backupEngine) error { return engine.DeleteBackup(ctx, id, point) })
}

// Backups use the same operation lock as opening/closing. The capability and
// point are checked before stopping; a failed clean shutdown never forces it.
func (m *Manager) backupChange(ctx context.Context, id string, kind Operation, point string, change func(backupEngine) error) error {
	e, ok := Find(id)
	if !ok {
		return errors.New(errUnknown)
	}
	if !e.Backupable {
		return errors.New("Cet îlot ne permet pas les sauvegardes.")
	}
	engine, ok := m.Engine.(backupEngine)
	if !ok {
		return errors.New("Les sauvegardes ne sont pas disponibles.")
	}
	end, err := m.Begin(id, kind, nil)
	if err != nil {
		return err
	}
	defer end()
	list, err := engine.Backups(ctx, id)
	if err != nil {
		return err
	}
	if !list.Available {
		return errors.New(list.Reason)
	}
	if (kind == OperationSaving || kind == OperationRestoring) && !list.canSaveRestore {
		return errors.New("Cet îlot ne permet pas les sauvegardes.")
	}
	if kind != OperationSaving && !slices.ContainsFunc(list.Points, func(p backups.Point) bool { return p.ID == point }) {
		return errors.New("Cette sauvegarde n’est plus disponible.")
	}
	state, err := m.Engine.State(ctx, id)
	if err != nil {
		return err
	}
	if state == StateUnknown || state == StateAbsent {
		return errors.New("Cet îlot n’est pas disponible pour le moment.")
	}
	if state != StateOff {
		if err := m.Control(ctx, id, ReleaseStop); err != nil {
			return err
		}
	}
	// Read the actual state again, never trust an acknowledgement alone.
	state, err = m.Engine.State(ctx, id)
	if err != nil {
		return err
	}
	if state != StateOff {
		return errors.New("L’îlot doit être éteint avant de continuer.")
	}
	return change(engine)
}

func (l *Libvirt) Backups(ctx context.Context, id string) (BackupList, error) {
	response, err := l.managedCall(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_LIST)
	if err != nil {
		return BackupList{Reason: err.Error(), Points: []backups.Point{}}, nil
	}
	list := BackupList{Available: true, canSaveRestore: response.GetManagedBackupAllowed()}
	if err := json.Unmarshal(response.GetManagedBackups(), &list); err != nil {
		return BackupList{}, backupFailure(id, "consultées", err)
	}
	return list, nil
}

func backupFailure(id, action string, err error) error {
	if err == nil {
		return nil
	}
	log.Printf("environments: backups of %s: %v", id, err)
	if errors.Is(err, syscall.ENOSPC) {
		return errors.New("Il ne reste pas assez de place sur cet ordinateur. Libérez de la place avant de réessayer.")
	}
	var path *os.PathError
	var command *exec.ExitError
	if errors.As(err, &path) || errors.As(err, &command) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("Les sauvegardes de %s n’ont pas pu être %s. Laissez-le éteint et réessayez.", name(id), action)
	}
	return agentipc.Tell("environments: backups", fmt.Sprintf("Les sauvegardes de %s n’ont pas pu être %s. Réessayez.", name(id), action), err)
}

func (l *Libvirt) SaveBackup(ctx context.Context, id, label string) error {
	return l.managedBackup(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, label, 0)
}
func (l *Libvirt) RestoreBackup(ctx context.Context, id, point string) error {
	return l.managedBackup(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_RESTORE, point, 0)
}
func (l *Libvirt) DeleteBackup(ctx context.Context, id, point string) error {
	return l.managedBackup(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_DELETE, point, 0)
}

func (s *Simulated) Backups(ctx context.Context, id string) (BackupList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	points := append([]backups.Point{}, s.backups[id]...)
	// Some space for each point, to show it.
	return BackupList{Available: true, canSaveRestore: true, Simulated: true, Points: points, Used: int64(len(points)) * 850 << 20}, nil
}
func (s *Simulated) SaveBackup(ctx context.Context, id, label string) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	if label == "" {
		label = "Sauvegarde"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backups == nil {
		s.backups = map[string][]backups.Point{}
	}
	s.backups[id] = append([]backups.Point{{ID: fmt.Sprint(time.Now().UnixNano()), Name: label, Created: time.Now().UnixMilli()}}, s.backups[id]...)
	return nil
}
func (s *Simulated) RestoreBackup(ctx context.Context, id, point string) error {
	return s.SaveBackup(ctx, id, backups.BeforeRestore)
}
func (s *Simulated) DeleteBackup(ctx context.Context, id, point string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.backups[id] = slices.DeleteFunc(s.backups[id], func(p backups.Point) bool { return p.ID == point })
	return nil
}

// automaticEngine makes automatic points (backups.Store.CreateAutomatic).
type automaticEngine interface {
	SaveAutomaticBackup(ctx context.Context, id string, keep int) error
}

// AutomaticBackup makes an automatic point of an islet just closed, unless
// its last one is recent, keeping its latest keep automatic points
// (ARCHITECTURE.md 11.2.5). It never stops the islet: one still on is left
// as it is. It tells whether it made one.
func (m *Manager) AutomaticBackup(ctx context.Context, id string, keep int, interval time.Duration) (bool, error) {
	e, ok := Find(id)
	if !ok || !e.Backupable {
		return false, nil
	}
	engine, ok := m.Engine.(backupEngine)
	automatic, ok2 := m.Engine.(automaticEngine)
	if !ok || !ok2 {
		return false, nil
	}
	end, err := m.Begin(id, OperationSaving, nil)
	if err != nil {
		return false, err
	}
	defer end()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	list, err := engine.Backups(ctx, id)
	if err != nil || !list.Available || !list.canSaveRestore {
		return false, err
	}
	for _, p := range list.Points {
		if p.Automatic && time.Since(time.UnixMilli(p.Created)) < interval {
			return false, nil
		}
	}
	if state, err := m.Engine.State(ctx, id); err != nil || state != StateOff {
		return false, err
	}
	return true, automatic.SaveAutomaticBackup(ctx, id, keep)
}

func (l *Libvirt) SaveAutomaticBackup(ctx context.Context, id string, keep int) error {
	return l.managedBackup(ctx, id, agentv1.Action_ACTION_MANAGED_ISLET_BACKUP_SAVE, "", uint32(keep))
}

func (s *Simulated) SaveAutomaticBackup(ctx context.Context, id string, keep int) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backups == nil {
		s.backups = map[string][]backups.Point{}
	}
	points := append([]backups.Point{{ID: fmt.Sprint(time.Now().UnixNano()), Name: "Sauvegarde automatique", Created: time.Now().UnixMilli(), Automatic: true}}, s.backups[id]...)
	kept := 0
	s.backups[id] = slices.DeleteFunc(points, func(p backups.Point) bool {
		if !p.Automatic {
			return false
		}
		kept++
		return kept > keep
	})
	return nil
}

func (l *Libvirt) managedBackup(ctx context.Context, id string, action agentv1.Action, argument string, count uint32) error {
	_, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{
		Action: action, Environment: id, Id: argument, ManagedBackupCount: count,
	})
	return err
}
