package main

import (
	"context"
	"crypto/hpke"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

// sourceSpace never switches the active person. A recovery mount lives under
// a root-only parent and is always closed, including after USB/I/O failures.
func (t *policyTransfer) sourceSpace(ctx context.Context, id string, key hpke.PrivateKey) (string, func() error, error) {
	if source, ok := t.exportSources[id]; ok {
		return source.path, func() error { return nil }, nil
	}
	path, close, err := t.sourceSpaceActual(ctx, id, key)
	if err == nil && t.exportSources != nil {
		t.exportSources[id] = exportSource{path: path, close: close}
		return path, func() error { return nil }, nil
	}
	return path, close, err
}

func (t *policyTransfer) sourceSpaceActual(ctx context.Context, id string, key hpke.PrivateKey) (string, func() error, error) {
	if t.vaults == nil {
		return "", nil, errors.New("Les données personnelles ne sont pas disponibles.")
	}
	state, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: t.vaults.account(), Person: id})
	if err != nil || state == nil || state.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		if _, e := os.Lstat(filepath.Join(vault.Images, id+".luks")); errors.Is(e, os.ErrNotExist) {
			return filepath.Join(agentipc.People, strconv.Itoa(int(t.vaults.account())), id), func() error { return nil }, nil
		}
		return "", nil, errVaultFailed
	}
	noop := func() error { return nil }
	if !state.Exists {
		return filepath.Join(agentipc.People, strconv.Itoa(int(t.vaults.account())), id), noop, nil
	}
	if state.Open {
		if id != t.person() {
			return "", nil, errors.New("Un autre coffre est ouvert : fermez-le avant cet export.")
		}
		return filepath.Join(agentipc.Spaces, id), noop, nil
	}
	if key == nil {
		return "", nil, errors.New("Le code administrateur est nécessaire pour ouvrir les coffres à exporter.")
	}
	token, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: t.vaults.account(), Person: id})
	if err != nil || token.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(token.Token) == 0 {
		return "", nil, errors.New("Ce coffre n’a pas d’accès de récupération pour l’administrateur.")
	}
	recovery, err := recoverykey.Open(key, token.Token)
	if err != nil {
		return "", nil, errors.New("Ce coffre ne peut pas être ouvert avec l’accès de récupération de cet administrateur.")
	}
	defer clear(recovery)
	opened, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_OPEN_EXPORT, Uid: t.vaults.account(), Person: id, Recovery: recovery})
	cleanup := func() error { return t.closeExportSpace(ctx, id) }
	if err != nil || opened.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return "", nil, errors.Join(errVaultFailed, cleanup())
	}
	return vault.ExportSpace(vault.Images, id), cleanup, nil
}

func (t *policyTransfer) closeExportSpace(ctx context.Context, id string) error {
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	r, err := t.vaults.call(finish, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CLOSE_EXPORT, Uid: t.vaults.account(), Person: id})
	if err != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("L’espace ouvert pour l’export n’a pas pu être refermé. Redémarrez cet ordinateur.")
	}
	return nil
}

// A closed encrypted vault needs the administrator recovery key. The current
// person's already open vault and unencrypted spaces do not.
func (t *policyTransfer) needsRecovery(id string) bool {
	if t.person != nil && id == t.person() {
		return false
	}
	_, err := os.Lstat(filepath.Join(vault.Images, id+".luks"))
	return !errors.Is(err, os.ErrNotExist)
}
