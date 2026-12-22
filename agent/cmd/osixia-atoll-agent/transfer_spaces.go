package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

// exportSpace keeps the owner selected by the agent with the directory
// throughout an export, including when a different person is signed in.
type exportSpace struct {
	path string
	uid  uint32
}

// sourceSpace never switches the active person. A recovery mount lives under
// a root-only parent and is always closed, including after USB/I/O failures.
func (t *policyTransfer) sourceSpace(ctx context.Context, id string, key recoverykey.Keys) (exportSpace, func() error, error) {
	if t.vaults == nil {
		return exportSpace{}, nil, errors.New("Les données personnelles ne sont pas disponibles.")
	}
	uid := t.vaults.account()
	if t.iso {
		if t.people == nil {
			return exportSpace{}, nil, errPersonUnknown
		}
		account := t.people.Account(id)
		if account < personUIDFirst || account > personUIDLast {
			return exportSpace{}, nil, errPersonUnknown
		}
		uid = uint32(account)
	} else if t.person == nil || id != t.person() {
		// In an added session only the person of the served account is offered.
		return exportSpace{}, nil, errPersonUnknown
	}
	noop := func() error { return nil }
	state, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_STATE, Uid: uid, Person: id})
	if err != nil || state == nil || state.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return exportSpace{}, nil, errVaultFailed
	}
	if !state.Exists {
		return exportSpace{}, nil, errVaultLocked
	}
	if state.Open {
		if id != t.person() {
			return exportSpace{}, nil, errors.New("Un autre coffre est ouvert : fermez-le avant cet export.")
		}
		return exportSpace{filepath.Join(agentipc.Spaces, id), uid}, noop, nil
	}
	if key == nil {
		return exportSpace{}, nil, errors.New("Le code administrateur est nécessaire pour ouvrir les coffres à exporter.")
	}
	if t.vaults.admin != nil {
		if err := t.vaults.admin.CheckGeneration(); err != nil {
			return exportSpace{}, nil, err
		}
	}
	token, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_TOKEN, Uid: uid, Person: id})
	if err != nil || token == nil || token.Outcome != vaultv1.Outcome_OUTCOME_DONE || len(token.Token) == 0 {
		return exportSpace{}, nil, errors.New("Ce coffre n’a pas d’accès de récupération pour l’administrateur.")
	}
	recovery, err := key.Open(token.Token)
	if err != nil {
		return exportSpace{}, nil, errors.New("Ce coffre ne peut pas être ouvert avec l’accès de récupération de cet administrateur.")
	}
	defer clear(recovery)
	opened, err := t.vaults.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_OPEN_EXPORT, Uid: uid, Person: id, Recovery: recovery})
	cleanup := func() error { return t.closeExportSpace(ctx, id, uid) }
	if err != nil || opened == nil || opened.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return exportSpace{}, nil, errors.Join(errVaultFailed, cleanup())
	}
	return exportSpace{vault.ExportSpace(vault.Images, id), uid}, cleanup, nil
}

func (t *policyTransfer) closeExportSpace(ctx context.Context, id string, uid uint32) error {
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	r, err := t.vaults.call(finish, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CLOSE_EXPORT, Uid: uid, Person: id})
	if err != nil || r == nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("L’espace ouvert pour l’export n’a pas pu être refermé. Redémarrez cet ordinateur.")
	}
	return nil
}

// Only the current person's already open vault needs no recovery key.
func (t *policyTransfer) needsRecovery(id string) bool {
	return t.person == nil || id != t.person()
}
