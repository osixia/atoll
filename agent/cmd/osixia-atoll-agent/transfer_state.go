package main

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"

	"github.com/osixia/atoll/agent/internal/catalogtrust"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/policybundle"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/transferfiles"
	"github.com/osixia/atoll/agent/internal/transferstate"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// personalPayload tells whether person brings anything into a space of
// their own: files, settings of the agent, catalogs.
func personalPayload(person policybundle.Person) bool {
	return len(person.Files) > 0 || len(person.Agent) > 0 || person.Catalogs != nil
}

// sourceCatalogs reads the catalogs of person in their space at source, as
// osixia-atoll-agent sealed them (ARCHITECTURE.md 8.6): none when there are
// none, or when their file was removed, changed or is not valid, as when
// the space opens (ownCatalogs).
func (t *policyTransfer) sourceCatalogs(source exportSpace, person string) (*catalogtrust.File, error) {
	if t.sealer == nil || t.vaults == nil {
		return nil, nil
	}
	dir, err := personaldir.OpenReadOnly(source.path, int(source.uid))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f := readOwnCatalogs(t.sealer.Seal(dir, person))
	if f.Empty() {
		return nil, nil
	}
	return &f, nil
}

func personalSecret(keys []string) bool {
	for _, key := range keys {
		if !policybundle.PolicySecret(key) {
			return true
		}
	}
	return false
}
func readTransferState(space string, uid int) (transferstate.State, error) {
	state := transferstate.State{}
	total := 0
	dir, err := personaldir.OpenReadOnly(space, uid)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		defer dir.Close()
		for _, name := range transferstate.Names {
			if name == "catalog-tokens.json" {
				continue
			}
			raw, err := dir.Read(name, transferstate.MaxBytes)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			total += len(raw)
			if total > transferstate.MaxBytes {
				return nil, transferstate.ErrInvalid
			}
			state[name] = raw
		}
	}
	tree, err := transferfiles.Open(space, uid)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	defer tree.Close()
	tokens, err := tree.Read("catalogs/tokens.json")
	if errors.Is(err, os.ErrNotExist) {
		return state, state.Validate()
	}
	if err != nil {
		return nil, err
	}
	defer tokens.Close()
	raw, err := io.ReadAll(io.LimitReader(tokens, transferstate.MaxBytes+1))
	if err != nil || len(raw) > transferstate.MaxBytes {
		return nil, transferstate.ErrInvalid
	}
	state["catalog-tokens.json"] = raw
	return state, state.Validate()
}
func captureTransferState(space string, uid int, person *policybundle.Person, omitted *referenceOmissions, mark string) error {
	state, err := readTransferState(space, uid)
	if err != nil {
		return err
	}
	// Of a space not opened since, the uses the computer lost do not leave
	// with the export: another computer would take them up.
	state, dropped, err := state.WithoutFormerComputerUses(mark)
	if err != nil {
		return err
	}
	omitted.computer = omitted.computer || dropped
	known, err := state.Secrets()
	if err != nil {
		return err
	}
	for _, key := range person.RequestedSecrets {
		if !policybundle.PolicySecret(key) {
			if _, ok := known[key]; !ok {
				return errors.New("Un accès sélectionné n’est plus disponible : relisez les éléments à exporter.")
			}
		}
	}
	state, err = state.Filter(person.Settings, person.RequestedSecrets)
	if err != nil {
		return err
	}
	ids := map[string]string{}
	for _, id := range person.SourceIslets {
		ids[id] = id
	}
	var skipped bool
	person.Agent, skipped, err = state.Remap(ids)
	if err != nil {
		return err
	}
	omitted.personal = omitted.personal || skipped
	environments := []string{"_host"}
	for _, id := range person.SourceIslets {
		environments = append(environments, id)
	}
	if err := validateTransferState(person.Agent, environments); err != nil {
		return err
	}
	credentials, err := person.Agent.Secrets()
	if err != nil {
		return err
	}
	for key := range credentials {
		person.Secrets = append(person.Secrets, key)
	}
	slices.Sort(person.Secrets)
	return nil
}

// Reading access labels never returns their credentials to the interface.
// Closed vaults are inspected only after a fresh recovery authorization.
func (t *policyTransfer) optionsContext(ctx context.Context, administratorCode string, selection *agentv1.TransferSelection) (*agentv1.TransferSelection, error) {
	options := t.options()
	if t.vaults == nil {
		return options, nil
	}
	selected := map[string]bool{}
	if selection == nil {
		selected[t.person()] = true
	} else {
		for _, person := range selection.People {
			if person == nil || !t.people.Known(person.Key) {
				return nil, errPersonUnknown
			}
			selected[person.Key] = true
		}
	}
	var private recoverykey.Keys
	for _, person := range options.People {
		if selected[person.Key] && person.RecoveryRequired && administratorCode != "" {
			if t.recovery == nil {
				return nil, errNoRecovery
			}
			var err error
			private, err = t.recovery.private(administratorCode)
			if err != nil {
				return nil, err
			}
			break
		}
	}
	for _, person := range options.People {
		if !selected[person.Key] || person.RecoveryRequired && administratorCode == "" {
			continue
		}
		source, closeSource, err := t.sourceSpace(ctx, person.Key, private)
		if err != nil {
			return nil, err
		}
		state, readErr := readTransferState(source.path, int(source.uid))
		own, catalogsErr := t.sourceCatalogs(source, person.Key)
		if err := errors.Join(readErr, catalogsErr, closeSource()); err != nil {
			return nil, err
		}
		names, err := state.Secrets()
		if err != nil {
			return nil, err
		}
		person.Catalogs = own != nil
		for id, name := range names {
			person.Secrets = append(person.Secrets, id)
			person.SecretNames[id] = name
		}
		slices.Sort(person.Secrets)
	}
	return options, nil
}
