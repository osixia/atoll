package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/netvm"
	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/agent/internal/transferstate"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

const transferStateFile = "portable-state.json"

type transferredState struct {
	Agent        transferstate.State `json:"agent"`
	SourceIslets map[string]string   `json:"sourceIslets"`
	Complete     bool                `json:"complete,omitempty"`
}

func validateTransferState(state transferstate.State, ids []string) error {
	if err := state.Validate(); err != nil {
		return err
	}
	for name, raw := range state {
		if name == "catalog-tokens.json" || name == transferstate.GivenCatalogTokens {
			continue
		}
		m, err := transferstate.Decode(name, raw)
		if err != nil {
			return err
		}
		switch v := m.(type) {
		case *netvmv1.Config:
			if err := netvm.ValidateConfig(v); err != nil {
				return err
			}
		case *agentv1.StoredState:
			if err := vpn.ValidatePortable(v, ids); err != nil {
				return err
			}
		case *agentv1.Archipelagos:
			if err := checkArchipelagos(v); err != nil {
				return err
			}
		case *agentv1.DeviceRules:
			if err := checkDeviceRules(v); err != nil {
				return err
			}
		case *agentv1.FileSending:
			if len(raw) > maxSendingRules || len(v.NoSend) > 64 || len(v.NoReceive) > 64 || len(v.OpenUrls) > 64 || len(v.MakeSafe) > 64 || len(v.ChosenIslets) > 64 {
				return transferstate.ErrInvalid
			}
		}
	}
	return nil
}

// completePersonalState derives mappings from the agent's own registry.
// The interface never chooses which existing islet receives a rule.
func (t *policyTransfer) completePersonalState(ctx context.Context) error {
	if t.pending == nil || t.vaults == nil || !t.vaults.open.Load() || t.sealer == nil {
		return errVaultLocked
	}
	id := t.person()
	folder, err := personaldir.Open(filepath.Join(t.pending.spaces, id), int(t.vaults.account()))
	if err != nil {
		return err
	}
	defer folder.Close()
	sealed := t.sealer.Seal(folder, id)
	if err := clearPortableRestores(sealed); err != nil {
		return err
	}
	raw, err := sealed.Read(transferStateFile, 2*transferstate.MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var state transferredState
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Complete {
		return nil
	}
	if len(state.SourceIslets) > 64 {
		return transferstate.ErrInvalid
	}
	ids := map[string]string{}
	environments := []string{vpn.HostEnvironment}
	if t.islets != nil {
		for _, entry := range t.islets.trusted.Entries() {
			if entry.Person == id && entry.Islet {
				environments = append(environments, entry.ID)
				if old := state.SourceIslets[entry.Instance]; old != "" {
					if ids[old] != "" {
						return transferstate.ErrInvalid
					}
					ids[old] = entry.ID
				}
			}
		}
	}
	if len(ids) != len(state.SourceIslets) {
		return errors.New("Les îlots doivent être préparés avant leurs réglages personnels.")
	}
	restored, _, err := state.Agent.Remap(ids)
	if err != nil {
		return err
	}
	restored, err = restored.ReidentifyNetworks(id)
	if err != nil {
		return err
	}
	if err := validateTransferState(restored, environments); err != nil {
		return err
	}
	for name, data := range restored {
		if name == "catalog-tokens.json" {
			return transferstate.ErrInvalid
		}
		if name == transferstate.GivenCatalogTokens {
			if t.store == nil {
				return transferstate.ErrInvalid
			}
			if err := t.store.WithCatalogTokens(id, policy.Import, func(policy.Policy) error { return folder.Write(name, data) }); err != nil {
				return err
			}
			continue
		}
		if err := folder.Write(name, data); err != nil {
			return err
		}
	}
	state.Complete = true
	state.Agent = nil
	raw, err = json.Marshal(state)
	if err != nil {
		return err
	}
	if err := sealed.Write(transferStateFile, raw); err != nil {
		return err
	}
	if t.reload != nil {
		t.reload()
	}
	return ctx.Err()
}
