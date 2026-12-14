package vault

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"

	"github.com/osixia/atoll/agent/internal/safedelete"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// erasePerson is called only for an identity durably retired by osixia-atoll-agent.
// It deliberately does not need a vault secret: the administrator removes it.
func (v *Vaults) erasePerson(ctx context.Context, w who) (vaultv1.Outcome, error) {
	if !filepath.IsAbs(v.ExportClear) {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("clear-space root missing")
	}
	if err := v.prepare(w); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	if outcome, err := v.closeExport(ctx, w); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
		return outcome, err
	}
	if outcome, err := v.close(ctx, w); err != nil || outcome != vaultv1.Outcome_OUTCOME_DONE {
		return outcome, err
	}
	for _, target := range [][2]string{
		{v.Images, w.person + ".luks"},
		{v.Spaces, w.person},
		{filepath.Join(v.ExportClear, strconv.FormatUint(uint64(w.uid), 10)), w.person},
	} {
		if err := safedelete.Remove(ctx, target[0], target[1]); err != nil {
			return vaultv1.Outcome_OUTCOME_FAILED, err
		}
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// removeHome removes people/<uid>/home, the home of the account of a person
// on our ISO (ARCHITECTURE.md 2.1), by descriptors: the service, which may
// remove what the person made in it whatever its rights (CAP_FOWNER), and
// not osixia-atoll-agent, which may not.
func (v *Vaults) removeHome(ctx context.Context, w who) (vaultv1.Outcome, error) {
	if !filepath.IsAbs(v.ExportClear) {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("clear-space root missing")
	}
	if err := safedelete.Remove(ctx, filepath.Join(v.ExportClear, strconv.FormatUint(uint64(w.uid), 10)), "home"); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}

// removeAccountDirectory removes people/<uid> whole, with the account of a
// person removed on our ISO.
func (v *Vaults) removeAccountDirectory(ctx context.Context, w who) (vaultv1.Outcome, error) {
	if !filepath.IsAbs(v.ExportClear) {
		return vaultv1.Outcome_OUTCOME_FAILED, errors.New("clear-space root missing")
	}
	if err := safedelete.Remove(ctx, v.ExportClear, strconv.FormatUint(uint64(w.uid), 10)); err != nil {
		return vaultv1.Outcome_OUTCOME_FAILED, err
	}
	return vaultv1.Outcome_OUTCOME_DONE, nil
}
