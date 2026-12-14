package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/policystore"
	"github.com/osixia/atoll/agent/internal/usbvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
)

// The organization file the installation kept in data
// (installmedia.OrganizationDataDir), without an MDM: on a new computer,
// osixia-atoll-agent sets the configurations of the organization and of the
// computer it carries, as the administrator sets them in Administration
// (ARCHITECTURE.md 6.0, « Premier démarrage et inscription »). It is checked
// again, as anything read from data.

// keptOrganizationDir is the folder of the kept file, in the agent's.
func keptOrganizationDir(agentDir string) string {
	return filepath.Join(agentDir, filepath.Base(installmedia.OrganizationDataDir))
}

// appliedName records the file whose configurations are set, by its
// fingerprint: set once, not again at each start over what came after.
const appliedName = "applied"

// applyKeptOrganization sets the configurations of the kept file on a new
// computer, once per file. It reports whether it set them.
func applyKeptOrganization(dir string, policies *policystore.Store, newComputer bool, now time.Time) (bool, error) {
	if !newComputer {
		return false, nil
	}
	raw, err := readKept(filepath.Join(dir, orgfile.Name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	file, err := orgfile.Read(raw, now)
	if err != nil {
		return false, err
	}
	// With an MDM, the configurations are its own.
	if file.Mdm != nil {
		return false, nil
	}
	fingerprint := hex.EncodeToString(file.Fingerprint[:])
	if b, err := os.ReadFile(filepath.Join(dir, appliedName)); err == nil && string(b) == fingerprint+"\n" {
		return false, nil
	}
	// Read first, set after: a file whose configuration does not apply
	// changes nothing.
	var org policy.Organization
	if len(file.OrganizationConfiguration) != 0 {
		if org, err = policy.ParseOrganization(file.OrganizationConfiguration); err != nil {
			return false, err
		}
	}
	var computer policy.Computer
	if len(file.ComputerConfiguration) != 0 {
		if computer, err = policy.ParseComputer(file.ComputerConfiguration); err != nil {
			return false, err
		}
	}
	if err := org.Validate(); err != nil {
		return false, err
	}
	if err := computer.Validate(); err != nil {
		return false, err
	}
	if _, err := policies.SetOrganization(org); err != nil {
		return false, fmt.Errorf("configuration of the organization: %w", err)
	}
	if _, err := policies.SetComputer(computer); err != nil {
		return false, fmt.Errorf("configuration of the computer: %w", err)
	}
	return true, writeAtomic(filepath.Join(dir, appliedName), []byte(fingerprint+"\n"))
}

// readKept reads the kept file, a regular file of the agent's alone,
// bounded.
func readKept(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: not a file of the agent's alone", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, orgfile.Max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > orgfile.Max {
		return nil, orgfile.ErrInvalid
	}
	return b, nil
}

// useOrganizationFile puts raw, an organization file brought on a key, in
// place of the kept one, on a new computer only, when it continues it
// (orgfile.Continues: the same key, or a new one the former signed, and not
// older), then sets its configurations.
func useOrganizationFile(dir string, raw []byte, policies *policystore.Store, newComputer bool, now time.Time) error {
	if !newComputer {
		return errors.New("Quelqu’un est déjà venu sur cet ordinateur : son organisation ne change plus ici.")
	}
	file, err := orgfile.Read(raw, now)
	if err != nil {
		return errors.New("Ce fichier d’organisation n’est pas valide. Demandez-en un autre à votre organisation.")
	}
	kept, err := readKept(filepath.Join(dir, orgfile.Name))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	default:
		former, err := orgfile.Read(kept, now)
		if err != nil {
			return errors.New("Le fichier d’organisation conservé sur cet ordinateur n’est plus valide. Il ne peut pas être remplacé ici.")
		}
		if !file.Continues(former) {
			return errors.New("Ce fichier ne vient pas de l’organisation de cet ordinateur, ou il est plus ancien que le sien.")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, orgfile.Name), raw); err != nil {
		return err
	}
	_, err = applyKeptOrganization(dir, policies, true, now)
	return err
}

// withOrganizationFile serves ACTION_USE_ORGANIZATION_FILE: the file read
// on the side that holds the USB (keysSide), never by the interface. It
// serves too the reading of the catalogues kept with it (keptCatalogs),
// those of the person served, served.
func withOrganizationFile(call func(context.Context, *agentv1.Request) *agentv1.Response, usbNow func() *usbvm.Manager, computer func() storageFiles, dir string, policies *policystore.Store, newComputer func() bool, served servedCatalogs) func(context.Context, *agentv1.Request) *agentv1.Response {
	var mu sync.Mutex
	kept := &keptCatalogs{dir: filepath.Join(dir, installmedia.OrganizationCatalogsDir), given: served.given}
	if policies != nil {
		kept.organization = policies.Organization
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if keptCatalogsRead(r) {
			return kept.read(r)
		}
		if r.Action != agentv1.Action_ACTION_USE_ORGANIZATION_FILE {
			return call(ctx, r)
		}
		mu.Lock()
		raw, err := read(keysSide(usbNow(), computer), r.UsbFile, agentv1.FileKind_FILE_KIND_ORGANIZATION_BOOTSTRAP)
		if err == nil {
			err = useOrganizationFile(dir, raw, policies, newComputer(), time.Now())
		}
		mu.Unlock()
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			log.Printf("organization file: %v", err)
			response.Error = err.Error()
		}
		return response
	}
}
