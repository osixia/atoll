package policystore

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/contracts/policy"
)

// ReadSystem resolves the same computer settings and revocations as the
// permanent agent. The short-lived update services must not initialize a
// store or load personal policies and must recheck the signed layer each time.
func ReadSystem(dir string) (policy.Computer, []string, error) {
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return policy.Computer{}, nil, errors.New("missing local policy directory")
	}
	s := Store{dir: dir}
	var err error
	if s.computer, err = policy.LoadComputer(filepath.Join(dir, computerFile)); err != nil {
		return policy.Computer{}, nil, err
	}
	if s.organization, err = policy.LoadOrganization(filepath.Join(dir, organizationFile)); err != nil {
		return policy.Computer{}, nil, err
	}
	if err = s.loadSystemMDM(); err != nil {
		return policy.Computer{}, nil, err
	}
	c, o := s.Computer(), s.Organization()
	if err = c.Validate(); err != nil {
		return policy.Computer{}, nil, err
	}
	if err = o.Validate(); err != nil {
		return policy.Computer{}, nil, err
	}
	return c, o.RevokedKeys, nil
}
