package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os/exec"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
)

var (
	errSystemCurrent = errors.New("already installed system version")
	errSystemOlder   = errors.New("older system version")
)

// systemUpdatePolicy comes from the computer, never from the update source.
type systemUpdatePolicy struct {
	trusted        ed25519.PublicKey
	revoked        []string
	authorizedRef  string
	currentVersion string
	publication    *verifiedPublication
}

// verifyManifest authenticates the candidate for every transport. The commit
// and UKIs must still be checked against it before use.
func (p systemUpdatePolicy) verifyManifest(ctx context.Context, document, signature io.Reader) (installmedia.Manifest, error) {
	return p.verifyCandidate(ctx, document, signature, false)
}

func (p systemUpdatePolicy) verifyCandidate(ctx context.Context, document, signature io.Reader, forKey bool) (installmedia.Manifest, error) {
	if isletfile.Revoked(p.trusted, p.revoked) {
		return installmedia.Manifest{}, errors.New("revoked system signing key")
	}
	m, err := installmedia.Verify(document, signature, p.trusted)
	if err != nil {
		return installmedia.Manifest{}, err
	}
	if err := checkSystemUpdateTarget(ctx, p.currentVersion, p.authorizedRef, m); err != nil {
		if forKey && errors.Is(err, errSystemCurrent) && m.Version == p.currentVersion {
			return m, nil
		}
		return installmedia.Manifest{}, err
	}
	return m, nil
}

func checkSystemUpdateTarget(ctx context.Context, currentVersion, authorizedRef string, candidate installmedia.Manifest) error {
	if err := candidate.Validate(); err != nil {
		return err
	}
	if candidate.OS != "osixia-atoll" || candidate.Ref != authorizedRef {
		return errors.New("unexpected system or unauthorized branch")
	}
	if !installmedia.ValidVersion(currentVersion) {
		return errors.New("invalid installed system version")
	}
	// systemd-boot orders the UKIs by IMAGE_VERSION. Use systemd's
	// comparison here too, including numeric segments and prereleases.
	if currentVersion == candidate.Version {
		return errSystemCurrent
	}
	compare := func(op string) error {
		return exec.CommandContext(ctx, "systemd-analyze", "compare-versions", candidate.Version, op, currentVersion).Run()
	}
	if err := compare("gt"); err != nil {
		if compare("lt") == nil {
			return errSystemOlder
		}
		if compare("eq") == nil {
			return errSystemCurrent
		}
		return fmt.Errorf("cannot establish that system %s is newer than %s: %w", candidate.Version, currentVersion, err)
	}
	return nil
}
