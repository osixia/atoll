package builder

import (
	"context"
	"errors"
	"io"

	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
	"github.com/osixia/atoll/contracts/guestpackage/capability"
)

// CheckProject boots and stops a local preparation and checks its guest handshake.
func (s *Store) CheckProject(ctx context.Context, slug string, log io.Writer) error {
	return s.checkStart(ctx, slug, log, "", true)
}

func qualifyGuest(hello *guestagentv1.Hello) error {
	var problems []error
	if hello.GetProtocolVersion() < 4 {
		problems = append(problems, errors.New("Le service ne prend pas en charge les changements d’écran."))
	}
	if hello.GetProtocolVersion() < 5 {
		problems = append(problems, errors.New("Le service ne prend pas en charge les envois de fichiers."))
	}
	if hello.GetProtocolVersion() < 6 || hello.GetUpdate() == nil || capability.CheckCapability(hello.GetUpdate()) != nil ||
		hello.GetUpdate().GetUpdaterProtocol() != capability.Protocol {
		problems = append(problems, errors.New("Le service n’annonce pas de mécanisme de mise à jour compatible."))
	}
	return errors.Join(problems...)
}
