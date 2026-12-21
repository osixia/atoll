package main

import (
	"context"
	"errors"
	"log"
	"os/exec"
	"regexp"
	"strings"

	"github.com/osixia/atoll/agent/internal/sysvm"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// isletPilotUUID is the form of a libvirt domain UUID.
var isletPilotUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func pausePilotIslet(ctx context.Context, virsh func(context.Context, string) ([]byte, error)) error {
	state, err := readPilotIsletState(ctx, virsh)
	if err == nil && state == agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING {
		_, err = virsh(ctx, "suspend")
		if err == nil {
			state, err = readPilotIsletState(ctx, virsh)
		}
	}
	if err == nil && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED && state != agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF {
		return errors.New("La mise en pause de l’îlot n’a pas pu être confirmée.")
	}
	return err
}

func readPilotIsletState(ctx context.Context, virsh func(context.Context, string) ([]byte, error)) (agentv1.PilotIsletState, error) {
	out, err := virsh(ctx, "domstats")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		state, ok := strings.CutPrefix(strings.TrimSpace(line), "state.state=")
		if !ok {
			continue
		}
		switch state {
		case "3", "7": // paused, suspended by guest
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_PAUSED, nil
		case "5", "6": // shut off, crashed
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_OFF, nil
		case "1", "2", "4": // running, blocked, shutting down
			return agentv1.PilotIsletState_PILOT_ISLET_STATE_RUNNING, nil
		default:
			return 0, errors.New("L’état de cet îlot est inconnu.")
		}
	}
	return 0, errors.New("L’état de cet îlot est indisponible.")
}

// Keep the cause for errors.Is and errors.As, but never include command
// arguments or libvirt's stderr (paths, device names) in messages or logs.
type isletCommandError struct {
	message string
	cause   error
}

func (e *isletCommandError) Error() string { return e.message }
func (e *isletCommandError) Unwrap() error { return e.cause }

func isletVirsh(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	out, err := sysvm.RunVirsh(ctx, stdin, args...)
	if err == nil {
		return out, nil
	}
	command := args[0]
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		log.Printf("islet: virsh %s: exit %d", command, exit.ExitCode())
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		log.Printf("islet: virsh %s: %v", command, err)
	default:
		log.Printf("islet: virsh %s: cannot execute (%T)", command, err)
	}
	var message string
	switch command {
	case "domname":
		message = "Impossible de vérifier l’identité de cet îlot."
	case "domstats", "list":
		message = "L’état de cet îlot est indisponible."
	case "domdisplay":
		message = "Impossible d’afficher cet îlot."
	case "start":
		message = "Cet îlot n’a pas pu démarrer. Réessayez."
	case "resume":
		message = "Impossible de reprendre cet îlot."
	case "suspend":
		message = "Impossible de mettre cet îlot en pause."
	case "shutdown":
		message = "Impossible de demander à cet îlot de se fermer."
	case "destroy":
		message = "Impossible de forcer la fermeture de cet îlot."
	case "domif-setlink":
		message = "Impossible de modifier la connexion réseau de cet îlot."
	case "attach-device":
		message = "Impossible de connecter ce périphérique à cet îlot."
	case "detach-device-alias":
		message = "Impossible de déconnecter ce périphérique de cet îlot."
	case "dumpxml":
		message = "Impossible de vérifier les réglages de cet îlot."
	case "setmaxmem", "setmem", "memtune":
		message = "Impossible de régler la mémoire de cet îlot."
	case "setvcpus":
		message = "Impossible de régler le nombre de processeurs de cet îlot."
	default:
		message = "Impossible de préparer cet îlot."
	}
	return nil, &isletCommandError{message, err}
}
