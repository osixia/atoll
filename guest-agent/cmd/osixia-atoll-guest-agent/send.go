package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/osixia/atoll/guest-agent/internal/desktop"
	"github.com/osixia/atoll/guest-agent/internal/transfer"
)

// send is the command of the right click and of the "Envoyer des fichiers"
// application: without paths, it opens the file chooser of the desktop. It
// has no window, so a send that cannot start is told by a notification; the
// rest, destination included, happens in the bar of the host.
func send(paths []string) int {
	if len(paths) == 0 {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		chosen, err := desktop.ChooseFiles(ctx)
		stop()
		if err != nil {
			fmt.Fprintln(os.Stderr, "file chooser:", err)
			notify(failed, "La fenêtre de choix des fichiers ne s’est pas ouverte.")
			return 1
		}
		if len(chosen) == 0 {
			return 0
		}
		paths = chosen
	}
	if err := transfer.Send(paths); err != nil {
		fmt.Fprintln(os.Stderr, err)
		notify(failed, explain(err))
		return 1
	}
	return 0
}

const failed = "Les fichiers ne sont pas partis"

// explain says a failure in everyday words.
func explain(err error) string {
	switch {
	case errors.Is(err, transfer.ErrBusy):
		return "Un autre envoi attend encore sa destination dans la barre d’Osixia Atoll. Choisissez-la, ou annulez cet envoi, puis réessayez."
	case errors.Is(err, transfer.ErrNothing):
		return "Rien ne peut partir : seuls les fichiers et les dossiers ordinaires s’envoient."
	case errors.Is(err, transfer.ErrUnavailable), errors.Is(err, transfer.ErrNoService):
		return "Osixia Atoll n’est pas joignable pour le moment. Réessayez dans un instant."
	default:
		return "L’envoi n’a pas pu commencer. Réessayez dans un instant."
	}
}

func notify(summary, body string) {
	if err := desktop.Notify(summary, body); err != nil {
		fmt.Fprintln(os.Stderr, "notification:", err)
	}
}
