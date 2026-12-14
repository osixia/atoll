package updater

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func Command(args []string) bool {
	if len(args) == 0 {
		return false
	}
	mode := args[0]
	if mode != "supervise" && mode != "update-service" && mode != "install-update" {
		return false
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch mode {
	case "supervise":
		if len(args) != 1 {
			err = errRefused
		} else {
			err = Supervise(ctx)
		}
	case "update-service":
		if len(args) != 1 || !administrator() {
			err = errRefused
		} else {
			err = ServeSocket(ctx)
		}
	case "install-update":
		if len(args) != 3 || !administrator() {
			err = errRefused
		} else {
			err = Bootstrap(args[1], args[2])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Osixia Atoll guest update failed.")
		os.Exit(1)
	}
	return true
}
