// Command osixia-atoll-dev-session manages the development session and checks system VM readiness.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/agentipc"

	"github.com/osixia/atoll/ui/internal/devsession"
)

func main() {
	if os.Geteuid() == 0 {
		log.Fatal("the development session must never run as root")
	}
	if len(os.Args) < 2 {
		log.Fatal("expected serve, restart, terminal, status, prepare-config, wait-unlock, wait-ready or stop")
	}
	if os.Args[1] == "wait-unlock" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := waitUnlock(ctx, (agentipc.Client{}).Call); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Args[1] == "wait-ready" {
		if err := waitReady(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
		return
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	repository := flags.String("repository", "", "absolute checkout path")
	runtime := flags.String("runtime", filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "osixia-atoll-dev"), "private session directory")
	terminal := flags.String("terminal", "x-terminal-emulator", "terminal executable, without arguments")
	_ = flags.Parse(os.Args[2:])
	if flags.NArg() != 0 || !filepath.IsAbs(*runtime) {
		log.Fatal("unexpected arguments or missing XDG_RUNTIME_DIR")
	}
	if os.Args[1] == "prepare-config" {
		if err := devsession.Configure(filepath.Join(*runtime, "labwc", "rc.xml")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Args[1] == "serve" {
		if !filepath.IsAbs(*repository) {
			log.Fatal("--repository must be absolute")
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		defer cancel()
		if err := devsession.Serve(ctx, devsession.Options{Repository: *repository, Runtime: *runtime, Terminal: *terminal}); err != nil {
			log.Fatal(err)
		}
		return
	}
	answer, err := devsession.Request(*runtime, os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(answer)
}
