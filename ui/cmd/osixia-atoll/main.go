// osixia-atoll is the one command the person and the help desk know
// (ARCHITECTURE.md 13.4): without argument, what it can do; each
// subcommand, a program of its own, as git does.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// recoverHelper runs as root through pkexec, its polkit rule naming it
// alone; it takes no argument.
const recoverHelper = "/usr/libexec/osixia-atoll/osixia-atoll-recover"

func usage(out io.Writer, recovery bool) {
	fmt.Fprintln(out, "Osixia Atoll")
	fmt.Fprintln(out)
	if recovery {
		fmt.Fprintln(out, "  osixia-atoll recover   Rendre le réseau, l’USB et le Bluetooth à cet ordinateur,")
		fmt.Fprintln(out, "                         quand ils manquent hors de la session Osixia Atoll.")
	}
	fmt.Fprintln(out, "  osixia-atoll islet     Créer un îlot (si l’outil est installé).")
}

func main() {
	os.Exit(run(os.Args[1:], os.Stderr, isProgram(recoverHelper)))
}

func run(args []string, out io.Writer, recovery bool) int {
	if len(args) > 0 {
		switch args[0] {
		case "recover":
			if recovery && len(args) == 1 {
				return recoverFunctions()
			}
		case "islet":
			islet(args[1:])
		case "-h", "--help", "help":
			usage(out, recovery)
			return 0
		}
	}
	usage(out, recovery)
	return 2
}

// recoverFunctions asks osixia-atoll-agent to give everything back to the computer;
// should it not answer, or refuse, the helper does it as root, the
// administrator password asked by the usual window of the Linux.
func recoverFunctions() int {
	fmt.Println("Récupération du réseau, de l’USB et du Bluetooth…")
	ctx, cancel := context.WithTimeout(context.Background(), agentipc.SlowRequestTime)
	defer cancel()
	response, err := (agentipc.Client{}).Call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_HOLDER_GIVE_BACK})
	if agentipc.ErrorCodeOf(err) == agentv1.ErrorCode_ERROR_CODE_BUSY {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err == nil {
		if !returned(response.Holdings) {
			fmt.Fprintln(os.Stderr, "Certaines fonctions restent protégées par Osixia Atoll.")
			return 1
		}
		fmt.Println("Le réseau, l’USB et le Bluetooth sont rendus à cet ordinateur.")
		return 0
	}
	fmt.Printf("Osixia Atoll n’a pas pu le faire lui-même (%v).\nLe mot de passe administrateur de cet ordinateur va être demandé.\n", err)
	cmd := exec.Command("/usr/bin/pkexec", recoverHelper)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "La récupération n’a pas pu être lancée :", err)
		return 1
	}
	return 0
}

// islet runs the tool that creates islets, beside this program or in the
// path, with the same arguments.
func islet(args []string) {
	path := ""
	if self, err := os.Executable(); err == nil {
		if beside := filepath.Join(filepath.Dir(self), "osixia-atoll-islet"); isProgram(beside) {
			path = beside
		}
	}
	if path == "" {
		path, _ = exec.LookPath("osixia-atoll-islet")
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "L’outil de création d’îlots n’est pas installé sur cet ordinateur.")
		os.Exit(1)
	}
	if err := syscall.Exec(path, append([]string{path}, args...), os.Environ()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func isProgram(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func returned(list []*agentv1.Holding) bool {
	seen := map[agentv1.HeldFunction]bool{}
	for _, item := range list {
		if item.GetHolder() != agentv1.Holder_HOLDER_COMPUTER || item.Changing {
			return false
		}
		seen[item.Function] = true
	}
	return seen[agentv1.HeldFunction_HELD_FUNCTION_USB] && seen[agentv1.HeldFunction_HELD_FUNCTION_BLUETOOTH] && seen[agentv1.HeldFunction_HELD_FUNCTION_NETWORK]
}
