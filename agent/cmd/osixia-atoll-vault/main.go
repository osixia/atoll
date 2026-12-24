// Command osixia-atoll-vault creates, opens and closes the vault of a person
// (ARCHITECTURE.md 6.0.1), for osixia-atoll-agent alone.
//
// systemd starts it for each connection to its socket, reserved to root
// (osixia-atoll-vault.socket), the connection as its input and output: one
// request, one answer, then it ends. osixia-atoll-agent, in a sandbox whose mounts
// stay its own, cannot mount the space where the session sees it; this
// program runs without one, and only does the work (internal/vault).
package main

import (
	"context"
	"log"
	"net"
	"os"
	"time"

	"github.com/osixia/atoll/agent/internal/vault"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/agent/internal/vaultwork"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/diskimage"
	"github.com/osixia/atoll/contracts/frame"
	"golang.org/x/sys/unix"
)

// MaxFrame bounds a request: an account and its keys, four at most.
const MaxFrame = 4*vault.MaxSecret + 64

// timeout bounds the whole work: Argon2id and the making of a file system
// take a few seconds.
const timeout = 2 * time.Minute

func main() {
	log.SetFlags(0)
	workers := map[string]func() error{
		"--managed-firmware-export": firmwareExport, "--managed-firmware-import": firmwareImport, "--managed-restore": restoreWorker,
		"--managed-backup-worker": managedBackupWorker,
	}
	if work := workers[os.Args[len(os.Args)-1]]; len(os.Args) == 2 && work != nil {
		// A worker keeps the work lock of its request until the last
		// program it starts ends.
		if err := vaultwork.Inherit(); err != nil {
			log.Fatal(err)
		}
		if err := work(); err != nil {
			log.Fatal(err)
		}
		return
	}

	if os.Geteuid() != 0 {
		log.Fatal("osixia-atoll-vault runs as root, started by systemd")
	}
	vaults := vault.New()
	if len(os.Args) == 2 && os.Args[1] == "--close-stale-exports" {
		lock, err := lockExports()
		if err != nil {
			log.Fatal(err)
		}
		defer lock.Close()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := vaults.CloseStaleExports(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		log.Fatal("no connection on the input: ", err)
	}
	defer conn.Close()
	// Only root, osixia-atoll-agent, asks.
	if uid, err := agentipc.PeerUID(conn); err != nil || uid != 0 {
		log.Fatal("refused: the peer is not root")
	}
	conn.SetDeadline(time.Now().Add(timeout))
	var request vaultv1.Request
	// A restore of an islet of an import carries the prints and extents of
	// its files (managed_restore.go); the peer is root.
	if err := frame.Read(conn, &request, vault.MaxRestoreFrame, nil); err != nil {
		log.Fatal("request: ", err)
	}
	// The files of the keys: no vault, no work lock (key_files.go).
	if request.Operation == vaultv1.Operation_OPERATION_KEY_FILES {
		serveKeyFiles(conn, &request)
		return
	}
	inspects := request.Operation == vaultv1.Operation_OPERATION_INSPECT_IMAGE
	converts := inspects || request.Operation == vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK || request.Operation == vaultv1.Operation_OPERATION_MANAGED_RESTORE ||
		request.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP && copiesDisk(request.ManagedBackup.GetAction())
	limit := timeout
	if converts {
		limit = agentipc.TransferRequestTime
		conn.SetDeadline(time.Now().Add(limit))
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if converts || request.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP {
		// This connection carries one request only. A disconnect during a
		// conversion releases the worker and its workspace instead of
		// leaving it busy after an agent restart or an explicit cancel.
		go func() {
			var extra [1]byte
			_, _ = conn.Read(extra[:])
			cancel()
		}()
	}
	// A suspended vault receives nothing that would wait on its device, and
	// is suspended only while osixia-atoll-agent holds the work lock of its space.
	if refused, err := refuseSuspended(vaults, &request); refused != nil {
		log.Printf("vault work refused: %s: %v", request.Operation, err)
		if err := frame.Write(conn, refused, agentipc.MaxSize); err != nil {
			log.Fatal("answer: ", err)
		}
		return
	}
	// The work on a space holds its lock until its last worker ends, and
	// is refused at once while osixia-atoll-agent holds it, the computer locked.
	shares, refused, err := holdWork(&request)
	if refused != nil {
		log.Printf("vault work refused: %s: %v", request.Operation, err)
		if err := frame.Write(conn, refused, agentipc.MaxSize); err != nil {
			log.Fatal("answer: ", err)
		}
		return
	}
	defer shares.Close()
	workShares = shares
	vaults.Hold = shares.Pass
	opensExport := request.Operation == vaultv1.Operation_OPERATION_OPEN_EXPORT || request.Operation == vaultv1.Operation_OPERATION_OPEN_EXPORT_WORK
	if opensExport || request.Operation == vaultv1.Operation_OPERATION_CLOSE_EXPORT || request.Operation == vaultv1.Operation_OPERATION_CONVERT_EXPORT_DISK {
		lock, err := lockExports()
		if err != nil {
			log.Fatal(err)
		}
		defer lock.Close()
	}
	if err := ctx.Err(); err != nil {
		log.Fatal(err)
	}
	if inspects {
		response := &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_DONE}
		account, err := vault.ExportCredential()
		if err == nil {
			err = inspectImage(ctx, request.ImageInspection, diskimage.Tools{Credential: account})
		}
		if err != nil {
			log.Printf("image inspection: %v", err)
			response.Outcome = vaultv1.Outcome_OUTCOME_FAILED
		}
		if err := frame.Write(conn, response, 64); err != nil {
			log.Fatal("image inspection answer: ", err)
		}
		return
	}
	if request.Operation == vaultv1.Operation_OPERATION_MANAGED_FIRMWARE_COPY || request.Operation == vaultv1.Operation_OPERATION_MANAGED_RESTORE {
		var response *vaultv1.Response
		var err error
		if request.Operation == vaultv1.Operation_OPERATION_MANAGED_RESTORE {
			response, err = runRestore(ctx, &request)
		} else {
			response, err = runFirmwareCopy(ctx, request.ManagedBackup, request.ManagedTarget)
		}
		if err != nil {
			log.Printf("managed firmware copy: %v", err)
			response = &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}
		}
		if err := frame.Write(conn, response, agentipc.MaxSize); err != nil {
			log.Fatal("managed firmware copy answer: ", err)
		}
		return
	}
	if request.Operation == vaultv1.Operation_OPERATION_MANAGED_BACKUP {
		response, err := runManagedBackup(ctx, request.ManagedBackup)
		if err != nil {
			log.Printf("managed backup: %v", err)
			response = &vaultv1.Response{Outcome: vaultv1.Outcome_OUTCOME_FAILED}
		}
		if err := frame.Write(conn, response, agentipc.MaxSize); err != nil {
			log.Fatal("managed backup answer: ", err)
		}
		return
	}
	response, detail := vaults.Do(ctx, &request)
	clear(request.Secret)
	clear(request.Recovery)
	clear(request.NewSecret)
	clear(request.NewRecovery)
	if detail != nil {
		log.Printf("vault of %d, %s: %v", request.Uid, request.Operation, detail)
	}
	if err := frame.Write(conn, response, 64); err != nil {
		if converts || opensExport && response.Outcome == vaultv1.Outcome_OUTCOME_DONE {
			cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
			r, closeErr := vaults.Do(cleanup, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CLOSE_EXPORT, Uid: request.Uid, Person: request.Person})
			stop()
			if closeErr != nil || r.Outcome != vaultv1.Outcome_OUTCOME_DONE {
				log.Printf("export vault could not be closed: %s: %v", r.Outcome, closeErr)
			}
		}
		log.Fatal("answer: ", err)
	}
}

// The service is started per connection. A previous worker can still be
// opening its vault when the agent restarts. Keep the lock through its reply
// and any cleanup on failure before admitting a new request or startup scan.
func lockExports() (*os.File, error) {
	f, err := os.OpenFile("/run/osixia-atoll/vault-export.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
