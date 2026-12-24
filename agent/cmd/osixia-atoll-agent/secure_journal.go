package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/osixia/atoll/agent/internal/mdmjournal"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	mdmreportv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/mdmreport/v1"
	"github.com/osixia/atoll/contracts/systemaudit"
)

// The files of the secure journal: secureJournalState, in the directory of
// osixia-atoll-agent, tells whether the verification key of the sealing
// in place was given; mdmJournalFile is the queue of the copy for the MDM.
const (
	secureJournalState = "secure-journal.json"
	mdmJournalFile     = "mdm-journal.json"
	journalDir         = "/var/log/journal"
	machineIDPath      = "/etc/machine-id"
)

// secureJournal is the secure journal of the computer, on our ISO, while
// its configuration turns it on (secureJournal, ARCHITECTURE.md 13.2,
// « Journal sécurisé »): journald seals its files (Forward Secure
// Sealing), the sealing key on the computer, the verification key given
// once, to the MDM with one, to the administrator without, and never kept
// on the disk; with an MDM, a copy of the audit and of the failures waits
// for it in a bounded queue (agent/internal/mdmjournal); auditd and its
// rules run (contracts/systemaudit). Off, the sealing key and the queue
// are removed, auditd stopped and its rules removed. apply runs at the
// start and after every change of the policies, one at a time.
type secureJournal struct {
	mu sync.Mutex
	// on and managed read the configuration: the option, and whether an
	// MDM manages the computer.
	on, managed func() bool
	dir         string // of osixia-atoll-agent
	journal     string // journald's persistent directory
	machineID   string // its file
	agentExe    string
	// run runs a program in a unit of its own, giving its output.
	run func(ctx context.Context, unit string, argv ...string) ([]byte, error)
	// auditMarker is the file that starts auditd with the computer
	// (systemaudit.Marker); start starts a unit of the system.
	auditMarker string
	start       func(ctx context.Context, unit string) error
	// key is the verification key not given yet, in memory alone: lost by
	// a restart, the next start seals with a new one.
	key string
	// keyID names key to the MDM, drawn with it.
	keyID []byte
	// waiting tells, without mu, that key is there: apply can hold mu
	// long, and every response says it. changed tells the interface.
	waiting atomic.Bool
	changed func()
	copying context.CancelFunc
	// queue is the queue of the copy, while it runs.
	queue  *mdmjournal.Queue
	copied chan struct{}
}

// verificationKey is what journalctl --setup-keys writes on its output
// when it is not a terminal: the seed in four groups, then the start and
// the interval of the sealing.
var verificationKey = regexp.MustCompile(`^[0-9a-f]{6}(-[0-9a-f]{6}){3}/[0-9a-f]{1,16}-[0-9a-f]{1,16}$`)

var machineID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// systemRun runs argv in a unit of its own, outside the confinement of
// osixia-atoll-agent, which may not write journald's files: its output
// given back through systemd-run, never written in the journal.
func systemRun(ctx context.Context, unit string, argv ...string) ([]byte, error) {
	args := append([]string{"--quiet", "--collect", "--wait", "--pipe", "--service-type=exec", "--unit=" + unit,
		"-p", "NoNewPrivileges=yes", "-p", "PrivateNetwork=yes", "-p", "PrivateTmp=yes", "--"}, argv...)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	// Its error output is dropped, never written: journalctl --setup-keys
	// may say the key there on a terminal.
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// sealingKey is the path of the sealing key of journald, that of this
// computer's directory.
func (j *secureJournal) sealingKey() (string, error) {
	data, err := readSmall(j.machineID, 64)
	id := strings.TrimSpace(string(data))
	if err != nil || !machineID.MatchString(id) {
		return "", errors.New("identifier of the computer not read")
	}
	return filepath.Join(j.journal, id, "fss"), nil
}

type secureJournalFile struct {
	Version  int  `json:"version"`
	KeyGiven bool `json:"keyGiven,omitempty"`
}

// keyGiven reads whether the verification key of the sealing in place
// was given; unreadable, it was not.
func (j *secureJournal) keyGiven() bool {
	data, err := readSmall(filepath.Join(j.dir, secureJournalState), 4<<10)
	if err != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var s secureJournalFile
	return decoder.Decode(&s) == nil && !decoder.More() && s.Version == 1 && s.KeyGiven
}

func (j *secureJournal) setKeyGiven(given bool) error {
	data, _ := json.Marshal(secureJournalFile{Version: 1, KeyGiven: given})
	return writeAtomic(filepath.Join(j.dir, secureJournalState), data)
}

func (j *secureJournal) apply(ctx context.Context) {
	j.mu.Lock()
	defer j.mu.Unlock()
	on := j.on()
	if err := j.seal(ctx, on); err != nil {
		log.Printf("secure journal: %v", err)
	}
	if err := j.audit(ctx, on); err != nil {
		log.Printf("secure journal: %v", err)
	}
	j.copy(on && j.managed())
}

// audit starts auditd, or stops it and removes its rules. On, the marker
// first: a stop before the start leaves auditd to start with the next
// start of the computer. Off, the marker last, once auditd stopped, so
// that a failure is tried again at the next change; without the marker,
// nothing runs, nothing to stop.
func (j *secureJournal) audit(ctx context.Context, on bool) error {
	_, err := os.Lstat(j.auditMarker)
	exists := err == nil
	if on {
		if !exists {
			if err := writeAtomic(j.auditMarker, nil); err != nil {
				return fmt.Errorf("audit not turned on: %w", err)
			}
		}
		if err := j.start(ctx, systemaudit.Unit); err != nil {
			return fmt.Errorf("audit not started: %w", err)
		}
		if !exists {
			log.Print("secure journal: audit of the kernel on")
		}
		return nil
	}
	if !exists {
		return nil
	}
	if err := j.start(ctx, systemaudit.OffUnit); err != nil {
		return fmt.Errorf("audit not turned off: %w", err)
	}
	if err := os.Remove(j.auditMarker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	log.Print("secure journal: audit of the kernel off")
	return nil
}

// startUnit starts unit, waiting for its start.
func startUnit(ctx context.Context, unit string) error {
	return exec.CommandContext(ctx, "/usr/bin/systemctl", "start", unit).Run()
}

// seal puts the sealing in place, or removes it. A sealing whose
// verification key was neither given nor is in memory starts again with
// a new key: the files sealed before can no longer be checked by anyone.
func (j *secureJournal) seal(ctx context.Context, on bool) error {
	path, err := j.sealingKey()
	if err != nil {
		return err
	}
	_, statErr := os.Lstat(path)
	exists := statErr == nil
	if !on {
		j.hold("")
		if exists {
			if _, err := j.run(ctx, "osixia-atoll-journal-unseal", "/usr/bin/rm", "--force", "--", path); err != nil {
				return fmt.Errorf("sealing key not removed: %w", err)
			}
			j.rotate(ctx)
			log.Print("secure journal: off, sealing key removed")
		}
		if err := os.Remove(filepath.Join(j.dir, secureJournalState)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	if exists && (j.key != "" || j.keyGiven()) {
		return nil
	}
	// Not given, first: a stop after the new key leaves it to make again.
	if err := j.setKeyGiven(false); err != nil {
		return err
	}
	out, err := j.run(ctx, "osixia-atoll-journal-seal", "/usr/bin/journalctl", "--setup-keys", "--force")
	key := strings.TrimSpace(string(out))
	if err != nil || !verificationKey.MatchString(key) {
		return errors.New("journal not sealed: journalctl --setup-keys failed")
	}
	j.hold(key)
	// The file open goes on unsealed; the next ones are sealed.
	j.rotate(ctx)
	log.Print("secure journal: sealed, verification key to give")
	return nil
}

func (j *secureJournal) rotate(ctx context.Context) {
	if _, err := j.run(ctx, "osixia-atoll-journal-rotate", "/usr/bin/journalctl", "--rotate"); err != nil {
		log.Printf("secure journal: journal not rotated: %v", err)
	}
}

// hold keeps key to give, none when empty. The caller holds mu.
func (j *secureJournal) hold(key string) {
	j.key, j.keyID = key, nil
	if key != "" {
		j.keyID = make([]byte, 16)
		rand.Read(j.keyID) // Never fails (crypto/rand).
	}
	if j.waiting.Swap(key != "") != (key != "") && j.changed != nil {
		j.changed()
	}
}

// keyWaiting tells whether a key waits for the administrator: on, without
// an MDM.
func (j *secureJournal) keyWaiting() bool {
	return j != nil && j.waiting.Load() && !j.managed() && j.on()
}

var errNoJournalKey = errors.New("Cette clé ne peut pas s’afficher : elle ne s’affiche qu’une fois.")

// withSecureJournal gives the administrator the verification key,
// ACTION_TAKE_JOURNAL_KEY, in the administrator mode (withAdmin), the
// computer unlocked (lockedActions); in its response alone. Every response
// tells whether it waits. j is nil out of our ISO.
func withSecureJournal(call func(context.Context, *agentv1.Request) *agentv1.Response, j *secureJournal) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_TAKE_JOURNAL_KEY {
			response := call(ctx, r)
			response.JournalKeyWaiting = j.keyWaiting()
			return response
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		key, ok := "", false
		if j.keyWaiting() {
			key, ok = j.takeKey(ctx)
		}
		if ok {
			response.JournalKey = key
			log.Printf("secure-journal-key-shown%s", imputed())
		} else {
			response.Error = errNoJournalKey.Error()
		}
		response.JournalKeyWaiting = j.keyWaiting()
		return response
	}
}

// takeKey gives the verification key once, to the administrator of a
// computer without an MDM (with one, journalKeyToSend); noted given
// durably before, so it never leaves twice nor stays after. Kept when who
// asked it left meanwhile (ctx), waiting for mu.
func (j *secureJournal) takeKey(ctx context.Context) (string, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if ctx.Err() != nil || j.key == "" || j.managed() || !j.on() {
		return "", false
	}
	if err := j.setKeyGiven(true); err != nil {
		log.Printf("secure journal: verification key not given: %v", err)
		// The file may say it was: at the next start, the key would be lost.
		_ = j.setKeyGiven(false)
		return "", false
	}
	key := j.key
	j.hold("")
	log.Print("secure journal: verification key given")
	return key, true
}

// journalKeyToSend is the verification key, for the client of the MDM to
// send, again until confirmJournalKey: an exchange that fails does not lose
// it. nil without one to give, off, or without an MDM.
func (j *secureJournal) journalKeyToSend() *mdmreportv1.JournalKey {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.key == "" || !j.managed() || !j.on() {
		return nil
	}
	return &mdmreportv1.JournalKey{Key: j.key, Id: bytes.Clone(j.keyID)}
}

// confirmJournalKey is the MDM confirming, by its channel alone, that it
// keeps the key of journalKeyToSend: noted given, then forgotten; not noted,
// it stays to give. The id of another key, one of a sealing since replaced,
// changes nothing.
func (j *secureJournal) confirmJournalKey(r *mdmreportv1.JournalKeyReceived) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.key == "" || !bytes.Equal(r.GetId(), j.keyID) || !j.managed() || !j.on() {
		return nil
	}
	if err := j.setKeyGiven(true); err != nil {
		return err
	}
	j.hold("")
	log.Print("secure journal: verification key given")
	return nil
}

// journalToSend is what waits of the copy, for the client of the MDM to
// send, again until confirmJournal, then until nil; nil too once the
// option is off or without an MDM, even before apply removed the queue.
func (j *secureJournal) journalToSend() (*mdmreportv1.JournalBatch, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.queue == nil || !j.on() || !j.managed() {
		return nil, nil
	}
	return j.queue.Give()
}

// confirmJournal is the MDM confirming, by its channel alone, that it keeps
// a batch of journalToSend, removed then. Without a copy, its queue is
// already gone.
func (j *secureJournal) confirmJournal(r *mdmreportv1.JournalReceived) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.queue == nil {
		return nil
	}
	return j.queue.Taken(r.GetQueue(), r.GetThrough())
}

// copy starts or stops the copy for the MDM. Stopped, its queue is
// removed: what waited no longer goes.
func (j *secureJournal) copy(want bool) {
	path := filepath.Join(j.dir, mdmJournalFile)
	if want && j.copying == nil {
		q, err := mdmjournal.OpenQueue(path)
		if err != nil {
			log.Printf("secure journal: queue for the MDM unreadable, started again: %v", err)
			q = mdmjournal.NewQueue(path, 1)
		}
		ctx, cancel := context.WithCancel(context.Background())
		j.queue, j.copying, j.copied = q, cancel, make(chan struct{})
		go func(done chan struct{}) {
			defer close(done)
			mdmjournal.Follow(ctx, q, j.agentExe)
		}(j.copied)
		log.Print("secure journal: copy for the MDM started")
		return
	}
	if !want && j.copying != nil {
		j.copying()
		<-j.copied
		j.queue, j.copying, j.copied = nil, nil, nil
		log.Print("secure journal: copy for the MDM stopped")
	}
	if !want {
		if err := mdmjournal.RemoveQueue(path); err != nil {
			log.Printf("secure journal: queue for the MDM not removed: %v", err)
		}
	}
}

// stop ends the copy, its queue written.
func (j *secureJournal) stop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.copying != nil {
		j.copying()
		<-j.copied
		j.queue, j.copying, j.copied = nil, nil, nil
	}
}

// watchSystemVMs writes in the journal each system VM that goes down while
// wanted, and when it comes back (ARCHITECTURE.md 11.6.5, « VM qui
// échoue »), a line of the audit (system-vm) the copy for the MDM takes.
// It wakes at the changes of the state, never on a timer.
func watchSystemVMs(ctx context.Context, vms map[string]func() agentv1.DiagnosticState) {
	down := map[string]bool{}
	for {
		_, changed := stateChanges.now()
		for name, state := range vms {
			switch s := state(); {
			case s == agentv1.DiagnosticState_DIAGNOSTIC_STATE_UNAVAILABLE && !down[name]:
				down[name] = true
				log.Printf("system-vm vm=%s state=down", name)
			case s == agentv1.DiagnosticState_DIAGNOSTIC_STATE_READY && down[name]:
				down[name] = false
				log.Printf("system-vm vm=%s state=up", name)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// diagnosticState is the state of a system VM, DISABLED without one.
func diagnosticState[M interface {
	comparable
	DiagnosticState() agentv1.DiagnosticState
}](m M) agentv1.DiagnosticState {
	var none M
	if m == none {
		return agentv1.DiagnosticState_DIAGNOSTIC_STATE_DISABLED
	}
	return m.DiagnosticState()
}
