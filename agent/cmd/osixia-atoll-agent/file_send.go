package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/osixia/atoll/agent/internal/convertvm"
	filerelayv1 "github.com/osixia/atoll/agent/internal/filerelayproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/files"
	"github.com/osixia/atoll/contracts/frame"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

const (
	// relayRoot is the empty root of the relay, which holds only its program.
	relayRoot = "/usr/libexec/osixia-atoll/file-relay-root"
	// maxReport bounds a report of the relay (cmd/osixia-atoll-file-relay
	// MaxReport): a FileName carries a whole path, its encoding at most
	// MaxDepth names of 3 bytes of header each and a size (TestMaxReport).
	maxReport = files.MaxPathBytes + 1024
	// keepEnded is how long an ended send stays in the state, for the bar.
	keepEnded = 2 * time.Minute
)

// fileSends decides and follows the sends between islets (ARCHITECTURE.md
// 11.7): the rules of the computer, the checks of each send, the relay
// started for it.
type fileSends struct {
	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open
	// (ARCHITECTURE.md 2.1), Closed before it opens.
	files personaldir.Files
	rules *agentv1.FileSending
	// chosen: the person chose rules (rules), kept in path; applied is the
	// policy that applies, whose rule bounds them (sending.go).
	chosen  bool
	applied func() policy.Policy
	// islets is what the policy gives the islets (isletsNow), nil
	// without.
	islets func() func(id string) policy.Islet
	// cohabit tells whether two islets may send to each other, by their
	// archipelagos (archipelagos.cohabit); nil, always.
	cohabit func(a, b string) bool
	envs    *envSet
	// port replaces, in the tests, the files port of an environment that
	// osixia-atoll-agent does not pilot, answered by session: the other end of a
	// files port must be it, never a socket of the computer put in its
	// place. Nil, such an environment has no files port.
	port    func(env string) string
	session int
	// managed islets have their files port where libvirt bound it, served
	// by their own QEMU account.
	managed *managedIslets
	// start starts the relay of a send, conv the port of its conversion
	// VM for a send made safe, nil otherwise; replaced in the tests.
	start func(src, dst, conv *net.UnixConn, s *agentv1.FileSend, limit uint64) (relay, error)
	// convert starts the disposable conversion VM of a send made safe
	// (ARCHITECTURE.md 11.7, « Rendre sûr ») and returns the connection to
	// its port and what destroys it; convertible tells whether its image is
	// there. Nil, no send can be made safe.
	convert     func(ctx context.Context) (*net.UnixConn, func(), error)
	convertible func() bool
	audit       *log.Logger
	sends       []*runningSend
	// URL openings share the files port, exclusively with file sends.
	urlBusy map[string]bool
}

// relay is a running relay process.
type relay struct {
	reports io.ReadCloser
	kill    func()
	wait    func()
}

type runningSend struct {
	state *agentv1.FileSendState
	// totals the person accepted, which a new limit may refuse.
	totals files.Totals
	kill   func()
	ended  time.Time
	// room is what the disk of the destination may grow by.
	room *roomHold
}

// fileSendingFile is the rules of the person in the folder of osixia-atoll-agent.
const fileSendingFile = "file-sending.pb"

// convertDir holds the image of the conversion VM; the tests change it, so
// that they never see nor clean up the one of the computer they run on.
var convertDir = convertvm.DefaultDir

func openFileSends(files personaldir.Files, envs []string, session int) (*fileSends, error) {
	s := &fileSends{files: files, envs: newEnvSet(envs), session: session, start: startRelay, audit: log.Default()}
	s.rules, s.chosen = readSendingRules(files, fileSendingFile, nil)
	m := &convertvm.Manager{Dir: convertDir, Prepare: prepareSystemVMIdentity}
	s.convertible = m.Available
	s.convert = func(ctx context.Context) (*net.UnixConn, func(), error) {
		vm, err := m.Start(ctx)
		if err != nil {
			return nil, nil, err
		}
		return vm.Conn, vm.Stop, nil
	}
	if m.Available() {
		// A conversion VM left by an agent stopped in the middle of a send
		// goes at once: its send is over.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			if err := m.Cleanup(ctx); err != nil {
				log.Printf("convertvm: cleanup: %v", err)
			}
		}()
	}
	return s, nil
}

// readSendingRules reads the rules of the person kept as name, checked by
// check; missing or not valid, none chosen: the folder is theirs to change,
// and the rules of the computer apply.
func readSendingRules(files personaldir.Files, name string, check func(*agentv1.FileSending) error) (*agentv1.FileSending, bool) {
	rules := &agentv1.FileSending{}
	data, err := files.Read(name, 4096)
	if errors.Is(err, os.ErrNotExist) {
		return rules, false
	}
	if err == nil {
		err = strict.Unmarshal(data, rules)
	}
	if err == nil && check != nil {
		err = check(rules)
	}
	if err != nil {
		log.Printf("%s of the person not read: %v", name, err)
		return &agentv1.FileSending{}, false
	}
	return rules, true
}

// reload takes the rules of the space now open, or none, and stops the
// sends they no longer allow.
func (s *fileSends) reload(files personaldir.Files) {
	rules, chosen := readSendingRules(files, fileSendingFile, nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files, s.rules, s.chosen = files, rules, chosen
	s.stopRefused()
}

// effective are the rules that apply: those of the person within those of
// the policy. Called with s.mu held.
func (s *fileSends) effective() *agentv1.FileSending {
	return boundRules(s.rules, s.chosen, givenSending(appliedPolicy(s.applied), false, s.envs.list(), resolve(s.islets)))
}

// limit bounds a send: by the policy, or by Atoll.
func (s *fileSends) limit() uint64 {
	if given := appliedPolicy(s.applied).FileSending; given != nil {
		return given.Value.MaxFileBytes()
	}
	return files.DefaultMaxTotalSize
}

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("invalid file sending state")
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// withFileSends adds the sends between islets to the local API.
func withFileSends(call func(context.Context, *agentv1.Request) *agentv1.Response, s *fileSends) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		switch r.Action {
		case agentv1.Action_ACTION_SET_FILE_SENDING:
			err = s.setRules(r.FileSending)
		case agentv1.Action_ACTION_SEND_FILES:
			err = s.send(r.FileSend)
		case agentv1.Action_ACTION_CANCEL_SEND:
			s.cancel(r.FileSend)
		}
		switch r.Action {
		case agentv1.Action_ACTION_SET_FILE_SENDING, agentv1.Action_ACTION_SEND_FILES, agentv1.Action_ACTION_CANCEL_SEND:
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		response := call(ctx, r)
		response.FileSending, response.FileSends = s.snapshot()
		if err != nil {
			agentipc.SetError(response, err)
		}
		return response
	}
}

func (s *fileSends) snapshot() (*agentv1.FileSending, []*agentv1.FileSendState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sends = slices.DeleteFunc(s.sends, func(r *runningSend) bool {
		return !r.ended.IsZero() && time.Since(r.ended) > keepEnded
	})
	states := make([]*agentv1.FileSendState, len(s.sends))
	for i, r := range s.sends {
		states[i] = proto.Clone(r.state).(*agentv1.FileSendState)
	}
	rules := proto.Clone(s.effective()).(*agentv1.FileSending)
	rules.MakeSafeAvailable = s.convertible != nil && s.convertible()
	return rules, states
}

// setRules saves new rules, then stops the sends they no longer allow.
func (s *fileSends) setRules(next *agentv1.FileSending) error {
	if next == nil {
		next = &agentv1.FileSending{}
	}
	for _, list := range [][]string{next.NoSend, next.NoReceive} {
		if len(list) > s.envs.len() {
			return errors.New("Îlot inconnu.")
		}
		for _, env := range list {
			if !s.envs.contains(env) {
				return errors.New("Îlot inconnu.")
			}
		}
	}
	next = proto.Clone(next).(*agentv1.FileSending)
	// Said by osixia-atoll-agent, never kept.
	next.MakeSafeAvailable = false
	if len(next.MakeSafe) > s.envs.len() {
		return errors.New("Îlot inconnu.")
	}
	for _, env := range next.MakeSafe {
		if !s.envs.contains(env) {
			return errors.New("Îlot inconnu.")
		}
	}
	slices.Sort(next.MakeSafe)
	next.MakeSafe = slices.Compact(next.MakeSafe)
	slices.Sort(next.NoSend)
	next.NoSend = slices.Compact(next.NoSend)
	slices.Sort(next.NoReceive)
	next.NoReceive = slices.Compact(next.NoReceive)
	if loosensRules(next, givenSending(appliedPolicy(s.applied), false, s.envs.list(), resolve(s.islets))) {
		return errImposedSending
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.chosen && proto.Equal(next, s.rules) {
		return nil
	}
	return s.keep(next)
}

// forget takes the islet id, removed, out of the rules of the person: no
// choice of hers, whatever the policy imposes on it.
func (s *fileSends) forget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := withoutIslet(s.rules, id)
	if !s.chosen || proto.Equal(next, s.rules) {
		return nil
	}
	return s.keep(next)
}

// keep saves next as the rules of the person, then stops the sends they no
// longer allow. Called with s.mu held.
func (s *fileSends) keep(next *agentv1.FileSending) error {
	data, err := proto.Marshal(next)
	if err != nil {
		return err
	}
	if err := s.files.Write(fileSendingFile, data); errors.Is(err, personaldir.ErrClosed) {
		return err
	} else if err != nil {
		return errors.New("Le réglage n’a pas pu être enregistré.")
	}
	s.rules, s.chosen = next, true
	s.stopRefused()
	return nil
}

// recheck stops the sends the rules no longer allow, after the policy
// changed.
func (s *fileSends) recheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopRefused()
}

// stopRefused stops the sends the rules refuse now, or the limit of a send
// (ARCHITECTURE.md 11.7). Called with s.mu held.
func (s *fileSends) stopRefused() {
	limit := s.limit()
	for _, r := range s.sends {
		if !r.ended.IsZero() {
			continue
		}
		reason, _ := s.refusal(r.state.Source, r.state.Destination)
		if reason == "" && r.totals.Check(limit) != nil {
			reason = reasonTooLarge
		}
		// A send that the rules now want made safe, and that is not, stops:
		// its files would arrive as they are.
		if reason == "" && !r.state.MakeSafe && slices.Contains(s.effective().MakeSafe, r.state.Destination) {
			reason = reasonMustBeSafe
		}
		if reason != "" {
			r.kill()
			s.endFor(r, agentv1.FileSendState_OUTCOME_CANCELED, 0, reason)
		}
	}
}

// syncDirectory has the names of a directory survive a power cut; tests
// replace it.
var syncDirectory = syncTransferDirectory

// writeAtomic writes data in path, whole or not at all, and kept once it
// returns. An error on the very last step, the directory not synchronised,
// leaves the new content in place, which a power cut may undo.
func writeAtomic(path string, data []byte) error {
	err := renameAtomicFile(path, data)
	if err == nil {
		err = syncDirectory(filepath.Dir(path))
	}
	return agentipc.Explain("state file", agentipc.NotSaved, err)
}

// renameAtomic publishes the file. The caller must sync its directory
// separately so it can distinguish publication from durability.
func renameAtomic(path string, data []byte) error {
	return agentipc.Explain("state file", agentipc.NotSaved, renameAtomicFile(path, data))
}

func renameAtomicFile(path string, data []byte) error {
	// The directories to make, kept too once made.
	var parents []string
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			break
		}
		parents = append(parents, filepath.Dir(dir))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	for _, dir := range parents {
		if err := syncDirectory(dir); err != nil {
			return err
		}
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".file-sending-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// Reasons of a refused or stopped send in the journal (ARCHITECTURE.md
// 11.7): a closed list of stable words, never a text of an islet nor the
// message shown to the person.
const (
	reasonInvalidTotals  = "invalid-totals"
	reasonTooLarge       = "too-large"
	reasonInvalidName    = "invalid-name"
	reasonRulesClosed    = "rules-closed"
	reasonUnknownIslet   = "unknown-islet"
	reasonSourceClosed   = "source-closed"
	reasonDestClosed     = "destination-closed"
	reasonNotCohabiting  = "not-cohabiting"
	reasonBusy           = "busy"
	reasonUpdating       = "updating"
	reasonNotOpen        = "not-open"
	reasonPortUnverified = "port-unverified"
	reasonRelayFailed    = "relay-failed"
	// A send made safe (ARCHITECTURE.md 11.7, « Rendre sûr »).
	reasonSafeUnavailable = "make-safe-unavailable"
	reasonSafeBusy        = "make-safe-busy"
	reasonMustBeSafe      = "must-be-made-safe"
	reasonConversionVM    = "conversion-vm-failed"
	// It would leave too little room, or was stopped as the room went
	// (ARCHITECTURE.md 11.2.3).
	reasonNoRoom = "no-room"
)

// refusal says why the rules refuse a send from src to dst, for the
// journal and for the person; empty and nil if they allow it. Called with
// s.mu held.
func (s *fileSends) refusal(src, dst string) (string, error) {
	rules := s.effective()
	switch {
	case !rules.Enabled:
		return reasonRulesClosed, errors.New("L’envoi de fichiers entre îlots est fermé sur cet ordinateur.")
	case !s.envs.contains(src) || !s.envs.contains(dst) || src == dst:
		return reasonUnknownIslet, errors.New("Îlot inconnu.")
	case slices.Contains(rules.NoSend, src):
		return reasonSourceClosed, errors.New("Cet îlot n’envoie pas de fichiers.")
	case slices.Contains(rules.NoReceive, dst):
		return reasonDestClosed, errors.New("Cet îlot ne reçoit pas de fichiers.")
	case s.cohabit != nil && !s.cohabit(src, dst):
		return reasonNotCohabiting, errSeparated
	}
	return "", nil
}

// send checks a send the person accepted, then starts its relay.
func (s *fileSends) send(fs *agentv1.FileSend) (err error) {
	if fs == nil || fs.OfferId == 0 {
		return errors.New("Envoi inconnu.")
	}
	totals := files.Totals{Items: fs.ItemCount, Files: fs.FileCount, Folders: fs.FolderCount, Size: fs.TotalSize}
	// Only known islet IDs belong in the journal. Never log the display
	// name, guest paths or a free-form reason supplied by a peer: the
	// reason is one of the words above, set before each refusal.
	var reason string
	if s.envs.contains(fs.Source) && s.envs.contains(fs.Destination) {
		defer func() {
			if err != nil {
				s.logSend(fs.Source, fs.Destination, fs.OfferId, totals, 0, "NOT_STARTED", reason)
			}
		}()
	}
	limit := s.limit()
	if err := totals.Check(limit); err != nil {
		reason = reasonInvalidTotals
		if totals.Size > limit || totals.Size > files.MaxTotalSize {
			reason = reasonTooLarge
		}
		return errors.New("Cet envoi est trop gros.")
	}
	if err := files.CheckName(fs.SourceName); err != nil {
		reason = reasonInvalidName
		return errors.New("Nom d’îlot invalide.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if why, err := s.refusal(fs.Source, fs.Destination); err != nil {
		reason = why
		return err
	}
	for _, r := range s.sends {
		if r.ended.IsZero() && (r.state.Source == fs.Source || r.state.Destination == fs.Destination ||
			r.state.Source == fs.Destination || r.state.Destination == fs.Source) {
			reason = reasonBusy
			return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Un envoi est déjà en cours avec cet îlot.")
		}
	}
	// Made safe when the person asks, or always toward an islet the rules
	// say so, whatever the interface asked (ARCHITECTURE.md 11.7).
	imposed := slices.Contains(s.effective().MakeSafe, fs.Destination)
	safe := fs.MakeSafe || imposed
	if safe {
		if s.convert == nil || s.convertible == nil || !s.convertible() {
			reason = reasonSafeUnavailable
			if imposed {
				return errors.New("Cet îlot ne reçoit que des fichiers rendus sûrs, ce que cet ordinateur ne sait pas encore faire.")
			}
			return errors.New("Cet ordinateur ne sait pas encore rendre un envoi sûr.")
		}
		// One conversion VM at a time: each takes its memory.
		for _, r := range s.sends {
			if r.ended.IsZero() && r.state.MakeSafe {
				reason = reasonSafeBusy
				return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Un autre envoi est en train d’être rendu sûr. Réessayez dans un moment.")
			}
		}
	}
	if s.urlBusy[fs.Source] || s.urlBusy[fs.Destination] {
		// Only the update of the guest service reserves the port so (reserveURL).
		reason = reasonUpdating
		return agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Le service de cet îlot se met à jour. Réessayez dans un instant.")
	}
	src, why, err := s.dial(fs.Source)
	if err != nil {
		reason = why
		return err
	}
	dst, why, err := s.dial(fs.Destination)
	if err != nil {
		src.Close()
		reason = why
		return err
	}
	held, room, err := computerRoom.take(context.Background(), computerRoom.own(fs.TotalSize)...)
	if err != nil {
		src.Close()
		dst.Close()
		reason = reasonNoRoom
		return err
	}
	if safe {
		r := &runningSend{room: room, state: &agentv1.FileSendState{Source: fs.Source, Destination: fs.Destination, OfferId: fs.OfferId,
			TotalEntries: fs.FileCount + fs.FolderCount, TotalSize: fs.TotalSize, MakeSafe: true}, totals: totals}
		s.sends = append(s.sends, r)
		s.logSend(fs.Source, fs.Destination, fs.OfferId, totals, 0, "STARTED", "")
		s.audit.Printf("file-send-made-safe source=%.128q destination=%.128q offer=%d imposed=%t", fs.Source, fs.Destination, fs.OfferId, imposed)
		s.startSafe(r, src, dst, fs, limit)
		s.stopWithout(held, r)
		return nil
	}
	rl, err := s.start(src, dst, nil, fs, limit)
	src.Close()
	dst.Close()
	if err != nil {
		_ = room.end(nil)
		log.Printf("file relay: %v", err)
		reason = reasonRelayFailed
		return errors.New("L’envoi n’a pas pu commencer.")
	}
	r := &runningSend{room: room, state: &agentv1.FileSendState{Source: fs.Source, Destination: fs.Destination, OfferId: fs.OfferId,
		TotalEntries: fs.FileCount + fs.FolderCount, TotalSize: fs.TotalSize}, totals: totals, kill: rl.kill}
	s.sends = append(s.sends, r)
	s.logSend(fs.Source, fs.Destination, fs.OfferId, totals, 0, "STARTED", "")
	s.stopWithout(held, r)
	go s.follow(r, rl)
	return nil
}

// stopWithout stops r when the room it holds goes (held ends).
func (s *fileSends) stopWithout(held context.Context, r *runningSend) {
	context.AfterFunc(held, func() {
		if context.Cause(held) != errRoomGone {
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.ended.IsZero() {
			r.kill()
			s.endFor(r, agentv1.FileSendState_OUTCOME_NO_SPACE, 0, reasonNoRoom)
		}
	})
}

// startSafe starts a send made safe, already in s.sends: its conversion VM,
// then its relay with the port of the VM, in the background, the VM taking
// a few seconds to start. Whatever happens, ended, failed or stopped from
// the bar, by a change of the rules or the end of the relay, the VM is
// destroyed once the relay is over: it never outlives its send. Called with
// s.mu held; src and dst are closed here.
func (s *fileSends) startSafe(r *runningSend, src, dst *net.UnixConn, fs *agentv1.FileSend, limit uint64) {
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var relayKill func()
	r.kill = func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		if relayKill != nil {
			relayKill()
		}
	}
	fs = proto.Clone(fs).(*agentv1.FileSend)
	go func() {
		defer cancel()
		defer src.Close()
		defer dst.Close()
		failed := func(reason string, err error) {
			log.Printf("file send made safe: %v", err)
			s.mu.Lock()
			defer s.mu.Unlock()
			s.endFor(r, agentv1.FileSendState_OUTCOME_CONVERSION_FAILED, 0, reason)
		}
		conv, stop, err := s.convert(ctx)
		if err != nil {
			// Stopped meanwhile, the send already ended.
			failed(reasonConversionVM, err)
			return
		}
		defer stop()
		if ctx.Err() != nil {
			// Stopped while the VM started: the send already ended.
			conv.Close()
			return
		}
		rl, err := s.start(src, dst, conv, fs, limit)
		conv.Close()
		if err != nil {
			failed(reasonRelayFailed, err)
			return
		}
		mu.Lock()
		relayKill = rl.kill
		mu.Unlock()
		if ctx.Err() != nil {
			// Stopped while the VM started: the send already ended.
			rl.kill()
		}
		s.follow(r, rl)
	}()
}

// dial connects to the files port of env and checks that QEMU of the
// session answers; refused, it says why for the journal. Called with s.mu
// held.
func (s *fileSends) dial(env string) (*net.UnixConn, string, error) {
	path, peer := s.portOf(env)
	if path == "" {
		return nil, reasonNotOpen, errors.New("Cet îlot n’est pas ouvert, ou ne sait pas encore recevoir de fichiers.")
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, reasonNotOpen, errors.New("Cet îlot n’est pas ouvert, ou ne sait pas encore recevoir de fichiers.")
	}
	if uid, err := agentipc.PeerUID(c); err != nil || int(uid) != peer {
		c.Close()
		return nil, reasonPortUnverified, errors.New("Cet îlot ne peut pas recevoir de fichiers.")
	}
	return c, "", nil
}

// reserveURL serializes use of the existing files port with file sends.
// After this succeeds, the UI tells the gateway to wake osixia-atoll-guest-agent, just
// as for files; no guest bytes are decoded here.
func (s *fileSends) reserveURL(ctx context.Context, env string) (*net.UnixConn, func(), error) {
	s.mu.Lock()
	if !s.envs.contains(env) || s.urlBusy[env] {
		s.mu.Unlock()
		return nil, nil, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "La destination est occupée.")
	}
	for _, r := range s.sends {
		if r.ended.IsZero() && (r.state.Source == env || r.state.Destination == env) {
			s.mu.Unlock()
			return nil, nil, agentipc.CodeError(agentv1.ErrorCode_ERROR_CODE_BUSY, "Un envoi de fichiers est en cours.")
		}
	}
	if ctx.Err() != nil {
		s.mu.Unlock()
		return nil, nil, errors.New("La destination n’est pas disponible.")
	}
	if s.urlBusy == nil {
		s.urlBusy = map[string]bool{}
	}
	s.urlBusy[env] = true
	path, peer := s.portOf(env)
	s.mu.Unlock()
	var once sync.Once
	release := func() { once.Do(func() { s.mu.Lock(); delete(s.urlBusy, env); s.mu.Unlock() }) }
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		release()
		return nil, nil, errors.New("La destination n’est pas disponible.")
	}
	u := c.(*net.UnixConn)
	if uid, err := agentipc.PeerUID(u); err != nil || int(uid) != peer {
		u.Close()
		release()
		return nil, nil, errors.New("La destination n’a pas pu être vérifiée.")
	}
	return u, release, nil
}

// follow reads the reports of a relay until its end. A report is bounded
// and decoded strictly; a progress out of the totals is ignored. A name of
// file beyond the totals, or out of the files contract, a hash without the
// name of its file, a name before the hash of the file before, or a send
// said sent without the hash of every file announced end the send: the
// relay broke its contract.
func (s *fileSends) follow(r *runningSend, rl relay) {
	defer rl.wait()
	defer rl.reports.Close()
	result := agentv1.FileSendState_OUTCOME_SOURCE_FAILED
	var renamed uint32
	names := sentNames{want: r.totals}
	// pending is the file named whose hash is due, at most one: its path,
	// bounded by the files contract, is written with its hash.
	var pending *pendingFile
	for {
		var report filerelayv1.Report
		if err := frame.Read(rl.reports, &report, maxReport, nil); err != nil {
			break
		}
		if n := report.GetFileName(); n != nil {
			if pending != nil {
				log.Printf("file relay: name of a file before the hash of the one before")
				break
			}
			path, err := names.check(n)
			if err != nil {
				log.Printf("file relay: %v", err)
				break
			}
			pending = &pendingFile{path: path, size: n.Size}
			continue
		}
		if h := report.GetFileHash(); h != nil {
			if pending == nil || len(h.Sha256) != sha256.Size {
				log.Printf("file relay: hash without its file, or not a SHA-256")
				break
			}
			s.logFile(r, "file-send-file", pending.path, pending.size, hex.EncodeToString(h.Sha256))
			pending = nil
			names.hashed++
			continue
		}
		if p := report.GetProgress(); p != nil {
			s.mu.Lock()
			if p.Entries <= r.state.TotalEntries && p.Bytes <= r.state.TotalSize {
				r.room.done(int64(p.Bytes), int64(r.state.TotalSize))
				r.state.Entries, r.state.Bytes = p.Entries, p.Bytes
			}
			if r.state.MakeSafe && p.Page <= p.Pages && p.Pages <= files.MaxPages {
				r.state.Page, r.state.Pages = p.Page, p.Pages
			}
			s.mu.Unlock()
			stateChanges.bump()
			continue
		}
		if res := report.GetResult(); res != nil {
			if res.Outcome == filerelayv1.Result_OUTCOME_SENT && (pending != nil || !names.complete()) {
				log.Printf("file relay: sent without the hash of every file")
				break
			}
			result = outcomeOf(res.Outcome)
			renamed = min(res.Renamed, r.state.TotalEntries)
			if r.state.MakeSafe && result == agentv1.FileSendState_OUTCOME_SENT {
				s.mu.Lock()
				r.state.LeftOut = min(res.LeftOut, r.totals.Files)
				s.mu.Unlock()
				s.audit.Printf("file-send-made-safe-end source=%.128q destination=%.128q offer=%d left_out=%d", r.state.Source, r.state.Destination, r.state.OfferId, min(res.LeftOut, r.totals.Files))
			}
			break
		}
	}
	// Interrupted in the middle of a file: its name, for the trace, on a
	// line of its own kind, before the end of the send.
	if pending != nil {
		s.logFile(r, "file-send-file-interrupted", pending.path, pending.size, "")
	}
	rl.kill()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end(r, result, renamed)
}

// end records the outcome of a send, once. Called with s.mu held.
func (s *fileSends) end(r *runningSend, o agentv1.FileSendState_Outcome, renamed uint32) {
	s.endFor(r, o, renamed, "")
}

// endFor records the outcome of a send stopped for reason, one of the
// words of refusal, empty for none. Called with s.mu held.
func (s *fileSends) endFor(r *runningSend, o agentv1.FileSendState_Outcome, renamed uint32, reason string) {
	if !r.ended.IsZero() {
		return
	}
	r.ended = time.Now()
	_ = r.room.end(nil)
	r.state.Outcome, r.state.Renamed = o, renamed
	defer stateChanges.bump()
	if o == agentv1.FileSendState_OUTCOME_SENT {
		r.state.Entries, r.state.Bytes = r.state.TotalEntries, r.state.TotalSize
	}
	s.logSend(r.state.Source, r.state.Destination, r.state.OfferId, r.totals, r.state.Bytes, o.String(), reason)
}

// The relay reports aggregate progress. On failure it is only the last
// progress seen, not proof that any file was kept by the destination.
// reason, one of the words of refusal, is written when not empty.
func (s *fileSends) logSend(src, dst string, offer uint32, totals files.Totals, progress uint64, outcome, reason string) {
	if reason != "" {
		reason = " reason=" + reason
	}
	s.audit.Printf("file-send source=%.128q destination=%.128q offer=%d items=%d files=%d folders=%d total_bytes=%d reported_bytes=%d outcome=%s%s",
		src, dst, offer, totals.Items, totals.Files, totals.Folders, totals.Size, progress, outcome, reason)
}

// pendingFile is a file the relay named, whose hash is due.
type pendingFile struct {
	path string
	size uint64
}

// logFile writes one file of a send, under the totals line of its start:
// one line per file, its path, size announced and SHA-256 together, so
// that each stays short and a long send stays readable. A file passed
// whole is a file-send-file line; one the send stopped in, without hash, a
// file-send-file-interrupted line. The path comes from the source islet,
// through the relay: checked by sentNames, quoted all the same, so that no
// character of it can break the line or pass for another field; the hash
// is hexadecimal of 32 bytes checked.
func (s *fileSends) logFile(r *runningSend, kind, path string, size uint64, sum string) {
	if sum != "" {
		sum = " sha256=" + sum
	}
	s.audit.Printf("%s source=%.128q destination=%.128q offer=%d bytes=%d%s path=%.*q",
		kind, r.state.Source, r.state.Destination, r.state.OfferId, size, sum, maxLoggedPath, path)
}

// maxLoggedPath bounds a path in the journal, in characters: the names of
// a path, MaxPathBytes together, and their separators.
const maxLoggedPath = files.MaxPathBytes + files.MaxDepth

// sentNames checks the names of files a relay reports: within the files
// and bytes announced, each path one the files contract accepts.
type sentNames struct {
	want      files.Totals
	files     uint32
	size      uint64
	pathBytes int
	// hashed counts the files whose hash followed.
	hashed uint32
}

// complete tells whether every file announced was named and hashed, all
// their bytes with them.
func (n *sentNames) complete() bool {
	return n.files == n.want.Files && n.hashed == n.want.Files && n.size == n.want.Size
}

func (n *sentNames) check(f *filerelayv1.FileName) (string, error) {
	if n.files++; n.files > n.want.Files {
		return "", errors.New("more names of files than announced")
	}
	if f.Size > n.want.Size-n.size {
		return "", errors.New("name of a file beyond the bytes announced")
	}
	n.size += f.Size
	path := f.GetPath()
	if len(path) == 0 || len(path) > files.MaxDepth {
		return "", errors.New("name of a file of no or too many names")
	}
	bytes := 0
	for _, name := range path {
		if err := files.CheckName(name); err != nil {
			return "", errors.New("name of a file refused")
		}
		bytes += len(name)
	}
	if bytes > files.MaxPathBytes {
		return "", errors.New("name of a file too long")
	}
	if n.pathBytes += bytes; n.pathBytes > files.MaxTotalPathBytes {
		return "", errors.New("names of files too long together")
	}
	return strings.Join(path, "/"), nil
}

func outcomeOf(o filerelayv1.Result_Outcome) agentv1.FileSendState_Outcome {
	switch o {
	case filerelayv1.Result_OUTCOME_SENT:
		return agentv1.FileSendState_OUTCOME_SENT
	case filerelayv1.Result_OUTCOME_NO_SPACE:
		return agentv1.FileSendState_OUTCOME_NO_SPACE
	case filerelayv1.Result_OUTCOME_DESTINATION_BUSY:
		return agentv1.FileSendState_OUTCOME_DESTINATION_BUSY
	case filerelayv1.Result_OUTCOME_SOURCE_CANCELED:
		return agentv1.FileSendState_OUTCOME_SOURCE_CANCELED
	case filerelayv1.Result_OUTCOME_DESTINATION_FAILED:
		return agentv1.FileSendState_OUTCOME_DESTINATION_FAILED
	case filerelayv1.Result_OUTCOME_CONVERSION_FAILED:
		return agentv1.FileSendState_OUTCOME_CONVERSION_FAILED
	}
	return agentv1.FileSendState_OUTCOME_SOURCE_FAILED
}

// cancel stops a running send of the source, from the bar.
func (s *fileSends) cancel(fs *agentv1.FileSend) {
	if fs == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.sends {
		if r.ended.IsZero() && r.state.Source == fs.Source && r.state.OfferId == fs.OfferId {
			r.kill()
			s.end(r, agentv1.FileSendState_OUTCOME_CANCELED, 0)
		}
	}
}

// Bounds of the unit of a relay: its frames are bounded (64 KiB), the paths
// it keeps too (4 MiB), and Go needs a few threads.
const (
	relayMemory = 128 << 20
	relayTasks  = 32
)

// startRelay starts cmd/osixia-atoll-file-relay as a transient service of systemd, which
// confines it: the agent itself has no right to change account, root or
// namespaces. In its empty root, without /proc, under its own account,
// without network or IPC of the computer, without any capability or new
// privilege, its memory and tasks bounded; the two ports and the pipe of its
// reports are its descriptors 3, 4 and 5 (ExtraFileDescriptors). The worker
// cannot write guest contents into the host journal through stdout/stderr.
func startRelay(src, dst, conv *net.UnixConn, fs *agentv1.FileSend, limit uint64) (relay, error) {
	srcFile, err := src.File()
	if err != nil {
		return relay{}, err
	}
	defer srcFile.Close()
	dstFile, err := dst.File()
	if err != nil {
		return relay{}, err
	}
	defer dstFile.Close()
	reports, w, err := os.Pipe()
	if err != nil {
		return relay{}, err
	}
	defer w.Close()
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	argv := []string{"/osixia-atoll-file-relay",
		"--offer", u(uint64(fs.OfferId)), "--source", fs.SourceName,
		"--items", u(uint64(fs.ItemCount)), "--files", u(uint64(fs.FileCount)), "--folders", u(uint64(fs.FolderCount)),
		"--size", u(fs.TotalSize), "--limit", u(limit)}
	descriptors := []*os.File{srcFile, dstFile, w}
	if conv != nil {
		convFile, err := conv.File()
		if err != nil {
			reports.Close()
			return relay{}, err
		}
		defer convFile.Close()
		argv = append(argv, "--make-safe")
		descriptors = append(descriptors, convFile)
	}
	kill, err := startRelayUnit(context.Background(), argv, descriptors)
	if err != nil {
		reports.Close()
		return relay{}, err
	}
	return relay{reports: reports, kill: kill, wait: func() {}}, nil
}

type relayProperty struct {
	Name  string
	Value dbus.Variant
}

// All modes use exactly the same confinement and executable. Only their
// already-open descriptors and mode arguments differ.
func relayProperties(account string, argv []string, files []*os.File) []relayProperty {
	type exec struct {
		Path   string
		Argv   []string
		Ignore bool
	}
	type fd struct {
		FD   dbus.UnixFD
		Name string
	}
	descriptors := make([]fd, len(files))
	for i, f := range files {
		descriptors[i] = fd{dbus.UnixFD(f.Fd()), fmt.Sprintf("port%d", i)}
	}
	props := []relayProperty{
		{"Description", dbus.MakeVariant("Osixia Atoll file relay")},
		{"ExecStart", dbus.MakeVariant([]exec{{"/osixia-atoll-file-relay", argv, false}})},
		{"ExtraFileDescriptors", dbus.MakeVariant(descriptors)},
		{"DynamicUser", dbus.MakeVariant(true)},
		{"User", dbus.MakeVariant(account)},
		{"Group", dbus.MakeVariant(account)},
		// DynamicUser implies private temporary directories. The relay
		// needs no writable scratch space, even private to this unit.
		{"InaccessiblePaths", dbus.MakeVariant([]string{"-/tmp", "-/var/tmp"})},
		{"RootDirectory", dbus.MakeVariant(relayRoot)},
		{"WorkingDirectory", dbus.MakeVariant("/")},
		{"Environment", dbus.MakeVariant([]string{"GOMAXPROCS=2"})},
		{"PrivateNetwork", dbus.MakeVariant(true)},
		{"PrivateIPC", dbus.MakeVariant(true)},
		{"NoNewPrivileges", dbus.MakeVariant(true)},
		{"CapabilityBoundingSet", dbus.MakeVariant(uint64(0))},
		{"MemoryMax", dbus.MakeVariant(uint64(relayMemory))},
		{"MemorySwapMax", dbus.MakeVariant(uint64(0))},
		{"TasksMax", dbus.MakeVariant(uint64(relayTasks))},
		{"StandardInput", dbus.MakeVariant("null")},
		{"StandardOutput", dbus.MakeVariant("null")},
		{"StandardError", dbus.MakeVariant("null")},
		{"CollectMode", dbus.MakeVariant("inactive-or-failed")},
		{"BindsTo", dbus.MakeVariant([]string{"osixia-atoll-agent.service"})},
		{"After", dbus.MakeVariant([]string{"osixia-atoll-agent.service"})},
	}
	if len(argv) == 2 && (argv[1] == "--clipboard" || argv[1] == "--clipboard-url" || argv[1] == "--clipboard-inspect") {
		props = append(props, relayProperty{"RuntimeMaxUSec", dbus.MakeVariant(uint64((130 * time.Second) / time.Microsecond))})
	}
	if len(argv) == 4 && argv[1] == "--guest-update" {
		props = append(props, relayProperty{"RuntimeMaxUSec", dbus.MakeVariant(uint64((90 * time.Second) / time.Microsecond))})
	}
	return props
}

// A fresh unit also gets a fresh account, even across agent restarts.
// 31 characters fit a Linux account name. No guest input enters the name.
func relayAccount() string {
	var id [12]byte
	rand.Read(id[:])
	return fmt.Sprintf("atoll-r%x", id)
}

// DynamicUser reuses a static user or group of the same name if present.
// Consult NSS, including site accounts that a static Go binary cannot see.
// Only getent's explicit "not found" permits the launch.
func checkRelayAccount(ctx context.Context, account string) error {
	for _, database := range []string{"passwd", "group"} {
		err := exec.CommandContext(ctx, "/usr/bin/getent", database, account).Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			return fmt.Errorf("file relay: account already known or lookup failed in %s", database)
		}
	}
	return nil
}

func startRelayUnit(ctx context.Context, argv []string, files []*os.File) (func(), error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("system bus: %w", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	account := relayAccount()
	if err := checkRelayAccount(ctx, account); err != nil {
		return nil, err
	}
	props := relayProperties(account, argv, files)
	name := account + ".service"
	var job dbus.ObjectPath
	err = conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").CallWithContext(ctx,
		"org.freedesktop.systemd1.Manager.StartTransientUnit", 0, name, "fail", props, []struct {
			Name  string
			Props []struct {
				Name  string
				Value dbus.Variant
			}
		}{}).Store(&job)
	if err != nil {
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	var once sync.Once
	return func() { once.Do(func() { go stopUnit(name) }) }, nil
}

// stopUnit stops the unit of a relay, whose send ended or was canceled.
func stopUnit(name string) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		log.Printf("file relay: stop %s: %v", name, err)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var job dbus.ObjectPath
	err = conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1").CallWithContext(ctx,
		"org.freedesktop.systemd1.Manager.StopUnit", 0, name, "replace").Store(&job)
	// A relay that ended has no unit any more.
	var dbusErr dbus.Error
	if err != nil && !(errors.As(err, &dbusErr) && dbusErr.Name == "org.freedesktop.systemd1.NoSuchUnit") {
		log.Printf("file relay: stop %s: %v", name, err)
	}
}

// prepareFilesPorts creates a folder of ports for uid, the account of the
// session, which listens there: only it and root reach it. Its parent belongs to root, so the folder is never another
// one put in its place.
func prepareFilesPorts(dir string, uid int) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// Work on the opened directory, never follow a link or replace its inode.
	folder, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer folder.Close()
	info, err := folder.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s has no Unix owner", dir)
	}
	// The service has CAP_CHOWN, deliberately not CAP_FOWNER. Once handed
	// to the session, chmod is forbidden even to this restricted root. Leave
	// a valid directory untouched; for a repair, take ownership first.
	if info.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o700 {
		if int(owner.Uid) != os.Geteuid() {
			if err := folder.Chown(os.Geteuid(), -1); err != nil {
				return err
			}
		}
		if err := folder.Chmod(0o700); err != nil {
			return err
		}
		owner.Uid = uint32(os.Geteuid())
	}
	if int(owner.Uid) != uid {
		return folder.Chown(uid, -1)
	}
	return nil
}

// errSeparated refuses a send between two islets whose archipelagos may not
// stay open together: nothing goes from one to the other.
var errSeparated = errors.New("Ces deux îlots ne peuvent pas être ouverts en même temps : rien ne passe de l’un à l’autre.")

// portOf returns the files port of env and the account that must answer it.
func (s *fileSends) portOf(env string) (string, int) {
	if d := s.managed.lookup(env); d != nil {
		return agentipc.ManagedFilesSocket(env), int(d.display.hypervisorUID)
	}
	if s.port == nil {
		return "", -1
	}
	return s.port(env), s.session
}
