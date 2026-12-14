package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/osixia/atoll/agent/internal/clipboardrelay"
	relayv1 "github.com/osixia/atoll/agent/internal/clipboardrelayproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/clipboard"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// Only a control channel and an opaque ticket live in the privileged agent.
// Neither this structure nor any agent response has a clipboard text field.
type clipboardWorker struct {
	control *net.UnixConn
	kill    func()
}

func (w *clipboardWorker) close() {
	if w != nil {
		w.control.Close()
		w.kill()
	}
}

type clipboardStage struct {
	source, destination string
	openURL             bool
	ticket              []byte
	expires             time.Time
	timer               *time.Timer
	worker              *clipboardWorker
	destinationConn     *net.UnixConn
	releaseDestination  func()
}
type clipboardLease struct {
	source      string
	worker      *clipboardWorker
	destination *net.UnixConn
	timer       *time.Timer
}

type clipboardOperation struct {
	source, destination string
	cancel              context.CancelFunc
}

func (l *clipboardLease) close() { l.timer.Stop(); shutdownClipboard(l.destination); l.worker.close() }

type clipboardSends struct {
	mu sync.Mutex
	// files is the folder of osixia-atoll-agent in the space of the person open
	// (ARCHITECTURE.md 2.1), Closed before it opens.
	files personaldir.Files
	envs  *envSet
	uid   int
	rules *agentv1.FileSending
	// chosen: the person chose rules, kept in path; applied is the policy
	// that applies, whose rule bounds them (sending.go); seen, the rules
	// that applied when last checked.
	chosen    bool
	applied   func() policy.Policy
	islets    func() func(id string) policy.Islet
	cohabit   func(a, b string) bool
	seen      *agentv1.FileSending
	stage     *clipboardStage
	active    *clipboardOperation
	leases    map[string]*clipboardLease
	dial      func(context.Context, string) (*net.UnixConn, error)
	start     func(context.Context, *net.UnixConn) (*clipboardWorker, error)
	startMode func(context.Context, *net.UnixConn, string) (*clipboardWorker, error)
	// Only QEMU descriptors, never contents, pass through the privileged agent.
	dialURL func(context.Context, string) (*net.UnixConn, func(), error)
}

// clipboardSendingFile is the rules of the person in the folder of
// osixia-atoll-agent.
const clipboardSendingFile = "clipboard-sending.pb"

func openClipboardSends(files personaldir.Files, envs *envSet, uid int) (*clipboardSends, error) {
	s := &clipboardSends{envs: envs, uid: uid, leases: map[string]*clipboardLease{}, start: startClipboardRelay, startMode: startClipboardMode}
	s.dial = s.dialViewer
	s.files = files
	s.rules, s.chosen = s.read(files)
	return s, nil
}

// read reads the rules of the person: an islet no longer known keeps no
// rule (an environment of base no longer given, or one gone), the others
// keep theirs.
func (s *clipboardSends) read(files personaldir.Files) (*agentv1.FileSending, bool) {
	return readSendingRules(files, clipboardSendingFile, func(r *agentv1.FileSending) error {
		gone := func(id string) bool { return !s.envs.contains(id) }
		r.NoSend = slices.DeleteFunc(r.NoSend, gone)
		r.NoReceive = slices.DeleteFunc(r.NoReceive, gone)
		r.OpenUrls = slices.DeleteFunc(r.OpenUrls, gone)
		return s.checkRules(r)
	})
}

// reload takes the rules of the space now open, or none, and revokes what
// they no longer allow.
func (s *clipboardSends) reload(files personaldir.Files) {
	rules, chosen := s.read(files)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files, s.rules, s.chosen = files, rules, chosen
	s.revoke()
}

// effective are the rules that apply: those of the person within those of
// the policy. Called with s.mu held.
func (s *clipboardSends) effective() *agentv1.FileSending {
	return boundRules(s.rules, s.chosen, givenSending(appliedPolicy(s.applied), true, s.envs.list(), resolve(s.islets)))
}
func (s *clipboardSends) checkRules(r *agentv1.FileSending) error {
	if r == nil {
		return errors.New("Réglage absent.")
	}
	for _, list := range [][]string{r.NoSend, r.NoReceive, r.OpenUrls} {
		if len(list) > s.envs.len() {
			return errors.New("Îlot inconnu.")
		}
		for _, id := range list {
			if !s.envs.contains(id) {
				return errors.New("Îlot inconnu.")
			}
		}
	}
	return nil
}

func (s *clipboardSends) allowedSend(r *agentv1.ClipboardSend) error {
	if err := s.allowed(r.Source, r.Destination); err != nil {
		return err
	}
	if r.OpenUrl && (!slices.Contains(s.effective().OpenUrls, r.Destination) || s.dialURL == nil) {
		return errors.New("Cette destination n’est pas autorisée à ouvrir des liens web.")
	}
	return nil
}

// inspect sends back a single boolean. No URL, title, or clipboard excerpt
// can be carried in this response. A later opening rereads and revalidates.
func (s *clipboardSends) inspect(ctx context.Context, r *agentv1.ClipboardSend) (bool, error) {
	if r == nil || r.Destination != "" || len(r.Ticket) != 0 || r.OpenUrl {
		return false, errors.New("Demande inconnue.")
	}
	s.mu.Lock()
	rules := s.effective()
	hasDestination := slices.ContainsFunc(rules.OpenUrls, func(id string) bool { return id != r.Source && !slices.Contains(rules.NoReceive, id) })
	if !rules.Enabled || !s.envs.contains(r.Source) || slices.Contains(rules.NoSend, r.Source) || !hasDestination {
		s.mu.Unlock()
		return false, nil
	}
	if s.active != nil {
		s.mu.Unlock()
		return false, errors.New("Un envoi de texte est déjà en cours.")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s.active = &clipboardOperation{source: r.Source, cancel: cancel}
	s.mu.Unlock()
	defer cancel()
	defer func() { s.mu.Lock(); s.active = nil; s.mu.Unlock() }()
	src, err := s.dial(ctx, r.Source)
	if err != nil {
		return false, errors.New("La fenêtre source n’est pas disponible.")
	}
	defer shutdownClipboard(src)
	stop := context.AfterFunc(ctx, func() { shutdownClipboard(src) })
	defer stop()
	worker, err := s.startMode(ctx, src, "clipboard-inspect")
	if err != nil {
		return false, errors.New("Le relais sécurisé doit être disponible et à jour.")
	}
	defer worker.close()
	stopControl := context.AfterFunc(ctx, func() { worker.control.Close() })
	defer stopControl()
	_ = worker.control.SetReadDeadline(time.Now().Add(clipboard.Timeout))
	valid := clipboardrelay.ReadReport(worker.control, relayv1.Report_STATUS_CAPTURED) == nil
	if ctx.Err() != nil {
		return false, errors.New("La lecture a été interrompue.")
	}
	return valid, nil
}
func (s *clipboardSends) allowed(src, dst string) error {
	rules := s.effective()
	if !rules.Enabled {
		return errors.New("L’envoi de texte est désactivé sur cet ordinateur.")
	}
	if src == dst || !s.envs.contains(src) || !s.envs.contains(dst) {
		return errors.New("Destination inconnue.")
	}
	if slices.Contains(rules.NoSend, src) || slices.Contains(rules.NoReceive, dst) {
		return errors.New("L’envoi de texte n’est pas autorisé entre ces deux îlots.")
	}
	if s.cohabit != nil && !s.cohabit(src, dst) {
		return errSeparated
	}
	return nil
}
func (s *clipboardSends) forget() {
	if s.stage != nil {
		s.stage.timer.Stop()
		clear(s.stage.ticket)
		shutdownClipboard(s.stage.destinationConn)
		s.stage.worker.close()
		if s.stage.releaseDestination != nil {
			s.stage.releaseDestination()
		}
		s.stage = nil
	}
}
func (s *clipboardSends) setRules(r *agentv1.FileSending) error {
	if err := s.checkRules(r); err != nil {
		return err
	}
	if loosensRules(r, givenSending(appliedPolicy(s.applied), true, s.envs.list(), resolve(s.islets))) {
		return errImposedSending
	}
	r = proto.Clone(r).(*agentv1.FileSending)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.chosen && proto.Equal(r, s.rules) {
		return nil
	}
	b, err := proto.Marshal(r)
	if err != nil {
		return err
	}
	if err := s.files.Write(clipboardSendingFile, b); errors.Is(err, personaldir.ErrClosed) {
		return err
	} else if err != nil {
		return errors.New("Le réglage n’a pas pu être enregistré.")
	}
	s.rules, s.chosen = r, true
	s.revoke()
	return nil
}

// recheck, after the policy changed, revokes what was prepared or delivered
// when the sending rules or the cohabitation of the pair changed.
func (s *clipboardSends) recheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil || !proto.Equal(s.effective(), s.seen) {
		s.revoke()
		return
	}
	if s.cohabit == nil {
		return
	}
	if a := s.active; a != nil && a.destination != "" && !s.cohabit(a.source, a.destination) {
		a.cancel()
	}
	if stage := s.stage; stage != nil && !s.cohabit(stage.source, stage.destination) {
		s.forget()
	}
	for destination, lease := range s.leases {
		if !s.cohabit(lease.source, destination) {
			lease.close()
			delete(s.leases, destination)
		}
	}
}

// revoke drops what was prepared, stops what is under way and closes what
// was delivered: new rules apply from scratch. Called with s.mu held.
func (s *clipboardSends) revoke() {
	s.seen = proto.Clone(s.effective()).(*agentv1.FileSending)
	s.forget()
	if s.active != nil {
		s.active.cancel()
	}
	for id, l := range s.leases {
		l.close()
		delete(s.leases, id)
	}
}

// Shutdown affects the relay's duplicated descriptor too. Closing the agent's
// copy alone would leave a compromised relay able to use its copy indefinitely.
func shutdownClipboard(c *net.UnixConn) {
	if c == nil {
		return
	}
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) { _ = syscall.Shutdown(int(fd), syscall.SHUT_RDWR) })
	}
	c.Close()
}
func (s *clipboardSends) dialViewer(ctx context.Context, id string) (*net.UnixConn, error) {
	ctx, cancel := context.WithTimeout(ctx, clipboard.Timeout)
	defer cancel()
	for {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", clipboard.Socket(id))
		if err == nil {
			u := c.(*net.UnixConn)
			peer, e := agentipc.PeerUID(u)
			if e != nil || int(peer) != s.uid {
				u.Close()
				return nil, errors.New("viewer identity refused")
			}
			return u, nil
		}
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func (s *clipboardSends) prepare(ctx context.Context, r *agentv1.ClipboardSend) ([]byte, error) {
	if r == nil || len(r.Ticket) != 0 {
		return nil, errors.New("Envoi inconnu.")
	}
	s.mu.Lock()
	if err := s.allowedSend(r); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.active != nil {
		s.mu.Unlock()
		return nil, errors.New("Un envoi de texte est déjà en cours.")
	}
	s.forget()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	s.active = &clipboardOperation{r.Source, r.Destination, cancel}
	s.mu.Unlock()
	defer cancel()
	defer func() { s.mu.Lock(); s.active = nil; s.mu.Unlock() }()
	src, err := s.dial(ctx, r.Source)
	if err != nil {
		return nil, errors.New("La fenêtre source n’est pas disponible.")
	}
	defer shutdownClipboard(src)
	cancelSource := context.AfterFunc(ctx, func() { shutdownClipboard(src) })
	defer cancelSource()
	start := s.start
	if r.OpenUrl {
		start = func(ctx context.Context, src *net.UnixConn) (*clipboardWorker, error) {
			return s.startMode(ctx, src, "clipboard-url")
		}
	}
	worker, err := start(ctx, src)
	if err != nil {
		return nil, errors.New("Le relais sécurisé du texte n’a pas pu démarrer. Mettez à jour le service Atoll.")
	}
	keep := false
	defer func() {
		if !keep {
			worker.close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { worker.control.Close() })
	defer stop()
	_ = worker.control.SetReadDeadline(time.Now().Add(clipboard.Timeout))
	if clipboardrelay.ReadReport(worker.control, relayv1.Report_STATUS_CAPTURED) != nil {
		if r.OpenUrl {
			return nil, errors.New("Copiez uniquement une adresse http:// ou https:// complète (8 ko au plus), puis réessayez.")
		}
		return nil, errors.New("Le texte n’a pas pu être lu. Copiez du texte simple de 64 ko au plus, puis réessayez.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, errors.New("L’envoi de texte a été interrompu.")
	}
	if err := s.allowedSend(r); err != nil {
		return nil, err
	}
	ticket := make([]byte, 32)
	if _, err := rand.Read(ticket); err != nil {
		return nil, errors.New("L’envoi n’a pas pu commencer.")
	}
	stage := &clipboardStage{source: r.Source, destination: r.Destination, openURL: r.OpenUrl, ticket: ticket, worker: worker, expires: time.Now().Add(clipboard.Lifetime)}
	stage.timer = time.AfterFunc(clipboard.Lifetime, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.stage == stage {
			s.forget()
		}
	})
	s.stage = stage
	keep = true
	return slices.Clone(ticket), nil
}
func (s *clipboardSends) matches(r *agentv1.ClipboardSend) bool {
	return r != nil && s.stage != nil && r.Source == s.stage.source && r.Destination == s.stage.destination && r.OpenUrl == s.stage.openURL && len(r.Ticket) == 32 && subtle.ConstantTimeCompare(r.Ticket, s.stage.ticket) == 1
}

// Open QEMU's port before acknowledging readiness to the UI. Only then may
// the gateway wake the guest: a Linux virtio port opened earlier returns EOF.
// Retained descriptors are revoked by the same ticket expiry/rule changes.
func (s *clipboardSends) connectURL(ctx context.Context, r *agentv1.ClipboardSend) error {
	s.mu.Lock()
	if !s.matches(r) || !r.OpenUrl || time.Now().After(s.stage.expires) {
		s.mu.Unlock()
		return errors.New("Cet envoi a expiré.")
	}
	if err := s.allowedSend(r); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.active != nil || s.stage.destinationConn != nil {
		s.mu.Unlock()
		return errors.New("Cette ouverture est déjà en cours.")
	}
	stage := s.stage
	ctx, cancel := context.WithTimeout(ctx, clipboard.Timeout)
	s.active = &clipboardOperation{r.Source, r.Destination, cancel}
	s.mu.Unlock()
	defer cancel()
	defer func() { s.mu.Lock(); s.active = nil; s.mu.Unlock() }()
	c, release, err := s.dialURL(ctx, r.Destination)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.stage != stage || s.allowedSend(r) != nil {
		shutdownClipboard(c)
		release()
		return errors.New("L’ouverture du lien a été interrompue.")
	}
	stage.destinationConn, stage.releaseDestination = c, release
	return nil
}
func (s *clipboardSends) send(ctx context.Context, r *agentv1.ClipboardSend) error {
	s.mu.Lock()
	if !s.matches(r) {
		s.mu.Unlock()
		return errors.New("Cet envoi a expiré. Copiez à nouveau le texte, puis réessayez.")
	}
	if time.Now().After(s.stage.expires) {
		s.forget()
		s.mu.Unlock()
		return errors.New("Cet envoi a expiré. Copiez à nouveau le texte, puis réessayez.")
	}
	if err := s.allowedSend(r); err != nil {
		s.forget()
		s.mu.Unlock()
		return err
	}
	if s.active != nil {
		s.mu.Unlock()
		return errors.New("Un envoi de texte est déjà en cours.")
	}
	worker := s.stage.worker
	urlDestination, releaseDestination := s.stage.destinationConn, s.stage.releaseDestination
	if r.OpenUrl && urlDestination == nil {
		s.mu.Unlock()
		return errors.New("La destination n’est pas prête.")
	}
	s.stage.timer.Stop()
	clear(s.stage.ticket)
	s.stage = nil
	if old := s.leases[r.Destination]; old != nil {
		old.close()
		delete(s.leases, r.Destination)
	}
	ctx, cancel := context.WithTimeout(ctx, clipboard.Timeout)
	s.active = &clipboardOperation{r.Source, r.Destination, cancel}
	s.mu.Unlock()
	if releaseDestination != nil {
		defer releaseDestination()
	}
	defer cancel()
	defer func() { s.mu.Lock(); s.active = nil; s.mu.Unlock() }()
	keep := false
	defer func() {
		if !keep {
			worker.close()
		}
	}()
	var dst *net.UnixConn
	var err error
	if r.OpenUrl {
		dst = urlDestination
	} else {
		dst, err = s.dial(ctx, r.Destination)
	}
	if err != nil {
		return errors.New("La destination n’est pas disponible.")
	}
	defer func() {
		if !keep {
			shutdownClipboard(dst)
		}
	}()
	stop := context.AfterFunc(ctx, func() { shutdownClipboard(dst); worker.control.Close() })
	defer stop()
	_ = worker.control.SetWriteDeadline(time.Now().Add(clipboard.Timeout))
	_ = worker.control.SetReadDeadline(time.Now().Add(clipboard.Timeout))
	s.mu.Lock()
	if ctx.Err() != nil || s.allowedSend(r) != nil {
		s.mu.Unlock()
		return errors.New("L’envoi de texte a été interrompu.")
	}
	// Only the destination descriptor crosses the control socket, never text.
	s.mu.Unlock()
	err = clipboardrelay.Deliver(worker.control, dst)
	if err != nil || clipboardrelay.ReadReport(worker.control, relayv1.Report_STATUS_DELIVERED) != nil {
		if r.OpenUrl {
			return errors.New("Le lien n’a pas pu être ouvert. Connectez-vous dans la destination et vérifiez que son service Atoll est à jour.")
		}
		return errors.New("La destination n’a pas pu recevoir le texte. Réessayez l’envoi.")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.allowedSend(r) != nil {
		return errors.New("L’envoi de texte a été interrompu.")
	}
	if r.OpenUrl {
		return nil
	}
	lease := &clipboardLease{source: r.Source, worker: worker, destination: dst}
	lease.timer = time.AfterFunc(clipboard.Lifetime, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.leases[r.Destination] == lease {
			lease.close()
			delete(s.leases, r.Destination)
		}
	})
	s.leases[r.Destination] = lease
	_ = worker.control.SetReadDeadline(time.Now().Add(clipboard.Lifetime))
	go s.followClipboardLease(r.Destination, lease)
	keep = true
	return nil
}

// A crashed relay must revoke the destination even though the agent keeps
// a duplicate descriptor for independent shutdown of a compromised worker.
func (s *clipboardSends) followClipboardLease(id string, lease *clipboardLease) {
	var b [1]byte
	_, _ = lease.worker.control.Read(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.leases[id] == lease {
		lease.close()
		delete(s.leases, id)
	}
}
func (s *clipboardSends) drop(r *agentv1.ClipboardSend) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.matches(r) {
		s.forget()
	}
}
func withClipboardSends(call func(context.Context, *agentv1.Request) *agentv1.Response, s *clipboardSends) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		var err error
		var ticket []byte
		var isURL bool
		switch r.Action {
		case agentv1.Action_ACTION_SET_CLIPBOARD_SENDING:
			err = s.setRules(r.ClipboardSending)
		case agentv1.Action_ACTION_PREPARE_CLIPBOARD:
			ticket, err = s.prepare(ctx, r.ClipboardSend)
		case agentv1.Action_ACTION_SEND_CLIPBOARD:
			err = s.send(ctx, r.ClipboardSend)
		case agentv1.Action_ACTION_DROP_CLIPBOARD:
			s.drop(r.ClipboardSend)
		case agentv1.Action_ACTION_INSPECT_CLIPBOARD_URL:
			isURL, err = s.inspect(ctx, r.ClipboardSend)
		case agentv1.Action_ACTION_CONNECT_CLIPBOARD_URL:
			err = s.connectURL(ctx, r.ClipboardSend)
		}
		if r.Action >= agentv1.Action_ACTION_SET_CLIPBOARD_SENDING && r.Action <= agentv1.Action_ACTION_CONNECT_CLIPBOARD_URL {
			r = &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT}
		}
		res := call(ctx, r)
		s.mu.Lock()
		res.ClipboardSending = proto.Clone(s.effective()).(*agentv1.FileSending)
		s.mu.Unlock()
		res.ClipboardTicket = ticket
		res.ClipboardIsUrl = isURL
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}
}

// current gives the rules of the sends of copied text.
func (s *clipboardSends) current() *agentv1.FileSending {
	s.mu.Lock()
	defer s.mu.Unlock()
	return proto.Clone(s.effective()).(*agentv1.FileSending)
}

// separated drops what was prepared or delivered once the archipelagos
// changed: a text ready for an islet now kept apart does not reach it.
func (s *clipboardSends) separated() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoke()
}
