package logind

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const sessionInterface = "org.freedesktop.login1.Session"

// Sessions follows the Osixia Atoll sessions of the account uid
// (ARCHITECTURE.md 11.6.5): osixia-atoll-ui claims its own, by the process that calls
// the API, whatever the login screen (the desktop name logind keeps depends
// on it); the session counts until logind removes it.
type Sessions struct {
	uid     uint32
	conn    *dbus.Conn
	owner   string
	signals chan *dbus.Signal
	changed func(open bool)
	// ended, when set, tells from Run that logind removed the last session
	// that counted, left ones included (OnEnded).
	ended func()

	mu   sync.Mutex
	open map[dbus.ObjectPath]bool
	// left: the sessions said to be ending (Leave), until when logind must
	// remove them; not removed by then, they count again.
	left map[dbus.ObjectPath]time.Time
	// wake tells Run a session was left.
	wake chan struct{}
}

// maxSessions bounds the sessions followed: each claim of a new one adds one.
const maxSessions = 8

// FollowSessions follows the sessions of uid; changed tells, from Run, when
// the first opens and the last closes.
func FollowSessions(ctx context.Context, uid uint32, changed func(open bool)) (*Sessions, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	// The match first: a removal between the claim and the match would be
	// lost.
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(service), dbus.WithMatchObjectPath(path), dbus.WithMatchInterface(manager), dbus.WithMatchMember("SessionRemoved")); err != nil {
		conn.Close()
		return nil, err
	}
	s := &Sessions{uid: uid, conn: conn, signals: make(chan *dbus.Signal, 16), changed: changed, open: map[dbus.ObjectPath]bool{}, left: map[dbus.ObjectPath]time.Time{}, wake: make(chan struct{}, 1)}
	conn.Signal(s.signals)
	if err := followOwner(ctx, conn, &s.owner); err != nil {
		conn.Close()
		return nil, err
	}
	return s, nil
}

var (
	errNotOwn     = errors.New("session of another account")
	errClosing    = errors.New("session closing")
	errTooMany    = errors.New("too many sessions")
	errNoSessions = errors.New("not following sessions")
	errLeft       = errors.New("session ending")
)

// SetUID follows the sessions of uid from now on: on our ISO, the account
// of the person, known once she is chosen (ARCHITECTURE.md 6.2).
func (s *Sessions) SetUID(uid uint32) {
	if s != nil {
		s.mu.Lock()
		s.uid = uid
		s.mu.Unlock()
	}
}

// OnEnded sets ended, told from Run when logind removes a session that
// counted, said to be ending (Leave) or not, and none counts any more: the
// Osixia Atoll session is over for real, unlike a bus lost. Set before Run.
func (s *Sessions) OnEnded(ended func()) {
	if s != nil {
		s.ended = ended
	}
}

// Claim counts the session of the process pid as an Osixia Atoll session,
// once logind confirms it is a session of uid still open.
func (s *Sessions) Claim(ctx context.Context, pid int32) error {
	if s == nil {
		return errNoSessions
	}
	if pid <= 0 {
		return errors.New("invalid process")
	}
	var session dbus.ObjectPath
	if err := s.conn.Object(service, path).CallWithContext(ctx, manager+".GetSessionByPID", 0, uint32(pid)).Store(&session); err != nil {
		return err
	}
	if !session.IsValid() {
		return errors.New("invalid session")
	}
	object := s.conn.Object(service, session)
	user, err := object.GetProperty(sessionInterface + ".User")
	if err != nil {
		return err
	}
	s.mu.Lock()
	uid := s.uid
	s.mu.Unlock()
	if !ownedBy(user, uid) {
		return errNotOwn
	}
	state, err := object.GetProperty(sessionInterface + ".State")
	if err != nil {
		return err
	}
	if v, ok := state.Value().(string); !ok || v == "closing" {
		return errClosing
	}
	s.mu.Lock()
	if _, ok := s.left[session]; ok {
		s.mu.Unlock()
		return errLeft
	}
	first := len(s.open) == 0
	known := s.open[session]
	if !known && len(s.open) >= maxSessions {
		s.mu.Unlock()
		return errTooMany
	}
	s.open[session] = true
	s.mu.Unlock()
	if first && s.changed != nil {
		s.changed(true)
	}
	return nil
}

// leaveWithin is how long logind has to remove a session said to be ending
// before it counts again: a process that says so without ending it does not
// keep the computer out of its VMs.
const leaveWithin = time.Minute

// Leave tells that the session of the process pid is ending, as « Fermer la
// session » asks, before logind removes it: it no longer counts, unless still
// there after leaveWithin, and cannot be claimed meanwhile. It tells whether
// it was the last one; then the caller gives everything back to the
// computer, changed not called.
func (s *Sessions) Leave(ctx context.Context, pid int32) (bool, error) {
	if s == nil {
		return false, errNoSessions
	}
	if pid <= 0 {
		return false, errors.New("invalid process")
	}
	var session dbus.ObjectPath
	if err := s.conn.Object(service, path).CallWithContext(ctx, manager+".GetSessionByPID", 0, uint32(pid)).Store(&session); err != nil {
		return false, err
	}
	last := s.leave(session, time.Now())
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return last, nil
}

// leave marks session as ending at now, if it counts.
func (s *Sessions) leave(session dbus.ObjectPath, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.open[session] {
		return false
	}
	delete(s.open, session)
	s.left[session] = now.Add(leaveWithin)
	return len(s.open) == 0
}

// expire counts again the sessions left still there at now, and tells
// whether one became the first and when the next one is due.
func (s *Sessions) expire(now time.Time) (first bool, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for session, until := range s.left {
		if !now.Before(until) {
			delete(s.left, session)
			first = first || len(s.open) == 0
			s.open[session] = true
			continue
		}
		if next.IsZero() || until.Before(next) {
			next = until
		}
	}
	return first, next
}

// removed forgets session, removed by logind: last tells it was the last
// one counting, over that it counted, left or not, and none counts now.
func (s *Sessions) removed(session dbus.ObjectPath) (last, over bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.open[session]
	_, left := s.left[session]
	delete(s.open, session)
	delete(s.left, session)
	return was && len(s.open) == 0, (was || left) && len(s.open) == 0
}

// ownedBy tells whether the User property of a session, (uo), names uid.
func ownedBy(v dbus.Variant, uid uint32) bool {
	fields, ok := v.Value().([]any)
	if !ok || len(fields) != 2 {
		return false
	}
	id, ok := fields[0].(uint32)
	return ok && id == uid
}

// Run follows the removals until ctx ends or the bus is lost; the last
// session gone, changed tells it. The bus lost, no removal is seen any
// more: every session counts as closed, the starting point of an added
// session.
func (s *Sessions) Run(ctx context.Context) {
	defer s.conn.Close()
	var timer *time.Timer
	var due, retry <-chan time.Time
	recheck := func() {
		retry = nil
		if s.owner == "" {
			return
		}
		if err := s.reconcile(ctx); err != nil && ctx.Err() == nil {
			log.Printf("logind: rechecking sessions: %v", err)
			retry = time.After(5 * time.Second)
		}
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	// The next session left to count again, if logind has not removed it.
	follow := func() {
		first, next := s.expire(time.Now())
		if first && s.changed != nil {
			s.changed(true)
		}
		if timer != nil {
			timer.Stop()
		}
		timer, due = nil, nil
		if !next.IsZero() {
			timer = time.NewTimer(time.Until(next))
			due = timer.C
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
			follow()
		case <-retry:
			recheck()
		case <-due:
			follow()
		case signal, ok := <-s.signals:
			if !ok {
				s.mu.Lock()
				was := len(s.open) > 0
				clear(s.open)
				clear(s.left)
				s.mu.Unlock()
				if was && s.changed != nil {
					s.changed(false)
				}
				return
			}
			if ownerChanged(signal, &s.owner) {
				recheck()
				continue
			}
			session, ok := Removed(signal, s.owner)
			if !ok {
				continue
			}
			last, over := s.removed(session)
			if last && s.changed != nil {
				s.changed(false)
			}
			if over && s.ended != nil {
				s.ended()
			}
		}
	}
}

// Removed tells which session s removes: SessionRemoved(id, path) from
// logind, of unique name owner.
func Removed(s *dbus.Signal, owner string) (dbus.ObjectPath, bool) {
	if s == nil || owner == "" || s.Sender != owner || s.Name != manager+".SessionRemoved" || s.Path != path || len(s.Body) != 2 {
		return "", false
	}
	if _, ok := s.Body[0].(string); !ok {
		return "", false
	}
	session, ok := s.Body[1].(dbus.ObjectPath)
	return session, ok && session.IsValid()
}

// Known tells whether an Osixia Atoll session is open, claimed and not
// removed since.
func (s *Sessions) Known() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.open) > 0
}

type sessionInfo struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

func listSessions(ctx context.Context, conn *dbus.Conn, owner string) ([]sessionInfo, error) {
	var sessions []sessionInfo
	if err := conn.Object(owner, path).CallWithContext(ctx, manager+".ListSessions", 0).Store(&sessions); err != nil {
		return nil, err
	}
	for _, session := range sessions {
		if !session.Path.IsValid() || session.Path == "/" {
			return nil, errors.New("invalid session path")
		}
	}
	return sessions, nil
}

// Recheck only previously claimed sessions after a service replacement.
// Do not hold mu across the call or discard claims made during it.
func (s *Sessions) reconcile(ctx context.Context) error {
	s.mu.Lock()
	uid := s.uid
	pending := make(map[dbus.ObjectPath]bool, len(s.open)+len(s.left))
	for p := range s.open {
		pending[p] = true
	}
	for p := range s.left {
		pending[p] = true
	}
	s.mu.Unlock()
	if len(pending) == 0 {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sessions, err := listSessions(check, s.conn, s.owner)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if session.UID == uid {
			delete(pending, session.Path)
		}
	}
	s.mu.Lock()
	if s.uid != uid {
		s.mu.Unlock()
		return nil
	}
	wasOpen := len(s.open) > 0
	removed := false
	for p := range pending {
		_, left := s.left[p]
		removed = removed || left || s.open[p]
		delete(s.open, p)
		delete(s.left, p)
	}
	closed := len(s.open) == 0
	s.mu.Unlock()
	if closed && wasOpen && s.changed != nil {
		s.changed(false)
	}
	if closed && removed && s.ended != nil {
		s.ended()
	}
	return nil
}
