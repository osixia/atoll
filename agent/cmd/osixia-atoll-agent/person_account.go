package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/agentipc"
)

// The Linux account of each person on our ISO (ARCHITECTURE.md 2.1): made by
// osixia-atoll-agent when the person is added, removed with them. Its number
// is of the range of Atoll, kept in persons.json and never given twice, so
// that a new person inherits no file of a person removed; its name comes
// from the identifier of the person, never their name. No password, no
// shell, no group but its own: the screen, the inputs and the sound come to
// it from its session, opened by logind. Published, as the identities of the
// islets (managed_identity.go), by records of userdb in /run, written again
// at each start.
const (
	personUIDFirst = 30000
	personUIDLast  = 39999
)

var errNoAccountLeft = errors.New("Il n’y a plus de place pour une autre personne sur cet ordinateur.")

// personAccountName is the name of the account of person: osixia-atoll-
// and their identifier, whose bound (policy.MaxPersonID) keeps it at 31
// characters, the most Linux takes.
func personAccountName(person string) (string, bool) {
	return "osixia-atoll-" + person, validPersonID(person)
}

// personHome is the home of the account uid, emptied at each start of the
// computer (freshPersonHome).
func personHome(uid int) string {
	return filepath.Join(agentipc.People, strconv.Itoa(uid), "home")
}

// giveAccount gives e the next number, with p.mu held, on our ISO; the
// caller restores NextUID when it does not keep e.
func (p *persons) giveAccount(e *personEntry) error {
	if !p.accounts || e.UID != 0 {
		return nil
	}
	if _, ok := personAccountName(e.ID); !ok {
		return errPersonUnknown
	}
	next := max(p.f.NextUID, personUIDFirst)
	if next > personUIDLast {
		return errNoAccountLeft
	}
	// The account of the Linux of an added session means nothing here.
	e.UID, e.LinuxAccount, p.f.NextUID = next, 0, next+1
	return nil
}

// publishAccount tells the system of the account of e, with p.mu held.
func (p *persons) publishAccount(e *personEntry) {
	if p.published != nil && e.UID != 0 {
		p.published(e.ID, e.UID)
	}
}

// GiveAccounts turns the accounts of the people on, on our ISO: each person
// without a number takes one (the first, made at the first start), then
// every account is published by published.
func (p *persons) GiveAccounts(published func(id string, uid int)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accounts, p.published = true, published
	next, changed := p.f.NextUID, false
	for _, e := range p.f.People {
		if e.UID == 0 {
			if err := p.giveAccount(e); err != nil {
				return err
			}
			changed = true
		}
	}
	if changed {
		if err := p.save(); err != nil {
			for _, e := range p.f.People {
				if e.UID >= next && e.UID >= personUIDFirst {
					e.UID = 0
				}
			}
			p.f.NextUID = next
			return err
		}
	}
	for _, e := range p.f.People {
		p.publishAccount(e)
	}
	return nil
}

// Account is the number of the account of person, 0 for none (an added
// session, or someone unknown).
func (p *persons) Account(person string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.find(person); e != nil {
		return e.UID
	}
	return 0
}

// preparePersonAccount publishes the account uid of person in userdb, its
// own group alone, and checks what the system then says of it: a site
// account with the same name or number blocks it.
func preparePersonAccount(ctx context.Context, person string, uid int) error {
	name, ok := personAccountName(person)
	if !ok || uid < personUIDFirst || uid > personUIDLast {
		return errors.New("invalid person account")
	}
	root, err := openIsletIdentityDir()
	if err != nil {
		return err
	}
	defer root.Close()
	number, home := strconv.Itoa(uid), personHome(uid)
	for _, database := range []string{"passwd", "group"} {
		for _, key := range []string{name, number} {
			if err := checkAccountNSS(ctx, database, key, name, number, home, false); err != nil {
				return err
			}
		}
	}
	group := fmt.Sprintf("{\"groupName\":%q,\"gid\":%d,\"disposition\":\"regular\"}\n", name, uid)
	// Not « locked »: userdb would give it an expiry, and pam_unix would
	// refuse its user manager (user@.service, systemd-user). Without a
	// password (« !* » in shadow) nor a shell, nothing opens it but its
	// session.
	account := fmt.Sprintf("{\"userName\":%q,\"uid\":%d,\"gid\":%d,\"disposition\":\"regular\",\"shell\":\"/usr/sbin/nologin\",\"homeDirectory\":%q}\n", name, uid, uid, home)
	for _, record := range []struct{ suffix, data string }{{".group", group}, {".user", account}} {
		if err := identityRecord(root, name+record.suffix, record.data); err != nil {
			return err
		}
		if err := identityAlias(root, name+record.suffix, number+record.suffix); err != nil {
			return err
		}
	}
	if err := checkAccountNSS(ctx, "passwd", number, name, number, home, true); err != nil {
		return err
	}
	if err := checkAccountNSS(ctx, "group", number, name, number, home, true); err != nil {
		return err
	}
	// No group but its own (ARCHITECTURE.md 2.1): neither video, audio nor
	// input, which would read the keys of another session.
	out, err := exec.CommandContext(ctx, "/usr/bin/id", "-G", name).Output()
	if err != nil {
		return err
	}
	if groups := strings.Fields(string(out)); len(groups) != 1 || groups[0] != number {
		return errors.New("unexpected supplementary group for the account of a person")
	}
	return nil
}

// removePersonAccount removes the records of the account of person.
func removePersonAccount(person string, uid int) error {
	name, ok := personAccountName(person)
	if !ok || uid < personUIDFirst || uid > personUIDLast {
		return nil
	}
	root, err := openIsletIdentityDir()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	number := strconv.Itoa(uid)
	for _, suffix := range []string{".user", ".group"} {
		target, err := root.Readlink(number + suffix)
		if !errors.Is(err, os.ErrNotExist) && (err != nil || target != name+suffix) {
			return errors.New("conflicting runtime identity alias")
		}
	}
	var result error
	for _, file := range []string{name + ".user", name + ".group", number + ".user", number + ".group"} {
		if err := root.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

// homeCaller is the vault service, which removes what the person made in
// their home whatever its rights (OPERATION_REMOVE_HOME).
type homeCaller func(ctx context.Context, r *vaultv1.Request) (*vaultv1.Response, error)

// freshPersonHome makes the home of the account uid of person again,
// empty: nothing kept there lasts from one start to the next
// (ARCHITECTURE.md 2.1). Its directory people/<uid> is made first, reserved
// to the account (preparePerson).
func freshPersonHome(ctx context.Context, call homeCaller, person string, uid int) error {
	if err := preparePerson(agentipc.People, 0, uid, uid); err != nil {
		return err
	}
	response, err := call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_REMOVE_HOME, Uid: uint32(uid), Person: person})
	if err != nil {
		return err
	}
	if response.Outcome != vaultv1.Outcome_OUTCOME_DONE {
		return errors.New("the home was not removed")
	}
	// Only root writes in people, and the home is gone: made by the agent,
	// then given to the account.
	home := personHome(uid)
	if err := os.Mkdir(home, 0o700); err != nil {
		return err
	}
	return os.Lchown(home, uid, uid)
}

// homesFresh holds, in /run, a mark by account whose home was emptied in
// this start of the computer: a start of osixia-atoll-agent during a session
// never empties the home of the person at work, and a home that could not be
// emptied is tried again before their session.
const homesFresh = "/run/osixia-atoll/homes-fresh"

// ensureFreshHome empties the home of the account uid of person once per
// start of the computer, before their session.
func ensureFreshHome(ctx context.Context, call homeCaller, person string, uid int) error {
	mark := filepath.Join(homesFresh, strconv.Itoa(uid))
	if _, err := os.Lstat(mark); err == nil {
		return nil
	}
	if err := freshPersonHome(ctx, call, person, uid); err != nil {
		return err
	}
	if err := os.MkdirAll(homesFresh, 0o700); err != nil {
		return err
	}
	return os.WriteFile(mark, nil, 0o600)
}

// freshPersonHomes empties the home of every person at the start of the
// computer, before any session.
func freshPersonHomes(ctx context.Context, call homeCaller, people *persons) {
	for _, e := range people.List() {
		if uid := people.Account(e.Id); uid != 0 {
			if err := ensureFreshHome(ctx, call, e.Id, uid); err != nil {
				log.Printf("home of the account %d: %v", uid, err)
			}
		}
	}
}
