package main

import (
	"context"
	"errors"
	"log"
	"slices"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// The change from a form of code to another, or to the same (ARCHITECTURE.md
// 6.0.1, « Changement coupé »): the header of the vault and the files of
// osixia-atoll-agent do not change together. What may open the vault is
// therefore written in the files before the header changes, tried in turn
// while a change is pending, and only what opens is kept once it is known.
// The header alone decides what opens: nothing written here opens a vault.

// codeEntry is what is kept of the vault of a person for a form of code: the
// key of her vault, those of changes not known to have ended, the last one
// last, and whether a long code may open it too, the change to one
// pending or its end not written: that alone, never the code nor anything
// drawn from it.
type codeEntry[T any] struct {
	Key     *T   `json:"key,omitempty"`
	Pending []*T `json:"pending,omitempty"`
	Code    bool `json:"code,omitempty"`
}

// maxPending bounds the pending keys, each tried with a wrong code: more
// than one only when changes end unknown several times without an opening
// between; past it, the oldest goes.
const maxPending = 3

// empty tells that no key is kept, zero that nothing is.
func (e codeEntry[T]) empty() bool { return e.Key == nil && len(e.Pending) == 0 }

func (e codeEntry[T]) zero() bool { return e.empty() && !e.Code }

func (e codeEntry[T]) settled() bool { return e.Key != nil && len(e.Pending) == 0 && !e.Code }

func (e codeEntry[T]) valid(valid func(*T) bool) bool {
	if e.zero() || len(e.Pending) > maxPending || e.Key != nil && !valid(e.Key) {
		return false
	}
	return !slices.ContainsFunc(e.Pending, func(k *T) bool { return !valid(k) })
}

// all gives the keys by their place: hers at 0, nil without, then the
// pending ones.
func (e codeEntry[T]) all() []*T { return append([]*T{e.Key}, e.Pending...) }

// with adds k, pending.
func (e codeEntry[T]) with(k *T) codeEntry[T] {
	e.Pending = append(slices.Clone(e.Pending), k)
	if len(e.Pending) > maxPending {
		e.Pending = e.Pending[1:]
	}
	return e
}

// withoutLast forgets the last pending key.
func (e codeEntry[T]) withoutLast() codeEntry[T] {
	if n := len(e.Pending); n > 0 {
		e.Pending = slices.Clone(e.Pending[:n-1])
	}
	return e
}

// only keeps the key at alone.
func (e codeEntry[T]) only(at int) codeEntry[T] {
	if keys := e.all(); at < len(keys) && keys[at] != nil {
		return codeEntry[T]{Key: keys[at]}
	}
	return e
}

func (e codeEntry[T]) withCode(code bool) codeEntry[T] {
	e.Code = code
	return e
}

// updateEntry changes the entry of person and has save write it; not
// written, the former one stays in memory: that of a change is only ever
// more to try.
func updateEntry[T any](people map[string]codeEntry[T], person string, change func(codeEntry[T]) codeEntry[T], save func() error) error {
	former, had := people[person]
	next := change(former)
	if !had && next.zero() {
		return nil
	}
	if next.zero() {
		delete(people, person)
	} else {
		people[person] = next
	}
	err := save()
	if err != nil {
		if had {
			people[person] = former
		} else {
			delete(people, person)
		}
	}
	return err
}

// codeForm is what opened a vault: a form, and the place of its key in the
// entry of the person (codeEntry.all), for a PIN or a security key.
type codeForm struct {
	mode codeMode
	at   int
}

// codeForms gives the forms a code of person is tried in: one, unless a
// change is pending. The security key is last, a wrong code costing one of
// the few tries it has. A long code may open a vault nothing is kept of,
// one noted so, and one of which only pending keys are kept: it was opened
// by a long code before.
func (v *vaults) codeForms(person string) []codeMode {
	pin, key := v.pins.entry(person), v.keys.entry(person)
	var forms []codeMode
	if !pin.empty() {
		forms = append(forms, modePIN)
	}
	if pin.Code || key.Code || pin.Key == nil && key.Key == nil {
		forms = append(forms, modeLong)
	}
	if !key.empty() {
		forms = append(forms, modeKey)
	}
	return forms
}

// unsettled tells whether a change of the code of person is pending.
func (v *vaults) unsettled(person string) bool {
	pin, key := v.pins.entry(person), v.keys.entry(person)
	switch {
	case pin.zero() && key.zero():
		return false
	case key.zero():
		return !pin.settled()
	case pin.zero():
		return !key.settled()
	}
	return true
}

// countedTry is shown, said to the person, for a try one form of which was
// refused as wrong while another could not be tried: it stays counted, or
// a key left unplugged would give endless tries of a code.
type countedTry struct{ shown error }

func (e countedTry) Error() string   { return e.shown.Error() }
func (e countedTry) Unwrap() []error { return []error{e.shown, errVaultWrong} }

// tryCode tries the code typed by the person of try in each form it may
// have, use asking the vault with the secret it gives: one try, counted by
// the caller, whatever the forms. It returns the secret the vault took, for
// the caller to clear, and its form. The TPM waiting, nothing else is
// tried. With v.mu held.
func (v *vaults) tryCode(ctx context.Context, try *vaultTry, code string, use func([]byte) error) ([]byte, codeForm, error) {
	forms := v.codeForms(try.person)
	wrong := false
	var other error
	for _, mode := range forms {
		secret, at, stop, err := v.tryForm(ctx, try.person, code, mode, len(forms) == 1, use)
		if err == nil {
			try.by = mode.by()
			return secret, codeForm{mode, at}, nil
		}
		if errors.Is(err, errVaultWrong) {
			wrong = true
		} else if other == nil || stop {
			other = err
		}
		if stop {
			break
		}
	}
	switch {
	case other == nil:
		return nil, codeForm{}, errVaultWrong
	case wrong:
		return nil, codeForm{}, countedTry{other}
	}
	return nil, codeForm{}, other
}

// by is the word of the audit journal (vaults.codeBy).
func (m codeMode) by() string {
	switch m {
	case modePIN:
		return "pin"
	case modeKey:
		return "key"
	}
	return "code"
}

// tryForm tries code in mode; stop tells that no other form is to be tried,
// the vault not answering whether the secret is right, or the TPM waiting.
// alone: the only form there is, keys that open nothing are then said, not
// expected as those of a change. With v.mu held.
func (v *vaults) tryForm(ctx context.Context, person, code string, mode codeMode, alone bool, use func([]byte) error) (secret []byte, at int, stop bool, err error) {
	var given []keySecret
	switch mode {
	case modeLong:
		given = []keySecret{{secret: []byte(code)}}
	case modePIN:
		keys, err := v.pins.Keys(person, code)
		v.tpmWaiting = errors.Is(err, errVaultTPMWait)
		if err != nil {
			return nil, 0, v.tpmWaiting, err
		}
		for _, k := range keys {
			given = append(given, keySecret(k))
		}
	case modeKey:
		if checkKeyPIN(code) != nil {
			return nil, 0, false, errVaultWrong
		}
		path, release, err := v.holdKey()
		if err != nil {
			return nil, 0, false, err
		}
		defer release()
		if given, err = v.keySecrets(ctx, path, person, code); err != nil {
			return nil, 0, false, err
		}
	}
	for i, s := range given {
		err := use(s.secret)
		if err == nil {
			for _, rest := range given[i+1:] {
				clear(rest.secret)
			}
			return s.secret, s.at, false, nil
		}
		clear(s.secret)
		if !errors.Is(err, errVaultWrong) {
			for _, rest := range given[i+1:] {
				clear(rest.secret)
			}
			return nil, 0, true, err
		}
	}
	switch {
	case !alone || mode == modeLong:
		return nil, 0, false, errVaultWrong
	case mode == modeKey:
		log.Printf("vault key: the values of %s open nothing", person)
		return nil, 0, false, errKeyOther
	case v.pins.Sealed(person) > len(given):
		// Another key of hers refused the PIN: that of a change her vault
		// did not take, or the one it replaced.
		return nil, 0, false, errVaultWrong
	}
	log.Printf("vault PIN: the keys of %s unsealed open nothing", person)
	return nil, 0, false, errVaultTPM
}

// verifying checks a secret on the open vault, for tryCode.
func (v *vaults) verifying(ctx context.Context) func([]byte) error {
	return func(secret []byte) error {
		return v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_VERIFY, Secret: secret})
	}
}

// settleForm ends a change left pending, once secret, in form, opened the
// vault: the header may still take the other code, in the spare slot, so
// secret is put in place of itself first, which leaves it alone there; then
// form alone is kept. Cut or refused, everything stays to be tried. With
// v.mu held.
func (v *vaults) settleForm(ctx context.Context, person string, secret []byte, form codeForm) error {
	if !v.unsettled(person) {
		return nil
	}
	r, err := v.call(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Uid: v.account(), Person: person, Secret: secret, NewSecret: secret})
	if err != nil || r.GetOutcome() != vaultv1.Outcome_OUTCOME_DONE {
		log.Printf("vault: the other code not removed: %v %v", err, r.GetOutcome())
		return errVaultFailed
	}
	return v.keepForm(person, form)
}

// keepForm keeps form alone, the header having nothing else: its key first,
// then the other file, each a step after which form is still tried.
func (v *vaults) keepForm(person string, form codeForm) error {
	pins := func() error { return v.pins.Forget(person) }
	keys := func() error { return v.keys.Forget(person) }
	steps := []func() error{pins, keys}
	switch {
	case form.mode == modePIN:
		steps[0] = func() error {
			return v.pins.update(person, func(e pinEntry) pinEntry { return e.only(form.at) })
		}
	case form.mode == modeKey:
		steps = []func() error{func() error {
			return v.keys.update(person, func(e keyEntry) keyEntry { return e.only(form.at) })
		}, pins}
	case v.pins.entry(person).Code:
		// The note goes last.
		steps = []func() error{keys, pins}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// noteCode notes, before the vault is given a long code, that one may open
// it; noted tells whether it was not already. Where nothing else is kept
// for person, a long code is tried anyway: the note only has the opening
// after a cut remove the other one from the header, and a file that cannot
// be written does not keep her from changing her code.
func (v *vaults) noteCode(person string) (noted bool, err error) {
	pin, key := v.pins.entry(person), v.keys.entry(person)
	switch {
	case pin.Code || key.Code:
		return false, nil
	case pin.zero() && !key.zero():
		return true, v.keys.update(person, func(e keyEntry) keyEntry { return e.withCode(true) })
	}
	err = v.pins.update(person, func(e pinEntry) pinEntry { return e.withCode(true) })
	if err != nil && pin.zero() {
		log.Printf("vault: change to a long code not noted: %v", err)
		return false, nil
	}
	return true, err
}

// unnoteCode takes the note back, the vault having refused the long code.
func (v *vaults) unnoteCode(person string) error {
	if v.pins.entry(person).Code {
		return v.pins.update(person, func(e pinEntry) pinEntry { return e.withCode(false) })
	}
	return v.keys.update(person, func(e keyEntry) keyEntry { return e.withCode(false) })
}

// refusedUnchanged tells an answer of the vault, or a refusal to ask it,
// that is certain to have changed nothing; anything else may have.
func refusedUnchanged(err error) bool {
	for _, certain := range []error{errVaultWrong, errVaultBusy, errVaultMissing, errVaultExists, errVaultNoRoom, errVaultAvailable, errTPMHeld} {
		if errors.Is(err, certain) {
			return true
		}
	}
	return false
}

// finishForm is the end of newSecret, the vault having answered err: form
// alone kept once it took it, drop taking back what was prepared once it
// certainly did not; otherwise both stay, the next opening keeping the one
// that opens.
func (v *vaults) finishForm(person string, form codeForm, drop func() error) func(error) {
	return func(err error) {
		var kept error
		switch {
		case err == nil:
			kept = v.keepForm(person, form)
		case refusedUnchanged(err):
			kept = drop()
		default:
			log.Printf("vault: change of the code of %s not confirmed, both kept: %v", person, err)
		}
		if kept != nil {
			log.Printf("vault: code of %s: %v", person, kept)
		}
	}
}

// changeCode replaces given, in form, by the new code secret in mode, in the
// open vault: a new key of the vault each time (ARCHITECTURE.md 6.3), except
// the code of the same security key, changed on the key from current. A
// change pending ends first, so that the former code is one. The try is
// counted by the caller. With v.mu held.
func (v *vaults) changeCode(ctx context.Context, person string, given []byte, form codeForm, current, secret string, mode codeMode) error {
	if err := v.settleForm(ctx, person, given, form); err != nil {
		return errVaultFailed
	}
	if form.mode == modeKey && mode == modeKey {
		return v.changeKeyPIN(ctx, person, current, secret)
	}
	next, finish, err := v.newSecret(ctx, secret, mode)
	if err != nil {
		return err
	}
	defer clear(next)
	err = v.send(ctx, &vaultv1.Request{Operation: vaultv1.Operation_OPERATION_CHANGE, Secret: given, NewSecret: next})
	finish(err)
	return err
}
