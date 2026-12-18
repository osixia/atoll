package desktop

import (
	"errors"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/keyboard"
	"github.com/osixia/atoll/ui/internal/pointer"
)

// The keyboard, mouse and touchpad in the policy, option by option (contracts
// policy computer.go): each imposed or proposed on its own, with its lock in
// the page Clavier et souris; the interface applies what is due and leaves
// the rest to the person. Its key names it in the preferences (Chosen), in
// FixPolicySetting and in PolicyImposed.

// inputOption is an option of the settings S, keyboard or mouse.
type inputOption[S any] struct {
	key string
	// imposedIn tells whether the policy imposes it.
	imposedIn func(p policy.Policy) bool
	// apply puts in s its value of the policy, when it is due.
	apply func(a *App, p policy.Policy, s *S)
	// differs tells whether it differs between two settings.
	differs func(x, y S) bool
	// write gives it in the policy c the value of s.
	write func(c *policy.Policy, s S, imposed bool)
}

// option makes an inputOption of the policy setting field, read in S by get
// and set by put.
func option[S, T comparable](key string, field func(*policy.Policy) **policy.Setting[T], get func(S) T, put func(*S, T)) inputOption[S] {
	return inputOption[S]{key: key,
		imposedIn: func(p policy.Policy) bool { return policy.Imposed(*field(&p), p.Imposed) },
		apply: func(a *App, p policy.Policy, s *S) {
			if v, ok := due(a, *field(&p), key); ok {
				put(s, v)
			}
		},
		differs: func(x, y S) bool { return get(x) != get(y) },
		write: func(c *policy.Policy, s S, imposed bool) {
			*field(c) = &policy.Setting[T]{Value: get(s), Imposed: imposed}
		}}
}

var keyboardOptions = []inputOption[keyboard.Settings]{
	option("keyboardLayout", func(p *policy.Policy) **policy.Setting[string] { return &p.KeyboardLayout },
		func(k keyboard.Settings) string { return k.Layout }, func(k *keyboard.Settings, v string) { k.Layout = v }),
	option("keyboardRepeat", func(p *policy.Policy) **policy.Setting[policy.KeyboardRepeat] { return &p.KeyboardRepeat },
		func(k keyboard.Settings) policy.KeyboardRepeat {
			return policy.KeyboardRepeat{Repeat: k.Repeat, Delay: k.Delay, Rate: k.Rate}
		},
		func(k *keyboard.Settings, v policy.KeyboardRepeat) {
			k.Repeat, k.Delay, k.Rate = v.Repeat, v.Delay, v.Rate
		}),
}

var pointerOptions = []inputOption[pointer.Settings]{
	option("pointerLeftHanded", func(p *policy.Policy) **policy.Setting[bool] { return &p.PointerLeftHanded },
		func(m pointer.Settings) bool { return m.LeftHanded }, func(m *pointer.Settings, v bool) { m.LeftHanded = v }),
	option("pointerSpeed", func(p *policy.Policy) **policy.Setting[float64] { return &p.PointerSpeed },
		func(m pointer.Settings) float64 { return m.Speed }, func(m *pointer.Settings, v float64) { m.Speed = v }),
	option("naturalScroll", func(p *policy.Policy) **policy.Setting[bool] { return &p.NaturalScroll },
		func(m pointer.Settings) bool { return m.NaturalScroll }, func(m *pointer.Settings, v bool) { m.NaturalScroll = v }),
	option("pointerAcceleration", func(p *policy.Policy) **policy.Setting[bool] { return &p.PointerAcceleration },
		func(m pointer.Settings) bool { return m.Acceleration }, func(m *pointer.Settings, v bool) { m.Acceleration = v }),
	option("touchpadTapToClick", func(p *policy.Policy) **policy.Setting[bool] { return &p.TouchpadTapToClick },
		func(m pointer.Settings) bool { return m.TapToClick }, func(m *pointer.Settings, v bool) { m.TapToClick = v }),
	option("touchpadDisableWhileTyping", func(p *policy.Policy) **policy.Setting[bool] { return &p.TouchpadDisableWhileTyping },
		func(m pointer.Settings) bool { return m.DisableWhileTyping }, func(m *pointer.Settings, v bool) { m.DisableWhileTyping = v }),
	option("touchpadDisableWithMouse", func(p *policy.Policy) **policy.Setting[bool] { return &p.TouchpadDisableWithMouse },
		func(m pointer.Settings) bool { return m.DisableWithMouse }, func(m *pointer.Settings, v bool) { m.DisableWithMouse = v }),
}

// inputImposed tells, by key, the options the policy imposes.
func inputImposed(p policy.Policy) map[string]bool {
	r := map[string]bool{}
	for _, o := range keyboardOptions {
		r[o.key] = o.imposedIn(p)
	}
	for _, o := range pointerOptions {
		r[o.key] = o.imposedIn(p)
	}
	return r
}

// due applies to now the options the policy gives and are due, and tells
// whether something changed.
func dueOptions[S comparable](a *App, options []inputOption[S], now S) (S, bool) {
	want := now
	p := a.policy()
	for _, o := range options {
		o.apply(a, p, &want)
	}
	return want, want != now
}

// choose refuses settings that change an imposed option, else marks those
// they change the person's.
func chooseOptions[S any](p *API, options []inputOption[S], now, next S) error {
	applied := p.app.policy()
	for _, o := range options {
		if o.differs(now, next) && o.imposedIn(applied) {
			return errImposed
		}
	}
	for _, o := range options {
		if o.differs(now, next) {
			if err := p.app.Preferences.MarkChosen(o.key); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeChanged writes in the policy c the options next changes, imposed if
// they were.
func writeChanged[S any](c *policy.Policy, options []inputOption[S], now, next S) {
	for _, o := range options {
		if o.differs(now, next) {
			o.write(c, next, o.imposedIn(*c))
		}
	}
}

// SetKeyboard applies the layout and the repeat of the keyboard, the
// person's, unless the policy imposes them.
func (p *API) SetKeyboard(k keyboard.Settings) error {
	if p.app.Keyboard == nil {
		return errNoKeyboard
	}
	if err := chooseOptions(p, keyboardOptions, p.app.Keyboard.Current().Settings, k); err != nil {
		return err
	}
	return p.setKeyboard(k)
}

// SetPointer applies the settings of the mouse and touchpad.
func (p *API) SetPointer(m pointer.Settings) error {
	if p.app.Pointer == nil {
		return errNoPointer
	}
	if err := chooseOptions(p, pointerOptions, p.app.Pointer.Current().Settings, m); err != nil {
		return err
	}
	return p.setPointer(m)
}

// SetPolicyKeyboard, in the administrator mode, gives the keyboard these
// settings on this computer, and in its policy those it changes, as their
// default, imposed if they were.
func (p *API) SetPolicyKeyboard(k keyboard.Settings) error {
	if p.app.Keyboard == nil {
		return errNoKeyboard
	}
	now := p.app.Keyboard.Current().Settings
	if err := p.app.editPolicy(func(c *policy.Policy) error {
		writeChanged(c, keyboardOptions, now, k)
		return nil
	}); err != nil {
		return err
	}
	return p.setKeyboard(k)
}

// SetPolicyPointer, in the administrator mode, does so for the mouse and touchpad.
func (p *API) SetPolicyPointer(m pointer.Settings) error {
	if p.app.Pointer == nil {
		return errNoPointer
	}
	now := p.app.Pointer.Current().Settings
	if err := p.app.editPolicy(func(c *policy.Policy) error {
		writeChanged(c, pointerOptions, now, m)
		return nil
	}); err != nil {
		return err
	}
	return p.setPointer(m)
}

var (
	errNoKeyboard = errors.New("Le clavier ne se règle pas ici.")
	errNoPointer  = errors.New("La souris ne se règle pas ici.")
)

// fixInput imposes, or proposes only, the option key with its value now;
// false when key is not one of the keyboard or the mouse.
func (p *API) fixInput(key string, imposed bool) (bool, error) {
	for _, o := range keyboardOptions {
		if o.key == key {
			if p.app.Keyboard == nil {
				return true, errNoKeyboard
			}
			now := p.app.Keyboard.Current().Settings
			return true, p.app.editPolicy(func(c *policy.Policy) error { o.write(c, now, imposed); return nil })
		}
	}
	for _, o := range pointerOptions {
		if o.key == key {
			if p.app.Pointer == nil {
				return true, errNoPointer
			}
			now := p.app.Pointer.Current().Settings
			return true, p.app.editPolicy(func(c *policy.Policy) error { o.write(c, now, imposed); return nil })
		}
	}
	return false, nil
}
