package main

import (
	"errors"
	"maps"
	"slices"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// errImposedSending refuses rules that would open what the policy imposes
// closed.
var errImposedSending = errors.New("Ce réglage est imposé sur cet ordinateur : il ne peut être que durci.")

func toSending(r *agentv1.FileSending) policy.Sending {
	return policy.Sending{Enabled: r.GetEnabled(), NoSend: slices.Clone(r.GetNoSend()), NoReceive: slices.Clone(r.GetNoReceive()), OpenURLs: slices.Clone(r.GetOpenUrls()), MakeSafe: slices.Clone(r.GetMakeSafe())}
}

func fromSending(s policy.Sending) *agentv1.FileSending {
	return sortedRules(&agentv1.FileSending{Enabled: s.Enabled, NoSend: slices.Clone(s.NoSend), NoReceive: slices.Clone(s.NoReceive), OpenUrls: slices.Clone(s.OpenURLs), MakeSafe: slices.Clone(s.MakeSafe)})
}

// sortedRules sorts the lists of r, without repetition, in place.
func sortedRules(r *agentv1.FileSending) *agentv1.FileSending {
	for _, list := range []*[]string{&r.NoSend, &r.NoReceive, &r.OpenUrls, &r.MakeSafe} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return r
}

// givenRules is what the policy gives a kind of sends (ARCHITECTURE.md 8
// and 11.7): floor, what it imposes, the rule for the whole computer and
// the shares of the islets, which the person only hardens; global, the
// rule for the whole computer, imposed or proposed, which stands for the
// rules of the person until she chooses; proposed, the shares of the
// islets it proposes, written over those rules until she chooses.
type givenRules struct {
	floor    *policy.Sending
	global   *policy.Sending
	proposed map[string]policy.IsletSending
	// imposesGlobal: global is imposed.
	imposesGlobal bool
}

// givenSending puts together what the policy p gives the sends of files,
// or of copied text: its rule for the whole computer, whether they are
// open and how large, and for each islet of ids, by isletOf, whether it
// sends, receives and opens links. An islet the policy names nowhere is
// left as the rules of the person have it.
func givenSending(p policy.Policy, text bool, ids []string, isletOf func(id string) policy.Islet) givenRules {
	n := p.Normalized()
	global := n.FileSending
	if text {
		global = n.ClipboardSending
	}
	var g givenRules
	floor := func() *policy.Sending {
		if g.floor == nil {
			// A floor lets links open everywhere unless an islet closes
			// them: the rule for the whole computer names no islet.
			g.floor = &policy.Sending{Enabled: true, OpenURLs: slices.Clone(ids)}
		}
		return g.floor
	}
	if global != nil {
		g.global = &policy.Sending{Enabled: global.Value.Enabled, MaxBytes: global.Value.MaxBytes}
		if global.Imposed {
			g.imposesGlobal = true
			f := floor()
			f.Enabled, f.MaxBytes = global.Value.Enabled, global.Value.MaxBytes
		}
	}
	for _, id := range ids {
		if isletOf == nil {
			break
		}
		i := isletOf(id)
		share := i.FileSending
		if text {
			share = i.ClipboardSending
		}
		switch {
		case share == nil:
		case share.Imposed:
			applyShare(floor(), id, share.Value, text, true)
		default:
			if g.proposed == nil {
				g.proposed = map[string]policy.IsletSending{}
			}
			g.proposed[id] = share.Value
		}
	}
	return g
}

// applyShare writes the share of the islet id in rule s: in a floor, only
// what it closes, or the files it makes safe; otherwise, what it closes or
// opens.
func applyShare(s *policy.Sending, id string, share policy.IsletSending, text, floor bool) {
	set := func(list *[]string, in bool) {
		*list = slices.DeleteFunc(*list, func(e string) bool { return e == id })
		if in {
			*list = append(*list, id)
		}
	}
	if !share.Send || !floor {
		set(&s.NoSend, !share.Send)
	}
	if !share.Receive || !floor {
		set(&s.NoReceive, !share.Receive)
	}
	if text && (!share.OpenURLs || !floor) {
		set(&s.OpenURLs, share.OpenURLs)
	}
	if !text && (share.MakeSafe || !floor) {
		set(&s.MakeSafe, share.MakeSafe)
	}
}

// boundRules are the rules that apply: those of the person, which chosen
// tells whether she chose; until she chooses, the rule the policy gives the
// whole computer and the shares it proposes to islets over them; hardened
// by what it imposes. While she did not choose whether the sends are open
// (EnabledUnchosen), the policy says it, closed without.
func boundRules(person *agentv1.FileSending, chosen bool, g givenRules) *agentv1.FileSending {
	base := toSending(person)
	if person.GetEnabledUnchosen() {
		base.Enabled = g.global != nil && g.global.Enabled
	}
	if !chosen {
		if g.global != nil {
			base.Enabled, base.MaxBytes = g.global.Enabled, g.global.MaxBytes
		}
		for _, id := range slices.Sorted(maps.Keys(g.proposed)) {
			applyShare(&base, id, g.proposed[id], true, false)
		}
	}
	if g.floor != nil {
		base = g.floor.Harden(base)
	}
	return fromSending(base)
}

// loosensRules tells whether next would open what the policy imposes
// closed: hardened by it, next would change.
func loosensRules(next *agentv1.FileSending, g givenRules) bool {
	if g.floor == nil {
		return false
	}
	mine := toSending(next)
	return !proto.Equal(fromSending(g.floor.Harden(mine)), fromSending(mine))
}

// chooseRules gives the rules of the person to keep once she asks for next,
// made from the rules that apply (boundRules), the only ones shown: only what
// next changes there is a choice of hers. What the policy imposes stays out
// of her rules, and what she chose under it stays in them, to come back once
// it is lifted (ARCHITECTURE.md 8.5). next may not open what is imposed
// closed. Her first choice keeps what the policy proposed until then.
func chooseRules(person *agentv1.FileSending, chosen bool, g givenRules, next *agentv1.FileSending) (*agentv1.FileSending, error) {
	if loosensRules(next, g) {
		return nil, errImposedSending
	}
	shown := boundRules(person, chosen, g)
	unchosen := person.GetEnabledUnchosen()
	if !chosen {
		// The rules that would apply without the floor: imposed, whether the
		// sends are open is not a proposal either.
		proposed := givenRules{proposed: g.proposed}
		if unchosen = g.imposesGlobal; !unchosen {
			proposed.global = g.global
		}
		person = boundRules(person, false, proposed)
	}
	mine := toSending(person)
	if next.GetEnabled() != shown.GetEnabled() {
		mine.Enabled, unchosen = next.GetEnabled(), false
	}
	for _, l := range []struct {
		mine        *[]string
		shown, next []string
	}{
		{&mine.NoSend, shown.GetNoSend(), next.GetNoSend()},
		{&mine.NoReceive, shown.GetNoReceive(), next.GetNoReceive()},
		{&mine.OpenURLs, shown.GetOpenUrls(), next.GetOpenUrls()},
		{&mine.MakeSafe, shown.GetMakeSafe(), next.GetMakeSafe()},
	} {
		*l.mine = slices.DeleteFunc(*l.mine, func(id string) bool {
			return slices.Contains(l.shown, id) && !slices.Contains(l.next, id)
		})
		for _, id := range l.next {
			if !slices.Contains(l.shown, id) {
				*l.mine = append(*l.mine, id)
			}
		}
	}
	kept := fromSending(mine)
	if unchosen {
		kept.Enabled, kept.EnabledUnchosen = false, true
	}
	return kept, nil
}

// appliedPolicy is the policy that applies, empty without one.
func appliedPolicy(applied func() policy.Policy) policy.Policy {
	if applied == nil {
		return policy.Policy{}
	}
	return applied()
}
