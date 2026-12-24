package agentclient

import (
	"context"

	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// StationLock is the lock of the computer osixia-atoll-agent holds
// (ARCHITECTURE.md 11.1.3): Phase is "", "paused" (the lid closed, the
// islets paused, locked at LockedAt), "locked" (until the code, turned off
// at OffAt), or "off" (the islets closing, the computer turning off);
// times in Unix milliseconds. OffMinutes is how long the next lock lasts
// before it turns off, as it applies now. SpaceSetAside tells, paused or locked, the
// space of the person set aside for the lock; false while a work ends.
// Revision changes at each change of phase. VaultKeyCleared tells the key
// of the vault out of the memory until the code of unlocking; nothing
// shows it yet.
type StationLock struct {
	Phase           string
	LockedAt        int64
	OffAt           int64
	OffMinutes      int
	SpaceSetAside   bool
	Instance        uint64
	Revision        uint64
	VaultKeyCleared bool
	// IdleMinutes is how long without a key nor a click before the computer
	// locks, as it applies now; StayAwakeUntil the end of « Rester
	// allumé », Unix milliseconds, 0 when not; StayAwakeMinutes the longest
	// it lasts now, 0 forbidden.
	IdleMinutes      int
	StayAwakeUntil   int64
	StayAwakeMinutes int
	// Delays are the delays of the lock of the person, usual and for a
	// public place, within their policy (ARCHITECTURE.md 11.1.3); Public
	// tells the delays of a public place apply now, PublicChosen by the
	// person, PublicForced by their policy, which she cannot leave.
	Delays          []LockDelay
	Public          bool
	PublicChosen    bool
	PublicMode      string
	PublicAutomatic bool
	PublicForced    bool
	// HasLid: the computer has a lid, found by osixia-atoll-agent.
	// LidClosed: it is closed now, false while osixia-atoll-agent does not
	// answer: a lid opened meanwhile must not leave its screen dark.
	HasLid, LidClosed bool
}

// LockDelay is a delay of the lock (policy.LockDelay), in minutes, usual
// and for a public place, each with the longest the policy lets the person
// choose when limited.
type LockDelay struct {
	Name          string `json:"name"`
	Minutes       int    `json:"minutes"`
	Most          int    `json:"most"`
	Limited       bool   `json:"limited"`
	PublicMinutes int    `json:"publicMinutes"`
	PublicMost    int    `json:"publicMost"`
	PublicLimited bool   `json:"publicLimited"`
}

var lockPhases = map[agentv1.StationLock_Phase]string{
	agentv1.StationLock_PHASE_PAUSED: "paused",
	agentv1.StationLock_PHASE_LOCKED: "locked",
	agentv1.StationLock_PHASE_OFF:    "off",
}

// StationLock keeps the last confirmed state across a lost connection.
func (c *Client) StationLock() StationLock {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.stationLock
	if l == nil {
		return StationLock{}
	}
	lock := StationLock{Phase: lockPhases[l.Phase], LockedAt: l.LockedAt, OffAt: l.OffAt, OffMinutes: int(l.OffMinutes), SpaceSetAside: l.SpaceSetAside, Instance: c.lockInstance, Revision: l.Revision, VaultKeyCleared: l.VaultKeyCleared,
		IdleMinutes: int(l.IdleMinutes), StayAwakeUntil: l.StayAwakeUntil, StayAwakeMinutes: int(l.StayAwakeMinutes),
		PublicMode: l.PublicMode, PublicAutomatic: l.PublicAutomatic, Public: l.PublicPlace, PublicChosen: l.PublicChosen, PublicForced: l.PublicForced, HasLid: l.HasLid, LidClosed: l.LidClosed && c.state.Available}
	for _, d := range l.Delays {
		lock.Delays = append(lock.Delays, LockDelay{Name: d.Name, Minutes: int(d.Minutes), Most: int(d.Most), Limited: d.Limited,
			PublicMinutes: int(d.PublicMinutes), PublicMost: int(d.PublicMost), PublicLimited: d.PublicLimited})
	}
	return lock
}

// SetLockDelay keeps the minutes the person chooses for the delay of the
// lock name, usual or for a public place; osixia-atoll-agent checks them against
// the policy (ARCHITECTURE.md 11.1.3).
func (c *Client) SetLockDelay(ctx context.Context, name string, public bool, minutes int) error {
	if minutes < 0 {
		minutes = 0
	}
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_LOCK_DELAY, LockDelay: name, LockDelayPublic: public, LockDelayMinutes: uint32(minutes)})
}

// SetPublicPlace takes the person to a public place, or out of one;
// osixia-atoll-agent refuses to leave one her policy puts her in.
func (c *Client) SetPublicPlace(ctx context.Context, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_PUBLIC_PLACE, PublicPlace: on})
}

func (c *Client) SetPublicMode(ctx context.Context, mode string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SET_PUBLIC_MODE, Id: mode})
}

// StayAwake starts or ends « Rester allumé », whose end osixia-atoll-agent holds.
func (c *Client) StayAwake(ctx context.Context, on bool) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_STAY_AWAKE, StayAwake: on})
}

// LockIdle locks for the inactivity the interface sees; osixia-atoll-agent refuses
// it while the computer stays awake.
func (c *Client) LockIdle(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_LOCK, LockIdle: true})
}

// SpaceReleased tells osixia-atoll-agent that the interface let the space of the
// person go for the lock at revision: nothing more of it read or written
// until the unlock (ARCHITECTURE.md 11.1.3).
func (c *Client) SpaceReleased(ctx context.Context, revision uint64) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_SPACE_RELEASED, SpaceReleasedLock: revision})
}

// Lock locks the computer.
func (c *Client) Lock(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_LOCK})
}

// TurnOffLocked turns the computer off from the locked screen, without
// code: osixia-atoll-agent closes the islets itself, then turns off.
func (c *Client) TurnOffLocked(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_TURN_OFF_LOCKED})
}

// TurnOffUnanswered turns the computer off, the question of the power key
// left unanswered: osixia-atoll-agent closes the islets itself, then turns
// off.
func (c *Client) TurnOffUnanswered(ctx context.Context) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_TURN_OFF_UNANSWERED})
}

// Unlock ends the lock by the code of unlocking of the person, which
// osixia-atoll-agent checks and counts; never kept here.
func (c *Client) Unlock(ctx context.Context, code string) error {
	return c.call(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_UNLOCK, VaultSecret: code})
}

// Recover ends the lock by the recovery code of the person, or by the code
// of the administrator who keeps it, adminCode; the vault stays open, its
// code of unlocking replaced by secret (ARCHITECTURE.md 11.1.3). osixia-atoll-agent
// checks and counts them, never kept here; the new recovery code, given
// once, empty when the administrator recovers.
func (c *Client) Recover(ctx context.Context, recovery, adminCode, secret string, useKey bool) (string, error) {
	// The codes changed, the lock may have ended otherwise: the new code
	// comes with the error all the same.
	response, err := c.exchange(ctx, &agentv1.Request{Action: agentv1.Action_ACTION_RECOVER_VAULT, VaultRecovery: recovery, AdminCurrentCode: adminCode, VaultSecret: secret, VaultUseKey: useKey})
	return response.GetVaultRecoveryCode(), err
}
