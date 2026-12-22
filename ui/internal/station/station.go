// Package station locks, turns off or restarts the host (ARCHITECTURE.md
// 11.1.2 and 11.1.3): turning off and restarting by logind, the lock by
// osixia-atoll-agent.
package station

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

// Lock phases: the station is in use, paused while its lid is closed,
// locked until the code of unlocking, or turning off at the end of the
// lock.
const (
	PhaseNone   = ""
	PhasePaused = "paused"
	PhaseLocked = "locked"
	PhaseOff    = "off"
)

// Lock is the lock started from the interface, as when the lid closes
// (ARCHITECTURE.md 11.1.3): guest sessions locked, VMs paused, then, without
// a resume before Deadline (Unix milliseconds), the VMs are saved and the
// station turned off.
type Lock struct {
	Phase        string `json:"phase"`
	Deadline     int64  `json:"deadline"`
	GraceMinutes int    `json:"graceMinutes"`
	// OffMinutes is how long the next lock lasts before the computer turns
	// off as it applies now, 0 when it is not known (ARCHITECTURE.md
	// 11.1.3).
	OffMinutes int `json:"offMinutes"`
	// SetAside tells, paused or locked, the space of the person set aside
	// for the lock by osixia-atoll-agent; false while a work ends, the vault left
	// open meanwhile (ARCHITECTURE.md 11.1.3).
	SetAside bool `json:"setAside"`
	// IdleMinutes is how long without a key nor a click before the computer
	// locks as it applies now, 0 when it is not known. StayAwakeUntil is
	// the end of « Rester allumé », Unix milliseconds, 0 when not;
	// StayAwakeMinutes, the longest it lasts now, 0 forbidden.
	IdleMinutes      int   `json:"idleMinutes"`
	StayAwakeUntil   int64 `json:"stayAwakeUntil"`
	StayAwakeMinutes int   `json:"stayAwakeMinutes"`
	// Delays are the delays of the lock of the person, usual and for a
	// public place, with their choices, in the order of the page Protection;
	// Public tells those of a public place apply now, PublicChosen by the
	// person, PublicForced by their policy (ARCHITECTURE.md 11.1.3).
	Delays       []LockDelay `json:"delays"`
	Public       bool        `json:"public"`
	PublicChosen bool        `json:"publicChosen"`
	PublicForced bool        `json:"publicForced"`
	// PublicPolicy is when the policy of the person puts her in a public
	// place (policy.PublicPlaces), for the administrator mode.
	PublicMode      string `json:"publicMode"`
	PublicAutomatic bool   `json:"publicAutomatic"`
	PublicImposed   bool   `json:"publicImposed"`
	PublicPolicy    string `json:"publicPolicy"`
	// HasLid: the computer has a lid, found by osixia-atoll-agent; the delay of the
	// lid closed is only shown then.
	HasLid bool `json:"hasLid"`
}

// LockDelay is a delay of the lock, usual and for a public place, each
// with the longest the policy lets the person choose when limited, and the
// minutes offered.
type LockDelay struct {
	// Policy values before the personal choice, for the administrator.
	PolicyMinutes       int    `json:"policyMinutes"`
	PublicPolicyMinutes int    `json:"publicPolicyMinutes"`
	Name                string `json:"name"`
	Minutes             int    `json:"minutes"`
	Most                int    `json:"most"`
	Limited             bool   `json:"limited"`
	PublicMinutes       int    `json:"publicMinutes"`
	PublicMost          int    `json:"publicMost"`
	PublicLimited       bool   `json:"publicLimited"`
	Choices             []int  `json:"choices"`
}

// Service is the host.
type Service interface {
	// Shutdown turns the station off, or restarts it.
	Shutdown(restart bool) error
	// Lock starts the lid-close sequence.
	Lock() error
	// Resume ends the lock before its deadline, as user activity or opening
	// the lid would.
	Resume() error
	LockState() Lock
}

// graceMinutes is the default grace before shutdown; the policy may change it.
const graceMinutes = 15

var errNoAgent = errors.New("Le verrouillage passe par l’agent de l’ordinateur, pas encore disponible dans le prototype.")

// Host turns the real station off or restarts it through logind. The lock
// needs the agent: its timer must not depend on the interface.
type Host struct{}

func (Host) Lock() error     { return errNoAgent }
func (Host) Resume() error   { return nil }
func (Host) LockState() Lock { return Lock{} }

const (
	logindName    = "org.freedesktop.login1"
	logindPath    = "/org/freedesktop/login1"
	logindManager = "org.freedesktop.login1.Manager"
)

func (Host) Shutdown(restart bool) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return errors.New("Extinction impossible : services système indisponibles.")
	}
	defer conn.Close()
	method := logindManager + ".PowerOff"
	if restart {
		method = logindManager + ".Reboot"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// interactive: polkit may ask for an authorisation, which the session
	// may refuse.
	if err := conn.Object(logindName, logindPath).CallWithContext(ctx, method, 0, true).Err; err != nil {
		return errors.New("L’extinction est refusée pour cette session.")
	}
	return nil
}

// HoldPowerKey takes the power key from logind for as long as the returned
// file stays open: logind no longer turns the computer off at once, and the
// key reaches labwc, which asks the window on the screen (osixia-atoll-ui
// --power-key), the interface or, outside the session, the start window or
// that of the installation (ARCHITECTURE.md 11.1.2, « Bouton
// d’alimentation »). One for the process, taken at its first call: the
// start window that goes on to the interface keeps it. The process gone,
// crashed or killed, the file closes and logind handles the key again.
func HoldPowerKey() (*os.File, error) {
	powerKey.Lock()
	defer powerKey.Unlock()
	if powerKey.file != nil {
		return powerKey.file, nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var fd dbus.UnixFD
	if err := conn.Object(logindName, logindPath).CallWithContext(ctx, logindManager+".Inhibit", 0, "handle-power-key", "Osixia Atoll", "L’interface demande quoi faire.", "block").Store(&fd); err != nil {
		return nil, err
	}
	powerKey.file = os.NewFile(uintptr(fd), "logind-power-key")
	return powerKey.file, nil
}

// powerKey is the hold of the process (HoldPowerKey).
var powerKey struct {
	sync.Mutex
	file *os.File
}
