// Package personal locates what the interface keeps of the person of its
// session (ARCHITECTURE.md 2.1): their directory, made by osixia-atoll-agent and
// reserved to their account, and their space: in their vault, an image
// LUKS2 of their own that osixia-atoll-agent opens with their secret (ARCHITECTURE.md
// 6.0.1). Only standalone development uses a directory without an agent.
package personal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"

	"github.com/osixia/atoll/contracts/agentipc"
)

// root is agentipc.People, spaces agentipc.Spaces; tests move them
// (Redirect).
var (
	root   = agentipc.People
	spaces = agentipc.Spaces
)

// person is the person open, as osixia-atoll-agent names them (Response.person),
// set once at the start (Open); without agent, the space keeps its former
// name.
var person atomic.Pointer[string]

// noAgent names the space in clear without osixia-atoll-agent, in development.
const noAgent = "space"

// Dir is the directory of the session account, that of its person alone
// (ARCHITECTURE.md 2.1): what serves before a space opens.
func Dir() string { return filepath.Join(root, strconv.Itoa(os.Getuid())) }

// Person is the person open, noAgent without osixia-atoll-agent.
func Person() string {
	if p := person.Load(); p != nil && *p != "" {
		return *p
	}
	return noAgent
}

// Choices keeps what the person did at their first start: osixia-atoll-agent for
// each person (ACTION_SET_START_CHOICE), with them, which the start window
// of our ISO, under its own account, reads too; nil, a file of the account,
// without agent.
type Choices interface {
	Load() Choice
	Save(Choice) error
}

var choices atomic.Pointer[Choices]

// Open sets the person open and where their choice is kept, once, before
// anything reads them.
func Open(id string, kept Choices) {
	person.Store(&id)
	if kept != nil {
		choices.Store(&kept)
	}
}

// Space is the space of the person: their islets and their choices.
func Space() string {
	if person.Load() != nil {
		return VaultSpace()
	}
	return filepath.Join(Dir(), noAgent)
}

// VaultSpace is where the vault opens, a directory of root while closed.
func VaultSpace() string { return filepath.Join(spaces, Person()) }

// settled tells that the space of the person is known and open, for the
// rest of the session (Settle): their own choices can be read and kept.
var settled atomic.Bool

// The person and where their space is, handed to the windows the interface
// starts (bars, veils), which never ask osixia-atoll-agent: the same account, so no
// trust is given by them, only the path of what it already reads.
const (
	envPerson = "OSIXIA_ATOLL_PERSON"
	envSpace  = "OSIXIA_ATOLL_SPACE"
)

// Settle makes the open space available to the following windows.
func Settle() {
	settled.Store(true)
	where := "clear"
	if person.Load() != nil {
		where = "vault"
	}
	_ = os.Setenv(envPerson, Person())
	_ = os.Setenv(envSpace, where)
}

// Settled tells whether the space of the person is open: before, only what
// serves the computer is read (Dir).
func Settled() bool { return settled.Load() }

// Inherit takes the space the interface handed to a window it started
// (Settle); none, or a malformed one, leaves the space unknown. Started
// while the computer is locked, the window reads nothing of it until the
// state of the bars opens it again (SetAside).
func Inherit() {
	if os.Getenv(envAside) != "" {
		SetAside(true)
	}
	id, where := os.Getenv(envPerson), os.Getenv(envSpace)
	if where == "vault" && validPerson(id) {
		person.Store(&id)
	} else if where != "clear" || id != noAgent {
		return
	}
	settled.Store(true)
}

// validPerson accepts the names of osixia-atoll-agent ([a-z0-9]{1,32}), the one
// without agent included: never a path.
func validPerson(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// Choice records whether the person saw the welcome.
type Choice struct {
	Welcomed bool `json:"welcomed,omitempty"`
}

func choicePath() string { return filepath.Join(Dir(), "start.json") }

// LoadChoice reads the choice; none, or unreadable, is the zero one.
func LoadChoice() Choice {
	if kept := choices.Load(); kept != nil {
		return (*kept).Load()
	}
	var c Choice
	b, err := os.ReadFile(choicePath())
	if err == nil && len(b) < 1024 {
		_ = json.Unmarshal(b, &c)
	}
	return c
}

// SaveChoice keeps the choice.
func SaveChoice(c Choice) error {
	if kept := choices.Load(); kept != nil {
		return (*kept).Save(c)
	}
	b, _ := json.Marshal(c)
	partial := choicePath() + ".new"
	if err := os.WriteFile(partial, b, 0o600); err != nil {
		return err
	}
	return os.Rename(partial, choicePath())
}

// Redirect puts the directories of the people under dir, for a test, and
// returns what puts them back.
func Redirect(dir string) (restore func()) {
	previousRoot, previousSpaces, previousPerson, previousChoices := root, spaces, person.Load(), choices.Load()
	previousSettled := settled.Load()
	root, spaces = dir, filepath.Join(dir, "spaces")
	person.Store(nil)
	choices.Store(nil)

	settled.Store(false)
	return func() {
		root, spaces = previousRoot, previousSpaces
		person.Store(previousPerson)
		choices.Store(previousChoices)

		settled.Store(previousSettled)
	}
}
