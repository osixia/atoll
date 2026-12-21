package netvm

import (
	"log"
	"slices"

	netvmv1 "github.com/osixia/atoll/agent/internal/netvmproto/v1"
	"github.com/osixia/atoll/agent/internal/personaldir"
	"github.com/osixia/atoll/contracts/strict"
	"google.golang.org/protobuf/proto"
)

// The configuration of the network VM has two parts (ARCHITECTURE.md 2.1):
// at the computer, as technical state, what osixia-atoll-agent keeps of the policy
// applied; in the space of the person, every Wi-Fi network, those their
// policy gives (Connection.organization) as those they joined and the
// proposed ones they took, the radio on or off, the cables turned off, and
// what each card does instead of the automatic (an address, the account of
// an enterprise network). Each person has their own: opening the space of
// one never takes the networks of another. Without a space of the person,
// no Wi-Fi network, the radio on, every cable on.

// personalFile is the part of the person, in their space.
const personalFile = "wifi.pb"

// splitConfig gives the part of the computer and that of the person of c.
func splitConfig(c *netvmv1.Config) (computer, person *netvmv1.Config) {
	computer = proto.Clone(c).(*netvmv1.Config)
	person = &netvmv1.Config{Proposed: c.Proposed, WifiEnabled: c.WifiEnabled, EthernetDisabled: c.EthernetDisabled, Wired: c.Wired}
	computer.Connections, computer.Proposed = nil, nil
	computer.WifiEnabled, computer.EthernetDisabled, computer.Wired = true, nil, nil
	person.Connections = c.Connections
	return computer, person
}

// mergeConfig puts the part of the person, nil for none, over that of the
// computer.
func mergeConfig(computer, person *netvmv1.Config) *netvmv1.Config {
	c := proto.Clone(computer).(*netvmv1.Config)
	c.Connections, c.Proposed = nil, nil
	c.WifiEnabled, c.EthernetDisabled, c.Wired = true, nil, nil
	if person == nil {
		return c
	}
	for _, n := range person.Connections {
		c.Connections = append(c.Connections, proto.Clone(n).(*netvmv1.Connection))
	}
	c.Proposed = slices.Clone(person.Proposed)
	c.WifiEnabled = person.WifiEnabled
	c.EthernetDisabled = slices.Clone(person.EthernetDisabled)
	for _, w := range person.Wired {
		c.Wired = append(c.Wired, proto.Clone(w).(*netvmv1.Wired))
	}
	return c
}

// store keeps c: the part of the computer in the store, that of the person
// in their space; none open, theirs is not kept. The caller holds m.mu.
func (m *Manager) store(c *netvmv1.Config) error {
	computer, person := splitConfig(c)
	if m.personal != nil {
		b, err := proto.Marshal(person)
		if err != nil {
			return err
		}
		if err := m.personal.Write(personalFile, b); err != nil {
			return err
		}
	}
	return writeStore(m.Config.Store, computer)
}

// openPersonal gives the space of the person at the start, none: it comes
// when it opens (Reload); the tests give one beside the store.
var openPersonal = func(string) personaldir.Files { return nil }

// readPersonal reads the part of the person in files, nil when none or not
// valid.
func readPersonal(files personaldir.Files) *netvmv1.Config {
	b, err := files.Read(personalFile, maxStore)
	if err != nil {
		return nil
	}
	person := &netvmv1.Config{}
	if err := strict.Unmarshal(b, person); err != nil {
		log.Printf("netvm: Wi-Fi of the person not read: %v", err)
		return nil
	}
	// Those of the policy are kept with the person too; what the policy no
	// longer gives goes when it is applied (organize).
	return person
}

// Reload takes the Wi-Fi networks of the person from the space now open, or
// none (Closed), beside those of the computer, and gives them to the VM. A
// part that does not read, or is not valid, is left out.
func (m *Manager) Reload(files personaldir.Files) error {
	var person *netvmv1.Config
	if files != nil {
		person = readPersonal(files)
	}
	if _, closed := files.(personaldir.Closed); closed {
		files = nil
	}
	m.mu.Lock()
	m.load()
	m.personal = files
	m.mu.Unlock()
	edit := func(c *netvmv1.Config) error {
		computer, _ := splitConfig(c)
		merged := mergeConfig(computer, person)
		proto.Reset(c)
		proto.Merge(c, merged)
		if err := ValidateConfig(c); err != nil {
			return err
		}
		clear(m.trying)
		if files != nil {
			organize(c, m.rules())
		}
		return nil
	}
	if err := m.change(edit); err != nil {
		log.Printf("netvm: Wi-Fi of the person left out: %v", err)
		person = nil
		return m.change(edit)
	}
	return nil
}

// keepPersonal applies edit to the part of the person in files, while the
// computer holds the cards (KeepWiFi, KeepEthernet); none yet, the radio on,
// every cable on.
func keepPersonal(files personaldir.Files, edit func(c *netvmv1.Config)) error {
	if files == nil {
		return personaldir.ErrClosed
	}
	keepMu.Lock()
	defer keepMu.Unlock()
	c := readPersonal(files)
	if c == nil {
		c = &netvmv1.Config{WifiEnabled: true}
	}
	before := proto.Clone(c)
	edit(c)
	if proto.Equal(before, c) {
		return nil
	}
	b, err := proto.Marshal(c)
	if err != nil {
		return err
	}
	return files.Write(personalFile, b)
}
