package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/osixia/atoll/agent/internal/sysvm"
	"github.com/osixia/atoll/contracts/agentipc"
	"github.com/osixia/atoll/contracts/policy"
)

// The memory budget of the islets (ARCHITECTURE.md 11.1.1): before an
// islet starts from off, an islet in standby resumes or the page of
// connection opens, osixia-atoll-agent checks that the memory of the computer,
// less the reserve of the computer, the memory the system VMs really use
// and that given to the islets running or paused, still holds what it
// asks. The check and the start are one step under mu: two starts never
// both count the same free memory.

const (
	errMemoryIslet  = "Il manque de la mémoire pour l’ouvrir : fermez un autre îlot, puis réessayez."
	errMemoryPortal = "Il manque de la mémoire pour ouvrir la page de connexion : fermez un autre îlot, puis réessayez."
)

// memoryBudget is shared by the islets and the portal.
type memoryBudget struct {
	mu sync.Mutex
	// standby gives the domains of the islets in standby: paused, their
	// memory sent to the swap; they do not count.
	standby func() map[string]bool
	// read gives the domains running or paused, and the memory of this
	// computer; readMemory when nil, moved by tests.
	read func(context.Context) ([]domainMemory, int, error)
}

// reserveMiB is the memory kept for the computer, never given to the
// islets (policy.Computer.MemoryReserveGiB); main reads it in the
// configuration of the computer.
var reserveMiB = func() int { return policy.DefaultMemoryReserve * 1024 }

// domainMemory is a domain running or paused, as libvirt gives it.
type domainMemory struct {
	name string
	// givenKiB is the memory given to it, rssKiB that its QEMU holds.
	givenKiB, rssKiB uint64
}

var isletDomainName = regexp.MustCompile(`^osixia-atoll-islet-[1-9][0-9]{0,2}$`)

// counted gives the memory, in MiB, the domains already take: that given
// to an islet, but for one in standby; that really used by any other, as a
// system VM, the portal included, or a domain foreign to Osixia Atoll. self,
// the domain asking, does not count.
func counted(domains []domainMemory, standby map[string]bool, self string) int {
	var kib uint64
	for _, d := range domains {
		switch {
		case d.name == self:
		case isletDomainName.MatchString(d.name):
			if !standby[d.name] {
				kib += d.givenKiB
			}
		case d.rssKiB > 0:
			kib += d.rssKiB
		default:
			kib += d.givenKiB
		}
	}
	return int(kib >> 10)
}

// fits tells whether demandMiB still holds in the memory of the computer.
func fits(totalMiB, reserveMiB, usedMiB, demandMiB int) bool {
	return demandMiB <= totalMiB-reserveMiB-usedMiB
}

// admit checks that demandMiB holds for self; on success the caller starts
// it, then calls release. refusal is the sentence of a refusal. A state that
// cannot be read refuses: a start that could exhaust the memory of the
// computer is worse than one to try again.
func (b *memoryBudget) admit(ctx context.Context, self string, demandMiB int, refusal string) (release func(), err error) {
	b.mu.Lock()
	read := b.read
	if read == nil {
		read = readMemory
	}
	domains, totalMiB, err := read(ctx)
	if err != nil {
		b.mu.Unlock()
		log.Printf("memory budget: %s: %v", self, err)
		return nil, errors.New(refusal)
	}
	var standby map[string]bool
	if b.standby != nil {
		standby = b.standby()
	}
	reserve := reserveMiB()
	used := counted(domains, standby, self)
	if !fits(totalMiB, reserve, used, demandMiB) {
		b.mu.Unlock()
		log.Printf("memory budget: %s refused: %d MiB asked, %d MiB of %d MiB taken, %d MiB kept", self, demandMiB, used, totalMiB, reserve)
		return nil, errors.New(refusal)
	}
	return b.mu.Unlock, nil
}

// readMemory reads, in one call to libvirt, the domains running or paused,
// and the memory of this computer.
func readMemory(ctx context.Context) ([]domainMemory, int, error) {
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil {
		return nil, 0, err
	}
	out, err := sysvm.Virsh(ctx, nil, "domstats", "--list-running", "--list-paused", "--balloon")
	if err != nil {
		return nil, 0, err
	}
	domains, err := parseDomainMemory(out)
	return domains, int(uint64(info.Totalram) * uint64(info.Unit) >> 20), err
}

// parseDomainMemory reads the output of virsh domstats --balloon, bounded
// and strict: a domain without the memory given to it is an error.
func parseDomainMemory(out []byte) ([]domainMemory, error) {
	if len(out) > 1<<20 {
		return nil, errors.New("domstats: output too long")
	}
	var domains []domainMemory
	given := false
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if name, ok := strings.CutPrefix(line, "Domain: "); ok {
			if len(domains) > 0 && !given {
				return nil, errors.New("domstats: domain without balloon.maximum")
			}
			name, ok = strings.CutPrefix(name, "'")
			if name, ok = strings.CutSuffix(name, "'"); !ok || name == "" || len(domains) >= 4096 {
				return nil, errors.New("domstats: invalid domain")
			}
			domains, given = append(domains, domainMemory{name: name}), false
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || len(domains) == 0 || (key != "balloon.maximum" && key != "balloon.rss") {
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil || n > 1<<40 {
			return nil, errors.New("domstats: invalid " + key)
		}
		d := &domains[len(domains)-1]
		if key == "balloon.maximum" {
			d.givenKiB, given = n, true
		} else {
			d.rssKiB = n
		}
	}
	if len(domains) > 0 && !given {
		return nil, errors.New("domstats: domain without balloon.maximum")
	}
	return domains, scanner.Err()
}

// admitIslet checks the budget for the islet id before command, start or
// resume: it asks the memory of its definition, that it will have once
// started, or has, paused.
func (m *managedIslets) admitIslet(ctx context.Context, id string, d *managedIslet, command string) (func(), error) {
	args := []string{"dumpxml", d.uuid}
	if command == "start" {
		args = append(args, "--inactive")
	}
	raw, err := sysvm.Virsh(ctx, nil, args...)
	var def managedDefinition
	if err == nil {
		err = xml.Unmarshal(raw, &def)
	}
	if err == nil && def.memoryMiB() == 0 {
		err = errors.New("no memory in the definition")
	}
	if err != nil {
		log.Printf("memory budget: islet %s: %v", id, err)
		return nil, errors.New(errMemoryIslet)
	}
	return m.budget.admit(ctx, agentipc.EnvironmentDomain(id), int(def.memoryMiB()), errMemoryIslet)
}
