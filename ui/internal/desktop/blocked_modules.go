package desktop

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/osixia/atoll/contracts/policy"
)

// BlockedModules are the kernel modules forbidden on this computer
// (ARCHITECTURE.md 10, « Modules Linux »), on our ISO only, where
// osixia-atoll-agent writes them for modprobe; and, read when the page asks, those
// still loaded until the computer restarts, those part of the kernel,
// which no rule blocks, and those Atoll needs, which osixia-atoll-agent
// never blocks.
type BlockedModules struct {
	Names  []string `json:"names"`
	Loaded []string `json:"loaded"`
	Inside []string `json:"inside"`
	Needed []string `json:"needed"`
}

// neededModulesPath is the list of the modules our ISO loads before it
// locks their loading, in the signed system (ARCHITECTURE.md 6.0.1).
const neededModulesPath = "/etc/modules-load.d/osixia-atoll-iso.conf"

func (a *App) blockedModules() *[]string {
	if !a.personsAddable() {
		return nil
	}
	names := slices.Clone(a.computer().Modules())
	if names == nil {
		names = []string{}
	}
	return &names
}

// BlockedModulesState reads which forbidden modules still escape their
// rule; only what the page shows, the rules being osixia-atoll-agent's.
func (p *API) BlockedModulesState() BlockedModules {
	state := BlockedModules{Names: []string{}, Loaded: []string{}, Inside: []string{}, Needed: []string{}}
	names := p.app.blockedModules()
	if names == nil {
		return state
	}
	state.Names = *names
	loaded := policy.LoadedModules(readBounded("/proc/modules"))
	release := strings.TrimSpace(string(readBounded("/proc/sys/kernel/osrelease")))
	inside := policy.BuiltinModules(readBounded(filepath.Join("/lib/modules", release, "modules.builtin")))
	needed := neededModules(readBounded(neededModulesPath))
	for _, name := range state.Names {
		switch key := policy.ModuleKey(name); {
		case needed[key]:
			state.Needed = append(state.Needed, name)
		case inside[key]:
			state.Inside = append(state.Inside, name)
		case loaded[key]:
			state.Loaded = append(state.Loaded, name)
		}
	}
	return state
}

// neededModules reads the names of the list of the modules Atoll needs,
// by ModuleKey; only to show them, osixia-atoll-agent reading it strictly.
func neededModules(list []byte) map[string]bool {
	needed := map[string]bool{}
	for line := range strings.Lines(string(list)) {
		if name := strings.TrimSpace(line); policy.ValidModuleName(name) {
			needed[policy.ModuleKey(name)] = true
		}
	}
	return needed
}

var errModuleName = errors.New("Un nom de module ne contient que des minuscules sans accent, des chiffres, « - » et « _ », 64 au plus.")

// readBounded reads at most 4 MiB of path, nothing when it fails.
func readBounded(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4<<20))
	return b
}

// AddBlockedModule, in the administrator mode, forbids a module; the
// kernel taking a dash for an underscore, the name is kept with
// underscores. osixia-atoll-agent checks the list again.
func (p *API) AddBlockedModule(name string) error {
	name = policy.ModuleKey(strings.ToLower(strings.TrimSpace(name)))
	if !policy.ValidModuleName(name) {
		return errModuleName
	}
	return p.app.editComputer(func(c *policy.Computer) error {
		names := c.Modules()
		if slices.ContainsFunc(names, func(n string) bool { return policy.ModuleKey(n) == name }) {
			return nil
		}
		c.BlockedModules = &policy.Setting[[]string]{Value: append(slices.Clip(names), name), Imposed: true}
		return nil
	})
}

// RemoveBlockedModule, in the administrator mode, lets a module load again.
func (p *API) RemoveBlockedModule(name string) error {
	return p.app.editComputer(func(c *policy.Computer) error {
		names := slices.DeleteFunc(slices.Clone(c.Modules()), func(n string) bool { return n == name })
		if len(names) == 0 {
			names = nil
		}
		c.BlockedModules = &policy.Setting[[]string]{Value: names, Imposed: true}
		return nil
	})
}
