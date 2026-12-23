package main

import (
	"bufio"
	"context"
	"log"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const managedOOMPrefix = "oom-kill:constraint=CONSTRAINT_MEMCG,"

var managedOOMScope = regexp.MustCompile(`^/machine\.slice/machine-qemu\\x2d[0-9]{1,10}\\x2dosixia\\x2datoll\\x2d(islet\\x2d[a-z0-9]{8})\.scope$`)

// The kernel names both the cgroup whose limit was reached and the victim's
// cgroup. Require the same islet scope for both, excluding host-wide OOM kills.
func managedOOM(line string) (string, uint32, bool) {
	if !strings.HasPrefix(line, managedOOMPrefix) {
		return "", 0, false
	}
	var limit, task, uid string
	for field := range strings.SplitSeq(line, ",") {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "oom_memcg":
			limit = value
		case "task_memcg":
			task = value
		case "uid":
			uid = value
		}
	}
	scope, _, _ := strings.Cut(limit, ".scope/")
	if scope != limit {
		scope += ".scope"
	}
	if task != limit && !strings.HasPrefix(task, limit+"/") {
		return "", 0, false
	}
	match := managedOOMScope.FindStringSubmatch(scope)
	n, err := strconv.ParseUint(uid, 10, 32)
	if match == nil || err != nil || n == 0 {
		return "", 0, false
	}
	return strings.ReplaceAll(match[1], `\x2d`, "-"), uint32(n), true
}

// One kernel journal subscription serves every managed islet without
// polling, and refused, not nil on an authenticated disk alone, called at
// each sector the kernel refuses (authenticated_disk.go).
func (m *managedIslets) watchMemoryKills(ctx context.Context, person func() string, changed, refused func()) {
	for ctx.Err() == nil {
		if err := m.followMemoryKills(ctx, person, changed, refused); ctx.Err() == nil {
			log.Printf("managed islets: kernel memory events unavailable: %v", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Minute):
		}
	}
}

func (m *managedIslets) followMemoryKills(ctx context.Context, person func() string, changed, refused func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	grep := "^" + managedOOMPrefix
	if refused != nil {
		grep += "|" + diskRefused
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", "-k", "-b", "-f", "-n", "0", "-o", "cat",
		"--no-pager", "--grep="+grep, "SYSLOG_FACILITY=0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Those before it follows: at the start, or while it was down.
	if refused != nil && diskRefusedBefore(ctx) {
		refused()
	}
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 0, 512), 4096)
	for scanner.Scan() {
		if refused != nil && strings.Contains(scanner.Text(), diskRefused) {
			refused()
			continue
		}
		id, uid, ok := managedOOM(scanner.Text())
		if !ok {
			continue
		}
		if m.recordMemoryKill(person(), id, uid) {
			changed()
		}
	}
	cancel()
	if err := scanner.Err(); err != nil {
		_ = cmd.Wait()
		return err
	}
	return cmd.Wait()
}

// Libvirt can truncate the machine scope name. The dedicated QEMU UID
// disambiguates an abbreviated domain name.
func (m *managedIslets) recordMemoryKill(owner, scopeID string, uid uint32) bool {
	if owner == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, d := range m.domains {
		if d.owner == owner && d.display != nil && d.display.hypervisorUID == uid && strings.HasPrefix(id, scopeID) {
			d.memoryKills.Add(1)
			return true
		}
	}
	return false
}

func (m *managedIslets) memoryKills(owner string) map[string]uint64 {
	if owner == "" {
		return nil
	}
	var kills map[string]uint64
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, d := range m.domains {
		if count := d.memoryKills.Load(); d.owner == owner && count != 0 {
			if kills == nil {
				kills = make(map[string]uint64)
			}
			kills[id] = count
		}
	}
	return kills
}
