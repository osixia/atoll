package main

import "testing"

func TestManagedOOM(t *testing.T) {
	scope := `/machine.slice/machine-qemu\x2d12\x2dosixia\x2datoll\x2dislet\x2d00000034.scope`
	for _, tc := range []struct {
		prefix, limit, task, uid string
		want                     bool
	}{
		{managedOOMPrefix, scope, scope + "/libvirt", "64134", true},
		{managedOOMPrefix, scope + "/libvirt", scope + "/libvirt", "64134", true},
		{managedOOMPrefix, "/machine.slice", scope, "64134", false},
		{managedOOMPrefix, scope, scope + "-elsewhere", "64134", false},
		{managedOOMPrefix, scope, scope, "0", false},
		{"oom-kill:constraint=CONSTRAINT_NONE,", scope, scope, "64134", false},
	} {
		line := tc.prefix + "oom_memcg=" + tc.limit + ",task_memcg=" + tc.task + ",task=qemu-system-x86,pid=123,uid=" + tc.uid
		id, uid, ok := managedOOM(line)
		if ok != tc.want || ok && (id != "islet-00000034" || uid != 64134) {
			t.Errorf("managedOOM(%q) = %q, %d, %t, want valid=%t", line, id, uid, ok, tc.want)
		}
	}
}
