// Package vmtest supplies the opt-in kernel tests of the system VM workers.
// It is never linked into an agent or an image.
package vmtest

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func Run(t *testing.T, path string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", path, args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func IP(t *testing.T, args ...string) { t.Helper(); Run(t, "/usr/bin/ip", args...) }

func Namespace(t *testing.T, name string) {
	t.Helper()
	IP(t, "netns", "add", name)
	t.Cleanup(func() { _ = exec.Command("/usr/bin/ip", "netns", "delete", name).Run() })
	IP(t, "-n", name, "link", "set", "lo", "up")
}

// Peer starts the same static test binary inside the peer namespace and
// waits for its servers. No service or device of the computer is touched.
func Peer(t *testing.T, namespace, test string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	cmd := exec.CommandContext(ctx, "/usr/bin/ip", "netns", "exec", namespace, "/test", "-test.run=^"+test+"$", "-test.v")
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	ready := make(chan bool, 1)
	go func() {
		s := bufio.NewScanner(pipe)
		for s.Scan() {
			if s.Text() == "PEER READY" {
				ready <- true
				return
			}
		}
		ready <- false
	}()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("peer failed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("peer not ready")
	}
}

// DialIn creates a socket in a namespace, then returns to this thread's
// original namespace before releasing it to the Go runtime.
func DialIn(namespace, network, address string) (net.Conn, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := os.Open("/proc/self/task/" + strconv.Itoa(unix.Gettid()) + "/ns/net")
	if err != nil {
		return nil, err
	}
	defer original.Close()
	target, err := os.Open("/run/netns/" + namespace)
	if err != nil {
		return nil, err
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return nil, err
	}
	conn, dialErr := net.DialTimeout(network, address, 2*time.Second)
	if err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); err != nil {
		panic("restore network namespace: " + err.Error())
	}
	return conn, dialErr
}

func CheckWorker(t *testing.T, pid int) {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	if fields["Uid"] != "64001 64001 64001 64001" || fields["CapEff"] != "0000000000000000" || fields["CapPrm"] != "0000000000000000" || fields["NoNewPrivs"] != "1" || fields["Seccomp"] != "2" {
		t.Fatalf("worker privileges: %s", b)
	}
	t.Logf("worker PID %d: RSS %s, threads %s, capabilities 0, no_new_privs 1, seccomp 2", pid, fields["VmRSS"], fields["Threads"])
}
