package devsession

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/osixia/atoll/ui/internal/seqpacket"
)

func write(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition did not become true")
}

func fixture(t *testing.T) (Options, string) {
	t.Helper()
	repo := t.TempDir()
	// Unix socket paths must fit sockaddr_un even with a long test name.
	run, err := os.MkdirTemp("", "osixia-atoll-dev-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(run) })
	dir := filepath.Join(repo, "bin", "dev-session", "releases", "build-test")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("releases/build-test", filepath.Join(repo, "bin", "dev-session", "current")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "osixia-atoll-viewer"), "#!/bin/bash\nexit 0\n")
	write(t, filepath.Join(dir, "osixia-atoll-ui"), "#!/bin/bash\necho $$ >> ui-pids\nexec sleep 300\n")
	terminal := filepath.Join(repo, "terminal")
	write(t, terminal, "#!/bin/bash\necho $$ >> terminal-pids\nexec sleep 300\n")
	t.Cleanup(func() {
		data, _ := os.ReadFile(filepath.Join(repo, "terminal-pids"))
		for _, line := range strings.Fields(string(data)) {
			pid, _ := strconv.Atoi(line)
			_ = syscall.Kill(pid, syscall.SIGTERM)
		}
	})
	return Options{Repository: repo, Runtime: run, Terminal: terminal}, dir
}

func serve(t *testing.T, o Options) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, o) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(12 * time.Second):
			t.Error("supervisor did not stop")
		}
	})
	eventually(t, func() bool {
		_, err := Request(o.Runtime, "status")
		return err == nil
	})
}

func pids(t *testing.T, path string) []int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var result []int
	for _, text := range strings.Fields(string(data)) {
		pid, err := strconv.Atoi(text)
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, pid)
	}
	return result
}

func TestRestartPreservesToolsAndGateway(t *testing.T) {
	o, _ := fixture(t)
	serve(t, o)
	eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(o.Repository, "ui-pids"))
		return err == nil
	})
	first := pids(t, filepath.Join(o.Repository, "ui-pids"))[0]
	openTerminal(t, o, 1)
	tool := pids(t, filepath.Join(o.Repository, "terminal-pids"))[0]
	if _, err := Request(o.Runtime, "restart"); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool {
		data, _ := os.ReadFile(filepath.Join(o.Repository, "ui-pids"))
		return len(strings.Fields(string(data))) == 2
	})
	if err := syscall.Kill(first, 0); err == nil {
		t.Fatal("old interface still alive after restart")
	}
	if err := syscall.Kill(tool, 0); err != nil {
		t.Fatalf("development tool was stopped: %v", err)
	}
	if answer, err := Request(o.Runtime, "status"); err != nil || answer != "interface running" {
		t.Fatalf("status: %q, %v", answer, err)
	}
}

func TestIncompleteBuildLeavesInterfaceRunning(t *testing.T) {
	o, dir := fixture(t)
	serve(t, o)
	if err := os.Remove(filepath.Join(dir, "osixia-atoll-viewer")); err != nil {
		t.Fatal(err)
	}
	if _, err := Request(o.Runtime, "restart"); err == nil {
		t.Fatal("accepted incomplete replacement")
	}
	if answer, err := Request(o.Runtime, "status"); err != nil || answer != "interface running" {
		t.Fatalf("current interface was disturbed: %q, %v", answer, err)
	}
}

func TestCrashAndCleanExitKeepControllerUsable(t *testing.T) {
	for _, status := range []int{0, 1} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			o, dir := fixture(t)
			write(t, filepath.Join(dir, "osixia-atoll-ui"), fmt.Sprintf("#!/bin/bash\nexit %d\n", status))
			serve(t, o)
			eventually(t, func() bool {
				answer, err := Request(o.Runtime, "status")
				return err == nil && strings.HasPrefix(answer, "interface stopped")
			})
			openTerminal(t, o, 1)
		})
	}
}

func TestCrashTerminatesDescendantsWithInheritedOutput(t *testing.T) {
	o, dir := fixture(t)
	// A descendant keeps stdout open and ignores TERM, as a stuck bar might.
	write(t, filepath.Join(dir, "osixia-atoll-ui"), "#!/bin/bash\nbash -c 'trap \"\" TERM; echo $$ > descendant; exec sleep 300' &\nwhile [[ ! -e descendant ]]; do sleep 0.01; done\nexit 1\n")
	serve(t, o)
	eventually(t, func() bool {
		answer, err := Request(o.Runtime, "status")
		return err == nil && strings.HasPrefix(answer, "interface stopped")
	})
	pid := pids(t, filepath.Join(o.Repository, "descendant"))[0]
	eventually(t, func() bool {
		// A killed orphan may remain a zombie briefly until its reaper runs.
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return os.IsNotExist(err) || strings.Contains(string(data), ") Z ")
	})
}

func TestStuckInterfaceIsKilledBeforeRestart(t *testing.T) {
	dir := t.TempDir()
	c, err := start("/bin/bash", []string{"-c", "trap '' TERM; touch ready; exec sleep 300"}, os.Environ(), dir, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.stop() })
	eventually(t, func() bool { _, err := os.Stat(filepath.Join(dir, "ready")); return err == nil })
	if err := c.stop(); err != nil {
		t.Fatal(err)
	}
	if c.running() || syscall.Kill(c.cmd.Process.Pid, 0) == nil {
		t.Fatal("stuck process still alive after stop")
	}
}

func TestRejectsMalformedUnknownAndOversizedRequests(t *testing.T) {
	o, _ := fixture(t)
	serve(t, o)
	for _, packet := range [][]byte{{0xff}, append([]byte{0x0a, 0x02}, []byte("xx")...), make([]byte, seqpacket.MaxSize+1)} {
		conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: filepath.Join(o.Runtime, "development.sock"), Net: "unixpacket"})
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		answer := new(wrapperspb.StringValue)
		if err := seqpacket.Read(conn, answer); err != nil || !strings.HasPrefix(answer.Value, "error: ") {
			t.Fatalf("accepted invalid command: %q, %v", answer.Value, err)
		}
		conn.Close()
	}
	if answer, err := Request(o.Runtime, "status"); err != nil || answer != "interface running" {
		t.Fatalf("invalid commands disturbed supervisor: %q, %v", answer, err)
	}
}

func TestRefusesPublicRuntimeAndEscapingBuild(t *testing.T) {
	o, _ := fixture(t)
	if err := os.Chmod(o.Runtime, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := privateDirectory(o.Runtime); err == nil {
		t.Fatal("accepted public runtime")
	}
	current := filepath.Join(o.Repository, "bin", "dev-session", "current")
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), current); err != nil {
		t.Fatal(err)
	}
	if _, err := generation(o.Repository); err == nil {
		t.Fatal("accepted build outside checkout")
	}
}

func TestLogRemainsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "development.log")
	output, err := openLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	chunk := []byte(strings.Repeat("x", 1024*1024))
	for range 12 {
		if _, err := output.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{path, path + ".1"} {
		info, err := os.Stat(name)
		if err != nil || info.Size() > 4*1024*1024 || info.Mode().Perm() != 0o600 {
			t.Fatalf("unbounded or public log: %v, %v", info, err)
		}
	}
}

func TestSessionStartsWithoutTerminal(t *testing.T) {
	o, _ := fixture(t)
	write(t, o.Terminal, "#!/bin/bash\necho \"$*\" >> terminal-args\necho $$ >> terminal-pids\nexec sleep 300\n")
	serve(t, o)
	eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(o.Repository, "ui-pids"))
		return err == nil
	})
	if _, err := os.Stat(filepath.Join(o.Repository, "terminal-pids")); err == nil {
		t.Fatal("a terminal opened with the session")
	}
	openTerminal(t, o, 1)
	data, _ := os.ReadFile(filepath.Join(o.Repository, "terminal-args"))
	if got := string(data); got != "\n" {
		t.Fatalf("terminal arguments: %q", got)
	}
}

// openTerminal asks for a terminal, as Super+Enter does, and waits for the nth.
func openTerminal(t *testing.T, o Options, n int) {
	t.Helper()
	if _, err := Request(o.Runtime, "terminal"); err != nil {
		t.Fatal("terminal unavailable:", err)
	}
	eventually(t, func() bool {
		data, _ := os.ReadFile(filepath.Join(o.Repository, "terminal-pids"))
		return len(strings.Fields(string(data))) == n
	})
}

func TestRuntimeCrashRestartsOnce(t *testing.T) {
	o, dir := fixture(t)
	write(t, filepath.Join(dir, "osixia-atoll-ui"), "#!/bin/bash\necho $$ >> ui-pids\nexit 2\n")
	serve(t, o)
	path := filepath.Join(o.Repository, "ui-pids")
	eventually(t, func() bool {
		data, _ := os.ReadFile(path)
		return len(strings.Fields(string(data))) == 2
	})
	time.Sleep(1200 * time.Millisecond)
	if len(pids(t, path)) != 2 {
		t.Fatal("crash loop")
	}
	openTerminal(t, o, 1)
}
