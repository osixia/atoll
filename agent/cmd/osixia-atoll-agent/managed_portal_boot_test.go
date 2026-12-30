package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/osixia/atoll/agent/internal/sysvm"
)

// portalPage tells the test, by its requests, what its visitor does.
const portalPage = `<!doctype html><meta charset=utf-8><title>Portail</title>
<style>body{margin:0;font:24px sans-serif}input,button{position:absolute;left:100px;width:500px;height:60px;font-size:24px}</style>
<h1>Bienvenue</h1>
<input id=name style="top:100px" autofocus>
<button style="top:200px" onclick="tell('clicked')">Se connecter</button>
<input type=file id=file style="top:300px">
<script>
const tell = (what, value = '') => fetch('/tell?' + new URLSearchParams({what, value}))
document.getElementById('name').oninput = e => tell('typed', e.target.value)
document.getElementById('file').oncancel = () => tell('no file')
tell('language', navigator.languages.join())
addEventListener('load', () => setTimeout(() => tell('size', innerWidth + 'x' + innerHeight), 1500))
</script>`

// TestPortalBootImage starts the image of scripts/build-portalvm.sh under
// QEMU, without libvirt nor root, with the disks and the kernel of
// portalDefinition: the browser gets ready, the snapshot is taken, then
// restored twice with the address of a page, whose visitor types, clicks,
// closes the choice of a file, then the browser. OSIXIA_ATOLL_PORTALVM_SCREENS names a
// directory for the pictures of the screen, in PPM.
func TestPortalBootImage(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_PORTALVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_PORTALVM_TEST=1 after scripts/build-portalvm.sh")
	}
	image, _ := filepath.Abs("../../../bin/portalvm")
	if err := sysvm.VerifyImage(filepath.Join(image, "vmlinuz"), filepath.Join(image, "initramfs.cpio")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	state, vars, console := filepath.Join(dir, "state.qcow2"), filepath.Join(dir, "vars"), filepath.Join(dir, "console.log")
	if out, err := exec.Command("qemu-img", "create", "-q", "-f", "qcow2", state, "1M").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	asked, told := make(chan *http.Request, 16), make(chan url.Values, 64)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// A cookie that comes back would be one of an opening before.
			http.SetCookie(w, &http.Cookie{Name: "seen", Value: "1", MaxAge: 3600})
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, portalPage)
			asked <- r
		case "/tell":
			told <- r.URL.Query()
		default:
			http.NotFound(w, r)
		}
	}))
	defer page.Close()
	start := func(opening [][2]string, more ...string) *portalQEMU {
		entry, err := portalOpening(fmt.Sprint(time.Now().UnixNano()), opening)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vars, entry, 0o600); err != nil {
			t.Fatal(err)
		}
		// The network of QEMU, which gives the page as a computer of its own; not
		// restricted, or its DHCP gives no gateway, which the VM refuses.
		return startPortalQEMU(t, append(portalQEMUArguments(image, filepath.Join(image, "system.erofs"), console),
			append([]string{"-fw_cfg", "name=opt/net.osixia.atoll/vars,file=" + vars,
				"-drive", "if=none,id=state,format=qcow2,file=" + state, "-device", "virtio-blk-pci,drive=state,serial=atoll-state",
				"-netdev", "user,id=net,guestfwd=tcp:10.0.2.100:80-tcp:" + page.Listener.Addr().String(), "-device", "virtio-net-pci,netdev=net",
				"-device", "virtio-vga,xres=1280,yres=800", "-device", "virtio-keyboard-pci", "-device", "virtio-tablet-pci"}, more...)...))
	}
	log := func() string { b, _ := os.ReadFile(console); return string(b) }

	began := time.Now()
	vm := start([][2]string{{"profile", "portal"}})
	for !strings.Contains(log(), "osixia-atoll-browser-ready: idle") {
		if vm.stopped() || time.Since(began) > 3*time.Minute {
			t.Fatalf("not ready after %v:\n%s", time.Since(began), log())
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("browser ready after %v, QEMU in %s", time.Since(began).Round(time.Millisecond), vm.memory())
	began = time.Now()
	vm.monitor("savevm ready")
	t.Logf("snapshot in %v", time.Since(began).Round(time.Millisecond))
	vm.screen("ready")
	vm.stop()
	t.Logf("console:\n%s", log())

	for i := range 2 {
		began = time.Now()
		vm = start([][2]string{{"profile", "portal"}, {"start_url", "http://10.0.2.100/"}}, "-loadvm", "ready")
		select {
		case r := <-asked:
			t.Logf("page asked %v after the start, QEMU in %s", time.Since(began).Round(time.Millisecond), vm.memory())
			if len(r.Cookies()) != 0 {
				t.Errorf("cookies of an opening before: %v", r.Cookies())
			}
			if l := r.Header.Get("Accept-Language"); !strings.HasPrefix(l, "fr") {
				t.Errorf("language %q", l)
			}
		case <-time.After(time.Minute):
			t.Fatalf("no page:\n%s", log())
		}
		wait := func(what, value string) {
			t.Helper()
			for limit := time.After(20 * time.Second); ; {
				select {
				case v := <-told:
					if v.Get("what") == what {
						if got := v.Get("value"); got == value {
							return
						} else if what != "typed" {
							t.Errorf("%s: %q, want %q", what, got, value)
							return
						}
					}
				case <-limit:
					vm.screen(fmt.Sprintf("missing-%d", i))
					t.Fatalf("not told: %s %q\n%s", what, value, log())
				}
			}
		}
		// The page has the whole screen: no window of Firefox before it, no
		// bar above.
		wait("size", "1280x800")
		vm.screen(fmt.Sprintf("page-%d", i))
		// The keys of a French keyboard, by their places on an American one.
		for _, key := range []string{"q", "2", "shift-2", "semicolon"} {
			vm.monitor("sendkey " + key)
			time.Sleep(200 * time.Millisecond)
		}
		wait("typed", "aé2m")
		vm.click(350, 230)
		wait("clicked", "")
		vm.click(200, 330)
		time.Sleep(4 * time.Second)
		vm.screen(fmt.Sprintf("file-%d", i))
		vm.monitor("sendkey esc")
		wait("no file", "")
		// The browser closed, by Ctrl+Q of a French keyboard, then confirmed,
		// comes back on the page.
		vm.monitor("sendkey ctrl-a")
		time.Sleep(2 * time.Second)
		vm.monitor("sendkey ret")
		select {
		case <-asked:
		case <-time.After(time.Minute):
			vm.screen(fmt.Sprintf("closed-%d", i))
			t.Fatalf("the page did not come back:\n%s", log())
		}
		wait("size", "1280x800")
		vm.screen(fmt.Sprintf("back-%d", i))
		t.Logf("QEMU in %s once used", vm.memory())
		vm.stop()
		for len(told) > 0 {
			<-told
		}
	}
	if strings.Contains(log(), "is corrupted") {
		t.Fatal(log())
	}
}

// TestPortalBootAltered changes the first block of the disk, in an overlay
// alone: the VM stops before its browser starts.
func TestPortalBootAltered(t *testing.T) {
	if os.Getenv("OSIXIA_ATOLL_PORTALVM_TEST") != "1" {
		t.Skip("set OSIXIA_ATOLL_PORTALVM_TEST=1 after scripts/build-portalvm.sh")
	}
	image, _ := filepath.Abs("../../../bin/portalvm")
	dir := t.TempDir()
	system, console := filepath.Join(dir, "system.erofs"), filepath.Join(dir, "console.log")
	overlay := filepath.Join(dir, "altered.qcow2")
	for _, args := range [][]string{
		{"qemu-img", "create", "-q", "-f", "qcow2", "-F", "raw", "-b", filepath.Join(image, "system.erofs"), overlay},
		{"qemu-io", "-f", "qcow2", "-c", "write -P 0x41 2048 512", overlay},
		{"qemu-img", "convert", "-O", "raw", overlay, system},
	} {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	vm := startPortalQEMU(t, portalQEMUArguments(image, system, console))
	select {
	case <-vm.done:
	case <-time.After(time.Minute):
	}
	b, _ := os.ReadFile(console)
	if log := string(b); !vm.stopped() || !strings.Contains(log, "is corrupted") || strings.Contains(log, "profile portal") {
		t.Fatalf("stopped: %v, console:\n%s", vm.stopped(), log)
	}
}

// portalQEMUArguments are those of portalDefinition that make the VM, its
// disk being system.
func portalQEMUArguments(image, system, console string) []string {
	return []string{"-machine", "q35,accel=kvm,hpet=off", "-cpu", "host,vmx=off,svm=off",
		"-m", fmt.Sprint(portalMemoryMiB), "-smp", "2", "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
		"-kernel", filepath.Join(image, "vmlinuz"), "-initrd", filepath.Join(image, "initramfs.cpio"), "-append", sysvm.KernelArgs,
		"-drive", "if=none,id=system,format=raw,readonly=on,file=" + system, "-device", "virtio-blk-pci,drive=system,serial=atoll-system",
		"-object", "rng-random,id=rng,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng",
		"-serial", "file:" + console}
}

// portalQEMU is a QEMU of the test and its monitor.
type portalQEMU struct {
	t    *testing.T
	cmd  *exec.Cmd
	done chan struct{}
	out  io.Writer
	in   *bufio.Reader
}

func startPortalQEMU(t *testing.T, arguments []string) *portalQEMU {
	t.Helper()
	vm := &portalQEMU{t: t, done: make(chan struct{})}
	vm.cmd = exec.Command("qemu-system-x86_64", append(arguments, "-qmp", "stdio")...)
	vm.cmd.Stderr = os.Stderr
	in, err := vm.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := vm.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := vm.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	vm.out, vm.in = in, bufio.NewReader(out)
	go func() { _, _ = vm.cmd.Process.Wait(); close(vm.done) }()
	t.Cleanup(vm.stop)
	vm.call(`{"execute":"qmp_capabilities"}`)
	return vm
}

func (vm *portalQEMU) stopped() bool {
	select {
	case <-vm.done:
		return true
	default:
		return false
	}
}

// call sends a command and reads until its answer, past the events.
func (vm *portalQEMU) call(command string) string {
	vm.t.Helper()
	timeout := time.AfterFunc(2*time.Minute, func() { _ = vm.cmd.Process.Kill() })
	defer timeout.Stop()
	if _, err := io.WriteString(vm.out, command+"\n"); err != nil {
		vm.t.Fatal(err)
	}
	for {
		line, err := vm.in.ReadString('\n')
		if err != nil {
			vm.t.Fatal(err)
		}
		var answer struct {
			Return json.RawMessage `json:"return"`
			Error  json.RawMessage `json:"error"`
		}
		_ = json.Unmarshal([]byte(line), &answer)
		if answer.Error != nil {
			vm.t.Fatalf("%s: %s", command, answer.Error)
		}
		if answer.Return != nil {
			return string(answer.Return)
		}
	}
}

// monitor runs a command of the human monitor, silent when it succeeds.
func (vm *portalQEMU) monitor(command string) {
	vm.t.Helper()
	line, _ := json.Marshal(command)
	if out := vm.call(`{"execute":"human-monitor-command","arguments":{"command-line":` + string(line) + `}}`); out != `""` {
		vm.t.Fatalf("%s: %s", command, out)
	}
}

// click presses the pointer at a point of the screen of 1280 by 800.
func (vm *portalQEMU) click(x, y int) {
	vm.t.Helper()
	vm.call(fmt.Sprintf(`{"execute":"input-send-event","arguments":{"events":[{"type":"abs","data":{"axis":"x","value":%d}},{"type":"abs","data":{"axis":"y","value":%d}}]}}`, x*32767/1280, y*32767/800))
	for _, down := range []bool{true, false} {
		time.Sleep(200 * time.Millisecond)
		vm.call(fmt.Sprintf(`{"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"down":%t,"button":"left"}}]}}`, down))
	}
}

// screen keeps a picture of the screen, when asked.
func (vm *portalQEMU) screen(name string) {
	vm.t.Helper()
	if dir := os.Getenv("OSIXIA_ATOLL_PORTALVM_SCREENS"); dir != "" {
		vm.monitor("screendump " + filepath.Join(dir, name+".ppm"))
	}
}

// memory is what QEMU holds of the memory of the computer.
func (vm *portalQEMU) memory() string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", vm.cmd.Process.Pid))
	for line := range strings.Lines(string(b)) {
		if value, ok := strings.CutPrefix(line, "VmRSS:"); ok {
			return strings.TrimSpace(value)
		}
	}
	return "?"
}

func (vm *portalQEMU) stop() {
	_ = vm.cmd.Process.Kill()
	<-vm.done
}
