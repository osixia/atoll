package builder

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/osixia/atoll/contracts/frame"
	guestagentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/guestagent/v1"
)

const (
	stopWithin       = 3 * time.Minute
	guestAgentSocket = "guest-agent.sock"
	qmpSocket        = "qmp.sock"
	filesDrive       = "files"
	// emptyDisk tells a disk where nothing is installed yet.
	emptyDisk = 16 << 20
)

type firmwareFiles struct{ code, vars string }

func firmware(system string) firmwareFiles {
	if system == "windows" {
		return firmwareFiles{windowsCode, windowsVars}
	}
	return firmwareFiles{linuxCode, linuxVars}
}

// Session is a VM of an islet being prepared. It holds the islet until it ends.
type Session struct {
	store   *Store
	project Project
	cmd     *exec.Cmd
	tpm     *exec.Cmd
	run     string
	unlock  func()
	done    chan struct{}
	err     error
	// guestAgent is closed when the Osixia Atoll service of the VM answers.
	guestAgent chan struct{}
	guestHello *guestagentv1.Hello
	stopped    chan struct{}
	stopOnce   sync.Once
	// killed is set when Kill is asked, before the VM ends.
	killed atomic.Bool
}

// OpenOptions are the choices of an opening. Files is a folder shown to the VM
// as a read-only disc. Headless shows no window, for tests.
//
// For a build (build.go): Seed is a folder shown as a disc labelled "cidata",
// which cloud-init reads; Build, a mode the hypervisor alone gives the
// guest (fw_cfg), which a disc or a device in an islet cannot; Console
// receives what the guest writes on its serial console.
type OpenOptions struct {
	Files    string
	Headless bool
	Seed     string
	Build    string
	Console  io.Writer
}

// Open starts the VM of an islet in its own window. An Atoll station uses
// only the dedicated network authenticated by the root agent.
func (s *Store) Open(ctx context.Context, slug string, o OpenOptions) (*Session, error) {
	if _, err := Check(); err != nil {
		return nil, err
	}
	p, err := s.Get(slug)
	if err != nil {
		return nil, err
	}
	dir, _ := s.dir(slug)
	unlock, err := lock(dir)
	if err != nil {
		return nil, err
	}
	session := &Session{store: s, project: p, unlock: unlock, done: make(chan struct{}), guestAgent: make(chan struct{}), stopped: make(chan struct{})}
	if err := session.start(ctx, dir, o); err != nil {
		session.cleanup()
		return nil, err
	}
	go session.watchGuestAgent()
	if p.Install != "" && p.DiskBytes < emptyDisk {
		go session.watchInstallation()
	}
	if p.System == "windows" && p.Install != "" && p.DiskBytes < emptyDisk {
		// Built unattended, the setup shows its Annuler button while the
		// keys go on: Enter would press it; F9 means nothing there.
		key := "ret"
		if o.Build != "" {
			key = "f9"
		}
		go session.pressKeyToInstall(key)
	}
	go func() {
		session.err = session.cmd.Wait()
		session.cleanup()
		close(session.done)
	}()
	return session, nil
}

func (v *Session) start(ctx context.Context, dir string, o OpenOptions) error {
	tap, release, err := creationNetwork(ctx)
	if err != nil {
		return err
	}
	projectUnlock := v.unlock
	v.unlock = func() { release(); projectUnlock() }
	run, err := runtimeDir(v.project.Slug)
	if err != nil {
		return err
	}
	v.run = run
	var media []string
	// An installation medium moved since is no longer needed: its system is on
	// the disk, or the VM says so at its start.
	for _, medium := range []string{v.project.Install, v.project.Drivers} {
		if _, err := os.Stat(medium); medium != "" && err == nil {
			media = append(media, medium)
		}
	}
	tools, err := v.store.toolsImage(ctx, run)
	if err != nil {
		return err
	}
	media = append(media, tools)
	files := ""
	if o.Files != "" {
		if files, err = folderImage(ctx, o.Files, run, "files.iso"); err != nil {
			return err
		}
	}
	tpmSocket := ""
	// A Windows VM being built has neither TPM nor Secure Boot
	// (ARCHITECTURE.md 12.9): the islet keeps none.
	if v.project.System == "windows" && o.Build == "" {
		if tpmSocket, err = v.startTPM(dir); err != nil {
			return err
		}
	}
	if o.Seed != "" {
		seed, err := labelledImage(ctx, o.Seed, run, "seed.iso", seedLabel)
		if err != nil {
			return err
		}
		media = append(media, seed)
	}
	args := arguments(v.project, dir, run, media, files, tpmSocket, o.Headless)
	if o.Build != "" {
		if !validBuildMode.MatchString(o.Build) {
			return errors.New("build mode")
		}
		if v.project.System == "windows" {
			// Windows reads no fw_cfg without a driver: an OEM string of the
			// SMBIOS, which the hypervisor alone gives too.
			args = append(args, "-smbios", "type=11,value="+buildFwCfg+"="+o.Build)
		} else {
			args = append(args, "-fw_cfg", "name="+buildFwCfg+",string="+o.Build)
		}
	}
	if o.Console != nil {
		args = append(args, "-chardev", "socket,id=console,server=on,wait=off,path="+escapeOption(filepath.Join(run, consoleSocket)), "-serial", "chardev:console")
	}
	if tap != "" {
		args = protectedArguments(args, tap)
	}
	v.cmd = exec.Command(qemuSystem, args...)
	v.cmd.Stderr = os.Stderr
	// In a group of its own: a Ctrl+C in the terminal goes to this tool, which asks
	// the guest to stop, not to QEMU, which would stop at once.
	v.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	if err := v.cmd.Start(); err != nil {
		return fmt.Errorf("La VM n’a pas pu démarrer : %w", err)
	}
	if o.Console != nil {
		go v.copyConsole(o.Console)
	}
	return nil
}

// copyConsole copies the serial console of the guest to w until the VM
// ends: QEMU listens on its socket a moment after it starts, later on a
// loaded computer; it is tried again until the VM ends.
func (v *Session) copyConsole(w io.Writer) {
	path := filepath.Join(v.run, consoleSocket)
	for {
		conn, err := net.Dial("unix", path)
		if err == nil {
			go func() { <-v.done; conn.Close() }()
			// Read to the end, whatever w does: a console nobody reads
			// stops the kernel of the guest on its next line.
			_, _ = io.Copy(drain{w}, conn)
			conn.Close()
			return
		}
		select {
		case <-v.done:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Screendump writes what the screen of the VM shows, in PPM, to path: to
// see why a build waits.
func (v *Session) Screendump(ctx context.Context, path string) error {
	_, err := v.qmp(ctx, "screendump", map[string]any{"filename": path})
	return err
}

// creationNetwork reserves the network of the VMs of this tool, preparations
// and downloads alike, and returns the TAP of the agent on an Atoll station,
// empty elsewhere for the user network of QEMU, with its release.
// Standalone guests share this reservation too: installing Atoll while they
// run must not leave a user-network guest outside its protections.
func creationNetwork(ctx context.Context) (string, func(), error) {
	release, err := reserveNetwork(false)
	if err != nil {
		return "", nil, err
	}
	// Recheck immediately before starting. A stopped or older agent must
	// never turn a protected opening into a user-network opening.
	atoll, tap, err := Network(ctx)
	if err != nil {
		release()
		return "", nil, err
	}
	if !atoll {
		return "", release, nil
	}
	// Protected guests need an exclusive reservation for their single TAP.
	release()
	if release, err = reserveNetwork(true); err != nil {
		return "", nil, err
	}
	// An agent upgrade may have completed between the two reservations.
	if _, tap, err = Network(ctx); err != nil {
		release()
		return "", nil, err
	}
	return tap, release, nil
}

func reserveNetwork(exclusive bool) (func(), error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(base) {
		if !exclusive {
			return func() {}, nil
		}
		return nil, errors.New("La session de cet ordinateur n’est pas disponible.")
	}
	folder := filepath.Join(base, "osixia-atoll-creation-network")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(folder, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("Une autre préparation ou une mise à jour d’Atoll est en cours. Terminez-la avant d’ouvrir cet îlot.")
	}
	return func() { _ = file.Close() }, nil
}

// protectedArguments replaces the only NIC with the root agent's validated
// persistent TAP. QEMU cannot create it without privileges. No helper script,
// host port forwarding, audio capture or fallback user network is exposed.
func protectedArguments(args []string, tap string) []string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-nic" {
			args[i+1] = "tap,model=virtio-net-pci,ifname=" + tap + ",script=no,downscript=no"
		}
	}
	return args
}

// runtimeDir makes the folder of the sockets of a VM, of a path short enough for
// them.
func runtimeDir(slug string) (string, error) {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = os.TempDir()
	}
	run := filepath.Join(base, "osixia-atoll-islet", slug)
	if err := os.MkdirAll(run, 0o700); err != nil {
		return "", err
	}
	return run, nil
}

// arguments gives the command of QEMU. The VM has the devices of the models of
// Atoll that matter to its guest: the disk and the network in virtio, the
// channel of the service, the same firmware. It shows one screen, in a window
// that the person does not close by accident: their guest stops itself. GTK needs
// to start helpers to load its icons, so that the sandbox allows it with a window:
// SDL, without them, grabbed the mouse and left traces on the screen. It has
// no shared folder nor clipboard with this computer.
func arguments(p Project, dir, run string, media []string, files, tpmSocket string, headless bool) []string {
	fw := firmware(p.System)
	windows := p.System == "windows"
	// Without its TPM, a Windows VM is being built: no Secure Boot either.
	secure := windows && tpmSocket != ""
	if windows && !secure {
		fw.code = linuxCode
	}
	cpu := "host,vmx=off,svm=off"
	if windows {
		cpu += ",hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_runtime,hv_synic,hv_stimer,hv_frequencies,hv_tlbflush,hv_ipi,hv_time"
	}
	display, sandbox := "gtk,show-menubar=off,window-close=off", "on,obsolete=deny,elevateprivileges=deny,resourcecontrol=deny"
	if headless {
		display, sandbox = "none", sandbox+",spawn=deny"
	}
	args := []string{
		"-name", "Osixia Atoll · " + p.Name,
		"-machine", "q35,accel=kvm,smm=on",
		"-cpu", cpu,
		"-m", strconv.Itoa(p.MemoryMiB),
		"-smp", strconv.Itoa(p.CPUs),
		"-global", "ICH9-LPC.disable_s3=1",
		"-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + escapeOption(fw.code),
		"-drive", "if=pflash,format=raw,unit=1,file=" + escapeOption(filepath.Join(dir, varsFile)),
		"-drive", "if=none,id=disk,format=qcow2,cache=writeback,discard=unmap,file=" + escapeOption(filepath.Join(dir, diskFile)),
		"-device", "virtio-blk-pci,drive=disk,bootindex=2",
		"-nic", "user,model=virtio-net-pci",
		"-device", "qemu-xhci", "-device", "usb-tablet", "-device", "usb-kbd",
		"-object", "rng-random,id=rng,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng",
		"-device", "virtio-serial-pci",
		"-chardev", "socket,id=osixia-atoll-guest-agent,server=on,wait=off,path=" + escapeOption(filepath.Join(run, guestAgentSocket)),
		"-device", "virtserialport,chardev=osixia-atoll-guest-agent,name=net.osixia.atoll.guest-agent",
		"-qmp", "unix:" + filepath.Join(run, qmpSocket) + ",server=on,wait=off",
		"-display", display,
		"-sandbox", sandbox,
	}
	switch {
	case secure:
		args = append(args, "-global", "driver=cfi.pflash01,property=secure,value=on", "-vga", "qxl", "-rtc", "base=localtime",
			"-chardev", "socket,id=chrtpm,path="+escapeOption(tpmSocket), "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-crb,tpmdev=tpm0")
	case windows:
		args = append(args, "-vga", "qxl", "-rtc", "base=localtime")
	default:
		args = append(args, "-vga", "virtio")
	}
	// Discs on the SATA of the machine, the installation first; an empty one
	// stays for the files added while the VM runs.
	bus := 0
	for i, medium := range media {
		id := "medium" + strconv.Itoa(i)
		args = append(args, "-drive", "if=none,id="+id+",media=cdrom,readonly=on,format=raw,file="+escapeOption(medium),
			"-device", "ide-cd,drive="+id+",bus=ide."+strconv.Itoa(bus)+",bootindex="+strconv.Itoa(10+i))
		bus++
	}
	// An empty disk starts nothing: the installation disc starts, until there
	// is a system (bootindex).
	file := ""
	if files != "" {
		file = ",format=raw,file=" + escapeOption(files)
	}
	args = append(args, "-drive", "if=none,id="+filesDrive+",media=cdrom,readonly=on"+file, "-device", "ide-cd,drive="+filesDrive+",id="+filesDrive+"-cd,bus=ide."+strconv.Itoa(bus))
	return args
}

// escapeOption doubles the commas that separate the options of QEMU.
func escapeOption(value string) string {
	out := make([]byte, 0, len(value))
	for i := range len(value) {
		if value[i] == ',' {
			out = append(out, ',')
		}
		out = append(out, value[i])
	}
	return string(out)
}

// startTPM starts the emulated TPM of a Windows VM, kept with the islet being
// prepared; none of it goes into the file.
func (v *Session) startTPM(dir string) (string, error) {
	state := filepath.Join(dir, tpmDir)
	if err := os.MkdirAll(state, 0o700); err != nil {
		return "", err
	}
	// Beside its state: the rules of some systems only let swtpm work in the home
	// folder, or where libvirt puts its own.
	socket := filepath.Join(dir, "tpm.sock")
	_ = os.Remove(socket)
	v.tpm = exec.Command(swtpm, "socket", "--tpm2", "--tpmstate", "dir="+state, "--ctrl", "type=unixio,path="+socket, "--terminate")
	v.tpm.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM, Setpgid: true}
	if err := v.tpm.Start(); err != nil {
		return "", fmt.Errorf("La TPM de la VM n’a pas pu démarrer : %w", err)
	}
	for range 50 {
		if _, err := os.Stat(socket); err == nil {
			return socket, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("La TPM de la VM ne répond pas.")
}

func (v *Session) cleanup() {
	if v.tpm != nil && v.tpm.Process != nil {
		_ = v.tpm.Process.Kill()
		_ = v.tpm.Wait()
	}
	v.stopOnce.Do(func() { close(v.stopped) })
	if v.run != "" {
		_ = os.RemoveAll(v.run)
	}
	v.unlock()
}

// Project returns the islet of the session.
func (v *Session) Project() Project { return v.project }

// Done is closed when the VM has stopped.
func (v *Session) Done() <-chan struct{} { return v.done }

// GuestAgent is closed when the Osixia Atoll service of the VM answered.
func (v *Session) GuestAgent() <-chan struct{} { return v.guestAgent }

// Err is the end of the VM, once Done.
func (v *Session) Err() error { return v.err }

// Killed tells whether the VM was stopped at once by Kill: its end is not a
// failure.
func (v *Session) Killed() bool { return v.killed.Load() }

// watchGuestAgent connects to the channel of the service until it says hello, which
// the islet remembers: Atoll needs that service.
func (v *Session) watchGuestAgent() {
	socket := filepath.Join(v.run, guestAgentSocket)
	for {
		select {
		case <-v.stopped:
			return
		case <-time.After(2 * time.Second):
		}
		conn, err := net.DialTimeout("unix", socket, time.Second)
		if err != nil {
			continue
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		hello := helloFrom(conn)
		conn.Close()
		if hello != nil {
			v.guestHello = hello
			break
		}
	}
	close(v.guestAgent)
	if err := v.store.update(v.project.Slug, func(p *Project) { p.GuestAgentSeen = true }); err != nil {
		log.Printf("builder: %v", err)
	}
}

// helloFrom accepts only a complete, bounded osixia-atoll-guest-agent handshake.
func helloFrom(conn net.Conn) *guestagentv1.Hello {
	var message guestagentv1.GuestMessage
	if err := frame.Read(conn, &message, frame.MaxGuestAgentSize, nil); err != nil {
		return nil
	}
	hello := message.GetHello()
	if hello.GetProtocolVersion() == 0 {
		return nil
	}
	return hello
}

// pressKeyToInstall answers the question of the Windows disc, which only starts
// on a key pressed within a few seconds, then gives up and leaves the VM with
// nothing to start. Nothing else is listening yet on an empty disk.
func (v *Session) pressKeyToInstall(code string) {
	for range 20 {
		select {
		case <-v.stopped:
			return
		case <-time.After(time.Second):
		}
		key := map[string]any{"keys": []any{map[string]any{"type": "qcode", "data": code}}}
		if _, err := v.qmp(context.Background(), "send-key", key); err != nil {
			continue
		}
	}
}

// endOnReboot makes the next restart of the guest end the VM.
func (v *Session) endOnReboot(ctx context.Context) error {
	_, err := v.qmp(ctx, "set-action", map[string]any{"reboot": "shutdown"})
	return err
}

// watchInstallation ends the VM on a restart until something is installed: an
// installation left before writing anything would only start again, or find
// nothing to start. Once the disk fills, its restarts are those of the
// installation, which must go on.
func (v *Session) watchInstallation() {
	if err := v.waitQMP(); err != nil {
		return
	}
	if err := v.endOnReboot(context.Background()); err != nil {
		log.Printf("builder: %v", err)
		return
	}
	for {
		select {
		case <-v.stopped:
			return
		case <-time.After(5 * time.Second):
		}
		var st syscall.Stat_t
		dir, _ := v.store.dir(v.project.Slug)
		if syscall.Stat(filepath.Join(dir, diskFile), &st) == nil && st.Blocks*512 >= emptyDisk {
			if _, err := v.qmp(context.Background(), "set-action", map[string]any{"reboot": "reset"}); err != nil {
				log.Printf("builder: %v", err)
			}
			return
		}
	}
}

// waitQMP waits for the control socket of the VM.
func (v *Session) waitQMP() error {
	for range 50 {
		if _, err := v.qmp(context.Background(), "query-status", nil); err == nil {
			return nil
		}
		select {
		case <-v.stopped:
			return errors.New("stopped")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return errors.New("no control socket")
}

// Stop asks the guest to shut down, as the power button does.
func (v *Session) Stop(ctx context.Context) error {
	// A guest that restarts instead, as the Windows installation does when it is
	// closed, has stopped for the person.
	if err := v.endOnReboot(ctx); err != nil {
		return err
	}
	_, err := v.qmp(ctx, "system_powerdown", nil)
	return err
}

// Kill stops the VM at once: what the guest did not save is lost.
func (v *Session) Kill() {
	v.killed.Store(true)
	if v.cmd.Process != nil {
		_ = v.cmd.Process.Kill()
	}
}

// AddFiles shows a folder to the VM as a disc, while it runs, in place of the
// one shown before.
func (v *Session) AddFiles(ctx context.Context, folder string) error {
	image, err := folderImage(ctx, folder, v.run, "files-"+strconv.FormatInt(time.Now().UnixNano(), 36)+".iso")
	if err != nil {
		return err
	}
	_, err = v.qmp(ctx, "blockdev-change-medium", map[string]any{"id": filesDrive + "-cd", "filename": image, "format": "raw", "read-only-mode": "read-only"})
	if err != nil {
		return fmt.Errorf("Le disque n’a pas pu être ajouté à la VM : %w", err)
	}
	return nil
}

// Screenshot saves the screen of the VM in a PNG file.
func (v *Session) Screenshot(ctx context.Context, path string) error {
	_, err := v.qmp(ctx, "screendump", map[string]any{"filename": path, "format": "png"})
	return err
}

// qmp sends a command on the control socket of the VM.
func (v *Session) qmp(ctx context.Context, command string, arguments map[string]any) (json.RawMessage, error) {
	var dialer net.Dialer
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "unix", filepath.Join(v.run, qmpSocket))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	r := bufio.NewReader(conn)
	if _, err := r.ReadBytes('\n'); err != nil {
		return nil, err
	}
	enc := json.NewEncoder(conn)
	if err := enc.Encode(map[string]any{"execute": "qmp_capabilities"}); err != nil {
		return nil, err
	}
	if _, err := answer(r); err != nil {
		return nil, err
	}
	message := map[string]any{"execute": command}
	if arguments != nil {
		message["arguments"] = arguments
	}
	if err := enc.Encode(message); err != nil {
		return nil, err
	}
	return answer(r)
}

// answer reads the reply to a command, past the events.
func answer(r *bufio.Reader) (json.RawMessage, error) {
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		var reply struct {
			Return json.RawMessage `json:"return"`
			Error  *struct {
				Desc string `json:"desc"`
			} `json:"error"`
		}
		if err := json.Unmarshal(line, &reply); err != nil {
			return nil, err
		}
		if reply.Error != nil {
			return nil, errors.New(reply.Error.Desc)
		}
		if reply.Return != nil {
			return reply.Return, nil
		}
	}
}

// StopWithin asks the guest to stop and waits for it.
func (v *Session) StopWithin(ctx context.Context, timeout time.Duration) error {
	if timeout == 0 {
		timeout = stopWithin
	}
	if err := v.Stop(ctx); err != nil {
		return err
	}
	select {
	case <-v.done:
		return nil
	case <-time.After(timeout):
		return errors.New("La VM ne s’est pas éteinte. Éteignez-la depuis son système.")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// drain writes to w as long as it takes it, then nothing, never failing:
// it is not an io.ReaderFrom either, so that io.Copy reads itself.
type drain struct{ w io.Writer }

func (d drain) Write(b []byte) (int, error) {
	if d.w != nil {
		_, _ = d.w.Write(b)
	}
	return len(b), nil
}
