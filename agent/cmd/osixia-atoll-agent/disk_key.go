package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/osixia/atoll/agent/internal/bootchain"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
)

// The renewal of the volume keys of root and data on our ISO
// (ARCHITECTURE.md 6.0.1, « Premier démarrage »). The provisional lock the
// installation left on root opens the key it drew from any start: a header
// copied before the first start keeps opening that key with this TPM,
// wiping the lock or not, and root holds the key of data. So at the first
// start under the product's keys, the sealing (diskseal.go) notes in a
// token the digest of root's key, adds a lock bound to PCR 7 alone, which
// the system in its course can open, wipes the provisional lock, then
// starts osixia-atoll-disk-key.service, which runs osixia-atoll-agent
// --renew-disk-keys: cryptsetup reencrypt, online, root and data mounted;
// root by that lock alone, so that no other lock is carried to the new
// key; then data, its token written by the installation, by a new key file
// in root drawn once root is renewed, the old one never carried to the new
// key (renewDataKey). Interrupted, the reencryption resumes at the next
// start, cryptsetup recovering an abrupt stop when it opens the volume.
// Renewed, the token goes and root is bound to the signed UKI.

// diskKeyDir is where the renewal says how far it is, in diskKeyPercent,
// made by the sealing before the service starts and removed by the
// renewal when it ends: osixia-atoll-agent follows it there, the start
// window shows it.
const (
	diskKeyDir     = "/run/osixia-atoll/disk-key"
	diskKeyPercent = "percent"
	diskKeyUnit    = "osixia-atoll-disk-key.service"
	// diskKeyEvery: the seconds between two words of cryptsetup on its
	// progress; the percent is written only when it changes.
	diskKeyEvery = 5
)

// leaveStartKey, the provisional lock still there, notes the digest of
// the key the installation drew, adds the lock bound to PCR 7 alone, then
// wipes the provisional lock: a power cut leaves the steps done, the next
// start goes on.
func (s diskSeal) leaveStartKey(ctx context.Context, name, dev string, h bootchain.Header) error {
	if h.Reencrypting {
		return errors.New("reencryption going on with the provisional lock: left as it is")
	}
	if len(h.StartKeys) == 0 {
		if len(h.Digests) != 1 {
			return fmt.Errorf("%d volume keys with the provisional lock", len(h.Digests))
		}
		if _, err := s.run(ctx, bootchain.StartKeyJSON(h.Digests[0]), "cryptsetup", "token", "import", "--json-file", "-", dev); err != nil {
			return err
		}
	}
	if len(h.Bare) == 0 {
		if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--unlock-tpm2-device=auto",
			"--tpm2-device=auto", "--tpm2-pcrs="+strconv.Itoa(sealPCR), dev); err != nil {
			return err
		}
		log.Printf("TPM lock of %s: bound to Secure Boot (PCR %d)", name, sealPCR)
	}
	for _, slot := range h.Provisional {
		if _, err := s.run(ctx, nil, "systemd-cryptenroll", "--wipe-slot="+strconv.Itoa(slot), dev); err != nil {
			return err
		}
	}
	log.Printf("TPM lock of %s: provisional lock wiped, its volume key to renew", name)
	return nil
}

// forgetStartKey removes the token of the key the installation drew, once
// no key of the header is it any more.
func (s diskSeal) forgetStartKey(ctx context.Context, name, dev string, h bootchain.Header) error {
	for _, id := range h.StartKeyTokens {
		if _, err := s.run(ctx, nil, "cryptsetup", "token", "remove", "--token-id", strconv.Itoa(id), dev); err != nil {
			return err
		}
	}
	log.Printf("TPM lock of %s: volume key renewed", name)
	return nil
}

// startRenewal makes the directory of the progress, for osixia-atoll-agent
// to follow it, and starts the renewal without waiting for it; false when
// its start was not queued.
func (s diskSeal) startRenewal(ctx context.Context) bool {
	if s.keyDir != "" {
		if err := os.Mkdir(s.keyDir, 0o755); err != nil && !os.IsExist(err) {
			log.Printf("volume key: %v", err)
			return false
		}
	}
	if _, err := s.run(ctx, nil, "systemctl", "--no-block", "start", diskKeyUnit); err != nil {
		log.Printf("volume key: %v", err)
		if s.keyDir != "" {
			_ = os.RemoveAll(s.keyDir)
		}
		return false
	}
	return true
}

// renewDiskKeys renews the volume key of each volume whose header still
// notes the installation's, by its lock bound to PCR 7 alone, then ends
// the sealing. Run by osixia-atoll-disk-key.service, with full privileges.
func renewDiskKeys(ctx context.Context, s diskSeal) {
	// Stopped (shutdown), cryptsetup ends its step and keeps where it is:
	// this process waits for it rather than leaving it alone.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)
	stopped := func() bool {
		select {
		case <-signals:
			return true
		default:
			return false
		}
	}
	if s.keyDir != "" {
		defer os.RemoveAll(s.keyDir)
	}
	// How this attempt ends, counted before the progress goes
	// (disk_key_failures.go): failed, or stopped by the shutdown. Only an
	// end reached counts here: a panic goes on, never taken for a renewal
	// that ended, and the service counts it (noteServiceEnd).
	failed, interrupted := false, false
	defer func() {
		if r := recover(); r != nil {
			panic(r)
		}
		s.noteAttempt(failed, interrupted)
	}()
	type volume struct {
		name, dev string
		token     int
		resume    bool
		size      int64
	}
	var todo []volume
	var total int64
	// rootReady: root renewed, or to be renewed before data; never data
	// while the provisional lock opens root, which holds its key.
	rootReady := false
	for _, name := range sealedVolumes {
		dev, err := s.backing(name)
		if err != nil {
			continue
		}
		h, err := s.header(ctx, dev)
		if err != nil {
			log.Printf("volume key of %s: %v", name, err)
			failed = true
			continue
		}
		switch {
		case len(h.StartKeys) == 0 || h.Renewed():
			rootReady = rootReady || name == sealedVolumes[0] && len(h.Provisional) == 0
			continue
		case len(h.Provisional) != 0:
			// Never carried to the new key: the sealing wipes it first.
			log.Printf("volume key of %s: the provisional lock is still there, not renewed", name)
			failed = true
			continue
		case len(h.BareTokens) != 1:
			log.Printf("volume key of %s: %d locks bound to PCR %d alone, not renewed", name, len(h.BareTokens), sealPCR)
			failed = true
			continue
		}
		size, err := s.size(dev)
		if err != nil {
			log.Printf("volume key of %s: %v", name, err)
			failed = true
			continue
		}
		todo = append(todo, volume{name, dev, h.BareTokens[0], h.Reencrypting, size})
		total += size
		rootReady = rootReady || name == sealedVolumes[0]
	}
	if dev, h, ok := s.dataToRenew(ctx); ok && rootReady {
		if size, err := s.size(dev); err != nil {
			log.Printf("volume key of %s: %v", dataVolume, err)
			failed = true
		} else {
			todo = append(todo, volume{dataVolume, dev, -1, h.Reencrypting, size})
			total += size
		}
	}
	var before int64
	last := -1
	for _, v := range todo {
		args := []string{"reencrypt", "--batch-mode", "--token-only", "--token-id=" + strconv.Itoa(v.token),
			"--progress-json", "--progress-frequency=" + strconv.Itoa(diskKeyEvery)}
		if v.name == dataVolume {
			// By a new key file alone, root renewed before it.
			keyArgs, err := s.dataKeyArgs(ctx, v.dev, v.resume)
			if err != nil {
				log.Printf("volume key of %s: %v", v.name, err)
				failed = true
				return
			}
			args = append(append([]string{"reencrypt", "--batch-mode"}, keyArgs...),
				"--progress-json", "--progress-frequency="+strconv.Itoa(diskKeyEvery))
		}
		if v.resume {
			args = append(args, "--resume-only")
		}
		log.Printf("volume key of %s: renewal %s", v.name, map[bool]string{false: "begun", true: "resumed"}[v.resume])
		err := s.follow(ctx, func(line []byte) {
			done, ok := reencryptProgress(line)
			if !ok || total <= 0 {
				return
			}
			p := int(min(99, (before+min(done, v.size))*100/total))
			if p != last {
				last = p
				s.writePercent(p)
			}
		}, "cryptsetup", append(args, v.dev)...)
		if err != nil {
			log.Printf("volume key of %s: %v", v.name, err)
			// Stopped, cryptsetup ends in error too: not a failure.
			interrupted = stopped()
			failed = !interrupted
			return
		}
		if stopped() {
			log.Printf("volume key of %s: stopped, resumed at the next start", v.name)
			interrupted = true
			return
		}
		before += v.size
	}
	if len(todo) == 0 {
		return
	}
	// Renewed: the token removed, root bound to the signed UKI.
	productKeys, why := s.productKeysOnly()
	for _, v := range todo {
		if v.name == dataVolume {
			s.checkData(ctx, false)
			continue
		}
		if _, err := s.seal(ctx, v.name, v.dev, productKeys, why); err != nil {
			log.Printf("TPM lock of %s: %v", v.name, err)
		}
	}
}

// dataToRenew is data when its header still notes the volume key the
// installation drew (osixia-atoll-install, noteStartKey).
func (s diskSeal) dataToRenew(ctx context.Context) (string, bootchain.Header, bool) {
	dev, err := s.backing(dataVolume)
	if err != nil {
		return "", bootchain.Header{}, false // not encrypted, or not opened
	}
	h, err := s.header(ctx, dev)
	if err != nil {
		log.Printf("volume key of %s: %v", dataVolume, err)
		return "", bootchain.Header{}, false
	}
	return dev, h, len(h.StartKeys) != 0 && !h.Renewed()
}

// checkData, at each start, removes the token of data once its volume key
// is renewed, and otherwise asks for its renewal when ready: root bound
// to Secure Boot, its provisional lock wiped.
func (s diskSeal) checkData(ctx context.Context, ready bool) {
	dev, err := s.backing(dataVolume)
	if err != nil {
		return
	}
	h, err := s.header(ctx, dev)
	if err != nil {
		log.Printf("volume key of %s: %v", dataVolume, err)
		return
	}
	switch {
	case len(h.StartKeys) == 0:
	case h.Renewed():
		if err := s.forgetStartKey(ctx, dataVolume, dev, h); err != nil {
			log.Printf("volume key of %s: %v", dataVolume, err)
		}
	case ready && s.renewal != nil:
		s.renewal[dataVolume] = true
	}
}

// dataKeyArgs are the arguments of cryptsetup reencrypt for data: begun,
// by a new key file (renewDataKey) and its key slot alone, cryptsetup
// removing every other key slot, the old key file's, once the volume is
// reencrypted; resumed, by the key file as it is.
func (s diskSeal) dataKeyArgs(ctx context.Context, dev string, resume bool) ([]string, error) {
	if resume {
		return []string{"--key-file=" + s.dataKey}, nil
	}
	if err := s.renewDataKey(ctx, dev); err != nil {
		return nil, err
	}
	slot, err := s.keySlot(ctx, dev, s.dataKey)
	if err != nil {
		return nil, err
	}
	return []string{"--key-file=" + s.dataKey, "--key-slot=" + strconv.Itoa(slot)}, nil
}

// renewDataKey draws a new key of data and puts it in place of the old
// one, in root: written and synchronized beside it first, enrolled in data
// by the old one, then renamed over it. The old key slot stays until the
// reencryption ends: a power cut leaves the file in place opening data,
// never without a key. A new file left by a cut is kept when it opens
// data, drawn again otherwise.
func (s diskSeal) renewDataKey(ctx context.Context, dev string) error {
	next := s.dataKey + ".new"
	if _, err := os.Lstat(next); err == nil {
		if _, err := s.keySlot(ctx, dev, next); err != nil {
			if err := os.Remove(next); err != nil {
				return err
			}
		}
	}
	if _, err := os.Lstat(next); errors.Is(err, os.ErrNotExist) {
		if err := writeKeyFile(next); err != nil {
			return err
		}
		if _, err := s.run(ctx, nil, "cryptsetup", "luksAddKey", "--batch-mode", "--pbkdf=pbkdf2", "--pbkdf-force-iterations=1000",
			"--key-file="+s.dataKey, dev, next); err != nil {
			_ = os.Remove(next)
			return err
		}
	} else if err != nil {
		return err
	}
	if err := os.Rename(next, s.dataKey); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(s.dataKey)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	log.Printf("volume key of %s: new key file", dataVolume)
	return nil
}

// writeKeyFile writes 32 random bytes, readable by root alone, synchronized.
func writeKeyFile(path string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o400)
	if err != nil {
		return err
	}
	_, err = f.Write(key)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// keySlot is the one key slot of dev that the key file opens.
func (s diskSeal) keySlot(ctx context.Context, dev, file string) (int, error) {
	h, err := s.header(ctx, dev)
	if err != nil {
		return 0, err
	}
	found := -1
	for _, slot := range h.Keyslots {
		if _, err := s.run(ctx, nil, "cryptsetup", "open", "--test-passphrase", "--key-file="+file, "--key-slot="+strconv.Itoa(slot), dev); err != nil {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("%s opens several key slots", file)
		}
		found = slot
	}
	if found < 0 {
		return 0, fmt.Errorf("%s opens no key slot", file)
	}
	return found, nil
}

// reencryptProgress reads a line of cryptsetup --progress-json: the bytes
// of the volume done.
func reencryptProgress(line []byte) (int64, bool) {
	var p struct {
		Done json.RawMessage `json:"device_bytes"`
	}
	if len(line) > 4096 || json.Unmarshal(line, &p) != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.Trim(string(p.Done), `"`), 10, 64)
	return n, err == nil && n >= 0
}

// writePercent tells the progress, written whole then put in place.
func (s diskSeal) writePercent(p int) {
	if s.keyDir == "" {
		return
	}
	tmp := filepath.Join(s.keyDir, "."+diskKeyPercent)
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(p)), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(s.keyDir, diskKeyPercent))
}

// size is the size of the partition dev, in bytes, from sysfs.
func (s diskSeal) size(dev string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(s.sysBlock, "..", "class", "block", filepath.Base(dev), "size"))
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("size of %s", dev)
	}
	return n * 512, nil
}

// followCommand runs a command and gives each line of its output and its
// errors, as they come; not killed when ctx ends, so that cryptsetup ends
// its step. Its last line not given whole says its failure.
func followCommand(_ context.Context, line func([]byte), name string, args ...string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = w, w
	err = cmd.Start()
	w.Close()
	if err != nil {
		r.Close()
		return err
	}
	var said []byte
	scan := bufio.NewScanner(r)
	for scan.Scan() {
		if b := scan.Bytes(); len(b) > 0 && b[0] == '{' {
			line(b)
		} else if len(b) > 0 {
			said = append(said[:0], b[:min(len(b), 512)]...)
		}
	}
	_, _ = io.Copy(io.Discard, r)
	r.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, said)
	}
	return nil
}

// diskKeyRenewal is how far the renewal is, as osixia-atoll-agent follows
// it, -1 without.
type diskKeyRenewal struct {
	mu      sync.Mutex
	percent int
	// failures: the count of the failures in a row (diskKeyFailures),
	// none in the tests; failing, from diskKeyFailing on.
	failures string
	failing  bool
}

func newDiskKeyRenewal() *diskKeyRenewal { return &diskKeyRenewal{percent: -1} }

func (d *diskKeyRenewal) get() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.percent
}

func (d *diskKeyRenewal) set(p int, c *changes) {
	d.mu.Lock()
	changed := d.percent != p
	d.percent = p
	d.mu.Unlock()
	if changed {
		c.bump()
	}
}

// follow reads the progress at each change of dir, by inotify, never
// polled, until the renewal removes it; nothing when there is no renewal.
func (d *diskKeyRenewal) follow(ctx context.Context, dir string, c *changes) {
	d.readFailing(c)
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "disk-key")
	defer f.Close()
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_MOVED_TO|unix.IN_CLOSE_WRITE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_ONLYDIR); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()
	defer d.set(-1, c)
	// Ended, the renewal has counted how (noteAttempt).
	defer d.readFailing(c)
	var buf [4096]byte
	for {
		if _, err := os.Stat(dir); err != nil {
			return
		}
		if p, ok := readPercent(filepath.Join(dir, diskKeyPercent)); ok {
			d.set(p, c)
		} else {
			// Begun, nothing done yet.
			d.set(0, c)
		}
		if _, err := f.Read(buf[:]); err != nil {
			return
		}
	}
}

// readPercent reads a percent written by writePercent, strictly.
func readPercent(path string) (int, bool) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 || len(b) > 3 {
		return 0, false
	}
	p, err := strconv.Atoi(string(b))
	return p, err == nil && p >= 0 && p <= 100
}

// withDiskKey tells, on our ISO, in every response, how far the renewal of
// the volume keys is, while it goes on: the start window shows it.
func withDiskKey(call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, d *diskKeyRenewal) func(context.Context, *agentv1.Request) *agentv1.Response {
	if !iso {
		return call
	}
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		if p := d.get(); response != nil && p >= 0 {
			response.DiskKey = &agentv1.DiskKeyRenewal{Percent: uint32(p)}
		}
		if response != nil && d.isFailing() {
			response.DiskKeyFailing = true
		}
		return response
	}
}
