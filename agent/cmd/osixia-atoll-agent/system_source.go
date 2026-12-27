package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/agentipc"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/isletfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/systemfetch"
)

// The running deployment supplies its branch and key. Read the immutable
// defaults under /usr, never the USB files or the writable copy in /etc.
func installedUpdatePolicy(usr string, revoked []string) (systemUpdatePolicy, error) {
	read := func(name string, limit int64) (string, error) {
		f, err := os.Open(filepath.Join(usr, name))
		if err != nil {
			return "", err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) > limit {
			return "", errors.New("invalid installed system metadata")
		}
		return strings.TrimSuffix(string(b), "\n"), nil
	}
	release, err := read("lib/os-release", 64<<10)
	if err != nil {
		return systemUpdatePolicy{}, err
	}
	var version string
	for line := range strings.SplitSeq(release, "\n") {
		if v, ok := strings.CutPrefix(line, "IMAGE_VERSION="); ok {
			if version != "" || !installmedia.ValidVersion(v) {
				return systemUpdatePolicy{}, errors.New("invalid image version")
			}
			version = v
		}
	}
	ref, err := read("lib/osixia-atoll/system.ref", 256)
	if err != nil {
		return systemUpdatePolicy{}, err
	}
	raw, err := read("etc/ostree/initramfs-root-binding.key", 128)
	if err != nil {
		return systemUpdatePolicy{}, err
	}
	key, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != raw || version == "" || ref == "" {
		return systemUpdatePolicy{}, errors.New("invalid installed system trust data")
	}
	return systemUpdatePolicy{trusted: key, revoked: revoked, authorizedRef: ref, currentVersion: version}, nil
}

// ISO 9660 addresses at most 2^32 logical blocks of 2048 bytes.
const maxSystemISO = 1 << 43

func updateFile(name string, size uint64) bool {
	if !filepath.IsLocal(name) || path.Clean(name) != name {
		return false
	}
	return (strings.EqualFold(path.Ext(name), ".iso") && size <= maxSystemISO) ||
		(size <= installmedia.MaxManifestSize && strings.HasSuffix(name, "/"+installmedia.UKIDir+"/"+installmedia.ManifestName))
}

func (p systemUpdatePolicy) checkSource(ctx context.Context, src systemSource) (installmedia.Manifest, error) {
	doc, err := src(ctx, installmedia.UKIDir+"/"+installmedia.ManifestName, installmedia.MaxManifestSize)
	if err != nil {
		return installmedia.Manifest{}, err
	}
	defer doc.Close()
	// Finish each reply before the next request on a shared connection.
	raw, err := io.ReadAll(io.LimitReader(doc, installmedia.MaxManifestSize+1))
	if err != nil || len(raw) > installmedia.MaxManifestSize {
		return installmedia.Manifest{}, errors.New("invalid system manifest")
	}
	sig, err := src(ctx, installmedia.UKIDir+"/"+installmedia.SignatureName, ed25519.SignatureSize)
	if err != nil {
		return installmedia.Manifest{}, err
	}
	defer sig.Close()
	return p.verifyManifest(ctx, bytes.NewReader(raw), sig)
}

// systemOrigin is the server the updates come from and the authorities that
// certify it. It proves nothing of what is downloaded.
type systemOrigin struct {
	base        *url.URL
	authorities []byte
}

// The address comes only from the signed document of the MDM, from the
// installation plan of the signed organisation file or from the installed
// image. Never accept a caller's URL, a local download path or a
// trust key. The authorities of the publication certify its own server
// alone, never the one of the organisation.
func chosenSystemOrigin(installed string, chosen policy.UpdateSource, publication []byte) (systemOrigin, error) {
	if chosen != (policy.UpdateSource{}) {
		if err := chosen.Validate(); err != nil {
			return systemOrigin{}, err
		}
		base, err := systemfetch.Base(chosen.URL)
		return systemOrigin{base, chosen.Certificate()}, err
	}
	f, err := os.Open(installed)
	if err != nil {
		return systemOrigin{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 2049))
	if err != nil || len(b) > 2048 {
		return systemOrigin{}, systemfetch.ErrInvalid
	}
	base, err := systemfetch.Base(strings.TrimSuffix(string(b), "\n"))
	return systemOrigin{base, publication}, err
}

func onlineSystemSource(ctx context.Context, chosen policy.UpdateSource, publication []byte, pace *systemDownloadPace) (systemRange, func(), error) {
	origin, err := chosenSystemOrigin("/usr/lib/osixia-atoll/system.url", chosen, publication)
	if err != nil {
		return nil, nil, err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", systemfetch.Socket)
	if err != nil {
		return nil, nil, err
	}
	if uid, err := agentipc.PeerUID(conn); err != nil || uid != 0 {
		conn.Close()
		return nil, nil, systemfetch.ErrInvalid
	}
	return origin.over(ctx, conn, pace)
}

// over reads the source through conn, the downloader at its other end.
func (o systemOrigin) over(ctx context.Context, conn net.Conn, pace *systemDownloadPace) (systemRange, func(), error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	closeSource := func() { stop(); conn.Close() }
	if err := systemfetch.SendTrust(conn, o.base.String(), o.authorities); err != nil {
		closeSource()
		return nil, nil, err
	}
	return pace.wrap(func(ctx context.Context, name string, limit, offset int64) (io.ReadCloser, int64, error) {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		return systemfetch.GetFrom(conn, o.base, name, limit, offset)
	}), closeSource, nil
}

// A single operation owns the channel and the hand-off to systemd.
// Closing a space cancels network work even if the UI has already exited.
type systemOperations struct {
	mu           sync.Mutex
	cancel       context.CancelFunc
	transferring bool
	// away tells that the lid is closed and nobody works: the download in
	// the background waits. background marks one, waited that it was
	// stopped for it.
	away               func() bool
	background, waited bool
	schedule           func(version string, prepared bool) error
	ready              func(installmedia.Manifest) error
	changed            func()
	// returning tells a return to the version before waits for the next
	// start: its slot is not reused meanwhile. nil in tests.
	returning func() bool
	// withheld refuses a version left aside, but to the administrator. nil
	// in tests.
	withheld func(version string) error
	// source is the one the download of now reads from, nil when it reads
	// from none, or no more.
	source              *policy.UpdateSource
	readBytes, keyBytes uint64
	lastNotice          time.Time
	// planned is the source of the installation plan (plannedSource).
	planned policy.UpdateSource
}

func (s *systemOperations) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
}

// Interrupt even a stalled network read. Once handed off, let the
// isolated service finish its current step and check power before the next.
func (s *systemOperations) stopTransfer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.transferring && s.cancel != nil {
		s.cancel()
	}
}

// inBackground marks the operation of now as the download of the system from
// the network, which nobody waits for, unlike a key read or written.
func (s *systemOperations) inBackground() {
	s.mu.Lock()
	s.background = true
	s.mu.Unlock()
}

// waits tells whether the download of now must stop until somebody works
// again, and marks it. Once handed off, the preparation ends as it began.
func (s *systemOperations) waits() bool { return s.wait(func() {}) }

// deferDownload stops the download of the system once the lid is closed and
// nobody works: what it has is kept, the interface asks for the rest at the
// unlock (system_resume.go).
func (s *systemOperations) deferDownload() { s.wait(func() { s.cancel() }) }

// wait runs stop, under mu, when the download of now must wait.
func (s *systemOperations) wait(stop func()) bool {
	s.mu.Lock()
	background := s.background && s.transferring
	s.mu.Unlock()
	// Read apart: away takes the locks of others.
	if !background || s.away == nil || !s.away() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.background || !s.transferring {
		return false
	}
	s.waited = true
	stop()
	return true
}

// deferred tells that the operation of now was stopped by the lid.
func (s *systemOperations) deferred() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waited
}

// readFrom notes the source the operation of now reads from, nil once it has
// all it needs.
func (s *systemOperations) readFrom(source *policy.UpdateSource) {
	s.mu.Lock()
	s.source = source
	s.mu.Unlock()
}

// leaves tells whether the operation of now reads from another source than
// chosen, the one in force: nothing more is read from it.
func (s *systemOperations) leaves(chosen policy.UpdateSource) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.source != nil && *s.source != chosen
}

// sourceChanged stops the download from a source the organisation removed or
// replaced, even stalled. What is verified on the computer stays good.
func (s *systemOperations) sourceChanged(chosen policy.UpdateSource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.source != nil && *s.source != chosen && s.cancel != nil {
		s.cancel()
	}
}

func (s *systemOperations) endTransfer() {
	s.mu.Lock()
	s.transferring = false
	s.mu.Unlock()
}

func (s *systemOperations) begin(parent context.Context, timeout time.Duration, transfer bool) (context.Context, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return nil, nil, false
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	s.cancel = cancel
	s.transferring = transfer
	return ctx, func() {
		cancel()
		s.mu.Lock()
		s.cancel = nil
		s.transferring, s.background, s.waited = false, false, false
		s.source = nil
		s.readBytes, s.keyBytes = 0, 0
		s.lastNotice = time.Time{}
		s.mu.Unlock()
	}, true
}

var errSystemBusy = errors.New("Une mise à jour est déjà en cours.")

var errSystemChanged = errors.New("system version changed after confirmation")

func (s *systemOperations) wrap(lifetime context.Context, call func(context.Context, *agentv1.Request) *agentv1.Response, iso bool, open func() bool, usbNow func() *usbvm.Manager, revoked func() []string, low func() bool, computer func() policy.Computer, applied func() policy.Policy) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action == agentv1.Action_ACTION_ISLET_AUTHORITIES {
			if iso && open() {
				trust, err := loadPublication("/usr/lib/osixia-atoll", systemUpdateParent)
				if err == nil && trust != nil {
					if _, err = systemfetch.Authorities(trust.Authorities, time.Now()); err == nil && ctx.Err() == nil && open() {
						return &agentv1.Response{IsletAuthorities: trust.Authorities}
					}
				}
			}
			return &agentv1.Response{Error: "Impossible de vérifier le serveur des îlots."}
		}
		list := r.Action == agentv1.Action_ACTION_USB_FILES && r.FileKind == agentv1.FileKind_FILE_KIND_SYSTEM_UPDATE
		prepare := r.Action == agentv1.Action_ACTION_PREPARE_SYSTEM_UPDATE
		write := r.Action == agentv1.Action_ACTION_WRITE_SYSTEM_UPDATE_KEY
		if !list && !prepare && !write && r.Action != agentv1.Action_ACTION_CHECK_SYSTEM_UPDATE {
			return call(ctx, r)
		}
		reply := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if reply.Error != "" {
			return reply
		}
		fail := func(msg string) *agentv1.Response { reply.Error = msg; return reply }
		if !iso || !open() {
			return fail("La recherche de mises à jour est indisponible.")
		}
		if prepare && !installmedia.ValidVersion(r.SystemUpdateVersion) {
			return fail("Vérifiez la version avant de préparer la mise à jour.")
		}
		if prepare && s.withheld != nil {
			if err := s.withheld(r.SystemUpdateVersion); err != nil {
				return fail(err.Error())
			}
		}
		// The person of the session asks for the key: her policy says
		// whether she may prepare one (ARCHITECTURE.md 13.3).
		if write {
			rules := applied()
			if !rules.SystemKeyAllowed() {
				return fail("La création d’une clé de mise à jour est interdite " + policy.SetBy(rules.Locked, "prepareUpdateKey") + ".")
			}
		}
		if _, mark := agentipc.CutUSBRef(r.UsbDevice); write && (r.UsbFile != nil || mark == "") {
			return fail("Choisissez une clé pour la mise à jour.")
		}
		var usb *usbvm.Manager
		if list || write || r.UsbFile != nil {
			usb = usbNow()
			if usb == nil {
				return fail(errNoKeys.Error())
			}
		}
		if (prepare || write) && low() {
			return fail("Branchez cet ordinateur avant de préparer la mise à jour.")
		}
		parent, timeout := ctx, agentipc.SlowRequestTime
		if prepare {
			parent, timeout = lifetime, agentipc.TransferRequestTime
		} else if write {
			timeout = agentipc.TransferRequestTime
		}
		op, end, ok := s.begin(parent, timeout, prepare || write)
		if !ok {
			return fail(errSystemBusy.Error())
		}
		defer end()
		if prepare && s.returning != nil && s.returning() {
			return fail("Cet ordinateur revient à la version précédente à son prochain démarrage. Redémarrez-le avant de le mettre à jour.")
		}
		if prepare && r.UsbFile == nil {
			s.inBackground()
		}
		// A preparation begun that fails is written in the audit journal;
		// reason is the word of what comes next. One that waits for the lid
		// did not fail.
		reason := "origin"
		if prepare {
			say := fail
			fail = func(msg string) *agentv1.Response {
				if s.deferred() {
					log.Printf("system update: the download waits, the lid closed")
					return say(msg)
				}
				auditSystemUpdate("prepare", r.SystemUpdateVersion, reason)
				return say(msg)
			}
		}
		if list {
			// A scan would interrupt a batch being written by the USB VM.
			var err error
			reply.UsbFiles, reply.UsbUnreadable, err = listFiles(usb, r.FileKind)
			if err != nil || op.Err() != nil || !open() || usb != usbNow() {
				reply.UsbFiles, reply.UsbUnreadable = nil, nil
				return fail("Impossible de lire la clé.")
			}
			return reply
		}
		p, err := installedUpdatePolicy("/usr", revoked())
		if err != nil {
			return fail("Les informations de mise à jour de cet ordinateur sont indisponibles.")
		}
		online := r.UsbFile == nil
		var source policy.UpdateSource
		if online {
			source = s.chosen(computer())
			s.readFrom(&source)
		}
		valid := func() bool {
			return op.Err() == nil && open() && (usb == nil || usb == usbNow()) && !isletfile.Revoked(p.trusted, revoked()) &&
				(!write || (applied().SystemKeyAllowed() && usb.CanWriteUpdate(r.UsbDevice))) && (!(prepare || write) || !low()) && !s.waits() &&
				(!online || !s.leaves(s.chosen(computer())))
		}
		if !valid() {
			reason = "interrupted"
			return fail("La vérification a été interrompue.")
		}
		trust, err := loadPublication("/usr/lib/osixia-atoll", systemUpdateParent)
		if err != nil {
			return fail("Impossible de vérifier l’origine des mises à jour.")
		}
		var src systemSource
		pace := newSystemDownloadPace(r, computer())
		var get systemRange
		var resume *systemResume
		var done func()
		if r.UsbFile != nil {
			src, err = usbSystemSource(r.UsbFile, usb)
		} else {
			if trust == nil {
				return fail("La recherche en ligne est indisponible.")
			}
			// They certify the server of the publication alone.
			if _, err := systemfetch.Authorities(trust.Authorities, time.Now()); err != nil && source == (policy.UpdateSource{}) {
				return fail("Pour continuer les mises à jour, utilisez une clé de mise à jour récente.")
			}
			get, done, err = onlineSystemSource(op, source, trust.Authorities, pace)
			src = func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
				f, _, err := get(ctx, name, limit, 0)
				return f, err
			}
			resume = &systemResume{root: filepath.Join(systemUpdateParent, "resume"), valid: valid, get: func(ctx context.Context, name string, limit, offset int64) (io.ReadCloser, int64, error) {
				f, start, err := get(ctx, name, limit, offset)
				if err != nil {
					return nil, 0, err
				}
				return systemProgressReader{f, s}, start, nil
			}}
			if err == nil {
				done = sync.OnceFunc(done)
				defer done()
			}
		}
		if err != nil {
			reason = "source"
			return fail("Impossible d’accéder aux mises à jour.")
		}
		if prepare || write {
			src = s.measure(src)
		}
		if trust != nil {
			p.publication, err = refreshPublication(op, src, trust, systemUpdateParent, valid)
			if err != nil {
				return fail("Impossible de vérifier l’origine des mises à jour.")
			}
		}
		if usb == nil && source == (policy.UpdateSource{}) && !bytes.Equal(trust.Authorities, p.publication.authorities) {
			// Retire connections authenticated under the previous CA set.
			done()
			get, done, err = onlineSystemSource(op, source, p.publication.authorities, pace)
			if err != nil {
				reason = "source"
				return fail("Impossible d’accéder aux mises à jour.")
			}
			done = sync.OnceFunc(done)
			defer done()
		}
		if online {
			// All of it read, a change of source no longer matters.
			closeSource := done
			done = func() { closeSource(); s.readFrom(nil) }
		}
		var m installmedia.Manifest
		if write {
			m, err = p.writeSystemKey(op, usb, r.UsbDevice, src, resume, valid, done, s.written)
		} else if prepare {
			m, err = p.prepareFromSource(op, src, resume, valid, func() {
				if done != nil {
					done()
				}
				s.endTransfer()
			}, r.SystemUpdateVersion)
		} else {
			m, err = p.checkSource(op, src)
		}
		if (prepare || write) && err != nil && low() {
			reason = "battery"
			return fail("La batterie est faible. Branchez cet ordinateur avant de réessayer.")
		}
		if systemResultWithheld(prepare && err == nil, valid, func() bool { return isletfile.Revoked(p.trusted, revoked()) }) {
			reason = "interrupted"
			return fail("La vérification a été interrompue.")
		}
		reason = systemUpdateReason(err)
		switch {
		case errors.Is(err, errSystemCurrent) && !prepare && !write && usb == nil:
			if s.schedule != nil && s.schedule("", false) != nil {
				return fail("Impossible d’enregistrer le résultat de la recherche.")
			}
			return reply
		case errors.Is(err, errSystemChanged):
			return fail("La version disponible a changé. Relancez la recherche.")
		case errors.Is(err, errSystemCurrent):
			return fail("Cette version est déjà installée.")
		case errors.Is(err, errSystemOlder):
			return fail("Cette version est plus ancienne que celle de cet ordinateur.")
		case err != nil && roomError(err) != nil:
			agentipc.SetError(reply, roomError(err))
			return reply
		case err != nil && prepare:
			return fail("Impossible de préparer la mise à jour.")
		case err != nil && write:
			return fail("Impossible de préparer la clé de mise à jour. Vérifiez la connexion et la place disponible sur la clé.")
		case err != nil:
			return fail("Impossible de vérifier cette mise à jour.")
		}
		if prepare && s.ready != nil {
			if err := s.ready(m); err != nil {
				reason = "not-recorded"
				return fail("Impossible d’enregistrer la mise à jour.")
			}
		}
		if !write && (prepare || usb == nil) && s.schedule != nil {
			if err := s.schedule(m.Version, prepare); err != nil {
				reason = "not-recorded"
				return fail("Impossible d’enregistrer la mise à jour.")
			}
		}
		reply.SystemUpdateVersion = m.Version
		return reply
	}
}

// A successful preparation has already linked its deployment and copied
// its boot image: record it even if the request ended meanwhile, as an
// agent restart would. Only a revoked key, which restorePrepared and the
// boot selection refuse too, withholds it.
func systemResultWithheld(prepared bool, valid, revoked func() bool) bool {
	if prepared {
		return revoked()
	}
	return !valid()
}

func (p systemUpdatePolicy) prepareFromSource(ctx context.Context, src systemSource, resume *systemResume, valid func() bool, closeTransport func(), expected string) (installmedia.Manifest, error) {
	var empty installmedia.Manifest
	active, err := runningSystemSlot()
	if err != nil {
		return empty, err
	}
	if err = os.MkdirAll(systemUpdateParent, 0700); err != nil {
		return empty, err
	}
	// A previous attempt may have lost its caller while systemd was
	// completing it. Never replace a live unit's input.
	if err = clearSystemInbox(ctx); err != nil {
		return empty, err
	}
	work, err := systemDownloadDir()
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(work)
	stage, err := p.stage(ctx, work, src.guarded(valid), stageTarget{resume: resume, installed: installedSystemRepo, active: active, expected: expected})
	if err != nil {
		return empty, err
	}
	if closeTransport != nil {
		closeTransport()
	}
	if !valid() {
		return empty, context.Canceled
	}
	if err = os.Rename(stage.dir, systemUpdateInbox); err != nil {
		return empty, err
	}
	// A fixed oneshot unit. Wait for its result, never for a caller-supplied job.
	if err = exec.CommandContext(ctx, "/usr/bin/systemctl", "start", "osixia-atoll-system-prepare.service").Run(); err != nil {
		return empty, err
	}
	// systemd also returns success for an unmet unit condition. Match the
	// prepared files to this specific operation before reporting success.
	stage.dir = systemUpdateInbox
	if ok, err := stage.matchesPrepared(systemUpdatePrepared); err != nil || !ok {
		return empty, errors.New("prepared deployment does not match the request")
	}
	if !valid() {
		return empty, context.Canceled
	}
	// A new key of the PCR 11 policy: root bound to it before its UKI goes
	// to the EFI partition, by a fixed unit with the rights it needs
	// (root_lock.go).
	if err = exec.CommandContext(ctx, "/usr/bin/systemctl", "start", "osixia-atoll-root-lock.service").Run(); err != nil {
		return empty, err
	}
	if err = exec.CommandContext(ctx, "/usr/bin/systemctl", "start", "osixia-atoll-system-stage.service").Run(); err != nil {
		return empty, err
	}
	if err = os.RemoveAll(systemUpdateInbox); err != nil {
		return empty, err
	}
	return stage.manifest, nil
}

// Discard only the transient archive. The private network cache is separate.
func systemDownloadDir() (string, error) {
	work := filepath.Join(systemUpdateParent, "downloading")
	if err := os.RemoveAll(work); err != nil {
		return "", err
	}
	return work, os.MkdirAll(work, 0700)
}

func clearSystemInbox(ctx context.Context) error {
	if _, err := os.Lstat(systemUpdateInbox); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := systemUnitsIdle(ctx); err != nil {
		return err
	}
	return os.RemoveAll(systemUpdateInbox)
}

// systemUnitsIdle refuses while a unit of a preparation still runs.
func systemUnitsIdle(ctx context.Context) error {
	for _, unit := range []string{"osixia-atoll-system-stage.service", "osixia-atoll-system-prepare.service", "osixia-atoll-system-release.service"} {
		state, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit).Output()
		if err != nil || (string(state) != "inactive\n" && string(state) != "failed\n") {
			return errors.New("system preparation still active")
		}
	}
	return nil
}

func (src systemSource) guarded(valid func() bool) systemSource {
	return func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
		if !valid() {
			return nil, context.Canceled
		}
		return src(ctx, name, limit)
	}
}

// Report progress through the existing watch. No timer runs while idle.
func (s *systemOperations) advance(read, written int, now time.Time) {
	s.mu.Lock()
	firstWrite := written > 0 && s.keyBytes == 0
	s.readBytes += uint64(read)
	s.keyBytes += uint64(written)
	notify := firstWrite || now.Sub(s.lastNotice) >= time.Second
	if notify {
		s.lastNotice = now
	}
	s.mu.Unlock()
	if notify && s.changed != nil {
		s.changed()
	}
}

func (s *systemOperations) written(n int) { s.advance(0, n, time.Now()) }

type systemProgressReader struct {
	io.ReadCloser
	ops *systemOperations
}

func (r systemProgressReader) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	if n > 0 {
		r.ops.advance(n, 0, time.Now())
	}
	return n, err
}

func (s *systemOperations) measure(src systemSource) systemSource {
	return func(ctx context.Context, name string, limit int64) (io.ReadCloser, error) {
		f, err := src(ctx, name, limit)
		if err != nil {
			return nil, err
		}
		return systemProgressReader{f, s}, nil
	}
}

// Include the same counts on concurrent requests so that an unrelated
// action cannot clear the progress last seen by the watch.
func (s *systemOperations) withProgress(call func(context.Context, *agentv1.Request) *agentv1.Response, open func() bool, computer func() policy.Computer) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		response := call(ctx, r)
		s.mu.Lock()
		read, key := s.readBytes, s.keyBytes
		active := s.cancel != nil
		s.mu.Unlock()
		if !open() {
			return response
		}
		if active {
			response.SystemReadBytes, response.SystemKeyBytes = read, key
		}
		response.SystemSource = s.chosen(computer()).Host()
		return response
	}
}
