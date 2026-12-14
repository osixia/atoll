package desktop

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/ui/internal/agentclient"
	"github.com/osixia/atoll/ui/internal/background"
	"github.com/osixia/atoll/ui/internal/hostsettings"
	"github.com/osixia/atoll/ui/internal/personal"
	"github.com/osixia/atoll/ui/internal/preferences"
)

// readBackgroundWithin bounds the reading of a picture on a key, by parts
// through the USB VM, and its drawing again.
const readBackgroundWithin = 2 * time.Minute

// backgroundPart is the size of each part read, as osixia-atoll-agent allows.
const backgroundPart = 128 << 10

// backgroundPath is where the picture of the session account is kept.
func backgroundPath() string { return background.DefaultPath() }

// SetBackground puts the picture f of a key behind the waves of the pages and
// the veils, and on the background of the screens without islet, never the
// bars. Its bytes come from outside: package background decodes them within
// bounds and draws them again.
func (p *API) SetBackground(f USBFile) error {
	if p.app.backgroundImposed() {
		return errImposed
	}
	picture, err := p.readPicture(f)
	if err != nil {
		return err
	}
	return p.app.setBackground(picture)
}

// readPicture reads the picture f of a key, decoded within bounds and drawn
// again by package background.
func (p *API) readPicture(f USBFile) ([]byte, error) {
	if p.app.Agent == nil {
		return nil, errors.New("Choisissez une image sur une clé USB branchée à cet ordinateur.")
	}
	if f.Size > background.MaxFile {
		return nil, errors.New("Cette image est trop lourde : 16 Mo au plus.")
	}
	// The key stays on this computer while it is read, as while its files
	// are listed: an islet does not take it in the middle.
	if host, _ := p.app.Settings.(*hostsettings.Host); host != nil {
		host.HoldStorage(readBackgroundWithin)
		defer host.HoldStorage(holdStorage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), readBackgroundWithin)
	defer cancel()
	file := agentclient.USBFile{BusID: f.BusID, Path: f.Path}
	// Read up to its size, as listed, never past its end: the USB VM
	// cannot answer an empty part (frame.Write refuses an empty message).
	data := make([]byte, 0, f.Size)
	for uint64(len(data)) < f.Size {
		part, err := p.app.Agent.USBRead(ctx, file, uint64(len(data)), uint32(min(f.Size-uint64(len(data)), backgroundPart)))
		if err != nil {
			// The agent says why, for the person: the key in an islet, the
			// keys not answering, the file gone.
			log.Printf("background: %s at %d: %v", f.Path, len(data), err)
			return nil, fmt.Errorf("Cette image n’a pas pu être lue sur la clé : %v", err)
		}
		if len(part) == 0 {
			// Shorter than listed: changed on the key meanwhile.
			return nil, errors.New("Cette image a changé sur la clé. Choisissez-la de nouveau.")
		}
		if data = append(data, part...); len(data) > background.MaxFile {
			return nil, errors.New("Cette image est trop lourde : 16 Mo au plus.")
		}
	}
	picture, err := background.Prepare(data)
	if err != nil {
		log.Printf("background: %s: %v", f.Path, err)
		return nil, errors.New("Ce fichier n’est pas une image PNG ou JPEG lisible. Choisissez-en une autre.")
	}
	return picture, nil
}

// RemoveBackground takes the picture away: the waves on a plain background.
func (p *API) RemoveBackground() error {
	if p.app.backgroundImposed() {
		return errImposed
	}
	return p.app.setBackground(nil)
}

// backgroundImposed tells whether the organisation keeps its picture for
// every person.
func (a *App) backgroundImposed() bool { return a.organizationNow().BackgroundFixed }

func (a *App) setBackground(picture []byte) error {
	path := backgroundPath()
	if path == "" {
		return errors.New("Le fond n’a pas pu être enregistré.")
	}
	if err := background.Save(path, picture); err != nil {
		log.Printf("background: %v", err)
		return errors.New("Le fond n’a pas pu être enregistré.")
	}
	version := int64(0)
	if len(picture) > 0 {
		version = time.Now().UnixNano()
	}
	err := a.Preferences.SetBackground(version)
	a.refreshBackground()
	a.publishAll()
	return err
}

// The picture the policy gives (contracts/policy Background), imposed or
// proposed: osixia-atoll-agent keeps its file under its print and gives it by
// parts; this interface checks the print, decodes it again within bounds as
// one of a key, and keeps it beside the person's under its print. Until it
// is here, no picture.

// servedBackground is the picture the pages are given (BackgroundFile).
var servedBackground atomic.Pointer[string]

// BackgroundFile is the file of the picture behind the waves now: the
// policy's or the person's.
func BackgroundFile() string {
	if p := servedBackground.Load(); p != nil {
		return *p
	}
	return backgroundPath()
}

// servedOrganization is the picture of the organisation, for the page of
// the administration (OrganizationBackgroundFile); empty for none.
var servedOrganization atomic.Pointer[string]

// OrganizationBackgroundFile is the file of the picture of the organisation,
// empty while it gives none or it is not here yet.
func OrganizationBackgroundFile() string {
	if p := servedOrganization.Load(); p != nil {
		return *p
	}
	return ""
}

// policyBackgroundPath is where the picture of the policy of print is kept.
func policyBackgroundPath(print string) string {
	path := backgroundPath()
	if path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(path), "policy-background-"+print+".jpg")
}

// backgroundFromPolicy tells whether the picture is the organisation's, and
// its print, empty for none: kept for every person, or given while the
// person did not choose hers.
func (a *App) backgroundFromPolicy() (print string, given bool) {
	o := a.organizationNow()
	print, _ = policy.FilePrint(o.Background)
	if !o.BackgroundFixed && (print == "" || a.Preferences.Chosen(preferences.ChosenBackground)) {
		return "", false
	}
	return print, true
}

// backgroundNow gives the file of the picture behind the waves and its
// version, 0 for none; a picture of the policy not here yet is asked of
// osixia-atoll-agent, none meanwhile.
func (a *App) backgroundNow() (string, int64) {
	print, given := a.backgroundFromPolicy()
	if !given {
		return backgroundPath(), a.Preferences.Background()
	}
	if print == "" {
		return "", 0
	}
	path := policyBackgroundPath(print)
	if _, err := os.Stat(path); err != nil {
		go a.fetchPolicyBackground(print)
		return "", 0
	}
	version, _ := strconv.ParseInt(print[:15], 16, 64)
	return path, version
}

// servedVersion is the version of the picture served, for while the space
// of the person is set aside (refreshBackground).
var servedVersion atomic.Int64

// refreshBackground serves the picture now and tells every view. While the
// space of the person is set aside, the one served before, nothing of the
// space looked at: the pictures stay as they were until the unlock, which
// refreshes them.
func (a *App) refreshBackground() int64 {
	leave, err := personal.Use()
	if err != nil {
		return servedVersion.Load()
	}
	defer leave()
	path, version := a.backgroundNow()
	servedBackground.Store(&path)
	organization := ""
	if print, ok := policy.FilePrint(a.organizationNow().Background); ok {
		if p := policyBackgroundPath(print); p != "" {
			if _, err := os.Stat(p); err == nil {
				organization = p
			} else {
				go a.fetchPolicyBackground(print)
			}
		}
	}
	servedOrganization.Store(&organization)
	servedVersion.Store(version)
	return version
}

// fetchPolicyBackground reads the picture of print from osixia-atoll-agent, once at
// a time, keeps it, removes those of former policies, then shows it.
func (a *App) fetchPolicyBackground(print string) {
	if a.Agent == nil || !a.policyBackground.TryLock() {
		return
	}
	defer a.policyBackground.Unlock()
	if a.policyBackgroundFailed == print && time.Since(a.policyBackgroundAt) < time.Minute {
		return
	}
	// Through the door on the space, stopped by the lock, which is no
	// failure: the refresh of the unlock asks it again.
	ctx, cancel := context.WithTimeout(context.Background(), readBackgroundWithin)
	defer cancel()
	ctx, leave, err := personal.Enter(ctx)
	if err != nil {
		return
	}
	defer leave()
	failed := true
	defer func() {
		if failed && ctx.Err() != context.Canceled {
			a.policyBackgroundFailed, a.policyBackgroundAt = print, time.Now()
		}
	}()
	path := policyBackgroundPath(print)
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err == nil {
		return
	}
	data, err := a.Agent.PolicyFile(ctx, print)
	if err != nil {
		log.Printf("background: picture of the policy %s: %v", print, err)
		return
	}
	picture, err := background.Prepare(data)
	if err != nil {
		log.Printf("background: picture of the policy %s not readable: %v", print, err)
		return
	}
	if err := background.Save(path, picture); err != nil {
		log.Printf("background: picture of the policy %s: %v", print, err)
		return
	}
	if former, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "policy-background-*.jpg")); len(former) > 0 {
		for _, f := range former {
			if f != path {
				_ = os.Remove(f)
			}
		}
	}
	failed = false
	a.refreshBackground()
	a.publishAll()
}
