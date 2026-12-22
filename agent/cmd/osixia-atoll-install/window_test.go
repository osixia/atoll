package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	installv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/install/v1"
)

func TestCheckChoices(t *testing.T) {
	zoneinfo = t.TempDir()
	os.MkdirAll(filepath.Join(zoneinfo, "Europe"), 0o755)
	os.WriteFile(filepath.Join(zoneinfo, "Europe/Paris"), []byte("TZif"), 0o644)
	disks := []*installv1.Disk{{Id: "vda", Empty: true}, {Id: "sda", Empty: false}}
	good := func() *installv1.Choices {
		return &installv1.Choices{Language: "fr", TimeZone: "Europe/Paris", Keyboard: "ch+fr", Disk: "vda"}
	}
	if err := checkChoices(good(), disks); err != nil {
		t.Fatal(err)
	}
	english := good()
	english.Language, english.Keyboard = "en", "pl"
	if err := checkChoices(english, disks); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*installv1.Choices){
		"removed":     func(c *installv1.Choices) { c.Language = "de" },
		"language":    func(c *installv1.Choices) { c.Language = "xx" },
		"zone":        func(c *installv1.Choices) { c.TimeZone = "Europe/Lyon" },
		"zone path":   func(c *installv1.Choices) { c.TimeZone = "../etc/passwd" },
		"keyboard":    func(c *installv1.Choices) { c.Keyboard = "fr;rm" },
		"disk":        func(c *installv1.Choices) { c.Disk = "sdb" },
		"not erasing": func(c *installv1.Choices) { c.Disk = "sda" },
	} {
		c := good()
		change(c)
		if checkChoices(c, disks) == nil {
			t.Fatal(name, "accepted")
		}
	}
	c := good()
	c.Disk, c.Erase = "sda", true
	if err := checkChoices(c, disks); err != nil {
		t.Fatal(err)
	}
}

// The window waits for a change, installs once in the questions alone,
// turns the computer off at once before the end (the power key), by
// returning once it is done.
func TestWindow(t *testing.T) {
	w := newWindow()
	interrupted := 0
	w.interrupt = func() error { interrupted++; return nil }
	ctx := context.Background()
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_INSTALL, Choices: &installv1.Choices{}}); r.Error == "" {
		t.Fatal("choices taken while checking")
	}
	w.check = func(c *installv1.Choices) error {
		if c.GetDisk() != "vda" {
			return errors.New("Disque inconnu.")
		}
		return nil
	}
	gen := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_STATE}).State.Generation
	go func() {
		time.Sleep(20 * time.Millisecond)
		w.update(func(s *installv1.State) { s.Phase = installv1.Phase_PHASE_QUESTIONS })
	}()
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_STATE, Generation: gen}); r.State.Phase != installv1.Phase_PHASE_QUESTIONS {
		t.Fatal("not woken by the change", r.State)
	}
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_INSTALL, Choices: &installv1.Choices{Disk: "sdb"}}); r.Error == "" {
		t.Fatal("refused choices taken")
	}
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_POWER_OFF}); r.Error != "" || interrupted != 1 {
		t.Fatal("not turned off before the end", r.Error, interrupted)
	}
	select {
	case <-w.off:
		t.Fatal("ended as done")
	default:
	}
	w.interrupt = func() error { return errors.New("refused") }
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_POWER_OFF}); r.Error == "" {
		t.Fatal("turning off refused not said")
	}
	w.interrupt = func() error { interrupted++; return nil }
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_INSTALL, Choices: &installv1.Choices{Disk: "vda"}}); r.Error != "" || r.State.Phase != installv1.Phase_PHASE_INSTALLING {
		t.Fatal(r)
	}
	if c := <-w.chosen; c.Disk != "vda" {
		t.Fatal(c)
	}
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_INSTALL, Choices: &installv1.Choices{Disk: "vda"}}); r.Error == "" {
		t.Fatal("installed twice")
	}
	w.stop(written(errors.New("repart")))
	if st, _ := w.snapshot(); st.Phase != installv1.Phase_PHASE_STOPPED || !st.Written || st.StopTitle == "" {
		t.Fatal(st)
	}
	w.update(func(s *installv1.State) { s.Phase = installv1.Phase_PHASE_DONE })
	if r := w.call(ctx, &installv1.Request{Action: installv1.Action_ACTION_POWER_OFF}); r.Error != "" || interrupted != 1 {
		t.Fatal(r.Error, interrupted)
	}
	<-w.off
}
