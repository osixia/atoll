package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/osixia/atoll/agent/internal/usbvm"
	"github.com/osixia/atoll/contracts/installmedia"
)

// Download the complete published version, even when this computer already
// has it. Never copy objects from the installed repository to a key.
func (p systemUpdatePolicy) writeSystemKey(ctx context.Context, usb *usbvm.Manager, bus string, src systemSource, resume *systemResume, valid func() bool, closeTransport func(), written func(int)) (installmedia.Manifest, error) {
	var empty installmedia.Manifest
	work, err := systemDownloadDir()
	if err != nil {
		return empty, err
	}
	defer os.RemoveAll(work)
	stage, err := p.stage(ctx, work, src.guarded(valid), stageTarget{forKey: true, resume: resume})
	closeTransport()
	if err != nil {
		return empty, err
	}
	if !valid() {
		return empty, context.Canceled
	}
	var suffix [8]byte
	rand.Read(suffix[:])
	folder := "osixia-atoll-" + stage.manifest.Version + "-" + hex.EncodeToString(suffix[:])
	w, err := usb.NewWrite(bus, folder)
	if err != nil {
		return empty, err
	}
	w.OnWritten = written
	if p.publication == nil {
		return empty, errors.New("missing verified publication")
	}
	stage.publication = p.publication.data
	if err := stage.copySystemKey(w, valid); err != nil {
		return empty, err
	}
	if resume != nil {
		os.RemoveAll(resume.root)
	}
	return stage.manifest, nil
}

type systemKeyWriter interface {
	WriteReader(string, io.Reader, int64) (string, error)
}

// WriteReader pulls one bounded frame at a time. Recheck access for each
// frame, including the last read before publication.
type systemKeyReader struct {
	file  io.Reader
	valid func() bool
}

func (r systemKeyReader) Read(b []byte) (int, error) {
	if !r.valid() {
		return 0, context.Canceled
	}
	return r.file.Read(b)
}

// Only names derived from the verified manifest and inventory may leave
// the computer. The USB scanner finds the version by its manifest, last.
func (stage *systemStage) copySystemKey(w systemKeyWriter, valid func() bool) error {
	m := stage.manifest
	if len(stage.keyObjects) == 0 || m.Validate() != nil {
		return errors.New("incomplete system archive")
	}
	write := func(name string) error {
		if !usbvm.ValidUpdateMember(name) {
			return errors.New("invalid system archive member")
		}
		f, err := os.Open(filepath.Join(stage.dir, name))
		if err != nil {
			return err
		}
		defer f.Close()
		stat, err := f.Stat()
		if err != nil || !stat.Mode().IsRegular() {
			return errors.New("invalid system file")
		}
		_, err = w.WriteReader(name, systemKeyReader{f, valid}, stat.Size())
		return err
	}
	commit := installmedia.RepoDir + "/objects/" + m.Commit[:2] + "/" + m.Commit[2:] + ".commit"
	for _, name := range []string{commit, commit + "meta"} {
		if err := write(name); err != nil {
			return err
		}
	}
	for _, obj := range stage.keyObjects {
		if err := write(installmedia.RepoDir + "/" + obj.relative()); err != nil {
			return err
		}
	}
	if len(stage.publication) > 0 {
		if !valid() {
			return context.Canceled
		}
		if _, err := w.WriteReader(installmedia.UKIDir+"/"+installmedia.TrustName, systemKeyReader{bytes.NewReader(stage.publication), valid}, int64(len(stage.publication))); err != nil {
			return err
		}
	}
	for _, name := range []string{m.UKIs["a"].Name, m.UKIs["b"].Name, installmedia.SignatureName, installmedia.ManifestName} {
		if err := write(installmedia.UKIDir + "/" + name); err != nil {
			return err
		}
	}
	return nil
}
