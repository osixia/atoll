package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
	"github.com/osixia/atoll/contracts/backups"
	"github.com/osixia/atoll/contracts/strictjson"
)

// A receipt is kept after completion so a lost reply never resets a disk twice.
// All names are derived here; neither a journal nor a request supplies paths.
type diskChange struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Renew bool   `json:"renew,omitempty"`
	Keep  bool   `json:"keep,omitempty"`
}
type diskChangeJournal struct {
	Change diskChange `json:"change"`
	Phase  string     `json:"phase"`
	Names  []string   `json:"names"`
}

const diskChangeFile = "version-change.json"
const diskChangeOld = ".version-old"
const diskChangeNew = ".version-new"

func parseDiskChange(argument, kind string) (diskChange, error) {
	var c diskChange
	if len(argument) > 256 || strictjson.Unmarshal([]byte(argument), &c) != nil || len(c.ID) != 32 || strings.Trim(c.ID, "0123456789abcdef") != "" || c.Kind != kind || c.Keep && !c.Renew || kind == "revert" && (c.Keep || c.Renew) {
		return c, errors.New("invalid disk transaction")
	}
	return c, nil
}

func readDiskChange(root *os.Root) (diskChangeJournal, error) {
	var journal diskChangeJournal
	f, err := root.OpenFile(diskChangeFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
			f.Close()
			return journal, errors.New("invalid disk transaction journal")
		}
		data, e := io.ReadAll(io.LimitReader(f, 4097))
		f.Close()
		if e != nil {
			return journal, e
		}
		if strictjson.Unmarshal(data, &journal) != nil || !slices.Contains([]string{"prepared", "saved", "published", "done"}, journal.Phase) {
			return journal, errors.New("invalid disk transaction journal")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return journal, err
	}
	return journal, nil
}

// An interrupted reset has a durable replacement disk before any old state
// is touched. Only the stopped reset or pre-boot worker may finish it.
func resumeReset(r *vaultv1.ManagedBackup) (bool, error) {
	root, err := os.OpenRoot(filepath.Dir(r.Disk))
	if err != nil {
		return false, err
	}
	defer root.Close()
	j, err := readDiskChange(root)
	if err != nil || j.Phase == "" || j.Phase == "done" || j.Change.Kind != "reset" {
		return false, err
	}
	if r.Action != "reset" && r.Action != "recover" {
		return false, errors.New("Terminez la réinitialisation de cet îlot avant de continuer.")
	}
	if j.Change.Keep || j.Change.Renew || len(j.Change.ID) != 32 || strings.Trim(j.Change.ID, "0123456789abcdef") != "" {
		return false, errors.New("invalid reset transaction")
	}
	return true, changeDisk(r, j.Change, nil, nil)
}

// changeDisk resumes at every rename boundary. The caller holds the service's
// per-islet work lock and keeps QEMU stopped until metadata is committed.
func changeDisk(r *vaultv1.ManagedBackup, change diskChange, create func(string) error, step func(string) error) error {
	root, err := os.OpenRoot(filepath.Dir(r.Disk))
	if err != nil {
		return err
	}
	defer root.Close()
	names := []string{filepath.Base(r.Disk)}
	for _, path := range []string{r.Nvram, r.Tpm} {
		if path != "" {
			if filepath.Dir(path) != filepath.Dir(r.Disk) {
				return errors.New("state outside disk directory")
			}
			names = append(names, filepath.Base(path))
		}
	}
	for _, name := range names {
		if name != "disk.qcow2" && name != "uefi-vars.fd" && name != "tpm" {
			return errors.New("unexpected islet state name")
		}
	}
	syncDir := func(name string) error {
		f, e := root.Open(name)
		if e != nil {
			return e
		}
		defer f.Close()
		return f.Sync()
	}
	exists := func(name string) (bool, error) {
		_, e := root.Lstat(name)
		if errors.Is(e, os.ErrNotExist) {
			return false, nil
		}
		return e == nil, e
	}
	write := func(j diskChangeJournal) error {
		b, e := json.Marshal(j)
		if e != nil {
			return e
		}
		tmp := diskChangeFile + ".next"
		if e = root.Remove(tmp); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		f, e := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		if e == nil {
			e = f.Sync()
		}
		e = errors.Join(e, f.Close())
		if e != nil {
			return e
		}
		if e = root.Rename(tmp, diskChangeFile); e != nil {
			return e
		}
		return syncDir(".")
	}
	journal, err := readDiskChange(root)
	if err != nil {
		return err
	}
	if journal.Phase != "" {
		if journal.Change.ID == change.ID {
			if journal.Change != change || !slices.Equal(journal.Names, names) {
				return errors.New("disk transaction mismatch")
			}
			if journal.Phase == "done" {
				return nil
			}
		} else if journal.Phase != "done" {
			return errors.New("another disk transaction is unfinished")
		} else {
			journal = diskChangeJournal{}
		}
	}
	checkpoint := func(phase string) error {
		journal.Phase = phase
		if err := write(journal); err != nil {
			return err
		}
		if step != nil {
			return step(phase)
		}
		return nil
	}
	next := diskChangeNew
	if change.Kind == "revert" {
		next = "previous"
	}
	if journal.Phase == "" {
		for _, dir := range []string{diskChangeOld, diskChangeNew} {
			if err = root.RemoveAll(dir); err != nil {
				return err
			}
		}
		if change.Kind == "switch" || change.Kind == "reset" {
			if err = root.Mkdir(next, 0700); err != nil {
				return err
			}
			if create == nil {
				return errors.New("missing prepared disk")
			}
			if err = create(filepath.Join(filepath.Dir(r.Disk), next, "disk.qcow2")); err != nil {
				return err
			}
			disk, e := root.Open(filepath.Join(next, "disk.qcow2"))
			if e != nil {
				return e
			}
			e = disk.Sync()
			disk.Close()
			if e != nil {
				return e
			}
			if err = syncDir(next); err != nil {
				return err
			}
		} else {
			st, e := root.Lstat(filepath.Join(next, "disk.qcow2"))
			if e != nil || !st.Mode().IsRegular() {
				return errors.New("no previous disk")
			}
		}
		if err = root.Mkdir(diskChangeOld, 0700); err != nil {
			return err
		}
		journal = diskChangeJournal{Change: change, Names: names}
		if err = checkpoint("prepared"); err != nil {
			return err
		}
	}
	if journal.Phase == "prepared" {
		for _, name := range names {
			old := filepath.Join(diskChangeOld, name)
			moved, e := exists(old)
			if e != nil {
				return e
			}
			if moved {
				continue
			}
			present, e := exists(name)
			if e != nil {
				return e
			}
			if !present {
				if name == "disk.qcow2" {
					return errors.New("current disk missing")
				}
				continue
			}
			if name == "disk.qcow2" && change.Kind == "reset" {
				s := backups.Store{Disk: r.Disk, NVRAM: r.Nvram, TPM: r.Tpm, Machine: r.Machine}
				if err = s.DiscardResetPoints(); err != nil {
					return err
				}
			}
			if err = root.Rename(name, old); err != nil {
				return err
			}
			if err = syncDir(diskChangeOld); err != nil {
				return err
			}
			if err = syncDir("."); err != nil {
				return err
			}
			if step != nil {
				if err = step("saved-" + name); err != nil {
					return err
				}
			}
		}
		if err = checkpoint("saved"); err != nil {
			return err
		}
	}
	if journal.Phase == "saved" {
		for _, name := range names {
			source := filepath.Join(next, name)
			present, e := exists(source)
			if e != nil {
				return e
			}
			if present {
				if live, e := exists(name); e != nil {
					return e
				} else if live {
					return errors.New("unexpected live state during substitution")
				}
				if err = root.Rename(source, name); err != nil {
					return err
				}
				if err = syncDir(next); err != nil {
					return err
				}
				if err = syncDir("."); err != nil {
					return err
				}
			} else if name == "disk.qcow2" {
				if live, e := exists(name); e != nil {
					return e
				} else if !live {
					return errors.New("replacement disk missing")
				}
			}
			if step != nil {
				if err = step("published-" + name); err != nil {
					return err
				}
			}
		}
		if err = checkpoint("published"); err != nil {
			return err
		}
	}
	if journal.Phase == "published" {
		if change.Kind == "switch" && change.Keep {
			if staged, e := exists(diskChangeOld); e != nil {
				return e
			} else if staged {
				if err = root.RemoveAll("previous"); err != nil {
					return err
				}
				if err = root.Rename(diskChangeOld, "previous"); err != nil {
					return err
				}
			} else if kept, e := exists("previous/disk.qcow2"); e != nil {
				return e
			} else if !kept {
				return errors.New("previous disk missing")
			}
		} else {
			if err = root.RemoveAll(diskChangeOld); err != nil {
				return err
			}
			if change.Kind == "revert" || change.Renew {
				if err = root.RemoveAll("previous"); err != nil {
					return err
				}
			}
		}
		if err = root.RemoveAll(diskChangeNew); err != nil {
			return err
		}
		if err = syncDir("."); err != nil {
			return err
		}
		if err = checkpoint("done"); err != nil {
			return err
		}
	}
	return nil
}
