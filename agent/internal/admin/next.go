package admin

// The next state, for a computer whose state is counted by the TPM
// (ARCHITECTURE.md 6.0.1, « Protection contre le retour arrière »). It is
// durable beside the state before the counter goes up, then takes its
// place: before the counter goes up, the state of before holds; after, the
// next one alone. A cut in between is ended at the next opening. The next
// state is taken only at the very number of the counter, right after the
// state it replaces; otherwise it is discarded, never used to guess.

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
)

func nextPath(path string) string { return path + ".next" }

// commit makes b, the state a.f at the number after a.generation, the
// state of the computer. An error leaves the next state where it is: only
// the next opening, which reads the counter again, tells whether it holds.
func (a *Admin) commit(b []byte) error {
	next := nextPath(a.path)
	if err := writeFile(next, b); err != nil {
		return err
	}
	n, err := a.increment()
	if err != nil {
		return err
	}
	if n != a.f.Generation {
		return ErrRollback
	}
	return publish(next, a.path)
}

// increment makes the counter go up from a.generation. The TPM may have
// counted and its answer be lost: it is asked again then.
func (a *Admin) increment() (uint64, error) {
	n, err := a.counter.Increment()
	if err != nil {
		read, e := a.counter.Read()
		if e != nil || read == a.generation {
			return 0, err
		}
		n = read
	}
	return n, nil
}

func publish(next, path string) error {
	if err := os.Rename(next, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// resume ends what a cut left at path: f and err are what reads there, the
// result what holds now. pending tells that a next state is left that the
// counter did not reach.
func (a *Admin) resume(f file, err error) (_ file, _ error, pending bool) {
	next, nextErr := readState(nextPath(a.path))
	if errors.Is(nextErr, os.ErrNotExist) {
		return f, err, false
	}
	if nextErr != nil || a.generation == 0 {
		return f, err, true
	}
	first := errors.Is(err, os.ErrNotExist) && a.firstState(next)
	switch {
	case first && next.Generation == a.generation+1:
		// The base of the counter is set, its first state not counted yet:
		// the same one is written again.
		return file{Version: version, Generation: a.generation}, nil, true
	case next.Generation == a.generation && (first || err == nil && f.Generation != 0 && f.Generation+1 == next.Generation):
		if e := publish(nextPath(a.path), a.path); e != nil {
			return f, e, true
		}
		log.Print("administrator: state of before a cut completed")
		return next, nil, false
	}
	return f, err, true
}

// firstState tells whether next is the state of a fresh installation cut
// before it was published, none ever having been.
func (a *Admin) firstState(next file) bool {
	for _, name := range []string{a.path + ".initialized", filepath.Join(filepath.Dir(a.path), "recovery-key.json")} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return reflect.DeepEqual(next, file{Version: version, Generation: next.Generation, Discarded: next.Discarded})
}

// discard drops a next state the counter did not reach. Its number must
// not serve again for another state: an older copy of the disk that holds
// it would be taken at that number. The state of now is thus written twice,
// past that number; Discarded keeps, across a cut, that the second is due.
func (a *Admin) discard() error {
	if !a.f.Discarded {
		a.f.Discarded = true
		if err := a.save(); err != nil {
			return err
		}
	}
	a.f.Discarded = false
	if err := a.save(); err != nil {
		return err
	}
	log.Print("administrator: change cut before it held discarded")
	return nil
}

// tidy removes the temporary files a cut left, never read.
func (a *Admin) tidy() {
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(a.path), ".admin-*"))
	for _, name := range left {
		if err := os.Remove(name); err != nil {
			log.Printf("administrator: temporary file not removed: %v", err)
		}
	}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
