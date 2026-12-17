package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/updatetrust"
)

func readPublication(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, installmedia.MaxTrustSize+1))
	if err != nil || len(b) == 0 || len(b) > installmedia.MaxTrustSize {
		return nil, errors.New("invalid publication data")
	}
	return b, nil
}

func localPublication(dir string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, installmedia.TrustName))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readPublication(f)
}

func loadPublication(usr, state string) (*updatetrust.State, error) {
	installed, err := localPublication(usr)
	if errors.Is(err, os.ErrNotExist) {
		// Offline-only development images have no publication service.
		if _, e := os.Stat(filepath.Join(usr, "system.url")); errors.Is(e, os.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	cached, err := localPublication(state)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return updatetrust.Load(installed, cached)
}

// The trust update is independent of the OS version. Even a computer
// already running that version can recover its publication authorities.
type verifiedPublication struct {
	data        []byte
	authorities []byte
}

func refreshPublication(ctx context.Context, src systemSource, trust *updatetrust.State, state string, valid func() bool) (*verifiedPublication, error) {
	f, err := src(ctx, installmedia.UKIDir+"/"+installmedia.TrustName, installmedia.MaxTrustSize)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readPublication(f)
	if err != nil {
		return nil, err
	}
	updated, err := trust.Refresh(data, time.Now())
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil || !valid() {
		return nil, context.Canceled
	}
	cached, err := localPublication(state)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if !bytes.Equal(cached, data) {
		if err := writeAtomic(filepath.Join(state, installmedia.TrustName), data); err != nil {
			return nil, err
		}
		dir, err := os.Open(state)
		if err != nil {
			return nil, err
		}
		defer dir.Close()
		if err = dir.Sync(); err != nil {
			return nil, err
		}
	}
	return &verifiedPublication{data, updated.Authorities}, nil
}
