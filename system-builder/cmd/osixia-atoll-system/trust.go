package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/updatetrust"
)

func readTrustFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, installmedia.MaxTrustSize+1))
	if err != nil || len(data) == 0 || len(data) > installmedia.MaxTrustSize {
		return nil, errors.New("invalid trust file size")
	}
	return data, nil
}

func trustBundle(args []string) error {
	fs := flag.NewFlagSet("trust", flag.ExitOnError)
	in := fs.String("in", "", "directory of signed TUF metadata and authorities.der")
	out := fs.String("out", "", "new publication bundle")
	fs.Parse(args)
	if *in == "" || *out == "" || fs.NArg() != 0 {
		usage()
	}
	var roots [][]byte
	total := 0
	for i := 1; i <= 65; i++ {
		b, err := readTrustFile(filepath.Join(*in, fmt.Sprintf("%d.root.json", i)))
		if i > 1 && errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		total += len(b)
		if total > installmedia.MaxTrustSize || i > 64 {
			return errors.New("publication history too large")
		}
		roots = append(roots, b)
	}
	var files [4][]byte
	for i, name := range []string{"timestamp.json", "snapshot.json", "targets.json", "authorities.der"} {
		data, err := readTrustFile(filepath.Join(*in, name))
		if err != nil {
			return err
		}
		files[i] = data
	}
	data, err := updatetrust.Assemble(roots, files[0], files[1], files[2], files[3], time.Now())
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
