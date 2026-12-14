// Package accounts looks an account up by its number, as the Linux knows it:
// in /etc/passwd, and in the records of userdb that osixia-atoll-agent
// publishes in /run/userdb for the people of our ISO and the identities of
// the islets (ARCHITECTURE.md 2.1). Go built without cgo reads /etc/passwd
// alone, never NSS: without this, those accounts are unknown to it.
package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// Dir holds the records of userdb, written by root alone.
var Dir = "/run/userdb"

// owner owns the records: root.
var owner uint32

// maxRecord bounds a record read.
const maxRecord = 4096

// record is what a user record of userdb gives that os/user tells.
type record struct {
	UserName      string `json:"userName"`
	RealName      string `json:"realName"`
	UID           *int   `json:"uid"`
	GID           *int   `json:"gid"`
	HomeDirectory string `json:"homeDirectory"`
}

// LookupId is user.LookupId, then the record of userdb named by the number
// uid: user.UnknownUserIdError when neither knows it.
func LookupId(uid string) (*user.User, error) {
	u, err := user.LookupId(uid)
	var unknown user.UnknownUserIdError
	if err == nil || !errors.As(err, &unknown) {
		return u, err
	}
	n, convErr := strconv.Atoi(uid)
	if convErr != nil || n < 0 || strconv.Itoa(n) != uid {
		return nil, err
	}
	r, readErr := readRecord(filepath.Join(Dir, uid+".user"))
	if errors.Is(readErr, fs.ErrNotExist) {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	if r.UID == nil || *r.UID != n || r.GID == nil || *r.GID < 0 || r.UserName == "" {
		return nil, errors.New("accounts: record of userdb not valid for " + uid)
	}
	return &user.User{Uid: uid, Gid: strconv.Itoa(*r.GID), Username: r.UserName, Name: r.RealName, HomeDir: r.HomeDirectory}, nil
}

// readRecord reads a record, bounded, without following a link out of Dir:
// systemd names a record by number with a link to the one by name, in Dir.
func readRecord(path string) (record, error) {
	var r record
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return r, err
	}
	if filepath.Dir(target) != filepath.Clean(Dir) {
		return r, errors.New("accounts: record of userdb outside " + Dir)
	}
	f, err := os.Open(target)
	if err != nil {
		return r, err
	}
	defer f.Close()
	// Root's alone, as osixia-atoll-agent writes them.
	info, err := f.Stat()
	if err != nil {
		return r, err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != owner || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return r, errors.New("accounts: record of userdb not root's")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return r, err
	}
	if len(data) > maxRecord {
		return r, errors.New("accounts: record of userdb too long")
	}
	err = json.NewDecoder(bytes.NewReader(data)).Decode(&r)
	return r, err
}
