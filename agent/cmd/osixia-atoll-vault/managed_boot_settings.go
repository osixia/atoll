package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"

	"github.com/osixia/atoll/agent/internal/uefivars"
	vaultv1 "github.com/osixia/atoll/agent/internal/vaultproto/v1"
)

// firmwareTemplate is a template of boot variables of the distribution,
// the one libvirt chose for the islet: never a path of the islet's.
var firmwareTemplate = regexp.MustCompile(`^/usr/share/(?:OVMF|AAVMF|qemu)/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// BootSettings is what check-nvram tells osixia-atoll-agent: the Secure
// Boot settings the boot variables of the islet changed (uefivars.Changed),
// or that it has none yet, made again from the template at its start.
type BootSettings struct {
	Absent  bool     `json:"absent,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// checkBootSettings reads the boot variables of the stopped islet, under
// its account, and compares them with the template r.Argument
// (ARCHITECTURE.md 11.1, « Réglages de démarrage vérifiés à chaque
// démarrage »). The file was written by the islet: neither followed nor
// read past uefivars.MaxStore. Unreadable or malformed, it counts as
// changed: its variables are made again.
func checkBootSettings(r *vaultv1.ManagedBackup) ([]byte, error) {
	if err := validFirmware(r); err != nil {
		return nil, err
	}
	if r.Nvram == "" || !firmwareTemplate.MatchString(r.Argument) {
		return nil, errors.New("invalid managed firmware paths")
	}
	template, err := readStore(r.Argument, -1)
	if err != nil {
		return nil, err
	}
	nvram, err := readStore(r.Nvram, int(r.Uid))
	if errors.Is(err, os.ErrNotExist) {
		return json.Marshal(BootSettings{Absent: true})
	}
	var changed []string
	if err == nil {
		changed, err = uefivars.Changed(nvram, template)
	}
	if err != nil {
		if _, refused := uefivars.Parse(template); refused != nil {
			return nil, refused
		}
		changed = []string{"unreadable"}
	}
	return json.Marshal(BootSettings{Changed: changed})
}

// readStore reads the start of the regular file path, without following a
// link, owned by owner when it is not -1.
func readStore(path string, owner int) ([]byte, error) {
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if owner >= 0 {
		flags |= syscall.O_NOFOLLOW
	}
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || owner >= 0 && int(st.Uid) != owner {
		return nil, errors.New("unexpected boot variables file")
	}
	return io.ReadAll(io.LimitReader(f, uefivars.MaxStore))
}
