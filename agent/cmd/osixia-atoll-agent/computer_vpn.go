package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/policy"
)

// The key of the private network of the computer itself (ARCHITECTURE.md
// 9, « Réseau privé de l’ordinateur »): made on this computer for the first
// network its configuration gives, kept while it gives one, forgotten when
// it no longer does, the next one getting a new key. Sealed by the TPM of
// the computer, bound to no measure of the start; without a TPM, in a file
// of osixia-atoll-agent, reserved to root. While the first start is not
// over, nothing is written in the TPM (tpm_held.go): the key waits, and
// the connection with it. It goes to the VPN VM alone, never to the
// interface, an export nor the MDM. Limits: root of the running computer
// unseals it; without a TPM, it copies it.

// computerVPNKeyFile is the file of the key: the object sealed by the TPM,
// or the key itself without one.
type computerVPNKeyFile struct {
	Version int    `json:"version"`
	Public  []byte `json:"public,omitempty"`
	Private []byte `json:"private,omitempty"`
	Key     []byte `json:"key,omitempty"`
}

// computerVPNKeyRetry spaces the tries of a TPM that fails: each change of
// the policy reads the key.
const computerVPNKeyRetry = time.Minute

type computerVPNKey struct {
	path string
	// tpm seals the key, nil without a TPM; held, the first start not over,
	// nothing is written in it.
	tpm  recoverykey.Sealer
	held bool

	mu        sync.Mutex
	key       string
	forgotten bool
	failed    time.Time
	now       func() time.Time
}

// get gives the key in base64, made the first time; want false forgets it.
// Empty while it cannot be read or made: the connection waits.
func (k *computerVPNKey) get(want bool) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !want {
		// Forgotten once: each derivation asks again, without a network.
		if k.forgotten {
			return ""
		}
		k.key = ""
		if err := os.Remove(k.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("network: key of the private network of the computer not forgotten: %v", err)
			return ""
		}
		k.forgotten = true
		return ""
	}
	k.forgotten = false
	if k.key != "" {
		return k.key
	}
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	if !k.failed.IsZero() && now().Sub(k.failed) < computerVPNKeyRetry {
		return ""
	}
	key, err := k.load()
	if err != nil {
		k.failed = now()
		log.Printf("network: key of the private network of the computer: %v", err)
		return ""
	}
	k.failed, k.key = time.Time{}, key
	return key
}

// load reads the key, or makes it when there is none.
func (k *computerVPNKey) load() (string, error) {
	f, err := os.Open(k.path)
	if errors.Is(err, os.ErrNotExist) {
		return k.make()
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 16<<10))
	if err != nil {
		return "", err
	}
	var file computerVPNKeyFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil || file.Version != 1 {
		return "", errors.New("unreadable file")
	}
	raw := file.Key
	if len(file.Public) > 0 {
		if k.tpm == nil {
			return "", errors.New("sealed by a TPM that is gone")
		}
		if raw, err = k.tpm.Unseal(file.Public, file.Private, nil); err != nil {
			return "", err
		}
	}
	if _, err := ecdh.X25519().NewPrivateKey(raw); err != nil {
		return "", errors.New("invalid key")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// make draws a new key and keeps it, sealed by the TPM if there is one.
func (k *computerVPNKey) make() (string, error) {
	if k.tpm != nil && k.held {
		return "", errors.New("first start not over, nothing written in the TPM")
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	raw := private.Bytes()
	file := computerVPNKeyFile{Version: 1}
	if k.tpm != nil {
		if file.Public, file.Private, err = k.tpm.Seal(raw, nil); err != nil {
			return "", err
		}
	} else {
		file.Key = raw
	}
	data, err := json.Marshal(file)
	if err != nil {
		return "", err
	}
	if err := writeComputerVPNKey(k.path, data); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// writeComputerVPNKey writes data at path at once, reserved to root.
func writeComputerVPNKey(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".computer-vpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// computerNet is the private network c gives the computer, with its key,
// nil without one; setBy says who gave it.
func computerNet(c policy.Computer, setBy string, key *computerVPNKey) *vpn.ComputerNet {
	v := c.ComputerVPNNow()
	if v == nil {
		key.get(false)
		return nil
	}
	return &vpn.ComputerNet{Name: v.Name, Endpoint: v.Endpoint, ServerKey: v.ServerKey, AllowedIPs: v.AllowedIPs,
		DNS: v.DNS, DNSDomains: v.DNSDomains, Keepalive: uint32(v.Keepalive), Addresses: v.Addresses,
		PrivateKey: key.get(true), SetBy: setBy}
}
