package main

import (
	"bytes"
	"context"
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

	"github.com/osixia/atoll/agent/internal/mdmreport"
	"github.com/osixia/atoll/agent/internal/recoverykey"
	"github.com/osixia/atoll/agent/internal/vpn"
	agentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/agent/v1"
	"github.com/osixia/atoll/contracts/policy"
)

// The key of the private network of the computer itself (ARCHITECTURE.md
// 9, « Réseau privé de l’ordinateur »): made on this computer for the first
// network its configuration gives, kept while it gives one, forgotten when
// it no longer does, the next one getting a new key, as does a network of
// the other type, of WireGuard or of IKEv2; changed at the request of the
// administrator (withComputerKey). Sealed by the TPM of
// the computer, bound to no measure of the start; without a TPM, in a file
// of osixia-atoll-agent, reserved to root. While the first start is not
// over, nothing is written in the TPM (tpm_held.go): the key waits, and
// the connection with it. It goes to the VPN VM alone, never to the
// interface, an export nor the MDM, which get its public half (report).
// Limits: root of the running computer
// unseals it; without a TPM, it copies it.
//
// The certificate the administrator installs on the spot for a network of
// IKEv2 is public and kept in the same file, apart from the configuration,
// which its organisation may impose: it goes with its key, so that a new
// key, a network of the other type or none forgets both at once.

// computerVPNKeyFile is the file of the key: its type, that of the network
// (policy.VPNWireGuard or policy.VPNIKEv2), and the object sealed by the
// TPM, or the key itself without one.
type computerVPNKeyFile struct {
	Version int    `json:"version"`
	Type    string `json:"type"`
	Public  []byte `json:"public,omitempty"`
	Private []byte `json:"private,omitempty"`
	Key     []byte `json:"key,omitempty"`
	// Certificate is the one installed on the spot, in PEM, checked again at
	// each use (vpn.ComputerIKEv2).
	Certificate string `json:"certificate,omitempty"`
}

// maxComputerVPNKeyFile bounds that file, its certificate written in JSON
// included.
const maxComputerVPNKeyFile = 16<<10 + 2*vpn.MaxCA

// computerVPNKeyRetry spaces the tries of a TPM that fails: each change of
// the policy reads the key.
const computerVPNKeyRetry = time.Minute

type computerVPNKey struct {
	path string
	// tpm seals the key, nil without a TPM; held, the first start not over,
	// nothing is written in it.
	tpm  recoverykey.Sealer
	held bool

	mu sync.Mutex
	// kind is the type of the key held, request that of its certificate,
	// of IKEv2, and certificate the one installed on the spot.
	kind, key, request, certificate string

	forgotten bool
	failed    time.Time
	now       func() time.Time
	// write replaces writeComputerVPNKey in the tests.
	write func(path string, data []byte) error
}

// get gives the key for a network of type kind, made the first time: of
// WireGuard, in base64; of IKEv2, PKCS #8 in PEM, with the request of its
// certificate. An empty kind, no network, forgets it. Empty while it cannot
// be read or made: the connection waits.
func (k *computerVPNKey) get(kind string) (key, request string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if kind == "" {
		// Forgotten once: each derivation asks again, without a network.
		if k.forgotten {
			return "", ""
		}
		k.key, k.request, k.certificate = "", "", ""
		if err := os.Remove(k.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("network: key of the private network of the computer not forgotten: %v", err)
			return "", ""
		}
		k.forgotten = true
		return "", ""
	}
	k.forgotten = false
	if k.kind != kind {
		k.kind, k.key, k.request, k.certificate, k.failed = kind, "", "", "", time.Time{}
	}
	if k.key != "" {
		return k.key, k.request
	}
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	if !k.failed.IsZero() && now().Sub(k.failed) < computerVPNKeyRetry {
		return "", ""
	}
	raw, err := k.load()
	if err == nil {
		key, request, err = computerVPNKeyText(kind, raw)
	}
	if err != nil {
		k.failed = now()
		log.Printf("network: key of the private network of the computer: %v", err)
		return "", ""
	}
	k.failed, k.key, k.request = time.Time{}, key, request
	return key, request
}

// computerVPNKeyText gives the key raw of type kind as get does, checked.
func computerVPNKeyText(kind string, raw []byte) (key, request string, err error) {
	if kind == policy.VPNIKEv2 {
		return vpn.ComputerKey(raw)
	}
	if _, err := ecdh.X25519().NewPrivateKey(raw); err != nil {
		return "", "", errors.New("invalid key")
	}
	return base64.StdEncoding.EncodeToString(raw), "", nil
}

// report is the public half of the key get gave, for the MDM; nil without
// one. It neither makes nor forgets a key: only the networks do, from the
// configuration in force.
func (k *computerVPNKey) report() *mdmreport.ComputerVPN {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key == "" {
		return nil
	}
	if k.kind == policy.VPNIKEv2 {
		return &mdmreport.ComputerVPN{Request: k.request}
	}
	raw, err := base64.StdEncoding.DecodeString(k.key)
	if err != nil {
		return nil
	}
	private, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil
	}
	return &mdmreport.ComputerVPN{PublicKey: private.PublicKey().Bytes()}
}

// installed is the certificate installed on the spot for the key get gave,
// empty without one.
func (k *computerVPNKey) installed() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.certificate
}

// install keeps cert, checked and written again by the networks
// (CheckComputerCertificate), beside the key it goes with, in place of the
// former one: the file is replaced at once, the key in it unchanged. A key
// changed since the check refuses it.
func (k *computerVPNKey) install(cert string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.kind != policy.VPNIKEv2 || k.key == "" || !vpn.ComputerCertificateOf(cert, k.key) {
		return errors.New("not a certificate of the key of this computer")
	}
	file, err := k.read()
	if err != nil {
		return err
	}
	if file.Type != k.kind {
		return errors.New("key of another type")
	}
	file.Certificate = cert
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	if err := k.writeFile(data); err != nil {
		return err
	}
	k.certificate = cert
	return nil
}

// read reads the file of the key, strictly.
func (k *computerVPNKey) read() (computerVPNKeyFile, error) {
	var file computerVPNKeyFile
	f, err := os.Open(k.path)
	if err != nil {
		return file, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxComputerVPNKeyFile))
	if err != nil {
		return file, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil || file.Version != 1 {
		return file, errors.New("unreadable file")
	}
	return file, nil
}

// load reads the key, with the certificate installed beside it, or makes it
// when there is none; one of the other type is forgotten first.
func (k *computerVPNKey) load() ([]byte, error) {
	k.certificate = ""
	file, err := k.read()
	if errors.Is(err, os.ErrNotExist) {
		return k.make()
	}
	if err != nil {
		return nil, err
	}
	if file.Type != k.kind {
		if err := os.Remove(k.path); err != nil {
			return nil, err
		}
		return k.make()
	}
	k.certificate = file.Certificate
	if len(file.Public) == 0 {
		return file.Key, nil
	}
	if k.tpm == nil {
		return nil, errors.New("sealed by a TPM that is gone")
	}
	return k.tpm.Unseal(file.Public, file.Private, nil)
}

// make draws a new key and keeps it.
func (k *computerVPNKey) make() ([]byte, error) {
	raw, data, err := k.draw()
	if err != nil {
		return nil, err
	}
	return raw, k.writeFile(data)
}

// change replaces the key by a new one of type kind, its file at once: cut
// at any moment, the computer finds either the former key or the new one,
// whole. It tells whether the key may have changed: not when no new one
// could be made, the former then still used; after a failed write, the next
// get reads which one the file holds.
func (k *computerVPNKey) change(kind string) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.kind != kind {
		k.kind, k.key, k.request, k.certificate = kind, "", "", ""
	}
	raw, data, err := k.draw()
	if err != nil {
		return false, err
	}
	key, request, err := computerVPNKeyText(kind, raw)
	if err != nil {
		return false, err
	}
	k.key, k.request, k.certificate, k.failed, k.forgotten = "", "", "", time.Time{}, false
	if err := k.writeFile(data); err != nil {
		return true, err
	}
	k.key, k.request = key, request
	return true, nil
}

func (k *computerVPNKey) writeFile(data []byte) error {
	if k.write != nil {
		return k.write(k.path, data)
	}
	return writeComputerVPNKey(k.path, data)
}

// draw makes a new key and its file, sealed by the TPM if there is one,
// nothing written.
func (k *computerVPNKey) draw() (raw, data []byte, err error) {
	if k.tpm != nil && k.held {
		return nil, nil, errors.New("first start not over, nothing written in the TPM")
	}
	if k.kind == policy.VPNIKEv2 {
		if raw, err = vpn.NewComputerKey(); err != nil {
			return nil, nil, err
		}
	} else {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		raw = private.Bytes()
	}
	file := computerVPNKeyFile{Version: 1, Type: k.kind}
	if k.tpm != nil {
		if file.Public, file.Private, err = k.tpm.Seal(raw, nil); err != nil {
			return nil, nil, err
		}
	} else {
		file.Key = raw
	}
	data, err = json.Marshal(file)
	return raw, data, err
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
		key.get("")
		return nil
	}
	n := &vpn.ComputerNet{Name: v.Name, Endpoint: v.Endpoint, ServerKey: v.ServerKey, AllowedIPs: v.AllowedIPs,
		DNS: v.DNS, DNSDomains: v.DNSDomains, Keepalive: uint32(v.Keepalive), Addresses: v.Addresses, SetBy: setBy}
	private, request := key.get(v.Type)
	if v.Type == policy.VPNIKEv2 {
		n.IKEv2 = &vpn.ComputerIKEv2{ServerID: v.ServerID, CA: v.CA, PrivateKey: private, Request: request, Certificate: v.Certificate, Installed: key.installed(), Algorithms: v.Algorithms}
	} else {
		n.PrivateKey = private
	}
	return n
}

// computerCertificates are the private networks (vpn.Service), which check
// the certificate given for that of the computer.
type computerCertificates interface {
	CheckComputerCertificate(data []byte) (string, error)
}

// computerSettings are the configurations (policystore.Store).
type computerSettings interface{ Computer() policy.Computer }

// withComputerCertificate installs the certificate of this computer for its
// own private network, ACTION_ENROL_ORG_VPN of vpn.ComputerVPNID, once read
// on its key (withUSB) and in the administrator mode (withAdmin): checked by
// the networks, it is kept beside the key (computerVPNKey.install), a new
// one of the same key in place of the former. Nothing of the configuration
// changes, so that it is permitted under a network the MDM imposes; changed
// then applies it.
func withComputerCertificate(call func(context.Context, *agentv1.Request) *agentv1.Response, networks computerCertificates, key *computerVPNKey, changed func()) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_ENROL_ORG_VPN || r.Id != vpn.ComputerVPNID {
			return call(ctx, r)
		}
		err := installComputerCertificate(networks, key, r)
		if err == nil && changed != nil {
			changed()
		}
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

func installComputerCertificate(networks computerCertificates, key *computerVPNKey, r *agentv1.Request) error {
	if len(r.VpnAddresses) > 0 {
		return errors.New("Ce réseau privé donne lui-même l’adresse de cet ordinateur.")
	}
	cert, err := networks.CheckComputerCertificate([]byte(r.VpnCertificate))
	if err != nil {
		return err
	}
	if err := key.install(cert); err != nil {
		log.Printf("network: certificate of the private network of the computer not installed: %v", err)
		return errComputerCertificateNotKept
	}
	log.Printf("computer-vpn-certificate-installed%s", imputed())
	return nil
}

// computerNetworks are the private networks (vpn.Service), which take the
// new key of the computer.
type computerNetworks interface {
	ComputerKeyChanged(ctx context.Context) error
}

var (
	errComputerVPNLocked          = errors.New("Cet ordinateur est verrouillé. Déverrouillez-le avant de continuer.")
	errComputerVPNNone            = errors.New("Cet ordinateur n’a pas de réseau privé à lui.")
	errComputerKeyKept            = errors.New("La clé de cet ordinateur n’a pas pu être changée : l’ancienne sert toujours. Réessayez dans un instant.")
	errComputerKeyUnsure          = errors.New("La nouvelle clé de cet ordinateur n’a pas pu être gardée. Changez-la de nouveau avant de la donner au serveur.")
	errComputerCertificateNotKept = errors.New("Le certificat de cet ordinateur n’a pas pu être gardé. Réessayez dans un instant.")
	errComputerKeyLate            = errors.New("La clé de cet ordinateur est changée, mais son réseau privé n’a pas pu être relancé. Il reste coupé, et une nouvelle tentative a lieu toute seule.")
)

// withComputerKey changes the key of this computer for its own private
// network, ACTION_CHANGE_COMPUTER_VPN_KEY, in the administrator mode
// (withAdmin), the computer unlocked. The configuration is not touched, so
// that it is permitted under a network the MDM imposes, and the computer
// stays kept within that network whatever fails. Of IKEv2, neither the
// certificate of the configuration nor the one installed goes with the key:
// the connection waits for another one (withComputerCertificate).
func withComputerKey(call func(context.Context, *agentv1.Request) *agentv1.Response, networks computerNetworks, store computerSettings, key *computerVPNKey, locked func() bool) func(context.Context, *agentv1.Request) *agentv1.Response {
	return func(ctx context.Context, r *agentv1.Request) *agentv1.Response {
		if r.Action != agentv1.Action_ACTION_CHANGE_COMPUTER_VPN_KEY {
			return call(ctx, r)
		}
		err := changeComputerKey(ctx, networks, store, key, locked)
		response := call(ctx, &agentv1.Request{ProtocolVersion: r.ProtocolVersion, Action: agentv1.Action_ACTION_SNAPSHOT})
		if err != nil {
			response.Error = err.Error()
		}
		return response
	}
}

func changeComputerKey(ctx context.Context, networks computerNetworks, store computerSettings, key *computerVPNKey, locked func() bool) error {
	if locked() {
		return errComputerVPNLocked
	}
	v := store.Computer().ComputerVPNNow()
	if v == nil {
		return errComputerVPNNone
	}
	changed, err := key.change(v.Type)
	if err != nil {
		log.Printf("network: key of the private network of the computer not changed: %v", err)
		if !changed {
			return errComputerKeyKept
		}
	} else {
		log.Printf("computer-vpn-key-changed%s", imputed())
	}
	// Not cut by an interface that leaves: the former key goes from the VPN
	// VM in any case.
	applied := networks.ComputerKeyChanged(context.WithoutCancel(ctx))
	if err != nil {
		return errComputerKeyUnsure
	}
	if applied != nil {
		log.Printf("network: new key of the computer not applied at once: %v", applied)
		return errComputerKeyLate
	}
	return nil
}
