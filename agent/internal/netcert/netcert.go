// Package netcert keeps the certificate of the computer for the enterprise
// networks that ask for one instead of an account, Wi-Fi or cable
// (ARCHITECTURE.md 9.5, « Certificat de l’ordinateur »), and its key: one
// for the whole computer, for this use alone, made in its TPM and never out
// of it. Without a TPM, or with one whose owner hierarchy is protected by a
// value Atoll does not know, there is no key, never one in software.
//
// The certificate comes from the configuration of the computer or is
// installed on the spot, kept then beside the key: of those of the key, the
// one in force that expires last serves.
package netcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"sync"
	"time"

	"github.com/osixia/atoll/agent/internal/tpmkey"
	"github.com/osixia/atoll/agent/internal/vpn"
	"github.com/osixia/atoll/contracts/policy"
)

// State is what the sign-in by certificate has or lacks.
type State int

const (
	// Unused: no network asks for it, and there is no key.
	Unused State = iota
	Ready
	// Missing: no certificate of the key yet.
	Missing
	Expired
	Early
	// OtherKey: the certificate of the configuration is that of another key.
	OtherKey
	// Unsupported: no TPM Atoll can use.
	Unsupported
	// Busy: the TPM fails for now, or waits for the end of the first start.
	Busy
	// KeyLost: this TPM no longer loads the key.
	KeyLost
)

// Errors in the words of the administrator.
var (
	errUnsupported = errors.New("Cet ordinateur n’a pas de puce de sécurité utilisable : il ne peut pas se connecter à un réseau par certificat.")
	errBusy        = errors.New("La puce de sécurité de cet ordinateur ne répond pas pour le moment. Réessayez dans une minute.")
	errKeyLost     = errors.New("La clé de cet ordinateur est perdue avec l’ancienne puce de sécurité : changez-la, puis demandez un nouveau certificat.")
	errNoKey       = errors.New("Cet ordinateur n’a pas encore fait de demande : enregistrez-la d’abord sur une clé USB.")
	errOtherKey    = errors.New("Ce certificat n’est pas celui de cet ordinateur : donnez sa demande à qui gère le réseau, puis choisissez le certificat rendu.")
	errNotKept     = errors.New("Ce changement n’a pas pu être gardé. Réessayez dans un instant.")
)

// ErrNotReady refuses a signature without a certificate to use.
var ErrNotReady = errors.New("no certificate in force of the key of the computer")

// retryEvery spaces the tries of a TPM that fails.
const retryEvery = time.Minute

// maxFile bounds the file: the parts of a P-256 key, its request and a
// certificate, written in JSON.
const maxFile = 64 << 10

// file is what is kept, reserved to root: the key as its TPM encrypted it,
// useless elsewhere, its request and the certificate installed, public.
type file struct {
	Version     int    `json:"version"`
	Public      []byte `json:"public"`
	Private     []byte `json:"private"`
	Request     string `json:"request"`
	Certificate string `json:"certificate,omitempty"`
}

// Computer holds the key and the certificate.
type Computer struct {
	// Path is the file of the key.
	Path string
	// TPM makes and holds the key, nil without one; Held, the first start is
	// not over and nothing is written in it.
	TPM  *tpmkey.TPM
	Held bool
	// Configured gives the certificate of the configuration of the computer,
	// in PEM, empty without one.
	Configured func() string
	// Write replaces a file at once, reserved to root.
	Write func(path string, data []byte) error
	// Changed is told of a new state; nil, nobody. Never called with mu held.
	Changed func()
	// Now is time.Now by default.
	Now func() time.Time

	// work serialises what makes, loads or replaces the key; mu guards the
	// rest, never held while the TPM works.
	work sync.Mutex

	mu      sync.Mutex
	read    bool
	kept    file
	public  *ecdsa.PublicKey
	key     *tpmkey.Key
	failure error
	tried   time.Time
	trying  bool
	// parsed keeps the certificates read, by their text: the state of the
	// network asks every two seconds.
	parsed map[string]*x509.Certificate
}

func (c *Computer) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Computer) changed() {
	if c.Changed != nil {
		c.Changed()
	}
}

// open reads the file once, without the TPM. The caller holds mu.
func (c *Computer) open() {
	if c.read {
		return
	}
	c.read = true
	kept, public, err := readFile(c.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		log.Printf("network certificate: key: %v", err)
		c.failure = tpmkey.ErrLost
	default:
		c.kept, c.public = kept, public
	}
}

// readFile reads the file strictly; its public key is that of its request,
// checked against the key the TPM loads (load).
func readFile(path string) (file, *ecdsa.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return file{}, nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile))
	if err != nil {
		return file{}, nil, err
	}
	var kept file
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&kept); err != nil || kept.Version != 1 {
		return file{}, nil, errors.New("unreadable file")
	}
	block, _ := pem.Decode([]byte(kept.Request))
	if block == nil {
		return file{}, nil, errors.New("unreadable request")
	}
	r, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return file{}, nil, err
	}
	public, ok := r.PublicKey.(*ecdsa.PublicKey)
	if !ok || r.CheckSignature() != nil {
		return file{}, nil, errors.New("unreadable request")
	}
	return kept, public, nil
}

// CheckFile tells whether this version reads the file at path, without the
// TPM.
func CheckFile(path string) error {
	_, _, err := readFile(path)
	return err
}

// load gives the key ready to sign, made when there is none and make asks
// for it. The caller holds work.
func (c *Computer) load(make bool) (*tpmkey.Key, error) {
	c.mu.Lock()
	c.open()
	key, kept, public, failure := c.key, c.kept, c.public, c.failure
	c.mu.Unlock()
	switch {
	case key != nil:
		return key, nil
	case c.TPM == nil:
		return nil, tpmkey.ErrOwnerAuth
	case errors.Is(failure, tpmkey.ErrLost):
		return nil, failure
	case public == nil && !make:
		return nil, errNoKey
	case public == nil:
		return c.create()
	}
	key, err := c.TPM.Load(kept.Public, kept.Private)
	if err == nil && !public.Equal(key.Public()) {
		err = tpmkey.ErrLost
	}
	c.note(key, err)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// create makes a key in the TPM and keeps it in place of the former, the
// certificate installed for that one with it: cut at any moment, one of the
// two is whole. The caller holds work.
func (c *Computer) create() (*tpmkey.Key, error) {
	key, kept, err := c.draw()
	if err != nil {
		c.note(nil, err)
		return nil, err
	}
	data, err := json.Marshal(kept)
	if err == nil {
		err = c.Write(c.Path, data)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tried = c.now()
	if err != nil {
		// What the file holds is read again.
		c.read, c.key, c.kept, c.public, c.failure = false, nil, file{}, nil, nil
		return nil, errors.Join(errNotKept, err)
	}
	c.read, c.key, c.kept, c.failure = true, key, kept, nil
	c.public = key.Public().(*ecdsa.PublicKey)
	return key, nil
}

func (c *Computer) draw() (*tpmkey.Key, file, error) {
	if c.TPM == nil {
		return nil, file{}, tpmkey.ErrOwnerAuth
	}
	if c.Held {
		return nil, file{}, errors.New("first start not over, nothing written in the TPM")
	}
	public, private, err := c.TPM.Create()
	if err != nil {
		return nil, file{}, err
	}
	key, err := c.TPM.Load(public, private)
	if err != nil {
		return nil, file{}, err
	}
	request, err := vpn.RequestFor(key)
	if err != nil {
		return nil, file{}, err
	}
	return key, file{Version: 1, Public: public, Private: private, Request: request}, nil
}

// note keeps the result of a try of the TPM.
func (c *Computer) note(key *tpmkey.Key, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil && (c.failure == nil || c.failure.Error() != err.Error()) {
		log.Printf("network certificate: key: %v", err)
	}
	c.key, c.failure, c.tried = key, err, c.now()
}

// Prepare has the key made, or loaded, in the background: a network of the
// policy asks for it. A TPM that failed is tried again every minute at most.
func (c *Computer) Prepare() {
	c.mu.Lock()
	c.open()
	wait := c.TPM == nil || c.key != nil || c.trying || errors.Is(c.failure, tpmkey.ErrLost) ||
		!c.tried.IsZero() && c.now().Sub(c.tried) < retryEvery
	if !wait {
		c.trying = true
	}
	c.mu.Unlock()
	if wait {
		return
	}
	go func() {
		c.work.Lock()
		_, _ = c.load(true)
		c.work.Unlock()
		c.mu.Lock()
		c.trying = false
		c.mu.Unlock()
		c.changed()
	}()
}

// use gives the certificate to use at now, nil without any, and the state.
// The caller holds mu.
func (c *Computer) use(now time.Time) (*x509.Certificate, State) {
	c.open()
	switch {
	case c.TPM == nil, errors.Is(c.failure, tpmkey.ErrOwnerAuth):
		return nil, Unsupported
	case errors.Is(c.failure, tpmkey.ErrLost):
		return nil, KeyLost
	case c.public == nil && c.failure == nil && !c.trying:
		return nil, Unused
	case c.public == nil || c.failure != nil:
		return nil, Busy
	}
	configured := ""
	if c.Configured != nil {
		configured = c.Configured()
	}
	var best *x509.Certificate
	parsed := map[string]*x509.Certificate{}
	state := Missing
	for _, text := range []string{configured, c.kept.Certificate} {
		if text == "" {
			continue
		}
		cert, known := c.parsed[text]
		if !known {
			cert, _ = policy.ReadNetworkCertificate([]byte(text))
		}
		parsed[text] = cert
		if cert == nil || !c.public.Equal(cert.PublicKey) {
			if state == Missing {
				state = OtherKey
			}
			continue
		}
		if best != nil {
			holds, held := policy.NetworkCertificateInForce(cert, now) == nil, policy.NetworkCertificateInForce(best, now) == nil
			if held && !holds || held == holds && !cert.NotAfter.After(best.NotAfter) {
				continue
			}
		}
		best = cert
	}
	c.parsed = parsed
	if best == nil {
		return nil, state
	}
	switch err := policy.NetworkCertificateInForce(best, now); {
	case err == nil:
		return best, Ready
	case policy.ErrNetworkCertificateExpired(err):
		return best, Expired
	default:
		return best, Early
	}
}

// Certificate is the certificate to sign in with now, in DER, and the name
// it gives the network; nil while none is ready. A network asks for it: the
// key is made or tried again meanwhile.
func (c *Computer) Certificate() (der []byte, identity string) {
	c.Prepare()
	c.mu.Lock()
	defer c.mu.Unlock()
	cert, state := c.use(c.now())
	if state != Ready {
		return nil, ""
	}
	return cert.Raw, policy.NetworkIdentity(cert)
}

// Status is what the interface and the MDM know of it: the state, the
// request of the key, and until when the certificate to use holds or held,
// zero without one.
func (c *Computer) Status() (state State, request string, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cert, state := c.use(c.now())
	if cert != nil {
		until = cert.NotAfter
	}
	return state, c.kept.Request, until
}

// Sign signs a SHA-256 digest by the TPM, in DER, only while a certificate
// of the key is in force: who may ask for it is decided by the caller
// (netvm).
func (c *Computer) Sign(digest []byte) ([]byte, error) {
	if len(digest) != crypto.SHA256.Size() {
		return nil, errors.New("not a SHA-256 digest")
	}
	c.mu.Lock()
	_, state := c.use(c.now())
	key := c.key
	c.mu.Unlock()
	if state != Ready {
		return nil, ErrNotReady
	}
	if key == nil {
		c.work.Lock()
		var err error
		key, err = c.load(false)
		c.work.Unlock()
		if err != nil {
			return nil, err
		}
	}
	signature, err := key.Sign(nil, digest, crypto.SHA256)
	if errors.Is(err, tpmkey.ErrLost) || errors.Is(err, tpmkey.ErrOwnerAuth) {
		c.note(nil, err)
		c.changed()
	}
	return signature, err
}

// Request gives the request of the key, made if there is none, and the name
// of its file, that of the print of the key: those of several computers go on
// one USB key.
func (c *Computer) Request() (name string, request []byte, err error) {
	c.work.Lock()
	_, err = c.load(true)
	c.work.Unlock()
	if err != nil {
		return "", nil, worded(err)
	}
	c.changed()
	c.mu.Lock()
	defer c.mu.Unlock()
	return vpn.ComputerName(c.public) + "-reseau.csr", []byte(c.kept.Request), nil
}

// Install keeps the certificate data, of the key and in force, in place of
// the one installed before.
func (c *Computer) Install(data []byte) error {
	cert, err := policy.ReadNetworkCertificate(data)
	if err != nil {
		return err
	}
	c.work.Lock()
	defer c.work.Unlock()
	c.mu.Lock()
	c.open()
	kept, public, failure := c.kept, c.public, c.failure
	c.mu.Unlock()
	switch {
	case c.TPM == nil:
		return errUnsupported
	case errors.Is(failure, tpmkey.ErrLost):
		return errKeyLost
	case public == nil:
		return errNoKey
	case !public.Equal(cert.PublicKey):
		return errOtherKey
	}
	if err := policy.NetworkCertificateInForce(cert, c.now()); err != nil {
		return err
	}
	kept.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	encoded, err := json.Marshal(kept)
	if err == nil {
		err = c.Write(c.Path, encoded)
	}
	if err != nil {
		log.Printf("network certificate: not kept: %v", err)
		return errNotKept
	}
	c.mu.Lock()
	c.kept = kept
	c.mu.Unlock()
	c.changed()
	return nil
}

// Change replaces the key by a new one, the certificate installed forgotten
// with the former, which signs nothing any more; none made, the former stays.
func (c *Computer) Change() error {
	c.work.Lock()
	defer c.work.Unlock()
	c.mu.Lock()
	c.open()
	former, failure := c.public, c.failure
	c.mu.Unlock()
	_, err := c.create()
	if err != nil {
		if former != nil && !errors.Is(err, errNotKept) {
			c.mu.Lock()
			c.failure = failure
			c.mu.Unlock()
		}
		return worded(err)
	}
	c.changed()
	return nil
}

// worded says err to the administrator.
func worded(err error) error {
	log.Printf("network certificate: %v", err)
	switch {
	case errors.Is(err, tpmkey.ErrOwnerAuth):
		return errUnsupported
	case errors.Is(err, tpmkey.ErrLost):
		return errKeyLost
	case errors.Is(err, errNotKept):
		return errNotKept
	}
	return errBusy
}
