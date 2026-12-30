package system

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The writes of the Secure Boot variables, signed offline (ARCHITECTURE.md
// 6.0.1, « Écritures signées hors ligne »): enroll, alone, reads the private
// keys of PK and KEK and leaves, in the directory given to the build,
//
//   - PK.auth and KEK.auth, signed by PK, db.auth, signed by KEK: what an
//     installation enrolls, and the db this version brings a computer to;
//   - db-1.auth, db-2.auth…, the lists of db before, the oldest first: by
//     them osixia-atoll-agent knows a computer that has one still, and the
//     installation key gives it back to a computer to repair;
//   - dbx.auth, signed by KEK, when a UKI is revoked.
//
// The build checks them all against the certificates, never signs one.

// MaxDBLists bounds the lists of db kept, that of the version included.
const MaxDBLists = 8

// EnrollOptions are what enroll signs.
type EnrollOptions struct {
	Dir  string // that of the build: certificates, db key, writes
	Keys string // that of PK.key and KEK.key, with their certificates
	// DB are the files of the certificates db is to hold; none: those it
	// holds, or db.crt of Dir at first.
	DB []string
	// Revoked are the UKIs dbx is to revoke; none: those it revokes.
	Revoked []string
	At      time.Time
}

// Enroll signs what is not signed yet, and tells which files it wrote: a
// list left as it is keeps its write, and its time. db goes from a list to
// one that shares a certificate with it, for no computer to be left without
// a key its start needs; dbx is never shortened.
func Enroll(o EnrollOptions) ([]string, error) {
	pk, err := LoadSecureBootKey(o.Keys, "PK")
	if err != nil {
		return nil, err
	}
	kek, err := LoadSecureBootKey(o.Keys, "KEK")
	if err != nil {
		return nil, err
	}
	have, err := readWrites(o.Dir, pk.Cert, kek.Cert)
	if err != nil {
		return nil, err
	}
	// A firmware refuses a write that is not later than the last.
	at := o.At.UTC().Truncate(time.Second)
	last := append(slices.Clone(have.DB), have.others()...)
	for _, e := range last {
		if !at.After(e.at) {
			at = e.at.Add(time.Second)
		}
	}
	var written []string
	put := func(name string, b []byte) error {
		next := filepath.Join(o.Dir, name+".new")
		if err := os.WriteFile(next, b, 0o644); err != nil {
			return err
		}
		written = append(written, name)
		return os.Rename(next, filepath.Join(o.Dir, name))
	}
	for _, k := range []struct {
		name string
		key  SecureBootKey
		have *Enrollment
	}{{"PK", pk, have.PK}, {"KEK", kek, have.KEK}} {
		// The certificate the build checks the writes with.
		if cert, err := LoadSecureBootCert(filepath.Join(o.Dir, k.name+".crt")); errors.Is(err, os.ErrNotExist) {
			if err := put(k.name+".crt", certificatePEM(k.key.Cert.Raw)); err != nil {
				return nil, err
			}
		} else if err != nil {
			return nil, err
		} else if !cert.Equal(k.key.Cert) {
			return nil, fmt.Errorf("%s.crt of %s is not the certificate of the key", k.name, o.Dir)
		}
		if k.have != nil {
			continue
		}
		e, err := authenticated(k.name, efiGlobalVariable, signatureList(k.key.Cert), pk, at)
		if err != nil {
			return nil, err
		}
		if err := put(e.file, e.Payload); err != nil {
			return nil, err
		}
	}
	files := o.DB
	if len(files) == 0 && len(have.DB) == 0 {
		files = []string{filepath.Join(o.Dir, "db.crt")}
	}
	if len(files) != 0 {
		var certs []*x509.Certificate
		for _, f := range files {
			cert, err := LoadSecureBootCert(f)
			if err != nil {
				return nil, err
			}
			certs = append(certs, cert)
		}
		if err := checkDBCerts(certs); err != nil {
			return nil, err
		}
		if err := enrollDB(o.Dir, have.DB, certs, kek, at, put); err != nil {
			return nil, err
		}
	}
	if len(o.Revoked) != 0 {
		e, err := dbxWrite(o.Revoked, kek, at)
		if err != nil {
			return nil, err
		}
		if have.DBX == nil || !bytes.Equal(have.DBX.list, e.list) {
			if have.DBX != nil {
				for _, d := range dbxDigests(have.DBX.list) {
					if !slices.Contains(dbxDigests(e.list), d) {
						return nil, fmt.Errorf("the UKI %s, revoked before, is not in the list: dbx is written whole and never shortened", d)
					}
				}
			}
			if err := put(e.file, e.Payload); err != nil {
				return nil, err
			}
		}
	}
	return written, nil
}

// enrollDB signs the list of certs when db.auth has another, kept then as
// the last of the lists before.
func enrollDB(dir string, have []Enrollment, certs []*x509.Certificate, kek SecureBootKey, at time.Time, put func(string, []byte) error) error {
	list := dbList(certs)
	if n := len(have); n != 0 {
		now := have[n-1]
		if bytes.Equal(now.list, list) {
			return nil
		}
		if !shareCert(now.certs, certs) {
			return errors.New("db: no certificate of the list before: a computer would lose the key its start needs. Add the new certificate beside the one before, and remove that one with a version after")
		}
		if n >= MaxDBLists {
			return fmt.Errorf("db: %d lists already, at most %d", n, MaxDBLists)
		}
		if err := put("db-"+strconv.Itoa(n)+".auth", now.Payload); err != nil {
			return err
		}
	}
	e, err := authenticated("db", efiImageSecurityDB, list, kek, at)
	if err != nil {
		return err
	}
	return put(e.file, e.Payload)
}

func shareCert(a, b []*x509.Certificate) bool {
	return slices.ContainsFunc(a, func(c *x509.Certificate) bool { return slices.ContainsFunc(b, c.Equal) })
}

// checkDBCerts refuses a list a firmware could read otherwise: a
// certificate twice, or two of one name.
func checkDBCerts(certs []*x509.Certificate) error {
	for i, c := range certs {
		for _, o := range certs[:i] {
			if bytes.Equal(c.RawSubject, o.RawSubject) {
				return fmt.Errorf("db: two certificates named %s", c.Subject.CommonName)
			}
		}
	}
	return nil
}

// dbList is the value of db: a list of one X.509 certificate for each.
func dbList(certs []*x509.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, signatureList(c)...)
	}
	return b
}

// dbxWrite is the write of dbx with the UKIs revoked. None is never
// written: an empty write would delete the variable, and the list the
// firmware came with stays as it is.
func dbxWrite(revoked []string, kek SecureBootKey, at time.Time) (Enrollment, error) {
	revoked, err := ParseRevokedUKIs([]byte(strings.Join(revoked, "\n")))
	if err != nil {
		return Enrollment{}, err
	}
	if len(revoked) == 0 {
		return Enrollment{}, errors.New("dbx: no UKI revoked")
	}
	list, err := dbxList(revoked)
	if err != nil {
		return Enrollment{}, err
	}
	return authenticated("dbx", efiImageSecurityDB, list, kek, at)
}

// dbxDigests are the digests of a list dbxList made.
func dbxDigests(list []byte) []string {
	var out []string
	for at := 28; at+48 <= len(list); at += 48 {
		out = append(out, hex.EncodeToString(list[at+16:at+48]))
	}
	return out
}

// signedWrites are those of a directory, checked; PK, KEK and dbx nil
// without, DB the lists before then db.auth.
type signedWrites struct {
	PK, KEK, DBX *Enrollment
	DB           []Enrollment
}

func (w signedWrites) others() []Enrollment {
	var out []Enrollment
	for _, e := range []*Enrollment{w.KEK, w.PK, w.DBX} {
		if e != nil {
			out = append(out, *e)
		}
	}
	return out
}

// readWrites reads the writes of dir, each checked: signed by its signer,
// over the variable it is for, its list as enroll makes it.
func readWrites(dir string, pk, kek *x509.Certificate) (signedWrites, error) {
	var w signedWrites
	read := func(file, name, guid string, signer *x509.Certificate) (*Enrollment, error) {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		e, err := openWrite(name, guid, b, signer)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (osixia-atoll-system enroll signs it, offline)", file, err)
		}
		e.file = file
		return &e, nil
	}
	var err error
	if w.PK, err = read("PK.auth", "PK", efiGlobalVariable, pk); err != nil {
		return w, err
	}
	if w.KEK, err = read("KEK.auth", "KEK", efiGlobalVariable, pk); err != nil {
		return w, err
	}
	for _, k := range []struct {
		e    *Enrollment
		cert *x509.Certificate
	}{{w.PK, pk}, {w.KEK, kek}} {
		if k.e != nil && !bytes.Equal(k.e.list, signatureList(k.cert)) {
			return w, fmt.Errorf("%s: not the certificate %s.crt", k.e.file, k.e.Name)
		}
	}
	found, err := filepath.Glob(filepath.Join(dir, "db-*.auth"))
	if err != nil {
		return w, err
	}
	names := []string{}
	for i := range found {
		names = append(names, "db-"+strconv.Itoa(i+1)+".auth")
	}
	if len(names) >= MaxDBLists {
		return w, fmt.Errorf("db: more than %d lists", MaxDBLists)
	}
	for _, name := range append(names, "db.auth") {
		e, err := read(name, "db", efiImageSecurityDB, kek)
		if err != nil {
			return w, err
		}
		if e == nil {
			if len(names) != 0 {
				return w, fmt.Errorf("%s is missing: the lists of db follow one another without a gap", name)
			}
			break
		}
		if e.certs, err = listCerts(e.list); err != nil {
			return w, fmt.Errorf("%s: %w", name, err)
		}
		if n := len(w.DB); n != 0 {
			before := w.DB[n-1]
			if !e.at.After(before.at) || bytes.Equal(e.list, before.list) || !shareCert(before.certs, e.certs) {
				return w, fmt.Errorf("%s does not follow %s", name, before.file)
			}
		}
		w.DB = append(w.DB, *e)
	}
	if w.DBX, err = read("dbx.auth", "dbx", efiImageSecurityDB, kek); err != nil || w.DBX == nil {
		return w, err
	}
	digests := dbxDigests(w.DBX.list)
	if again, err := dbxList(digests); err != nil || len(digests) == 0 || !bytes.Equal(again, w.DBX.list) {
		return w, errors.New("dbx.auth: not a list of UKIs revoked")
	}
	return w, nil
}

// LoadSignedWrites are the writes the tree of a version carries, from the
// directory given to the build, without a private key of PK or KEK: all
// there, signed, db holding the certificate the build signs with, dbx the
// UKIs revoked, none more nor less.
func LoadSignedWrites(dir string, revoked []string) ([]Enrollment, error) {
	certs := map[string]*x509.Certificate{}
	for _, name := range []string{"PK", "KEK"} {
		cert, err := LoadSecureBootCert(filepath.Join(dir, name+".crt"))
		if err != nil {
			return nil, err
		}
		certs[name] = cert
	}
	db, err := LoadSecureBootKey(dir, "db")
	if err != nil {
		return nil, err
	}
	w, err := readWrites(dir, certs["PK"], certs["KEK"])
	if err != nil {
		return nil, err
	}
	if w.PK == nil || w.KEK == nil || len(w.DB) == 0 {
		return nil, fmt.Errorf("%s: PK.auth, KEK.auth or db.auth is missing: osixia-atoll-system enroll signs them, offline", dir)
	}
	if !slices.ContainsFunc(w.DB[len(w.DB)-1].certs, db.Cert.Equal) {
		return nil, errors.New("db.auth does not hold db.crt: no computer would start what this key signs (osixia-atoll-system enroll -db)")
	}
	revoked, err = ParseRevokedUKIs([]byte(strings.Join(revoked, "\n")))
	if err != nil {
		return nil, err
	}
	var signed []string
	if w.DBX != nil {
		signed = dbxDigests(w.DBX.list)
	}
	if !slices.Equal(signed, revoked) {
		return nil, fmt.Errorf("dbx.auth revokes %d UKIs, not the %d of the list given (-revoked-ukis): osixia-atoll-system enroll -revoked-ukis signs it, offline", len(signed), len(revoked))
	}
	return append(w.DB, w.others()...), nil
}

// openWrite reads the payload of an authenticated write as authenticated
// makes it, and nothing else, and checks its signature by signer.
func openWrite(name, guid string, b []byte, signer *x509.Certificate) (Enrollment, error) {
	const header = 16 + 8 + 16
	if len(b) < header {
		return Enrollment{}, errors.New("too short")
	}
	n := int64(binary.LittleEndian.Uint32(b[16:]))
	if n <= header-16 || n > int64(len(b)-16) || binary.LittleEndian.Uint16(b[20:]) != 0x0200 ||
		binary.LittleEndian.Uint16(b[22:]) != 0x0EF1 || !bytes.Equal(b[24:40], guidBytes(efiCertTypePKCS7)) {
		return Enrollment{}, errors.New("not an authenticated write")
	}
	stamp, p7, list := b[:16], b[header:16+n], b[16+n:]
	at := time.Date(int(binary.LittleEndian.Uint16(stamp)), time.Month(stamp[2]), int(stamp[3]), int(stamp[4]), int(stamp[5]), int(stamp[6]), 0, time.UTC)
	if !bytes.Equal(efiTime(at), stamp) {
		return Enrollment{}, errors.New("not the time of an authenticated write")
	}
	var parsed pkcs7
	if rest, err := asn1.Unmarshal(p7, &parsed); err != nil || len(rest) != 0 {
		return Enrollment{}, errors.New("not a PKCS #7 signature")
	}
	if len(parsed.Content.Signers) != 1 {
		return Enrollment{}, errors.New("not one signature")
	}
	signature := parsed.Content.Signers[0].Signature
	// What it says of its signer and algorithms is what we write.
	if again, err := pkcs7Of(signature, signer); err != nil || !bytes.Equal(again, p7) {
		return Enrollment{}, fmt.Errorf("not signed by %s", signer.Subject.CommonName)
	}
	if err := signer.CheckSignature(x509.SHA256WithRSA, signedBytes(name, guid, stamp, list), signature); err != nil {
		return Enrollment{}, fmt.Errorf("signature by %s: %w", signer.Subject.CommonName, err)
	}
	return Enrollment{Name: name, GUID: guid, Payload: b, at: at, list: list}, nil
}

// listCerts are the certificates of a list dbList made.
func listCerts(list []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for rest := list; len(rest) > 0; {
		if len(rest) < 28+16 {
			return nil, errors.New("not a list of certificates")
		}
		n := int64(binary.LittleEndian.Uint32(rest[16:]))
		if n < 28+16 || n > int64(len(rest)) {
			return nil, errors.New("not a list of certificates")
		}
		cert, err := x509.ParseCertificate(rest[28+16 : n])
		if err != nil {
			return nil, err
		}
		if err := checkSecureBootCert("db", cert); err != nil {
			return nil, err
		}
		certs = append(certs, cert)
		rest = rest[n:]
	}
	if len(certs) == 0 || !bytes.Equal(dbList(certs), list) {
		return nil, errors.New("not a list of certificates of Osixia Atoll")
	}
	return certs, checkDBCerts(certs)
}
