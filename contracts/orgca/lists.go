package orgca

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"maps"
	"math/big"
	"slices"
)

// Lists are the revocation lists (CRL) a computer keeps: one per CA of its
// organization, the most recent by its number, never an older one.
type Lists struct {
	// byAuthority is keyed by the key of the CA, which keeps its lists
	// when its certificate is made again.
	byAuthority map[string]*list
}

type list struct {
	raw     []byte
	number  *big.Int
	revoked map[string]bool
}

// parseList reads der, a list of ca: bounded, Ed25519, signed by ca, a
// number, without a critical extension, of the list or of an entry (a
// delta list, a partial one, an entry of another issuer: none of them is
// ours).
func parseList(der []byte, ca *x509.Certificate) (*list, error) {
	if len(der) == 0 || len(der) > MaxRevocationList {
		return nil, ErrInvalid
	}
	l, err := x509.ParseRevocationList(der)
	if err != nil || l.SignatureAlgorithm != x509.PureEd25519 || l.Number == nil || l.Number.Sign() <= 0 || l.Number.BitLen() > maxNumber {
		return nil, ErrInvalid
	}
	for _, e := range l.Extensions {
		if e.Critical {
			return nil, ErrInvalid
		}
	}
	out := &list{raw: der, number: l.Number, revoked: make(map[string]bool, len(l.RevokedCertificateEntries))}
	for _, entry := range l.RevokedCertificateEntries {
		for _, e := range entry.Extensions {
			if e.Critical {
				return nil, ErrInvalid
			}
		}
		if entry.SerialNumber == nil {
			return nil, ErrInvalid
		}
		out.revoked[entry.SerialNumber.String()] = true
	}
	if !bytes.Equal(l.RawIssuer, ca.RawSubject) || l.CheckSignatureFrom(ca) != nil {
		return nil, ErrUnknownAuthority
	}
	return out, nil
}

// signedBy finds the CA of authorities that signed der: nil, none.
func signedBy(der []byte, cas []*x509.Certificate) (*x509.Certificate, *list, error) {
	for _, ca := range cas {
		l, err := parseList(der, ca)
		switch {
		case err == nil:
			return ca, l, nil
		case !errors.Is(err, ErrUnknownAuthority):
			// Malformed whatever its CA.
			return nil, nil, err
		}
	}
	return nil, nil, ErrUnknownAuthority
}

// ReadLists reads the lists a computer kept, of authorities: each of a CA
// named, one per CA. Written only once checked, one that does not read is
// refused.
func ReadLists(authorities [][]byte, raws [][]byte) (*Lists, error) {
	cas, err := ParseAuthorities(authorities)
	if err != nil {
		return nil, err
	}
	if len(raws) > MaxAuthorities {
		return nil, ErrInvalid
	}
	out := &Lists{byAuthority: map[string]*list{}}
	for _, raw := range raws {
		ca, l, err := signedBy(raw, cas)
		if err != nil {
			return nil, err
		}
		id := string(keyOf(ca))
		if out.byAuthority[id] != nil {
			return nil, ErrInvalid
		}
		out.byAuthority[id] = l
	}
	return out, nil
}

// Merge is l with raws, lists that came with documents: each malformed or
// too large refuses them all; one of a CA that authorities do not name is
// left out, as one not more recent, by its number, than the one kept for
// its CA. l is not changed; nil is no list kept. changed tells whether one
// came more recent.
func (l *Lists) Merge(authorities [][]byte, raws [][]byte) (merged *Lists, changed bool, err error) {
	cas, err := ParseAuthorities(authorities)
	if err != nil {
		return nil, false, err
	}
	if len(raws) > MaxRevocationLists {
		return nil, false, ErrInvalid
	}
	out := &Lists{byAuthority: map[string]*list{}}
	if l != nil {
		maps.Copy(out.byAuthority, l.byAuthority)
	}
	for _, raw := range raws {
		ca, next, err := signedBy(raw, cas)
		if errors.Is(err, ErrUnknownAuthority) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		id := string(keyOf(ca))
		if kept := out.byAuthority[id]; kept != nil && next.number.Cmp(kept.number) <= 0 {
			continue
		}
		out.byAuthority[id] = next
		changed = true
	}
	// The lists of CAs no longer named go.
	for id := range out.byAuthority {
		if !slices.ContainsFunc(cas, func(ca *x509.Certificate) bool { return string(keyOf(ca)) == id }) {
			delete(out.byAuthority, id)
			changed = true
		}
	}
	return out, changed, nil
}

// Raw gives the lists kept, by the key of their CA in hexadecimal, to
// keep them; nil gives none.
func (l *Lists) Raw() map[string][]byte {
	out := map[string][]byte{}
	if l == nil {
		return out
	}
	for id, list := range l.byAuthority {
		out[hex.EncodeToString([]byte(id))] = list.raw
	}
	return out
}

// All gives the lists kept, in the order of the keys of their CAs; nil
// gives none.
func (l *Lists) All() [][]byte {
	raw := l.Raw()
	var out [][]byte
	for _, id := range slices.Sorted(maps.Keys(raw)) {
		out = append(out, raw[id])
	}
	return out
}

// Number is the number of the list kept for the CA of key, nil without.
func (l *Lists) Number(key []byte) *big.Int {
	if l == nil || l.byAuthority[string(key)] == nil {
		return nil
	}
	return new(big.Int).Set(l.byAuthority[string(key)].number)
}

func (l *Lists) revokes(ca, c *x509.Certificate) bool {
	list := l.byAuthority[string(keyOf(ca))]
	return list != nil && list.revoked[c.SerialNumber.String()]
}

// Revokes tells whether the list kept for its CA among authorities
// revokes leaf, its dates aside: a document kept, signed by a key revoked
// since, no longer holds back a newer one by its revision.
func (l *Lists) Revokes(authorities [][]byte, leaf []byte) bool {
	_, err := Verify(leaf, authorities, At{Lists: l})
	return errors.Is(err, ErrRevoked)
}
