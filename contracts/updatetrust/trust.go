// Package updatetrust verifies the publication authorities independently
// of their transport. Only the signed deployment supplies the initial root.
package updatetrust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/osixia/atoll/contracts/installmedia"
	"github.com/osixia/atoll/contracts/strictjson"
	"github.com/osixia/atoll/contracts/systemfetch"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

var errInvalid = errors.New("invalid system publication trust")

// Each publication carries the entire sequence starting at root 1, so a
// removable copy can serve computers that missed different rotations.
type bundle struct {
	Roots       [][]byte `json:"roots"`
	Timestamp   []byte   `json:"timestamp"`
	Snapshot    []byte   `json:"snapshot"`
	Targets     []byte   `json:"targets"`
	Authorities []byte   `json:"authorities"`
}

type State struct {
	bundle
	versions [3]int64
}

func decode(raw []byte) (bundle, error) {
	var b bundle
	if len(raw) > installmedia.MaxTrustSize || strictjson.Unmarshal(raw, &b) != nil || len(b.Roots) == 0 || len(b.Roots) > 64 {
		return bundle{}, errInvalid
	}
	// The envelope preserves exact bytes, including whitespace covered
	// by signed snapshot and timestamp hashes.
	for _, doc := range append(b.Roots[:len(b.Roots):len(b.Roots)], b.Timestamp, b.Snapshot, b.Targets) {
		var envelope struct {
			Signed     json.RawMessage   `json:"signed"`
			Signatures []json.RawMessage `json:"signatures"`
		}
		if strictjson.Unmarshal(doc, &envelope) != nil || len(envelope.Signatures) == 0 || len(envelope.Signatures) > 16 {
			return bundle{}, errInvalid
		}
	}
	return b, nil
}

// Bootstrap is for the build machine, where the release input is trusted.
func Bootstrap(raw []byte, now time.Time) (*State, error) {
	if now.IsZero() {
		return nil, errInvalid
	}
	return verify(nil, raw, now)
}

// Load reauthenticates the local version floors, even when stale. They
// authorize no update. TLS still checks validity at connection time and
// every remote or removable publication must pass Refresh at today's date.
func Load(installed, cached []byte) (*State, error) {
	s, err := verify(nil, installed, time.Time{})
	if err != nil || cached == nil {
		return s, err
	}
	newer, err := verify(s, cached, time.Time{})
	if err == nil {
		return newer, nil
	}
	// A newly booted deployment may already include newer metadata.
	older, e := verify(nil, cached, time.Time{})
	if e == nil && bytes.Equal(older.Roots[0], s.Roots[0]) {
		if _, e = verify(older, installed, time.Time{}); e == nil {
			return s, nil
		}
	}
	return nil, err
}

func (s *State) Refresh(raw []byte, now time.Time) (*State, error) {
	if s == nil || now.IsZero() {
		return nil, errInvalid
	}
	return verify(s, raw, now)
}

// Assemble takes already signed metadata. No private key enters the builder.
func Assemble(roots [][]byte, timestamp, snapshot, targets, authorities []byte, now time.Time) ([]byte, error) {
	b, err := json.Marshal(bundle{roots, timestamp, snapshot, targets, authorities})
	if err != nil {
		return nil, err
	}
	if _, err = Bootstrap(b, now); err != nil {
		return nil, err
	}
	return b, nil
}

func verify(previous *State, raw []byte, now time.Time) (result *State, err error) {
	// A malformed external document must never take down the privileged agent.
	defer func() {
		if recover() != nil {
			result = nil
			err = errInvalid
		}
	}()
	b, err := decode(raw)
	if err != nil {
		return nil, err
	}
	if previous != nil {
		if len(b.Roots) < len(previous.Roots) {
			return nil, errInvalid
		}
		for i, root := range previous.Roots {
			if !bytes.Equal(root, b.Roots[i]) {
				return nil, errInvalid
			}
		}
	}
	t, err := trustedmetadata.New(b.Roots[0])
	if err != nil {
		return nil, err
	}
	t.RefTime = now
	for i, root := range b.Roots {
		if i > 0 {
			if _, err = t.UpdateRoot(root); err != nil {
				return nil, err
			}
		}
		if t.Root.Signed.Version != int64(i+1) {
			return nil, errInvalid
		}
		for _, role := range []string{metadata.ROOT, metadata.TARGETS} {
			r := t.Root.Signed.Roles[role]
			if r == nil || r.Threshold != 2 || len(r.KeyIDs) != 3 {
				return nil, errInvalid
			}
			seen := map[string]bool{}
			for _, id := range r.KeyIDs {
				key := t.Root.Signed.Keys[id]
				if key == nil || key.Type != "ed25519" || key.Scheme != "ed25519" {
					return nil, errInvalid
				}
				pub, e := hex.DecodeString(key.Value.PublicKey)
				if e != nil || len(pub) != ed25519.PublicKeySize || seen[string(pub)] {
					return nil, errInvalid
				}
				seen[string(pub)] = true
			}
		}
		for _, role := range []string{metadata.TIMESTAMP, metadata.SNAPSHOT} {
			r := t.Root.Signed.Roles[role]
			if r == nil || r.Threshold < 1 || r.Threshold > len(r.KeyIDs) {
				return nil, errInvalid
			}
		}
	}
	ts, err := t.UpdateTimestamp(b.Timestamp)
	if err != nil {
		return nil, err
	}
	snap, err := t.UpdateSnapshot(b.Snapshot, false)
	if err != nil {
		return nil, err
	}
	targets, err := t.UpdateTargets(b.Targets)
	if err != nil {
		return nil, err
	}
	ca := targets.Signed.Targets["authorities.der"]
	if ca == nil || len(ca.Hashes["sha256"]) != sha256.Size || ca.VerifyLengthHashes(b.Authorities) != nil {
		return nil, errInvalid
	}
	s := &State{b, [3]int64{ts.Signed.Version, snap.Signed.Version, targets.Signed.Version}}
	for i, v := range s.versions {
		if v < 1 || previous != nil && v < previous.versions[i] {
			return nil, errInvalid
		}
		if previous != nil && v == previous.versions[i] && !bytes.Equal(s.document(i), previous.document(i)) {
			return nil, errInvalid
		}
	}
	if !now.IsZero() {
		if _, err := systemfetch.Authorities(b.Authorities, now); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *State) document(i int) []byte {
	return [][]byte{s.Timestamp, s.Snapshot, s.Targets}[i]
}
