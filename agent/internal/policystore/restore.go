package policystore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/osixia/atoll/contracts/orgca"
	"github.com/osixia/atoll/contracts/orgfile"
	"github.com/osixia/atoll/contracts/policy"
	"github.com/osixia/atoll/contracts/strictjson"
)

// What a version of Atoll takes back after a return to it, of the policies
// a later version wrote and it refuses (ARCHITECTURE.md 13.3, « État
// d’Atoll et retour arrière »): before is what it had itself left, left
// what the later one leaves. left is read without what this version does
// not know, only to keep what it revoked since. Each reports whether left
// could be read so.

// FloorsFile keeps, for each document of the MDM a return took back older,
// the revision this computer had applied: no older one comes back.
const FloorsFile = "mdm-floors.json"

const maxFloorsBytes = 8 << 20

// floor is the document a return could not keep: like a document kept, it
// no longer holds back another once its key is revoked or its CA gone.
type floor struct {
	Revision    uint64 `json:"revision"`
	Certificate []byte `json:"certificate"`
}

func floorID(kind, person string) string { return kind + "/" + person }

func parseFloors(data []byte) (map[string]floor, error) {
	floors := map[string]floor{}
	if data == nil {
		return floors, nil
	}
	if err := strictjson.Unmarshal(data, &floors); err != nil || len(floors) > 2*maxPeople {
		return nil, errMDMInvalid
	}
	for id, f := range floors {
		kind, person, ok := strings.Cut(id, "/")
		if !ok || (kind == policy.MDMPerson) != (person != "") || person != "" && !validPerson(person) || f.Revision == 0 {
			return nil, errMDMInvalid
		}
	}
	return floors, nil
}

func (s *Store) loadFloors() (map[string]floor, error) {
	data, err := readPrivate(filepath.Join(s.dir, FloorsFile), maxFloorsBytes)
	if err != nil {
		return nil, err
	}
	return parseFloors(data)
}

// belowFloor tells a document older than the one a return could not keep.
func (s *Store) belowFloor(c policy.CheckedMDM, anchor policy.MDMAnchor, lists *orgca.Lists) bool {
	f, ok := s.floors[floorID(c.Kind, c.Person)]
	return ok && c.Revision < f.Revision && orgca.Certifies(anchor.Authorities, f.Certificate) && !lists.Revokes(anchor.Authorities, f.Certificate)
}

// RestoreOrganization keeps the publisher keys revoked since: before is
// nil when the administrator had given nothing.
func RestoreOrganization(before, left []byte) ([]byte, bool, error) {
	var o policy.Organization
	if before != nil {
		var err error
		if o, err = policy.ParseOrganization(before); err != nil {
			return nil, false, err
		}
	}
	var now struct {
		RevokedKeys []string `json:"revokedKeys"`
	}
	sure := json.Unmarshal(left, &now) == nil
	for _, key := range now.RevokedKeys {
		if !slices.ContainsFunc(o.RevokedKeys, func(k string) bool { return strings.EqualFold(k, key) }) {
			o.RevokedKeys = append(o.RevokedKeys, key)
		}
	}
	if o.Validate() != nil {
		return before, false, nil
	}
	data, err := json.Marshal(o)
	return data, sure, err
}

// looseMDM reads what tells a document of the MDM from another, whatever
// it gives.
func looseMDM(raw []byte) (d policy.MDMDocument, certificate []byte, ok bool) {
	var envelope struct {
		Payload     []byte `json:"payload"`
		Certificate []byte `json:"certificate"`
	}
	ok = json.Unmarshal(raw, &envelope) == nil && json.Unmarshal(envelope.Payload, &d) == nil && d.Revision != 0
	return d, envelope.Certificate, ok
}

// RestoredMDM is the set of the MDM to put back.
type RestoredMDM struct {
	// Files is the whole set, by the path in its directory; Floors, the
	// file FloorsFile, nil for none.
	Files  map[string][]byte
	Floors []byte
	// Bare are the people whose document this version refuses, before
	// holding none of hers.
	Bare []string
	// Sure: everything of left that revokes or counts was read.
	Sure bool
}

// RestoreMDM gives the set of the MDM to put back, from before and left,
// the files of its directory, and floors, the file FloorsFile, in the empty
// directory work, of root alone. A document this version reads stays as it
// is; another gives way to that of before, the last this version could
// apply, its revision then a floor. The CAs in force, those that went and
// the most recent revocation lists stay those of left; a copy of a
// document no longer held does not come back.
func RestoreMDM(work string, before, left map[string][]byte, floors []byte) (RestoredMDM, error) {
	out := RestoredMDM{Sure: true}
	s, err := Open(work)
	if err != nil {
		return out, err
	}
	if s.floors, err = parseFloors(floors); err != nil {
		return out, err
	}
	if len(before) == 0 {
		// Managed since: going on without its MDM would lift everything.
		return out, errors.New("MDM: no set of this version to put back")
	}
	for name, data := range before {
		path := filepath.Join(work, mdmDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return out, err
		}
		if err := writeBytes(path, data); err != nil {
			return out, err
		}
	}
	// The empty directory of the people is no file of the copy.
	if err := os.MkdirAll(filepath.Join(work, mdmDir, peopleDir), 0o700); err != nil {
		return out, err
	}
	if err := s.loadMDM(); err != nil {
		return out, fmt.Errorf("copy: %w", err)
	}
	next, former := s.mdm.clone(), s.mdm.clone()
	var anchor policy.MDMAnchor
	if json.Unmarshal(left[mdmAnchorFile], &anchor) != nil || anchor.Validate() != nil || anchor.Computer != next.anchor.Computer {
		anchor, out.Sure = next.anchor, false
	}
	next.anchor.Authorities = slices.Clone(anchor.Authorities)
	former.anchor.Retired = append(former.anchor.Retired, anchor.Retired...)
	// The organization file holds back older ones by its date.
	if raw := left[mdmOrgFile]; raw != nil {
		if f, err := orgfile.Read(raw, time.Time{}); err == nil && f.Mdm != nil && slices.EqualFunc(f.Authorities, anchor.Authorities, bytes.Equal) {
			next.file, next.fileRaw = f, raw
		} else {
			out.Sure = false
		}
	}
	if next.file != nil && !slices.EqualFunc(next.file.Authorities, anchor.Authorities, bytes.Equal) {
		next.file, next.fileRaw, out.Sure = nil, nil, false
	}
	for name, raw := range left {
		if filepath.Dir(name) != revocationDir {
			continue
		}
		merged, _, err := next.lists.Merge(anchor.Authorities, [][]byte{raw})
		if err != nil {
			out.Sure = false
			continue
		}
		next.lists = merged
	}
	if merged, _, err := next.lists.Merge(anchor.Authorities, nil); err == nil {
		next.lists = merged
	} else {
		return out, err
	}
	for name, raw := range left {
		kind, person := "", ""
		copied := false
		switch dir := filepath.Dir(name); {
		case name == organizationFile:
			kind = policy.MDMOrganization
		case name == computerFile:
			kind = policy.MDMComputer
		case dir == peopleDir || dir == copiesDir:
			kind, copied = policy.MDMPerson, dir == copiesDir
			person = strings.TrimSuffix(filepath.Base(name), ".json")
			if !validPerson(person) {
				out.Sure = false
				continue
			}
		default:
			continue
		}
		if copied {
			if c, err := policy.ReadKeptCopiedMDM(raw, anchor); err == nil {
				next.copies[person] = &mdmDoc{raw: raw, checked: c}
			} else if next.personDoc(person) == nil {
				out.Bare = append(out.Bare, person)
			}
			continue
		}
		if c, err := policy.ReadKeptMDM(raw, anchor); err == nil && c.Kind == kind && c.Person == person {
			next.set(&mdmDoc{raw: raw, checked: c})
			continue
		}
		d, certificate, ok := looseMDM(raw)
		if !ok || d.Kind != kind || d.Person != person {
			out.Sure = false
		} else if d.Revision > s.floors[floorID(kind, person)].Revision {
			s.floors[floorID(kind, person)] = floor{Revision: d.Revision, Certificate: certificate}
		}
		if kind == policy.MDMPerson && next.personDoc(person) == nil {
			out.Bare = append(out.Bare, person)
		}
	}
	for person := range next.copies {
		if left[filepath.Join(copiesDir, person+".json")] == nil && left[filepath.Join(peopleDir, person+".json")] == nil {
			delete(next.copies, person)
		}
	}
	if next.anchor.Retired, err = next.retired(former); err != nil {
		return out, err
	}
	if _, err := s.publishMDM(next); err != nil {
		return out, err
	}
	// Read again whole, as at a start.
	s.mdm = nil
	if err := s.loadMDM(); err != nil {
		return out, err
	}
	out.Files, err = setFiles(filepath.Join(work, mdmDir))
	if err == nil && len(s.floors) != 0 {
		out.Floors, err = json.Marshal(s.floors)
	}
	return out, err
}

// setFiles reads the set just published at dir.
func setFiles(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	return files, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[name], err = readPrivate(path, orgfile.Max+policy.MaxMDMDocument+orgca.MaxRevocationList)
		return err
	})
}
