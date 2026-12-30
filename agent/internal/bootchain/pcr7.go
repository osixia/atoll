package bootchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unicode/utf16"
)

// The value PCR 7 will have once db, dbx or who signed what starts changes
// (ARCHITECTURE.md 6.0.1, « Liaison au TPM »): the log of the measurements
// of this start, as the firmware wrote it (TCG PC Client Platform Firmware
// Profile, crypto agile format), replayed for PCR 7 in its SHA-256 bank and
// checked against the value the TPM has now, then replayed again with other
// measures of these alone. The firmware measures there db and dbx whole,
// then, for each image it lets start by its signature, the entry of db that
// allowed it (EV_EFI_VARIABLE_AUTHORITY), once for all the images an entry
// allows (EDK II, DxeImageVerificationLib): the loader's, then the UKI's
// when another key signed it. Anything else changed in the way the firmware
// measures (a firmware updated with it) is not foreseen.

const (
	// MaxEventLog bounds the log read.
	MaxEventLog = 4 << 20
	// The kinds of events of the log that matter here.
	evNoAction                = 0x00000003
	evEFIVariableDriverConfig = 0x80000001
	evEFIVariableAuthority    = 0x800000e0
	algSHA256                 = 0x000b
	maxEvent                  = 1 << 20
	maxEvents                 = 1 << 16
)

// errUnforeseen: the log does not tell what PCR 7 will be.
var errUnforeseen = errors.New("PCR 7 cannot be foreseen")

// event is an event of the log: its PCR, kind, SHA-256 digest (nil
// without) and data.
type event struct {
	pcr, kind uint32
	sha256    []byte
	data      []byte
}

// parseEventLog reads a crypto agile log, bounded and checked: it comes
// from the firmware.
func parseEventLog(b []byte) ([]event, error) {
	if len(b) > MaxEventLog {
		return nil, fmt.Errorf("%w: log too large", errUnforeseen)
	}
	r := bytes.NewReader(b)
	u32 := func() (uint32, error) {
		var v uint32
		err := binary.Read(r, binary.LittleEndian, &v)
		return v, err
	}
	// The first event, in the SHA-1 format: the Spec ID event, which gives
	// the size of each digest.
	var head struct {
		PCR, Kind uint32
		Digest    [20]byte
		Size      uint32
	}
	if err := binary.Read(r, binary.LittleEndian, &head); err != nil || head.Kind != evNoAction || head.Size > maxEvent || int(head.Size) > r.Len() {
		return nil, fmt.Errorf("%w: no Spec ID event", errUnforeseen)
	}
	spec := make([]byte, head.Size)
	_, _ = r.Read(spec)
	if len(spec) < 24+4 || string(spec[:16]) != "Spec ID Event03\x00" {
		return nil, fmt.Errorf("%w: not a crypto agile log", errUnforeseen)
	}
	n := binary.LittleEndian.Uint32(spec[24:])
	if n == 0 || n > 8 || len(spec) < 28+4*int(n) {
		return nil, fmt.Errorf("%w: digests of the log", errUnforeseen)
	}
	sizes := map[uint16]int{}
	for i := range int(n) {
		alg := binary.LittleEndian.Uint16(spec[28+4*i:])
		size := int(binary.LittleEndian.Uint16(spec[30+4*i:]))
		if size == 0 || size > 64 {
			return nil, fmt.Errorf("%w: digests of the log", errUnforeseen)
		}
		sizes[alg] = size
	}
	if sizes[algSHA256] != sha256.Size {
		return nil, fmt.Errorf("%w: no SHA-256 bank in the log", errUnforeseen)
	}
	var events []event
	for r.Len() > 0 {
		if len(events) >= maxEvents {
			return nil, fmt.Errorf("%w: too many events", errUnforeseen)
		}
		var e event
		var err error
		var count uint32
		if e.pcr, err = u32(); err != nil {
			return nil, fmt.Errorf("%w: truncated log", errUnforeseen)
		}
		if e.kind, err = u32(); err != nil {
			return nil, fmt.Errorf("%w: truncated log", errUnforeseen)
		}
		if count, err = u32(); err != nil || count == 0 || count > n {
			return nil, fmt.Errorf("%w: digests of an event", errUnforeseen)
		}
		for range int(count) {
			var alg uint16
			if err := binary.Read(r, binary.LittleEndian, &alg); err != nil {
				return nil, fmt.Errorf("%w: truncated log", errUnforeseen)
			}
			size, ok := sizes[alg]
			if !ok || size > r.Len() {
				return nil, fmt.Errorf("%w: digests of an event", errUnforeseen)
			}
			d := make([]byte, size)
			_, _ = r.Read(d)
			if alg == algSHA256 {
				if e.sha256 != nil {
					return nil, fmt.Errorf("%w: digests of an event", errUnforeseen)
				}
				e.sha256 = d
			}
		}
		size, err := u32()
		if err != nil || size > maxEvent || int(size) > r.Len() {
			return nil, fmt.Errorf("%w: truncated log", errUnforeseen)
		}
		e.data = make([]byte, size)
		_, _ = r.Read(e.data)
		events = append(events, e)
	}
	return events, nil
}

// variableData reads the UEFI_VARIABLE_DATA of a measure of a variable:
// its GUID, name and value.
func variableData(b []byte) (guid []byte, name string, value []byte, ok bool) {
	if len(b) < 32 {
		return nil, "", nil, false
	}
	nameLen := binary.LittleEndian.Uint64(b[16:])
	valueLen := binary.LittleEndian.Uint64(b[24:])
	if nameLen > 64 || valueLen > maxEvent || uint64(len(b)) != 32+2*nameLen+valueLen {
		return nil, "", nil, false
	}
	units := make([]uint16, nameLen)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[32+2*i:])
	}
	return b[:16], string(utf16.Decode(units)), b[32+2*nameLen:], true
}

// imageDBGUID is EFIImageDB as it is written in UEFI_VARIABLE_DATA.
var imageDBGUID = []byte{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}

// Measured is what PCR 7 measures that a change of ours touches: db and dbx
// whole, and Authorities, the entries of db (EFI_SIGNATURE_DATA) that
// allowed the images started, in the order of their first image.
type Measured struct {
	DB, DBX     []byte
	Authorities [][]byte
}

// Authorities are the measures of a start whose loader and UKI are allowed
// by these entries of db: one when they are the same.
func Authorities(loader, uki []byte) [][]byte {
	if bytes.Equal(loader, uki) {
		return [][]byte{loader}
	}
	return [][]byte{loader, uki}
}

// Equal tells whether both give the same PCR 7.
func (m Measured) Equal(o Measured) bool {
	return bytes.Equal(m.DB, o.DB) && bytes.Equal(m.DBX, o.DBX) && slices.EqualFunc(m.Authorities, o.Authorities, bytes.Equal)
}

// StartLog is the log of the measurements of a start, checked.
type StartLog struct {
	Measured
	// The digests extended in PCR 7, in order, and which are those of db,
	// dbx and the first authority.
	digests     [][]byte
	db, dbx, at int
	// authorities: why the authorities cannot be foreseen, nil when they
	// can.
	authorities error
}

// ReadStart reads log, the measurements of this start, and checks it
// against now, PCR 7 as the TPM has it in its SHA-256 bank. Refused, never
// guessed, when the log does not replay to now, or when it has not exactly
// one measure of db and one of dbx, each the SHA-256 of its
// UEFI_VARIABLE_DATA.
func ReadStart(log, now []byte) (*StartLog, error) {
	events, err := parseEventLog(log)
	if err != nil {
		return nil, err
	}
	s := &StartLog{db: -1, dbx: -1, at: -1}
	last := -1
	for _, e := range events {
		if e.pcr != SealPCR || e.kind == evNoAction {
			continue
		}
		if e.sha256 == nil {
			return nil, fmt.Errorf("%w: an event without SHA-256", errUnforeseen)
		}
		n := len(s.digests)
		s.digests = append(s.digests, e.sha256)
		if e.kind != evEFIVariableDriverConfig && e.kind != evEFIVariableAuthority {
			continue
		}
		guid, name, value, ok := variableData(e.data)
		ok = ok && bytes.Equal(guid, imageDBGUID)
		sum := sha256.Sum256(e.data)
		asData := bytes.Equal(sum[:], e.sha256)
		if e.kind == evEFIVariableAuthority {
			switch {
			case !ok || name != "db" || !asData:
				s.authorities = fmt.Errorf("%w: an image allowed otherwise than by an entry of db", errUnforeseen)
			case last >= 0 && last != n-1:
				s.authorities = fmt.Errorf("%w: measures between those of the images", errUnforeseen)
			}
			if s.at < 0 {
				s.at = n
			}
			last = n
			s.Authorities = append(s.Authorities, value)
			continue
		}
		var place *int
		switch {
		case ok && name == "db":
			place, s.DB = &s.db, value
		case ok && name == "dbx":
			place, s.DBX = &s.dbx, value
		default:
			continue
		}
		if *place >= 0 {
			return nil, fmt.Errorf("%w: %s measured twice", errUnforeseen, name)
		}
		if !asData {
			return nil, fmt.Errorf("%w: %s measured otherwise", errUnforeseen, name)
		}
		*place = n
	}
	if s.db < 0 || s.dbx < 0 {
		return nil, fmt.Errorf("%w: db or dbx not measured", errUnforeseen)
	}
	if !bytes.Equal(replay(s.digests), now) {
		return nil, fmt.Errorf("%w: the log does not give PCR 7 as it is", errUnforeseen)
	}
	return s, nil
}

func replay(digests [][]byte) []byte {
	var pcr [sha256.Size]byte
	for _, d := range digests {
		pcr = sha256.Sum256(append(pcr[:], d...))
	}
	return pcr[:]
}

// variableDigest is the measure of a variable of the image security
// database, or of an entry of it.
func variableDigest(name string, value []byte) []byte {
	units := utf16.Encode([]rune(name))
	b := binary.LittleEndian.AppendUint64(bytes.Clone(imageDBGUID), uint64(len(units)))
	b = binary.LittleEndian.AppendUint64(b, uint64(len(value)))
	for _, u := range units {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	sum := sha256.Sum256(append(b, value...))
	return sum[:]
}

// PCR7 is the value PCR 7 will have at the next start when it measures
// next. Other authorities than those of this start are foreseen only from a
// start that measured one or two, entries of the db it measured, together.
func (s *StartLog) PCR7(next Measured) ([]byte, error) {
	digests := slices.Clone(s.digests)
	digests[s.db] = variableDigest("db", next.DB)
	digests[s.dbx] = variableDigest("dbx", next.DBX)
	if !slices.EqualFunc(s.Authorities, next.Authorities, bytes.Equal) {
		if s.authorities != nil {
			return nil, s.authorities
		}
		if n := len(s.Authorities); n < 1 || n > 2 || len(next.Authorities) == 0 {
			return nil, fmt.Errorf("%w: %d images allowed by the start", errUnforeseen, n)
		}
		entries, err := DBEntries(s.DB)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errUnforeseen, err)
		}
		for _, a := range s.Authorities {
			if !HasEntry(entries, a) {
				return nil, fmt.Errorf("%w: an image allowed by no entry of db", errUnforeseen)
			}
		}
		var measures [][]byte
		for _, a := range next.Authorities {
			measures = append(measures, variableDigest("db", a))
		}
		digests = slices.Replace(digests, s.at, s.at+len(s.Authorities), measures...)
	}
	return replay(digests), nil
}
