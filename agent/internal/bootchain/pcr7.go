package bootchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// The value PCR 7 will have once dbx changes (ARCHITECTURE.md 6.0.1,
// « Liaison au TPM »): the log of the measurements of this start, as the
// firmware wrote it (TCG PC Client Platform Firmware Profile, crypto agile
// format), replayed for PCR 7 in its SHA-256 bank and checked against the
// value the TPM has now, then replayed again with the measure of dbx
// alone made over the new list. Anything else changed in the way the
// firmware measures (a firmware updated with it) is not foreseen: this
// holds for a change of dbx alone.

const (
	// MaxEventLog bounds the log read.
	MaxEventLog = 4 << 20
	// The kinds of events of the log that matter here.
	evNoAction                = 0x00000003
	evEFIVariableDriverConfig = 0x80000001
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

// dbxGUID is EFIImageDB as it is written in UEFI_VARIABLE_DATA.
var dbxGUID = []byte{0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}

// NextPCR7 is the value PCR 7 will have at the next start with next as
// dbx, from log, the measurements of this start, and now, PCR 7 as the
// TPM has it in its SHA-256 bank; measured is the dbx this start
// measured. Refused, never guessed, when the log does not replay to now,
// when it has not exactly one measure of dbx, or when that measure is not
// the SHA-256 of its UEFI_VARIABLE_DATA.
func NextPCR7(log, now, next []byte) (pcr7, measured []byte, err error) {
	events, err := parseEventLog(log)
	if err != nil {
		return nil, nil, err
	}
	at := -1
	var replayed, predicted [sha256.Size]byte
	extend := func(pcr *[sha256.Size]byte, d []byte) {
		*pcr = sha256.Sum256(append(pcr[:], d...))
	}
	for i, e := range events {
		if e.pcr != SealPCR || e.kind == evNoAction {
			continue
		}
		if e.sha256 == nil {
			return nil, nil, fmt.Errorf("%w: an event without SHA-256", errUnforeseen)
		}
		extend(&replayed, e.sha256)
		if e.kind != evEFIVariableDriverConfig {
			extend(&predicted, e.sha256)
			continue
		}
		guid, name, value, ok := variableData(e.data)
		if !ok || !bytes.Equal(guid, dbxGUID) || name != "dbx" {
			extend(&predicted, e.sha256)
			continue
		}
		if at >= 0 {
			return nil, nil, fmt.Errorf("%w: dbx measured twice", errUnforeseen)
		}
		if sum := sha256.Sum256(e.data); !bytes.Equal(sum[:], e.sha256) {
			return nil, nil, fmt.Errorf("%w: dbx measured otherwise", errUnforeseen)
		}
		at, measured = i, value
		data := append([]byte{}, e.data[:len(e.data)-len(value)]...)
		binary.LittleEndian.PutUint64(data[24:], uint64(len(next)))
		sum := sha256.Sum256(append(data, next...))
		extend(&predicted, sum[:])
	}
	if !bytes.Equal(replayed[:], now) {
		return nil, nil, fmt.Errorf("%w: the log does not give PCR 7 as it is", errUnforeseen)
	}
	if at < 0 {
		return nil, nil, fmt.Errorf("%w: dbx not measured", errUnforeseen)
	}
	return predicted[:], measured, nil
}
