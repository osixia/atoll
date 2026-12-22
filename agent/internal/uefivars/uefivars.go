// Package uefivars reads the boot variables of an islet, the variable store
// of its OVMF or AAVMF firmware, and tells whether its Secure Boot settings
// still are those of the template they were made from (ARCHITECTURE.md
// 11.1, « Réglages de démarrage vérifiés à chaque démarrage »).
//
// The store comes from the islet, written by its firmware and by what runs
// in it: it is untrusted. It is read strictly and bounded, never followed:
// one firmware volume of the system NV data, one authenticated variable
// store, variables one after the other, each inside the store.
package uefivars

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"unicode/utf16"
)

// MaxStore bounds what is read of a variables file: the store is at its
// start, 256 KiB in the templates of Debian; the ARM64 file, padded to
// 64 MiB, is read no further.
const MaxStore = 1 << 20

// GUID is an EFI GUID as stored, little-endian fields first.
type GUID [16]byte

func guid(a uint32, b, c uint16, d [8]byte) GUID {
	var g GUID
	binary.LittleEndian.PutUint32(g[0:], a)
	binary.LittleEndian.PutUint16(g[4:], b)
	binary.LittleEndian.PutUint16(g[6:], c)
	copy(g[8:], d[:])
	return g
}

var (
	systemNVData      = guid(0xfff12b8d, 0x7696, 0x4c8b, [8]byte{0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50})
	authenticatedVars = guid(0xaaf32c78, 0x947b, 0x439a, [8]byte{0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92})
	// GlobalVariable holds PK and KEK.
	GlobalVariable = guid(0x8be4df61, 0x93ca, 0x11d2, [8]byte{0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c})
	// ImageSecurityDatabase holds db and dbx.
	ImageSecurityDatabase = guid(0xd719b2cb, 0x3d3a, 0x4596, [8]byte{0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f})
	// SecureBootEnableDisable holds SecureBootEnable, the choice of the
	// firmware menu (« Attempt Secure Boot »).
	SecureBootEnableDisable = guid(0xf0a30bc7, 0xaf08, 0x4556, [8]byte{0x99, 0xc4, 0x00, 0x10, 0x09, 0xc9, 0x3a, 0x44})
	// CustomModeEnable holds CustomMode, under which the keys change
	// without being signed.
	CustomModeEnable = guid(0xc076ec0c, 0x7028, 0x4399, [8]byte{0xa0, 0x72, 0x71, 0xee, 0x5c, 0x44, 0x8b, 0x9f})
	// ShimLock holds MokSBState, shim's own switch for its checks.
	ShimLock = guid(0x605dab50, 0xe046, 0x4300, [8]byte{0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23})
)

// Key names a variable.
type Key struct {
	Name   string
	Vendor GUID
}

// Store is the variables in force of a store: of the copies of one
// variable, the first added, else the first being deleted, as the
// firmware reads them.
type Store map[Key][]byte

const (
	fvHeaderMin     = 56
	storeHeaderSize = 28
	varHeaderSize   = 60
	startID         = 0x55aa
	storeFormatted  = 0x5a
	storeHealthy    = 0xfe
	varAdded        = 0x3f
	varInDeletion   = 0x3e
	maxNameSize     = 1024
)

var errMalformed = errors.New("malformed UEFI variable store")

// Parse reads the variables in force of the store raw, at most MaxStore
// bytes of the start of a variables file.
func Parse(raw []byte) (Store, error) {
	if len(raw) > MaxStore {
		raw = raw[:MaxStore]
	}
	if len(raw) < fvHeaderMin || !bytes.Equal(raw[40:44], []byte("_FVH")) || GUID(raw[16:32]) != systemNVData {
		return nil, errMalformed
	}
	fvLength := binary.LittleEndian.Uint64(raw[32:40])
	headerLength := int(binary.LittleEndian.Uint16(raw[48:50]))
	if headerLength < fvHeaderMin || headerLength%8 != 0 || uint64(headerLength) > fvLength {
		return nil, errMalformed
	}
	end := len(raw)
	if fvLength < uint64(end) {
		end = int(fvLength)
	}
	if headerLength+storeHeaderSize > end {
		return nil, errMalformed
	}
	header := raw[headerLength : headerLength+storeHeaderSize]
	size := int(binary.LittleEndian.Uint32(header[16:20]))
	if GUID(header[0:16]) != authenticatedVars || header[20] != storeFormatted || header[21] != storeHealthy ||
		size < storeHeaderSize || size > end-headerLength {
		return nil, errMalformed
	}
	end = headerLength + size
	added, deleting := Store{}, Store{}
	for offset := headerLength + storeHeaderSize; offset+varHeaderSize <= end; {
		h := raw[offset : offset+varHeaderSize]
		if binary.LittleEndian.Uint16(h[0:2]) != startID {
			// The free space of the store, never written.
			break
		}
		state := h[2]
		nameSize := int(binary.LittleEndian.Uint32(h[36:40]))
		dataSize := int(binary.LittleEndian.Uint32(h[40:44]))
		body := offset + varHeaderSize
		if nameSize < 2 || nameSize > maxNameSize || nameSize%2 != 0 || dataSize < 0 || dataSize > end-body-nameSize {
			return nil, errMalformed
		}
		name, ok := decodeName(raw[body : body+nameSize])
		if !ok {
			return nil, errMalformed
		}
		key := Key{Name: name, Vendor: GUID(h[44:60])}
		data := raw[body+nameSize : body+nameSize+dataSize]
		switch state {
		case varAdded:
			if _, seen := added[key]; !seen {
				added[key] = slices.Clone(data)
			}
		case varInDeletion:
			if _, seen := deleting[key]; !seen {
				deleting[key] = slices.Clone(data)
			}
		}
		offset = (body + nameSize + dataSize + 3) &^ 3
	}
	for key, data := range deleting {
		if _, ok := added[key]; !ok {
			added[key] = data
		}
	}
	return added, nil
}

// decodeName is the UTF-16 name of a variable, ended by its null.
func decodeName(raw []byte) (string, bool) {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	if units[len(units)-1] != 0 {
		return "", false
	}
	units = units[:len(units)-1]
	if slices.Contains(units, 0) {
		return "", false
	}
	return string(utf16.Decode(units)), true
}

// signature is an entry of a signature list: its type and its data, the
// owner it names left aside.
type signature struct {
	kind GUID
	data string
}

// signatures reads the EFI_SIGNATURE_LIST chain of a key database.
func signatures(raw []byte) ([]signature, error) {
	var out []signature
	for len(raw) > 0 {
		if len(raw) < 28 {
			return nil, errMalformed
		}
		kind := GUID(raw[0:16])
		listSize := int(binary.LittleEndian.Uint32(raw[16:20]))
		headerSize := int(binary.LittleEndian.Uint32(raw[20:24]))
		size := int(binary.LittleEndian.Uint32(raw[24:28]))
		if listSize < 28 || listSize > len(raw) || headerSize < 0 || headerSize > listSize-28 || size < 16 ||
			(listSize-28-headerSize)%size != 0 {
			return nil, errMalformed
		}
		for entry := raw[28+headerSize : listSize]; len(entry) > 0; entry = entry[size:] {
			out = append(out, signature{kind: kind, data: string(entry[16:size])})
		}
		raw = raw[listSize:]
	}
	return out, nil
}

// contains tells whether every entry of want is in have.
func contains(have, want []byte) (bool, error) {
	h, err := signatures(have)
	if err != nil {
		return false, err
	}
	w, err := signatures(want)
	if err != nil {
		return false, err
	}
	for _, s := range w {
		if !slices.Contains(h, s) {
			return false, nil
		}
	}
	return true, nil
}

// Changed names what the variables nvram changed of the Secure Boot of
// the template they were made from, none when they keep it:
//
//   - PK, the same as the template's: deleting it turns Secure Boot off,
//     replacing it gives the keys to another;
//   - KEK, db and dbx, each with at least the entries of the template: the
//     firmware and the systems of the islets add to them (new certificates
//     of Microsoft, revocations), no one should take one out;
//   - SecureBootEnable never 0, CustomMode never 1, MokSBState never set:
//     Secure Boot turned off in the menu, keys changed without signature,
//     shim's checks turned off.
//
// A template without PK has no Secure Boot to keep: refused.
func Changed(nvram, template []byte) ([]string, error) {
	t, err := Parse(template)
	if err != nil {
		return nil, err
	}
	pk := Key{"PK", GlobalVariable}
	if _, ok := t[pk]; !ok {
		return nil, errors.New("template without Secure Boot keys")
	}
	n, err := Parse(nvram)
	if err != nil {
		return nil, err
	}
	var changed []string
	if current, ok := n[pk]; !ok || !bytes.Equal(current, t[pk]) {
		changed = append(changed, "PK")
	}
	for _, key := range []Key{{"KEK", GlobalVariable}, {"db", ImageSecurityDatabase}, {"dbx", ImageSecurityDatabase}} {
		want, ok := t[key]
		if !ok {
			continue
		}
		have, present := n[key]
		kept := false
		if present {
			if kept, err = contains(have, want); err != nil {
				// What the islet wrote is not a list of signatures.
				kept = false
			}
		}
		if !kept {
			changed = append(changed, key.Name)
		}
	}
	flag := func(key Key, keep byte) bool {
		data, ok := n[key]
		return ok && (len(data) != 1 || data[0] != keep)
	}
	if flag(Key{"SecureBootEnable", SecureBootEnableDisable}, 1) {
		changed = append(changed, "SecureBootEnable")
	}
	if flag(Key{"CustomMode", CustomModeEnable}, 0) {
		changed = append(changed, "CustomMode")
	}
	if data, ok := n[Key{"MokSBState", ShimLock}]; ok && (len(data) == 0 || data[0] != 0) {
		changed = append(changed, "MokSBState")
	}
	return changed, nil
}
