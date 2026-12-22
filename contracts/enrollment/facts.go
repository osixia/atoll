package enrollment

import (
	"unicode"
	"unicode/utf8"

	enrollmentv1 "github.com/osixia/atoll/contracts/gen/go/osixia/atoll/enrollment/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxVersion bounds the version of Atoll a request gives.
	MaxVersion = 64
	// MaxDeviceText bounds each text of the firmware a request gives:
	// manufacturer, model, serial number.
	MaxDeviceText = 128
)

// ValidDeviceText tells whether s may be a text of a request's facts: at
// most limit bytes of printable UTF-8, no control or format character
// (line break, terminal sequence, reversal of the direction of writing);
// empty, when the computer does not know it.
func ValidDeviceText(s string, limit int) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// checkFacts checks what a computer says of itself, nil being nothing
// known, and gives a copy of it.
func checkFacts(f *enrollmentv1.DeviceFacts) (*enrollmentv1.DeviceFacts, bool) {
	if f == nil {
		return &enrollmentv1.DeviceFacts{}, true
	}
	if !ValidDeviceText(f.AtollVersion, MaxVersion) || !ValidDeviceText(f.Manufacturer, MaxDeviceText) ||
		!ValidDeviceText(f.Model, MaxDeviceText) || !ValidDeviceText(f.SerialNumber, MaxDeviceText) ||
		!validInstallation(f.Installation) || !validFact(f.StrengthenedChain) || !validFact(f.Tpm) ||
		!validFact(f.DiskEncrypted) || len(f.ProtoReflect().GetUnknown()) != 0 {
		return nil, false
	}
	return proto.Clone(f).(*enrollmentv1.DeviceFacts), true
}

func validFacts(f *enrollmentv1.DeviceFacts) bool {
	_, ok := checkFacts(f)
	return ok
}

func validInstallation(i enrollmentv1.Installation) bool {
	switch i {
	case enrollmentv1.Installation_INSTALLATION_UNSPECIFIED, enrollmentv1.Installation_INSTALLATION_ISO,
		enrollmentv1.Installation_INSTALLATION_SESSION:
		return true
	}
	return false
}

func validFact(f enrollmentv1.DeviceFact) bool {
	switch f {
	case enrollmentv1.DeviceFact_DEVICE_FACT_UNSPECIFIED, enrollmentv1.DeviceFact_DEVICE_FACT_YES,
		enrollmentv1.DeviceFact_DEVICE_FACT_NO:
		return true
	}
	return false
}
