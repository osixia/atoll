package installmedia

import (
	"strings"
	"testing"
)

func TestOrganizationHash(t *testing.T) {
	h := strings.Repeat("ab", 32)
	for line, want := range map[string]string{
		"roothash=x quiet": "",
		"roothash=x " + OrganizationArg + NoOrganization + " quiet": "",
		"roothash=x " + OrganizationArg + h:                         h,
	} {
		if got, err := OrganizationHash(line); err != nil || got != want {
			t.Fatalf("%q: %q, %v", line, got, err)
		}
	}
	for _, line := range []string{
		OrganizationArg + h + " " + OrganizationArg + h,
		OrganizationArg + strings.ToUpper(h),
		OrganizationArg + h[:63],
		OrganizationArg + "../../" + h[6:],
	} {
		if _, err := OrganizationHash(line); err == nil {
			t.Fatalf("%q accepted", line)
		}
	}
}

func TestPartitionUUIDs(t *testing.T) {
	data, verity := PartitionUUIDs("0123456789abcdef0123456789abcdeffedcba9876543210fedcba9876543210")
	if data != "01234567-89ab-cdef-0123-456789abcdef" || verity != "fedcba98-7654-3210-fedc-ba9876543210" {
		t.Fatal(data, verity)
	}
}
