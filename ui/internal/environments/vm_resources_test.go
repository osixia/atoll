package environments

import (
	"testing"
)

func TestAllotmentFit(t *testing.T) {
	l := Limits()
	if got := (Allotment{MemoryMiB: 1 << 30, CPUs: 1 << 20}).Fit(); got != l {
		t.Fatalf("Fit beyond the computer = %+v, want %+v", got, l)
	}
	if got := (Allotment{MemoryMiB: 1, CPUs: -1}).Fit(); got.MemoryMiB != MinMemoryMiB || got.CPUs != 1 {
		t.Fatalf("Fit below = %+v", got)
	}
	if got := (Allotment{}).Fit(); got != (Allotment{}) {
		t.Fatalf("Fit of nothing = %+v", got)
	}
}
