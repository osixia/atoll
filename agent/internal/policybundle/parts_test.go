package policybundle

import (
	"slices"
	"testing"
)

// A copy tells its progress at each whole percent at most, from 0 to 100.
func TestProgress(t *testing.T) {
	var told []int
	p := NewProgress(1000, func(n int) { told = append(told, n) })
	for range 1000 {
		p.Add(1)
	}
	if len(told) != 101 || told[0] != 0 || told[100] != 100 || !slices.IsSorted(told) || slices.Compact(slices.Clone(told))[100] != 100 {
		t.Fatal(told)
	}
	// Without a size, 0 alone.
	told = nil
	p = NewProgress(0, func(n int) { told = append(told, n) })
	p.Add(10)
	if !slices.Equal(told, []int{0}) {
		t.Fatal(told)
	}
}
