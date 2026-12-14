package environments

import "testing"

func TestScreenNotice(t *testing.T) {
	for _, tt := range []struct {
		first []byte
		want  int
	}{
		{[]byte{1}, 1},
		{[]byte{0}, 0},
		{[]byte{1, 2}, 0},
	} {
		calls := 0
		s := screenNotice{notify: func() { calls++ }}
		for _, data := range [][]byte{tt.first, {1}, {1}} {
			if n, err := s.Write(data); err != nil || n != len(data) {
				t.Fatalf("notice consumed %d bytes, error %v", n, err)
			}
		}
		if calls != tt.want {
			t.Fatalf("notice %v triggered %d requests", tt.first, calls)
		}
	}
}
