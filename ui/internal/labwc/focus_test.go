package labwc

import (
	"bytes"
	"io"
	"testing"
)

func TestActiveWindow(t *testing.T) {
	const a, b = 0xff000000, 0xff000001
	word := func(n uint32) []byte { return native.AppendUint32(nil, n) }
	str := func(s string) []byte {
		data := append(word(uint32(len(s)+1)), s...)
		return append(data, make([]byte, 4-len(s)%4)...)
	}
	join := func(data ...[]byte) []byte { return bytes.Join(data, nil) }
	global := request(2, 0, join(word(7), str(manager), word(3)))
	bound := join(global, request(3, 0, word(0)))
	sync := request(5, 0, word(0))
	active := func(id uint32, name string) []byte {
		return join(request(4, 0, word(id)), request(id, 1, str(name)), request(id, 4, join(word(4), word(2))), request(id, 5, nil))
	}
	first := active(a, "viewer-a")
	second := active(b, "viewer-b")
	inactive := join(request(a, 4, word(0)), request(a, 5, nil))
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"active", join(bound, first, sync), true},
		{"other", join(bound, second, sync), false},
		{"title only", join(bound, second, request(b, 0, str("viewer-a")), request(b, 5, nil), sync), false},
		{"ambiguous", join(bound, first, second, sync), false},
		{"changed", join(bound, first, inactive, second, sync), false},
		{"closed", join(bound, first, request(a, 6, nil), sync), false},
		{"partial", join(bound, first, request(a, 1, str("viewer-a")), sync), false},
		{"unknown handle", join(bound, first, request(b, 5, nil), sync), false},
		{"end of stream", join(bound, first), false},
		{"removed", join(bound, first, request(2, 1, word(7)), sync), false},
		{"wrong length", join(bound, first, request(a, 4, word(40)), request(a, 5, nil), sync), false},
		{"no manager", join(request(3, 0, word(0)), sync), false},
		{"no windows", join(bound, sync), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := struct {
				io.Reader
				io.Writer
			}{bytes.NewReader(tc.data), io.Discard}
			if got := activeWindow(conn, "viewer-a"); got != tc.want {
				t.Fatalf("active=%v", got)
			}
		})
	}
}
