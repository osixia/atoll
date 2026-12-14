package desktop

import (
	"reflect"
	"testing"

	"github.com/godbus/dbus/v5"
)

func answer(code uint32, uris any) []any {
	results := map[string]dbus.Variant{}
	if uris != nil {
		results["uris"] = dbus.MakeVariant(uris)
	}
	return []any{code, results}
}

func TestChosen(t *testing.T) {
	got, err := chosen(answer(0, []string{"file:///home/a/Note%20%C3%A9t%C3%A9.txt", "file://localhost/home/a/b/../c"}))
	if err != nil || !reflect.DeepEqual(got, []string{"/home/a/Note été.txt", "/home/a/c"}) {
		t.Fatalf("%q %v", got, err)
	}
	for _, code := range []uint32{1, 2} {
		if got, err := chosen(answer(code, nil)); got != nil || err != nil {
			t.Fatalf("closed %d: %q %v", code, got, err)
		}
	}
}

func TestChosenRefuses(t *testing.T) {
	for name, body := range map[string][]any{
		"short":        {uint32(0)},
		"code type":    {int32(0), map[string]dbus.Variant{}},
		"results type": {uint32(0), "x"},
		"no uris":      answer(0, nil),
		"uris type":    answer(0, "file:///a"),
		"remote":       answer(0, []string{"sftp://host/a"}),
		"host":         answer(0, []string{"file://other/a"}),
		"relative":     answer(0, []string{"file:a"}),
		"nul":          answer(0, []string{"file:///a%00b"}),
		"too many":     answer(0, make([]string, maxChosen+1)),
	} {
		if got, err := chosen(body); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
}
