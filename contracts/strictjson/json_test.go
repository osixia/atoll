package strictjson

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestClosedDocuments(t *testing.T) {
	type document struct {
		Value  int            `json:"value"`
		Nested map[string]any `json:"nested"`
	}
	for _, raw := range []string{`{}]`, `{}}`, `{} {}`, `{"value":1,"value":2}`, `{"value":1,"val\u0075e":2}`, `{"nested":{"a":1,"a":2}}`, `{"nested":{"x":[{"a":1,"a":2}]}}`, `{"unknown":1}`, strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65)} {
		var dst document
		if err := Unmarshal([]byte(raw), &dst); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{`{}`, `{"value":2,"nested":{"a":[1,{"a":2}],"b":{"a":3}}}`} {
		var dst document
		if err := Unmarshal([]byte(raw), &dst); err != nil {
			t.Fatal(err)
		}
	}
}

// A thousand catalogue-like entries: bounded work during document loading,
// with the former decoder as the comparison on the same valid input.
func BenchmarkDocument(b *testing.B) {
	type entry struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		URL     string `json:"url"`
	}
	type document struct {
		Entries []entry `json:"entries"`
	}
	d := document{Entries: make([]entry, 1000)}
	for i := range d.Entries {
		d.Entries[i] = entry{"Internet", "2", "https://example.org/internet.atoll"}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		b.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		name := "former"
		if strict {
			name = "strict"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			for i := 0; i < b.N; i++ {
				var out document
				var err error
				if strict {
					err = Unmarshal(raw, &out)
				} else {
					dec := json.NewDecoder(bytes.NewReader(raw))
					dec.DisallowUnknownFields()
					err = dec.Decode(&out)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
