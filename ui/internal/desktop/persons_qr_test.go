package desktop

import "testing"

// Only a code of the computer's alphabet is drawn, never other text.
func TestCodeQR(t *testing.T) {
	p := &API{}
	if c, err := p.CodeQR("7KQ2-M9XD-4HTW"); err != nil || c.Size == 0 {
		t.Fatalf("code: %v", err)
	}
	for _, bad := range []string{"", "https://exemple.fr", "abc def", "ILOU"} {
		if _, err := p.CodeQR(bad); err == nil {
			t.Errorf("%q drawn", bad)
		}
	}
}
