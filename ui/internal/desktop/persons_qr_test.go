package desktop

import "testing"

// Only a code of the computer's alphabet is drawn, never other text.
func TestCodeQR(t *testing.T) {
	p := &API{}
	if c, err := p.CodeQR("7KQ2-M9XD-4HTW"); err != nil || c.Size == 0 {
		t.Fatalf("code: %v", err)
	}
	if c, err := p.CodeQR("0a1b2c-3d4e5f-60718a-9bacbd/1c8e2f0-35a4e900"); err != nil || c.Size == 0 {
		t.Fatalf("key of the journal: %v", err)
	}
	for _, bad := range []string{"", "0a1b2c-3d4e5f-60718a-9bacbd/1c8e2f0-35a4e900 https://example.org", "https://exemple.fr", "abc def", "ILOU"} {
		if _, err := p.CodeQR(bad); err == nil {
			t.Errorf("%q drawn", bad)
		}
	}
}
