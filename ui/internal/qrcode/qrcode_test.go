package qrcode

import (
	"fmt"
	"strings"
	"testing"

	"rsc.io/qr"
)

// The path covers exactly the black modules of the code, with its margin.
func TestDraw(t *testing.T) {
	text := "7K3M-9QXA-PT4B-WN2C-H8JD-R5EF"
	code, err := Draw(text)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := qr.Encode(text, qr.M)
	if code.Size != c.Size+2*quiet {
		t.Fatalf("size %d", code.Size)
	}
	black := 0
	for y := range c.Size {
		for x := range c.Size {
			if c.Black(x, y) {
				black++
			}
		}
	}
	drawn := 0
	for _, part := range strings.Split(code.Path, "M")[1:] {
		var x, y, w, w2 int
		if _, err := fmtSscanf(part, &x, &y, &w, &w2); err != nil || w != w2 {
			t.Fatalf("part %q: %v", part, err)
		}
		drawn += w
	}
	if drawn != black {
		t.Fatalf("%d modules drawn, %d black", drawn, black)
	}
	if _, err := Draw(""); err == nil {
		t.Fatal("empty drawn")
	}
	if _, err := Draw(strings.Repeat("a", maxText+1)); err == nil {
		t.Fatal("too long drawn")
	}
}

func fmtSscanf(part string, x, y, w, w2 *int) (int, error) {
	return fmt.Sscanf(part, "%d %dh%dv1h-%dz", x, y, w, w2)
}
