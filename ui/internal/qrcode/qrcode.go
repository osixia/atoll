// Package qrcode draws a QR code as an SVG path, for the page to show
// without an image: the text, a recovery code for instance, never leaves
// osixia-atoll-ui. The encoding is rsc.io/qr's.
package qrcode

import (
	"errors"
	"fmt"
	"strings"

	"rsc.io/qr"
)

// quiet is the margin around the code, in modules, that readers need.
const quiet = 4

// maxText bounds what is drawn: a recovery code, an address.
const maxText = 256

// Code is a QR code: Size modules on a side, its margin included, and the
// path of its black modules in those units.
type Code struct {
	Size int    `json:"size"`
	Path string `json:"path"`
}

// Draw draws text, at the medium error correction level.
func Draw(text string) (Code, error) {
	if text == "" || len(text) > maxText {
		return Code{}, errors.New("qrcode: text empty or too long")
	}
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return Code{}, err
	}
	var path strings.Builder
	for y := range c.Size {
		for x := 0; x < c.Size; {
			if !c.Black(x, y) {
				x++
				continue
			}
			// A run of black modules, one rectangle.
			start := x
			for x < c.Size && c.Black(x, y) {
				x++
			}
			fmt.Fprintf(&path, "M%d %dh%dv1h-%dz", start+quiet, y+quiet, x-start, x-start)
		}
	}
	return Code{Size: c.Size + 2*quiet, Path: path.String()}, nil
}
