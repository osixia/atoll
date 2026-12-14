package background

import (
	"bytes"
	"image"
	"image/jpeg"
	"testing"
)

// A photo of 24 megapixels, as a phone takes.
func BenchmarkPreparePhoto(b *testing.B) {
	img := image.NewYCbCr(image.Rect(0, 0, 6000, 4000), image.YCbCrSubsampleRatio420)
	var buf bytes.Buffer
	_ = jpeg.Encode(&buf, img, nil)
	b.ResetTimer()
	for range b.N {
		if _, err := Prepare(buf.Bytes()); err != nil {
			b.Fatal(err)
		}
	}
}
